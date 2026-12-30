"""Files moved over SMB1 and SMB2/3, put back together.

A file crosses the wire as many READ or WRITE calls. Each holds one piece and
its offset, and only the call that opened the file says its name. Taken one by
one the pieces are nameless fragments, and the hash of a fragment is not the
hash of the file. :func:`read_transfers` joins the opens, reads and writes of
one TCP connection into whole files, and :func:`join_channels` the files that
SMB3 multichannel spread over several connections.

Encrypted (SMB3 transform) and compressed messages cannot be read and are
skipped.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from .smb_wire import SMB1_MAGIC, SMB2_MAGIC, smb1_blocks, smb1_text, u16, u32, u64, utf16

_MAX_FILE = 50_000_000  # bytes of one file kept
_MAX_FILES = 20_000  # per connection
_GAP_ALLOWANCE = 1_000_000  # zeros a file may hold beyond the bytes it has
_PENDING = 0x00000103

_TREE_CONNECT, _CREATE, _READ, _WRITE, _SET_INFO = 0x03, 0x05, 0x08, 0x09, 0x11
_SAME_FILE = b"\xff" * 16  # "the file the previous call of this compound opened"

# (start, end) of each part of a stream that the capture does not have. An
# empty one marks a place where bytes are missing that nothing stands for.
Holes = Sequence["tuple[int, int]"]
# (session, file id): the name, share and size of each file opened under it.
Opens = Dict[tuple, List[Tuple[str, str, Optional[int]]]]


@dataclass
class SmbTransfer:
    """One file's bytes in one direction, from one open."""

    protocol: str  # "SMB1" or "SMB2"
    to_server: bool  # written by the client, else read by it
    name: str = ""  # path inside the share; "" when the open was not captured
    share: str = ""  # \\server\share; "" when the tree connect was not captured
    declared: Optional[int] = None  # the file's size, where one end states it
    at: int = 0  # where the first READ or WRITE call lies in the client's stream
    handle: tuple = ()  # (session, file id): the same on every channel of a session
    end: int = 0  # where the last call's data ends in the file
    pieces: list[tuple[int, bytes]] = field(default_factory=list)

    @property
    def is_pipe(self) -> bool:
        """A named pipe: remote procedure calls, not a file."""
        if self.share:
            return self.share.upper().endswith("\\IPC$")
        head = min(self.pieces, default=(0, b""))[1][:3]
        return head[:2] == b"\x05\x00" and head[2:3] < b"\x14"  # a DCE/RPC header

    @property
    def path(self) -> str:
        return "\\".join(part for part in (self.share, self.name.lstrip("\\")) if part)

    def content(self) -> tuple[bytes, int]:
        """(the file's bytes from offset 0, how many of them are missing).
        Missing bytes are zeros; the file ends early where too many are."""
        out = bytearray()
        covered = missing = 0
        for offset, piece in sorted(self.pieces, key=lambda item: item[0]):
            gap = offset - len(out)
            if gap > 0:
                if missing + gap > covered + _GAP_ALLOWANCE or offset > _MAX_FILE:
                    break
                out.extend(bytes(gap))
                missing += gap
            fresh = piece[max(0, -gap):][: max(0, _MAX_FILE - len(out))]
            out.extend(fresh)
            covered += len(fresh)
        return bytes(out), missing + max(0, max(self.end, self.declared or 0) - len(out))


class _Stream:
    """One direction's bytes, and which of them the capture does not have."""

    def __init__(self, data: bytes, holes: Holes) -> None:
        self.data = data
        self.holes = holes

    def messages(self) -> Iterator[tuple[int, bytes]]:
        """(offset, message) of each SMB message behind its NetBIOS or
        direct-TCP length header. Where a header is missing (a capture that
        starts mid-way, a lost segment) reading goes on at the next complete
        one."""
        data = self.data
        pos, end = 0, len(data)
        ahead = {SMB1_MAGIC: -1, SMB2_MAGIC: -1}  # where the next of each is
        while pos + 8 <= end:
            if data[pos] == 0 and data[pos + 4 : pos + 8] in (SMB1_MAGIC, SMB2_MAGIC):
                size = int.from_bytes(data[pos + 1 : pos + 4], "big")
                yield pos + 4, data[pos + 4 : pos + 4 + size]
                pos += 4 + max(size, 4)
                continue
            for magic, at in ahead.items():
                if at <= pos:
                    ahead[magic] = data.find(magic, pos + 1) % (end + 1)  # the end, where there is none
            start = min(ahead.values())
            if start >= end:
                return
            pos = start - 4 if start - 4 > pos and data[start - 4] == 0 else start

    def held(self, start: int, size: int) -> list[tuple[int, bytes]]:
        """(offset from ``start``, bytes) of what the capture has of a range."""
        end = min(start + size, len(self.data))
        runs, at = [], start
        for hole_start, hole_end in self.holes:
            if hole_start >= end:
                break
            if hole_end < at or (hole_end == at and hole_end > hole_start):
                continue
            if hole_start > at:
                runs.append((at - start, self.data[at:hole_start]))
            if hole_end == hole_start and hole_start > start:
                return runs  # what follows belongs somewhere else
            at = max(at, hole_end)
        if at < end:
            runs.append((at - start, self.data[at:end]))
        return runs


def _smb2_calls(message: bytes) -> Iterator[tuple[int, bytes]]:
    """(offset, call) of each call compounded in one SMB2 message."""
    pos = 0
    while message[pos : pos + 4] == SMB2_MAGIC and len(message) >= pos + 64:
        step = u32(message, pos + 20)
        if step < 64:
            yield pos, message[pos:]
            return
        yield pos, message[pos : pos + step]
        pos += step


class _Smb2:
    def __init__(self, server: _Stream) -> None:
        self.server = server
        self.opened: dict[int, tuple[bytes, int]] = {}  # message id: file id, size
        self.trees: dict[int, int] = {}  # message id: tree id
        self.reads: dict[int, tuple[int, int]] = {}  # message id: where the data is, its size
        self.named: Opens = defaultdict(list)
        for base, message in server.messages():
            for offset, call in _smb2_calls(message):
                command, status, mid = u16(call, 12), u32(call, 8), u64(call, 24)
                if not u32(call, 16) & 1 or status == _PENDING:
                    continue
                if command == _CREATE and status == 0 and len(call) >= 144:
                    self.opened[mid] = (call[128:144], u64(call, 112))
                elif command == _TREE_CONNECT and status == 0:
                    self.trees[mid] = u32(call, 36)
                elif command == _READ and len(call) >= 72:
                    self.reads[mid] = (base + offset + call[66], u32(call, 68))

    def transfers(self, client: _Stream, keep) -> None:  # type: ignore[no-untyped-def]
        names: dict[bytes, tuple[str, int, Optional[int], int]] = {}  # file id: name, tree, size, open
        shares: dict[int, str] = {}
        sizes: dict[bytes, int] = {}  # file id: the size its writer announced
        for base, message in client.messages():
            current = b""
            for offset, call in _smb2_calls(message):
                if u32(call, 16) & 1:
                    continue
                command, mid, tree = u16(call, 12), u64(call, 24), u32(call, 36)
                if command == _TREE_CONNECT and len(call) >= 72:
                    start = u16(call, 68)
                    if mid in self.trees:
                        shares[self.trees[mid]] = utf16(call[start : start + u16(call, 70)])
                elif command == _CREATE and len(call) >= 116:
                    start = u16(call, 108)
                    file_id, size = self.opened.get(mid, (b"", None))
                    # Without its reply the open has no file id: the calls
                    # compounded with it still belong to it.
                    current = file_id or b"open %d" % mid
                    name = utf16(call[start : start + u16(call, 110)])
                    names[current] = (name, tree, size, mid)
                    sizes.pop(current, None)
                    if file_id:
                        self.named[(u64(call, 40), file_id)].append((name, shares.get(tree, ""), size))
                elif command in (_READ, _WRITE, _SET_INFO) and len(call) >= 96:
                    file_id = call[80:96]
                    if file_id == _SAME_FILE:
                        file_id = current
                    if command == _SET_INFO:
                        if call[66:68] == b"\x01\x14":  # FileEndOfFileInformation
                            sizes[file_id] = u64(call, u16(call, 72))
                        continue
                    writing = command == _WRITE
                    if writing:
                        size_here = u32(call, 68)
                        data = client.held(base + offset + u16(call, 66), size_here)
                    else:
                        start, size_here = self.reads.get(mid, (0, 0))
                        data = self.server.held(start, size_here)
                    name, opened_tree, size, opener = names.get(file_id, ("", tree, None, -1))
                    keep("SMB2", (u64(call, 40), file_id), opener, writing, u64(call, 72), data, size_here, name,
                         shares.get(tree or opened_tree, ""), sizes.get(file_id) if writing else size, base + offset)


class _Smb1:
    _WANTED = frozenset({0x0B, 0x2D, 0x2E, 0x2F, 0x73, 0x75, 0xA2})

    def __init__(self, server: _Stream) -> None:
        self.server = server
        # A message id is free again once answered, so the replies to one id
        # answer its requests in order.
        self.replies: dict[tuple[int, int, int], deque] = defaultdict(deque)
        self.named: Opens = {}
        for base, message in server.messages():
            if message[:4] == SMB1_MAGIC and len(message) >= 35 and message[9] & 0x80 and message[4] in self._WANTED:
                self.replies[self._key(message)].append((base, message))

    @staticmethod
    def _key(message: bytes) -> tuple[int, int, int]:
        return u16(message, 26), u16(message, 30), message[4]

    def transfers(self, client: _Stream, keep) -> None:  # type: ignore[no-untyped-def]
        names: dict[int, tuple[str, Optional[int], int]] = {}
        shares: dict[int, str] = {}
        opens = 0
        for base, message in client.messages():
            if message[:4] != SMB1_MAGIC or len(message) < 35 or message[9] & 0x80 or message[4] not in self._WANTED:
                continue
            queue = self.replies.get(self._key(message))
            reply_base, reply = queue.popleft() if queue else (0, b"")
            answers = smb1_blocks(reply)
            tree, opened = u16(message, 24), None
            for command, (words, data, start) in smb1_blocks(message).items():
                answer, _, _ = answers.get(command, (b"", b"", 0))
                if command == 0x75 and len(words) >= 8 and reply:
                    shares[u16(reply, 24)] = smb1_text(message, data, start, u16(words, 6))
                elif command in (0xA2, 0x2D):
                    size_at, size_len, id_at = (55, 8, 5) if command == 0xA2 else (12, 4, 4)
                    if len(answer) < id_at + 2:
                        continue  # refused, or its reply was not captured
                    opened = u16(answer, id_at)
                    size = int.from_bytes(answer[size_at : size_at + size_len], "little") if len(answer) >= size_at + size_len else None
                    opens += 1
                    names[opened] = (smb1_text(message, data, start, size=u16(words, 5) if command == 0xA2 else None), size, opens)
                elif command in (0x2E, 0x2F, 0x0B):
                    if len(words) < 10:
                        continue
                    file_id = u16(words, 0 if command == 0x0B else 4)
                    if file_id not in names and opened is not None:
                        file_id = opened  # chained to the call that opened it
                    if command == 0x0B:
                        offset, size_here = u32(words, 4), u16(words, 2)
                        piece = client.held(base + start + 3, size_here)
                    elif command == 0x2F:
                        if len(words) < 24:
                            continue
                        offset = u32(words, 6) | (u32(words, 24) << 32 if len(words) >= 28 else 0)
                        size_here = u16(words, 18) << 16 | u16(words, 20)
                        piece = client.held(base + u16(words, 22), size_here)
                    else:
                        offset = u32(words, 6) | (u32(words, 20) << 32 if len(words) >= 24 else 0)
                        size_here = u16(answer, 14) << 16 | u16(answer, 10) if len(answer) >= 16 else 0
                        piece = self.server.held(reply_base + u16(answer, 12), size_here)
                    writing = command != 0x2E
                    name, size, opener = names.get(file_id, ("", None, -1))
                    keep("SMB1", (tree, file_id), opener, writing, offset, piece, size_here, name,
                         shares.get(tree, ""), None if writing else size, base)


def read_transfers(
    client_stream: bytes, server_stream: bytes, client_holes: Holes = (), server_holes: Holes = ()
) -> tuple[list[SmbTransfer], Opens]:
    """The files that one connection's two directions moved, in the order they
    were first touched, and the names it opened files under. Named pipes are
    included; see ``is_pipe``."""
    found: dict[tuple, SmbTransfer] = {}
    client, server = _Stream(client_stream, client_holes), _Stream(server_stream, server_holes)

    def keep(protocol, handle, opener, writing, offset, pieces, size, name, share, declared, at) -> None:  # type: ignore[no-untyped-def]
        if not pieces:
            return
        key = (protocol, handle, opener, writing)
        transfer = found.get(key)
        if transfer is None:
            if len(found) >= _MAX_FILES:
                return
            transfer = found[key] = SmbTransfer(protocol, writing, name, share, declared, at, handle)
        if offset == 0xFFFFFFFFFFFFFFFF:  # "at the end of the file"
            offset = transfer.end
        transfer.end = max(transfer.end, offset + size)
        if declared is not None:
            transfer.declared = declared
        transfer.pieces.extend((offset + start, piece) for start, piece in pieces)

    opens: Opens = {}
    for decoder in (_Smb2(server), _Smb1(server)):
        decoder.transfers(client, keep)
        opens.update(decoder.named)
    return list(found.values()), opens


def join_channels(connections: list[tuple[list[SmbTransfer], Opens]]) -> list[SmbTransfer]:
    """The transfers of all connections between one client and one server. A
    session may use several of them (SMB3 multichannel): a file opened on one
    is read and written over any, under the same session and file id."""
    opened: Opens = defaultdict(list)
    for _, opens in connections:
        for handle, names in opens.items():
            opened[handle] += names
    joined: dict[tuple, SmbTransfer] = {}
    out = []
    for transfers, _ in connections:
        for item in transfers:
            names = opened.get(item.handle, [])
            if len(names) == 1:  # else the id was given out again: whose piece is it?
                if not item.name:
                    item.name, item.share, size = names[0]
                    item.declared = item.declared if item.to_server else size
                first = joined.setdefault((item.handle, item.to_server), item)
                if first is not item:
                    first.pieces += item.pieces
                    first.end = max(first.end, item.end)
                    continue
            out.append(item)
    return out
