"""SMB messages as TCP carries them.

A message starts where the last one ended, as often inside a segment as at its
beginning, and a READ or WRITE runs over dozens of segments. Looked for one
segment at a time, a message whose header two segments share is lost, and the
bytes of a file can pass for a header. :class:`SmbReader` follows each
direction of a connection instead and gives every message once.
"""

from __future__ import annotations

from typing import Any, NamedTuple, Optional

from .tcp_order import Directions, InOrder

SMB1_MAGIC, SMB2_MAGIC = b"\xffSMB", b"\xfeSMB"
SMB3_ENCRYPTED, SMB3_COMPRESSED = b"\xfdSMB", b"\xfcSMB"
MAGICS = (SMB1_MAGIC, SMB2_MAGIC, SMB3_ENCRYPTED, SMB3_COMPRESSED)

_HEAD = 4096  # bytes of one message kept: headers, names, logons; not file contents


def u16(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 2], "little")


def u32(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 4], "little")


def u64(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 8], "little")


def utf16(raw: bytes) -> str:
    return raw.decode("utf-16le", errors="ignore").rstrip("\x00")


def smb1_blocks(message: bytes) -> dict[int, tuple[bytes, bytes, int]]:
    """command: (parameter words, data bytes, where the data starts) for an
    SMB1 message and the commands chained to it (AndX)."""
    blocks: dict[int, tuple[bytes, bytes, int]] = {}
    if len(message) < 33:
        return blocks
    command, pos = message[4], 32
    while pos < len(message) and command not in blocks:
        words_end = pos + 1 + 2 * message[pos]
        words = message[pos + 1 : words_end]
        data_start = words_end + 2
        blocks[command] = (words, message[data_start : data_start + u16(message, words_end)], data_start)
        if command not in (0x24, 0x2D, 0x2E, 0x2F, 0x73, 0x74, 0x75, 0xA2) or len(words) < 4 or words[0] == 0xFF:
            break
        following = u16(words, 2)
        if following <= pos:
            break
        command, pos = words[0], following
    return blocks


def smb1_text(message: bytes, data: bytes, start: int, skip: int = 0, size: Optional[int] = None) -> str:
    """A string of an SMB1 data block: UTF-16 aligned to the message when the
    header says so, else one byte per character."""
    if u16(message, 10) & 0x8000:
        skip += (start + skip) % 2
        raw = data[skip : skip + size] if size else data[skip:]
        end = next((i for i in range(0, len(raw) - 1, 2) if raw[i : i + 2] == b"\x00\x00"), len(raw))
        return utf16(raw[:end])
    raw = data[skip : skip + size] if size else data[skip:]
    return raw.split(b"\x00", 1)[0].decode("latin-1")


def smb1_logon(message: bytes) -> tuple[str, str]:
    """(account, domain) of an SMB1 logon that carries them as plain strings:
    a session setup without extended security (13 parameter words)."""
    words, data, start = smb1_blocks(message).get(0x73, (b"", b"", 0))
    if len(words) != 26 or message[9] & 0x80:
        return "", ""
    skip = u16(words, 14) + u16(words, 16)  # the LM and NTLM responses come first
    account = smb1_text(message, data, start, skip)
    wide = bool(u16(message, 10) & 0x8000)
    skip += ((start + skip) % 2 if wide else 0) + (len(account) + 1) * (2 if wide else 1)
    return account, smb1_text(message, data, start, skip)


class SmbMessage(NamedTuple):
    origin: Any  # what the caller gave with the segment it starts in
    head: bytes  # its first bytes, from the magic on; whole when size says so
    size: int  # its length on the wire


class _Messages(InOrder):
    """One direction of one TCP connection, cut into SMB messages. ``most``
    bytes of each are kept."""

    def __init__(self, most: int = _HEAD) -> None:
        super().__init__()
        self.most = most
        self.buffer = bytearray()
        self.origin: Any = None  # of the buffer's first byte
        self.past = 0  # bytes of a message already given that are still to come
        self.left = 0  # bytes of the length-framed record not cut yet

    def take(self, data: bytes, origin: Any) -> list[SmbMessage]:
        if self.past:
            cut = min(self.past, len(data))
            self.past -= cut
            data = data[cut:]
            if not data:
                return []
        if not self.buffer:
            self.origin = origin
        self.buffer += data
        return self._cut(origin)

    def flush(self) -> list[SmbMessage]:
        out = []
        if self.left and len(self.buffer) >= 4:
            out.append(SmbMessage(self.origin, bytes(self.buffer), self._size()))
        self.buffer.clear()
        self.left = self.past = 0
        return out

    def skip(self, missing: int, origin: Any) -> list[SmbMessage]:
        cut = min(self.past, missing)
        self.past -= cut
        missing -= cut
        if not missing:
            return []
        out: list[SmbMessage] = []
        rest = -1
        if self.left and len(self.buffer) >= 4:
            size = self._size()
            out.append(SmbMessage(self.origin, bytes(self.buffer), size))
            rest = size - len(self.buffer) - missing
            self.left -= size
        self.buffer.clear()
        if rest >= 0:
            self.past = rest
        else:
            self.left = 0
        return out

    def _size(self) -> int:
        """Length of the message at the buffer's start: up to the next one of
        its compound (SMB2 NextCommand), else the rest of the record."""
        step = u32(self.buffer, 20) if self.buffer[:4] == SMB2_MAGIC and len(self.buffer) >= 24 else 0
        return step if 64 <= step < self.left else self.left

    def _cut(self, origin: Any) -> list[SmbMessage]:
        out: list[SmbMessage] = []
        buf = self.buffer
        while buf:
            if self.left:
                if len(buf) < min(24, self.left):
                    break
                if bytes(buf[:4]) not in MAGICS:
                    self.left = 0  # not what the length promised
                    continue
                size = self._size()
                want = min(size, self.most)
                if len(buf) < want:
                    break
                out.append(SmbMessage(self.origin, bytes(buf[:want]), size))
                here = min(size, len(buf))
                del buf[:here]
                self.left -= size
                self.past = size - here
            else:
                if len(buf) < 8:
                    break
                if buf[0] == 0 and bytes(buf[4:8]) in MAGICS:
                    self.left = int.from_bytes(buf[1:4], "big")
                    del buf[:4]
                    if self.left < 4:
                        self.left = 0
                    continue
                if 0x81 <= buf[0] <= 0x85 and buf[1] <= 1:  # NetBIOS session service
                    size = 4 + int.from_bytes(buf[1:4], "big")
                    here = min(size, len(buf))
                    del buf[:here]
                    self.past = size - here
                else:
                    self._hunt(out)
            self.origin = origin
        return out

    def _hunt(self, out: list[SmbMessage]) -> None:
        """Out of step (the capture starts mid-way, or a segment is missing):
        go on at the next message."""
        buf = self.buffer
        found = [at for at in (buf.find(magic) for magic in MAGICS) if at != -1]
        if not found:
            del buf[:-7]  # a length and the start of a magic may end the segment
            return
        at = min(found)
        if at >= 4 and buf[at - 4] == 0:
            del buf[: at - 4]
            return
        # No length in front: the message runs to the next one at most.
        following = [n for n in (buf.find(magic, at + 4) for magic in MAGICS) if n != -1]
        end = min(following, default=len(buf))
        out.append(SmbMessage(self.origin, bytes(buf[at : min(end, at + self.most)]), end - at))
        del buf[:end]


class SmbReader(Directions):
    """The SMB messages of the TCP segments fed to it, each once: ``feed``
    returns the ones that a segment completes, with up to ``most`` of their
    first bytes."""

    def __init__(self, most: int = _HEAD) -> None:
        super().__init__(lambda: _Messages(most))
