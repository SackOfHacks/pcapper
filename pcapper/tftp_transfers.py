"""The files that TFTP moved (RFC 1350, options of RFC 2347 to 2349 and 7440),
for ``--files``.

A request names the file and the direction; the server answers it from a port
of its own, to the port the request came from, and the two ports then carry
that one file. A block shorter than the block size ends it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

_READ, _WRITE, _DATA, _ACK, _ERROR, _OPTIONS = range(1, 7)
_MODES = (b"octet", b"netascii", b"mail")
_MOST_ZEROS = 1_000_000  # that stand for missing blocks; past them the blocks are only joined
_ERRORS = {1: "file not found", 2: "access violation", 3: "disk full", 4: "illegal operation", 5: "unknown transfer ID",
           6: "file already exists", 7: "no such user", 8: "option negotiation failed"}


@dataclass
class TftpTransfer:
    """One request and what came of it."""

    name: str
    mode: str
    write: bool  # the client sends the file
    client: str
    client_port: int
    server: str
    server_port: Optional[int]  # None: it never answered
    packet: int
    size: Optional[int] = None  # as announced (tsize)
    block_size: int = 512
    error: str = ""
    blocks: Dict[int, bytes] = field(default_factory=dict)
    cut: int = 0  # bytes that a snaplen took from the blocks
    last: int = 0  # the highest block so far, counted on past 65,535
    _counter: int = 0  # its number as sent

    @property
    def sender(self) -> Tuple[str, Optional[int]]:
        return (self.client, self.client_port) if self.write else (self.server, self.server_port)

    @property
    def receiver(self) -> Tuple[str, Optional[int]]:
        return (self.server, self.server_port) if self.write else (self.client, self.client_port)

    def content(self) -> Tuple[bytes, str]:
        """The file as far as the capture has it, zeros where a block is
        missing, and why it is not whole ("" when it is)."""
        captured = sum(map(len, self.blocks.values()))
        missing = (self.last - len(self.blocks)) * self.block_size
        if 0 < missing <= _MOST_ZEROS:
            data = b"".join(self.blocks.get(number, bytes(self.block_size)) for number in range(1, self.last + 1))
        else:
            data = b"".join(self.blocks[number] for number in sorted(self.blocks))
        announced = self.size if self.mode == "octet" else None  # netascii changes the line ends on the way
        size = captured + missing + self.cut if announced is None else announced
        if self.error:
            return data, f"stopped by an error: {self.error}"
        if captured != size:
            return data, f"{captured:,} of {size:,} bytes"
        if announced is None and len(self.blocks.get(self.last, b"")) >= self.block_size:
            return data, "the last block is not in the capture"
        return data, ""

    def take(self, number: int, data: bytes, lost: int) -> None:
        step = (number - self._counter + 0x8000) % 0x10000 - 0x8000
        if number == 1 and self._counter == 0xFFFF:
            step = 1  # after 65,535 some go on from 1, not from 0
        at = self.last + step
        if at < 1 <= number:
            at += 0x10000  # none came before the first: the capture lacks those between
        if at < 1 or at in self.blocks:
            return  # sent again
        self.blocks[at] = data
        self.cut += lost
        if at > self.last:
            self.last, self._counter = at, number


def _request(payload: bytes) -> Optional[Tuple[str, str, Dict[str, str]]]:
    """(file name, mode, options) of a read or write request."""
    if len(payload) < 9 or payload[0] or payload[1] not in (_READ, _WRITE):
        return None
    fields = payload[2:].split(b"\0")
    if len(fields) < 3 or fields[1].lower() not in _MODES or not fields[0]:
        return None
    name = fields[0].decode("utf-8", errors="replace")
    if not name.isprintable():
        return None
    return name, fields[1].lower().decode(), _options(fields[2:])


def _options(fields: List[bytes]) -> Dict[str, str]:
    texts = [value.decode("latin-1") for value in fields]
    return {key.lower(): value for key, value in zip(texts[::2], texts[1::2]) if key}


def _number(options: Dict[str, str], name: str) -> Optional[int]:
    value = options.get(name, "")
    return int(value) if value.isdigit() else None


class TftpReader:
    """Finds the transfers among the UDP datagrams of a capture, on any port."""

    def __init__(self) -> None:
        self.transfers: List[TftpTransfer] = []
        # By client, its port and server: a new request there begins a new one.
        self._current: Dict[Tuple[str, int, str], TftpTransfer] = {}

    def feed(self, src: str, dst: str, sport: int, dport: int, payload: bytes, packet: int, lost: int = 0) -> bool:
        """The next datagram, ``lost`` bytes of which a snaplen took; whether
        it is TFTP's."""
        if len(payload) < 4 or payload[0]:
            return False
        asked = _request(payload)
        if asked is not None:
            name, mode, options = asked
            write = payload[1] == _WRITE
            before = self._current.get((src, sport, dst))
            if before and (before.name, before.write) == (name, write) and not before.blocks and not before.error:
                return True  # sent again
            transfer = TftpTransfer(name, mode, write, src, sport, dst, None, packet, _number(options, "tsize") or None)
            self._current[(src, sport, dst)] = transfer
            self.transfers.append(transfer)
            return True
        found = self._current.get((dst, dport, src))
        from_server = found is not None
        found = found or self._current.get((src, sport, dst))
        if found is None:
            return False
        port = sport if from_server else dport
        if found.server_port is None and from_server:
            found.server_port = port
        elif found.server_port != port:
            return False
        kind, number = payload[1], int.from_bytes(payload[2:4], "big")
        if kind == _DATA and from_server != found.write:
            found.take(number, payload[4:], lost)
        elif kind == _OPTIONS and from_server:
            options = _options(payload[2:].split(b"\0"))
            found.block_size = _number(options, "blksize") or found.block_size
            found.size = _number(options, "tsize") or found.size
        elif kind == _ERROR and not found.error:
            text = payload[4:].split(b"\0", 1)[0].decode("utf-8", errors="replace").strip()
            found.error = text if text.isprintable() and text else _ERRORS.get(number, f"error {number}")
        return True
