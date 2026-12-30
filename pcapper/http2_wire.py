"""The messages of a cleartext HTTP/2 connection (RFC 9113), with their header
fields, which HPACK (RFC 7541) compresses."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, Dict, List, Optional, Tuple

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_DATA, _HEADERS, _PUSH_PROMISE, _CONTINUATION = 0, 1, 5, 9
_END_STREAM, _END_HEADERS, _PADDED, _PRIORITY = 0x1, 0x4, 0x8, 0x20
_MOST_HEADERS = 1 << 20  # bytes of header blocks that are decoded per direction
_LARGEST_TABLE = 1 << 16  # bytes of the fields to refer to; browsers use as many at most


@dataclass
class Message:
    """What one side sent on one stream."""

    start: int  # offset of its first frame
    headers: Dict[str, str] = field(default_factory=dict)
    pieces: List[bytes] = field(default_factory=list)
    whole: bool = True
    ended: bool = False

    @property
    def body(self) -> bytes:
        return b"".join(self.pieces)


# SETTINGS identifiers (RFC 9113 6.5.2, RFC 8441, RFC 9218) and those that are
# true or false.
_SETTING_IDS = frozenset({1, 2, 3, 4, 5, 6, 8, 9})
_BOOLEAN_SETTINGS = frozenset({2, 8, 9})


def looks_like_http2(stream: bytes, reverse: Optional[bytes] = None) -> bool:
    """HTTP/2 only on real evidence: the client connection preface opening the
    stream, or the server preface (a well-formed SETTINGS frame) opening it
    with the preface opening the other direction. ``reverse`` is the start of
    that other direction, None when the capture holds none of it: a server
    preface alone then decides.

    Any 9 bytes that parse as a frame header are not enough: the ADS/AMS
    header (00 00 + length) and Modbus/TCP's (transaction id, protocol id 0)
    both read as a DATA frame."""
    if stream.startswith(PREFACE):
        return True
    return _is_server_preface(stream) and (reverse is None or reverse.startswith(PREFACE))


def _is_server_preface(stream: bytes) -> bool:
    """A SETTINGS frame (not an ACK) on stream 0, whole in the stream, its
    payload complete (identifier, value) pairs with known identifiers (or
    GREASE ones) and legal values."""
    if len(stream) < 9 or stream[3:9] != b"\x04\0\0\0\0\0":
        return False
    size = int.from_bytes(stream[:3], "big")
    if size % 6 or 9 + size > len(stream):
        return False
    for at in range(9, 9 + size, 6):
        setting, value = int.from_bytes(stream[at : at + 2], "big"), int.from_bytes(stream[at + 2 : at + 6], "big")
        if (setting not in _SETTING_IDS and setting & 0x0F0F != 0x0A0A
                or setting in _BOOLEAN_SETTINGS and value > 1
                or setting == 4 and value > 0x7FFFFFFF
                or setting == 5 and not 16384 <= value <= 16777215):
            return False
    return True


def read_messages(
    data: bytes, at: int = 0, missing: Callable[[int, int], bool] = lambda start, end: False,
    end_of: Callable[[int, int], int] = lambda start, size: start + size,
) -> Tuple[Dict[int, Message], Dict[int, Dict[str, str]]]:
    """The messages of one direction by stream, and the requests that a server
    answers before they are made (PUSH_PROMISE). Where bytes are not in the
    capture, ``missing`` tells whether one is between two offsets, and
    ``end_of`` where so many bytes from an offset on end."""
    found: Dict[int, Message] = {}
    promised: Dict[int, Dict[str, str]] = {}
    fields = HeaderDecoder()
    block: Optional[Tuple[Dict[str, str], bytearray]] = None  # the header block under way, and whose it is
    while at + 9 <= len(data) and not missing(at, at + 9):
        size, kind, flags = int.from_bytes(data[at : at + 3], "big"), data[at + 3], data[at + 4]
        stream = int.from_bytes(data[at + 5 : at + 9], "big") & 0x7FFFFFFF
        start, end = at, end_of(at + 9, size)
        lost = end > len(data) or missing(at + 9, end)
        payload = data[at + 9 : end]
        at = end
        if kind not in (_DATA, _HEADERS, _PUSH_PROMISE, _CONTINUATION) or not stream:
            continue
        if kind != _CONTINUATION and flags & _PADDED and payload:
            payload = payload[1 : len(payload) - payload[0]] if payload[0] < len(payload) else b""
        if kind == _CONTINUATION:
            if block:
                block[1].extend(payload)
        elif kind == _PUSH_PROMISE:
            block = promised.setdefault(int.from_bytes(payload[:4], "big") & 0x7FFFFFFF, {}), bytearray(payload[4:])
        else:
            message = found.setdefault(stream, Message(start))
            message.whole = message.whole and not lost
            message.ended = message.ended or bool(flags & _END_STREAM)
            if kind == _DATA:
                message.pieces.append(payload)
                continue
            block = message.headers, bytearray(payload[5:] if flags & _PRIORITY else payload)
        if block and (flags & _END_HEADERS or lost):
            decoded = [] if lost else fields.decode(bytes(block[1]))
            if lost:
                fields.broken = True  # what follows refers to what is lost
            if any(name == ":status" for name, _value in decoded):
                block[0].clear()  # the final answer after a 1xx one
            for name, value in decoded:
                block[0].setdefault(name, value)
            block = None
    return found, promised


class HeaderDecoder:
    """The header blocks of one direction, in order: each may refer to fields
    of those before it."""

    def __init__(self) -> None:
        self.broken = False
        self._recent: List[Tuple[str, str]] = []  # newest first
        self._size, self._limit, self._read = 0, 4096, 0

    def decode(self, block: bytes) -> List[Tuple[str, str]]:
        """Its fields; none once a block could not be read."""
        self._read += len(block)
        if self.broken or self._read > _MOST_HEADERS:
            return []
        try:
            return self._fields(block)
        except (IndexError, KeyError, ValueError):
            self.broken = True
            return []

    def _fields(self, block: bytes) -> List[Tuple[str, str]]:
        out, at = [], 0
        while at < len(block):
            first = block[at]
            if first & 0x80:  # both name and value are known
                index, at = _integer(block, at, 7)
                out.append(self._known(index))
            elif first & 0xE0 == 0x20:
                limit, at = _integer(block, at, 5)
                self._limit = min(limit, _LARGEST_TABLE)
                self._shrink()
            else:
                index, at = _integer(block, at, 6 if first & 0x40 else 4)
                if index:
                    name = self._known(index)[0]
                else:
                    name, at = _string(block, at)
                value, at = _string(block, at)
                out.append((name, value))
                if first & 0x40:
                    self._recent.insert(0, (name, value))
                    self._size += len(name) + len(value) + 32
                    self._shrink()
        return out

    def _known(self, index: int) -> Tuple[str, str]:
        names = _tables()[0]
        if not index:
            raise ValueError("no such field")
        return names[index] if index <= len(names) else self._recent[index - len(names) - 1]

    def _shrink(self) -> None:
        while self._recent and self._size > self._limit:
            name, value = self._recent.pop()
            self._size -= len(name) + len(value) + 32


def _integer(block: bytes, at: int, bits: int) -> Tuple[int, int]:
    most = (1 << bits) - 1
    value = block[at] & most
    at += 1
    if value < most:
        return value, at
    for shift in range(0, 35, 7):
        byte = block[at]
        at += 1
        value += (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
    raise ValueError("integer too long")


def _string(block: bytes, at: int) -> Tuple[str, int]:
    coded = block[at] & 0x80
    size, at = _integer(block, at, 7)
    data = block[at : at + size]
    if len(data) < size:
        raise ValueError("string cut short")
    return (_unpacked(data) if coded else data).decode("utf-8", errors="replace"), at + size


def _unpacked(data: bytes) -> bytes:
    """Huffman-coded text."""
    symbols = _tables()[1]
    out, code, length = bytearray(), 0, 0
    for byte in data:
        for shift in range(7, -1, -1):
            code, length = code << 1 | byte >> shift & 1, length + 1
            symbol = symbols.get((length, code))
            if symbol is not None:
                out.append(symbol)
                code = length = 0
        if length > 30:
            raise ValueError("no such code")
    return bytes(out)


@lru_cache(maxsize=1)
def _tables() -> Tuple[Dict[int, Tuple[str, str]], Dict[Tuple[int, int], int]]:
    """RFC 7541's static table and Huffman code, both of which scapy has."""
    from scapy.contrib.http2 import HPackHdrTable, HPackZString

    if not HPackHdrTable._static_entries:
        HPackHdrTable.init_static_table()
    fields = {index: (str(entry.name()), str(entry.value() or "")) for index, entry in HPackHdrTable._static_entries.items()}
    codes = {(length, code): symbol for symbol, (code, length) in enumerate(HPackZString.static_huffman_code[:256])}
    return fields, codes
