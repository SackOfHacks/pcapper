"""NDR, the way RPC writes the parameters of a call (C706 chapter 14; MS-RPCE
2.2.5 for its 64-bit form), read in the order they stand, and what can be
found in them without knowing the call: texts, security identifiers."""

from __future__ import annotations

import re
import struct

_SID = re.compile(rb"\x01([\x01-\x0f])\0\0\0\0\0[\x01\x05\x10\x12]", re.DOTALL)
_LONGEST = 0x8000  # characters


class Ndr:
    """Reading past the end raises IndexError."""

    def __init__(self, data: bytes, wide: bool = False, big_endian: bool = False) -> None:
        self.data, self.at = data, 0
        self.step = 8 if wide else 4  # of pointers and the sizes of arrays
        self.order = "big" if big_endian else "little"

    def raw(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise IndexError("the parameters end here")
        self.at += size
        return self.data[self.at - size : self.at]

    def align(self, size: int) -> None:
        self.at += -self.at % size

    def number(self, size: int = 4) -> int:
        self.align(size)
        return int.from_bytes(self.raw(size), self.order)  # type: ignore[arg-type]

    def size(self) -> int:
        """A pointer (0 is none), or how many elements an array has."""
        return self.number(self.step)

    def handle(self) -> bytes:
        """A context handle: what the server calls a thing it has opened."""
        self.align(4)
        return self.raw(20)

    def text(self, width: int = 2) -> str:
        """A string; ``width`` 1 for those with a byte per character."""
        _most, _offset, count = self.size(), self.size(), self.size()
        return _decoded(self.raw(count * width), width)

    def optional(self, width: int = 2) -> str:
        return self.text(width) if self.size() else ""

    def unicode(self) -> str:
        """An RPC_UNICODE_STRING that is a parameter of its own."""
        self.align(self.step)
        self.number(2), self.number(2)
        return self.optional()


def _decoded(raw: bytes, width: int) -> str:
    return (raw.decode("utf-16le", errors="replace") if width == 2 else raw.decode("latin-1")).split("\0", 1)[0]


def _readable(text: str) -> bool:
    return bool(text) and "\ufffd" not in text and all(char.isprintable() or char in "\r\n\t" for char in text)


def texts_in(data: bytes, width: int = 2, start: int = 0) -> list[str]:
    """The strings among the parameters: an array of characters says how many
    it holds, the first index sent (0) and how many were sent."""
    out: list[str] = []
    at = start + -start % 4
    while at + 12 <= len(data):
        for step, form in ((4, "<III"), (8, "<QQQ")):
            if at + 3 * step > len(data):
                continue
            most, offset, count = struct.unpack_from(form, data, at)
            if offset or not 0 < count <= most <= _LONGEST or at + 3 * step + count * width > len(data):
                continue
            text = _decoded(data[at + 3 * step : at + 3 * step + count * width], width)
            if _readable(text):
                out.append(text)
                at += 3 * step + count * width
                at += -at % 4 - 4
                break
        at += 4
    return out


def variants_in(data: bytes) -> list[str]:
    """The strings of Automation (BSTR, MS-OAUT 2.2.23) among the parameters:
    how many characters, how many bytes, how many characters again."""
    out: list[str] = []
    at = 0
    while at + 12 <= len(data):
        count, size, again = struct.unpack_from("<III", data, at)
        if 0 < count <= _LONGEST and count == again and size == 2 * count and at + 12 + size <= len(data):
            text = _decoded(data[at + 12 : at + 12 + size], 2)
            if _readable(text):
                out.append(text)
                at += 12 + size
                at += -at % 4
                continue
        at += 4
    return out


def sids_in(data: bytes) -> list[str]:
    """The security identifiers among the parameters, as S-1-5-21-..."""
    out: list[str] = []
    at = 0
    while (found := _SID.search(data, at)) is not None:
        count, end = found.group(1)[0], found.end() + 4 * found.group(1)[0]
        if end > len(data):
            break
        parts = struct.unpack_from(f"<{count}I", data, found.end())
        out.append("-".join(["S-1", str(data[found.end() - 1]), *map(str, parts)]))
        at = end
    return out
