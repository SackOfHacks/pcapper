"""Objects of WMI as they cross the wire (MS-WMIO), read as far as a report
needs them: their class, and the texts and numbers in their properties. A call
of a method carries its parameters as such an object."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional, Union

_SIGNATURE = b"\x78\x56\x34\x12"
_ARRAY = 0x2000
_TEXTS = frozenset({8, 101, 102})  # string, date, reference: their place among the texts
_OBJECT = 13
_NUMBERS = {2: "<h", 3: "<i", 4: "<f", 5: "<d", 11: "<h", 16: "<b", 17: "<B", 18: "<H", 19: "<I", 20: "<q", 21: "<Q", 103: "<H"}
_MOST_PROPERTIES = 1024
Value = Union[str, int, float, "WmiObject"]


@dataclass
class WmiObject:
    """An instance with the values of its properties, or a class with their
    names."""

    name: str
    parents: list[str] = field(default_factory=list)  # the classes it comes from, the nearest one first
    values: dict[str, Optional[Value]] = field(default_factory=dict)  # by property; None: it has none, or one that is not read
    is_class: bool = False
    server: str = ""  # the computer it came from, and the namespace
    namespace: str = ""


class _Bytes:
    """Reading past the end raises struct.error."""

    def __init__(self, data: bytes, at: int = 0) -> None:
        self.data, self.at = data, at

    def take(self, form: str) -> int:
        value, = struct.unpack_from(form, self.data, self.at)
        self.at += struct.calcsize(form)
        return value

    def block(self) -> bytes:
        """What stands behind its own length, which counts itself."""
        size = self.take("<I")
        self.at += max(size - 4, 0)
        return self.data[self.at - max(size - 4, 0) : self.at]

    def heap(self) -> bytes:
        size = self.take("<I") & 0x7FFFFFFF
        self.at += size
        if self.at > len(self.data):
            raise struct.error("the texts are cut")
        return self.data[self.at - size : self.at]

    def text(self) -> str:
        text, self.at = _text(self.data, self.at)
        return text


def _text(data: bytes, at: int) -> tuple[str, int]:
    """A text with the octet before it that says how it is written, and the
    place behind it."""
    if at >= len(data) or at < 0:
        return "", len(data)
    if data[at] == 0:
        end = data.find(b"\0", at + 1)
        end = len(data) if end < 0 else end
        return data[at + 1 : end].decode("latin-1"), end + 1
    end = at + 1
    while end + 1 < len(data) and data[end : end + 2] != b"\0\0":
        end += 2
    return data[at + 1 : end].decode("utf-16le", errors="replace"), end + 2


@dataclass
class _Class:
    name: str
    parents: list[str]
    properties: list[tuple[str, int, int, int]]  # name, type, number, place of its value
    value_size: int
    end: int


def _class_part(data: bytes, start: int) -> _Class:
    read = _Bytes(data, start)
    end = start + read.take("<I")
    read.at += 1
    name_at, value_size = read.take("<I"), read.take("<I")
    line = _Bytes(read.block())
    parents: list[str] = []
    while line.at < len(line.data):
        parents.append(line.text())
        line.at += 4  # its length once more
    read.block()  # what qualifies the class
    count = read.take("<I")
    if count > _MOST_PROPERTIES:
        raise struct.error("no class")
    places = [(read.take("<I"), read.take("<I")) for _ in range(count)]
    read.at += value_size  # the values that instances have if they have none of their own
    heap = read.heap()
    properties = []
    for text_at, about_at in places:
        kind, number, value_at = struct.unpack_from("<IHI", heap, about_at)
        properties.append((_text(heap, text_at)[0] if text_at < len(heap) else "", kind & 0x3FFF, number, value_at))
    return _Class("" if name_at >= len(heap) else _text(heap, name_at)[0], parents, properties, value_size, end)


def _value(kind: int, table: bytes, at: int, heap: bytes, depth: int) -> Optional[Value]:
    if kind & _ARRAY:
        return None
    if kind in _NUMBERS:
        value, = struct.unpack_from(_NUMBERS[kind], table, at)
        return value
    place, = struct.unpack_from("<I", table, at)
    if kind in _TEXTS:
        return _text(heap, place)[0]
    if kind == _OBJECT and depth < 4 and place + 4 < len(heap):
        size, = struct.unpack_from("<I", heap, place)
        return _object(heap[place + 4 : place + 4 + size], depth + 1)
    return None


def _object(data: bytes, depth: int = 0) -> Optional[WmiObject]:
    server = namespace = ""
    try:
        read = _Bytes(data)
        flags = read.take("<B")
        if flags & 4:
            server, namespace = read.text(), read.text()
        kind = _class_part(data, read.at)
        found = WmiObject(kind.name, kind.parents, {name: None for name, *_about in kind.properties}, bool(flags & 1), server, namespace)
        if found.is_class:
            return found
        read.at = kind.end + 5
        name_at = read.take("<I")
        table = data[read.at : read.at + kind.value_size]
        read.at += kind.value_size
        read.block()
        if read.take("<B") == 2:  # what qualifies each property
            for _ in kind.properties:
                read.block()
        heap = read.heap()
    except struct.error:
        return WmiObject("", server=server, namespace=namespace) if server else None
    found.name = _text(heap, name_at)[0] or found.name
    marks = (2 * len(kind.properties) + 7) // 8  # two bits for each property: it has no value, it has its class's
    for name, form, number, value_at in kind.properties:
        if 2 * number // 8 < len(table) and not table[2 * number // 8] >> 2 * number % 8 & 1:
            try:
                found.values[name] = _value(form, table, marks + value_at, heap, depth)
            except struct.error:
                continue
    return found


def objects_in(data: bytes) -> list[WmiObject]:
    """The objects among the parameters of a call or of its answer."""
    found, at = [], 0
    while (at := data.find(_SIGNATURE, at)) >= 0 and at + 8 <= len(data):
        size, = struct.unpack_from("<I", data, at + 4)
        one = _object(data[at + 8 : at + 8 + size])
        at += 8 + (size if one else 0)
        if one:
            found.append(one)
    return found
