"""Objects of WMI as they cross the wire (MS-WMIO), read as far as a report
needs them: their class, and the texts and numbers in their properties. A call
of a method carries its parameters as such an object. The answer to a query
holds one for each row, marshalled one by one or packed together with the
class sent only once (MS-WMI 2.2.14)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from typing import NamedTuple, Optional, Union

_SIGNATURE = b"\x78\x56\x34\x12"
_PACKET = b"\0\0\0\0WBEMDATA"
_ARRAY = 0x2000
_TEXTS = frozenset({8, 101, 102})  # string, date, reference: their place among the texts
_OBJECT, _TRUTH = 13, 11
_NUMBERS = {2: "h", 3: "i", 4: "f", 5: "d", 11: "h", 16: "b", 17: "B", 18: "H", 19: "I", 20: "q", 21: "Q", 103: "H"}
# Named by their number instead of a place.
_WORDS = ('"', "key", "", "read", "write", "volatile", "provider", "dynamic", "cimwin32", "DWORD", "CIMTYPE")
_MOST_PROPERTIES = 1024
_MOST_ITEMS = 4096  # of a list
Value = Union[str, int, float, bool, list, "WmiObject"]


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


def _named(heap: bytes, place: int) -> str:
    """The text that a reference names, by its place or as one of the words
    that both sides know."""
    if place & 0x80000000:
        number = place & 0x7FFFFFFF
        return _WORDS[number] if number < len(_WORDS) else ""
    return _text(heap, place)[0]


class _Property(NamedTuple):
    name: str
    form: int
    number: int
    place: int  # of its value


@dataclass
class ClassPart:
    """What an instance needs of its class to be read."""

    name: str
    parents: list[str]
    properties: list[_Property]
    value_size: int
    defaults: bytes  # the values of instances that have none of their own, and the texts of the class
    heap: bytes
    end: int = 0


def _class_part(data: bytes, start: int) -> ClassPart:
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
    defaults = data[read.at : read.at + value_size]
    read.at += value_size
    heap = read.heap()
    properties = []
    for text_at, about_at in places:
        kind, number, value_at = struct.unpack_from("<IHI", heap, about_at)
        properties.append(_Property(_named(heap, text_at), kind & 0x3FFF, number, value_at))
    return ClassPart("" if name_at == 0xFFFFFFFF else _named(heap, name_at), parents, properties, value_size, defaults, heap, end)


def _value(kind: int, table: bytes, at: int, heap: bytes, depth: int) -> Optional[Value]:
    if kind & _ARRAY:
        place, = struct.unpack_from("<I", table, at)
        count, = struct.unpack_from("<I", heap, place)
        kind &= ~_ARRAY
        form = "I" if kind in _TEXTS else _NUMBERS.get(kind)
        if form is None or count > _MOST_ITEMS:
            return None
        items = struct.unpack_from(f"<{count}{form}", heap, place + 4)
        return [_named(heap, item) for item in items] if kind in _TEXTS else [bool(item) for item in items] if kind == _TRUTH else list(items)
    if kind in _NUMBERS:
        value, = struct.unpack_from("<" + _NUMBERS[kind], table, at)
        return bool(value) if kind == _TRUTH else value
    place, = struct.unpack_from("<I", table, at)
    if kind in _TEXTS:
        return _named(heap, place)
    if kind == _OBJECT and depth < 4 and place + 4 < len(heap):
        size, = struct.unpack_from("<I", heap, place)
        return _object(heap[place + 4 : place + 4 + size], depth + 1)[0]
    return None


def _instance(read: _Bytes, kind: ClassPart, depth: int = 0) -> WmiObject:
    """What stands behind the class of an instance."""
    found = WmiObject(kind.name, list(kind.parents), {one.name: None for one in kind.properties})
    read.at += 5  # its length and flags
    name_at = read.take("<I")
    table = read.data[read.at : read.at + kind.value_size]
    read.at += kind.value_size
    read.block()
    if read.take("<B") == 2:  # what qualifies each property
        for _ in kind.properties:
            read.block()
    heap = read.heap()
    found.name = _named(heap, name_at) or found.name
    marks = (2 * len(kind.properties) + 7) // 8  # two bits for each property: it has no value, it has its class's
    for name, form, number, value_at in kind.properties:
        if 2 * number // 8 >= marks or len(table) < marks:
            continue
        says = table[2 * number // 8] >> 2 * number % 8 & 3
        if says & 1:
            continue
        try:
            found.values[name] = _value(form, *((kind.defaults, marks + value_at, kind.heap) if says else (table, marks + value_at, heap)), depth)
        except struct.error:
            continue
    return found


def _object(data: bytes, depth: int = 0, known: Optional[ClassPart] = None) -> tuple[Optional[WmiObject], Optional[ClassPart]]:
    """An object and its class; ``known``: the class, where the object comes
    without it."""
    server = namespace = ""
    try:
        read = _Bytes(data)
        flags = read.take("<B")
        if flags & 4:
            server, namespace = read.text(), read.text()
        if known is None:
            known = _class_part(data, read.at)
            read.at = known.end
            if flags & 1:  # a class: first the one it is made from with its methods, then itself
                read.block()
                known = _class_part(data, read.at)
        if flags & 1:
            found = WmiObject(known.name, known.parents, {one.name: None for one in known.properties}, True)
        else:
            found = _instance(read, known, depth)
    except struct.error:
        return (WmiObject("", server=server, namespace=namespace) if server else None), None
    found.server, found.namespace = server, namespace
    return found, known


def objects_in(data: bytes) -> list[WmiObject]:
    """The objects among the parameters of a call or of its answer."""
    found, at = [], 0
    while (at := data.find(_SIGNATURE, at)) >= 0 and at + 8 <= len(data):
        size, = struct.unpack_from("<I", data, at + 4)
        one, _class = _object(data[at + 8 : at + 8 + size])
        at += 8 + (size if one else 0)
        if one:
            found.append(one)
    return found


def packed_objects(data: bytes, classes: dict[bytes, ClassPart]) -> list[WmiObject]:
    """The objects of a packet that answers a query of Windows' own client.
    ``classes``, by their number, holds what the packets before it brought: a
    class comes with the first of its instances only."""
    at = data.find(_PACKET)
    if at < 0:
        return []
    found = []
    try:
        count, = struct.unpack_from("<I", data, at + 42)
        at += 46
        for _ in range(count):
            head, size, kind = struct.unpack_from("<IIB", data, at)
            body = data[at + head : at + head + size]
            at += head + size
            if len(body) < size:
                break  # the answer is cut here
            inner, = struct.unpack_from("<I", body)
            number = body[8:24]
            if kind == 3 and number not in classes:
                continue
            one, its_class = _object(body[inner:], known=classes[number] if kind == 3 else None)
            if one is not None:
                found.append(one)
            if kind == 2 and its_class is not None and len(classes) < _MOST_ITEMS:
                classes[number] = replace(its_class, end=0)
    except struct.error:
        pass
    return found
