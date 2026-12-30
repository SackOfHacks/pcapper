"""BACnet messages (ASHRAE 135): the link layer of BACnet/IP (BVLC) and the
network layer that every one begins with, the application's services, and the
objects, properties and values in them."""

from __future__ import annotations

import struct
from collections import OrderedDict
from typing import Any, Iterable, Iterator, NamedTuple, Optional

from .bacnet_names import ABORTS, CONFIRMED, ERRORS, LINK_FUNCTIONS, NETWORK_MESSAGES, OBJECT_TYPES, PROPERTIES, REJECTS, UNCONFIRMED, reason

PORT = 47808
MS_TP = 165  # the link type
ARCNET = {129: 4, 7: 2}
REQUEST, REPORT, DONE, RESULT, SEGMENT, ERROR, REJECT, ABORT = range(8)  # a REPORT is a request that nothing answers, or news
NOTICES = frozenset({1, 2, 31, 32})  # confirmed services in which a device reports something: the client acknowledges
_NEWS = frozenset({0, 1, 2, 3, 11, 12, 13})  # and the unconfirmed ones that come from a device
_PRESENT_VALUE = 85
_PROGRAM_CHANGES = ("ready", "load", "run", "halt", "restart", "unload")
_ENCODINGS = {0: "utf-8", 3: "utf-32-be", 4: "utf-16-be", 5: "latin-1"}


def opens(data: bytes) -> bool:
    """Whether a datagram holds a message. It holds one, whatever the length
    field says: there are devices that leave the field's own layer out of it."""
    return len(data) >= 4 and data[0] == 0x81 and data[1] in LINK_FUNCTIONS


def unit_without_ip(frame: bytes, linktype: int) -> Optional[tuple[str, str, bytes]]:
    """(sender, receiver, message) of a frame that carries BACnet without IP:
    on Ethernet behind the header of ISO 8802-2, on ARCNET, or on the serial bus
    MS/TP, whose stations have numbers. The message gets the link layer of BACnet/IP."""
    if linktype == MS_TP:  # 55 FF, kind, to, from, length, check
        if len(frame) < 11 or frame[:2] != b"\x55\xff" or frame[2] not in (5, 6):  # tokens and polls carry nothing
            return None
        unit, ends = frame[8 : 8 + int.from_bytes(frame[5:7], "big")], [f"MS/TP {number}" if number < 255 else "MS/TP all" for number in (frame[4], frame[3])]
        to_all = frame[3] == 255
    elif linktype in ARCNET:  # from, to, two more bytes under Linux, then the number of BACnet
        at = ARCNET[linktype]
        if frame[at : at + 4] != b"\xcd\x82\x82\x03":
            return None
        unit, ends, to_all = frame[at + 4 :], [f"ARCNET {number}" if number else "ARCNET all" for number in frame[:2]], not frame[1]
    elif linktype == 1:
        at = 12
        while frame[at : at + 2] in (b"\x81\x00", b"\x88\xa8"):
            at += 4
        size = int.from_bytes(frame[at : at + 2], "big")
        if frame[at + 2 : at + 10] == b"\xaa\xaa\x03\x00\x10\x90\x00\x01":  # a serial frame, as sniffers by Cimetrics pass it on
            return unit_without_ip(b"\x55\xff" + frame[at + 13 :], MS_TP)
        if frame[at + 2 : at + 5] != b"\x82\x82\x03" or not 3 < size <= 1500:
            return None
        unit, ends, to_all = frame[at + 5 : at + 2 + size], [frame[6:12].hex(":"), frame[:6].hex(":")], bool(frame[0] & 1)
    else:
        return None
    return ends[0], ends[1], bytes((0x81, 11 if to_all else 10)) + (len(unit) + 4).to_bytes(2, "big") + unit


def length_is_right(data: bytes) -> bool:
    return int.from_bytes(data[2:4], "big") == len(data)


class Message(NamedTuple):
    layer: str  # "link", "network" or "application"
    kind: int  # the link function, the network message, or REQUEST to ABORT
    service: int = -1
    number: int = -1  # which request an answer belongs to
    body: bytes = b""
    to: str = ""  # the device behind a router that it goes to: "net 5/12"
    sender: str = ""  # or comes from
    origin: str = ""  # who sent a broadcast that is passed on: "10.0.1.2:47808"
    part: int = -1  # of a message sent in segments
    more: bool = False
    from_device: bool = True  # of an abort or a segment's acknowledgement

    @property
    def name(self) -> str:
        if self.layer == "link":
            return LINK_FUNCTIONS[self.kind]
        if self.layer == "network":
            return NETWORK_MESSAGES.get(self.kind, f"Network message 0x{self.kind:02X}")
        return (UNCONFIRMED if self.kind == REPORT else CONFIRMED).get(self.service, f"Service {self.service}")

    @property
    def asks(self) -> bool:
        """Whether the client sent it."""
        if self.layer == "link":
            return self.kind not in (0, 3, 7)
        if self.layer == "network":
            return self.kind not in (1, 2, 3, 4, 5, 7, 0x13)
        if self.kind in (REQUEST, REPORT):
            return self.service not in (NOTICES if self.kind == REQUEST else _NEWS)
        if self.kind in (DONE, ERROR):
            return self.service in NOTICES
        return self.kind in (SEGMENT, ABORT) and not self.from_device


def _host(address: bytes) -> str:
    return ".".join(map(str, address[:4])) + f":{int.from_bytes(address[4:6], 'big')}"


def _routed(network: int, address: bytes) -> str:
    """The number of a network behind a router, and the address there: one
    byte on a serial bus, an IP address and port, or a MAC address."""
    if not address:
        return "all networks" if network == 0xFFFF else f"net {network}"
    if len(address) == 6 and address[4] == PORT >> 8:
        return f"net {network}/{_host(address).removesuffix(f':{PORT}')}"
    return f"net {network}/{address[0] if len(address) == 1 else address.hex(':')}"


def read(data: bytes) -> Optional[Message]:
    """The message in a datagram; None when what stands in it can't be read."""
    if not opens(data):
        return None
    function, origin, unit = data[1], "", data[4:]
    if function == 4:
        origin, unit = _host(data[4:10]), data[10:]
    elif function not in (9, 10, 11):
        return Message("link", function, body=unit) if length_is_right(data) else None
    if len(unit) < 3 or unit[0] != 1:
        return None
    control, at, ends = unit[1], 2, ["", ""]
    for end, bit in enumerate((0x20, 0x08)):
        if control & bit:
            if len(unit) < at + 3:
                return None
            behind = at + 3 + unit[at + 2]
            ends[end], at = _routed(int.from_bytes(unit[at:at + 2], "big"), unit[at + 3:behind]), behind
    at += control >> 5 & 1  # the hop count
    if len(unit) <= at:
        return None
    if control & 0x80:
        return Message("network", unit[at], -1, -1, unit[at + 1:], *ends, origin)
    return _application(unit[at:], *ends, origin)


def _application(unit: bytes, to: str, sender: str, origin: str) -> Optional[Message]:
    kind, segmented, more = unit[0] >> 4, bool(unit[0] & 8), bool(unit[0] & 4)
    if kind in (REQUEST, RESULT):
        first = 3 if kind == REQUEST else 2  # where the service stands, behind two more bytes when there are segments
        at = first + 2 * segmented
        if len(unit) <= at:
            return None
        return Message("application", kind, unit[at], unit[first - 1], unit[at + 1:], to, sender, origin,
                       unit[first] if segmented else -1, segmented and more)
    if len(unit) < (2 if kind == REPORT else 3) or kind > ABORT:
        return None
    if kind == REPORT:
        return Message("application", kind, unit[1], -1, unit[2:], to, sender, origin)
    if kind in (DONE, ERROR):
        return Message("application", kind, unit[2], unit[1], unit[3:], to, sender, origin)
    return Message("application", kind, -1, unit[1], unit[2:], to, sender, origin, from_device=kind == REJECT or bool(unit[0] & 1))


class Segments:
    """Joins the messages that are sent in segments."""

    def __init__(self) -> None:
        self._open: OrderedDict[Any, tuple[list[bytes], list[Any]]] = OrderedDict()

    def whole(self, key: Any, message: Message, origin: Any) -> Optional[tuple[Message, list[Any]]]:
        """The message once its last segment is there, with the origins of
        all; without what follows a segment that was not captured."""
        if message.part < 0:
            return message, [origin]
        key = (key, message.kind, message.number)
        if message.part == 0 and (key not in self._open or len(self._open[key][0]) % 256):  # else a long one goes on
            self._open.pop(key, None)
            if len(self._open) >= 1_000:
                self._open.popitem(last=False)
        parts, origins = self._open.setdefault(key, ([], []))
        if message.part == len(parts) % 256:
            parts.append(message.body)
            origins.append(origin)
        if message.more:
            return None
        del self._open[key]
        return message._replace(body=b"".join(parts), part=-1), origins or [origin]


# -- what stands in a service -------------------------------------------------


class Node(NamedTuple):
    """A value, or what stands between an opening and a closing tag."""

    tag: int  # the type of an application's value, else its place in the service
    context: bool
    value: bytes = b""
    inside: Optional[list["Node"]] = None


def nodes(data: bytes) -> list[Node]:
    """Ends where the data can't be read on."""
    top: list[Node] = []
    levels, at = [top], 0
    while at < len(data):
        first = data[at]
        tag, context, length = first >> 4, bool(first & 8), first & 7
        at += 1
        if tag == 15:
            tag = data[at] if at < len(data) else 15
            at += 1
        if context and length == 6:
            if len(levels) > 32:
                break
            inside: list[Node] = []
            levels[-1].append(Node(tag, True, b"", inside))
            levels.append(inside)
            continue
        if context and length == 7:
            if len(levels) == 1:
                break
            levels.pop()
            continue
        if tag == 1 and not context:  # a truth value stands in its tag
            levels[-1].append(Node(1, False, bytes((length,))))
            continue
        if length == 5:
            length = data[at] if at < len(data) else 0
            at += 1
            if length >= 254:
                wide = 2 if length == 254 else 4
                length = int.from_bytes(data[at:at + wide], "big")
                at += wide
        if at + length > len(data):
            break
        levels[-1].append(Node(tag, context, data[at:at + length]))
        at += length
    return top


def find(among: Iterable[Node], tag: int) -> Optional[Node]:
    return next((node for node in among if node.context and node.tag == tag), None)


_LONGEST_NUMBER = 8  # bytes; a sender can make them as long as the message


def whole(value: bytes, signed: bool = False) -> int:
    return int.from_bytes(value[:_LONGEST_NUMBER], "big", signed=signed)


def number(among: Iterable[Node], tag: int) -> Optional[int]:
    node = find(among, tag)
    return None if node is None or node.inside is not None or not 0 < len(node.value) <= _LONGEST_NUMBER else whole(node.value)


def text(value: bytes) -> str:
    """A character string: its character set, then its characters."""
    skip = 3 if value[:1] == b"\x01" else 1  # a code page follows
    return value[skip:].decode(_ENCODINGS.get(value[0], "latin-1") if value else "latin-1", "replace").strip("\0 ")


def object_id(value: bytes) -> tuple[int, int]:
    whole = int.from_bytes(value[:4], "big")
    return whole >> 22, whole & 0x3FFFFF


def object_text(kind: int, instance: int) -> str:
    """ "analog-output 3"."""
    return f"{OBJECT_TYPES.get(kind, f'object type {kind} number')} {instance}"


class Item(NamedTuple):
    """A property of an object, with what is read from it or written to it."""

    kind: int  # of the object
    instance: int
    prop: int = _PRESENT_VALUE
    index: Optional[int] = None  # of an array's element
    values: Optional[list[Node]] = None
    priority: Optional[int] = None
    error: str = ""

    @property
    def object_name(self) -> str:
        return object_text(self.kind, self.instance)

    @property
    def property_name(self) -> str:
        return PROPERTIES.get(self.prop, f"property {self.prop}")

    @property
    def place(self) -> str:
        """An object alone stands for its present value."""
        if self.prop == _PRESENT_VALUE and self.index is None:
            return self.object_name
        return f"{self.object_name} {self.property_name}" + (f"[{self.index}]" if self.index is not None else "")

    @property
    def level(self) -> Optional[float]:
        """The number that the present value is."""
        if self.prop != _PRESENT_VALUE or self.index is not None or not self.values or len(self.values) != 1:
            return None
        return _figure(self.values[0])

    @property
    def value(self) -> str:
        """In words; "" when there is none, or none that can be told."""
        said = [value_text(node, self) for node in (self.values or ())[:5]]
        shown = [one for one in said if one][:4]
        return " ".join(shown) + (" …" if shown and (len(shown) < len(said) or len(self.values or ()) > 5) else "")

    @property
    def change(self) -> str:
        """What a write does: "analog-output 3: 72.5 (priority 8)"."""
        value = " ".join(part for part in (self.value, f"(priority {self.priority})" if self.priority else "") if part)
        return self.place + (f": {value}" if value else "")


def _figure(node: Node) -> Optional[float]:
    if node.context or node.inside is not None:
        return None
    if node.tag in (4, 5) and len(node.value) == (4 if node.tag == 4 else 8):
        return float(struct.unpack(">f" if node.tag == 4 else ">d", node.value)[0])
    return whole(node.value, node.tag == 3) if node.tag in (1, 2, 3, 9) and len(node.value) <= _LONGEST_NUMBER else None


def value_text(node: Node, item: Optional[Item] = None) -> str:
    if node.context or node.inside is not None:
        return ""  # what it means depends on the property
    raw, tag = node.value, node.tag
    if tag == 0:  # gives a commanded value back to the next lower priority
        return "released" if item is None or item.prop == _PRESENT_VALUE else "null"
    if tag == 1:
        return "true" if raw != b"\0" else "false"
    if tag == 7:
        said = text(raw)
        return f'"{said[:60]}{"…" if len(said) > 60 else ""}"'
    if tag == 8:
        bits = "".join(f"{byte:08b}" for byte in raw[1:])
        return bits[:len(bits) - raw[0]] if raw and raw[0] < 8 else bits
    if tag == 10 and len(raw) == 4:
        year, month, day = str(1900 + raw[0]) if raw[0] != 255 else "*", raw[1], raw[2]
        return f"{year}-" + "-".join("*" if part == 255 else f"{part:02d}" for part in (month, day))
    if tag == 11 and len(raw) == 4:
        return ":".join("*" if part == 255 else f"{part:02d}" for part in raw[:3])
    if tag == 12 and len(raw) == 4:
        return object_text(*object_id(raw))
    figure = _figure(node)
    if figure is None:
        return "0x" + raw[:8].hex().upper() + ("…" if len(raw) > 8 else "")
    if tag == 9 and item is not None:
        if item.prop == _PRESENT_VALUE and item.kind in (3, 4, 5) and figure < 2:
            return ("inactive", "active")[int(figure)]
        if item.prop == 90 and figure < len(_PROGRAM_CHANGES):
            return _PROGRAM_CHANGES[int(figure)]
    return f"{figure:g}" if tag in (4, 5) else str(int(figure))


def _reason(said: list[Node]) -> str:
    """A class of errors and the error in it."""
    codes = [whole(node.value) for node in said if node.tag == 9 and not node.context]
    return reason(ERRORS, codes[1], "error") if len(codes) > 1 else "no reason given"


def refusal(message: Message) -> tuple[str, Optional[Item]]:
    """Why a request was refused, "" when it was not, and which of several
    writes was the first that failed."""
    if message.kind in (REJECT, ABORT):
        code = message.body[0] if message.body else 0
        return reason(REJECTS, code, "reject reason") if message.kind == REJECT else reason(ABORTS, code, "abort reason"), None
    if message.kind != ERROR:
        return "", None
    said = nodes(message.body)
    if not said or said[0].inside is None:
        return _reason(said), None
    return _reason(said[0].inside), next(_properties(said[1].inside or [], 0, 1), None) if len(said) > 1 else None


def _property(kind: int, instance: int, said: list[Node], tags: tuple[int, int, int, int]) -> Optional[Item]:
    """``tags`` are those of the property, its index, the value and the priority."""
    which = number(said, tags[0])
    value = find(said, tags[2])
    return None if which is None else Item(
        kind, instance, which, number(said, tags[1]), value.inside if value is not None else None, number(said, tags[3]))


def _properties(said: list[Node], one: int, prop: int) -> Iterator[Item]:
    """An object and one property: what most services begin with."""
    which = find(said, one)
    if which is not None and len(which.value) == 4:
        item = _property(*object_id(which.value), said, (prop, prop + 1, prop + 2, prop + 3))
        if item is not None:
            yield item


def _lists(said: list[Node], tags: tuple[int, int, int, int], error_tag: int = -1) -> Iterator[Item]:
    """Objects, each with a list of properties in which the tag of the
    property begins the next one."""
    kind, instance = -1, 0
    for node in said:
        if node.inside is None:
            if node.tag == 0 and node.context and len(node.value) == 4:
                kind, instance = object_id(node.value)
            continue
        if kind < 0:
            continue
        starts = [at for at, part in enumerate(node.inside) if part.context and part.tag == tags[0] and part.inside is None]
        for start, end in zip(starts, starts[1:] + [len(node.inside)]):
            part = node.inside[start:end]
            item, wrong = _property(kind, instance, part, tags), find(part, error_tag)
            if item is not None:
                yield item._replace(error=_reason(wrong.inside or [])) if wrong is not None else item


def items(message: Message, said: list[Node]) -> list[Item]:
    """The properties that a service asks for, writes or brings; ``said`` is
    what :func:`nodes` finds in its body."""
    service, kind = message.service, message.kind
    if kind == RESULT:
        return list(_lists(said, (2, 3, 4, -1), 5) if service == 14 else _properties(said, 0, 1) if service == 12 else ())
    if (kind, service) in ((REPORT, 2), (REQUEST, 1)):  # new values of an object
        which, values = find(said, 2), find(said, 4)
        if which is None or values is None:
            return []
        return list(_lists([which._replace(tag=0), values], (0, 1, 2, -1)))
    if (kind, service) in ((REPORT, 11), (REQUEST, 31)):  # and of several
        several = find(said, 4)
        return list(_lists(several.inside or [], (0, 1, 2, -1))) if several is not None else []
    if kind != REQUEST:
        return []
    if service in (14, 16):
        return list(_lists(said, (0, 1, 2, 3)))
    if service == 26:  # what stands behind the property is the range
        said = [node for node in said if node.tag < 2]
    return list(_properties(said, 0, 1)) if service in (8, 9, 12, 15, 26) else []


class FilePart(NamedTuple):
    """What AtomicReadFile and AtomicWriteFile say of a piece of a file."""

    file: int  # the number of the file object; -1 in an answer, which does not say
    records: bool  # counted in records, not in bytes
    start: int  # -1: behind the last one
    data: list[bytes]
    ends: bool = False  # with the end of the file


def file_part(message: Message) -> Optional[FilePart]:
    said = nodes(message.body)
    where = next((node for node in said if node.context and node.tag in (0, 1)), None)
    if message.service not in (6, 7) or message.kind not in (REQUEST, RESULT) or where is None:
        return None
    file, ends = -1, message.kind == RESULT and message.service == 6 and said[0].tag == 1 and said[0].value != b"\0"
    if message.kind == REQUEST:
        kind, file = object_id(said[0].value) if said[0].tag == 12 and len(said[0].value) == 4 else (-1, -1)
        if kind != 10:
            return None
    first, *rest = where.inside or [where]  # a device says only where it began to write
    if not first.value:
        return None
    start = whole(first.value, first.context or first.tag == 3)
    return FilePart(file, where.tag == 1, start, [node.value for node in rest if node.tag == 6 and not node.context], ends)
