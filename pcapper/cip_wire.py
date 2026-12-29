"""EtherNet/IP messages as they cross the wire, and the CIP requests in them.

A segment can hold several encapsulation messages and a message can span
several segments, so each direction is read in order. :class:`CipReader` hands
over every CIP request together with its answer: a reply names neither the
object nor the tag it is about, only its request does. Requests in a Multiple
Service Packet come one by one, and one that an Unconnected_Send carries to
another module comes as the request it is, with the way there.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Iterator, Optional

from .tcp_order import Directions, InOrder

HEADER = 24
COMMANDS = {
    0x0000: "NOP", 0x0001: "ListTargets", 0x0004: "ListServices", 0x0063: "ListIdentity", 0x0064: "ListInterfaces",
    0x0065: "RegisterSession", 0x0066: "UnregisterSession", 0x006F: "SendRRData", 0x0070: "SendUnitData",
    0x0072: "IndicateStatus", 0x0073: "Cancel", 0x00C8: "StartDTLS",
}
STATUSES = {
    0x00: "Success", 0x01: "Invalid or unsupported command", 0x02: "Insufficient memory", 0x03: "Incorrect data",
    0x64: "Invalid session handle", 0x65: "Invalid length", 0x69: "Unsupported protocol revision",
    0x6A: "Service not allowed on this port",
}
_CARRIERS = frozenset({0x006F, 0x0070})
_CONNECTED, _UNCONNECTED = 0x00B1, 0x00B2  # items with a message
_CONNECTION, _SEQUENCED = 0x00A1, 0x8002  # items with the number of a connection
MULTIPLE = 0x0A
_SEND_ON = 0x52  # the Connection Manager's Unconnected_Send


def is_message(data: bytes) -> bool:
    """Whether the bytes start with an encapsulation header."""
    return (len(data) >= HEADER and int.from_bytes(data[:2], "little") in COMMANDS
            and int.from_bytes(data[8:12], "little") in STATUSES and data[20:24] == b"\x00\x00\x00\x00")


def proves(data: bytes) -> bool:
    """Whether a payload is EtherNet/IP on any port: exactly one message that
    opens a session, or that carries CIP in one."""
    if len(data) < HEADER + 4 or data[1] or data[0] not in (0x65, 0x6F, 0x70) or not is_message(data):
        return False
    body = data[HEADER:]
    if int.from_bytes(data[2:4], "little") != len(body):
        return False
    if data[0] == 0x65:
        return body == b"\x01\x00\x00\x00"
    return data[4:8] != b"\x00\x00\x00\x00" and body[:4] == b"\x00\x00\x00\x00" and any(
        kind in (_CONNECTED, _UNCONNECTED) for kind, _data in items(body[6:]))


Ends = tuple[str, int, str, int]  # the sender with its port and the receiver with its port


class Encapsulated:
    """One encapsulation message; ``cut`` when its end was not captured."""

    __slots__ = ("command", "session", "status", "context", "body", "cut", "origin", "ends")

    def __init__(self, data: bytes, origin: Any, ends: Ends) -> None:
        size = int.from_bytes(data[2:4], "little")
        self.command = int.from_bytes(data[:2], "little")
        self.session = int.from_bytes(data[4:8], "little")
        self.status = int.from_bytes(data[8:12], "little")
        self.context = data[12:20]
        self.body = data[HEADER:HEADER + size]
        self.cut = len(data) - HEADER < size
        self.origin = origin
        self.ends = ends

    @property
    def name(self) -> str:
        return COMMANDS.get(self.command, f"Command 0x{self.command:04x}")


class _Messages(InOrder):
    """One direction of a connection cut into encapsulation messages."""

    def __init__(self) -> None:
        super().__init__()
        self.buffer = bytearray()
        self.origin: Any = None
        self.adrift = False  # the buffer's place in a message is not known

    def take(self, data: bytes, origin: Any) -> list:
        if self.adrift and not is_message(data):
            return []
        self.adrift = False
        out = []
        if not self.buffer:
            self.origin = origin
        self.buffer += data
        while len(self.buffer) >= HEADER:
            if not is_message(self.buffer):
                self.buffer.clear()
                self.adrift = True
                break
            size = HEADER + int.from_bytes(self.buffer[2:4], "little")
            if len(self.buffer) < size:
                break
            out.append(Encapsulated(bytes(self.buffer[:size]), self.origin, self.key))
            del self.buffer[:size]
            self.origin = origin
        return out

    def skip(self, missing: int, origin: Any) -> list:
        out = self.flush()
        self.adrift = True
        return out

    def flush(self) -> list:
        out = [Encapsulated(bytes(self.buffer), self.origin, self.key)] if is_message(self.buffer) else []
        self.buffer.clear()
        return out


def items(data: bytes) -> list[tuple[int, bytes]]:
    """The items of a Common Packet Format list: type and content."""
    out = []
    at = 2
    for _ in range(min(int.from_bytes(data[:2], "little"), 16)):
        if at + 4 > len(data):
            break
        size = int.from_bytes(data[at + 2:at + 4], "little")
        out.append((int.from_bytes(data[at:at + 2], "little"), data[at + 4:at + 4 + size]))
        at += 4 + size
    return out


def io_data(data: bytes) -> Optional[tuple[int, int, bytes]]:
    """The connection, sequence number and data of an I/O packet (UDP port
    2222), which has a packet list but no encapsulation header."""
    if len(data) < 18 or data[:2] != b"\x02\x00" or int.from_bytes(data[2:4], "little") != _SEQUENCED or data[4:6] != b"\x08\x00":
        return None
    size = int.from_bytes(data[16:18], "little")
    if int.from_bytes(data[14:16], "little") != _CONNECTED or len(data) < 18 + size:
        return None
    return int.from_bytes(data[6:10], "little"), int.from_bytes(data[10:14], "little"), data[18:18 + size]


class Path:
    """The object, tag or connection point that a request is addressed to."""

    __slots__ = ("cls", "instance", "attribute", "member", "points", "tag", "indexes", "route")

    def __init__(self, data: bytes) -> None:
        self.cls: Optional[int] = None
        self.instance: Optional[int] = None
        self.attribute: Optional[int] = None
        self.member: Optional[int] = None
        self.points: list[int] = []  # connection points: the assemblies of an I/O connection
        self.tag = ""  # "Program:Main.Speed", without the element
        self.indexes: list[int] = []
        self.route = ""  # the way through chassis and networks: "slot 3"
        at = 0
        while at < len(data):
            kind = data[at]
            if kind & 0xE0 == 0x20 and kind & 3 != 3:  # logical segment, padded
                size = 1 << (kind & 3)
                start = at + (1 if size == 1 else 2)
                if start + size > len(data):
                    break
                self._logical(kind >> 2 & 7, int.from_bytes(data[start:start + size], "little"), data[start:])
                at = start + size + (9 if kind == 0x34 else 0)
            elif kind == 0x91 and at + 1 < len(data):  # a tag's name
                size = data[at + 1]
                name = data[at + 2:at + 2 + size].decode("ascii", "replace")
                self.tag += ("." if self.tag else "") + name
                at += 2 + size + size % 2
            elif kind & 0xE0 == 0x00 and at + 1 < len(data):  # port segment: out by this port, to that link
                size = data[at + 1] if kind & 0x10 else 1
                port, start = kind & 0x0F, at + (2 if kind & 0x10 else 1)
                if port == 0x0F:  # the port's number follows
                    port, start = int.from_bytes(data[start:start + 2], "little"), start + 2
                far = data[start:start + size]
                link = str(far[0] if far else 0) if size == 1 else far.rstrip(b"\x00").decode("ascii", "replace")
                self.route += (", " if self.route else "") + (f"slot {link}" if port == 1 else f"port {port} to {link}")
                at = start + size + (start + size) % 2
            else:
                break

    def _logical(self, kind: int, value: int, rest: bytes) -> None:
        if kind == 0:
            self.cls, self.instance, self.attribute = value, None, None
        elif kind == 1:
            self.instance = value
        elif kind == 2:
            self.member = value
            self.indexes.append(value)
        elif kind == 3:
            self.points.append(value)
        elif kind == 4:
            self.attribute = value


class Exchange:
    """One CIP request and its answer. ``status`` is None when no answer was
    captured, ``request`` False when the answer's request was not."""

    __slots__ = ("client", "client_port", "server", "server_port", "connection", "bundled", "service", "path", "data",
                 "route", "request", "origin", "status", "extended", "answer", "answer_origin")

    def __init__(self, ends: tuple[str, int, str, int], connection: Optional[int], service: int, path: Path, data: bytes,
                 route: Optional[str], origin: Any, bundled: bool = False) -> None:
        self.client, self.client_port, self.server, self.server_port = ends
        self.connection, self.bundled = connection, bundled  # None for a message outside a connection
        self.service, self.path, self.data, self.origin = service, path, data, origin
        self.route = route  # where an Unconnected_Send takes it, None without one
        self.request = True
        self.status: Optional[int] = None
        self.extended = 0
        self.answer = b""
        self.answer_origin: Any = None

    def answered(self, status: int, extended: int, answer: bytes, origin: Any) -> "Exchange":
        self.status, self.extended, self.answer, self.answer_origin = status, extended, answer, origin
        return self


_NOWHERE = Path(b"")


def _request(data: bytes) -> Optional[tuple[int, Path, bytes, Optional[str]]]:
    """Service, path and data of a request, and the route in the envelope
    (Unconnected_Send) that sends it on to another module."""
    route = None
    for _ in range(4):
        if len(data) < 2 or data[0] & 0x80 or 2 + 2 * data[1] > len(data):
            return None
        end = 2 + 2 * data[1]
        path, rest = Path(data[2:end]), data[end:]
        size = int.from_bytes(rest[2:4], "little")
        if data[0] != _SEND_ON or path.cls != 0x06 or not 2 <= size <= len(rest) - 4:
            return data[0], path, rest, route
        data, way = rest[4:4 + size], rest[4 + size + size % 2:]
        route = ", ".join(part for part in (route, Path(way[2:2 + 2 * way[0]]).route if way else "") if part)
    return None


def _bundle(data: bytes) -> list[bytes]:
    """The messages in a Multiple Service Packet, or in its answer."""
    count = int.from_bytes(data[:2], "little")
    if not 0 < count <= 512 or len(data) < 2 + 2 * count:
        return []
    starts = [int.from_bytes(data[2 + 2 * n:4 + 2 * n], "little") for n in range(count)]
    return [data[start:end] for start, end in zip(starts, starts[1:] + [len(data)])]


def _reply(data: bytes) -> Optional[tuple[int, int, int, bytes]]:
    """Service, status, extended status and data of a reply."""
    if len(data) < 4 or not data[0] & 0x80:
        return None
    end = 4 + 2 * data[3]
    return data[0] & 0x7F, data[2], int.from_bytes(data[4:min(end, 8)], "little"), data[end:]


class CipReader:
    """Feed the packets of a capture in order; each call returns the
    encapsulation messages that it brings to light, ``exchanges`` the CIP
    requests that were settled since it was last asked."""

    def __init__(self, most: int = 4096) -> None:
        self._streams = Directions(_Messages)
        self._waiting: OrderedDict[tuple, list[tuple[Exchange, list[Exchange]]]] = OrderedDict()
        self._most = most
        self._settled: list[Exchange] = []

    def feed(self, ends: Ends, seq: Optional[int], payload: bytes, lost: int, origin: Any) -> list[Encapsulated]:
        """``seq`` is None for a datagram."""
        if seq is not None:
            return self._read(self._streams.feed(ends, seq, payload, lost, origin))
        return self._read([Encapsulated(payload, origin, ends)] if is_message(payload) else [])

    def opened(self, ends: Ends, seq: int) -> list[Encapsulated]:
        """A SYN: another connection on these ports, unless it was only sent
        or captured twice."""
        return self._read(self._streams.restart(ends)) if self._streams.opens(ends, seq) else []

    @property
    def waiting(self) -> bool:
        """Whether a segment is held back for one that has not come."""
        return bool(self._streams.waiting)

    def acknowledged(self, ends: Ends, ack: int) -> list[Encapsulated]:
        """The sender of a packet has all that the other side sent before ``ack``."""
        return self._read(self._streams.acknowledged((ends[2], ends[3], ends[0], ends[1]), ack))

    def rest(self) -> list[Encapsulated]:
        """What waited for a missing segment until the end of the capture."""
        return self._read(sorted(self._streams.finish(), key=lambda message: message.origin[0]))

    def _read(self, found: list[Encapsulated]) -> list[Encapsulated]:
        for message in found:
            if message.command in _CARRIERS:
                self._carried(message.ends, message)
        return found

    def exchanges(self) -> list[Exchange]:
        out, self._settled = self._settled, []
        return out

    def finish(self) -> list[Exchange]:
        """The requests that no answer was captured for."""
        for queue in self._waiting.values():
            for exchange, parts in queue:
                self._settled += parts or [exchange]
        self._waiting.clear()
        return self.exchanges()

    def _carried(self, ends: tuple[str, int, str, int], message: Encapsulated) -> None:
        connection = None
        for kind, data in items(message.body[6:]):
            if kind == _CONNECTION:
                connection = int.from_bytes(data[:4], "little")
                continue
            if kind == _CONNECTED:
                key, data = data[:2], data[2:]
            elif kind == _UNCONNECTED:
                key, connection = message.context, None
            else:
                continue
            if not data:
                continue
            if data[0] & 0x80:
                self._answer((ends[2], ends[3], ends[0], ends[1]), connection, key, data, message.origin)
            else:
                self._ask(ends, connection, key, data, message.origin)

    def _ask(self, ends: tuple[str, int, str, int], connection: Optional[int], key: bytes, data: bytes, origin: Any) -> None:
        asked = _request(data)
        if asked is None:
            return
        service, path, rest, route = asked
        exchange = Exchange(ends, connection, service, path, rest, route, origin)
        parts = []
        if service == MULTIPLE:
            for part in _bundle(rest):
                inner = _request(part)
                if inner is not None:
                    parts.append(Exchange(ends, connection, *inner[:3], route or inner[3], origin, bundled=True))
        queue = self._waiting.setdefault((ends, connection is not None, key), [])
        if queue and queue[-1][0].service == service and queue[-1][0].data == rest and queue[-1][0].origin == origin:
            return
        queue.append((exchange, parts))
        if len(self._waiting) > self._most:
            for late, its_parts in self._waiting.popitem(last=False)[1]:
                self._settled += its_parts or [late]

    def _answer(self, ends: tuple[str, int, str, int], connection: Optional[int], key: bytes, data: bytes, origin: Any) -> None:
        said = _reply(data)
        if said is None:
            return
        service, status, extended, rest = said
        place = (ends, connection is not None, key)
        queue = self._waiting.get(place)
        # A request that could not be sent on is answered by the envelope.
        found = next((n for n, (one, _parts) in enumerate(queue or [])
                      if one.service == service or service == _SEND_ON and one.route is not None), None)
        if queue is None or found is None:
            lone = Exchange(ends, connection, service, _NOWHERE, b"", None, origin)
            lone.request = False
            self._settled.append(lone.answered(status, extended, rest, origin))
            return
        for late, its_parts in queue[:found]:
            self._settled += its_parts or [late]
        exchange, parts = queue[found]
        del queue[:found + 1]
        if not queue:
            del self._waiting[place]
        exchange.answered(status, extended, rest, origin)
        if not parts:
            self._settled.append(exchange)
            return
        answers = _bundle(rest) if status in (0, 0x1E) else []
        for number, part in enumerate(parts):
            told = _reply(answers[number]) if number < len(answers) else None
            if told is not None:
                part.answered(*told[1:], origin)
            elif status not in (0, 0x1E):
                part.answered(status, extended, b"", origin)
        self._settled += parts


def requests_in(payload: bytes) -> list[Exchange]:
    """The requests in a payload that starts with an encapsulation message,
    for a reader that keeps no track of the connection."""
    reader = CipReader()
    while is_message(payload):
        size = HEADER + int.from_bytes(payload[2:4], "little")
        reader.feed(("", 0, "", 0), None, payload[:size], 0, None)
        payload = payload[size:]
    return [exchange for exchange in reader.finish() if exchange.request]


def symbols(answer: bytes) -> Iterator[tuple[int, str]]:
    """Instance and name of the tags in the answer to a Get Instance Attribute
    List that asked for names (attribute 1) and types (attribute 2)."""
    at = 0
    while at + 6 <= len(answer):
        size = int.from_bytes(answer[at + 4:at + 6], "little")
        name = answer[at + 6:at + 6 + size]
        if not size or len(name) < size or not name.isascii() or not name.decode("ascii").isprintable():
            return
        yield int.from_bytes(answer[at:at + 4], "little"), name.decode("ascii")
        at += 6 + size + 2
