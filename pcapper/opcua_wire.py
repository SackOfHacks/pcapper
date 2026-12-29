"""OPC UA over TCP (opc.tcp) as the wire carries it: messages, the chunks they
are sent in, and what the services in them say (OPC 10000-6, UA Binary)."""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator, NamedTuple, Optional, TypeVar

from .opcua_names import ANSWERS, ATTRIBUTES, NODES, REQUESTS, status_text
from .utils import text_of

PORT = 4840
_KINDS = (b"HEL", b"ACK", b"ERR", b"RHE", b"OPN", b"CLO", b"MSG")
LONGEST = 16 * 1024 * 1024  # of a message that is put together
_MANY = 100_000  # items of one array
_SHOWN = 4  # ... that are written out
VALUE = 13  # the attribute that holds a node's value
SHA1_POLICIES = frozenset({"Basic128Rsa15", "Basic256"})
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_FAULT = 397
_BUILD, _SERVER_STATUS, _DATA_CHANGES = 340, 864, 811  # structures by the number of their encoding
_NUMBERS = {2: (1, True), 3: (1, False), 4: (2, True), 5: (2, False), 6: (4, True), 7: (4, False), 8: (8, True), 9: (8, False)}  # by variant type
_T = TypeVar("_T")


class Broken(ValueError):
    """The bytes end before a value does, or hold none of its kind."""


class Value(NamedTuple):
    text: str
    number: Optional[float] = None


class Reader:
    """Takes one value after another from the bytes of a message."""

    __slots__ = ("data", "at")

    def __init__(self, data: bytes, at: int = 0) -> None:
        self.data, self.at = data, at

    def take(self, size: int) -> bytes:
        end = self.at + size
        if size < 0 or end > len(self.data):
            raise Broken
        part = self.data[self.at:end]
        self.at = end
        return part

    def number(self, size: int = 4, signed: bool = False) -> int:
        return int.from_bytes(self.take(size), "little", signed=signed)

    def real(self, size: int = 8) -> float:
        return float(struct.unpack("<d" if size == 8 else "<f", self.take(size))[0])

    def octets(self) -> bytes:
        size = self.number(signed=True)
        return self.take(size) if size > 0 else b""

    def string(self) -> str:
        return text_of(self.octets())

    def many(self, read: Callable[["Reader"], _T]) -> Iterator[_T]:
        """The elements of an array."""
        count = self.number(signed=True)
        if count > _MANY:
            raise Broken
        for _index in range(count):
            yield read(self)

    def all(self, read: Callable[["Reader"], _T]) -> list[_T]:
        return list(self.many(read))

    def _node(self) -> tuple[int, str]:
        """The number of a node that the standard defines (else 0), and any
        node in the standard's notation."""
        mask = self.number(1)
        kind = mask & 0x3F
        if kind > 5:
            raise Broken
        space = self.number(1) if kind == 1 else self.number(2) if kind > 1 else 0
        number = self.number((1, 2, 4)[kind]) if kind < 3 else 0
        what = (f"i={number}" if kind < 3 else f"s={self.string()}" if kind == 3 else f"g={self.guid()}" if kind == 4 else f"b={self.octets().hex()}")
        where = self.string() if mask & 0x80 else ""
        if mask & 0x40:  # on another server
            self.number()
        if where or space:
            return 0, (f"nsu={where};" if where else f"ns={space};") + what
        return number, what

    def node(self) -> str:
        """ "ns=2;s=Pump.Speed", or the name that the standard gives a node."""
        number, text = self._node()
        return NODES.get(number, text)

    def guid(self) -> str:
        first, second, third = self.number(), self.number(2), self.number(2)
        rest = self.take(8).hex()
        return f"{first:08x}-{second:04x}-{third:04x}-{rest[:4]}-{rest[4:]}"

    def time(self) -> str:
        ticks = self.number(8, True)
        try:
            return (_EPOCH + timedelta(microseconds=ticks // 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, ValueError):
            return "no time"

    def qualified(self) -> str:
        self.number(2)
        return self.string()

    def localized(self) -> str:
        mask = self.number(1)
        if mask & 1:
            self.string()
        return self.string() if mask & 2 else ""

    def diagnostics(self, depth: int = 0) -> None:
        mask = self.number(1)
        if depth > 8:
            raise Broken
        for bit in (1, 2, 4, 8):
            if mask & bit:
                self.number()
        if mask & 0x10:
            self.string()
        if mask & 0x20:
            self.number()
        if mask & 0x40:
            self.diagnostics(depth + 1)

    def structure(self) -> tuple[int, "Reader"]:
        """The number of a structure's encoding (0 for one that the standard
        doesn't define) and its content."""
        number, _text = self._node()
        return number, Reader(self.octets() if self.number(1) else b"")

    def variant(self, depth: int = 0) -> Value:
        mask = self.number(1)
        kind = mask & 0x3F
        if kind == 0:
            return Value("null")
        if kind > 25 or depth > 8:
            raise Broken
        if not mask & 0x80:
            return self._scalar(kind, depth)
        values = self.all(lambda one: one._scalar(kind, depth))
        if mask & 0x40:
            self.all(Reader.number)
        return Value(" ".join(value.text for value in values[:_SHOWN]) + (" …" if len(values) > _SHOWN else "") if values else "empty")

    def _scalar(self, kind: int, depth: int) -> Value:
        if kind == 1:
            on = self.number(1)
            return Value("true" if on else "false", float(bool(on)))
        if kind in _NUMBERS:
            value = self.number(*_NUMBERS[kind])
            return Value(str(value), float(value))
        if kind in (10, 11):
            real = self.real(4 if kind == 10 else 8)
            return Value(f"{real:.6g}" if kind == 10 else f"{real:.10g}", real)
        if kind == 12:
            return Value(f'"{self.string()}"')
        if kind in (13, 14):
            return Value(self.time() if kind == 13 else self.guid())
        if kind in (15, 16):
            data = self.octets()
            return Value((data[:16].hex() + (f" … ({len(data):,} bytes)" if len(data) > 16 else "")) or "no bytes")
        if kind in (17, 18):
            return Value(self.node())
        if kind == 19:
            return Value(status_text(self.number()) or "good")
        if kind in (20, 21):
            return Value(f'"{self.qualified() if kind == 20 else self.localized()}"')
        if kind == 22:
            number, inside = self.structure()
            return Value(_software(number, inside) or f"a structure of {len(inside.data):,} bytes")
        if kind == 23:
            return self.data_value(depth + 1)[1] or Value("no value")
        if kind == 24:
            return self.variant(depth + 1)
        self.diagnostics()
        return Value("diagnostics")

    def data_value(self, depth: int = 0) -> tuple[int, Optional[Value]]:
        """What a node holds, and how good that is."""
        mask = self.number(1)
        value = self.variant(depth) if mask & 1 else None
        status = self.number() if mask & 2 else 0
        for bit, size in ((4, 8), (0x10, 2), (8, 8), (0x20, 2)):  # the times of its source and of the server
            if mask & bit:
                self.take(size)
        return status, value

    def skip(self, *reads: Callable[["Reader"], object]) -> None:
        for read in reads:
            read(self)

    @property
    def left(self) -> int:
        return len(self.data) - self.at


def _software(number: int, inside: Reader) -> str:
    """Maker, product and version of a server, from the structures that hold
    them."""
    try:
        if number == _SERVER_STATUS:
            inside.skip(Reader.time, Reader.time, Reader.number)
        if number not in (_SERVER_STATUS, _BUILD):
            return ""
        inside.string()  # the product's URI
        return " ".join(filter(None, (inside.string(), inside.string(), inside.string())))
    except Broken:
        return ""


class Message(NamedTuple):
    kind: str  # "HEL", "ACK", "ERR", "RHE", "OPN", "CLO", "MSG"
    chunk: str  # "F" ends a message, more follows after "C", "A" gives it up
    request: int  # the number that an answer shares with its request
    body: Reader  # from what is common to all of its kind on
    policy: str = ""  # of a channel that is opened: "None", "Basic256Sha256"
    certificate: bytes = b""  # ... and who sends this


def signature_size(policy: str) -> int:
    """How many bytes at the end of a signed chunk are its signature."""
    return 0 if policy == "None" else 20 if policy in SHA1_POLICIES else 32


def frame_size(data: bytes) -> Optional[int]:
    """The length of the message chunk that the bytes open with; 0 when they
    open none, None when more are needed to tell."""
    if not any(data[:3] == kind[:len(data[:3])] for kind in _KINDS):
        return 0
    if len(data) < 8:
        return None if data[3:4] in (b"", b"F", b"C", b"A") else 0
    size = int.from_bytes(data[4:8], "little")
    return size if data[3:4] in (b"F", b"C", b"A") and 8 <= size <= LONGEST else 0


def read(raw: bytes) -> Optional[Message]:
    """A whole chunk; None when its head cannot be read."""
    kind, chunk, body = raw[:3].decode("ascii", "replace"), raw[3:4].decode("ascii", "replace"), Reader(raw, 8)
    policy, certificate = "", b""
    try:
        if kind not in ("OPN", "CLO", "MSG"):
            return Message(kind, chunk, 0, body)
        body.number()  # the channel
        if kind == "OPN":
            policy = body.string().rpartition("#")[2] or "None"
            certificate = body.octets()
            body.octets()  # whose certificate the receiver shall use
        else:
            body.number()  # the channel's keys
        body.number()  # counts the chunks
        return Message(kind, chunk, body.number(), body, policy, certificate)
    except Broken:
        return None


def service(body: Reader) -> tuple[str, bool, int]:
    """The name of the service that a message is about, whether this is the
    answer, and how that went; the reader stands at the service's own part.
    An empty name when there is none, as in a message that is encrypted."""
    try:
        number, _text = body._node()
        if number in REQUESTS:
            body.skip(Reader.node, Reader.time, Reader.number, Reader.number, Reader.string, Reader.number, Reader.structure)
            return REQUESTS[number], False, 0
        if number in ANSWERS or number == _FAULT:
            body.skip(Reader.time, Reader.number)
            status = body.number()
            body.skip(Reader.diagnostics, lambda one: one.all(Reader.string), Reader.structure)
            return ANSWERS.get(number, "Fault"), True, status
    except Broken:
        pass
    return "", False, 0


def _kept(items: Iterator[_T]) -> list[_T]:
    """The items up to one that cannot be read."""
    found = []
    try:
        for item in items:
            found.append(item)
    except Broken:
        pass
    return found


class Spot(NamedTuple):
    """What of a node is read or written."""

    node: str
    attribute: int = VALUE
    part: str = ""  # of an array

    def __str__(self) -> str:
        """ "ns=2;s=Pump.Speed", "ns=2;s=Pump.Speed AccessLevel", "ns=2;s=Table[3:5]" """
        what = "" if self.attribute == VALUE else " " + (
            ATTRIBUTES[self.attribute] if 0 < self.attribute < len(ATTRIBUTES) else f"attribute {self.attribute}")
        return f"{self.node}{what}" + (f"[{self.part}]" if self.part else "")


# ---- what the services say ----


def error(body: Reader) -> tuple[int, str]:
    """Why one end gives up: a status and its own words."""
    try:
        return body.number(), body.string()
    except Broken:
        return 0, ""


def hello(body: Reader) -> str:
    """The address that a client wants to speak to."""
    try:
        body.take(20)
        return body.string()
    except Broken:
        return ""


def _spot(item: Reader) -> Spot:
    return Spot(item.node(), item.number(), item.string())


def writes(body: Reader) -> list[tuple[Spot, Value]]:
    return _kept(body.many(lambda item: (_spot(item), item.data_value()[1] or Value("no value"))))


def _read_id(item: Reader) -> Spot:
    spot = _spot(item)
    item.qualified()  # the encoding that is wanted
    return spot


def reads(body: Reader) -> list[Spot]:
    try:
        body.skip(Reader.real, Reader.number)
    except Broken:
        return []
    return _kept(body.many(_read_id))


def values(body: Reader) -> list[tuple[int, Optional[Value]]]:
    return _kept(body.many(Reader.data_value))


def statuses(body: Reader) -> list[int]:
    return _kept(body.many(Reader.number))


def calls(body: Reader) -> list[tuple[str, str, list[Value]]]:
    """(object, method, what it is given) of each."""
    return _kept(body.many(lambda item: (item.node(), item.node(), item.all(Reader.variant))))


def called(body: Reader) -> list[int]:
    def one(item: Reader) -> int:
        status = item.number()
        item.skip(lambda x: x.all(Reader.number), lambda x: x.all(Reader.diagnostics), lambda x: x.all(Reader.variant))
        return status
    return _kept(body.many(one))


def watched(body: Reader) -> tuple[int, list[tuple[Spot, int]]]:
    """A subscription, and what is to be watched in it, each with the
    client's number for it."""
    def one(item: Reader) -> tuple[Spot, int]:
        what = _read_id(item)
        item.number()
        handle = item.number()
        item.skip(Reader.real, Reader.structure, Reader.number, lambda x: x.number(1))
        return what, handle
    try:
        subscription = body.number()
        body.number()
    except Broken:
        return 0, []
    return subscription, _kept(body.many(one))


def watching(body: Reader) -> list[int]:
    """Whether a server agreed to watch each of them."""
    def one(item: Reader) -> int:
        status = item.number()
        item.skip(Reader.number, Reader.real, Reader.number, Reader.structure)
        return status
    return _kept(body.many(one))


def news(body: Reader) -> tuple[int, list[tuple[int, int, Optional[Value]]]]:
    """A subscription, and (the client's number of a node, how good, value)
    of each change that a server publishes."""
    found: list[tuple[int, int, Optional[Value]]] = []
    try:
        subscription = body.number()
        body.skip(lambda x: x.all(Reader.number), lambda x: x.number(1), Reader.number, Reader.time)
        for number, inside in body.many(Reader.structure):
            if number == _DATA_CHANGES:
                found += _kept(inside.many(lambda item: (item.number(), *item.data_value())))
    except Broken:
        return 0, found
    return subscription, found


class Application(NamedTuple):
    uri: str
    product: str
    name: str
    kind: int  # 0 server, 1 client, 2 both, 3 one that lists servers


class Endpoint(NamedTuple):
    url: str
    server: Application
    certificate: bytes
    security: str  # "none", "signed (Basic256Sha256)", "encrypted (Aes256_Sha256_RsaPss)"
    logons: tuple[str, ...]  # "anonymous", "user name", "certificate"


class Session(NamedTuple):
    client: Application
    url: str
    name: str
    certificate: bytes


_LOGONS = ("anonymous", "user name", "certificate", "token")
NONE = "none"
SIGNED, ENCRYPTED = "signed", "encrypted"


def security(how: str, policy: str) -> str:
    return NONE if policy == "None" or how == NONE else f"{how} ({policy or 'policy not seen'})"


def _application(item: Reader) -> Application:
    uri, product, name, kind = item.string(), item.string(), item.localized(), item.number()
    item.skip(Reader.string, Reader.string, lambda x: x.all(Reader.string))
    return Application(uri, product, name, kind)


def _endpoint(item: Reader) -> Endpoint:
    def logon(policy: Reader) -> str:
        policy.string()
        kind = policy.number()
        policy.skip(Reader.string, Reader.string, Reader.string)
        return _LOGONS[kind] if kind < len(_LOGONS) else f"kind {kind}"
    url, server, certificate = item.string(), _application(item), item.octets()
    mode, policy = item.number(), item.string().rpartition("#")[2]
    logons = tuple(dict.fromkeys(item.many(logon)))
    item.skip(Reader.string, lambda x: x.number(1))
    return Endpoint(url, server, certificate, security({1: NONE, 2: SIGNED, 3: ENCRYPTED}.get(mode, f"mode {mode}"), policy), logons)


def endpoints(body: Reader) -> list[Endpoint]:
    return _kept(body.many(_endpoint))


def applications(body: Reader) -> list[Application]:
    return _kept(body.many(_application))


def session(body: Reader) -> Optional[Session]:
    try:
        client = _application(body)
        body.string()
        url, name = body.string(), body.string()
        body.octets()
        return Session(client, url, name, body.octets())
    except Broken:
        return None


def session_endpoints(body: Reader) -> list[Endpoint]:
    """What a server offers, as it repeats when a session is made."""
    try:
        body.skip(Reader.node, Reader.node, Reader.real, Reader.octets, Reader.octets)
    except Broken:
        return []
    return endpoints(body)


class Identity(NamedTuple):
    """Who a client logs on as."""

    kind: str  # "anonymous", "user name", "certificate", "token"
    user: str = ""
    secret: Optional[str] = None  # None for a password that is encrypted
    certificate: bytes = b""


def identity(body: Reader) -> Optional[Identity]:
    try:
        body.skip(Reader.string, Reader.octets, lambda x: x.all(lambda item: (item.octets(), item.octets())), lambda x: x.all(Reader.string))
        number, token = body.structure()
        if not number or number == 321:
            return Identity("anonymous")
        token.string()  # which of the server's ways this is
        if number == 324:
            user, secret, method = token.string(), token.octets(), token.string()
            return Identity("user name", user, None if method else text_of(secret))
        return Identity("certificate", certificate=token.octets()) if number == 327 else Identity("token")
    except Broken:
        return None


def added(body: Reader) -> list[str]:
    """The nodes that are to be added, as "Pump under ns=2;s=Station"."""
    def one(item: Reader) -> str:
        parent = item.node()
        item.node()
        wanted, name = item.node(), item.qualified()
        item.skip(Reader.number, Reader.structure, Reader.node)
        return (f'"{name}"' if name else wanted) + f" under {parent}"
    return _kept(body.many(one))


def added_as(body: Reader) -> list[int]:
    def one(item: Reader) -> int:
        status = item.number()
        item.node()
        return status
    return _kept(body.many(one))


def history_changed(body: Reader) -> list[int]:
    def one(item: Reader) -> int:
        status = item.number()
        item.skip(lambda x: x.all(Reader.number), lambda x: x.all(Reader.diagnostics))
        return status
    return _kept(body.many(one))


def deleted(body: Reader) -> list[str]:
    return _kept(body.many(lambda item: (item.node(), item.number(1))[0]))


def neighbours(body: Reader) -> list[tuple[str, str]]:
    """(node, the name to show for it) of all that a server lists."""
    found: list[tuple[str, str]] = []

    def one(item: Reader) -> None:
        item.skip(Reader.node, lambda x: x.number(1))
        node, name = item.node(), item.qualified()
        shown = item.localized()
        item.skip(Reader.number, Reader.node)
        found.append((node, shown or name))

    def all_of(item: Reader) -> None:
        item.skip(Reader.number, Reader.octets)
        item.all(one)
    _kept(body.many(all_of))
    return found


_HISTORY = {682: "values", 685: "events", 688: "values deleted", 691: "values deleted", 694: "events deleted", 11300: "values"}


def history(body: Reader) -> list[tuple[str, str]]:
    """(node, what is done to what it stored) of each."""
    def one(item: Reader) -> tuple[str, str]:
        number, inside = item.structure()
        return inside.node(), _HISTORY.get(number, "changed")
    return _kept(body.many(one))
