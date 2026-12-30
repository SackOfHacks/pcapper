"""SNMP messages as they travel (RFC 1157, 3416, 3412, 3414): versions 1, 2c and
3, read from their BER by hand, as far as a capture that cut them holds them."""

from __future__ import annotations

from typing import NamedTuple, Optional

GET, GET_NEXT, RESPONSE, SET, TRAP_V1, GET_BULK, INFORM, TRAP, REPORT = range(0xA0, 0xA9)
SEALED = 0  # the PDU of a message with privacy
PDU_NAMES = {
    GET: "get", GET_NEXT: "get next", RESPONSE: "response", SET: "set", TRAP_V1: "trap", GET_BULK: "get bulk", INFORM: "inform", TRAP: "trap",
    REPORT: "report", SEALED: "encrypted",
}
READS = frozenset({GET, GET_NEXT, GET_BULK})
REQUESTS = READS | {SET}
NOTICES = frozenset({TRAP_V1, TRAP, INFORM})
VERSIONS = {0: "v1", 1: "v2c", 3: "v3"}
LEVELS = {0: "no key", 1: "signed", 3: "signed and encrypted"}  # noAuthNoPriv, authNoPriv, authPriv
ERRORS = {
    1: "answer too big", 2: "no such name", 3: "bad value", 4: "read only", 5: "general error", 6: "no access", 7: "wrong type", 8: "wrong length",
    9: "wrong encoding", 10: "wrong value", 11: "no creation", 12: "inconsistent value", 13: "resource unavailable", 14: "commit failed",
    15: "undo failed", 16: "not authorized", 17: "not writable", 18: "inconsistent name",
}
INTEGER, TEXT, NULL, OID, ADDRESS, COUNTER, GAUGE, TICKS, COUNTER64 = 0x02, 0x04, 0x05, 0x06, 0x40, 0x41, 0x42, 0x43, 0x46
_MISSING = {0x80: "no such object", 0x81: "no such instance", 0x82: "end of the tree"}
_NUMBERS = frozenset({INTEGER, COUNTER, GAUGE, TICKS, COUNTER64, 0x47})


class Varbind(NamedTuple):
    oid: str
    kind: int  # the tag of its value
    value: bytes

    @property
    def number(self) -> Optional[int]:
        return int.from_bytes(self.value, "big", signed=self.kind == INTEGER) if self.kind in _NUMBERS and len(self.value) <= 9 else None

    @property
    def missing(self) -> str:
        """Why there is no value, "" when there is one (or none was asked for)."""
        return _MISSING.get(self.kind, "")


class SnmpMessage(NamedTuple):
    version: int
    community: bytes = b""
    pdu: int = SEALED
    number: int = 0  # that a request and its answer share
    error: int = 0
    varbinds: tuple[Varbind, ...] = ()
    # a trap of version 1
    enterprise: str = ""
    agent: str = ""
    generic: int = 0
    specific: int = 0
    ticks: Optional[int] = None
    # version 3
    level: int = 0
    engine: bytes = b""  # of the side that the keys belong to: the agent, but for a trap its sender
    user: str = ""
    context: str = ""


def _tlv(data: bytes, at: int, end: int) -> tuple[int, int, int]:
    """(tag, where the value begins, where it ends) of the field at ``at``."""
    tag, size = data[at], data[at + 1]
    at += 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or at + count > end:
            raise ValueError
        size = int.from_bytes(data[at : at + count], "big")
        at += count
    return tag, at, at + size


def _field(data: bytes, at: int, end: int, tag: int) -> tuple[bytes, int]:
    found, start, stop = _tlv(data, at, end)
    if found != tag or stop > end:
        raise ValueError
    return data[start:stop], stop


def _whole(data: bytes, signed: bool = False) -> int:
    if len(data) > 9:  # no agent takes it either
        raise ValueError("number too long")
    return int.from_bytes(data, "big", signed=signed)


def oid_text(data: bytes) -> str:
    """"1.3.6.1.2.1.1.1.0" of the encoded numbers; "" when they are cut short
    or one has more than 128 bits."""
    numbers, value = [], 0
    for byte in data:
        if value >> 121:
            return ""
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            if not numbers:
                first = min(value // 40, 2)
                numbers += [first, value - 40 * first]
            else:
                numbers.append(value)
            value = 0
    return ".".join(map(str, numbers)) if data and not data[-1] & 0x80 and len(numbers) <= 256 else ""


def _varbinds(data: bytes, at: int, end: int) -> tuple[Varbind, ...]:
    out: list[Varbind] = []
    try:
        tag, at, stop = _tlv(data, at, end)
        while tag == 0x30 and at < min(stop, end) and len(out) < 4096:
            pair, start, after = _tlv(data, at, end)
            name, begin = _field(data, start, min(after, end), OID)
            kind, value, last = _tlv(data, begin, end)
            if pair != 0x30 or last > end:
                break
            out.append(Varbind(oid_text(name), kind, data[value:last]))
            at = after
    except (ValueError, IndexError):
        pass  # the capture holds no more of it
    return tuple(out)


def _pdu(message: SnmpMessage, data: bytes, at: int, end: int) -> Optional[SnmpMessage]:
    kind, at, stop = _tlv(data, at, end)
    if kind not in PDU_NAMES or kind == SEALED:
        return None
    if kind == TRAP_V1:
        enterprise, at = _field(data, at, end, OID)
        agent, at = _field(data, at, end, ADDRESS)
        generic, at = _field(data, at, end, INTEGER)
        specific, at = _field(data, at, end, INTEGER)
        ticks, at = _field(data, at, end, TICKS)
        return message._replace(
            pdu=kind, enterprise=oid_text(enterprise), agent=".".join(map(str, agent)), generic=_whole(generic),
            specific=_whole(specific), ticks=_whole(ticks), varbinds=_varbinds(data, at, min(stop, end)))
    number, at = _field(data, at, end, INTEGER)
    error, at = _field(data, at, end, INTEGER)
    _index, at = _field(data, at, end, INTEGER)
    return message._replace(
        pdu=kind, number=_whole(number, True), error=0 if kind == GET_BULK else _whole(error),
        varbinds=_varbinds(data, at, min(stop, end)))


def read(data: bytes) -> Optional[SnmpMessage]:
    """The message that ``data`` opens with, None when it is none."""
    if data[:1] != b"\x30":
        return None
    try:
        _tag, at, stop = _tlv(data, 0, len(data))
        end = min(stop, len(data))
        said, at = _field(data, at, end, INTEGER)
        version = said[0] if len(said) == 1 else -1
        if version in (0, 1):
            community, at = _field(data, at, end, TEXT)
            return _pdu(SnmpMessage(version, community), data, at, end)
        if version != 3:
            return None
        about, at = _field(data, at, end, 0x30)
        number, inside = _field(about, 0, len(about), INTEGER)
        _size, inside = _field(about, inside, len(about), INTEGER)
        flags, inside = _field(about, inside, len(about), TEXT)
        _model, inside = _field(about, inside, len(about), INTEGER)
        security, at = _field(data, at, end, TEXT)
        keys, _stop = _field(security, 0, len(security), 0x30)
        engine, inside = _field(keys, 0, len(keys), TEXT)
        _boots, inside = _field(keys, inside, len(keys), INTEGER)
        _time, inside = _field(keys, inside, len(keys), INTEGER)
        user, inside = _field(keys, inside, len(keys), TEXT)
        message = SnmpMessage(3, number=_whole(number), level=flags[0] & 3 if flags else 0, engine=engine,
                              user=user.decode("utf-8", "replace"))
        kind, begin, stop = _tlv(data, at, end)
        if kind != 0x30:  # sealed
            return message if kind == TEXT and message.level & 2 else None
        _engine, begin = _field(data, begin, end, TEXT)
        context, begin = _field(data, begin, end, TEXT)
        return _pdu(message._replace(context=context.decode("utf-8", "replace")), data, begin, end)
    except (ValueError, IndexError):
        return None


def whole_size(data: bytes) -> int:
    """How long the message is that ``data`` opens with, 0 when it opens with
    none (for SNMP over TCP, RFC 3430)."""
    try:
        return _tlv(data, 0, len(data))[2] if data[:1] == b"\x30" else 0
    except (ValueError, IndexError):
        return 0


def of_engine(engine: bytes) -> tuple[int, str]:
    """(enterprise number, what else the identity of an engine tells: an address, a name) (RFC 3411, 5)."""
    if len(engine) < 5:
        return 0, ""
    vendor = int.from_bytes(engine[:4], "big") & 0x7FFFFFFF
    if not engine[0] & 0x80:
        return vendor, ""
    kind, rest = engine[4], engine[5:]
    if kind == 1 and len(rest) == 4:
        return vendor, ".".join(map(str, rest))
    if kind == 3 and len(rest) == 6:
        return vendor, ":".join(f"{byte:02x}" for byte in rest)
    if kind == 4 and rest.isascii() and rest.decode("ascii").isprintable():
        return vendor, rest.decode("ascii")
    return vendor, ""
