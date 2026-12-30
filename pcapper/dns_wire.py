"""DNS messages read from their bytes (RFC 1035): what was asked, the records
that came back, and what the numbers in them stand for. The same format
carries mDNS and LLMNR."""

from __future__ import annotations

import socket
from typing import Dict, List, NamedTuple, Optional, Tuple

from .utils import text_of, whole_number

A, NS, CNAME, SOA, NULL, PTR, MX, TXT, SIG, AAAA, SRV, DNAME, OPT, HTTPS, SPF = 1, 2, 5, 6, 10, 12, 15, 16, 24, 28, 33, 39, 41, 65, 99
TKEY, TSIG, IXFR, AXFR, ANY = 249, 250, 251, 252, 255
_HINFO, _SVCB, _CAA = 13, 64, 257
QUERY, STATUS, NOTIFY, UPDATE = 0, 2, 4, 5  # operations; an update is dynamic (RFC 2136)
NO_ERROR, SERVER_FAILURE, NO_SUCH_NAME, REFUSED, NOT_AUTHORITY = 0, 2, 3, 5, 9  # results
AUTHORITATIVE, TRUNCATED, WANTS_RECURSION, OFFERS_RECURSION = 0x0400, 0x0200, 0x0100, 0x0080  # flags
_MOST_RECORDS = 6000  # as many as the smallest ones fit in 64 kB

_TYPES = {
    1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB", 8: "MG", 9: "MR", 10: "NULL", 11: "WKS", 12: "PTR", 13: "HINFO",
    14: "MINFO", 15: "MX", 16: "TXT", 17: "RP", 18: "AFSDB", 19: "X25", 20: "ISDN", 21: "RT", 22: "NSAP", 23: "NSAP-PTR", 24: "SIG", 25: "KEY",
    26: "PX", 27: "GPOS", 28: "AAAA", 29: "LOC", 30: "NXT", 31: "EID", 32: "NIMLOC", 33: "SRV", 34: "ATMA", 35: "NAPTR", 36: "KX", 37: "CERT",
    38: "A6", 39: "DNAME", 40: "SINK", 41: "OPT", 42: "APL", 43: "DS", 44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY",
    49: "DHCID", 50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 55: "HIP", 57: "RKEY", 58: "TALINK", 59: "CDS", 60: "CDNSKEY",
    61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD", 64: "SVCB", 65: "HTTPS", 66: "DSYNC", 99: "SPF", 100: "UINFO", 101: "UID", 102: "GID",
    103: "UNSPEC", 104: "NID", 105: "L32", 106: "L64", 107: "LP", 108: "EUI48", 109: "EUI64", 249: "TKEY", 250: "TSIG", 251: "IXFR", 252: "AXFR",
    253: "MAILB", 254: "MAILA", 255: "ANY", 256: "URI", 257: "CAA", 258: "AVC", 259: "DOA", 260: "AMTRELAY", 261: "RESINFO", 262: "WALLET",
    32768: "TA", 32769: "DLV", 65281: "WINS", 65282: "WINS-R", 65422: "XPF",
}
_RESULTS = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET",
    9: "NOTAUTH", 10: "NOTZONE", 11: "DSOTYPENI", 16: "BADVERS", 17: "BADKEY", 18: "BADTIME", 19: "BADMODE", 20: "BADNAME", 21: "BADALG",
    22: "BADTRUNC", 23: "BADCOOKIE",
}
_OPERATIONS = {0: "query", 1: "inverse query", 2: "status request", 4: "zone change notice", 5: "dynamic update", 6: "session control"}


def type_name(kind: int) -> str:
    """A record type as IANA names it, "TYPE4711" where it does not (RFC 3597)."""
    return _TYPES.get(kind) or f"TYPE{kind}"


def result_name(result: int) -> str:
    return _RESULTS.get(result) or f"RCODE{result}"


def operation_name(operation: int) -> str:
    return _OPERATIONS.get(operation) or f"unassigned operation {operation}"


class Record(NamedTuple):
    section: int  # 1: answer (update: prerequisite), 2: authority (update: the update), 3: additional
    name: str
    kind: int
    value: str  # an address, the name that a record leads to, a text; "" for types that this module does not read
    ttl: int = 0
    data: bytes = b""


class Message(NamedTuple):
    answers: bool  # a response, not a query
    operation: int
    result: int  # 0: no error, 3: no such name
    questions: Tuple[Tuple[str, int], ...]
    records: Tuple[Record, ...]
    number: int = 0  # by which a response names its query
    flags: int = 0
    counts: Tuple[int, ...] = (0, 0, 0, 0)  # of the questions and of each section's records, as the message says itself
    whole: bool = True  # False: it holds less than it says, or what cannot be read
    first_name: bytes = b""  # that the first question asks for, as it was sent


def _name(message: bytes, at: int) -> Tuple[str, int]:
    """The name at an offset, and the offset behind it."""
    name, after = _raw_name(message, at)
    return name.decode("utf-8", "replace").lower(), after


def _raw_name(message: bytes, at: int) -> Tuple[bytes, int]:
    labels: List[bytes] = []
    after = 0
    for _step in range(256):
        size = message[at]
        if size >= 0xC0:
            after = after or at + 2
            at = (size & 0x3F) << 8 | message[at + 1]
            continue
        at += 1
        if not size:
            return b".".join(labels), after or at
        if size >= 64 or at + size > len(message):
            break
        labels.append(message[at : at + size])
        at += size
    raise IndexError("a name without an end")


def read_name(message: bytes, at: int) -> Tuple[str, int]:
    """:func:`_name`, for other protocols that pack names this way (MS-ADTS 6.3.1.7)."""
    return _name(message, at)


_IODINE = 65399  # a private type that its tunnels ask for


def may_be_dns(data: bytes, at: int = 0) -> bool:
    """Whether bytes from ``at`` on open like a lookup or its answer: a look at
    the header that costs next to nothing."""
    return (data[at + 4 : at + 6] == b"\0\1" and len(data) >= at + 17 and not data[at + 2] & 0x78 and not data[at + 3] & 0x40
            and not data[at + 6] | data[at + 8] | data[at + 10])


def alone(data: bytes) -> Optional[Message]:
    """The lookup or answer that a datagram holds whichever port it goes to:
    one question of the internet's class and of a type that exists, and every
    record in full. Bytes of another protocol don't read like that."""
    message = read(data) if may_be_dns(data) else None
    if message is None or not message.whole or len(message.questions) != 1:
        return None
    name, kind = message.questions[0]
    end = 12 + len(message.first_name) + 2 if message.first_name else 13
    if not name or kind not in _TYPES and kind != _IODINE or data[end + 2 : end + 4] not in (b"\0\1", b"\0\xff"):
        return None
    return message if message.answers or all(record.section == 3 for record in message.records) else None


def read(message: bytes) -> Optional[Message]:
    """The message, with the records up to where it was cut; None if it is none."""
    if len(message) < 12:
        return None
    flags = int.from_bytes(message[2:4], "big")
    counts = tuple(int.from_bytes(message[at : at + 2], "big") for at in (4, 6, 8, 10))
    if counts[0] > 512 or not any(counts) and len(message) > 12:
        return None
    questions: List[Tuple[str, int]] = []
    records: List[Record] = []
    at, result, whole, first_name = 12, flags & 15, True, b""
    try:
        for _question in range(counts[0]):
            raw, at = _raw_name(message, at)
            first_name = first_name or raw
            questions.append((raw.decode("utf-8", "replace").lower(), message[at] << 8 | message[at + 1]))
            at += 4
        for section in (1, 2, 3):
            for _record in range(min(counts[section], _MOST_RECORDS)):
                name, at = _name(message, at)
                kind, size = int.from_bytes(message[at : at + 2], "big"), message[at + 8] << 8 | message[at + 9]
                if kind == OPT:
                    result |= message[at + 4] << 4  # the upper bits of the result (RFC 6891, 6.1.3)
                ttl = int.from_bytes(message[at + 4 : at + 8], "big")
                at += 10
                records.append(Record(section, name, kind, _value(message, at, kind, size), ttl, message[at : at + size]))
                at += size
        whole = at <= len(message)
    except IndexError:
        if not questions and not records:
            return None
        whole = False
    return Message(bool(flags & 0x8000), flags >> 11 & 15, result, tuple(questions), tuple(records), message[0] << 8 | message[1], flags,
                   counts, whole, first_name)


def _value(message: bytes, at: int, kind: int, size: int) -> str:
    if kind == A and size == 4 and at + 4 <= len(message):
        return socket.inet_ntop(socket.AF_INET, message[at : at + 4])
    if kind == AAAA and size == 16 and at + 16 <= len(message):
        return socket.inet_ntop(socket.AF_INET6, message[at : at + 16])
    if kind in (NS, CNAME, PTR, DNAME, SOA) and size:
        return _name(message, at)[0]
    if kind == SRV and size > 6:
        return _name(message, at + 6)[0]
    if kind == MX and size > 2:
        return f"{message[at] << 8 | message[at + 1]} {_name(message, at + 2)[0]}"
    if kind in (TXT, SPF, _HINFO):
        return (" " if kind == _HINFO else "").join(text_of(part) for part in texts(message[at : at + size]))
    if kind in (HTTPS, _SVCB) and size > 2:
        return _service(message, at, at + size)
    if kind == _CAA and size > 2:
        end = at + 2 + message[at + 1]
        return f"{text_of(message[at + 2 : end])} {text_of(message[end : at + size])}"
    return ""


def texts(data: bytes) -> List[bytes]:
    """The strings that a TXT record is cut into, 255 bytes each at most."""
    out, at = [], 0
    while at < len(data):
        out.append(data[at + 1 : at + 1 + data[at]])
        at += 1 + data[at]
    return out


def _service(message: bytes, at: int, end: int) -> str:
    """The binding of a service (RFC 9460): its host, and the protocols it speaks."""
    leads_to, after = _name(message, at + 2)
    said = [leads_to or "."]
    while after + 4 <= min(end, len(message)):
        key, size = message[after] << 8 | message[after + 1], message[after + 2] << 8 | message[after + 3]
        value = message[after + 4 : after + 4 + size]
        after += 4 + size
        if key == 1:
            said.append("alpn=" + ",".join(text_of(part) for part in texts(value)))
        elif key == 3 and size == 2:
            said.append(f"port={value[0] << 8 | value[1]}" if len(value) == 2 else "port")
        elif key == 5:
            said.append("ech")
    return " ".join(said)


class Named(NamedTuple):
    name: str
    address: str
    asked: bool  # the name that was asked for, also where it leads to the address through aliases
    alias: bool  # the name that an alias led to


def named_addresses(message: Message) -> List[Named]:
    """Which names a response gives to which addresses."""
    owners: Dict[str, List[str]] = {}
    leads: Dict[str, str] = {}
    for record in message.records:
        if record.kind in (A, AAAA) and record.value:
            owners.setdefault(record.name, []).append(record.value)
        elif record.kind == CNAME and record.value:
            leads.setdefault(record.name, record.value)
    found: List[Named] = []
    asked = {name for name, _kind in message.questions}
    for name in asked:
        behind, steps = name, 0
        while behind not in owners and behind in leads and steps < 16:
            behind, steps = leads[behind], steps + 1
        found += [Named(name, address, True, False) for address in owners.get(behind, ())]
    targets = set(leads.values())
    for name, addresses in owners.items():
        if name not in asked:
            found += [Named(name, address, False, name in targets) for address in addresses]
    return found


def host_of_pointer(name: str) -> str:
    """The address whose name a reverse lookup asks for, "" for any other name."""
    if name.endswith(".in-addr.arpa"):
        numbers = [number for part in name[:-13].split(".")[::-1] if (number := whole_number(part, 3)) is not None and number < 256]
        if len(numbers) == 4 == name.count(".") - 1:
            return ".".join(map(str, numbers))
    elif name.endswith(".ip6.arpa"):
        digits = name[:-9].split(".")
        if len(digits) == 32 and all(len(digit) == 1 and digit in "0123456789abcdef" for digit in digits):
            return socket.inet_ntop(socket.AF_INET6, bytes.fromhex("".join(reversed(digits))))
    return ""
