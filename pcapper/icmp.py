"""ICMP and ICMPv6: what hosts ask, answer and tell each other.

Three rules of the protocol carry this analysis. An echo reply returns the
data of its request (RFC 792, RFC 4443), so replies with data of their own are
a tunnel's. An error quotes the packet it complains about: the quote is no data
of the sender's, it names the flow that failed. And a redirect comes from the
host that forwarded the packet it quotes: when two hosts of one subnet are both
told to talk to each other directly, somebody stood between them.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, Optional

from .implants import SEQUENCE, Shell, knock_finding, knocks
from .lite import UNSUPPORTED, LitePacket, is_piece
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .textscan import SuffixedRun
from .services import ip_protocol_name
from .utils import (
    format_duration,
    is_unicast_host_ip,
    memoize_analysis,
    packet_length,
    plural,
    ranked_slice,
    shannon_entropy,
    time_of,
)

try:
    from scapy.layers.inet import ICMP, IP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    ICMP = None  # type: ignore
    IPv6 = None  # type: ignore

_IP_PROTO_ICMP = 1
_IPV6_NH_ICMPV6 = 58

# The IANA registries of ICMP and ICMPv6 parameters.
TYPES_V4 = {
    0: "Echo reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect", 8: "Echo request",
    9: "Router advertisement", 10: "Router solicitation", 11: "Time exceeded", 12: "Parameter problem",
    13: "Timestamp request", 14: "Timestamp reply", 15: "Information request", 16: "Information reply",
    17: "Address mask request", 18: "Address mask reply", 30: "Traceroute", 40: "Photuris",
    42: "Extended echo request", 43: "Extended echo reply",
}
TYPES_V6 = {
    1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 4: "Parameter problem",
    128: "Echo request", 129: "Echo reply", 130: "Multicast listener query", 131: "Multicast listener report",
    132: "Multicast listener done", 133: "Router solicitation", 134: "Router advertisement",
    135: "Neighbor solicitation", 136: "Neighbor advertisement", 137: "Redirect", 138: "Router renumbering",
    139: "Node information query", 140: "Node information reply", 141: "Inverse neighbor discovery solicitation",
    142: "Inverse neighbor discovery advertisement", 143: "Multicast listener report v2",
    151: "Multicast router advertisement", 152: "Multicast router solicitation", 153: "Multicast router termination",
    155: "RPL control", 157: "Duplicate address request", 158: "Duplicate address confirmation",
    160: "Extended echo request", 161: "Extended echo reply",
}
_CODES = {
    (4, 3): (
        "Network unreachable", "Host unreachable", "Protocol unreachable", "Port unreachable", "Fragmentation needed",
        "Source route failed", "Network unknown", "Host unknown", "Host isolated", "Network prohibited",
        "Host prohibited", "Network unreachable for this service", "Host unreachable for this service",
        "Communication prohibited", "Host precedence violation", "Precedence cutoff",
    ),
    (4, 5): ("Redirect for the network", "Redirect for the host", "Redirect for the network and service",
             "Redirect for the host and service"),
    (4, 11): ("TTL exceeded in transit", "Fragment reassembly time exceeded"),
    (4, 12): ("Pointer indicates the error", "Missing a required option", "Bad length"),
    (6, 1): ("No route to destination", "Communication prohibited", "Beyond scope of source address", "Address unreachable",
             "Port unreachable", "Source address failed policy", "Reject route to destination",
             "Error in source routing header", "Headers too long"),
    (6, 3): ("Hop limit exceeded", "Fragment reassembly time exceeded"),
    (6, 4): ("Erroneous header field", "Unrecognized next header", "Unrecognized IPv6 option"),
}
_ERRORS = {4: frozenset((3, 4, 11, 12)), 6: frozenset((1, 2, 3, 4))}
_ECHO = {4: (8, 0), 6: (128, 129)}

# Limits: a table that is full takes no new entry (and says so).
_MAX_PENDING = 16_384  # echo requests that wait for their reply
_MAX_ROWS = 20_000  # hosts, flows, sessions of one kind
_KEPT_DATA = 2_048  # bytes of an echo's data to compare
_STAMPED = 24  # ping programs put a time and a counter first in the data
_MIN_FOREIGN = 3  # replies with data of their own that make a tunnel
_MIN_CHANGING = 10  # requests whose data differs from one to the next
_SWEEP_TARGETS = 10  # as in the scan analysis
_FLOOD_RATE = 1_000  # messages to one host within one second
_MANY_UNREACHABLE = 50  # different targets that one host is told are unreachable

# Filenames worth surfacing from echo data (covert-channel carriers and staged
# tooling).
_FILENAME_RE = SuffixedRun(
    r"[\w\-.()\[\] ]+",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|txt|bat|ps1|jpg|jpeg|png|gif|bmp|tiff)",
    re.IGNORECASE,
)
_ROLE_RE = re.compile(r"(.+) (?:(request|solicitation|query)|reply|advertisement|report(?: v2)?)")
_USER_RE = re.compile(rb"(?i)\b(?:user|username|login)=[\x21-\x7e]{1,64}")
_OPENING_RE = re.compile(
    rb"SSH-[12]\.\d+-[\x20-\x7e]{1,40}|(?:GET|POST|HEAD|PUT|CONNECT) [\x21-\x7e]{1,60} HTTP/1\.[01]|HTTP/1\.[01] \d{3}[\x20-\x7e]{0,20}"
)


class Message(NamedTuple):
    """One ICMP message, or a piece of one."""

    version: int  # 4: ICMP, 6: ICMPv6
    src: str
    dst: str
    type: int  # -1 in a later fragment: only the first one carries it
    code: int
    body: bytes  # everything after the checksum
    lost: int  # bytes of it that the snaplen cut off
    end: int  # where a fragment ends in the whole datagram, 0 for a whole message


@dataclass(frozen=True)
class IcmpSummary:
    path: Path
    total_packets: int = 0
    total_bytes: int = 0
    ipv4_packets: int = 0
    ipv6_packets: int = 0
    type_counts: Counter[str] = field(default_factory=Counter)  # "icmpv4:8"
    code_counts: Counter[str] = field(default_factory=Counter)  # "icmpv4:3:1"
    src_ip_counts: Counter[str] = field(default_factory=Counter)
    dst_ip_counts: Counter[str] = field(default_factory=Counter)
    src_ips: set[str] = field(default_factory=set)
    dst_ips: set[str] = field(default_factory=set)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None
    echo_messages: int = 0  # requests and replies, with or without data
    echo_data_bytes: int = 0
    max_payload_bytes: int = 0  # of echo data
    payload_sizes: Counter[int] = field(default_factory=Counter)  # of echo data
    payload_summaries: list[dict[str, object]] = field(default_factory=list)
    payload_digests: int = 0  # distinct payloads (payload_summaries keeps the top and the bottom)
    detections: list[dict[str, object]] = field(default_factory=list)
    conversations: list[dict[str, object]] = field(default_factory=list)
    sessions: list[dict[str, object]] = field(default_factory=list)  # one echo identifier of two hosts
    request_counts: Counter[str] = field(default_factory=Counter)
    response_counts: Counter[str] = field(default_factory=Counter)
    tunnels: list[dict[str, object]] = field(default_factory=list)  # host pairs whose echoes carry data of their own
    redirects: list[dict[str, object]] = field(default_factory=list)
    unreachable: list[dict[str, object]] = field(default_factory=list)  # the flows that errors complain about
    traces: list[dict[str, object]] = field(default_factory=list)  # routes that expired packets give away
    routers: list[dict[str, object]] = field(default_factory=list)  # router advertisements
    sweeps: list[dict[str, object]] = field(default_factory=list)  # hosts that asked many others
    observed_users: Counter[str] = field(default_factory=Counter)
    files_discovered: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def type_name(version: int, kind: int) -> str:
    return (TYPES_V4 if version == 4 else TYPES_V6).get(kind) or f"Type {kind}"


def code_name(version: int, kind: int, code: int) -> str:
    """What a code says ("Port unreachable"), or "" for a type without codes."""
    names = _CODES.get((version, kind), ())
    return names[code] if code < len(names) else (f"Code {code}" if names else "")


def _lite_not_icmp(record: LitePacket) -> bool:
    """True when the record holds no ICMP/ICMPv6 message, read from its
    headers: an IPv4 header whose protocol is not ICMP, an IPv6 one whose
    next header is TCP, UDP or none, ARP, or a non-IP frame -- each read to
    its end, with no IP/IPv6 layer scapy could dissect below it. ICMP,
    ICMPv6 and what the parser cannot read are looked at."""
    l3 = record.headers()[1]
    if l3 is UNSUPPORTED:
        return False
    if l3 is not None and l3[0] == 4 and record.original[l3[1] - 3] == _IP_PROTO_ICMP:
        return False
    if record.lite_l4() is UNSUPPORTED:
        return False
    if l3 is None or l3[0] == 1 or l3[0] == 4:
        return True
    return record.original[l3[1] - 2] != _IPV6_NH_ICMPV6


def icmp_message(pkt: object) -> Optional[Message]:
    """The ICMP message of a packet, inside a tunnel too, or None: a fragment
    whose datagram another packet stands for has none of its own."""
    if is_piece(pkt):
        return None
    if type(pkt) is LitePacket:
        if _lite_not_icmp(pkt):
            return None
        l3 = pkt.headers()[1]
        if l3 is not UNSUPPORTED and l3 is not None and l3[0] != 1:
            data, at = pkt.original, l3[1]
            if l3[0] == 4 and data[at - 3] == _IP_PROTO_ICMP:
                total, _ident, pieces = struct.unpack_from("!HHH", data, at - 10)
                src, dst = pkt.lite_endpoints()
                size = total - 20 if total >= 20 else len(data) - at - 8
                return _message(4, src, dst, data[at + 8 : at + 8 + size], size, pieces)
            if l3[0] == 6 and data[at - 2] == _IPV6_NH_ICMPV6:
                size = struct.unpack_from("!H", data, at - 4)[0]
                src, dst = pkt.lite_endpoints()
                return _message(6, src, dst, data[at + 32 : at + 32 + size], size, 0)
        pkt = pkt.materialize()
    return _scapy_message(pkt)


def _declared(ip: object, data: bytes) -> tuple[bytes, int]:
    """What the IPv4 header says it carries, without Ethernet padding, and how
    much that is."""
    size = int(ip.len or 0) - 4 * int(ip.ihl or 5)  # type: ignore[attr-defined]
    return (data, len(data)) if size < 0 else (data[:size], size)


def _scapy_message(pkt: object) -> Optional[Message]:
    ip, layer = None, pkt
    while layer:
        kind = type(layer)
        if kind is IP or kind is IPv6:
            ip = layer
        elif ip is not None and (kind is ICMP or kind.__name__.startswith("ICMPv6")):
            data = bytes(getattr(layer, "original", b"") or b"") or bytes(layer)  # type: ignore[call-overload]
            if type(ip) is IP:
                pieces = (int(ip.flags) << 13) | int(ip.frag)  # type: ignore[attr-defined]
                return _message(4, str(ip.src), str(ip.dst), *_declared(ip, data), pieces)  # type: ignore[attr-defined]
            extensions = len(ip.payload) - len(layer)  # type: ignore[attr-defined, arg-type]
            size = int(ip.plen or 0) - extensions  # type: ignore[attr-defined]
            return _message(6, str(ip.src), str(ip.dst), data, max(size, len(data)), 0)  # type: ignore[attr-defined]
        layer = getattr(layer, "payload", None)
    if ip is None:
        return None
    rest = ip.payload  # type: ignore[attr-defined]
    if type(ip) is IP and int(ip.proto) == _IP_PROTO_ICMP:  # type: ignore[attr-defined]
        # A later fragment, or a header the snaplen cut short.
        pieces = (int(ip.flags) << 13) | int(ip.frag)  # type: ignore[attr-defined]
        return _message(4, str(ip.src), str(ip.dst), *_declared(ip, bytes(rest)), pieces)  # type: ignore[attr-defined]
    while type(rest).__name__.startswith("IPv6ExtHdr"):
        if int(getattr(rest, "nh", -1) or -1) == _IPV6_NH_ICMPV6:
            data = bytes(rest.payload)
            pieces = int(getattr(rest, "offset", 0) or 0)
            return _message(6, str(ip.src), str(ip.dst), data, len(data), pieces)  # type: ignore[attr-defined]
        rest = rest.payload
    return None


def _message(version: int, src: str, dst: str, data: bytes, size: int, pieces: int) -> Message:
    """``pieces`` is the fragment word of an IPv4 header (flags and offset)."""
    lost = max(0, size - len(data))
    offset = 8 * (pieces & 0x1FFF)
    if offset:
        return Message(version, src, dst, -1, 0, data, lost, offset + size)
    kind, code = (data[0] if data else -1), (data[1] if len(data) > 1 else 0)
    return Message(version, src, dst, kind, code, data[4:], lost, size if pieces & 0x2000 else 0)


class _Quote(NamedTuple):
    """The packet that an error or a redirect is about."""

    src: str
    dst: str
    service: str  # "UDP/53", "ICMP"
    answer: bool  # it came from the service, not to it


def _quoted(version: int, data: bytes) -> Optional[_Quote]:
    if version == 4 and len(data) >= 20 and data[0] >> 4 == 4:
        head = 4 * (data[0] & 15)
        protocol, src, dst = data[9], socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20])
        first = not struct.unpack_from("!H", data, 6)[0] & 0x1FFF
    elif version == 6 and len(data) >= 40 and data[0] >> 4 == 6:
        head, first, protocol = 40, True, data[6]
        src, dst = (socket.inet_ntop(socket.AF_INET6, data[at : at + 16]) for at in (8, 24))
    else:
        return None
    name = ip_protocol_name(protocol)
    if protocol not in (6, 17, 132) or not first or len(data) < head + 4:
        return _Quote(src, dst, name, False)
    sport, dport = struct.unpack_from("!HH", data, head)
    # Above 32768 are the ports that a client is given. Nothing answers with
    # an empty datagram: that is a scan, which may well come from port 53.
    answer = sport < dport and sport < 32768 and not (protocol == 17 and data[head + 4 : head + 6] == b"\x00\x08")
    return _Quote(src, dst, f"{name}/{sport if answer else dport}", answer)


class _Talk:
    """The echo messages between a host that asks and one that answers."""

    __slots__ = ("requests", "replies", "foreign", "changing", "size", "packets_inside", "target", "opening",
                 "first", "last", "packet", "ts", "last_request")

    def __init__(self) -> None:
        self.requests = self.replies = self.foreign = self.changing = self.size = self.packets_inside = 0
        self.target = self.opening = ""
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.packet, self.ts = 0, None  # of the first reply with data of its own
        self.last_request: Optional[tuple[int, bytes]] = None


def _pattern(data: bytes) -> bool:
    """Nothing, or one byte over and over: what ping programs fill with."""
    return len(set(data)) <= 1


def _alike(one: tuple[int, bytes], other: tuple[int, bytes], skip: int = 0) -> bool:
    """Whether two pieces of data are the same as far as both go."""
    size = min(len(one[1]), len(other[1]))
    return one[1][skip:size] == other[1][skip:size]


def _sum16(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data[: len(data) & ~1]))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _ip_packet_inside(data: bytes, size: int) -> bool:
    """Whether the data is a whole IPv4 packet, right away or behind a short
    header of the tunnel's own."""
    for at in (0, 5):
        head = data[at : at + 20]
        if len(head) == 20 and head[0] == 0x45 and struct.unpack_from("!H", head, 2)[0] == size - at and _sum16(head) == 0xFFFF:
            return True
    return False


def _ptunnel_target(data: bytes, size: int) -> Optional[str]:
    """The ``address:port`` a ptunnel client wants, "" in any other ptunnel
    message, None for other data. Its header has 28 bytes: magic, target
    address, target port, state, acknowledged, length of the data behind the
    header, two numbers. The magic can be configured; the length can't lie."""
    if len(data) < 28:
        return None
    _magic, address, port, state, _acknowledged, length = struct.unpack_from("!I4sIIII", data)
    side, step = state >> 30, state & 0x3FFFFFFF
    if side not in (1, 2) or step > 4 or port > 0xFFFF or length > size - 28 or size - 28 - length > 3:
        return None
    if side == 1 and port and any(address):
        return ".".join(map(str, address)) + f":{port}"
    return ""


def _window(row: dict[str, object], ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row["first_seen"], row["last_seen"]
        row["first_seen"] = ts if first is None else min(first, ts)  # type: ignore[call-overload]
        row["last_seen"] = ts if last is None else max(last, ts)  # type: ignore[call-overload]


class _Reader:
    """Collects what the messages of one capture say."""

    def __init__(self) -> None:
        self.talks: dict[tuple[str, str], _Talk] = {}
        self.waiting: OrderedDict[tuple[str, str, bytes], tuple[int, bytes]] = OrderedDict()
        self.sessions: dict[tuple[str, str, int], dict[str, object]] = {}
        self.asked: dict[str, dict[str, bool]] = defaultdict(dict)  # who -> whom -> answered
        self.asked_when: dict[str, list[Optional[float]]] = {}
        self.asked_times: Counter[str] = Counter()
        self.sweeps: list[dict[str, object]] = []
        self.per_second: Counter[tuple[str, str, int]] = Counter()
        self.data: Counter[bytes] = Counter()
        self.data_rows: dict[bytes, tuple[int, Counter[str], Counter[str]]] = {}
        self.sizes: Counter[int] = Counter()
        self.failed: dict[tuple[str, ...], dict[str, object]] = {}
        self.redirects: dict[tuple[str, ...], dict[str, object]] = {}
        self.hops: dict[tuple[str, str], dict[str, object]] = {}
        self.routers: dict[tuple[str, ...], dict[str, object]] = {}
        self.claims: dict[str, dict[str, float]] = defaultdict(dict)  # IPv6 address -> MAC -> first seen
        self.probes: dict[str, dict[str, object]] = {}  # timestamp, information and mask requests
        self.oversized: dict[tuple[str, str], dict[str, object]] = {}
        self.users: Counter[str] = Counter()
        self.files: set[str] = set()
        self.full: set[str] = set()
        self.shells: dict[frozenset[str], Shell] = {}  # of BPFDoor, by the two hosts
        self.knocks: dict[tuple[str, str], dict[str, object]] = {}

    def _row(self, rows: dict, key: object, what: str, **fields: object) -> dict[str, object]:
        row = rows.get(key)
        if row is None:
            row = {**fields, "first_seen": None, "last_seen": None}
            if len(rows) < _MAX_ROWS:
                rows[key] = row
            else:
                self.full.add(what)
        return row

    # -- echo ------------------------------------------------------------------
    def echo(self, m: Message, asks: bool, ts: Optional[float], number: int) -> None:
        client, server = (m.src, m.dst) if asks else (m.dst, m.src)
        name, data = m.body[:4], m.body[4:]
        size = len(data) + m.lost
        self.sizes[size] += 1
        self._look(m, data, size)
        if name[2:] == SEQUENCE.to_bytes(2, "big") and (len(self.shells) < _MAX_ROWS or frozenset((client, server)) in self.shells):
            self.shells.setdefault(frozenset((client, server)), Shell()).hears(m.src, m.dst, asks, m.code, data, number, ts)
        if asks and (called := knocks(data, over_tcp=False)) and len(self.knocks) < _MAX_ROWS:
            self.knocks.setdefault((m.src, m.dst), knock_finding(m.src, m.dst, "an ICMP echo request", called, ts, number))
        ident = struct.unpack("!H", name[:2])[0] if len(name) >= 2 else 0
        session = self._row(self.sessions, (client, server, ident), "echo sessions",
                            src=client, dst=server, id=ident, requests=0, replies=0, packets=0)
        session["packets"] += 1  # type: ignore[operator]
        session["requests" if asks else "replies"] += 1  # type: ignore[operator]
        _window(session, ts)
        talk = self.talks.get((client, server))
        if talk is None:
            talk = _Talk()
            if len(self.talks) < _MAX_ROWS:
                self.talks[(client, server)] = talk
            else:
                self.full.add("echoing hosts")
        if ts is not None:
            talk.first = ts if talk.first is None else min(talk.first, ts)
            talk.last = ts if talk.last is None else max(talk.last, ts)
            self.per_second[(server if asks else client, "requests" if asks else "replies", int(ts))] += 1
        talk.size += size
        kept = (size, data[:_KEPT_DATA])
        if asks:
            talk.requests += 1
            before = talk.last_request
            if before is not None and not _pattern(kept[1][_STAMPED:]) and not _alike(before, kept, _STAMPED):
                talk.changing += 1
            talk.last_request = kept
            self.waiting[(client, server, name)] = kept
            if len(self.waiting) > _MAX_PENDING:
                self.waiting.popitem(last=False)
            if is_unicast_host_ip(server):
                self.asked_times[client] += 1
                targets = self.asked[client]
                if len(targets) < _MAX_ROWS:
                    targets.setdefault(server, False)
                when = self.asked_when.setdefault(client, [ts, ts])
                when[1] = ts if ts is not None else when[1]
        else:
            talk.replies += 1
            if server in self.asked.get(client, ()):
                self.asked[client][server] = True
            asked = self.waiting.get((client, server, name))
            if asked is not None:
                own = size > asked[0] or not _alike(asked, kept)
            else:
                # The capture has no request for it. A ping's own requests tell
                # what its data looks like.
                like = talk.last_request
                own = like is not None and not _pattern(kept[1]) and (size > like[0] or not _alike(like, kept, _STAMPED))
            if own:
                talk.foreign += 1
                if not talk.packet:
                    talk.packet, talk.ts = number, ts
        if size >= 20:
            talk.packets_inside += _ip_packet_inside(data, size)
            target = _ptunnel_target(data, size)
            if target:
                talk.target = f"ptunnel to {target}"
            if not talk.opening and (opening := _OPENING_RE.search(data)):
                talk.opening = opening.group().decode("ascii").strip()

    def _look(self, m: Message, data: bytes, size: int) -> None:
        if not data:
            return
        sample = data[:64]
        row = self.data_rows.get(sample)
        if row is None:
            if len(self.data_rows) >= _MAX_ROWS:
                self.full.add("payloads")
                return
            row = self.data_rows[sample] = (size, Counter(), Counter())
        self.data[sample] += 1
        row[1][m.src] += 1
        row[2][m.dst] += 1
        if self.data[sample] == 1:
            self.users.update(hit.group().decode("ascii") for hit in _USER_RE.finditer(data))
            self.files.update(name.strip() for name in _FILENAME_RE.findall(data[:512].decode("latin-1")) if name.isprintable())

    # -- errors ------------------------------------------------------------------
    def error(self, m: Message, ts: Optional[float]) -> None:
        quote = _quoted(m.version, m.body[4:])
        if quote is None:
            return
        problem = code_name(m.version, m.type, m.code) or type_name(m.version, m.type)
        row = self._row(self.failed, (problem, m.src, *quote[:3], str(quote.answer)), "unreachable flows",
                        src=quote.src, dst=quote.dst, service=quote.service + (" reply" if quote.answer else ""),
                        problem=problem, reporter=m.src, packets=0)
        row["packets"] += 1  # type: ignore[operator]
        _window(row, ts)
        if m.type == (11 if m.version == 4 else 3) and m.code == 0:
            trace = self._row(self.hops, (quote.src, quote.dst), "routes", src=quote.src, dst=quote.dst, routers=[])
            if m.src not in trace["routers"] and len(trace["routers"]) < 255:  # type: ignore[operator, arg-type]
                trace["routers"].append(m.src)  # type: ignore[attr-defined]
            _window(trace, ts)

    def redirect(self, m: Message, ts: Optional[float], number: int) -> None:
        if m.version == 4:
            quote = _quoted(4, m.body[4:])
            if quote is None:
                return
            gateway, target = socket.inet_ntoa(m.body[:4]), quote.dst
        else:
            if len(m.body) < 36:
                return
            gateway, target = (socket.inet_ntop(socket.AF_INET6, m.body[at : at + 16]) for at in (4, 20))
        row = self._row(self.redirects, (m.src, m.dst, target, gateway), "redirects",
                        src=m.src, dst=m.dst, target=target, gateway=gateway, packets=0, packet=number)
        row["packets"] += 1  # type: ignore[operator]
        _window(row, ts)

    # -- routers and neighbours ----------------------------------------------------
    def router(self, m: Message, ts: Optional[float]) -> None:
        found: dict[str, object]
        if m.version == 4:
            count, width = (m.body[0], m.body[1]) if len(m.body) >= 4 else (0, 0)
            addresses = [socket.inet_ntoa(m.body[at : at + 4])
                         for at in range(4, 4 + 4 * width * count, 4 * width or 4) if len(m.body) >= at + 4]
            lifetime = struct.unpack_from("!H", m.body, 2)[0] if len(m.body) >= 4 else 0
            found = {"offers": ", ".join(f"router {address}" for address in addresses), "lifetime": lifetime}
        else:
            if len(m.body) < 12:
                return
            offers, at = [], 12
            while at + 2 <= len(m.body) and m.body[at + 1]:
                kind, size = m.body[at], 8 * m.body[at + 1]
                option = m.body[at : at + size]
                if kind == 3 and len(option) >= 32:
                    offers.append(f"prefix {socket.inet_ntop(socket.AF_INET6, option[16:32])}/{option[2]}")
                elif kind == 25:
                    offers += [f"DNS {socket.inet_ntop(socket.AF_INET6, option[k:k + 16])}" for k in range(8, len(option) - 15, 16)]
                at += size
            if m.body[1] & 0x80:
                offers.append("addresses by DHCPv6")
            elif m.body[1] & 0x40:
                offers.append("other settings by DHCPv6")
            found = {"offers": ", ".join(offers), "lifetime": struct.unpack_from("!H", m.body, 2)[0]}
        row = self._row(self.routers, (m.src, str(found["offers"]), str(found["lifetime"])), "routers", router=m.src, **found, packets=0)
        row["packets"] += 1  # type: ignore[operator]
        _window(row, ts)

    def neighbour(self, m: Message, ts: Optional[float]) -> None:
        if len(m.body) < 20 or not m.body[0] & 0x20:  # it does not override what the others know
            return
        at = 20
        while at + 8 <= len(m.body) and m.body[at + 1]:
            if m.body[at] == 2:
                claims = self.claims[socket.inet_ntop(socket.AF_INET6, m.body[4:20])]
                claims.setdefault(m.body[at + 2 : at + 8].hex(":"), ts or 0.0)
                return
            at += 8 * m.body[at + 1]


def _detections(read: _Reader) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """The findings, and the host pairs whose echoes carry data of their own."""
    found: list[dict[str, object]] = []
    tunnels: list[dict[str, object]] = []

    def add(severity: str, summary: str, details: str, **more: object) -> None:
        found.append({"severity": severity, "summary": summary, "details": details, "source": "ICMP", **more})

    shells = {ends: shell for ends, shell in read.shells.items() if shell.is_proven}
    found += [{**row, "source": "ICMP"} for row in (*(shell.finding() for shell in shells.values()), *read.knocks.values())]
    for (client, server), talk in read.talks.items():
        by_bpfdoor = frozenset((client, server)) in shells
        tunnel = talk.foreign >= _MIN_FOREIGN or talk.packets_inside >= 2 or bool(talk.target)
        changing = talk.changing >= _MIN_CHANGING and 2 * talk.changing >= talk.requests
        if not tunnel and not changing and not by_bpfdoor:
            continue
        carries = [part for part in (
            "a shell of BPFDoor" if by_bpfdoor else "", talk.target, talk.opening, plural(talk.packets_inside, "IP packet") if talk.packets_inside >= 2 else "") if part]
        tunnels.append({
            "src": client, "dst": server, "requests": talk.requests, "replies": talk.replies, "foreign": talk.foreign,
            "changing": talk.changing, "bytes": talk.size, "carries": ", ".join(carries), "packet": talk.packet or None,
            "first_seen": talk.first, "last_seen": talk.last,
        })
        if by_bpfdoor:
            continue
        if tunnel:
            told = [f"{talk.foreign:,} of {plural(talk.replies, 'reply', 'replies')} hold data that no request sent"] if talk.foreign else []
            add("high", "ICMP tunnel", "; ".join(["carries " + ", ".join(carries)] * bool(carries) + told), src=client, dst=server,
                ts=talk.ts or talk.first, packet=talk.packet or None, attack="T1095")
        else:
            add("warning", "Echo requests with changing data",
                f"the data of {talk.changing:,} of {plural(talk.requests, 'request')} differs from the request before: "
                "a ping repeats the same", src=client, dst=server, ts=talk.first, attack="T1048.003")

    # -- redirects ---------------------------------------------------------------
    told = {(str(r["src"]), str(r["dst"]), str(r["target"])) for r in read.redirects.values()}
    between: dict[tuple[str, frozenset], list[dict[str, object]]] = defaultdict(list)
    for row in read.redirects.values():
        host, victim, target, gateway = (str(row[key]) for key in ("src", "dst", "target", "gateway"))
        if gateway == target and _same_subnet(victim, target) and (host, target, victim) in told:
            between[(host, frozenset((victim, target)))].append(row)
        elif gateway != target:
            add("warning", "ICMP redirect to another gateway", f"{victim} is told to reach {target} through {gateway}",
                src=host, dst=victim, ts=row["first_seen"], packet=row["packet"], attack="T1557")
        else:
            add("low", "ICMP redirect", f"{victim} is told to reach {target} directly", src=host, dst=victim,
                ts=row["first_seen"], packet=row["packet"])
    for (host, pair), rows in between.items():
        one, other = sorted(pair, key=_address_order)
        times = sum(int(str(row["packets"])) for row in rows)
        add("high", "Host forwards between two hosts of one subnet",
            f"{host} tells {one} and {other} to reach each other directly ({plural(times, 'redirect')}): it stood between them, "
            "as ARP spoofing does", src=host, dst=one, ts=min((float(str(r["first_seen"])) for r in rows if r["first_seen"] is not None), default=None),
            packet=rows[0]["packet"], attack="T1557.002")

    # -- hosts and routes looked for ----------------------------------------------
    for source, targets in read.asked.items():
        if len(targets) < _SWEEP_TARGETS:
            continue
        first, last = read.asked_when[source]
        answered = sum(targets.values())
        hosts = sorted(targets, key=_address_order)
        read.sweeps.append({"src": source, "targets": len(targets), "answered": answered, "requests": read.asked_times[source],
                            "first_host": hosts[0], "last_host": hosts[-1], "first_seen": first, "last_seen": last})
        add("warning", "Ping sweep",
            f"{plural(len(targets), 'host')} asked"
            + (f" in {format_duration(last - first)}" if first is not None and last is not None and last > first else "")
            + f", {f'{answered:,}' if answered else 'none'} answered: {hosts[0]} to {hosts[-1]}",
            src=source, ts=first, attack="T1018")
    for row in read.hops.values():
        if len(row["routers"]) >= 3:  # type: ignore[arg-type]
            add("low", "Traceroute", f"{plural(len(row['routers']), 'router')} answered on the way to {row['dst']}",  # type: ignore[arg-type]
                src=row["src"], dst=row["dst"], ts=row["first_seen"])
    for source, row in read.probes.items():
        hosts = row["targets"]
        add("low", "Timestamp, information or address mask request",
            f"{row['kinds']} to {plural(len(hosts), 'host')}: ping leaves these alone, scanners find hosts and clocks with them",  # type: ignore[arg-type]
            src=source, dst=next(iter(hosts)) if len(hosts) == 1 else "", ts=row["first_seen"])  # type: ignore[arg-type, call-overload]
    refused: dict[str, dict[tuple[str, str], int]] = defaultdict(dict)
    for row in read.failed.values():
        if "unreachable" in str(row["problem"]) and not str(row["service"]).endswith(" reply"):
            refused[str(row["src"])][(str(row["dst"]), str(row["service"]))] = 1
    for source, targets_told in refused.items():
        if len(targets_told) >= _MANY_UNREACHABLE:
            hosts = {host for host, _service in targets_told}
            add("low", "One host asked for many unreachable targets",
                f"{plural(len(targets_told), 'port or host', 'ports and hosts')} on {plural(len(hosts), 'address', 'addresses')} "
                "reported unreachable to it; --scan tells whether it searched", src=source)

    # -- floods -------------------------------------------------------------------
    peaks: dict[tuple[str, str], tuple[int, int]] = {}
    for (host, kind, second), times in read.per_second.items():
        if times >= _FLOOD_RATE and times > peaks.get((host, kind), (0, 0))[0]:
            peaks[(host, kind)] = (times, second)
    for (host, kind), (times, second) in peaks.items():
        add("high", "ICMP flood", f"{times:,} echo {kind} to {host} within one second", dst=host, ts=float(second), attack="T1498.001")
    for (source, target), row in read.oversized.items():
        add("high", "Oversized ICMP message (ping of death)", f"its fragments add up to {row['end']:,} bytes, an IP packet has 65,535 at most",
            src=source, dst=target, ts=row["first_seen"], attack="T1499.004")

    # -- neighbours ---------------------------------------------------------------
    for address, claims in read.claims.items():
        if len(claims) > 1:
            add("warning", "IPv6 address claimed by two MAC addresses", f"{address}: {', '.join(claims)}", dst=address,
                ts=max(claims.values()) or None, attack="T1557")
    return found, tunnels


def _address_order(address: str) -> tuple[int, int]:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return (0, 0)
    return (parsed.version, int(parsed))


def _same_subnet(one: str, other: str) -> bool:
    """A /24 (IPv6: /64): what most networks of hosts are."""
    if ":" in one or ":" in other:
        a, b = _address_order(one), _address_order(other)
        return a[0] == b[0] == 6 and a[1] >> 64 == b[1] >> 64
    return one.rsplit(".", 1)[0] == other.rsplit(".", 1)[0]


@memoize_analysis
def analyze_icmp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> IcmpSummary:
    if IP is None or IPv6 is None:
        return IcmpSummary(path=path, errors=["Scapy IP layers unavailable; install scapy for ICMP analysis."])

    read = _Reader()
    packets_seen: Counter[int] = Counter()
    total_bytes = 0
    types: Counter[str] = Counter()
    codes: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    destinations: Counter[str] = Counter()
    requests: Counter[str] = Counter()
    responses: Counter[str] = Counter()
    conversations: dict[tuple[str, str, str], dict[str, object]] = {}
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    for position, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), 1):
        m = icmp_message(pkt)
        if m is None:
            continue
        ts = time_of(pkt)
        size = packet_length(pkt)
        family = f"icmpv{m.version}"
        packets_seen[m.version] += 1
        total_bytes += size
        sources[m.src] += 1
        destinations[m.dst] += 1
        if ts is not None:
            first_seen = ts if first_seen is None else min(first_seen, ts)
            last_seen = ts if last_seen is None else max(last_seen, ts)
        convo = read._row(conversations, (m.src, m.dst, family), "conversations",
                          src=m.src, dst=m.dst, protocol=family, packets=0, bytes=0)
        convo["packets"] += 1  # type: ignore[operator]
        convo["bytes"] += size  # type: ignore[operator]
        _window(convo, ts)
        if m.end > 65_535:
            row = read._row(read.oversized, (m.src, m.dst), "oversized messages", end=0)
            row["end"] = max(int(str(row["end"])), m.end)
            _window(row, ts)
        if m.type < 0:
            types[f"{family}:fragment"] += 1
            continue
        types[f"{family}:{m.type}"] += 1
        if (m.version, m.type) in _CODES:
            codes[f"{family}:{m.type}:{m.code}"] += 1
        role = _ROLE_RE.fullmatch(type_name(m.version, m.type))
        if role:
            (requests if role[2] else responses)[f"ICMPv{m.version} {role[1]}"] += 1
        if m.type in _ECHO[m.version]:
            read.echo(m, m.type == _ECHO[m.version][0], ts, frame_number(pkt, position))
        elif m.type in _ERRORS[m.version]:
            read.error(m, ts)
        elif m.type == (5 if m.version == 4 else 137):
            read.redirect(m, ts, frame_number(pkt, position))
        elif m.type == (9 if m.version == 4 else 134):
            read.router(m, ts)
        elif m.version == 6 and m.type == 136:
            read.neighbour(m, ts)
        elif m.version == 4 and m.type in (13, 15, 17):
            row = read._row(read.probes, m.src, "probing hosts", kinds="", targets={})
            kind = TYPES_V4[m.type].rsplit(" ", 1)[0].lower()
            if kind not in str(row["kinds"]):
                row["kinds"] = ", ".join(filter(None, (str(row["kinds"]), kind)))
            row["targets"][m.dst] = True  # type: ignore[index]
            _window(row, ts)

    detections, tunnels = _detections(read)
    errors = [f"Only the first {_MAX_ROWS:,} {what} are listed." for what in sorted(read.full)]
    payloads = [
        {
            "payload_hex": sample.hex(),
            "payload_preview": "".join(chr(b) if 32 <= b <= 126 else "." for b in sample),
            "count": times,
            "size": read.data_rows[sample][0],
            "entropy": shannon_entropy(sample),
            "top_sources": read.data_rows[sample][1].most_common(3),
            "top_destinations": read.data_rows[sample][2].most_common(3),
        }
        for sample, times in ranked_slice(read.data.most_common(), 200)
    ]
    return IcmpSummary(
        path=path,
        total_packets=sum(packets_seen.values()),
        total_bytes=total_bytes,
        ipv4_packets=packets_seen[4],
        ipv6_packets=packets_seen[6],
        type_counts=types,
        code_counts=codes,
        src_ip_counts=sources,
        dst_ip_counts=destinations,
        src_ips=set(sources),
        dst_ips=set(destinations),
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=None if first_seen is None or last_seen is None else last_seen - first_seen,
        echo_messages=sum(read.sizes.values()),
        echo_data_bytes=sum(size * times for size, times in read.sizes.items()),
        max_payload_bytes=max(read.sizes, default=0),
        payload_sizes=read.sizes,
        payload_summaries=payloads,
        payload_digests=len(read.data),
        detections=detections,
        conversations=list(conversations.values()),
        sessions=list(read.sessions.values()),
        request_counts=requests,
        response_counts=responses,
        tunnels=tunnels,
        redirects=list(read.redirects.values()),
        unreachable=list(read.failed.values()),
        traces=[row for row in read.hops.values() if len(row["routers"]) >= 3],  # type: ignore[arg-type]
        routers=list(read.routers.values()),
        sweeps=read.sweeps,
        observed_users=read.users,
        files_discovered=sorted(read.files),
        errors=errors,
    )
