"""Hosts that check in with another on a schedule.

An implant asks its server for orders every so often. So does a lot of harmless
software: clocks are set, PLCs polled and mailboxes read on a schedule too.
:mod:`pcapper.cadence` finds what repeats; this module says who checks in with
whom, what they send, and what that is worth. :func:`_judge` holds the scale,
and every other report takes its grade from here.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, NamedTuple, Optional, Sequence

from . import dns_wire
from .cadence import Cadence, cadence
from .dns import analyze_dns_traffic, is_coded, vt_lookup_candidate
from .icmp import icmp_message
from .openvpn import is_openvpn_tcp_control
from .ot_ports import OT_PORT_PROTOCOLS, PTP_PORTS
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .rollup import rollup_path
from .services import port_name, seldom_name
from .vendor_hosts import is_vendor_address, is_vendor_domain, registered_domain
from .tls_wire import first_hello
from .utils import (
    REQUEST_TARGET,
    asked_of_a_proxy,
    env_int,
    format_duration,
    is_outside,
    is_public_name,
    is_unicast_host_ip,
    is_valid_ip,
    limit_note,
    memoize_analysis,
    plural,
    site_answered,
    some,
    time_of,
    transport_of,
)

# The registry's OT ports, less PTP, which keeps time and controls nothing.
OT_PORTS = frozenset(OT_PORT_PROTOCOLS) - PTP_PORTS

MAX_TRACKED_CONNECTIONS = env_int("PCAPPER_MAX_BEACON_CONNECTIONS", 250_000, minimum=1000)
MAX_REQUESTS = 1_000_000
MAX_LOOKED_UP_NAMES = 100_000
_MAX_PACKETS = 10

_HTTP_PORTS = frozenset({80, 8080})
_TLS_PORTS = frozenset({443, 8443})
_WEB_PORTS = _HTTP_PORTS | _TLS_PORTS
# Ports on which a program may well keep in touch with a public host.
_PUBLIC_PORTS = _WEB_PORTS | {21, 22, 25, 43, 53, 110, 143, 465, 587, 853, 873, 990, 993, 995, 1194, 1723, 1883, 1935, 3478,
                              5060, 5061, 5222, 5223, 5228, 5269, 5349, 5938, 8883}
# Services for the inside of a network: none has business with a public host.
_INSIDE_PORTS = frozenset({23, 88, 135, 137, 138, 139, 161, 162, 389, 445, 464, 514, 636, 1433, 3268, 3269, 3306, 3389,
                           5432, 5900, 5985, 5986})
_ADMIN_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 5938: "TeamViewer", 5985: "WinRM", 5986: "WinRM"}
# What keeps a schedule by design, with a public host too.
_BY_DESIGN = {
    67: "address lease", 68: "address lease", 123: "clock", 500: "VPN keep-alive", 4500: "VPN keep-alive", 1194: "VPN keep-alive",
    1701: "VPN keep-alive", 1723: "VPN keep-alive", 51820: "VPN keep-alive", 3478: "address behind NAT", 5349: "address behind NAT",
    5060: "phone registration", 5061: "phone registration", 5222: "chat or push service", 5223: "chat or push service",
    5228: "chat or push service", 5269: "chat or push service", 110: "mailbox", 143: "mailbox", 993: "mailbox", 995: "mailbox",
}

# Where the port table has no name for them: a broadcast is not for a host.
_DISCOVERY = {68: "DHCP", 137: "NetBIOS", 138: "NetBIOS", 1900: "SSDP", 3702: "WS-Discovery", 5355: "LLMNR"}

_REQUEST_RE = re.compile(rf"([A-Z_]{{3,12}}) ({REQUEST_TARGET}) HTTP/1\.[01]?\r?\n".encode())
_HOST_RE = re.compile(rb"\nHost:[ \t]*([^\s]{0,255})", re.IGNORECASE)
_SYN, _RST, _ACK = 0x02, 0x04, 0x10


Site = tuple[str, int]  # that a proxy is asked for: the host, by name or address, and its port


class Request:
    """The client speaks up: a connection's first data, or more after a pause."""

    __slots__ = ("ts", "packet", "what", "name", "site", "sent", "received", "in_vain")

    def __init__(self, ts: float, packet: int, what: Optional[str], name: Optional[str], site: Optional[Site] = None, received: int = 0) -> None:
        self.ts, self.packet = ts, packet
        self.what, self.name = what, name  # None: as the connection's first
        self.site = site
        self.sent, self.received = 0, received  # bytes, until the next request
        self.in_vain = False  # the proxy answered, and not the site


class _Connection:
    """A TCP connection, or the datagrams one host sends to a port of another."""

    __slots__ = ("start", "packet", "seq", "next", "answered", "refused", "greeting", "requests", "what", "name", "hello", "tunnel")

    def __init__(self, start: float, packet: int, seq: Optional[int]) -> None:
        self.start, self.packet, self.seq = start, packet, seq
        self.next: Optional[int] = None  # the sequence number of the client's next new byte
        self.answered = self.refused = False
        self.greeting = 0  # bytes that the server sent before it was asked
        self.requests: list[Request] = []
        self.what = ""
        # The server's name, as the client gives it: "" when it gives none
        # where it could have, None when that is not known.
        self.name: Optional[str] = None
        self.hello: Optional[bytes] = None  # the start of a ClientHello whose rest is still to come
        self.tunnel = False  # a proxy was to connect it to a site


class _Lookups:
    """The times one host asked for one name."""

    __slots__ = ("times", "packets", "servers", "kinds", "results")

    def __init__(self) -> None:
        self.times: list[float] = []
        self.packets: list[int] = []
        self.servers: Counter[str] = Counter()
        self.kinds: Counter[int] = Counter()
        self.results: Counter[str] = Counter()


# (server, connection, request)
_Row = tuple[str, _Connection, Request]


@dataclass(frozen=True)
class Beacon:
    """One host that checks in with another on a schedule: with one server, or
    with all that share a name."""

    client: str
    server: str  # the busiest; the resolver, for a name's lookups
    servers: list[str]
    proto: str  # TCP, UDP, ICMP or DNS
    port: Optional[int]
    names: list[str]  # the server's names; the names looked up
    what: str
    basis: str  # what repeats: connection, request, datagram, ping or lookup
    severity: str
    title: str
    reasons: list[str]  # what the grade rests on
    expected: str  # why there is nothing to it, "" when there may be
    attack: str
    interval: float
    jitter: float
    regular: int  # intervals that keep to it
    intervals: int  # of these
    count: int
    span: float  # seconds the schedule was kept
    first_seen: float
    last_seen: float
    connections: int
    answered: int
    sent: int  # bytes of a check-in, on average
    received: int
    packets: list[int]
    timeline: list[int]
    # Through a proxy, which the server is then, with its port: the host that it
    # was asked for, by name or address. The port and the names are that one's.
    through: str = ""
    site: str = ""

    @property
    def service(self) -> str:
        return f"{self.proto}/{self.port}" if self.port else self.proto


@dataclass(frozen=True)
class BeaconSummary:
    path: Path
    total_packets: int
    beacons: list[Beacon]
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Who asks whom, when, and for what
# ---------------------------------------------------------------------------


def _client_first(sport: int, dport: int, tcp: bool) -> bool:
    """Whether a packet with these ports, the first of its flow that is seen,
    comes from the client."""
    known = (port_name(sport, tcp) is not None, port_name(dport, tcp) is not None)
    if known[0] != known[1]:
        return known[1]
    return sport >= dport if tcp else True  # a datagram flow starts with its first datagram


def _host_name(value: str) -> str:
    """The name in a Host header or a request to a proxy, "" for an address."""
    name = value.rsplit("@", 1)[-1]
    if name.startswith("["):
        return ""
    name = name.split(":", 1)[0].strip(".").lower()
    return "" if is_valid_ip(name) or "/" in name else name


def _http_request(payload: bytes) -> Optional[tuple[str, Optional[str]]]:
    """``("HTTP GET /page", host name)`` of a request, also of one to a proxy."""
    found = _REQUEST_RE.match(payload)
    if found is None:
        return None
    method, target = found[1].decode("ascii"), found[2].decode("latin-1")
    header = _HOST_RE.search(payload)
    name: Optional[str] = None
    if header:
        name = _host_name(header[1].decode("latin-1"))
    elif b"\r\n\r\n" in payload or b"\n\n" in payload:
        name = ""
    if method == "CONNECT":
        return "HTTP CONNECT", _host_name(target)
    if "://" in target[:12]:  # a request that a proxy is to pass on
        host, _, page = target.split("://", 1)[1].partition("/")
        name, target = _host_name(host), "/" + page
    return f"HTTP {method} {target.split('?', 1)[0]}", name


def _opening(payload: bytes, port: int) -> str:
    """What a client's first data shows that it speaks."""
    if payload[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and payload[1:2] == b"\x03":
        return "TLS"
    if len(payload) > 5 and payload[0] & 0x80 and payload[2] == 1 and payload[3] in (0, 3):
        return "TLS"  # an SSL 2 hello
    if payload.startswith(b"SSH-"):
        return "SSH"
    if payload[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "SMB"
    if len(payload) >= 16 and payload[0] == 5 and payload[1] <= 1 and payload[2] <= 19:
        return "DCE/RPC"
    if is_openvpn_tcp_control(payload):
        return "OpenVPN"
    usual = port_name(port, True)
    if usual and port not in _WEB_PORTS:
        return usual
    text = payload[:24].split(b"\n", 1)[0].strip()
    if len(text) >= 3 and all(32 <= byte < 127 for byte in text):
        return f'text "{text.decode("ascii")}"'
    return "binary data"


class _Traffic:
    def __init__(self) -> None:
        self.flows: dict[tuple[str, str, str, int], list[_Connection]] = defaultdict(list)
        self.lookups: dict[tuple[str, str], _Lookups] = {}
        self.names: dict[str, dict[str, None]] = {}  # what an address was looked up as
        self.connections = self.untracked = self.requests = 0
        self._open: dict[tuple[str, str, int, int], _Connection] = {}

    def _track(self, key: tuple[str, str, str, int], ts: float, number: int, seq: Optional[int]) -> Optional[_Connection]:
        if self.connections >= MAX_TRACKED_CONNECTIONS:
            self.untracked += 1
            return None
        self.connections += 1
        conn = _Connection(ts, number, seq)
        self.flows[key].append(conn)
        return conn

    def _request(self, conn: _Connection, ts: float, number: int, size: int, what: Optional[str] = None, name: Optional[str] = None,
                 site: Optional[Site] = None) -> None:
        if what is not None or not conn.requests or ts - conn.requests[-1].ts >= 1.0:  # else more of the same
            self.requests += 1
            if self.requests <= MAX_REQUESTS:
                conn.requests.append(Request(ts, number, what, name, site or (conn.requests[0].site if conn.tunnel and conn.requests else None),
                                             0 if conn.requests else conn.greeting))
        if conn.requests:
            conn.requests[-1].sent += size

    def tcp(self, segment: tuple, ts: float, number: int) -> None:
        _tcp, src, dst, sport, dport, seq, flags, payload, lost = segment
        size = len(payload) + lost
        if not size and not flags & (_SYN | _RST):
            return
        conn, asks = self._open.get((src, dst, sport, dport)), True
        if conn is None:
            conn, asks = self._open.get((dst, src, dport, sport)), False
        opens = flags & (_SYN | _ACK) == _SYN
        if opens and conn is not None and asks and conn.seq == seq:
            return  # tried again
        if opens or conn is None:
            if flags & _RST:
                return
            asks = opens or (not flags & _SYN and _client_first(sport, dport, True))
            client, server, own, port = (src, dst, sport, dport) if asks else (dst, src, dport, sport)
            conn = self._track((client, server, "TCP", port), ts, number, seq if opens else None)
            if conn is None:
                return
            self._open[client, server, own, port] = conn
        if not asks:
            conn.refused = conn.refused or bool(flags & _RST and not conn.answered)
            conn.answered = conn.answered or bool(size or flags & _SYN)
            self._heard(conn, size)
            if payload[:7] == b"HTTP/1." and conn.requests and conn.requests[-1].site and payload[9:12].isdigit():
                conn.requests[-1].in_vain = not site_answered(conn.what == "HTTP CONNECT", int(payload[9:12]))
        elif size and (conn.next is None or not (seq - conn.next) & 0x80000000):  # not sent before, nor a keep-alive
            conn.next = (seq + size) & 0xFFFFFFFF
            self._spoken(conn, dport, payload, lost, ts, number)

    @staticmethod
    def _heard(conn: _Connection, size: int) -> None:
        if conn.requests:
            conn.requests[-1].received += size
        else:
            conn.greeting += size

    def _spoken(self, conn: _Connection, port: int, payload: bytes, lost: int, ts: float, number: int) -> None:
        request = _http_request(payload)
        size = len(payload) + lost
        if request:
            if not conn.requests:
                conn.what, conn.name = request
                conn.tunnel = conn.what == "HTTP CONNECT"
            self._request(conn, ts, number, size, *request, asked_of_a_proxy(payload))
            return
        if not conn.requests or conn.what == "HTTP CONNECT":
            for asked in conn.requests:  # a proxy, which has connected it: what counts is what goes through
                port, asked.what = asked.site[1] if asked.site else port, None
            conn.what = _opening(payload, port)
            if conn.what == "TLS" and payload[:1] == b"\x16" and not lost and not conn.name:
                conn.hello = b""
        if conn.hello is not None:
            conn.hello += payload
            hello, unfinished = first_hello(conn.hello)
            if hello is not None:
                conn.name = hello.name
            if hello is not None or lost or not unfinished:
                conn.hello = None
        self._request(conn, ts, number, size)

    def _datagrams(self, src: str, dst: str, proto: str, sport: int, dport: int, ts: float,
                   number: int) -> tuple[Optional[_Connection], bool]:
        """The flow that a datagram belongs to, and whether the client sent it."""
        for key, asks in (((src, dst, proto, dport), True), ((dst, src, proto, sport), False)):
            if key in self.flows:
                return self.flows[key][0], asks
        asks = _client_first(sport, dport, False)
        return self._track((src, dst, proto, dport) if asks else (dst, src, proto, sport), ts, number, None), asks

    def udp(self, segment: tuple, ts: float, number: int) -> None:
        _tcp, src, dst, sport, dport, _seq, _flags, payload, lost = segment
        conn, asks = self._datagrams(src, dst, "UDP", sport, dport, ts, number)
        if conn is None:
            return
        size = len(payload) + lost
        if not asks:
            conn.answered = True
            self._heard(conn, size)
            return
        if not conn.requests:
            quic = len(payload) > 6 and payload[0] & 0xC0 == 0xC0 and payload[1:5] != b"\0\0\0\0" and dport in _TLS_PORTS
            usual = None if dport in _WEB_PORTS else port_name(dport, False) or _DISCOVERY.get(dport)
            conn.what = "QUIC" if quic else "data that isn't DNS" if dport == 53 else usual or "datagrams"
        self._request(conn, ts, number, size)

    def ping(self, message: object, ts: float, number: int) -> None:
        kind = (message.version, message.type)  # type: ignore[attr-defined]
        if kind in ((4, 8), (6, 128)):
            conn, _asks = self._datagrams(message.src, message.dst, "ICMP", 0, 0, ts, number)  # type: ignore[attr-defined]
            if conn is not None:
                conn.what = "echo request"
                self._request(conn, ts, number, len(message.body))  # type: ignore[attr-defined]
        elif kind in ((4, 0), (6, 129)):
            for conn in self.flows.get((message.dst, message.src, "ICMP", 0), ()):  # type: ignore[attr-defined]
                conn.answered = True

    def dns(self, message: dns_wire.Message, src: str, dst: str, ts: float, number: int) -> bool:
        """Take a DNS message in; False when it asks and answers nothing."""
        if not message.questions:
            return False
        name, kind = message.questions[0]
        client, server = (dst, src) if message.answers else (src, dst)
        asked = self.lookups.get((client, name))
        if asked is None:
            if len(self.lookups) >= MAX_LOOKED_UP_NAMES:
                return True
            asked = self.lookups[client, name] = _Lookups()
        if client == src:
            asked.times.append(ts)
            asked.packets.append(number)
            asked.servers[server] += 1
            asked.kinds[kind] += 1
            return True
        answers = [record for record in message.records if record.section == 1]
        for record in answers:
            if record.kind in (dns_wire.A, dns_wire.AAAA) and record.value:
                self.names.setdefault(record.value, {})[name] = None
        asked.results["none such" if message.result == 3 else "failed" if message.result else "found" if answers else "empty"] += 1
        return True

    def take(self, pkt: object, ts: float, number: int) -> None:
        segment = transport_of(pkt)
        if segment is None:
            message = icmp_message(pkt)
            if message is not None and is_unicast_host_ip(message.dst):
                self.ping(message, ts, number)
            return
        is_tcp, src, dst, sport, dport = segment[:5]
        if not is_unicast_host_ip(dst) or not is_unicast_host_ip(src):
            return
        if is_tcp:
            self.tcp(segment, ts, number)
            return
        message = dns_wire.read(segment[7]) if 53 in (sport, dport) else None
        if message is None or not self.dns(message, src, dst, ts, number):
            self.udp(segment, ts, number)


# ---------------------------------------------------------------------------
# What a schedule is worth
# ---------------------------------------------------------------------------


# Pages of products that manage a plant, which their clients ask for on a
# schedule. A name can be borrowed: outside the network they lower a finding to
# LOW and don't silence it, and --strict judges them like any other.
_MANAGEMENT_PAGES = tuple((product, re.compile(pattern, re.IGNORECASE)) for product, pattern in (
    ("Rockwell AssetCentre", r"AosService\.svc|RockwellSoftware/AssetCentre"),
    ("Rockwell FactoryTalk", r"FactoryTalk|pfwAuthz\.aspx"),
    ("Rockwell Studio 5000", r"studio5000"),
    ("Rockwell ThinManager", r"ThinManager"),
    ("Activplant", r"VpPlatformService|Activplant/"),
    ("AspenTech aspenONE", r"aspenONE|aspenTech"),
    ("PI Web API", r"PIWebAPI"),
    ("GE Proficy Historian", r"ProficyHistorian"),
    ("GE ControlST", r"ControlST"),
    ("Emerson DeltaV", r"DeltaV/"),
    ("Yokogawa Vnet", r"YokogawaVnet"),
))
_strict = False


_PAGE_LOADS = 15.0  # seconds within which a browser asks for the parts of a page


def set_strict(strict: bool) -> None:
    """--strict: no allowance for the pages of management products."""
    global _strict
    _strict = bool(strict)


def _management_product(what: str) -> str:
    return "" if _strict or not what.startswith("HTTP") else next((product for product, page in _MANAGEMENT_PAGES if page.search(what)), "")


class _Grade(NamedTuple):
    severity: str
    title: str = ""
    reasons: tuple[str, ...] = ()
    attack: str = ""
    expected: str = ""


def _expected(why: str) -> _Grade:
    return _Grade("info", expected=why)


class _Seen(NamedTuple):
    """What there is to say about the traffic behind a schedule."""

    client: str
    server: str
    proto: str
    port: int
    what: str
    names: list[str]
    named: Optional[bool]  # whether the client named the server where its protocol lets it, None when that is not known
    reopened: bool  # with a new connection every time
    browsing: bool  # several pages every time
    answered: bool
    whole: bool  # connections seen from their start
    site: str = ""  # that the server, a proxy, was asked for


def _judge(seen: _Seen) -> _Grade:
    """The one scale for traffic on a schedule. What a proxy is asked for
    counts, and not where the proxy is."""
    port, what = seen.port, seen.what
    if seen.proto == "ICMP":
        return _expected("ping")
    if not seen.site and (seen.client == seen.server or seen.server in ("127.0.0.1", "::1")):
        return _expected("inside one host")
    web = what.startswith(("HTTP", "TLS"))
    inwards = is_outside(seen.client, seen.server)
    outwards = is_public_name(seen.site) and not inwards if seen.site else is_outside(seen.server, seen.client)
    if port in OT_PORTS and not web and what != "SSH":
        spoken = OT_PORT_PROTOCOLS[port]
        if outwards or inwards:
            reasons = (f"port {port} is that of {spoken}, which has no business outside the plant",)
            if outwards:
                return _Grade("high", "Regular OT traffic to a public host", reasons, "T0869")
            return _Grade("high", "Regular OT traffic from a public host", reasons, "T0883")
        return _expected(f"{spoken} polling")
    if port in _BY_DESIGN and seen.answered:
        return _expected(_BY_DESIGN[port])
    if what == "OpenVPN":
        return _expected("VPN keep-alive")
    if outwards:
        return _judge_outwards(seen)
    if inwards:
        if seen.proto == "UDP":
            return _Grade("low", "Regular datagrams from a public host")
        return _Grade("low" if port in _WEB_PORTS else "warning", "Regular connections from a public host", (), "T1133")
    if seen.proto == "UDP":
        return _expected("service inside the network")
    if not seen.answered:
        return _Grade("low", "Regular connection attempts, none accepted")
    if port in _ADMIN_PORTS and seen.reopened:
        return _Grade("warning", "Regular sessions on an administration port",
                      (f"people keep no schedule: a script opens these {_ADMIN_PORTS[port]} sessions",), "T1021")
    if web or port_name(port, True) or seldom_name(0, port, True) or what in ("DCE/RPC", "SMB", "SSH"):
        return _expected("service inside the network")
    return _Grade("warning", "Regular check-ins on an unusual port", (f"TCP/{port} isn't a usual service port",), "T1571")


def _judge_outwards(seen: _Seen) -> _Grade:
    port, what, tcp = seen.port, seen.what, seen.proto == "TCP"
    if port == 123 and not tcp and not seen.answered:  # a plant without the internet: its devices go on asking
        return _Grade("low", "Time server on the internet asked in vain")
    if port in _WEB_PORTS and (all(is_vendor_domain(name) for name in seen.names) if seen.names else is_vendor_address(seen.site or seen.server)):
        return _expected("software vendor or cloud service")
    product = _management_product(what)
    if product and seen.answered:
        return _Grade("low", "Regular check-ins of a management product", (f"the page is one of {product}",))
    reasons = []
    odd = tcp and port not in _PUBLIC_PORTS
    if port in _INSIDE_PORTS:
        reasons.append(f"{port_name(port, tcp) or f'port {port}'} has no business outside the network")
    elif odd:
        reasons.append(f"TCP/{port} isn't a usual service port")
    if what.startswith("HTTP"):
        if seen.named is False:
            reasons.append("the server is asked by its address, not by a name")
        if what.startswith("HTTP POST"):
            reasons.append("it posts to the same page every time" if what.startswith("HTTP POST /") else "it posts data every time")
    elif what == "TLS":
        if seen.named is False and not seen.names:  # old clients look the name up and leave it out here
            reasons.append("the TLS handshake gives no server name")
    elif tcp and port in _WEB_PORTS and seen.whole and what.startswith(("binary", "text")):
        reasons.append(f"what it sends isn't {'HTTP' if port in _HTTP_PORTS else 'TLS'}")
    attack = ("T1571" if odd else "T1071.001" if port in _WEB_PORTS or what.startswith(("HTTP", "TLS"))
              else "T1071.003" if port in (25, 465, 587) else "T1071.004" if port == 53 else "T1095")
    if tcp and not seen.answered:
        if not seen.names and not seen.site:
            reasons.append("no name was looked up for the address")
        return _Grade("high" if reasons else "warning", "Regular attempts to reach a public host", tuple(reasons), attack)
    spoken = next((name for name in ("HTTP", "TLS", "QUIC") if what.startswith(name)), "")
    title = f"Regular {spoken} check-ins with a public host" if spoken else "Regular check-ins with a public host"
    if not tcp:
        return _Grade("low" if seen.names and not reasons else "warning", title, tuple(reasons), attack)
    if reasons:
        return _Grade("high", title, tuple(reasons), attack)
    # A page that reloads itself brings its parts along, and browsers and chat
    # programs hold a connection open to speak up on it.
    return _Grade("low" if seen.browsing or not (seen.reopened or what.startswith("HTTP")) else "warning", title, (), attack)


# ---------------------------------------------------------------------------
# From traffic to beacons
# ---------------------------------------------------------------------------


def _timeline(times: Sequence[float], bins: int = 32) -> list[int]:
    counts = [0] * bins
    first = min(times)
    width = (max(times) - first) / bins
    for moment in times:
        counts[min(bins - 1, int((moment - first) / width)) if width else 0] += 1
    return counts


def _summary_of(whats: Counter[str]) -> str:
    """What the check-ins ask for, when it is not the same every time."""
    top, times = whats.most_common(1)[0]
    if 2 * times >= sum(whats.values()) or not top.startswith("HTTP"):
        return top
    methods: Counter[str] = Counter()
    for what, n in whats.items():
        methods[what.split(" ")[1] if what.startswith("HTTP") else what] += n
    return f"HTTP {methods.most_common(1)[0][0]}, {plural(len(whats), 'different page')}"


def _rows(server: str, connections: Iterable[_Connection]) -> list[_Row]:
    """Each request with its connection. One that no request came through is a
    check-in too: the client tried."""
    return [(server, conn, request) for conn in connections
            for request in conn.requests or [Request(conn.start, conn.packet, None, None, received=conn.greeting)]]


def _name_of(row: _Row) -> Optional[str]:
    _server, conn, request = row
    return request.name if request.what else conn.name


_BASIS = {"TCP": "request", "UDP": "datagram", "ICMP": "ping"}


def _schedule(proto: str, rows: list[_Row]) -> Optional[Cadence]:
    """The schedule that the requests keep, or the connections they came in."""
    found = cadence(request.ts for _server, _conn, request in rows)
    if proto == "TCP":
        opened = cadence({id(conn): conn.start for _server, conn, _request in rows}.values())
        if opened and (found is None or opened.chance <= found.chance):
            return opened
    return found


def _beacon(client: str, proto: str, port: int, rows: list[_Row], schedule: Cadence, looked_up: dict[str, dict[str, None]],
            through: str = "", site: str = "") -> Beacon:
    servers = Counter(server for server, _conn, _request in rows)
    connections = list({id(conn): conn for _server, conn, _request in rows}.values())
    given = Counter(name for name in map(_name_of, rows) if name is not None)
    names = [name for name, _n in given.most_common() if name]
    if not names and not site:
        names = list(dict.fromkeys(name for server in servers for name in looked_up.get(server, ())))
    reached = {id(conn) for _server, conn, request in rows if not request.in_vain}
    answered = sum(conn.answered and id(conn) in reached for conn in connections)
    what = _summary_of(Counter(request.what or conn.what for _server, conn, request in rows))
    if not what:
        what = "refused" if any(conn.refused for conn in connections) else "no answer" if not answered else "no data"
    reopened = proto == "TCP" and 2 * len(connections) >= schedule.count
    server = servers.most_common(1)[0][0]
    grade = _judge(_Seen(client, server, proto, port, what, names, any(given) if given else None, reopened,
                         what.endswith("pages") and len(rows) >= 3 * schedule.count, bool(answered),
                         any(conn.seq is not None for conn in connections), site))
    events = [(conn.start, conn.packet) for conn in connections] if reopened else [(request.ts, request.packet) for *_, request in rows]
    events.sort()
    return Beacon(
        client=client, server=server, servers=[ip for ip, _n in servers.most_common()], proto=proto, port=port or None, names=names,
        what=what, basis="connection" if reopened else _BASIS[proto], severity=grade.severity, title=grade.title,
        reasons=list(grade.reasons), expected=grade.expected, attack=grade.attack, interval=schedule.interval, jitter=schedule.jitter,
        regular=schedule.regular, intervals=schedule.intervals, count=schedule.count, span=schedule.span, first_seen=events[0][0],
        last_seen=events[-1][0], connections=len(connections) if proto == "TCP" else 0, answered=answered,
        sent=sum(request.sent for *_, request in rows) // schedule.count, received=sum(request.received for *_, request in rows) // schedule.count,
        packets=[number for _ts, number in events[:_MAX_PACKETS]], timeline=_timeline([ts for ts, _number in events]), through=through, site=site,
    )


def _of_connections(traffic: _Traffic) -> list[Beacon]:
    """The beacons of each client, by what it asks a proxy for and by the name
    it gives the server first: a name can stand for many addresses, and an
    address for many names, a proxy's for all."""
    beacons: list[Beacon] = []
    used: set[int] = set()

    def look(groups: dict[tuple, list[_Row]]) -> None:
        for (client, proto, port, _which, *through), rows in groups.items():
            rows = [row for row in rows if id(row[2]) not in used]
            schedule = _schedule(proto, rows)
            if schedule:
                used.update(id(request) for *_, request in rows)
                beacons.append(_beacon(client, proto, port, rows, schedule, traffic.names, *through))

    by_site, by_name, by_server, by_lookup = defaultdict(list), defaultdict(list), defaultdict(list), defaultdict(list)
    for (client, server, proto, port), connections in traffic.flows.items():
        rows = by_server[client, proto, port, server] = _rows(server, connections)
        may_be_proxy = proto == "TCP" and not is_outside(server, client)  # one outside is a public host itself
        for row in rows:
            name, site = _name_of(row), row[2].site
            if site and may_be_proxy and site[0] != server and site[0] not in traffic.names.get(server, ()):
                by_site[client, proto, site[1], server, f"{server}:{port}", site[0]].append(row)
            elif name:
                by_name[client, proto, port, name].append(row)
        for name in traffic.names.get(server, ()):
            by_lookup[client, proto, port, name] += rows
    for groups in (by_site, by_name, by_server, by_lookup):
        look(groups)
    # A capture point that sees both sides of the proxy.
    errands = {(one.server, name) for one in beacons for name in (one.site, *one.names) if one.through}
    return [replace(one, severity="info", title="", reasons=[], attack="", expected="asked of it as a proxy")
            if errands and not one.through and errands.intersection((one.client, name) for name in (one.server, *one.names)) else one
            for one in beacons]


_ROOMY_TYPES = {5: "CNAME", 10: "NULL", 15: "MX", 16: "TXT"}  # record types that a tunnel's answers fit in
_OWN_LOOKUPS = ("wpad", "isatap", "teredo")  # that Windows makes by itself


def _judge_lookups(names: list[str], kinds: Counter[int], results: Counter[str]) -> _Grade:
    if len(names) > 1:
        room = [_ROOMY_TYPES[kind] for kind, _n in kinds.most_common() if kind in _ROOMY_TYPES]
        coded = sum(is_coded(name.removesuffix(registered_domain(name)).strip(".")) for name in names)
        if not room and coded < 0.8 * len(names):
            return _expected("the servers of one service")
        reasons = (f"it asks for {room[0]} records",) if room else ("the names hold data",)
        return _Grade("high" if room else "warning", "Regular lookups of ever new names", reasons, "T1071.004")
    if results["none such"] and not results["found"]:
        return _Grade("warning", "Regular lookups of a missing name", (), "T1071.004")
    return _Grade("low", "Name looked up on a schedule")


def _of_lookups(traffic: _Traffic, beacons: list[Beacon], tunnels: frozenset[tuple[str, str]]) -> list[Beacon]:
    """Names asked for on a schedule, by hosts that do not check in with the
    server behind the name anyway. ``--dns`` tells of (client, domain) whose
    names carry data."""
    checked: dict[str, set[str]] = defaultdict(set)
    for beacon in beacons:
        checked[beacon.client].update(beacon.names, *(traffic.names.get(server, ()) for server in beacon.servers))
    asked_by: dict[str, set[str]] = defaultdict(set)
    for client, name in traffic.lookups:
        asked_by[client].add(name)
    out: list[Beacon] = []

    def add(client: str, asked: dict[str, _Lookups]) -> bool:
        schedule = cadence(moment for lookups in asked.values() for moment in lookups.times)
        if schedule and len(asked) > 1 and len(asked) < 0.8 * schedule.count:
            return False  # the same names again and again, each with its own rhythm
        kinds, results, servers = Counter(), Counter(), Counter()  # type: Counter[int], Counter[str], Counter[str]
        for lookups in asked.values():
            kinds.update(lookups.kinds)
            results.update(lookups.results)
            servers.update(lookups.servers)
        if schedule is None or not results:  # without an answer it is the resolver that is asked again, not the name
            return False
        grade = _judge_lookups(list(asked), kinds, results)
        events = sorted(pair for lookups in asked.values() for pair in zip(lookups.times, lookups.packets))
        out.append(Beacon(
            client=client, server=servers.most_common(1)[0][0], servers=[ip for ip, _n in servers.most_common()], proto="DNS", port=53,
            names=list(asked), what="lookup" if results["found"] or not results["none such"] else "no such name", basis="lookup",
            severity=grade.severity, title=grade.title, reasons=list(grade.reasons), expected=grade.expected, attack=grade.attack,
            interval=schedule.interval, jitter=schedule.jitter, regular=schedule.regular, intervals=schedule.intervals,
            count=schedule.count, span=schedule.span, first_seen=events[0][0], last_seen=events[-1][0], connections=0,
            answered=sum(results.values()), sent=0, received=0, packets=[number for _ts, number in events[:_MAX_PACKETS]],
            timeline=_timeline([ts for ts, _number in events]),
        ))
        return True

    others: dict[tuple[str, str], dict[str, _Lookups]] = defaultdict(dict)
    for (client, name), lookups in traffic.lookups.items():
        labels = name.split(".")
        if not lookups.times or name in checked[client] or not vt_lookup_candidate(name) or is_vendor_domain(name) or labels[0] in _OWN_LOOKUPS:
            continue
        if 2 * (lookups.kinds[6] + lookups.kinds[33]) >= sum(lookups.kinds.values()):
            continue  # SOA and SRV: a member of a domain, and its controller
        if any(".".join(labels[:n]) in asked_by[client] for n in range(2, len(labels))):
            continue  # another name with a search suffix
        if not add(client, {name: lookups}):
            others[client, registered_domain(name)][name] = lookups
    for (client, domain), asked in others.items():
        if len(asked) >= 5 and (client, domain) not in tunnels:
            add(client, asked)
    return out


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

SEVERITY_RANK = {"info": 0, "low": 1, "warning": 2, "high": 3, "critical": 4}


def seconds(value: float) -> str:
    """An interval as one says it: ``60.3 s``, ``15.0 min``, ``2.0 h``."""
    return f"{value:.1f} s" if value < 600 else f"{value / 60:.1f} min" if value < 7200 else f"{value / 3600:.1f} h"


def _alike(beacons: Iterable[Beacon]) -> list[list[Beacon]]:
    """Beacons of one host with the same grade, service and rhythm, together:
    implants that ask one server after the other, or have lost them all."""
    groups: dict[tuple, list[list[Beacon]]] = defaultdict(list)
    for beacon in sorted(beacons, key=lambda b: b.interval):
        alike = groups[beacon.client, beacon.severity, beacon.title, beacon.proto, beacon.port, beacon.what]
        if alike and beacon.interval <= 1.1 * alike[-1][0].interval:
            alike[-1].append(beacon)
        else:
            alike.append([beacon])
    return [group for alike in groups.values() for group in alike]


def _raise_rounds(beacons: list[Beacon]) -> list[Beacon]:
    """One page asked of several named hosts in the same rhythm is FormBook's
    way to hide its server among others: no browser does it."""
    out = []
    for group in _alike(beacons):
        page = group[0].what.split(" ", 2)[-1] if group[0].what.startswith("HTTP ") else ""
        if group[0].severity == "warning" and len(group) >= 3 and page.startswith("/") and page != "/":
            group = [replace(b, severity="high", reasons=[*b.reasons, f"it asks {len(group)} hosts for the same page"]) for b in group]
        out += group
    return out


def _lower_pages(beacons: list[Beacon]) -> list[Beacon]:
    """A page that reloads itself: different things asked of several hosts of
    one site at the same moments."""
    sites: dict[tuple[str, str], list[Beacon]] = defaultdict(list)
    for one in beacons:
        if one.severity == "warning" and one.what.startswith("HTTP GET /") and one.names:
            sites[one.client, registered_domain(one.names[0])].append(one)
    parts = {id(one) for group in sites.values() for one in group for other in group if other.names[0] != one.names[0] and other.what != one.what
             and abs(other.interval - one.interval) <= 0.02 * one.interval and abs(other.first_seen - one.first_seen) <= _PAGE_LOADS}
    return [replace(one, severity="low", reasons=["other hosts of the site are asked at the same moments, as by a page that reloads itself"])
            if id(one) in parts else one for one in beacons]


def _evidence(beacon: Beacon) -> str:
    name = f" {beacon.names[0] if beacon.names else beacon.site}".rstrip()
    where = beacon.through or f"{beacon.server}{f':{beacon.port}' if beacon.port and beacon.proto != 'DNS' else ''}"
    found = f", packets {', '.join(map(str, beacon.packets[:5]))}" if beacon.packets else ""
    return (f"{beacon.client} -> {where}{name}: every {seconds(beacon.interval)}, {beacon.regular} of {beacon.intervals} "
            f"intervals within {max(beacon.jitter, 0.01):.0%}{found}")


def _protocol(beacon: Beacon) -> str:
    """The protocol whose report tells of the beacon, too."""
    return "DNS" if beacon.proto == "DNS" else next((name for name in ("HTTP", "TLS", "QUIC") if beacon.what.startswith(name)), beacon.service)


def _finding(group: list[Beacon]) -> dict[str, object]:
    group = sorted(group, key=lambda b: (-b.count, b.first_seen))
    lead = group[0]
    names = list(dict.fromkeys(name for beacon in group for name in beacon.names[:1] or [beacon.site] if name)) if len(group) > 1 else (
        lead.names or [lead.site] * bool(lead.site))
    if lead.proto == "DNS":
        about = (f"{plural(len(names), 'name')}: " if len(names) > 1 else "") + some(names)
    else:
        about = f"{lead.what} on {lead.service}" + (f", {some(names)}" if names else "") + (f", through the proxy {lead.through}" if lead.through else "")
    fewest = min(b.count for b in group)
    times = f"{lead.count:,} times" if fewest == lead.count else f"{fewest:,} to {lead.count:,} times"
    detail = (f"every {seconds(lead.interval)}, {times}{' each' * (len(group) > 1)} in {format_duration(max(b.span for b in group))}: {about}")
    asked: Counter[str] = Counter()
    for beacon in group:
        for server in beacon.servers:
            asked[server] += beacon.count
    finding: dict[str, object] = {
        "type": "beacon", "protocol": _protocol(lead), "severity": lead.severity, "summary": lead.title,
        "details": "; ".join([detail, *dict.fromkeys(reason for beacon in group for reason in beacon.reasons)]),
        "src": lead.client, "ts": min(b.first_seen for b in group), "evidence": [_evidence(b) for b in group],
    }
    if len(asked) == 1:
        finding["dst"] = lead.server
    else:
        finding["top_destinations"] = asked.most_common(12)
    if lead.attack:
        finding["attack"] = lead.attack
    if lead.through:
        finding["proxy"] = lead.server  # which only passed it on
    return finding


def _summary(path: Path, total_packets: int, beacons: list[Beacon], errors: list[str]) -> BeaconSummary:
    beacons = sorted(beacons, key=lambda b: (-SEVERITY_RANK[b.severity], -b.count, b.first_seen, b.client, b.server))
    findings = [_finding(group) for group in _alike(b for b in beacons if not b.expected)]
    findings.sort(key=lambda f: (-SEVERITY_RANK[str(f["severity"])], f["ts"]))
    return BeaconSummary(path=path, total_packets=total_packets, beacons=beacons, detections=findings, errors=errors)


@memoize_analysis
def analyze_beacons(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> BeaconSummary:
    traffic = _Traffic()
    total = 0
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total += 1
        ts = time_of(pkt)
        if ts is not None:
            traffic.take(pkt, ts, frame_number(pkt, total))
    errors = []
    if traffic.untracked:
        errors.append(limit_note(MAX_TRACKED_CONNECTIONS, "connections", "PCAPPER_MAX_BEACON_CONNECTIONS",
                                 f"{plural(traffic.untracked, 'packet')} of later ones not looked at for regular check-ins"))
    if traffic.requests > MAX_REQUESTS:
        errors.append(f"Only the first {MAX_REQUESTS:,} of {traffic.requests:,} requests were looked at.")
    beacons = _of_connections(traffic)
    # Without looking whether there were any lookups: a read is planned on an
    # empty capture, and what is asked only then takes a read of its own.
    tunnels = analyze_dns_traffic(path, show_status=False, packets=packets, meta=meta).tunnels
    return _summary(path, total, _lower_pages(_raise_rounds(beacons + _of_lookups(traffic, beacons, tunnels))), errors)


def beacons_over(protocol: str, path: Path, packets: list[object] | None, meta: PcapMeta | None,
                 host: str = "") -> tuple[list[dict[str, object]], list[str]]:
    """The findings on beacons that speak ``protocol`` (HTTP, TLS, DNS), for
    its own report, and what went wrong; with ``host`` only that host's. They
    stay this analysis's: ``from`` says so to the reports that ask both."""
    summary = analyze_beacons(path, show_status=False, packets=packets, meta=meta)
    found = []
    for item in summary.detections:
        ends = {item["src"], item.get("dst"), *(ip for ip, _n in item.get("top_destinations") or ())}  # type: ignore[attr-defined]
        if item["protocol"] == protocol and (not host or host in ends):
            found.append({**item, "from": "Beacon"})
    return found, summary.errors


def merge_beacon_summaries(summaries: Sequence[BeaconSummary]) -> BeaconSummary:
    """What several captures show together: a beacon that keeps its schedule
    from one capture to the next is one beacon."""
    merged: dict[tuple, Beacon] = {}
    for summary in summaries:
        for new in summary.beacons:
            key = (new.client, new.names[0] if new.names else new.site or new.server, new.through, new.proto, new.port, new.basis)
            old = merged.get(key)
            if old is None:
                merged[key] = new
                continue
            worse = new if SEVERITY_RANK[new.severity] > SEVERITY_RANK[old.severity] else old
            count, regular = old.count + new.count, old.regular + new.regular
            merged[key] = replace(
                worse, servers=list(dict.fromkeys(old.servers + new.servers)), names=list(dict.fromkeys(old.names + new.names)),
                interval=(old.interval * old.regular + new.interval * new.regular) / regular, jitter=max(old.jitter, new.jitter),
                regular=regular, intervals=old.intervals + new.intervals, count=count, span=old.span + new.span,
                first_seen=min(old.first_seen, new.first_seen), last_seen=max(old.last_seen, new.last_seen),
                connections=old.connections + new.connections, answered=old.answered + new.answered,
                sent=(old.sent * old.count + new.sent * new.count) // count,
                received=(old.received * old.count + new.received * new.count) // count,
                packets=[], timeline=[],  # a packet's number means nothing in another capture
            )
    return _summary(rollup_path(len(summaries)), sum(summary.total_packets for summary in summaries), list(merged.values()),
                    list(dict.fromkeys(error for summary in summaries for error in summary.errors)))
