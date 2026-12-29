"""RDP: who connected to which desktop and as whom, the protection the two agreed
on, what the client tells about itself where no TLS hides it, and how the logons
went as far as the messages show it: guessed passwords, sessions from the
internet, the channel that BlueKeep needs.

MS-RDPBCGR (connection, negotiation, client data), MS-CSSP (NLA), MS-RDPEUDP."""

from __future__ import annotations

import locale
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .certificates import certificate_names
from .logon_tries import Try, guessing_findings
from .pcap_cache import PcapMeta
from .talks import End, Origin, OtherService, Talk, finding, others_of, read_talks, seen
from .tls_wire import analyze_tls_sessions
from .utils import env_int, fan_out, is_outside, is_public_ip, memoize_analysis, plural, some, text_of
from .utils import format_bytes_as_mb as size_of

RDP_TCP_PORTS = frozenset({3389, 3388, 3390})
_HOME = frozenset({3389})
_MAX_SESSIONS = env_int("PCAPPER_MAX_RDP_SESSIONS", 50_000, minimum=1)

_COOKIE = re.compile(rb"Cookie: mstshash=([^\r\n]{0,255})\r\n")
_ROUTING = re.compile(rb"Cookie: msts=(\d{1,10})\.(\d{1,5})\.\d+\r\n")
# The protocols of a negotiation, the strongest last; 0 is RDP's own security.
_TLS, _NLA, _RDSTLS, _NLA_EX, _ENTRA = 1, 2, 4, 8, 16
_NAMES = ((_TLS, "TLS"), (_NLA, "NLA"), (_RDSTLS, "RDSTLS"), (_NLA_EX, "NLA"), (_ENTRA, "Entra ID"))
_OWN = "RDP's own"
_FAILURES = {1: "TLS required", 2: "TLS not allowed", 3: "no certificate on the server", 4: "inconsistent request", 5: "NLA required",
             6: "TLS with a user's certificate required"}
_RESTRICTED_ADMIN, _TAKES_RESTRICTED_ADMIN = 0x01, 0x08  # flags of a request and of its answer
_ENCRYPTION = {0: "none", 1: "RC4 40 bits", 2: "RC4 128 bits", 8: "RC4 56 bits", 16: "FIPS 140 (3DES)"}

# Builds of Windows, as its own client names them.
_BUILDS = {
    2195: "Windows 2000", 2600: "Windows XP", 3790: "Windows Server 2003", 6000: "Windows Vista", 6001: "Windows Vista SP1", 6002: "Windows Vista SP2",
    7600: "Windows 7", 7601: "Windows 7 SP1", 9200: "Windows 8", 9600: "Windows 8.1", 10240: "Windows 10 1507", 10586: "Windows 10 1511",
    14393: "Windows 10 1607", 15063: "Windows 10 1703", 16299: "Windows 10 1709", 17134: "Windows 10 1803", 17763: "Windows 10 1809",
    18362: "Windows 10 1903", 18363: "Windows 10 1909", 19041: "Windows 10 2004", 19042: "Windows 10 20H2", 19043: "Windows 10 21H1",
    19044: "Windows 10 21H2", 19045: "Windows 10 22H2", 20348: "Windows Server 2022", 22000: "Windows 11 21H2", 22621: "Windows 11 22H2",
    22631: "Windows 11 23H2", 26100: "Windows 11 24H2", 26200: "Windows 11 25H2",
}
_SMALL = 6_000  # bytes at most from a server that turned a logon down: its certificate, three answers
_LOGON_SCREEN = 1_000_000  # bytes at most of the screen that asks for a password
_BRIEF, _BACK_AGAIN = 60.0, 20  # seconds, connections


@dataclass
class RdpLogon:
    """The connections of one client to one server that went alike."""

    client: str
    server: str
    server_port: int
    account: str  # as the client's cookie names it, cut to nine characters by older ones
    security: str  # what the server chose; empty: no answer
    logon: str  # accepted, refused, not readable, none
    session_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    datagram_bytes: int = 0  # over UDP between the two
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class RdpClient:
    """What a client says about itself, where nothing hides it."""

    address: str
    name: str
    build: int
    system: str
    keyboard: str
    screen: str
    channels: Tuple[str, ...]
    product: str = ""
    session_count: int = 0


@dataclass
class RdpServer:
    address: str
    port: int
    names: Counter[str] = field(default_factory=Counter)  # by its certificate
    securities: Counter[str] = field(default_factory=Counter)
    refusals: Counter[str] = field(default_factory=Counter)
    session_count: int = 0
    clients: Counter[str] = field(default_factory=Counter)


@dataclass
class RdpConnection:
    packet: int
    ts: Optional[float]
    client: str
    client_port: int
    server: str
    server_port: int
    account: str
    asked: str
    security: str
    logon: str
    client_bytes: int
    server_bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    routed_to: str = ""  # the host behind a load balancer, by its cookie


@dataclass
class RdpSummary:
    path: Path
    total_packets: int = 0
    rdp_packets: int = 0  # with something in them
    session_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    datagram_count: int = 0
    datagram_bytes: int = 0
    logons: List[RdpLogon] = field(default_factory=list)
    clients: List[RdpClient] = field(default_factory=list)
    servers: List[RdpServer] = field(default_factory=list)
    connections: List[RdpConnection] = field(default_factory=list)
    others: List[OtherService] = field(default_factory=list)
    client_counts: Counter[str] = field(default_factory=Counter)  # sessions
    server_counts: Counter[str] = field(default_factory=Counter)
    detections: List[dict] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _names(mask: int) -> str:
    return ", ".join(dict.fromkeys(name for bit, name in _NAMES if mask & bit)) or _OWN


def _negotiation(tpdu: bytes) -> Tuple[int, int, int, bytes]:
    """(kind, flags, value, what stands before it) of the last eight bytes of a
    connection request or confirm; kind 0: there is none, or one with an old
    meaning. A request may carry a correlation ID behind it."""
    at = len(tpdu)
    if at >= 36 and tpdu[at - 36] == 6 and tpdu[at - 34:at - 32] == b"\x24\0":
        at -= 36
    part = tpdu[at - 8:at]
    if at < 8 or len(part) < 8 or part[0] not in (1, 2, 3) or part[2:4] != b"\x08\0":
        return 0, 0, 0, tpdu[:at]
    return part[0], part[1], int.from_bytes(part[4:], "little"), tpdu[:at - 8]


def client_data(data: bytes) -> Dict[int, bytes]:
    """The blocks of a conference request, by type: 0xC001 core, 0xC002
    security, 0xC003 channels; or 0x0C01 ... of the server's answer."""
    out: Dict[int, bytes] = {}
    start = max(data.find(b"Duca"), data.find(b"McDn"))
    if start < 0:
        return out
    at = start + 4
    at += 2 if data[at:at + 1] >= b"\x80" else 1  # its length, in PER
    while at + 4 <= len(data):
        kind, size = int.from_bytes(data[at:at + 2], "little"), int.from_bytes(data[at + 2:at + 4], "little")
        if size < 4 or kind & 0xFF00 not in (0xC000, 0x0C00) or not kind & 0xFF:
            break
        out.setdefault(kind, data[at + 4:at + size])
        at += size
    return out


def _wide(data: bytes) -> str:
    return data.decode("utf-16-le", errors="replace").split("\0")[0].strip()


def _keyboard(layout: int) -> str:
    """A layout by the language in its lower half ("ru_RU")."""
    return locale.windows_locale.get(layout & 0xFFFF, f"0x{layout:08X}") if layout else ""


class _Session(Talk):
    """One TCP connection."""

    def __init__(self, client: End, server: End) -> None:
        super().__init__(client, server)
        self.requested: Optional[int] = None  # protocols; None: the client asked for none
        self.asked = False  # a connection request was seen
        self.flags = self.answer_flags = 0
        self.account = self.routed_to = ""
        self.selected: Optional[int] = None
        self.failure = 0
        self.confirmed = False
        self.core = b""
        self.channels: Tuple[str, ...] = ()
        self.channel_packet: Origin = (0, None)
        self.method: Optional[int] = None  # of RDP's own encryption
        self.records = {True: 0, False: 0}  # encrypted ones of the client and of the server
        self.newer: Optional[bool] = None  # TLS 1.3, which encrypts the end of the handshake, too
        self._last_record = 0
        self._buffers = {True: bytearray(), False: bytearray()}
        self._torn = {True: False, False: False}

    @property
    def is_rdp(self) -> bool:
        return self.asked or self.confirmed

    def says(self, end: End, data: bytes, origin: Origin) -> None:
        by_client = self.by_client(end)
        if self._torn[by_client]:
            return
        buffer = self._buffers[by_client]
        buffer += data
        while len(buffer) >= 5:
            if buffer[0] == 3 and buffer[1] == 0:  # TPKT
                size = int.from_bytes(buffer[2:4], "big")
                if size < 7:
                    self._torn[by_client] = True
                    return
            elif 20 <= buffer[0] <= 24 and buffer[1] == 3:  # a TLS record
                size = 5 + int.from_bytes(buffer[3:5], "big")
                self._record(by_client, buffer[0], size, len(buffer))
                if len(buffer) >= size:
                    del buffer[:size]
                    continue
                return
            elif buffer[0] & 3 == 0 and self.is_rdp:  # fast path: screen and keys
                size = buffer[1] if buffer[1] < 0x80 else (buffer[1] & 0x7F) << 8 | buffer[2]
                size = max(size, 2)
            else:
                self._torn[by_client] = True
                buffer.clear()
                return
            if len(buffer) < size:
                return
            if buffer[0] == 3:
                self._message(by_client, bytes(buffer[4:size]), origin)
            del buffer[:size]

    def misses(self, end: End, count: int, origin: Origin) -> None:
        self._buffers[self.by_client(end)].clear()
        self._torn[self.by_client(end)] = True

    def _record(self, by_client: bool, kind: int, size: int, have: int) -> None:
        if have < size:
            return
        if kind == 23:
            if not by_client and self.newer is None:
                self.newer = self._last_record == 20
            self.records[by_client] += 1
        if not by_client:
            self._last_record = kind

    def _message(self, by_client: bool, tpdu: bytes, origin: Origin) -> None:
        kind = tpdu[1] & 0xF0 if len(tpdu) > 1 else 0
        if by_client and kind == 0xE0:
            what, flags, value, before = _negotiation(tpdu)
            cookie, routed = _COOKIE.search(before), _ROUTING.search(before)
            # The same start opens connections to PLCs (S7, MMS) on port 102.
            self.asked = self.asked or what == 1 or bool(cookie or routed) or self.server_port in _HOME
            if what == 1:
                self.requested, self.flags = value, flags
            if cookie:
                self.account = text_of(cookie[1]).strip()[:120]
            if routed:
                address, port = int(routed[1]), int(routed[2])
                self.routed_to = ".".join(str(part) for part in address.to_bytes(4, "little")) + f":{int.from_bytes(port.to_bytes(2, 'little'), 'big')}" \
                    if address < 1 << 32 and port < 1 << 16 else ""
        elif not by_client and kind == 0xD0 and self.asked:
            what, self.answer_flags, value, _before = _negotiation(tpdu)
            self.confirmed = True
            if what == 3:
                self.failure = value
            else:
                self.selected = value if what == 2 else 0
        elif kind == 0xF0 and tpdu[3:5] in (b"\x7f\x65", b"\x7f\x66"):
            blocks = client_data(tpdu)
            if by_client:
                self.core = blocks.get(0xC001, b"")
                network = blocks.get(0xC003, b"")
                count = min(int.from_bytes(network[:4], "little"), 31)
                self.channels = tuple(name for name in (
                    network[4 + 12 * n:12 + 12 * n].split(b"\0")[0].decode("latin-1") for n in range(count)) if name)
                self.channel_packet = origin
            elif 0x0C02 in blocks:
                self.method = int.from_bytes(blocks[0x0C02][:4], "little")

    # ---- what it came to ---------------------------------------------------

    @property
    def security(self) -> str:
        if self.selected is None:
            return ""
        if self.selected:
            return "NLA" if self.selected & (_NLA | _NLA_EX) else _names(self.selected)
        return _OWN + (f", {_ENCRYPTION.get(self.method, f'method {self.method}')}" if self.method is not None else "")

    @property
    def logon(self) -> str:
        """With NLA the client proves its password before anything else: in its
        first two messages. A server that takes it goes on to the session, one
        that doesn't ends the connection."""
        if not self.confirmed or self.failure or not self.sent:
            return "none"
        if not self.selected or not self.selected & (_NLA | _NLA_EX) or any(self._torn.values()):
            return "not readable"
        asked = self.records[True] - bool(self.newer)
        if asked >= 5 and self.received > _SMALL // 2 or self.received > 4 * _SMALL:
            return "accepted"
        if asked < 2:
            return "none"
        return "refused" if self.closed_by and self.received <= _SMALL and asked <= 4 else "not readable"

    def about(self) -> Optional[RdpClient]:
        core = self.core
        if len(core) < 56:
            return None
        build = int.from_bytes(core[16:20], "little")
        product = _wide(core[142:206]) if len(core) >= 206 else ""
        return RdpClient(
            self.client, _wide(core[20:52]), build, _BUILDS.get(build, ""), _keyboard(int.from_bytes(core[12:16], "little")),
            f"{int.from_bytes(core[4:6], 'little')}x{int.from_bytes(core[6:8], 'little')}", self.channels, product[:60])


class _Datagrams:
    """RDP over UDP: a flow counts from its SYN on (MS-RDPEUDP 3.1.5.1.1)."""

    def __init__(self) -> None:
        self.flows: Dict[tuple, list] = {}  # client, server, their ports: datagrams, bytes, first, last

    def feed(self, segment: tuple, origin: Origin) -> None:
        _is_tcp, src, dst, sport, dport, _seq, _flags, data, _lost = segment
        key, back = (src, dst, sport, dport), (dst, src, dport, sport)
        row = self.flows.get(key) or self.flows.get(back)
        if row is None:
            if data[:4] != b"\xff\xff\xff\xff" or len(data) < 1132 or not int.from_bytes(data[6:8], "big") & 1 or len(self.flows) > _MAX_SESSIONS:
                return
            row = self.flows[key] = [0, 0, origin[1], origin[1]]
        row[0] += 1
        row[1] += len(data)
        if origin[1] is not None:
            row[3] = max(row[3] or origin[1], origin[1])


# ---- what it amounts to ---------------------------------------------------


def _grouped(sessions: Sequence[_Session], *names: str) -> List[List[_Session]]:
    groups: Dict[tuple, List[_Session]] = {}
    for session in sessions:
        groups.setdefault(tuple(getattr(session, name) for name in names), []).append(session)
    return list(groups.values())


def _place(session: _Session) -> str:
    return session.server if session.server_port == 3389 else f"{session.server}:{session.server_port}"


def _guessing(sessions: Sequence[_Session]) -> List[dict]:
    tries = [Try(session.client, session.server, session.logon == "accepted", session.account or None, None, session.packet, session.first)
             for session in sessions if session.logon in ("accepted", "refused")]
    vain = Counter((one.client, one.server) for one in tries if not one.accepted)
    # A user's own client asks for the certificate first, then again to log on:
    # one or two refusals before a session are nothing.
    tries = [one for one in tries if vain[(one.client, one.server)] >= 5]
    return guessing_findings("RDP", tries, "logon", "read from the number of messages with NLA")


def _exposure(sessions: Sequence[_Session]) -> List[dict]:
    out = []
    outside = [session for session in sessions if session.confirmed and is_public_ip(session.client) and not is_public_ip(session.server)]
    for group in _grouped(outside, "server", "server_port"):
        inside = [session for session in group if session.logon == "accepted" or not session.failure and session.received > 4 * _SMALL]
        clients = len({session.client for session in group})
        who = f"{plural(len(group), 'connection')} from {plural(clients, 'public address', 'public addresses')} to port {group[0].server_port}"
        if inside:
            sure = any(session.logon == "accepted" or session.received > _LOGON_SCREEN for session in inside)
            out.append(finding("high" if sure else "warning", "RDP session from the internet", inside, f"{plural(len(inside), 'session')} with "
                               f"{size_of(sum(session.received for session in inside))} of screen; {who}"
                               + ("" if any(session.logon == "accepted" for session in inside) else "; without NLA the capture doesn't show whether "
                                  "anyone logged on"), "T1133" if sure else ""))
        else:
            out.append(finding("warning", "RDP answers the internet", group, f"{who}, no session"))
    return out


def _weaknesses(sessions: Sequence[_Session]) -> List[dict]:
    out = []
    for group in _grouped([session for session in sessions if session.confirmed and not session.failure], "server", "server_port"):
        own = [session for session in group if session.selected == 0]
        if own:
            methods = [_ENCRYPTION[session.method] for session in own if session.method in _ENCRYPTION]
            bare = "none" in methods
            out.append(finding("warning", "RDP without TLS", own, f"{_place(own[0])} uses RDP's own security" + (f" ({some(dict.fromkeys(methods))})" if methods else "")
                               + (": nothing is encrypted" if bare else ", which doesn't prove who the server is: whoever is on the way can take its place")))
        alone = [session for session in group if session.selected == _TLS and (session.requested or 0) & _NLA]
        if alone:
            out.append(finding("low", "RDP without NLA", alone, f"{_place(alone[0])} was offered NLA and chose TLS alone: it shows its logon screen to "
                               "whoever asks"))
    return out


def _odd(sessions: Sequence[_Session]) -> List[dict]:
    out = []
    keen = [session for session in sessions if any(name.upper() == "MS_T120" for name in session.channels)]
    for group in _grouped(keen, "client", "server"):
        first = min(group, key=lambda session: session.packet)
        technique = "T1190" if is_outside(first.client, first.server) or is_outside(first.server, first.client) else "T1210"
        out.append(finding("high", "BlueKeep channel asked for over RDP", group,
                           f"the client binds MS_T120, which only the server may use (CVE-2019-0708); {plural(len(group), 'connection')}, "
                           f"channels {', '.join(first.channels[:6])}", technique, origin=first.channel_packet))
    for group in _grouped([session for session in sessions if session.flags & _RESTRICTED_ADMIN], "client", "server"):
        taken = any(session.answer_flags & _TAKES_RESTRICTED_ADMIN for session in group)
        out.append(finding("low", "RDP in Restricted Admin mode", group, f"{plural(len(group), 'connection')} to {_place(group[0])} ask for it, the server "
                           + ("allows it" if taken else "doesn't say that it allows it") + ": in this mode the hash of a password is enough to log on"))
    brief = [session for session in sessions if session.logon == "not readable" and session.closed_by and session.sent > 1_000 and session.received > 1_000
             and session.first is not None and session.last is not None and session.last - session.first < _BRIEF]
    for group in _grouped(brief, "client", "server"):
        if len(group) >= _BACK_AGAIN:
            accounts = list(dict.fromkeys(session.account for session in group if session.account))
            longest = max((session.last or 0.0) - (session.first or 0.0) for session in group)
            out.append(finding("warning", "Many short RDP connections", group, f"{plural(len(group), 'connection')} to {_place(group[0])}, none longer than "
                               f"{max(1, round(longest))} s" + (f", as {some(accounts, 4)}" if accounts else "") + "; without NLA the capture doesn't show "
                               "how the logons went", "T1110"))
    borrowed = {80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 25: "SMTP", 21: "FTP", 8080: "HTTP"}
    for group in _grouped([session for session in sessions if session.server_port not in RDP_TCP_PORTS and is_outside(session.server, session.client)
                           and not is_public_ip(session.client)], "client", "server", "server_port"):
        port = group[0].server_port
        out.append(finding("warning" if port in borrowed else "low", "RDP on an unusual port", group,
                           f"port {port}" + (f", where {borrowed[port]} belongs" if port in borrowed else "") + f"; {plural(len(group), 'connection')}, "
                           f"{size_of(sum(one.sent for one in group))} out, {size_of(sum(one.received for one in group))} in",
                           "T1571" if port in borrowed else ""))
    return out


def _add(summary: RdpSummary, sessions: Sequence[_Session], datagrams: _Datagrams, names: Dict[tuple, str]) -> None:
    logons: Dict[tuple, RdpLogon] = {}
    servers: Dict[tuple, RdpServer] = {}
    clients: Dict[tuple, RdpClient] = {}
    for session in sessions:
        place = (session.server, session.server_port)
        key = (session.client, *place, session.account, session.security or (f"refused: {_FAILURES.get(session.failure, session.failure)}" if session.failure else ""),
               session.logon)
        row = logons.setdefault(key, RdpLogon(*key))
        row.session_count += 1
        row.client_bytes += session.sent
        row.server_bytes += session.received
        server = servers.setdefault(place, RdpServer(*place))
        server.session_count += 1
        server.clients[session.client] += 1
        if session.security:
            server.securities[session.security] += 1
        if session.failure:
            server.refusals[_FAILURES.get(session.failure, f"code {session.failure}")] += 1
        if place in names:
            server.names[names[place]] += 1
        about = session.about()
        if about:
            known = clients.setdefault((about.address, about.name, about.build, about.keyboard, about.channels), about)
            known.session_count += 1
        for one in (row, summary):
            seen(one, session.first, session.last)
        summary.client_counts[session.client] += 1
        summary.server_counts[session.server] += 1
        summary.rdp_packets += session.packets
        summary.client_bytes += session.sent
        summary.server_bytes += session.received
        summary.connections.append(RdpConnection(
            session.packet, session.first, session.client, session.client_port, *place, session.account,
            "" if session.requested is None else _names(session.requested), key[4], session.logon, session.sent, session.received, session.first,
            session.last, session.routed_to))
    for (client, address, _sport, port), (count, size, first, last) in datagrams.flows.items():
        summary.datagram_count += count
        summary.datagram_bytes += size
        seen(summary, first, last)
        row = next((row for row in logons.values() if (row.client, row.server) == (client, address)), None)
        if row is None:
            key = (client, address, port, "", "over UDP alone", "not readable")
            row = logons.setdefault(key, RdpLogon(*key))
            row.session_count += 1
            summary.client_counts[client] += 1
            summary.server_counts[address] += 1
        row.datagram_bytes += size
        seen(row, first, last)
    summary.session_count = len(sessions)
    summary.logons = sorted(logons.values(), key=lambda row: (-row.client_bytes - row.server_bytes - row.datagram_bytes, row.client, row.server))
    summary.servers = sorted(servers.values(), key=lambda row: (-row.session_count, row.address))
    summary.clients = sorted(clients.values(), key=lambda row: (-row.session_count, row.address))


def _opens(data: bytes, _sport: int, _dport: int) -> bool:
    """A connection request with what only RDP puts into it. The same frame
    opens connections to PLCs."""
    if data[:2] != b"\x03\0" or len(data) < 11 or data[5] != 0xE0:
        return False
    return b"Cookie: mst" in data[11:40] or _negotiation(data[4:int.from_bytes(data[2:4], "big")])[0] == 1


@fan_out
@memoize_analysis
def analyze_rdp(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> RdpSummary:
    datagrams = _Datagrams()
    reading = read_talks(path, _Session, _HOME, _opens, limit=_MAX_SESSIONS, limit_name="PCAPPER_MAX_RDP_SESSIONS", name="RDP",
                         packets=packets, meta=meta, show_status=show_status, other=datagrams.feed)
    # A server's certificate is made out to its own name.
    names = {(session.server, session.server_port): certificate_names(session.chain[0])[0]
             for session in analyze_tls_sessions(path, show_status=False, packets=packets, meta=meta).sessions if session.chain}
    summary = RdpSummary(path, reading.total_packets, errors=reading.errors)
    sessions: List[_Session] = [talk for talk in reading.talks if talk.is_rdp]
    _add(summary, sessions, datagrams, names)
    summary.others, strange = others_of([talk for talk in reading.talks if not talk.is_rdp], 3389, "RDP")
    summary.detections = _guessing(sessions) + _exposure(sessions) + _odd(sessions) + _weaknesses(sessions) + strange
    return summary
