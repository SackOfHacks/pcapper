"""TLS sessions: who spoke with whom under which name, what the servers chose,
the clients' fingerprints, and what does not fit: attacks on TLS itself,
something else on its port, a server on a port of its own, Tor.

Certificates are judged by :mod:`certificates`, schedules by :mod:`beacon`;
what they find is passed on here, marked as theirs."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .certificates import certificate_findings, certificate_names, session_finding
from .dns import _vt_lookup_domains, vt_lookup_candidate
from .pcap_cache import PcapMeta
from .tls_names import BROKEN_VERSIONS, OLD_VERSIONS, suite_name, version_name
from .tls_wire import HTTP_REQUEST, Heartbeat, OtherTalk, TlsSession, analyze_tls_sessions, spoken_by
from .utils import format_bytes_as_mb as size_of
from .utils import ip_object, is_public_ip, memoize_analysis, network_egress_allowed, plural, vt_api_key
from .vendor_hosts import tor_gateway, tunnel_finding, tunnel_service

# Where TLS is expected, from the first byte on or after a STARTTLS.
_USUAL_PORTS = frozenset({
    21, 25, 110, 143, 389, 443, 465, 563, 587, 636, 853, 989, 990, 992, 993, 994, 995, 1194, 1433, 2083, 2087, 2096, 3128,
    3269, 3306, 3389, 5061, 5222, 5223, 5228, 5269, 5349, 5432, 5671, 5986, 6443, 6514, 6667, 6697, 8080, 8443, 8883, 9443,
    10443,
})
_SCAN_HELLOS = 8  # so many different hellos from one client to one server


@dataclass
class TlsConversation:
    """What one client had with one server under one name."""

    client_ip: str
    server_ip: str
    server_port: int
    sni: str
    protocol: str  # "TLS", "DTLS" or "OpenVPN"
    asked: str = ""  # "host:port" that the server, a proxy, was to connect to
    session_count: int = 0
    established_count: int = 0  # both sides sent data
    packets: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    versions: Counter[str] = field(default_factory=Counter)  # that the server chose, as all that follows
    ciphers: Counter[str] = field(default_factory=Counter)
    alpn: Counter[str] = field(default_factory=Counter)
    ja3: Counter[str] = field(default_factory=Counter)
    ja4: Counter[str] = field(default_factory=Counter)
    ja4s: Counter[str] = field(default_factory=Counter)
    issuers: Counter[str] = field(default_factory=Counter)  # of its certificate; "itself"
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TlsServer:
    server_ip: str
    server_port: int
    protocol: str
    asked: str = ""  # as above
    session_count: int = 0
    established_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    names: Counter[str] = field(default_factory=Counter)
    clients: Counter[str] = field(default_factory=Counter)
    versions: Counter[str] = field(default_factory=Counter)
    ciphers: Counter[str] = field(default_factory=Counter)
    alpn: Counter[str] = field(default_factory=Counter)
    ja4s: Counter[str] = field(default_factory=Counter)
    issuers: Counter[str] = field(default_factory=Counter)  # of its certificate; "itself"
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TlsFingerprint:
    """One TLS client: a browser, a library, a piece of malware."""

    ja4: str
    session_count: int = 0
    ja3: Counter[str] = field(default_factory=Counter)  # today's browsers have another one for each session
    clients: Counter[str] = field(default_factory=Counter)
    names: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class OtherService:
    """What a client spoke on port 443 of a server instead of TLS."""

    client_ip: str
    server_ip: str
    spoken: str
    connection_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TlsSummary:
    path: Path
    total_packets: int = 0
    tls_packets: int = 0
    session_count: int = 0
    established_count: int = 0
    resumed_count: int = 0
    nameless_count: int = 0  # hellos that ask for no server name and don't hide one either
    ech_count: int = 0  # Encrypted Client Hello offered
    client_hellos: int = 0
    server_hellos: int = 0
    conversations: List[TlsConversation] = field(default_factory=list)
    servers: List[TlsServer] = field(default_factory=list)
    fingerprints: List[TlsFingerprint] = field(default_factory=list)
    others: List[OtherService] = field(default_factory=list)
    sni_counts: Counter[str] = field(default_factory=Counter)  # sessions for each, as below
    client_counts: Counter[str] = field(default_factory=Counter)
    server_counts: Counter[str] = field(default_factory=Counter)
    versions: Counter[str] = field(default_factory=Counter)
    ciphers: Counter[str] = field(default_factory=Counter)
    alpn_counts: Counter[str] = field(default_factory=Counter)  # chosen; what the client wanted where TLS 1.3 hides that
    ja3_counts: Counter[str] = field(default_factory=Counter)
    ja4_counts: Counter[str] = field(default_factory=Counter)
    ja4s_counts: Counter[str] = field(default_factory=Counter)
    alert_counts: Counter[str] = field(default_factory=Counter)
    detections: List[Dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    vt_results: Dict[str, Dict[str, object]] = field(default_factory=dict)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    def to_dict(self) -> Dict[str, object]:
        def plain(value: object) -> object:
            if isinstance(value, dict):
                return {key: plain(item) for key, item in value.items()}
            if isinstance(value, (TlsConversation, TlsServer, TlsFingerprint, OtherService)):
                return plain(vars(value))
            return [plain(item) for item in value] if isinstance(value, list) else value

        return {name: plain(value) for name, value in vars(self).items() if name != "path"} | {"path": str(self.path)}


# ---- findings ------------------------------------------------------------


def _names_of(sessions: Iterable[TlsSession], most: int = 3) -> str:
    """The servers of some sessions, by name where the client gave one."""
    names = Counter(session.wanted or "{}:{}".format(*session.place) for session in sessions)
    rest = len(names) - most
    return ", ".join(name for name, _n in names.most_common(most)) + (f" and {rest:,} more" if rest > 0 else "")


def _evidence(sessions: Sequence[TlsSession]) -> List[str]:
    prints = Counter((session.hello.ja4, session.hello.ja3) for session in sessions if session.hello and session.hello.ja3)
    return ([f"first in packet {sessions[0].packet:,}, from port {sessions[0].client_port}"]
            + [f"JA4 {ja4}, JA3 {ja3}: {plural(n, 'connection')}" for (ja4, ja3), n in prints.most_common(4)])


def _volume(sent: int, received: int) -> str:
    return f"{size_of(sent)} out, " + (f"{size_of(received)} in" if received else "no answer")


def _leaked(session: TlsSession) -> Optional[Tuple[Heartbeat, int]]:
    """The heartbeat that asks for more than was sent (Heartbleed) and how many
    bytes came back; a sealed one is known by an answer that is far too long."""
    for beat in session.heartbeats:
        back = [other.size for other in session.heartbeats if other.from_client != beat.from_client and other.packet >= beat.packet]
        # RFC 6520, 4: type, length, payload and at least 16 bytes of padding.
        if beat.asks and beat.claimed is not None and 3 + beat.claimed + 16 > beat.size:
            return beat, sum(size for size in back if size > beat.size)
        if beat.claimed is None and sum(back) > beat.size + 1024:
            return beat, sum(back)
    return None


def _heartbleed(sessions: Sequence[TlsSession]) -> List[Dict[str, object]]:
    groups: Dict[tuple, List[Tuple[TlsSession, Heartbeat, int]]] = {}
    for session in sessions:
        found = _leaked(session) if session.heartbeats else None
        if found:
            groups.setdefault((found[0].from_client, session.client, session.place), []).append((session, *found))
    out = []
    for (by_client, client, (_place, port)), group in groups.items():
        server, outside = group[0][0].server, is_public_ip(client) or group[0][0].public
        _session, first, _back = group[0]
        back = sum(size for _session, _beat, size in group)
        text = f"port {port}: a heartbeat asks for more than it brought; " + (
            f"{size_of(back)} came back, out of the {'server' if by_client else 'client'}'s memory" if back else "no answer to it")
        claim = f"says it holds {first.claimed:,} bytes, has {max(0, first.size - 19):,}" if first.claimed is not None else "encrypted"
        item = session_finding(
            "critical" if back else "high", "Heartbleed answered (CVE-2014-0160)" if back else "Heartbleed attack (CVE-2014-0160)", text,
            [session for session, _beat, _size in group], [f"heartbeat in packet {first.packet:,}: {claim}"],
            "T1190" if outside else "T1210", first.ts)
        out.append(item if by_client else {**item, "src": server, "dst": client})
    return out


def _off_tls(others: Sequence[OtherTalk]) -> List[Dict[str, object]]:
    """Port 443 of a public server used for something else: a firewall that
    lets the port through sees nothing odd, nor does a TLS proxy find a name."""
    groups: Dict[tuple, List[OtherTalk]] = {}
    for talk in others:
        spoken = spoken_by(talk.opening)
        if spoken in ("HTTP", "unknown") and len(talk.opening) > 1 and is_public_ip(talk.server) and not is_public_ip(talk.client):
            groups.setdefault((talk.client, spoken), []).append(talk)
    out = []
    for (_client, spoken), group in groups.items():
        answered = [talk for talk in group if talk.received]
        first = (answered or group)[0]
        servers = len({talk.server for talk in group})
        amount = (plural(len(group), "connection") + (f" to {servers:,} servers" if servers > 1 else "") + "; "
                  + _volume(sum(talk.sent for talk in group), sum(talk.received for talk in group)))
        where = [f"packet {first.packet:,}, from port {first.client_port}"]
        if spoken == "HTTP":
            request = HTTP_REQUEST.match(first.opening)
            asked = " ".join(part.decode("latin-1") for part in request.groups()) if request else "a request"
            out.append(session_finding("high" if answered else "warning", "HTTP in clear text on port 443",
                                       f"{asked[:60]}; {amount}", group, where, "T1571"))
        else:
            where.append(f"begins with {first.opening[:16].hex(' ')}")
            out.append(session_finding("warning" if answered else "low", "Something other than TLS on port 443",
                                       f"no protocol known here; {amount}", group, where, "T1571"))
    return out


def _gateways(sessions: Sequence[TlsSession]) -> List[Dict[str, object]]:
    groups: Dict[tuple, List[TlsSession]] = {}
    for session in sessions:
        if tor_gateway(session.wanted):
            groups.setdefault((session.client, session.wanted), []).append(session)
    out = []
    for (_client, name), group in groups.items():
        reached = any(session.established for session in group)
        text = f"{name}; {plural(len(group), 'connection')}, " + ("data both ways" if reached else "none of them completed")
        out.append(session_finding("high" if reached else "warning", "Tor service reached through a website" if reached else
                                   "Tor service asked for through a website", text, group, _evidence(group), "T1090.003"))
    return out


def _tunnels(sessions: Sequence[TlsSession]) -> List[Dict[str, object]]:
    groups: Dict[tuple, List[TlsSession]] = {}
    for session in sessions:
        if session.wanted and session.public and (service := tunnel_service(session.wanted)):
            groups.setdefault((session.client, service), []).append(session)
    out = []
    for (_client, service), group in groups.items():
        reached = any(session.established for session in group)
        amount = f"{plural(len(group), 'connection')}, {_volume(sum(s.sent for s in group), sum(s.received for s in group))}" if reached else             f"none of {plural(len(group), 'connection')} completed"
        severity, title, text = tunnel_finding((session.wanted for session in group), reached, amount)
        out.append(session_finding(severity, title, text, group, _evidence(group), "T1572"))
    return out


def _odd_ports(sessions: Sequence[TlsSession], told: Sequence[TlsSession]) -> List[Dict[str, object]]:
    """TLS to a public server on a port that nothing usual has."""
    known = {(session.client, session.server, session.server_port) for session in told}
    groups: Dict[tuple, List[TlsSession]] = {}
    for session in sessions:
        key = (session.client, session.server, session.server_port)
        if (session.carrier == "TCP" and session.hello and session.server_port not in _USUAL_PORTS and key not in known
                and is_public_ip(session.server) and not is_public_ip(session.client)):
            groups.setdefault(key, []).append(session)
    out = []
    for (_client, _server, port), group in groups.items():
        name = next((session.name for session in group if session.name and not ip_object(session.name)), "")
        reached = any(session.established for session in group)
        holder, issuer = next((certificate_names(session.chain[0]) for session in group if session.chain), ("", ""))
        text = "; ".join(part for part in (
            f"port {port}", f"asked for {name}" if name else "no name asked for", f"certificate of {holder}, issued by {issuer}" if issuer else "",
            plural(len(group), "connection"), _volume(sum(s.sent for s in group), sum(s.received for s in group)),
        ) if part)
        grave = reached and not name
        out.append(session_finding("warning" if grave else "low", "TLS on an unusual port", text, group, _evidence(group),
                                   "T1571" if grave else ""))
    return out


def _scans(sessions: Sequence[TlsSession]) -> List[Dict[str, object]]:
    """A scanner tries one version and one set of ciphers after the other; a
    browser says the same thing each time."""
    groups: Dict[tuple, List[TlsSession]] = {}
    for session in sessions:
        if session.hello:
            groups.setdefault((session.client, session.place), []).append(session)
    out = []
    for (client, (_place, port)), group in groups.items():
        kinds = {(session.hello.version, session.hello.suites) for session in group if session.hello}
        if len(kinds) < _SCAN_HELLOS:
            continue
        text = (f"{len(kinds):,} different hellos on port {port} in {plural(len(group), 'connection')}, "
                f"{sum(1 for session in group if session.refusal):,} refused: its versions and ciphers listed, or its fingerprint taken")
        outside = is_public_ip(client) or group[0].public
        out.append(session_finding("warning", "TLS scan of a server", text, group, _evidence(group),
                                   "T1595.002" if outside else "T1046"))
    return out


def _downgrades(sessions: Sequence[TlsSession]) -> List[Dict[str, object]]:
    """A server that speaks TLS 1.3 marks what it agrees on instead (RFC 8446,
    4.1.3): with a client that offered 1.3, somebody in between changed that."""
    groups: Dict[tuple, List[TlsSession]] = {}
    for session in sessions:
        if session.hello and session.answer and session.answer.downgraded and session.hello.version == 0x0304:
            groups.setdefault((session.client, session.place), []).append(session)
    return [
        session_finding("warning", "TLS 1.3 downgraded on the way",
                        f"the client offered TLS 1.3, which the server speaks, yet they agreed on {group[0].version}; "
                        f"{plural(len(group), 'connection')} to {_names_of(group)}", group, _evidence(group), "T1557")
        for group in groups.values()
    ]


def _old_choices(sessions: Sequence[TlsSession]) -> List[Dict[str, object]]:
    """Versions and ciphers that no longer protect, as the servers chose them."""
    out = []

    def tell(severity: str, title: str, of: Callable[[TlsSession], str]) -> None:
        group = [session for session in sessions if of(session)]
        if group:
            kinds: Dict[str, List[TlsSession]] = {}
            for session in group:
                kinds.setdefault(of(session), []).append(session)
            text = "; ".join(f"{kind} chosen by {_names_of(some, 2)}" for kind, some in sorted(kinds.items(), key=lambda kv: -len(kv[1]))[:4])
            out.append(session_finding(severity, title, text, group, [
                f"{kind}: {plural(len(some), 'connection')}, first in packet {some[0].answer_packet:,}" for kind, some in kinds.items()]))

    tell("warning", "Broken SSL version in use", lambda s: s.version if s.version in BROKEN_VERSIONS else "")
    tell("low", "Outdated TLS version in use", lambda s: s.version if s.version in OLD_VERSIONS else "")
    tell("warning", "Cipher without protection in use", lambda s: _suite(s) if _weakness(_suite(s)) == 2 else "")
    tell("low", "Outdated cipher in use", lambda s: _suite(s) if _weakness(_suite(s)) == 1 else "")
    return out


def _suite(session: TlsSession) -> str:
    return suite_name(session.answer.suite) if session.answer and session.answer.suite else ""


def _weakness(suite: str) -> int:
    """2: whoever listens reads or forges it; 1: attacks are known; 0: fine."""
    if any(word in suite for word in ("_NULL_", "_anon_", "EXPORT", "_DES_CBC_", "_DES40_")) and suite != "TLS_NULL_WITH_NULL_NULL":
        return 2
    return int("_RC4_" in suite or "_3DES_" in suite)


def _refusals(sessions: Sequence[TlsSession]) -> List[Dict[str, object]]:
    """Handshakes that one side broke off, but for the certificate's sake."""
    groups: Dict[tuple, List[TlsSession]] = {}
    for session in sessions:
        refusal = session.refusal
        if refusal and not session.certificate_refused:
            groups.setdefault((refusal.from_client, refusal.name), []).append(session)
    out = []
    for (by_client, reason), group in groups.items():
        text = f"{reason}, said the {'client' if by_client else 'server'}; {plural(len(group), 'connection')} to {_names_of(group)}"
        offered = Counter(version_name(session.hello.version) for session in group if session.hello)
        out.append(session_finding("low", "TLS handshake refused", text, group,
                                   _evidence(group)[:1] + [f"offered: {', '.join(name for name, _n in offered.most_common(4))}"]))
    return out


# ---- the capture ---------------------------------------------------------


def _seen(row: Union[TlsConversation, TlsServer, TlsFingerprint, OtherService], first: Optional[float], last: Optional[float]) -> None:
    for ts in (first, last):
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)


def _add(summary: TlsSummary, sessions: Sequence[TlsSession]) -> None:
    """The sessions, counted into the rows of the summary."""
    conversations: Dict[tuple, TlsConversation] = {}
    servers: Dict[tuple, TlsServer] = {}
    fingerprints: Dict[str, TlsFingerprint] = {}
    for session in sessions:
        hello, answer, name = session.hello, session.answer, session.name
        ends = (session.server, session.server_port, session.protocol)
        asked = "{}:{}".format(*session.asked) if session.asked else ""
        row = conversations.setdefault((session.client, name, asked, *ends), TlsConversation(session.client, *ends[:2], name, ends[2], asked))
        server = servers.setdefault((asked, *ends), TlsServer(*ends, asked))
        chosen = answer.alpn if answer else ""
        if not chosen and hello and hello.alpn and answer and answer.version in (0x0304, 0xFEFC):
            chosen = hello.alpn[0]
        for one in (row, server):
            one.session_count += 1
            one.established_count += session.established
            one.client_bytes += session.sent
            one.server_bytes += session.received
            _seen(one, session.first, session.last)
            for counter, value in ((one.versions, session.version), (one.ciphers, _suite(session)), (one.alpn, chosen),
                                   (one.ja4s, answer.ja4s if answer else ""),
                                   (one.issuers, certificate_names(session.chain[0])[1] if session.chain else "")):
                if value:
                    counter[value] += 1
        row.packets += session.packets
        server.clients[session.client] += 1
        summary.client_counts[session.client] += 1
        summary.server_counts[session.asked[0] if session.asked else session.server] += 1
        if name:
            server.names[name] += 1
            summary.sni_counts[name] += 1
        if hello:
            summary.client_hellos += 1
            summary.ech_count += hello.ech
            summary.nameless_count += not name and not hello.ech
            if hello.ja3:
                row.ja3[hello.ja3] += 1
                row.ja4[hello.ja4] += 1
                client = fingerprints.setdefault(hello.ja4, TlsFingerprint(hello.ja4))
                client.session_count += 1
                client.ja3[hello.ja3] += 1
                client.clients[session.client] += 1
                if name:
                    client.names[name] += 1
                _seen(client, session.first, session.last)
        summary.server_hellos += answer is not None
        summary.established_count += session.established
        summary.resumed_count += session.resumed
        for alert in session.alerts:
            if alert.code:
                summary.alert_counts[f"{'client' if alert.from_client else 'server'}: {alert.name}"] += 1
    summary.session_count = len(sessions)
    summary.conversations = sorted(conversations.values(), key=lambda row: -row.session_count)
    summary.servers = sorted(servers.values(), key=lambda row: (-row.session_count, -row.client_bytes - row.server_bytes))
    summary.fingerprints = sorted(fingerprints.values(), key=lambda row: -row.session_count)
    for row in summary.servers:
        summary.versions.update(row.versions)
        summary.ciphers.update(row.ciphers)
        summary.alpn_counts.update(row.alpn)
        summary.ja4s_counts.update(row.ja4s)
    for client in summary.fingerprints:
        summary.ja3_counts.update(client.ja3)
        summary.ja4_counts[client.ja4] += client.session_count


def _add_others(summary: TlsSummary, others: Sequence[OtherTalk]) -> None:
    rows: Dict[tuple, OtherService] = {}
    for talk in others:
        spoken = spoken_by(talk.opening)
        row = rows.setdefault((talk.client, talk.server, spoken), OtherService(talk.client, talk.server, spoken))
        row.connection_count += 1
        row.client_bytes += talk.sent
        row.server_bytes += talk.received
        _seen(row, talk.first, talk.last)
    summary.others = sorted(rows.values(), key=lambda row: -row.connection_count)


def _reputation(summary: TlsSummary) -> List[Dict[str, object]]:
    """What VirusTotal says of the public names that were asked for."""
    if not network_egress_allowed():
        summary.errors.append("VirusTotal lookups skipped: network egress is disabled.")
        return []
    key = vt_api_key()
    if not key:
        summary.errors.append("VT_API_KEY is not set; skipping VirusTotal lookups.")
        return []
    names = [name for name, _n in summary.sni_counts.most_common() if vt_lookup_candidate(name)][:80]
    summary.vt_results, errors = _vt_lookup_domains(names, key) if names else ({}, [])
    summary.errors += errors
    out: List[Dict[str, object]] = []
    for name, info in summary.vt_results.items():
        bad, doubtful = (int(str(info.get(kind) or 0)) for kind in ("malicious", "suspicious"))
        rows = [row for row in summary.conversations if row.sni == name]
        if rows and (bad or doubtful):
            out.append({
                "severity": "high" if bad else "warning", "summary": "Server name known to VirusTotal",
                "details": f"{name}: {plural(bad, 'engine')} call it malicious, {doubtful:,} suspicious",
                "src": rows[0].client_ip, "dst": rows[0].server_ip, "ts": rows[0].first_seen,
                "evidence": [str(info["report_url"])] if info.get("report_url") else [],
            })
    return out


@memoize_analysis
def analyze_tls(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
    vt_lookup: bool = False,
    target_ip: Optional[str] = None,
    hostname_query: Optional[str] = None,
    port_filter: Optional[int] = None,
    search_query: Optional[str] = None,
) -> TlsSummary:
    """The TLS sessions of a capture; with a filter, those that fit it."""
    from .beacon import beacons_over

    reading = analyze_tls_sessions(path, show_status=show_status, packets=packets, meta=meta)
    summary = TlsSummary(path, reading.total_packets, reading.tls_packets, errors=list(reading.errors))
    address = (target_ip or "").strip()
    host, words = (hostname_query or "").strip().lower(), (search_query or "").strip().lower()

    def fits(talk: Union[TlsSession, OtherTalk]) -> bool:
        ends = (talk.client, talk.server)
        asked = "" if isinstance(talk, OtherTalk) or not talk.asked else "{}:{}".format(*talk.asked)
        if (address and address not in (*ends, asked.rpartition(":")[0])) or (
                port_filter and f"{port_filter}" not in (f"{talk.client_port}", f"{talk.server_port}", asked.rpartition(":")[2])):
            return False
        if isinstance(talk, OtherTalk):
            return not host and (not words or words in " ".join((*ends, talk.opening.decode("latin-1").lower())))
        if host and host not in talk.name and host not in asked and host not in ends:
            return False
        hello, own = talk.hello, certificate_names(talk.chain[0]) if talk.chain else ()
        told = (*ends, f"{talk.server_port}", talk.name, asked, talk.version, _suite(talk), *own,
                *((hello.ja3, hello.ja4, *hello.alpn) if hello else ()))
        return not words or words in " ".join(told).lower()

    sessions = [session for session in reading.sessions if fits(session)]
    others = [talk for talk in reading.others if fits(talk)]
    if len(sessions) != len(reading.sessions):
        summary.tls_packets = sum(session.packets for session in sessions)
    _add(summary, sessions)
    _add_others(summary, others)
    about, told = certificate_findings(sessions)
    check_ins, beacon_errors = beacons_over("TLS", path, packets, meta, address)
    found = _heartbleed(sessions) + _off_tls(others) + _gateways(sessions) + _tunnels(sessions) + _odd_ports(sessions, told) + _scans(sessions)
    found += _downgrades(sessions) + _old_choices(sessions) + _refusals(sessions)
    found += [{**item, "from": "Certificates"} for item in about]
    left = {(session.client, session.server) for session in sessions}
    found += [item for item in check_ins if (item["src"], item.get("dst")) in left]
    summary.errors += [error for error in beacon_errors if error not in summary.errors]
    summary.detections = found + (_reputation(summary) if vt_lookup else [])
    times = [ts for talk in (*sessions, *others) for ts in (talk.first, talk.last) if ts is not None]
    summary.first_seen, summary.last_seen = min(times, default=None), max(times, default=None)
    return summary
