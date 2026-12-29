"""TeamViewer: which hosts run it, in which version and under which ID, how it
reaches its servers -- by its own protocol on port 5938, or inside HTTP or TLS
where a firewall closes that -- and sessions straight from host to host.

Its commands start with 17 24, a command byte and their length; a session's
data with 11 30. Text in them is shifted one bit to the right."""

from __future__ import annotations

import base64
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlsplit

from . import dns_wire
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .tls_wire import analyze_tls_sessions
from .transport import sender_serves
from .utils import env_int, format_bytes_as_mb, is_public_ip, memoize_analysis, plural, safe_float, some, transport_of

TEAMVIEWER_PORT = 5938
_COMMAND, _DATA = b"\x17\x24", b"\x11\x30"
_REQUESTS = (b"GET /din.aspx?", b"GET /dout.aspx?", b"POST /din.aspx?", b"POST /dout.aspx?")
# Names that the program itself asks for; www.teamviewer.com is a visitor.
_SERVERS = re.compile(r"^(?:(?:master|router|ping)[\w-]*\.teamviewer\.com|(?:[\w-]+\.)*dyngate\.com)$", re.IGNORECASE)
_MAX_SESSIONS = env_int("PCAPPER_MAX_TEAMVIEWER_SESSIONS", 20000, minimum=100)


@dataclass
class TeamviewerSession:
    """Connections of one kind between two hosts."""

    client: str
    server: str
    server_port: int
    way: str  # "own protocol", "HTTP", "TLS", "direct (UDP)"
    name: str = ""  # of the server
    session_count: int = 0
    packets: int = 0
    sent_bytes: int = 0  # client to server
    received_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TeamviewerHost:
    """A host that runs the program."""

    address: str
    versions: Counter[str] = field(default_factory=Counter)
    systems: Counter[str] = field(default_factory=Counter)  # as the program names it
    ids: set[str] = field(default_factory=set)  # its number, by which others reach it
    replies: Counter[str] = field(default_factory=Counter)  # words of its server, such as BLOCKED
    lookups: Counter[str] = field(default_factory=Counter)
    unanswered_lookup_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class TeamviewerSummary:
    path: Path
    total_packets: int = 0
    tv_packets: int = 0
    hosts: list[TeamviewerHost] = field(default_factory=list)
    sessions: list[TeamviewerSession] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _seen(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)  # type: ignore[attr-defined]


def _is_command(data: bytes) -> bool:
    """A whole command, by its length: Modbus numbers its requests, and gets to
    17 24 as well."""
    return len(data) >= 5 and data[:2] == _COMMAND and data[2] != 0 and 5 + int.from_bytes(data[3:5], "little") <= len(data)


def _text(data: bytes) -> str:
    """The text of a command, or of a session's data block."""
    body = data[24 if data[:2] == _DATA else 5 :]
    return bytes((byte << 1 | after >> 7) & 0xFF for byte, after in zip(body, body[1:] + b"\0")).decode("latin-1")


class _Reader:
    def __init__(self) -> None:
        self.hosts: dict[str, TeamviewerHost] = {}
        self.sessions: dict[tuple[str, str, int, str], TeamviewerSession] = {}
        self.flows: dict[tuple, tuple[TeamviewerSession, str]] = {}  # (address, port, address, port) in both orders -> its row and client
        self.ports: set[int] = set()  # of the clients of these flows
        self.unproven: dict[tuple, list] = {}  # on port 5938, until both sides sent data
        self.packets = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.full = False

    def host(self, address: str, ts: Optional[float]) -> TeamviewerHost:
        row = self.hosts.get(address)
        if row is None:
            row = self.hosts[address] = TeamviewerHost(address)
        _seen(row, ts)
        return row

    def session(self, client: str, server: str, port: int, way: str, name: str = "") -> TeamviewerSession:
        key = (client, server, port, way)
        row = self.sessions.get(key)
        if row is None:
            row = TeamviewerSession(client, server, port, way, name)
            if len(self.sessions) < _MAX_SESSIONS:
                self.sessions[key] = row
            else:
                self.full = True
        row.name = row.name or name
        return row

    def seen(self, ts: Optional[float]) -> None:
        self.packets += 1
        if ts is not None:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)

    def feed(self, tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes, ts: Optional[float]) -> None:
        if 53 in (sport, dport):
            self._lookup(src, dst, data, ts)
            return
        flow = self.flows.get((src, sport, dst, dport))
        if flow is None:
            if not data:
                return
            request = data.startswith(_REQUESTS) and b"client=DynGate" in data
            proven = _is_command(data) if tcp else len(data) > 13 and data[0] == 0 and _is_command(data[11:])
            serves = False if request else sender_serves(sport, dport)
            client, server, client_port, port = (dst, src, dport, sport) if serves else (src, dst, sport, dport)
            if not (request or proven) and (port != TEAMVIEWER_PORT or not self._both_sides(src, sport, dst, dport)):
                return
            way = "HTTP" if request else "own protocol" if tcp else "direct (UDP)"
            row = self.session(client, server, port, way, self._host_header(data) if request else "")
            row.session_count += 1
            flow = (row, client)
            self.flows[(src, sport, dst, dport)] = self.flows[(dst, dport, src, sport)] = flow
            self.ports.add(client_port)
        row, client = flow
        row.packets += 1
        self.seen(ts)
        _seen(row, ts)
        host = self.host(client, ts)
        if src == client:
            row.sent_bytes += len(data)
        else:
            row.received_bytes += len(data)
        if data:
            self._told(host, data, src == client)

    def _both_sides(self, src: str, sport: int, dst: str, dport: int) -> bool:
        """On its port, data of both sides will do: nobody else uses it."""
        key = (src, sport, dst, dport)
        if (dst, dport, src, sport) in self.unproven:
            return True
        if len(self.unproven) < _MAX_SESSIONS:
            self.unproven[key] = []
        return False

    @staticmethod
    def _host_header(data: bytes) -> str:
        found = re.search(rb"\r\nHost: *([\w.-]+)", data, re.IGNORECASE)
        return found[1].decode().lower() if found else ""

    def _told(self, host: TeamviewerHost, data: bytes, by_client: bool) -> None:
        """What the program says of itself, and what its server answers."""
        if data.startswith(_REQUESTS):
            fields = parse_qs(urlsplit(data.split(b"\r\n", 1)[0].decode("latin-1").split(" ")[1]).query)
            if fields.get("id", ["0"])[0] not in ("0", ""):
                host.ids.add(fields["id"][0][:12])
            try:
                coded = fields.get("data", [""])[0].replace(" ", "+")
                data = base64.b64decode(coded + "=" * (-len(coded) % 4))
            except ValueError:
                return
        elif data.startswith(b"HTTP/"):
            data = data.partition(b"\r\n\r\n")[2]
        if by_client and _is_command(data):
            fields = parse_qs(_text(data))
            for name, into in (("V", host.versions), ("OS", host.systems)):
                if fields.get(name, [""])[0].isprintable() and fields.get(name):
                    into[fields[name][0][:40]] += 1
            if fields.get("ID", ["0"])[0].strip("0"):
                host.ids.add(fields["ID"][0][:12])
        elif not by_client and data[:2] == _DATA and data[2:3] == b"\x13":
            word = re.search(r"[A-Z][A-Z_]{3,30}", _text(data))
            if word:
                host.replies[word[0]] += 1

    def _lookup(self, src: str, dst: str, data: bytes, ts: Optional[float]) -> None:
        message = dns_wire.read(data)
        if message is None:
            return
        for name, _kind in message.questions:
            if _SERVERS.match(name.rstrip(".")):
                self.seen(ts)
                host = self.host(dst if message.answers else src, ts)
                if not message.answers:
                    host.lookups[name.rstrip(".").lower()] += 1
                elif not message.records or message.result:
                    host.unanswered_lookup_count += 1


def _findings(read: _Reader) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for host in read.hosts.values():
        rows = [row for row in read.sessions.values() if row.client == host.address]
        straight = [row for row in rows if not is_public_ip(row.server) and row.way != "HTTP"]
        ways = [f"{row.name or row.server} by {row.way}, {format_bytes_as_mb(row.sent_bytes)} sent, {format_bytes_as_mb(row.received_bytes)} received"
                for row in sorted(rows, key=lambda row: -row.sent_bytes - row.received_bytes)]
        about = [f"version {some(host.versions, 2)}" if host.versions else "", f"ID {some(sorted(host.ids), 2)}" if host.ids else "",
                 f"its server answers {some(host.replies, 2)}" if host.replies else "", ways[0] if ways else
                 f"it looks up {some(host.lookups, 2)}, " + ("in vain" if host.unanswered_lookup_count else "no connection seen")]
        out.append({
            "severity": "warning", "summary": "TeamViewer runs on a host", "src": host.address, "dst": rows[0].server if rows else None,
            "ts": host.first_seen, "attack": "T1219.002", "details": "; ".join(part for part in about if part)
            + ": whoever holds its ID and password works on that host", "evidence": ways[1:6],
        })
        for row in straight:
            out.append({
                "severity": "warning", "summary": "TeamViewer session inside the network", "src": row.client, "dst": row.server, "ts": row.first_seen,
                "attack": "T1219.002", "details": f"{plural(row.session_count, 'connection')} on port {row.server_port}, "
                f"{format_bytes_as_mb(row.sent_bytes)} sent, {format_bytes_as_mb(row.received_bytes)} received",
            })
    return out


@memoize_analysis
def analyze_teamviewer(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> TeamviewerSummary:
    read, total_packets, errors = _Reader(), 0, []
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total_packets += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None:
                    continue
                if l4 is not UNSUPPORTED:
                    tcp, sport, dport, at = l4[0], l4[1], l4[2], l4[7]
                    raw = pkt.original
                    if 53 in (sport, dport):
                        if tcp or (b"dyngate" not in raw.lower() and b"teamviewer" not in raw.lower()):
                            continue
                    elif not (TEAMVIEWER_PORT in (sport, dport) or sport in read.ports or dport in read.ports
                              or raw.startswith(_COMMAND, at if tcp else at + 11) or (tcp and raw.startswith(_REQUESTS, at))):
                        continue
            found = transport_of(pkt)
            if found is not None:
                read.feed(found[0], found[1], found[2], found[3], found[4], found[7], safe_float(getattr(pkt, "time", None)))
        for tls in analyze_tls_sessions(path, show_status=False, packets=packets, meta=meta).sessions:
            if tls.name and _SERVERS.match(tls.name):
                row = read.session(tls.client, tls.server, tls.server_port, "TLS", tls.name)
                row.session_count += 1
                row.packets += tls.packets
                row.sent_bytes += tls.sent
                row.received_bytes += tls.received
                for ts in (tls.first, tls.last):
                    _seen(row, ts)
                    read.host(tls.client, ts)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    if read.full:
        errors.append(f"More than {_MAX_SESSIONS:,} connections: only the first are listed (PCAPPER_MAX_TEAMVIEWER_SESSIONS).")
    return TeamviewerSummary(
        path=path, total_packets=total_packets, tv_packets=read.packets, hosts=sorted(read.hosts.values(), key=lambda row: row.first_seen or 0.0),
        sessions=sorted(read.sessions.values(), key=lambda row: -row.sent_bytes - row.received_bytes), detections=_findings(read), errors=errors,
        first_seen=read.first, last_seen=read.last,
    )
