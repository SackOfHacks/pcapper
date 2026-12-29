"""Lookups that --dns can't show, because they are encrypted: DNS over HTTPS,
over TLS and over QUIC. Which host asks which resolver that way, how much, and
whether that goes past the name server the host uses otherwise.

What gives them away: the application that the client names in its hello
("dot", "doq"), port 853, which is for nothing else (RFC 7858, RFC 9250), the
name or the address of a resolver that anybody may use, and in clear text the
path or the type of the request (RFC 8484)."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .dns import analyze_dns_traffic
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .quic import analyze_quic
from .tls_wire import analyze_tls_sessions
from .utils import format_bytes_as_mb as size_of
from .utils import is_public_ip, memoize_analysis, plural, safe_float, some, transport_of
from .vendor_hosts import PUBLIC_RESOLVERS

_REQUEST = re.compile(rb"(?:GET|POST) (?P<path>/[^\s?]*)(?P<query>\?\S*)? HTTP/1\.[01]\r\n")
_DNS_MESSAGE = re.compile(rb"^(?:content-type|accept):[ \t]*application/dns-message", re.IGNORECASE | re.MULTILINE)
# Resolvers for everybody that are asked over HTTPS under these names.
_RESOLVER_NAMES = {
    "cloudflare-dns.com": "Cloudflare", "dns.cloudflare.com": "Cloudflare", "one.one.one.one": "Cloudflare", "dns.google": "Google",
    "dns.google.com": "Google", "dns.quad9.net": "Quad9", "doh.opendns.com": "OpenDNS", "doh.cleanbrowsing.org": "CleanBrowsing",
    "dns.adguard.com": "AdGuard", "dns.adguard-dns.com": "AdGuard", "dns.nextdns.io": "NextDNS", "doh.dns.sb": "DNS.SB", "doh.pub": "DNSPod",
    "dns.alidns.com": "Alibaba",
}


@dataclass
class EncryptedResolver:
    """What one client had with one resolver in one way."""

    client: str
    server: str
    server_port: int
    way: str  # HTTPS, HTTP/3, TLS, QUIC or HTTP
    name: str = ""  # that the client asked for
    owner: str = ""
    connection_count: int = 0
    answered_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class EncryptedDnsSummary:
    path: Path
    total_packets: int = 0
    resolvers: list[EncryptedResolver] = field(default_factory=list)
    clients: Counter[str] = field(default_factory=Counter)  # connections of each
    own_servers: dict[str, str] = field(default_factory=dict)  # the name server in the network that a client asks in clear text
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def _owner(name: str, server: str) -> str:
    """Who runs a resolver, by its name (or what is above it) or its address."""
    labels = name.lower().strip(".").split(".")
    return next((_RESOLVER_NAMES[known] for at in range(len(labels)) if (known := ".".join(labels[at:])) in _RESOLVER_NAMES), "") \
        or PUBLIC_RESOLVERS.get(server, "")


def is_dns_request(payload: bytes) -> bool:
    """An HTTP request in clear text that carries a DNS query: as RFC 8484 has
    it, or as Google's JSON service does."""
    request = _REQUEST.match(payload[:2048])
    if not request:
        return False
    path = request["path"].lower()
    return path == b"/dns-query" or path.startswith(b"/dns-query/") or path == b"/resolve" and b"name=" in (request["query"] or b"").lower() \
        or _DNS_MESSAGE.search(payload[:4096]) is not None


class _Rows:
    def __init__(self) -> None:
        self.rows: dict[tuple, EncryptedResolver] = {}
        self.packets: dict[tuple, int] = {}  # the first of each; a row that named it could not be merged with other captures' rows

    def add(self, client: str, server: str, port: int, way: str, name: str, sent: int, received: int, answered: bool, packet: int,
            first: Optional[float], last: Optional[float], count: int = 1) -> None:
        key = (client, server, port, way, name)
        row = self.rows.setdefault(key, EncryptedResolver(*key, _owner(name, server)))
        self.packets.setdefault(key, packet)
        row.connection_count += count
        row.answered_count += answered
        row.client_bytes += sent
        row.server_bytes += received
        for ts in (first, last):
            if ts is not None:
                row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
                row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)


def _findings(summary: EncryptedDnsSummary, packets: dict[tuple, int]) -> list[dict[str, object]]:
    """Hosts that ask a name server in the network, and past it one outside
    that nobody can listen to."""
    out = []
    for client, own in summary.own_servers.items():
        rows = [row for row in summary.resolvers if row.client == client and is_public_ip(row.server) and row.answered_count]
        if not rows:
            continue
        first = min(rows, key=lambda row: row.first_seen or 0.0)
        asked = some(dict.fromkeys(row.name or row.owner or row.server for row in rows), 3)
        amount = plural(sum(row.connection_count for row in rows), "connection")
        moved = f"{size_of(sum(row.client_bytes for row in rows))} out, {size_of(sum(row.server_bytes for row in rows))} in"
        servers = Counter({row.server: 0 for row in rows})
        for row in rows:
            servers[row.server] += row.connection_count
        item: dict[str, object] = {
            "severity": "low", "summary": "Encrypted DNS past the network's name server", "src": client, "dst": first.server, "ts": first.first_seen,
            "packet": packets[first.client, first.server, first.server_port, first.way, first.name],
            "details": f"{asked} over {' and '.join(dict.fromkeys(row.way for row in rows))}, {amount}, {moved}: {own} and its logs don't see these lookups",
        }
        if len(servers) > 1:
            item["top_destinations"] = servers.most_common(10)
        out.append(item)
    return out


@memoize_analysis
def analyze_encrypted_dns(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> EncryptedDnsSummary:
    summary = EncryptedDnsSummary(path)
    found = _Rows()
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        summary.total_packets += 1
        if type(pkt) is LitePacket:
            l4 = pkt.lite_ports()
            if l4 is None or (l4 is not UNSUPPORTED and not (l4[0] and pkt.original.startswith((b"GET /", b"POST /"), l4[7]))):
                continue
        segment = transport_of(pkt)
        if segment is not None and segment[0] and is_dns_request(segment[7]):
            ts = safe_float(getattr(pkt, "time", None))
            found.add(segment[1], segment[2], segment[4], "HTTP", "", len(segment[7]), 0, True, frame_number(pkt, summary.total_packets), ts, ts)

    view = {"show_status": False, "packets": packets, "meta": meta}
    tls, quic, dns = analyze_tls_sessions(path, **view), analyze_quic(path, **view), analyze_dns_traffic(path, **view)
    for session in tls.sessions:
        offered = session.hello.alpn if session.hello else ()
        way = "TLS" if "dot" in offered or session.server_port == 853 else "HTTPS" if _owner(session.name, session.server) else ""
        if way:
            found.add(session.client, session.server, session.server_port, way, session.name, session.sent, session.received, session.established,
                      session.packet, session.first, session.last)
    for row in quic.connections:
        way = "QUIC" if any(name.startswith("doq") for name in row["alpn"]) else "HTTP/3" if _owner(row["sni"], row["server"]) else ""
        if way:
            found.add(row["client"], row["server"], row["server_port"], way, row["sni"], row["client_bytes"], row["server_bytes"],
                      row["outcome"] == "answered", row["packet"], row["first_seen"], row["last_seen"])

    summary.resolvers = sorted(found.rows.values(), key=lambda row: (-row.connection_count, -row.client_bytes, row.client, row.server))
    for row in summary.resolvers:
        summary.clients[row.client] += row.connection_count
    in_clear = {server.address for server in dns.summary.servers if server.answered_count and not is_public_ip(server.address)}
    for asker in dns.summary.clients:
        own = next((server for server, _n in asker.servers.most_common() if server in in_clear), "")
        if own and asker.address in summary.clients:
            summary.own_servers[asker.address] = own
    summary.detections = _findings(summary, found.packets)
    summary.errors = list(dict.fromkeys([*tls.errors, *quic.errors, *dns.errors]))
    times = [ts for row in summary.resolvers for ts in (row.first_seen, row.last_seen) if ts is not None]
    if times:
        summary.first_seen, summary.last_seen = min(times), max(times)
        summary.duration_seconds = summary.last_seen - summary.first_seen
    return summary
