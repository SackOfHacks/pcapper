"""QUIC connections, on any port: who spoke with whom, under which name and for
which application, with which client program, and what became of it.

A connection counts from its first packet, whose seal proves that it is QUIC
(:mod:`pcapper.quic_wire`). Of packets on port 443 without that beginning
nobody can tell: they are only counted."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import quic_wire as wire
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tls_wire import client_hello
from .utils import env_int, is_public_ip, memoize_analysis, plural, some, time_of, transport_of
from .utils import format_bytes_as_mb as size_of
from .vendor_hosts import tunnel_finding, tunnel_service

MAX_QUIC_CONNECTIONS = env_int("PCAPPER_MAX_QUIC_FLOWS", 50_000, minimum=1)
_USUAL_PORTS = frozenset({80, 443, 784, 853, 8853, 4433, 4443, 8443, 9443})  # HTTP/3, DNS, and what servers in tests listen on
_LEAST_BEGINNING = 1200  # bytes of the datagram that opens a connection (RFC 9000, 14.1)


@dataclass
class QuicSummary:
    path: Path
    total_packets: int = 0
    quic_packets: int = 0
    unproven_packets: int = 0  # on port 443, of what began before the capture
    # One row per connection: ts, packet, client, client_port, server,
    # server_port, version, sni, alpn (what the client offers), ja4, ech,
    # outcome, client_packets, server_packets, client_bytes, server_bytes,
    # first_seen, last_seen. The host names read them, too.
    connections: list[dict[str, Any]] = field(default_factory=list)
    clients: Counter[str] = field(default_factory=Counter)  # connections of each
    servers: Counter[str] = field(default_factory=Counter)
    versions: Counter[str] = field(default_factory=Counter)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


class _Connection:
    __slots__ = ("row", "first_id", "hello", "answered", "sent_back")

    def __init__(self, row: dict[str, Any], first_id: bytes) -> None:
        self.row, self.first_id = row, first_id
        self.hello = wire.Handshake()
        self.answered = False
        self.sent_back = False  # with a retry or for another version: the client begins again, and that is still the same


class _Reader:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.packets = self.unproven = self.unlisted = 0
        self._open: dict[tuple[str, int, str, int], _Connection] = {}

    def feed(self, src: str, dst: str, sport: int, dport: int, data: bytes, packet: int, ts: Optional[float]) -> None:
        by_client = True
        known = self._open.get((src, sport, dst, dport))
        if known is None:
            known = self._open.get((dst, dport, src, sport))
            by_client = known is None
        found = wire.packets(data) if data[0] & 0x80 else []
        google = wire.google_version(data) if not found and 443 in (sport, dport) else 0
        if by_client and (known is None or found and found[0].kind == wire.INITIAL and found[0].to != known.first_id and not known.sent_back):
            begun = self._begin(src, dst, sport, dport, data, found, google, packet, ts)
            if begun is None and known is None:
                self.unproven += 443 in (sport, dport) and data[0] & 0x40 != 0
                return
            known = begun or known
        if known is None:
            return
        self.packets += 1
        row = known.row
        side = "client" if by_client else "server"
        row[f"{side}_packets"] += 1
        row[f"{side}_bytes"] += len(data)
        if ts is not None:
            row["first_seen"], row["last_seen"] = min(row["first_seen"] or ts, ts), max(row["last_seen"] or ts, ts)
        for one in found:
            self._read(known, one, data, by_client)
        if google and by_client and not row["sni"]:
            row["sni"] = wire.google_name(data).lower()
        if not found and not by_client and (data[0] & 0xC0 == 0x40 or not known.first_id):
            known.answered = True  # a packet of data; Google's older versions mark none
        if known.answered and row["outcome"] in ("no answer", "other version asked for"):
            row["outcome"] = "answered"

    def _begin(self, src: str, dst: str, sport: int, dport: int, data: bytes, found: list[wire.Packet], google: int, packet: int,
               ts: Optional[float]) -> Optional[_Connection]:
        """A connection that this datagram opens; None when it opens none."""
        first = found[0] if found else None
        if first is None and not google:
            return None
        if first is not None:
            proven = first.kind == wire.INITIAL and wire.opened(data, first, first.to, True) is not None
            # A version that no key is known for, as a client's first try with one that is made up.
            tried = first.kind == "" and len(data) >= _LEAST_BEGINNING and dport in _USUAL_PORTS
            if not proven and not tried:
                return None
        version = google or (first.version if first is not None else 0)
        row = {
            "ts": ts, "packet": packet, "client": src, "client_port": sport, "server": dst, "server_port": dport,
            "version": wire.version_name(version), "sni": "", "alpn": [], "ja4": "", "ech": False, "outcome": "no answer",
            "client_packets": 0, "server_packets": 0, "client_bytes": 0, "server_bytes": 0, "first_seen": ts, "last_seen": ts,
        }
        if len(self.rows) < MAX_QUIC_CONNECTIONS:
            self.rows.append(row)
        else:
            self.unlisted += 1
        connection = self._open[src, sport, dst, dport] = _Connection(row, first.to if first is not None else b"")
        return connection

    def _read(self, known: _Connection, one: wire.Packet, data: bytes, by_client: bool) -> None:
        row = known.row
        if not by_client and one.kind in (wire.NEGOTIATION, wire.RETRY):
            known.sent_back = True
            if one.kind == wire.NEGOTIATION:
                row["outcome"] = "other version asked for"
        elif not by_client and one.kind == wire.HANDSHAKE:
            known.answered = True
        if one.kind != wire.INITIAL:
            return
        plain = wire.opened(data, one, known.first_id, by_client)
        if plain is None and by_client:
            # After a retry, or in another version than it began with, the keys come from a new ID.
            plain = wire.opened(data, one, one.to, True)
            if plain is not None:
                known.first_id = one.to
                row["version"] = wire.version_name(one.version)
        if plain is None:
            return
        for frame in wire.frames(plain):
            if frame.offset < 0:
                if not known.answered:
                    row["outcome"] = f"ended by the {'client' if by_client else 'server'} ({frame.reason})"
            elif not by_client:
                known.answered = True
            elif message := known.hello.add(frame.offset, frame.data):
                self._hello(row, message)

    @staticmethod
    def _hello(row: dict[str, Any], message: bytes) -> None:
        if message[:4] == b"CHLO":
            row["sni"] = row["sni"] or wire.google_name(message).lower()
            return
        hello = client_hello(message[4:], "q") if message[:1] == b"\x01" else None
        if hello is not None:
            row.update(sni=hello.name, alpn=list(hello.alpn), ja4=hello.ja4, ech=hello.ech)


def application(row: dict[str, Any]) -> str:
    """What a connection is for, by the protocols that the client offers."""
    offered = row["alpn"]
    if any(name == "h3" or name.startswith("h3-") for name in offered):
        return "HTTP/3"
    return {"doq": "DNS", "smb": "SMB"}.get(str(offered[0]).split("-")[0], str(offered[0])) if offered else ""


def _finding(severity: str, title: str, text: str, group: list[dict[str, Any]], attack: str = "") -> dict[str, object]:
    first = group[0]
    sent, received = sum(row["client_bytes"] for row in group), sum(row["server_bytes"] for row in group)
    out: dict[str, object] = {
        "severity": severity, "summary": title, "src": first["client"], "dst": first["server"], "ts": first["ts"], "packet": first["packet"],
        "details": f"{text}; {plural(len(group), 'connection')}, {size_of(sent)} out, " + (f"{size_of(received)} in" if received else "no answer"),
        "evidence": [f"JA4 {ja4}: {plural(n, 'connection')}" for ja4, n in Counter(row["ja4"] for row in group if row["ja4"]).most_common(4)],
    }
    if attack:
        out["attack"] = attack
    return out


def _findings(rows: list[dict[str, Any]]) -> list[dict[str, object]]:
    groups: dict[tuple, list[dict[str, Any]]] = {}
    for row in rows:
        if is_public_ip(row["server"]) and not is_public_ip(row["client"]) and row["ja4"]:
            groups.setdefault((row["client"], row["server"], row["server_port"], application(row), bool(row["sni"] or row["ech"])), []).append(row)
    out = []
    through: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        if row["sni"] and is_public_ip(row["server"]) and (service := tunnel_service(row["sni"])):
            through.setdefault((row["client"], service), []).append(row)
    for group in through.values():
        severity, title, text = tunnel_finding((row["sni"] for row in group), any(row["server_bytes"] for row in group), "over QUIC")
        out.append(_finding(severity, title, text, group, "T1572"))
    for (_client, _server, port, use, named), group in groups.items():
        if any(row["sni"] and tunnel_service(row["sni"]) for row in group):
            continue
        reached = any(row["server_bytes"] for row in group)
        names = some(dict.fromkeys(row["sni"] for row in group if row["sni"]), 2)
        if use == "SMB":
            out.append(_finding("warning" if reached else "low", "File sharing with a public server over QUIC",
                                f"SMB on port {port}" + (f" of {names}" if names else "") + ", sealed, so --smb sees none of it", group))
        elif port not in _USUAL_PORTS:
            grave = reached and not named
            out.append(_finding("warning" if grave else "low", "QUIC on an unusual port", f"port {port}, {use or 'no protocol named'}, "
                                + (f"asked for {names}" if names else "no name asked for"), group, "T1571" if grave else ""))
        elif use == "HTTP/3" and not named:
            # A client that knows the server by a name must send it (RFC 9114, 3.2), so no browser is without.
            out.append(_finding("warning" if reached else "low", "HTTP/3 to an address instead of a name",
                                f"port {port}: the client asks for no server name, which browsers always do", group))
    return out


@memoize_analysis
def analyze_quic(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> QuicSummary:
    reader = _Reader()
    total = skipped = 0
    first_error = ""
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total += 1
        try:
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                # Every packet of a version in use has the second bit set, and Google's older ones none of the two.
                if l4 is None or (l4 is not UNSUPPORTED and (l4[0] or (
                        443 not in (l4[1], l4[2]) and pkt.original[l4[7] : l4[7] + 1] < b"\x40"))):
                    continue
            found = transport_of(pkt)
            if found is not None and not found[0] and found[7]:
                reader.feed(*found[1:5], found[7], frame_number(pkt, total), time_of(pkt))
        except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    errors = []
    if skipped:
        errors.append(f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); counts are lower bounds.")
    if reader.unlisted:
        errors.append(f"Only the first {MAX_QUIC_CONNECTIONS:,} connections are listed, {reader.unlisted:,} more were seen (PCAPPER_MAX_QUIC_FLOWS).")
    rows = reader.rows
    first, last = (pick((row[key] for row in rows if row[key] is not None), default=None) for pick, key in ((min, "first_seen"), (max, "last_seen")))
    return QuicSummary(
        path=path, total_packets=total, quic_packets=reader.packets, unproven_packets=reader.unproven, connections=rows,
        clients=Counter(row["client"] for row in rows), servers=Counter(row["server"] for row in rows),
        versions=Counter(row["version"] for row in rows), detections=_findings(rows), errors=errors, first_seen=first, last_seen=last,
        duration_seconds=last - first if first is not None and last is not None else None,
    )
