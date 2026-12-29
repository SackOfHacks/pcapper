"""Remote sessions into a host, and OT traffic that begins after one.

A session is a connection to a remote-administration service, seen from its
start, in which both sides sent data. ``--timeline`` lists those into its
host. A host that speaks to a controller for the first time after such a
session may have served as a stepping stone into the control network."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .lite import UNSUPPORTED, LitePacket
from .ot_ports import OT_PORT_PROTOCOLS, on_server_port
from .pcap_cache import PcapMeta, iter_packets
from .utils import env_int, format_duration, is_public_ip, is_unicast_host_ip, memoize_analysis, plural, safe_float, transport_of

REMOTE_ACCESS_PORTS = {
    22: "SSH", 23: "Telnet", 513: "rlogin", 514: "rsh", 3389: "RDP", 5900: "VNC", 5901: "VNC", 5985: "WinRM", 5986: "WinRM",
}
# Not a controller's: clocks and sensors speak these everywhere.
_CONTROL_PORTS = {port: name for port, name in OT_PORT_PROTOCOLS.items() if port not in (319, 320, 5683, 5684)}


@dataclass
class RemoteInSession:
    server_ip: str  # the host that was entered
    client_ip: str
    port: int
    proto: str
    ts: float
    external: bool  # the client is a public address


@dataclass
class RemoteAccessAnalysis:
    path: Path
    sessions: list[RemoteInSession] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _stepping_stones(sessions: list[RemoteInSession], first_talks: dict[tuple[str, str, str], float]) -> list[dict[str, object]]:
    """Hosts whose first word to a controller came after a session into them."""
    entered: dict[str, list[RemoteInSession]] = {}
    for session in sessions:
        entered.setdefault(session.server_ip, []).append(session)
    begun: dict[str, list[tuple[float, str, str]]] = {}
    for (host, device, protocol), ts in first_talks.items():
        if host in entered and ts > min(session.ts for session in entered[host]):
            begun.setdefault(host, []).append((ts, device, protocol))
    out: list[dict[str, object]] = []
    for host, talks in begun.items():
        talks.sort()
        ts, device, protocol = talks[0]
        before = [session for session in entered[host] if session.ts < ts]
        session = max(before, key=lambda one: (one.external, one.ts))
        others = len({peer for _ts, peer, _protocol in talks}) - 1
        out.append({
            "severity": "high" if session.external else "warning",
            "summary": "OT traffic begins after a remote session",
            "details": f"{session.proto} into {host}, then its first {protocol} to {device}"
                       + (f" and {plural(others, 'other device')}" if others else "") + f" {format_duration(ts - session.ts)} later",
            "src": session.client_ip,
            "dst": host,
            "ts": session.ts,
            "attack": "T0886",
            "evidence": [f"{host} -> {peer} {name}" for _ts, peer, name in talks[:8]],
        })
    return out


@memoize_analysis
def analyze_remote_access(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> RemoteAccessAnalysis:
    analysis = RemoteAccessAnalysis(path=path)
    most = env_int("PCAPPER_MAX_REMOTE_SESSIONS", 50_000, minimum=1)
    # (client, server, client port, port) -> which side has sent data
    opened: dict[tuple[str, str, int, int], set[bool]] = {}
    known: set[tuple[str, str, int]] = set()
    first_talks: dict[tuple[str, str, str], float] = {}  # (host, device, protocol) -> when
    left_out = 0

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        if type(pkt) is LitePacket:
            l4 = pkt.lite_ports()
            if l4 is None or (l4 is not UNSUPPORTED and l4[2] not in _CONTROL_PORTS
                              and not (l4[0] and (l4[1] in REMOTE_ACCESS_PORTS or l4[2] in REMOTE_ACCESS_PORTS))):
                continue
        found = transport_of(pkt)
        if found is None:
            continue
        is_tcp, src, dst, sport, dport, _seq, flags, payload, _lost = found
        ts = safe_float(getattr(pkt, "time", None)) or 0.0

        if is_tcp and dport in REMOTE_ACCESS_PORTS and flags & 0x12 == 0x02:  # SYN
            if len(opened) < most:
                opened[(src, dst, sport, dport)] = set()
            else:
                left_out += 1
        elif is_tcp and payload and (dport in REMOTE_ACCESS_PORTS or sport in REMOTE_ACCESS_PORTS):
            for key, by_client in (((src, dst, sport, dport), True), ((dst, src, dport, sport), False)):
                spoke = opened.get(key)
                if spoke is None:
                    continue
                spoke.add(by_client)
                if len(spoke) == 2:
                    del opened[key]
                    client, server, _port, port = key
                    if (client, server, port) not in known:
                        known.add((client, server, port))
                        analysis.sessions.append(RemoteInSession(
                            server, client, port, REMOTE_ACCESS_PORTS[port], ts, is_public_ip(client)))
                break

        if payload and dport in _CONTROL_PORTS and on_server_port(sport, dport, _CONTROL_PORTS) and is_unicast_host_ip(dst):
            talk = (src, dst, _CONTROL_PORTS[dport])
            if talk not in first_talks and len(first_talks) < most:
                first_talks[talk] = ts

    if left_out:
        analysis.errors.append(f"{plural(left_out, 'remote connection')} beyond the first {most:,} at a time not followed "
                               "(PCAPPER_MAX_REMOTE_SESSIONS raises the limit).")
    analysis.detections = _stepping_stones(analysis.sessions, first_talks)
    return analysis
