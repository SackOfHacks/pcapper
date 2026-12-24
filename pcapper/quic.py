from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .quic_initial import CryptoStream, client_initials, crypto_fragments
from .tls import _parse_raw_client_hello
from .utils import extract_packet_endpoints, is_public_ip, memoize_analysis, safe_float, transport_payload
from .utils import env_int

try:
    from scapy.layers.inet import UDP  # type: ignore
except Exception:  # pragma: no cover
    UDP = None  # type: ignore


QUIC_PORTS = {443, 4433, 8443, 9443, 784}
MAX_QUIC_FLOWS = env_int("PCAPPER_MAX_QUIC_FLOWS", 50000, minimum=1)
# A packet *from* a QUIC port is a server response only when it goes back to
# a client's ephemeral port. Without this, any flow whose ephemeral source port
# happens to be 443/784 and whose payload passes the header check is reported
# as a QUIC server.
_EPHEMERAL_PORT_MIN = 1024
# Connections whose ClientHello is still arriving (it can span several
# Initial packets); one that never completes stops holding memory here.
_MAX_PENDING_HELLOS = 4096
_VERSION_NAMES = {0x00000001: "v1", 0x6B3343CF: "v2", 0x00000000: "version negotiation"}


@dataclass(frozen=True)
class QuicSummary:
    path: Path
    total_packets: int
    quic_packets: int
    clients: Counter[str]
    servers: Counter[str]
    versions: Counter[str]
    flow_counts: Counter[str]
    detections: list[dict[str, object]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    # One record per connection whose ClientHello was read: ts, client,
    # client_port, server, server_port, version, sni, alpn, ja4, ech.
    connections: list[dict[str, object]] = field(default_factory=list)


def _looks_like_quic(payload: bytes) -> bool:
    if not payload:
        return False
    first = payload[0]
    # Long header: Header-Form (0x80) AND Fixed (0x40) bits set, plus a
    # recognized 32-bit version. Requiring the fixed bit + version rejects STUN/
    # DTLS/other UDP on the same port whose first byte merely had 0x80 set.
    if (first & 0xC0) == 0xC0:
        if len(payload) < 5:
            return False
        version = int.from_bytes(payload[1:5], "big")
        return (
            version == 0x00000000  # Version Negotiation
            or version == 0x00000001  # QUIC v1 (RFC 9000)
            or version == 0x6B3343CF  # QUIC v2 (RFC 9369)
            or (version >> 16) == 0xFF00  # IETF drafts ff0000xx
            or (version & 0x0F0F0F0F) == 0x0A0A0A0A  # forced version negotiation
        )
    # Short header: Header-Form bit clear, Fixed bit set. Can't validate further
    # statelessly; already gated to QUIC ports by the caller.
    return (first & 0xC0) == 0x40


def _parse_version(payload: bytes) -> Optional[str]:
    if len(payload) < 5:
        return None
    if (payload[0] & 0x80) == 0:
        return None
    version = int.from_bytes(payload[1:5], "big")
    return f"0x{version:08x}"


def quic_version_name(version: object) -> str:
    """A version as the RFCs name it: "v1", "v2", "draft-29" ..."""
    try:
        value = int(str(version), 16)
    except ValueError:
        return str(version)
    if value in _VERSION_NAMES:
        return _VERSION_NAMES[value]
    if value >> 8 == 0xFF0000:
        return f"draft-{value & 0xFF}"
    if value & 0x0F0F0F0F == 0x0A0A0A0A:
        return "grease"
    return str(version)


def _client_hello_fields(message: bytes) -> Optional[tuple[str, tuple[str, ...], str, bool]]:
    """(server name, ALPN, JA4, ECH offered) of a ClientHello handshake
    message, read with the TLS analyzer's parser. JA4 opens with "q" for
    QUIC where TLS over TCP has "t" (FoxIO JA4 spec)."""
    if len(message) > 0x4000:
        return None
    hello = _parse_raw_client_hello(b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message)
    if hello is None:
        return None
    return hello.sni or "", tuple(hello.alpn), "q" + hello.ja4[1:], bool(hello.ech_present)


def _quic_roles(
    src_ip: str, dst_ip: str, sport: int, dport: int
) -> Optional[tuple[str, str, int]]:
    """(client, server, server_port) for a UDP packet, or None if the QUIC
    port is not on the server side of the exchange."""
    if dport in QUIC_PORTS:
        return src_ip, dst_ip, dport
    if sport in QUIC_PORTS and dport >= _EPHEMERAL_PORT_MIN:
        return dst_ip, src_ip, sport
    return None


@memoize_analysis
def analyze_quic(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> QuicSummary:
    if UDP is None:
        return QuicSummary(
            path,
            0,
            0,
            Counter(),
            Counter(),
            Counter(),
            Counter(),
            [],
            ["Scapy UDP unavailable"],
            None,
            None,
            None,
        )

    total_packets = 0
    connections: list[dict[str, object]] = []
    hello_streams: dict[tuple[object, ...], CryptoStream] = {}
    hellos_read: set[tuple[str, int, str, int]] = set()
    quic_packets = 0
    clients: Counter[str] = Counter()
    servers: Counter[str] = Counter()
    versions: Counter[str] = Counter()
    flow_counts: Counter[str] = Counter()
    detections: list[dict[str, object]] = []
    errors: list[str] = []
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    flow_cap_reached = False

    for pkt in iter_packets(
        path, packets=packets, meta=meta, show_status=show_status, lite=True
    ):
        total_packets += 1
        if type(pkt) is LitePacket:
            # Only UDP on a QUIC port whose payload opens like QUIC goes
            # further: decided from the record's only UDP header and bytes.
            l4 = pkt.lite_l4()
            if l4 is None:
                continue  # no UDP layer
            if l4 is not UNSUPPORTED:
                if l4[0] or (l4[1] not in QUIC_PORTS and l4[2] not in QUIC_PORTS):
                    continue  # TCP only, or off the QUIC ports
                # bytes(udp.payload): the payload and any padding behind it
                if l4[5] >= 0 and not _looks_like_quic(pkt.original[l4[7] :]):
                    continue
            pkt = pkt.materialize()
        udp = pkt.getlayer(UDP)  # type: ignore[arg-type]
        if udp is None:
            continue
        sport = int(getattr(udp, "sport", 0) or 0)
        dport = int(getattr(udp, "dport", 0) or 0)
        if sport not in QUIC_PORTS and dport not in QUIC_PORTS:
            continue

        payload = bytes(getattr(udp, "payload", b""))
        if not _looks_like_quic(payload):
            continue

        src_ip, dst_ip = extract_packet_endpoints(pkt)
        if not src_ip or not dst_ip:
            continue
        roles = _quic_roles(src_ip, dst_ip, sport, dport)
        if roles is None:
            continue
        client, server, server_port = roles

        quic_packets += 1
        # The report window spans QUIC traffic, not every packet in scope.
        ts = safe_float(getattr(pkt, "time", None))
        if ts is not None:
            if first_seen is None or ts < first_seen:
                first_seen = ts
            if last_seen is None or ts > last_seen:
                last_seen = ts

        if client in clients or len(clients) < MAX_QUIC_FLOWS:
            clients[client] += 1
        if server in servers or len(servers) < MAX_QUIC_FLOWS:
            servers[server] += 1
        version = _parse_version(payload)
        if version:
            versions[version] += 1
        # One flow per client/server pair, whichever direction the packet
        # travelled; keying on the packet's dport split every flow in two,
        # one of them named after the client's ephemeral port.
        flow_key = f"{client}->{server}:{server_port}"
        if flow_key in flow_counts:
            flow_counts[flow_key] += 1
        elif len(flow_counts) < MAX_QUIC_FLOWS:
            flow_counts[flow_key] = 1
        else:
            flow_cap_reached = True

        # The ClientHello, from the client's Initial packets: their keys come
        # from the connection ID the client picked (RFC 9001 section 5.2), so
        # the server name, ALPN and JA4 are as readable as in TLS over TCP.
        conn_key = (client, sport, server, server_port)
        if src_ip == client and payload[0] & 0x80 and conn_key not in hellos_read:
            # The bytes as captured: a dissector's rebuild could re-encode
            # the header the packet protection is computed over.
            for dcid, plain in client_initials(transport_payload(udp) or payload):
                stream_key = conn_key + (dcid,)
                stream = hello_streams.get(stream_key)
                if stream is None:
                    if len(hello_streams) >= _MAX_PENDING_HELLOS:
                        continue
                    stream = hello_streams[stream_key] = CryptoStream()
                for offset, data in crypto_fragments(plain):
                    stream.add(offset, data)
                message = stream.client_hello()
                if message is None:
                    continue
                del hello_streams[stream_key]
                if len(hellos_read) < MAX_QUIC_FLOWS:
                    hellos_read.add(conn_key)
                fields = _client_hello_fields(message)
                if fields is not None and len(connections) < MAX_QUIC_FLOWS:
                    sni, alpn, ja4, ech = fields
                    connections.append({
                        "ts": ts, "client": client, "client_port": sport, "server": server,
                        "server_port": server_port, "version": quic_version_name(version or ""),
                        "sni": sni, "alpn": list(alpn), "ja4": ja4, "ech": ech,
                    })
                break

    if flow_cap_reached:
        errors.append(
            f"QUIC flow tracking capped at {MAX_QUIC_FLOWS}; additional flows "
            "were omitted from flow counts."
        )

    # A browser names the site in every QUIC handshake: HTTP/3 is only tried
    # after that name advertised it (Alt-Svc or an HTTPS record). A client
    # that dials a bare IP over QUIC -- Merlin's HTTP/3 agent, a custom
    # implant -- names nothing.
    unnamed: dict[tuple[str, str, int], list[dict[str, object]]] = {}
    for conn in connections:
        if not conn["sni"] and is_public_ip(str(conn["server"])):
            key = (str(conn["client"]), str(conn["server"]), int(conn["server_port"]))  # type: ignore[call-overload]
            unnamed.setdefault(key, []).append(conn)
    if unnamed:
        ranked = sorted(unnamed.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        (client, server, port), conns = ranked[0]
        total = sum(len(v) for v in unnamed.values())
        ja4s = sorted({str(c["ja4"]) for c in conns})
        more = len(ranked) - 1
        # The title names the pair; the JA4 is the pivot, so it comes before
        # anything a narrow terminal could cut.
        # The evidence and ranked peers are what --threats keeps a finding by.
        client_counts: Counter[str] = Counter()
        server_counts: Counter[str] = Counter()
        for (c_ip, s_ip, _port), items in ranked:
            client_counts[c_ip] += len(items)
            server_counts[s_ip] += len(items)
        detections.append(
            {
                "severity": "warning",
                "summary": "QUIC to a bare IP, no server name: C2 or tunnel tooling",
                # The JA4 first: --threats prefixes the source and confidence,
                # and a fingerprint cut short pivots nowhere.
                "details": (
                    f"JA4 {ja4s[0]}" + (f" +{len(ja4s) - 1}" if len(ja4s) > 1 else "")
                    + f"; {len(conns)} handshake{'s' if len(conns) != 1 else ''} to :{port} named no site"
                    + " (browsers always do)"
                    + (f"; {more} more pair{'s' if more != 1 else ''}, {total} handshakes in all" if more else "")
                ),
                "src": client,
                "dst": server,
                "evidence": [f"{c_ip} -> {s_ip}:{s_port} handshakes={len(items)} ja4={items[0]['ja4']}"
                             for (c_ip, s_ip, s_port), items in ranked[:5]],
                "top_clients": client_counts.most_common(8),
                "top_servers": server_counts.most_common(8),
            }
        )

    # SMB over QUIC (ALPN "smb") is Windows file sharing on UDP 443, sealed
    # end to end: --smb sees none of it, and an internet server is a file
    # transfer out of the network to review.
    smb_out = [c for c in connections if "smb" in (c["alpn"] or []) and is_public_ip(str(c["server"]))]
    if smb_out:
        first = smb_out[0]
        servers_named = sorted({f"{c['server']} ({c['sni'] or 'no SNI'})" for c in smb_out})
        detections.append(
            {
                "severity": "warning",
                "summary": "SMB over QUIC to an internet server",
                "details": (
                    f"{len(smb_out)} SMB-over-QUIC connection(s) to {', '.join(servers_named[:2])}"
                    + (f" +{len(servers_named) - 2}" if len(servers_named) > 2 else "")
                    + "; the file traffic is sealed, so --smb cannot see it."
                ),
                "src": first["client"],
                "dst": first["server"],
            }
        )

    duration = (
        (last_seen - first_seen)
        if first_seen is not None and last_seen is not None
        else None
    )
    return QuicSummary(
        path=path,
        total_packets=total_packets,
        quic_packets=quic_packets,
        clients=clients,
        servers=servers,
        versions=versions,
        flow_counts=flow_counts,
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration,
        connections=connections,
    )
