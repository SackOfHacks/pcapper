"""--vpn: tunnels are known by their own bytes, never by a port alone."""

from __future__ import annotations

from ot_talk import T0
from scapy.all import DNS, DNSQR, DNSRR, GRE, IP, TCP, UDP, Ether, Raw, wrpcap

from pcapper.reporting import render_vpn_summary
from pcapper.vpn import analyze_vpn

CLIENT, SERVER, OTHER = "10.0.0.1", "93.184.216.34", "10.0.0.2"
MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def _read(folder, *packets, name: str = "vpn.pcap"):
    frames = []
    for number, packet in enumerate(packets):
        frame = Ether(**MACS) / packet
        frame.time = T0 + number
        frames.append(frame)
    path = folder / name
    wrpcap(str(path), frames)
    return analyze_vpn(path, show_status=False)


def _udp(src: str, dst: str, sport: int, dport: int, data: bytes):
    return IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(data)


def _wireguard(port: int = 51820) -> list:
    first, second = b"\x11\x22\x33\x44", b"\x55\x66\x77\x88"
    hello, answer = b"\x01\0\0\0" + first + b"\xaa" * 140, b"\x02\0\0\0" + second + first + b"\xbb" * 80
    data = [b"\x04\0\0\0" + index + bytes(8) + b"\xcc" * 48 for index in (second, first)]
    return [_udp(CLIENT, SERVER, 40000, port, hello), _udp(SERVER, CLIENT, port, 40000, answer),
            _udp(CLIENT, SERVER, 40000, port, data[0]), _udp(SERVER, CLIENT, port, 40000, data[1])]


def _told(summary) -> list[tuple[str, str]]:
    return [(row["severity"], row["summary"]) for row in summary.detections]


def test_wireguard_on_any_port(tmp_path) -> None:
    for port in (51820, 12345):
        summary = _read(tmp_path, *_wireguard(port), name=f"{port}.pcap")
        (tunnel,) = summary.tunnels
        assert (tunnel.kind, tunnel.client, tunnel.server, tunnel.server_port, tunnel.state) == ("WireGuard", CLIENT, SERVER, port, "up")
        assert _told(summary) == [("warning", "VPN tunnel to a public host")] and summary.detections[0]["attack"] == "T1572"
    assert "WireGuard" in render_vpn_summary(summary)


def test_a_handshake_that_nobody_answers(tmp_path) -> None:
    summary = _read(tmp_path, _wireguard()[0])
    assert [tunnel.state for tunnel in summary.tunnels] == ["no answer"]
    assert _told(summary) == [("low", "VPN tunnel to a public host tried")]


def test_a_tunnel_inside_the_network_is_only_listed(tmp_path) -> None:
    packets = _wireguard()
    for packet in packets:
        packet[IP].src, packet[IP].dst = (OTHER if end == SERVER else end for end in (packet[IP].src, packet[IP].dst))
    summary = _read(tmp_path, *packets)
    assert len(summary.tunnels) == 1 and not summary.detections


def test_wifi_calling_is_a_phones_own_tunnel(tmp_path) -> None:
    for name, expected in (("ss.epdg.epc.mnc260.mcc310.pub.3gppnetwork.org", []), ("vpn.example.net", [("warning", "VPN tunnel to a public host")])):
        lookup = IP(src="10.0.0.53", dst=CLIENT) / UDP(sport=53, dport=50000) / DNS(
            qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, type="A", rdata=SERVER))
        esp = [IP(src=src, dst=dst, proto=50) / Raw(b"\0\0\x10\x01" + number.to_bytes(4, "big") + b"\xee" * 60)
               for number, (src, dst) in enumerate(((CLIENT, SERVER), (SERVER, CLIENT)) * 3, 1)]
        summary = _read(tmp_path, lookup, *esp, name=f"{name[:3]}.pcap")
        assert [(tunnel.kind, tunnel.name) for tunnel in summary.tunnels] == [("IPsec", name)]
        assert _told(summary) == expected


def test_a_tunnel_that_anybody_can_read(tmp_path) -> None:
    inner = IP(src="192.168.1.5", dst="192.168.2.5") / TCP(sport=40000, dport=80, flags="S")
    summary = _read(tmp_path, *[IP(src=src, dst=dst) / GRE() / inner for src, dst in (("8.8.8.8", SERVER), (SERVER, "8.8.8.8"))])
    assert [(tunnel.kind, dict(tunnel.carries)) for tunnel in summary.tunnels] == [("GRE", {"IPv4": 2})]
    assert _told(summary) == [("warning", "Tunnel without encryption over the internet")]


def test_ordinary_tls_and_quic_are_no_tunnels(tmp_path) -> None:
    tls = IP(src=CLIENT, dst=SERVER) / TCP(sport=50000, dport=443) / Raw(b"\x16\x03\x03\x00\x02\x01\x00")
    quic = _udp(CLIENT, SERVER, 50000, 443, b"\xc0\x00\x00\x00\x01\x00\x00")
    assert _read(tmp_path, tls, quic).vpn_packets == 0


def test_a_sealed_reset_of_openvpn_and_its_counters() -> None:
    """From 2.6 on the counter of the first message has a mark in front; a build before it had another."""
    from pcapper.openvpn import client_reset

    def reset(counter: int) -> bytes:
        return bytes((10 << 3,)) + b"session!" + counter.to_bytes(4, "big") + (1_650_000_000).to_bytes(4, "big") + bytes(340)

    assert [client_reset(reset(counter), 357) for counter in (1, 0x0F000001, 0x0A010001, 0x0B000001, 0x0A0F0001, 0)] == [True, True, True, False, False, False]
