"""The triage rollups say what happened, not what a heuristic's keyword said.

On a Hancitor capture --mitre led with "Impact: Network Denial of Service"
and listed "Active Scanning" and "Exfiltration", all false:
- the victim retrying a dead C2 on port 80 363 times in 17 minutes was a
  HIGH "connection probing" and a "SYN flood";
- 600-byte C2 check-in POSTs were "upload/exfil indicators";
- every HTTP finding carried the capture's busiest hosts as evidence, so an
  Adobe updater and an OCSP responder got the C2 role.
"""

from __future__ import annotations

import pytest

pytest.importorskip("scapy")

from scapy.all import IP, TCP, Ether, wrpcap  # noqa: E402

from pcapper.tcp import analyze_tcp  # noqa: E402
from pcapper.utils import clear_analysis_memo  # noqa: E402


def _syns(tmp_path, count: int, spacing: float, sources: int = 1):
    packets = []
    for k in range(count):
        src = f"10.0.0.{101 + (k % sources)}"
        pkt = Ether() / IP(src=src, dst="92.62.115.177") / TCP(sport=40000 + k % 20000, dport=80, flags="S", seq=k)
        pkt.time = 1_700_000_000 + k * spacing
        packets.append(pkt)
    path = tmp_path / "syns.pcap"
    wrpcap(str(path), packets)
    clear_analysis_memo()
    return analyze_tcp(path, show_status=False)


def _summaries(summary) -> dict[str, dict]:
    return {str(d.get("summary")): d for d in summary.detections}


def test_a_dead_service_retried_is_not_probing_or_a_flood(tmp_path) -> None:
    found = _summaries(_syns(tmp_path, 363, 2.8))  # 363 SYNs over 17 minutes
    assert list(found) == ["Closed or silent service retried"]
    retried = found["Closed or silent service retried"]
    assert retried["severity"] == "warning" and retried["src"] == "10.0.0.101"
    assert retried["details"].startswith("92.62.115.177:80 left 363 SYNs unanswered in 16m 54s")


def test_a_mirrored_port_makes_no_retries(tmp_path) -> None:
    """Every SYN twice within a millisecond: 30 of them stay 30."""
    packets = []
    for k in range(30):
        for again in (0.0, 0.0005):
            pkt = Ether() / IP(src="10.0.0.101", dst="92.62.115.177") / TCP(sport=40000 + k, dport=80, flags="S", seq=k)
            pkt.time = 1_700_000_000 + 3 * k + again
            packets.append(pkt)
    path = tmp_path / "mirror.pcap"
    wrpcap(str(path), packets)
    assert not analyze_tcp(path, show_status=False).detections


def test_a_flood_is_a_rate(tmp_path) -> None:
    found = _summaries(_syns(tmp_path, 400, 0.001))  # 400 SYNs in under half a second
    assert found["SYN flood"]["severity"] == "high" and "(400 a second)" in found["SYN flood"]["details"]
    assert "SYN flood" not in _summaries(_syns(tmp_path, 400, 2.0, sources=40))  # one in two seconds, whoever asks


def test_a_kerberos_rpc_bind_is_not_openvpn() -> None:
    """05 00 0b ... reads as a 1,280-byte OpenVPN frame with opcode 1
    (CLIENT_HARD_RESET_V1) once the bind carries a Kerberos ticket."""
    from pcapper.openvpn import openvpn_tcp_session_start

    bind = bytes([5, 0, 11, 3, 0x10, 0, 0, 0]) + b"\x00" * 1400
    assert not openvpn_tcp_session_start(bind)
    reset = (14).to_bytes(2, "big") + bytes([0x38]) + b"\x01" * 13  # HARD_RESET_CLIENT_V2
    assert openvpn_tcp_session_start(reset)


def test_stream_numbers_are_wiresharks(tmp_path) -> None:
    """Wireshark's tcp.stream, not a digest: numbered in order of first
    packet, a SYN after a reset (or with a new ISN) starting a new number --
    the DC refusing 443 and the client retrying from one port is several
    streams. Checked against tshark on a Hancitor capture: 529 of 529."""
    from pcapper.streams import analyze_streams

    a, b = "10.0.0.101", "10.0.0.2"
    frames = [
        Ether() / IP(src=a, dst="93.184.216.34") / TCP(sport=50000, dport=80, flags="S", seq=100),
        Ether() / IP(src="93.184.216.34", dst=a) / TCP(sport=80, dport=50000, flags="SA", seq=900, ack=101),
    ]
    for _ in range(3):  # refused, retried from the same port with the same ISN
        frames.append(Ether() / IP(src=a, dst=b) / TCP(sport=50001, dport=443, flags="S", seq=555))
        frames.append(Ether() / IP(src=b, dst=a) / TCP(sport=443, dport=50001, flags="RA", seq=0, ack=556))
    frames.append(Ether() / IP(src=a, dst="93.184.216.34") / TCP(sport=50002, dport=80, flags="S", seq=700))
    for k, frame in enumerate(frames):
        frame.time = 1_700_000_000 + k
    path = tmp_path / "streams.pcap"
    wrpcap(str(path), frames)
    clear_analysis_memo()
    rows = analyze_streams(path, show_status=False).streams
    assert [(row.client_port, row.number) for row in rows] == [(50000, 0), (50001, 1), (50001, 2), (50001, 3), (50002, 4)]


def test_a_flood_larger_than_the_list_of_connections(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("pcapper.tcp.MAX_TCP_FLOWS", 300)
    found = _summaries(_syns(tmp_path, 1_200, 0.001))["SYN flood"]
    assert "got 1,200 connections never finished" in found["details"] and "of the first 300" in found["details"]


@pytest.mark.parametrize("order", ["<", ">"])
def test_a_pcapng_of_either_byte_order_is_whole(tmp_path, order) -> None:
    """One written on a big-endian machine was called damaged."""
    import struct

    from pcapper.pcap_cache import load_capture_meta, load_records

    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        return struct.pack(order + "II", kind, 12 + len(body)) + body + struct.pack(order + "I", 12 + len(body))

    frame = bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80))
    path = tmp_path / "a.pcapng"
    path.write_bytes(block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack(order + "HHI", 1, 0, 0))
                     + block(6, struct.pack(order + "IIIII", 0, 0x5F5, 0, len(frame), len(frame)) + frame))
    assert len(load_records(path, show_status=False)[0]) == 1
    assert "damaged" not in str(load_capture_meta(path)).lower()


def test_plant_reports_take_packets_without_a_time(tmp_path) -> None:
    """A Simple Packet Block of a pcapng has none; every plant report stopped at it."""
    import struct

    from ot_talk import iec104, tcp

    from pcapper.iec104 import analyze_iec104

    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        return struct.pack("<II", kind, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))

    frames = [bytes(packet) for packet in tcp(2404, [("c", iec104(45, 6, (7, b"\1"))), ("d", iec104(45, 7, (7, b"\1")))])]
    path = tmp_path / "timeless.pcapng"
    path.write_bytes(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 65_535))
                     + b"".join(block(3, struct.pack("<I", len(frame)) + frame) for frame in frames))
    analysis = analyze_iec104(path, show_status=False)
    assert [(row.name, row.request_count) for row in analysis.operations] == [("Single command", 1)] and not analysis.errors


def test_an_address_is_told_once_and_ipv6_loopback_is_a_host() -> None:
    from pcapper.industrial_helpers import exposure_anomaly
    from pcapper.utils import is_unicast_host_ip

    found = exposure_anomaly("BACnet", [("93.184.216.34", "10.0.0.9", 5, 1.0), ("10.0.0.9", "93.184.216.34", 2, 2.0)])
    assert found is not None and found.description == "1 public address: 93.184.216.34"
    assert [is_unicast_host_ip(address) for address in ("::1", "127.0.0.1", "::", "ff02::1", "2001:db8::1")] == [True, True, False, False, True]
