"""Counts and roles checked against tshark: what belongs to a protocol, which
end is the server, and link layers scapy does not decode on its own."""

from __future__ import annotations

import struct

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from pcapper.arp import analyze_arp
from pcapper.iec104 import analyze_iec104
from pcapper.modbus import analyze_modbus
from pcapper.ot_ports import on_server_port
from pcapper.protocols import analyze_protocols
from pcapper.s7 import analyze_s7
from pcapper.services import analyze_services
from pcapper.tcp import analyze_tcp

HMI, PLC = "192.168.10.20", "192.168.10.10"


def _pcap(path, linktype: int, frames: list[bytes]):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for i, frame in enumerate(frames):
        data += struct.pack("<IIII", 1_600_000_000 + i, 0, len(frame), len(frame)) + frame
    path.write_bytes(data)
    return path


def _exchange(path, client_port: int, server_port: int, request: bytes, reply: bytes):
    """A handshake, one request and reply, and the bare ACK after it."""
    def seg(client: bool, flags: str, seq: int, ack: int, data: bytes = b""):
        src, dst, sp, dp = (HMI, PLC, client_port, server_port) if client else (PLC, HMI, server_port, client_port)
        return Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack) / Raw(data)

    wrpcap(str(path), [
        seg(True, "S", 0, 0), seg(False, "SA", 0, 1), seg(True, "A", 1, 1), seg(True, "PA", 1, 1, request),
        seg(False, "PA", 1, 1 + len(request), reply), seg(True, "A", 1 + len(request), 1 + len(reply)),
    ])
    return path


# Setup communication, job and ack (tshark: s7comm.header.rosctr 1 and 3).
S7_JOB = bytes.fromhex("0300001902f08032010000ccc100080000f0000001000103c0")
S7_ACK = bytes.fromhex("0300001b02f08032030000ccc1000800000000f0000001000100f0")
STARTDT_ACT, STARTDT_CON = bytes.fromhex("680407000000"), bytes.fromhex("68040b000000")
MODBUS_READ, MODBUS_REPLY = bytes.fromhex("000100000006010300000001"), bytes.fromhex("0001000000050103020007")


@pytest.mark.parametrize("client_port", [1495, 51000])
def test_replies_to_an_old_windows_client_port_are_read(tmp_path, client_port) -> None:
    """Windows 2000/XP stations pick client ports from 1025 up. The PLC's
    replies to them were dropped, and with them every accepted/refused."""
    s7 = analyze_s7(_exchange(tmp_path / "s7.pcap", client_port, 102, S7_JOB, S7_ACK), show_status=False)
    assert s7.protocol_packets == 2
    assert s7.commands == {"Setup communication": 1, "Setup communication (answer)": 1}
    iec = analyze_iec104(_exchange(tmp_path / "iec.pcap", client_port, 2404, STARTDT_ACT, STARTDT_CON), show_status=False)
    assert iec.protocol_packets == 2
    assert iec.commands == {"Start data transfer (STARTDT)": 1, "Start data transfer confirmed": 1}


def test_bare_acknowledgements_are_not_protocol_packets(tmp_path) -> None:
    summary = analyze_modbus(_exchange(tmp_path / "m.pcap", 51000, 502, MODBUS_READ, MODBUS_REPLY), show_status=False)
    assert (summary.total_packets, summary.modbus_packets) == (6, 2)


def test_mms_on_port_102_is_not_s7(tmp_path) -> None:
    session = bytes.fromhex("0300000f02f08001000100610203a0")  # COTP DT with an ISO session PDU
    summary = analyze_s7(_exchange(tmp_path / "mms.pcap", 51000, 102, session, session), show_status=False)
    assert summary.protocol_packets == 0


def test_on_server_port() -> None:
    assert on_server_port(1495, 102, {102}) and on_server_port(102, 1495, {102})
    assert on_server_port(2404, 1568, {2404})
    assert not on_server_port(2222, 3389, {2222})  # an RDP client whose source port is 2222
    assert not on_server_port(502, 2222, {2222})  # a Modbus reply
    assert not on_server_port(102, 80, {102})


def _tcp6() -> bytes:
    from scapy.layers.inet6 import IPv6

    return bytes(IPv6(src="::1", dst="::1") / TCP(sport=51000, dport=6379, flags="S"))


@pytest.mark.parametrize("family", [24, 28, 30])
def test_ipv6_on_bsd_loopback(tmp_path, family) -> None:
    path = _pcap(tmp_path / "lo.pcap", 0, [struct.pack("<I", family) + _tcp6()])
    assert analyze_tcp(path, show_status=False).tcp_packets == 1


def test_fddi_frames_are_decoded(tmp_path) -> None:
    ip = bytes(IP(src=HMI, dst=PLC) / TCP(sport=51000, dport=80, flags="S"))
    frame = b"\x50" + b"\xaa\x00\x04\x00\x82\xa7" * 2 + bytes.fromhex("aaaa030000000800") + ip
    assert analyze_tcp(_pcap(tmp_path / "fddi.pcap", 10, [frame]), show_status=False).tcp_packets == 1


def test_a_layer_stacked_on_itself_counts_once(tmp_path) -> None:
    from scapy.layers.inet import GRE, ICMP

    path = tmp_path / "gre.pcap"
    wrpcap(str(path), [Ether() / IP(src=HMI, dst=PLC) / GRE() / IP(src=HMI, dst=PLC) / ICMP()] * 3)
    counts = dict(analyze_protocols(path, show_status=False).top_protocols)
    assert max(counts.values()) == 3


def test_arp_with_wrong_address_lengths_is_a_finding(tmp_path) -> None:
    """Scapy hands back raw bytes for such a frame; they were printed as the
    address. The frame itself leaks the sender's memory."""
    head = bytes(Ether(dst="ff:ff:ff:ff:ff:ff", type=0x0806))
    body = struct.pack("!HHBBH", 1, 0x0800, 255, 255, 1)
    body += b"\x02\x00\x00\x00\x00\x01" + b"L" * 249 + b"\x0a\x00\x00\x01" + b"L" * 251 + b"\0" * 255 + b"\x0a\x00\x00\x02" + b"L" * 251
    summary = analyze_arp(_pcap(tmp_path / "leak.pcap", 1, [head + body]), show_status=False)
    assert set(summary.src_ips) == {"10.0.0.1"} and set(summary.dst_ips) == {"10.0.0.2"}
    assert [d["severity"] for d in summary.detections if d["summary"] == "ARP address length mismatch"] == ["medium"]
    assert ARP(psrc="10.0.0.1").psrc == "10.0.0.1"


@pytest.mark.parametrize(("port", "asked", "said", "name"), [
    (443, b"\x07own protocol\x01\x02\x03", b"\x08and its answer\x04\x05", "TCP"),  # malware that hides behind HTTPS's number
    (8443, b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "HTTP"),
    (4022, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.2p1\r\n", "SSH"),
    (80, b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "HTTP"),
])
def test_what_is_spoken_goes_before_the_port(tmp_path, port, asked, said, name) -> None:
    """--protocols and --services name a service alike."""
    path = _exchange(tmp_path / "x.pcap", 50000, port, asked, said)
    named = dict(analyze_protocols(path, show_status=False).port_protocols)
    assert [one for one in named if one != "TCP without data"] == [name]
    asset, = analyze_services(path, show_status=False).assets
    assert asset.service_name == (name if name != "TCP" else "not HTTPS")
