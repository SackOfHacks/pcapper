"""--packet: one packet in the layout of every other report."""

from __future__ import annotations

from pathlib import Path

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Packet, Raw
from scapy.utils import PcapReader, rdpcap, wrpcap

from pcapper.ipmac import analyze_mac_lookup, l2_inventory
from pcapper.reporting.packet import render_packet

A, B = "02:00:00:00:00:01", "02:00:00:00:00:02"
DATA = Path(__file__).parent / "data"


def _shown(tmp_path: Path, packet: Packet, **more: bool) -> list[str]:
    path = tmp_path / "one.pcap"
    packet.time = 1_700_000_000.123456
    wrpcap(str(path), [packet])
    text = render_packet(rdpcap(str(path))[0], 1, path.name, **more)
    return [" ".join(line.split()) for line in text.split("\n") if line.strip()]


def _frame(src: str = "10.0.0.5", dst: str = "192.0.2.7", **more: object) -> Packet:
    return Ether(src=A, dst=B) / IP(src=src, dst=dst, id=7, ttl=61, **more)


def test_a_segment(tmp_path: Path) -> None:
    lines = _shown(tmp_path, _frame(flags="DF") / TCP(sport=50000, dport=443, flags="PA", seq=5, ack=9, window=100) / Raw(b"hi\x1b[31m"))
    assert "• 10.0.0.5:50000 -> 192.0.2.7:443 · TCP · HTTPS port" in lines and "2023-11-14T22:13:20.123456Z · 61 bytes" in lines
    assert "TCP 50000 -> 443 · PSH, ACK · sequence 5 · acknowledges 9 · window 100" in lines and "Data 7 bytes" in lines
    assert "IPv4 10.0.0.5 -> 192.0.2.7 · TTL 61 · ID 7 · don't fragment · 47 bytes" in lines
    assert "pcapper <capture> --timeline -ip 10.0.0.5 what else this host did" in lines


def test_other_packets(tmp_path: Path) -> None:
    lines = _shown(tmp_path, Ether(src=A, dst="ff:ff:ff:ff:ff:ff") / Dot1Q(vlan=10, prio=3) / ARP(op=1, psrc="10.0.0.5", hwsrc=A, pdst="10.0.0.1"))
    assert "ARP 10.0.0.5 (02:00:00:00:00:01) asks who has 10.0.0.1" in lines and "802.1Q VLAN 10, priority 3" in lines
    lines = _shown(tmp_path, Ether(src=A, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67))
    assert "• 0.0.0.0:68 -> 255.255.255.255:67 · UDP · DHCP port · no data" in lines and not any("--timeline" in line for line in lines)
    lines = _shown(tmp_path, _frame(frag=185, proto=17) / Raw(b"x" * 40))
    assert any("fragment from byte 1,480" in line for line in lines)
    lines = _shown(tmp_path, _frame() / ICMP(type=3, code=1) / Raw(b"y" * 8))
    assert any(line.lower().startswith("icmp ") and "unreachable" in line and "code 1" in line for line in lines), lines
    lines = _shown(tmp_path, Ether(src=A, dst=B) / IPv6(src="fe80::1", dst="fe80::2", hlim=1) / UDP(sport=5353, dport=5353) / Raw(b"z"))
    assert any("fe80::1:5353 -> fe80::2:5353" in line for line in lines) and any("hop limit 1" in line for line in lines)


def test_a_packet_that_was_cut(tmp_path: Path) -> None:
    packet = _frame() / TCP(sport=1, dport=2) / Raw(b"x" * 100)
    packet = Ether(bytes(packet)[:60])
    packet.wirelen = 154
    assert any("60 of 154 bytes captured" in line for line in _shown(tmp_path, packet))


def test_as_text(tmp_path: Path) -> None:
    lines = _shown(tmp_path, _frame() / TCP(sport=1, dport=2) / Raw(b"GET / HTTP/1.0\r\n\x1b]0;x\x07"), as_text=True)
    text = "\n".join(lines)
    assert "GET / HTTP/1.0" in text and "\x1b" not in text and "\x07" not in text and "00000000" not in text


@pytest.mark.parametrize("name", sorted(path.name for path in DATA.glob("*.pcap")))
def test_every_packet_can_be_shown(name: str) -> None:
    with PcapReader(str(DATA / name)) as packets:
        for number, packet in enumerate(packets, 1):
            assert f"Packet {number:,}".upper() in render_packet(packet, number, name)


def test_an_address_of_its_own_making_is_no_claim(tmp_path: Path) -> None:
    """A PC without a lease uses 169.254.x.x before it gets one."""
    def said(mac: str, *addresses: str) -> list[Packet]:
        return [Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc=address, pdst="10.0.0.1") for address in addresses]

    path = tmp_path / "arp.pcap"
    wrpcap(str(path), said(A, "169.254.7.7", "10.0.0.5") + said(B, "10.0.0.1", "10.0.0.9"))
    inventory = l2_inventory(analyze_mac_lookup(path, None, show_status=False).associations)
    assert inventory.multi_claims == {B: ["10.0.0.1", "10.0.0.9"]}


def test_fragments_show_what_they_are_and_the_datagram_that_they_make(tmp_path: Path) -> None:
    """--packet shows the bytes of that packet; findings name the one that
    completes a datagram, so what it completes is shown with it."""
    from pcapper.packet_at import analyze_packet_at

    whole = bytes(TCP(sport=50000, dport=80, flags="PA", seq=5, ack=9) / Raw(b"GET /made-up HTTP/1.1\r\n" + b"x" * 60))
    pieces = [_frame(frag=at // 8, flags="MF" if at + 48 < len(whole) else 0, proto=6) / Raw(whole[at:at + 48]) for at in range(0, len(whole), 48)]
    path = tmp_path / "pieces.pcap"
    for number, piece in enumerate(pieces):
        piece.time = 1_700_000_000 + number
    wrpcap(str(path), pieces)
    first, *_middle, last = (render_packet(analyze_packet_at(path, number), number, path.name) for number in range(1, len(pieces) + 1))
    assert "part of a datagram that another packet completes" in first and "first fragment" in first and "50000 -> 80" in first
    assert "82 bytes" in first and "Datagram" not in first and "GET /made-up HTTP/1.1" not in last.split("Bytes of the datagram")[0]
    assert "completes a datagram that came in fragments" in last and "fragment from byte 96" in last
    assert "Datagram" in last and "50000 -> 80 · PSH, ACK" in last and "10.0.0.5:50000 -> 192.0.2.7:80" in last
