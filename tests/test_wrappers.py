"""Traffic inside tunnels, tags and labels is read like any other."""

from __future__ import annotations

from pathlib import Path

import pytest
from scapy.all import GRE, IP, TCP, UDP, Dot1Q, Ether, IPv6, Raw, wrpcap  # type: ignore
from scapy.contrib.erspan import ERSPAN_II
from scapy.contrib.geneve import GENEVE
from scapy.contrib.mpls import MPLS
from scapy.layers.ppp import PPP, PPPoE
from scapy.layers.vxlan import VXLAN

from pcapper.http import analyze_http
from pcapper.pcap_cache import load_filtered_packets
from pcapper.tcp import analyze_tcp

CLIENT, SERVER = "10.1.1.5", "10.1.1.9"
MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}
ASK, ANSWER = b"GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
FRAME, OUTER = Ether(**MACS), Ether(**MACS) / IP(src="192.0.2.1", dst="192.0.2.2")
WRAPPERS = {
    "802.1Q": lambda pkt: FRAME / Dot1Q(vlan=5) / pkt,
    "802.1Q twice": lambda pkt: FRAME / Dot1Q(vlan=5) / Dot1Q(vlan=6) / pkt,
    "PPPoE": lambda pkt: FRAME / PPPoE(sessionid=1) / PPP() / pkt,
    "MPLS": lambda pkt: Ether(**MACS, type=0x8847) / MPLS(label=16, s=1, ttl=64) / pkt,
    "MPLS, two labels": lambda pkt: Ether(**MACS, type=0x8847) / MPLS(label=16, s=0, ttl=64) / MPLS(label=17, s=1, ttl=64) / pkt,
    "IP in IP": lambda pkt: OUTER / pkt,
    "GRE": lambda pkt: OUTER / GRE() / pkt,
    "GRE with Ethernet": lambda pkt: OUTER / GRE(proto=0x6558) / FRAME / pkt,
    "ERSPAN": lambda pkt: OUTER / GRE(proto=0x88BE, seqnum_present=1, seqence_number=1) / ERSPAN_II() / FRAME / pkt,
    "VXLAN": lambda pkt: OUTER / UDP(sport=50000, dport=4789) / VXLAN(vni=1) / FRAME / pkt,
    "Geneve": lambda pkt: OUTER / UDP(sport=50000, dport=6081) / GENEVE(vni=1) / FRAME / pkt,
}


def _talk(folder: Path, name: str) -> Path:
    there, back = IP(src=CLIENT, dst=SERVER), IP(src=SERVER, dst=CLIENT)
    packets = [there / TCP(sport=40000, dport=80, flags="S", seq=1), back / TCP(sport=80, dport=40000, flags="SA", seq=1, ack=2),
               there / TCP(sport=40000, dport=80, flags="PA", seq=2, ack=2) / Raw(ASK),
               back / TCP(sport=80, dport=40000, flags="PA", seq=2, ack=2 + len(ASK)) / Raw(ANSWER)]
    frames = [WRAPPERS[name](packet) for packet in packets]
    for number, frame in enumerate(frames):
        frame.time = 1_600_000_000 + number
    path = folder / "wrapped.pcap"
    wrpcap(str(path), frames)
    return path


@pytest.mark.parametrize("name", WRAPPERS)
def test_what_is_inside_is_read(tmp_path: Path, name: str) -> None:
    path = _talk(tmp_path, name)
    tcp, http = analyze_tcp(path, show_status=False), analyze_http(path, show_status=False)
    assert (tcp.tcp_packets, http.total_requests, http.total_responses) == (4, 1, 1)
    assert [(talk.client_ip, talk.server_ip) for talk in http.conversations] == [(CLIENT, SERVER)]
    assert len(load_filtered_packets(path, address=CLIENT, show_status=False)[0]) == 4


def test_ipv6_in_ipv4(tmp_path: Path) -> None:
    path = tmp_path / "6in4.pcap"
    wrpcap(str(path), [OUTER / IPv6(src="2001:db8::5", dst="2001:db8::9") / TCP(sport=40000, dport=80, flags="PA", seq=1) / Raw(ASK)])
    assert analyze_http(path, show_status=False).total_requests == 1
