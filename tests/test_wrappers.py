"""Traffic inside tunnels, tags and labels is read like any other, and told of
the hosts inside: a network that is mirrored has all of its traffic there."""

from __future__ import annotations

from pathlib import Path

import pytest
from scapy.all import ARP, GRE, ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop, PadN, Raw, wrpcap  # type: ignore
from scapy.contrib.erspan import ERSPAN_II
from scapy.contrib.etherip import EtherIP
from scapy.contrib.geneve import GENEVE
from scapy.contrib.mpls import MPLS
from scapy.layers.ppp import PPP, PPPoE
from scapy.layers.vxlan import VXLAN

from ot_talk import dnp3_ask, dnp3_say, ether, goose
from ot_talk import tcp as conversation

from pcapper.arp import analyze_arp
from pcapper.baseline_profile import analyze_baseline_profile
from pcapper.dnp3 import analyze_dnp3
from pcapper.frame_heads import head_of
from pcapper.goose import analyze_goose
from pcapper.health import analyze_health
from pcapper.http import analyze_http
from pcapper.ioc import analyze_iocs
from pcapper.ipmac import analyze_mac_lookup
from pcapper.ips import analyze_ips
from pcapper.lite import LitePacket, frame_bytes
from pcapper.pcap_cache import load_filtered_packets, load_packets, load_records
from pcapper.protocols import analyze_protocols
from pcapper.services import analyze_services
from pcapper.tcp import analyze_tcp
from pcapper.tunnel_layers import GtpU, L2TPv3, SignedHeader, Teredo
from pcapper.tunnels import frame_in, innermost_frame, ip_headers
from pcapper.udp import analyze_udp
from pcapper.utils import extract_packet_endpoints, transport_of
from pcapper.vlan import analyze_vlans
from pcapper.vpn import analyze_vpn

CLIENT, SERVER = "10.1.1.5", "10.1.1.9"
MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def _gtp(packet: object, options: bool = False) -> bytes:
    """The user plane of a mobile network; with a number and the header that 5G puts behind it."""
    data = bytes(packet)  # type: ignore[call-overload]
    more = b"\0\7\0\x85" + b"\1\x10\1\0" if options else b""
    return bytes((0x34 if options else 0x30, 255)) + (len(more) + len(data)).to_bytes(2, "big") + b"\0\0\0\1" + more + data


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
    "GTP-U": lambda pkt: OUTER / UDP(sport=2152, dport=2152) / Raw(_gtp(pkt)),
    "GTP-U of 5G": lambda pkt: OUTER / UDP(sport=40000, dport=2152) / Raw(_gtp(pkt, options=True)),
    "L2TP version 3": lambda pkt: Ether(**MACS) / IP(src="192.0.2.1", dst="192.0.2.2", proto=115) / Raw(b"\0\0\x10\1" + bytes(FRAME / pkt)),
    "L2TP version 3 with a cookie": lambda pkt: Ether(**MACS) / IP(src="192.0.2.1", dst="192.0.2.2", proto=115) / Raw(
        b"\0\0\x10\1" + b"cookie!!" + bytes(4) + bytes(FRAME / pkt)),
    "Ethernet in IP": lambda pkt: OUTER / EtherIP() / FRAME / pkt,
    "IPsec AH": lambda pkt: OUTER / SignedHeader(len=4, rest=bytes(22)) / pkt,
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


# ---- who did it: the hosts inside, not the ends of the tunnel

TUNNELS = [name for name in WRAPPERS if name in ("IP in IP", "GRE", "GRE with Ethernet", "ERSPAN", "VXLAN", "Geneve")]
FOR_FRAMES = ["GRE with Ethernet", "ERSPAN", "VXLAN", "Geneve"]
INNER = {"src": "02:00:00:00:00:51", "dst": "02:00:00:00:00:52"}


def _mirror(folder: Path, frames: list, name: str, file: str = "mirror.pcap") -> Path:
    """Frames as they are inside a tunnel for frames, their packets inside another."""
    wrapped = []
    for number, frame in enumerate(frames):
        packet = frame.payload if name not in FOR_FRAMES else frame
        outside = WRAPPERS[name](packet) if name not in FOR_FRAMES else _around(name, frame)
        outside.time = float(frame.time) if frame.time else 1_600_000_000 + number
        wrapped.append(outside)
    path = folder / file
    wrpcap(str(path), wrapped)
    return path


def _around(name: str, frame: Ether) -> Ether:
    return {
        "GRE with Ethernet": OUTER / GRE(proto=0x6558) / frame,
        "ERSPAN": OUTER / GRE(proto=0x88BE, seqnum_present=1, seqence_number=1) / ERSPAN_II() / frame,
        "VXLAN": OUTER / UDP(sport=50000, dport=4789) / VXLAN(vni=1) / frame,
        "Geneve": OUTER / UDP(sport=50000, dport=6081) / GENEVE(vni=1, proto=0x6558) / frame,
    }[name].copy()


@pytest.mark.parametrize("name", WRAPPERS)
def test_the_hosts_inside_are_the_ones_told_of(tmp_path: Path, name: str) -> None:
    path = _talk(tmp_path, name)
    assert {(row.src_ip, row.dst_ip) for row in analyze_tcp(path, show_status=False).conversations} == {(CLIENT, SERVER), (SERVER, CLIENT)}
    assert {row.ip for row in analyze_ips(path, show_status=False).endpoints} == {CLIENT, SERVER}
    assert [(row.ip, row.port) for row in analyze_services(path, show_status=False).assets] == [(SERVER, 80)]
    assert {frozenset((row.src, row.dst)) for row in analyze_protocols(path, show_status=False).conversations} == {frozenset((CLIENT, SERVER))}
    assert {place[:2] for place in analyze_baseline_profile(path, show_status=False).flows} == {(CLIENT, SERVER)}


@pytest.mark.parametrize("name", TUNNELS)
def test_a_command_to_a_plant_is_blamed_on_who_sent_it(tmp_path: Path, name: str) -> None:
    said = conversation(20_000, [dnp3_ask(1, 13), dnp3_say(1)], client=CLIENT, device=SERVER)  # cold restart
    for folder, path in (("plain", tmp_path / "plain.pcap"), ("wrapped", None)):
        if path is None:
            path = _mirror(tmp_path, said, name)
        else:
            wrpcap(str(path), said)
        actions = analyze_dnp3(path, show_status=False).actions
        assert [(row.src, row.dst) for row in actions] == [(CLIENT, SERVER)], folder


@pytest.mark.parametrize("name", TUNNELS)
def test_disk_and_memory_agree(tmp_path: Path, name: str) -> None:
    path = _talk(tmp_path, name)
    light, whole = (load(path, show_status=False)[0] for load in (load_records, load_packets))
    for outermost, ends in ((False, {CLIENT, SERVER}), (True, {"192.0.2.1", "192.0.2.2"})):
        found = [extract_packet_endpoints(packet, outermost=outermost) for packet in light]
        assert found == [extract_packet_endpoints(packet, outermost=outermost) for packet in whole] and {end for pair in found for end in pair} == ends
    assert [innermost_frame(packet)[0] for packet in light] == [innermost_frame(packet)[0] for packet in whole]
    assert [transport_of(packet) for packet in light] == [transport_of(packet) for packet in whole]
    assert [head_of(packet, inside=True)[1] for packet in light] == [head_of(packet, inside=True)[1] for packet in whole]


def test_the_ports_of_a_datagram_go_with_its_own_addresses(tmp_path: Path) -> None:
    asks = IP(src=CLIENT, dst=SERVER) / UDP(sport=40_000, dport=161) / Raw(b"x")
    for name in ("GRE", "VXLAN"):
        path = _mirror(tmp_path, [Ether(**INNER) / asks], name, f"{name}.pcap")
        assert [(row.src_ip, row.src_port, row.dst_ip, row.dst_port) for row in analyze_udp(path, show_status=False).conversations] == [
            (CLIENT, 40_000, SERVER, 161)]


@pytest.mark.parametrize("name", FOR_FRAMES)
def test_protocols_right_on_ethernet_in_a_mirrored_network(tmp_path: Path, name: str) -> None:
    frames = ether(0x88B8, [("*", goose(1, number)) for number in range(3)], client=INNER["src"], group=INNER["dst"])
    path = _mirror(tmp_path, frames, name)
    assert analyze_goose(path, show_status=False).goose_packets == 3
    row, = analyze_protocols(path, show_status=False).conversations
    assert (row.src, row.dst, row.protocol) == (INNER["src"], INNER["dst"], "IEC 61850 GOOSE")
    asks = Ether(src=INNER["src"], dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=INNER["src"], psrc=CLIENT, pdst=SERVER)
    path = _mirror(tmp_path, [asks], name, "arp.pcap")
    assert analyze_arp(path, show_status=False).src_ips == {CLIENT: 1}
    assert [row.protocol for row in analyze_protocols(path, show_status=False).conversations] in ([], ["ARP"])


@pytest.mark.parametrize("name", FOR_FRAMES)
def test_the_tags_and_cards_of_a_mirrored_network(tmp_path: Path, name: str) -> None:
    frame = Ether(**INNER) / Dot1Q(vlan=77) / IP(src=CLIENT, dst=SERVER) / TCP(sport=40_000, dport=80, flags="S")
    path = _mirror(tmp_path, [frame], name)
    assert [row.vlan_id for row in analyze_vlans(path, show_status=False).vlan_stats] == [77]
    rows = {(row.ip, row.mac) for row in analyze_mac_lookup(path, None, show_status=False).associations}
    assert {(CLIENT, INNER["src"]), (SERVER, INNER["dst"]), ("192.0.2.1", MACS["src"])} <= rows


def test_a_list_of_addresses_is_held_against_both(tmp_path: Path) -> None:
    path = _talk(tmp_path, "GRE")
    for number, (listed, expected) in enumerate((("192.0.2.2", 4), (SERVER, 4), ("192.0.2.99", 0))):
        indicators = tmp_path / f"list{number}.txt"
        indicators.write_text(listed, encoding="utf-8")
        assert sum(row.count for row in analyze_iocs(path, indicators, show_status=False).sightings) == expected, listed


@pytest.mark.parametrize("name", FOR_FRAMES)
def test_a_vpn_in_a_mirrored_network(tmp_path: Path, name: str) -> None:
    from test_vpn_forensics import _wireguard

    path = _mirror(tmp_path, [Ether(**INNER) / packet for packet in _wireguard()], name)
    summary = analyze_vpn(path, show_status=False)
    assert ("WireGuard", "10.0.0.1", "93.184.216.34") in {(row.kind, row.client, row.server) for row in summary.tunnels}
    assert "VPN tunnel to a public host" in {row["summary"] for row in summary.detections}


@pytest.mark.parametrize("name", ["MPLS", "MPLS, two labels", *TUNNELS])
def test_the_health_of_what_is_inside(tmp_path: Path, name: str) -> None:
    summary = analyze_health(_talk(tmp_path, name), show_status=False)
    assert summary.connections == 1 and sum(way.segments for way in summary.ways) == 2 and not summary.detections


# ---- the walk through the headers


def test_what_isnt_there_ends_the_walk() -> None:
    """Every beginning of a wrapped frame, and frames with a byte of nonsense."""
    packet = IP(src=CLIENT, dst=SERVER) / TCP(dport=80)
    for wrap in WRAPPERS.values():
        frame = bytes(wrap(packet))
        assert [header.version for header in ip_headers(frame, 1)][-1] == 4
        for size in range(len(frame)):
            list(ip_headers(frame[:size], 1)), frame_in(frame[:size], 1)
        for at in range(12, len(frame)):
            for value in (0, 0x45, 0x60, 0x88, 0xFF):
                damaged = frame[:at] + bytes([value]) + frame[at + 1:]
                list(ip_headers(damaged, 1)), frame_in(damaged, 1)


def test_a_clients_port_makes_no_tunnel() -> None:
    """4789 is VXLAN's, and any program's that gets it from the system."""
    frame = bytes(FRAME / IP(src=CLIENT, dst=SERVER) / UDP(sport=53, dport=4789) / Raw(bytes(40)))
    record = LitePacket(frame, 1, ("us", 0, 0), len(frame))
    assert frame_in(frame, 1) is None and innermost_frame(record) == frame_bytes(record)
    assert transport_of(record)[1:5] == (CLIENT, SERVER, 53, 4789)


def test_a_frame_inside_ends_where_its_tunnel_does() -> None:
    inner = bytes(Ether(**INNER, type=0x88B8) / Raw(b"12345"))
    frame = bytes(_around("VXLAN", Ether(inner))) + bytes(20)  # padding of the outer frame
    assert frame_in(frame, 1) == inner


# ---- wrappers that scapy leaves closed, and packets that are nothing but headers


def _both(packet: Ether) -> tuple:
    """What a light record and scapy's packet say of the same bytes."""
    data = bytes(packet)
    return transport_of(LitePacket(data, 1, ("us", 0, 0), len(data))), transport_of(Ether(data))


def test_ipv6_through_teredo() -> None:
    inner = IPv6(src="2001:0:c288:1c4c::1", dst="2001:db8::9") / TCP(sport=40000, dport=80, flags="PA", seq=2) / Raw(ASK)
    logon, origin = b"\0\1\2\3" + b"idmac" + bytes(9), b"\0\0\xf2\x27\x3d\x77\xe3\xb3"
    for before in (b"", origin, logon, logon + origin):
        for ports in ({"sport": 51812, "dport": 3544}, {"sport": 3544, "dport": 51812}):
            found = _both(OUTER / UDP(**ports) / Raw(before + bytes(inner)))
            assert found[0] == found[1] and found[0][1:5] == ("2001:0:c288:1c4c::1", "2001:db8::9", 40000, 80), (before, ports)


@pytest.mark.parametrize("payload, port", [
    (_gtp(b"\x45" + bytes(40)), 2152), (b"\x30\xff\0\0" + bytes(60), 2152), (b"\x32\1\0\4" + bytes(8), 2152), (b"\x30\xff\0\x30" + b"\0\0\0\1" + bytes(48), 2152), (b"any data at all, " * 4, 2152),
    (b"\x60 is no IPv6 packet, whatever its port says" + bytes(40), 3544), (b"", 3544), (b"\0\1", 3544),
])
def test_what_only_uses_the_port_stays_what_it_is(payload: bytes, port: int) -> None:
    found = _both(OUTER / UDP(sport=50000, dport=port) / Raw(payload))
    assert found[0] == found[1] and found[0][1:5] == ("192.0.2.1", "192.0.2.2", 50000, port) and found[0][7] == payload


def test_the_tunnels_own_talk(tmp_path: Path) -> None:
    hello = b"\xc8\x03\0\x14\0\0\x12\x34\0\0\0\0\x80\x08\0\0\0\0\0\1"  # SCCRQ
    frames = [Ether(**MACS) / IP(src="192.0.2.1", dst="192.0.2.2", proto=115) / Raw(bytes(4) + hello), OUTER / UDP(sport=1701, dport=1701) / Raw(hello)]
    data = bytes(FRAME / IP(src=CLIENT, dst=SERVER) / TCP(sport=40000, dport=80, flags="PA", seq=2) / Raw(ASK))
    frames += [Ether(**MACS) / IP(src="192.0.2.2", dst="192.0.2.1", proto=115) / Raw(b"\0\0\x10\1" + data),
               OUTER / UDP(sport=1701, dport=1701) / Raw(b"\0\3\0\0\0\0\x10\1" + data)]
    path = tmp_path / "l2tp.pcap"
    wrpcap(str(path), frames)
    (row,) = [row for row in analyze_vpn(path, show_status=False).tunnels if not row.inside]
    assert (row.kind, row.client, row.server, row.packets) == ("L2TPv3", "192.0.2.1", "192.0.2.2", 4)
    assert dict(row.over) == {"IP protocol 115": 2, "UDP/1701": 2} and dict(row.carries) == {"Ethernet": 2}
    assert (row.client_data_packets, row.server_data_packets) == (1, 1)


@pytest.mark.parametrize("before", [
    IPv6ExtHdrHopByHop(options=PadN(optdata=bytes(4))), SignedHeader(len=4, rest=bytes(22)),
    SignedHeader(len=4, rest=bytes(22)) / IPv6ExtHdrDestOpt(), IPv6ExtHdrDestOpt() / IPv6ExtHdrDestOpt() / IPv6ExtHdrHopByHop(),
])
def test_ipv6_extension_headers_hide_nothing(before: object) -> None:
    packet = Ether(**MACS) / IPv6(src="2001:db8::5", dst="2001:db8::9") / before / TCP(sport=40000, dport=80, flags="PA", seq=2) / Raw(ASK)
    data = bytes(packet)
    record = LitePacket(data, 1, ("us", 0, 0), len(data))
    assert type(record.lite_ports()) is tuple  # without scapy's help
    found = _both(packet)
    assert found[0] == found[1] and found[0][:5] == (True, "2001:db8::5", "2001:db8::9", 40000, 80) and found[0][7] == ASK


def test_a_packet_made_of_headers_costs_nothing(tmp_path: Path) -> None:
    """180 of them in front of nothing: scapy took 8 ms for each such packet."""
    chain = b"".join(bytes((60, 0, 1, 4, 0, 0, 0, 0)) for _ in range(179)) + bytes((58, 0, 1, 4, 0, 0, 0, 0)) + bytes((128, 0, 0, 0)) + bytes(12)
    data = bytes(Ether(**MACS) / IPv6(src="2001:db8::5", dst="2001:db8::9", nh=60, plen=len(chain)) / Raw(chain))
    record = LitePacket(data, 1, ("us", 0, 0), len(data))
    packet = record.materialize()
    assert len(packet.layers()) == 2 and bytes(packet) == data  # type: ignore[attr-defined]
    # The same with a segment behind it is read.
    chain = chain[:-24] + bytes((6, 0, 1, 4, 0, 0, 0, 0)) + bytes(TCP(sport=40000, dport=80, flags="PA", seq=2) / Raw(ASK))
    data = bytes(Ether(**MACS) / IPv6(src="2001:db8::5", dst="2001:db8::9", nh=60, plen=len(chain)) / Raw(chain))
    assert transport_of(LitePacket(data, 1, ("us", 0, 0), len(data)))[1:5] == ("2001:db8::5", "2001:db8::9", 40000, 80)  # type: ignore[index]


def test_a_flood_behind_an_authentication_header(tmp_path: Path) -> None:
    from pcapper.icmp import analyze_icmp

    pings = [Ether(**MACS) / IP(src=CLIENT, dst=SERVER) / SignedHeader(nh=1, len=4, rest=bytes(22)) / ICMP(id=1, seq=number) for number in range(1_500)]
    for number, packet in enumerate(pings):
        packet.time = 1_600_000_000 + number / 2_000
    path = tmp_path / "flood.pcap"
    wrpcap(str(path), pings)
    summary = analyze_icmp(path, show_status=False)
    assert summary.ipv4_packets == 1_500 and [item["summary"] for item in summary.detections] == ["ICMP flood"]


def test_layers_can_be_built() -> None:
    assert [bytes(layer()) for layer in (GtpU, L2TPv3, Teredo)] == [b"", b"", b""]
