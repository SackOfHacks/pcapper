"""IP datagrams in fragments: whole for every report, while each packet keeps
its number, its time and its size on the wire."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from dns_talk import Talk
from ot_talk import CLIENT, DEVICE, save, tcp
from scapy.all import ICMP, IP, TCP, UDP, Ether, IPv6, IPv6ExtHdrFragment, Raw, raw, wrpcap

from pcapper.dns import analyze_dns
from pcapper.http import analyze_http
from pcapper.icmp import icmp_message
from pcapper.ip_fragments import _AHEAD, _TRIES, fragment_of
from pcapper.lite import frame_bytes, is_piece
from pcapper.pcap_cache import load_packets, load_records
from pcapper.utils import packet_length, transport_of

ETH = Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09")
TEXT = bytes(range(256)) * 4
READERS = pytest.mark.parametrize("load", [load_records, load_packets])


def pieces(payload: bytes, size: int = 256, *, number: int = 7, at: float = 1_700_000_000.0, sport: int = 40_000) -> list:
    """A datagram over UDP, cut into fragments."""
    whole = raw(UDP(sport=sport, dport=9_999, len=8 + len(payload), chksum=0) / Raw(payload))
    out = []
    for offset in range(0, len(whole), size):
        packet = ETH / IP(src=CLIENT, dst=DEVICE, id=number, proto=17, frag=offset // 8, flags="MF" if offset + size < len(whole) else 0) / Raw(
            whole[offset:offset + size])
        packet.time = at + offset / 1e6
        out.append(packet)
    return out


def saved(folder: Path, packets: list) -> Path:
    path = folder / "pieces.pcap"
    wrpcap(str(path), packets)
    return path


def payloads(packets: list) -> list[bytes]:
    return [found[7] for found in map(transport_of, packets) if found is not None]


@READERS
def test_a_datagram_comes_whole_once(tmp_path: Path, load) -> None:
    cut = pieces(TEXT)
    path = saved(tmp_path, cut)
    packets, _meta = load(path, show_status=False)
    assert payloads(packets) == [TEXT]
    assert [is_piece(packet) for packet in packets] == [True] * (len(cut) - 1) + [False]
    assert [packet_length(packet) for packet in packets] == [len(raw(packet)) for packet in cut]
    assert [frame_bytes(packet)[0] for packet in packets] == [raw(packet) for packet in cut]
    whole = frame_bytes(packets[-1], whole=True)[0]
    assert IP(whole[14:]).len == 28 + len(TEXT) and not IP(whole[14:]).frag and raw(IP(whole[14:])) == whole[14:]


@READERS
@pytest.mark.parametrize("order", [[4, 3, 2, 1, 0], [2, 0, 4, 1, 3], [0, 0, 1, 1, 2, 2, 3, 3, 4, 4]])
def test_in_any_order_and_twice(tmp_path: Path, load, order: list[int]) -> None:
    cut = pieces(TEXT)
    assert len(cut) == 5
    packets, _meta = load(saved(tmp_path, [cut[at] for at in order]), show_status=False)
    assert len(packets) == len(order) and payloads(packets) == [TEXT]


@READERS
def test_a_fragment_that_never_gets_its_rest_is_read_as_what_it_is(tmp_path: Path, load) -> None:
    packets, _meta = load(saved(tmp_path, pieces(TEXT)[:3]), show_status=False)
    assert payloads(packets) == [TEXT[:248]] and not any(map(is_piece, packets))


@READERS
def test_one_that_comes_late_still_counts(tmp_path: Path, load) -> None:
    """The first fragment is handed out by then, the datagram is told all the same."""
    cut, others = pieces(TEXT), [ETH / IP(src=DEVICE, dst=CLIENT) / UDP(sport=5, dport=6) / Raw(b"x") for _ in range(_AHEAD + 5)]
    for other in others:
        other.time = 1_700_000_001.0
    packets, _meta = load(saved(tmp_path, [*cut[:-1], *others, cut[-1]]), show_status=False)
    assert payloads(packets)[0] == TEXT[:248] and payloads(packets)[-1] == TEXT and len(packets) == len(cut) + len(others)


@READERS
def test_a_number_used_again_a_minute_later_is_another_datagram(tmp_path: Path, load) -> None:
    old, new = pieces(b"a" * 1024)[:2], pieces(b"b" * 1024, at=1_700_000_090.0)
    packets, _meta = load(saved(tmp_path, [*old, *new]), show_status=False)
    assert payloads(packets)[-1] == b"b" * 1024


@READERS
def test_where_fragments_disagree_the_first_stands(tmp_path: Path, load) -> None:
    cut, forged = pieces(TEXT), pieces(b"\xee" * 1024)
    packets, _meta = load(saved(tmp_path, [cut[0], cut[1], forged[1], *cut[2:]]), show_status=False)
    assert payloads(packets) == [TEXT]


@READERS
def test_a_datagram_longer_than_any_can_be_stays_in_pieces(tmp_path: Path, load) -> None:
    """The ping of death."""
    def one(offset: int, more: bool) -> object:
        packet = ETH / IP(src=CLIENT, dst=DEVICE, id=9, proto=1, frag=offset // 8, flags="MF" if more else 0) / Raw(b"\x08\0" + bytes(1478))
        packet.time = 1_700_000_000.0 + offset / 1e6
        return packet

    cut = [one(offset, offset < 65_000) for offset in range(0, 66_000, 1480)]
    packets, _meta = load(saved(tmp_path, cut), show_status=False)
    assert len(packets) == len(cut) and not any(map(is_piece, packets))


def test_overlaps_with_a_gap_are_given_up(tmp_path: Path) -> None:
    def one(offset: int, size: int, more: bool = True) -> object:
        return ETH / IP(src=CLIENT, dst=DEVICE, id=9, proto=17, frag=offset // 8, flags="MF" if more else 0) / Raw(bytes(size))

    cut = [one(0, 64), one(800, 200, False), *(one(8 * step, 800) for step in range(9, 9 + 3 * _TRIES))]
    for at, packet in enumerate(cut):
        packet.time = 1_700_000_000.0 + at
    assert len(load_records(saved(tmp_path, cut), show_status=False)[0]) == len(cut)


@READERS
def test_ipv6(tmp_path: Path, load) -> None:
    whole = raw(UDP(sport=40_000, dport=9_999, len=8 + len(TEXT), chksum=0) / Raw(TEXT))
    cut = [ETH / IPv6(src="fd00::5", dst="fd00::9") / IPv6ExtHdrFragment(nh=17, id=3, offset=at // 8, m=int(at + 512 < len(whole))) / Raw(whole[at:at + 512])
           for at in range(0, len(whole), 512)]
    packets, _meta = load(saved(tmp_path, cut), show_status=False)
    assert [found[1:5] + (found[7],) for found in map(transport_of, packets) if found] == [("fd00::5", "fd00::9", 40_000, 9_999, TEXT)]


@READERS
def test_a_large_ping_is_one_message(tmp_path: Path, load) -> None:
    whole = raw(ICMP(id=1, seq=1) / Raw(TEXT))
    cut = [ETH / IP(src=CLIENT, dst=DEVICE, id=4, proto=1, frag=at // 8, flags="MF" if at + 512 < len(whole) else 0) / Raw(whole[at:at + 512])
           for at in range(0, len(whole), 512)]
    said = [message for message in map(icmp_message, load(saved(tmp_path, cut), show_status=False)[0]) if message]
    assert [(message.type, len(message.body)) for message in said] == [(8, len(TEXT) + 4)]


def _cut_all(packets: list, size: int = 64) -> list:
    """What a sender does who wants to get past a sensor."""
    out = []
    for number, packet in enumerate(packets, 1):
        inside = raw(packet[IP])[20:]
        for at in range(0, len(inside), size):
            piece = Ether(src=packet[Ether].src, dst=packet[Ether].dst) / IP(
                src=packet[IP].src, dst=packet[IP].dst, id=number, proto=packet[IP].proto, frag=at // 8, flags="MF" if at + size < len(inside) else 0) / Raw(
                inside[at:at + size])
            piece.time = float(packet.time) + at / 1e6
            out.append(piece)
    return out


def test_a_request_cut_to_pieces_is_read_like_any_other(tmp_path: Path) -> None:
    said = tcp(80, [("c", b"GET /made-up/path HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: made up for this test\r\n\r\n"),
                    ("d", b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n" + b"y" * 200)])
    plain, cut = save(tmp_path, said, name="plain.pcap"), saved(tmp_path, _cut_all(said))
    one, other = (analyze_http(path, show_status=False) for path in (plain, cut))
    assert other.total_requests == one.total_requests == 1 and other.host_counts == one.host_counts


def test_a_dns_answer_larger_than_the_link_allows(tmp_path: Path) -> None:
    talk = Talk().lookup("big.example.org", [f"198.51.100.{n}" for n in range(1, 120)])
    summary = analyze_dns(saved(tmp_path, _cut_all(talk.packets, 1480)), show_status=False)
    assert (summary.lookup_count, summary.unanswered_count) == (1, 0)


@pytest.mark.parametrize("linktype, head", [
    (1, ETH.build()[:12] + b"\x08\0"), (1, ETH.build()[:12] + b"\x81\0\0\x64\x08\0"), (101, b""), (113, bytes(14) + b"\x08\0"),
])
def test_whatever_carries_it(linktype: int, head: bytes) -> None:
    packet = head + raw(IP(src=CLIENT, dst=DEVICE, id=5, proto=17, flags="MF") / Raw(bytes(64)))
    found = fragment_of(packet, linktype)
    assert found is not None and (found.at, found.offset, found.last, len(found.body)) == (len(head), 0, False, 64)
    assert fragment_of(packet[:-1], linktype) is None  # the snaplen cut it short
    assert fragment_of(head + raw(IP(src=CLIENT, dst=DEVICE, flags="DF") / TCP()), linktype) is None


def test_damaged_headers_are_no_fragments() -> None:
    good = bytearray(raw(IP(src=CLIENT, dst=DEVICE, id=5, proto=17, flags="MF") / Raw(bytes(64))))
    for at, value in ((0, 0x41), (2, 0xFF), (3, 0x05)):
        bad = bytearray(good)
        bad[at] = value
        assert fragment_of(ETH.build()[:12] + b"\x08\0" + bytes(bad), 1) is None
    for size in range(0, 40):
        fragment_of(ETH.build()[:12] + b"\x08\0" + bytes(good[:size]), 1)
        fragment_of(ETH.build()[:12] + b"\x86\xdd" + b"\x60" + struct.pack(">H", size), 1)


# ---- in tunnels, and tunnels in fragments

OUTER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.0.2.1", dst="192.0.2.2")


def _in_tunnel(name: str, frame: object) -> object:
    from scapy.all import GRE
    from scapy.contrib.erspan import ERSPAN_II
    from scapy.layers.vxlan import VXLAN

    frame = Ether(raw(frame))
    made = {"GRE": lambda: OUTER / GRE() / frame.payload, "IP in IP": lambda: OUTER / frame.payload,
            "ERSPAN": lambda: OUTER / GRE(proto=0x88BE, seqnum_present=1, seqence_number=1) / ERSPAN_II() / frame,
            "VXLAN": lambda: OUTER / UDP(sport=50_000, dport=4789) / VXLAN(vni=1) / frame}[name]()
    made.time = frame.time
    return made


@READERS
@pytest.mark.parametrize("name", ["GRE", "IP in IP", "ERSPAN", "VXLAN"])
def test_fragments_in_a_tunnel(tmp_path: Path, load, name: str) -> None:
    cut = [_in_tunnel(name, piece) for piece in pieces(TEXT)]
    packets, _meta = load(saved(tmp_path, cut), show_status=False)
    assert [found[1:5] + (found[7],) for found in map(transport_of, packets) if found] == [(CLIENT, DEVICE, 40_000, 9_999, TEXT)]
    assert [packet_length(packet) for packet in packets] == [len(raw(packet)) for packet in cut]


@READERS
@pytest.mark.parametrize("name", ["GRE", "VXLAN"])
def test_a_tunnel_in_fragments(tmp_path: Path, load, name: str) -> None:
    whole = Ether(raw(_in_tunnel(name, ETH / IP(src=CLIENT, dst=DEVICE) / UDP(sport=40_000, dport=9_999) / Raw(TEXT))))
    inside, cut = raw(whole[IP])[20:], []
    for at in range(0, len(inside), 512):
        cut.append(Ether(src=whole.src, dst=whole.dst) / IP(src=whole[IP].src, dst=whole[IP].dst, id=3, proto=whole[IP].proto, frag=at // 8,
                                                          flags="MF" if at + 512 < len(inside) else 0) / Raw(inside[at:at + 512]))
    packets, _meta = load(saved(tmp_path, cut), show_status=False)
    assert [found[1:5] + (found[7],) for found in map(transport_of, packets) if found] == [(CLIENT, DEVICE, 40_000, 9_999, TEXT)]


@READERS
def test_an_option_in_front_of_ipv6s_fragment_header(tmp_path: Path, load) -> None:
    from scapy.all import IPv6ExtHdrHopByHop

    whole = raw(UDP(sport=40_000, dport=9_999, len=8 + len(TEXT), chksum=0) / Raw(TEXT))
    cut = [ETH / IPv6(src="fd00::5", dst="fd00::9") / IPv6ExtHdrHopByHop() / IPv6ExtHdrFragment(nh=17, id=3, offset=at // 8, m=int(at + 512 < len(whole)))
           / Raw(whole[at:at + 512]) for at in range(0, len(whole), 512)]
    packets, _meta = load(saved(tmp_path, cut), show_status=False)
    assert [found[1:5] + (found[7],) for found in map(transport_of, packets) if found] == [("fd00::5", "fd00::9", 40_000, 9_999, TEXT)]


def test_a_tunnels_bytes_count_once(tmp_path: Path) -> None:
    from pcapper.vpn import analyze_vpn

    cut = [_in_tunnel("GRE", piece) for piece in pieces(TEXT)]
    row, = analyze_vpn(saved(tmp_path, cut), show_status=False).tunnels
    assert (row.packets, row.client_bytes) == (len(cut), sum(len(raw(packet)) - 34 for packet in cut))  # behind both outer headers


def test_fragments_are_named_as_such(tmp_path: Path) -> None:
    from pcapper.ips import analyze_ips
    from pcapper.protocols import analyze_protocols

    path = saved(tmp_path, pieces(TEXT))
    assert {(row.protocol, row.packets) for row in analyze_protocols(path, show_status=False).conversations} == {("UDP fragments", 4), ("UDP", 1)}
    assert dict(analyze_ips(path, show_status=False).protocol_counts) == {"UDP fragments": 4, "UDP": 1}
