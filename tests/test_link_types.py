"""Frames that a tap, a serial line, a firewall's log or a ring recorded with
something in front: every report reads what stands behind it."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, T0, goose, recorded
from scapy.all import ARP, IP, TCP, UDP, Dot1Q, Ether, IPv6, Raw  # type: ignore

from pcapper.arp import analyze_arp
from pcapper.goose import analyze_goose
from pcapper.http import analyze_http
from pcapper.link_types import turned
from pcapper.lite import LitePacket
from pcapper.lldp_dcp import analyze_lldp_dcp
from pcapper.pcap_cache import load_packets, load_records
from pcapper.pcapmeta import analyze_pcapmeta
from pcapper.protocols import analyze_protocols
from pcapper.routing import analyze_routing
from pcapper.utils import transport_of

ASK = b"GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n"
PACKET = bytes(IP(src=CLIENT, dst=DEVICE) / TCP(sport=40_000, dport=80, flags="PA", seq=7, ack=1) / Raw(ASK))
FRAME = bytes(Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09", type=0x0800) / PACKET)
CHECKSUM, PREAMBLE = b"\x11\x22\x33\x44", b"\x55" * 7 + b"\xd5"


def _field(kind: int, value: bytes, order: str) -> bytes:
    return struct.pack(order + "HH", 4 + len(value), kind) + value + bytes(-len(value) % 4)


# link type: a record that holds the packet (or the frame)
RECORDS = {
    "Cisco HDLC": (104, b"\x0f\0\x08\0" + PACKET),
    "Cisco HDLC on a line for PPP": (50, b"\x8f\0\x08\0" + PACKET),
    "Cisco HDLC with a direction": (205, b"\1\x0f\0\x08\0" + PACKET),
    "Frame Relay": (107, b"\x18\x41\x03\xcc" + PACKET),
    "Frame Relay, filled up": (107, b"\x18\x41\x03\0\xcc" + PACKET),
    "Frame Relay with SNAP": (107, b"\x18\x41\x03\0\x80\0\0\0\x08\0" + PACKET),
    "Frame Relay with a frame": (107, b"\x18\x41\x03\0\x80\0\x80\xc2\0\7" + FRAME),
    "Frame Relay, Cisco's way": (107, b"\x18\x41\x08\0" + PACKET),
    "ATM": (100, b"\xaa\xaa\x03\0\0\0\x08\0" + PACKET),
    "PPPoE": (51, b"\x11\0\0\1" + (len(PACKET) + 2).to_bytes(2, "big") + b"\0\x21" + PACKET),
    "preamble": (274, PREAMBLE + FRAME + CHECKSUM),
    "preamble of a frame that others may interrupt": (274, b"\x55" * 7 + b"\xe6" + FRAME + CHECKSUM),
    "netANALYZER": (240, bytes(4) + FRAME + CHECKSUM),
    "netANALYZER with preamble": (241, bytes(4) + PREAMBLE + FRAME + CHECKSUM),
    "pflog": (117, b"\x3d\2" + bytes(62) + PACKET),
    "enc": (109, bytes(12) + PACKET),
    "NFLOG": (239, b"\2\0\0\1" + _field(10, b"x\0", "<") + _field(9, PACKET, "<")),
    "NFLOG of another order": (239, b"\2\0\0\1" + _field(10, b"x\0", ">") + _field(9, PACKET, ">")),
    "pktap": (258, struct.pack("<III", 108, 1, 1) + bytes(96) + FRAME),
    "pktap with HDLC": (149, struct.pack("<III", 108, 1, 104) + bytes(96) + b"\x0f\0\x08\0" + PACKET),
    "HSR": (1, FRAME[:12] + b"\x89\x2f\x10\x40\0\7" + FRAME[12:]),
    "HSR behind a VLAN": (1, FRAME[:12] + b"\x81\0\0\5\x89\x2f\x10\x40\0\7" + FRAME[12:]),
    "FRER": (1, FRAME[:12] + b"\xf1\xc1\0\0\0\7" + FRAME[12:]),
    "MACsec, signed only": (1, FRAME[:12] + b"\x88\xe5\0\0\0\0\0\1" + FRAME[12:] + bytes(16)),
    "MACsec with its channel": (1, FRAME[:12] + b"\x88\xe5\x20\0\0\0\0\1" + bytes(8) + FRAME[12:] + bytes(16)),
}


def _block(kind: int, body: bytes) -> bytes:
    body += bytes(-len(body) % 4)
    return struct.pack("<II", kind, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))


def _pcapng(path: Path, linktype: int, *records: bytes, simple: bool = False, most: int = 0) -> Path:
    blocks = [_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)), _block(1, struct.pack("<HHI", linktype, 0, most))]
    for number, data in enumerate(records):
        ts = int((T0 + number) * 1e6)
        blocks.append(_block(3, struct.pack("<I", len(data)) + data) if simple else
                      _block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(data), len(data)) + data))
    path.write_bytes(b"".join(blocks))
    return path


@pytest.mark.parametrize("name", RECORDS)
def test_the_packet_behind_it_is_read(tmp_path: Path, name: str) -> None:
    linktype, record = RECORDS[name]
    for path in (recorded(tmp_path / "a.pcap", linktype, record), _pcapng(tmp_path / "a.pcapng", linktype, record)):
        for packets in (load_records(path, show_status=False)[0], load_packets(path, show_status=False)[0]):
            (packet,) = packets
            said = transport_of(packet)
            assert said is not None and (said[1:5], said[7:]) == ((CLIENT, DEVICE, 40_000, 80), (ASK, 0)), path.name
        assert analyze_http(path, show_status=False).total_requests == 1
        assert not analyze_pcapmeta(path, show_status=False).damage  # where the file ends is told by the records as they are in it


@pytest.mark.parametrize("name", RECORDS)
def test_one_that_is_cut_short_is_no_error(name: str) -> None:
    linktype, record = RECORDS[name]
    for size in range(len(record)):
        found = turned(record[:size], linktype, len(record))
        assert found is None or found.data and found.linktype in (1, 101, 104, 113)


def test_an_empty_or_a_strange_record_stays_as_it_is(tmp_path: Path) -> None:
    for linktype in (104, 107, 100, 51, 274, 240, 241, 117, 109, 239, 226, 258, 149, 204, 205, 206, 1):
        assert turned(b"", linktype, 0) is None
        turned(bytes(range(200)), linktype, 200)
        turned(b"\xff" * 200, linktype, 200)
    path = recorded(tmp_path / "a.pcap", 104, b"\x0f\0\x80\x35\0\0\0\2" + bytes(14), b"\xff\xff\xff\xff")  # the line's own keepalive
    assert [record.linktype for record in load_records(path, show_status=False)[0]] == [104, 104]
    assert analyze_protocols(path, show_status=False).port_protocols == [("Cisco HDLC", 2)]


def test_the_size_is_that_of_the_frame(tmp_path: Path) -> None:
    path = recorded(tmp_path / "a.pcap", 274, PREAMBLE + FRAME + CHECKSUM)
    (record,) = load_records(path, show_status=False)[0]
    assert (record.original, record.wirelen, record.linktype) == (FRAME, len(FRAME), 1)
    # A capture's size limit cuts the checksum off before anything else.
    path = recorded(tmp_path / "b.pcap", 274, (PREAMBLE + FRAME)[:60], wirelen=len(PREAMBLE + FRAME + CHECKSUM))
    (record,) = load_records(path, show_status=False)[0]
    assert (record.original, record.wirelen) == (FRAME[:52], len(FRAME))


def test_what_a_ring_carries_and_that_it_is_one(tmp_path: Path) -> None:
    def ring(frame: bytes, number: int) -> bytes:
        return frame[:12] + b"\x89\x2f\x10\x40" + number.to_bytes(2, "big") + frame[12:]

    head = Ether(src="02:00:00:00:00:05", dst="01:0c:cd:01:00:01", type=0x88B8)
    messages = [ring(bytes(head / Raw(goose(1, number, b"\x83\1\0"))), number) for number in range(3)]
    asks = ring(bytes(Ether(src="02:00:00:00:00:05", dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=CLIENT, pdst=DEVICE)), 9)
    supervision = ring(bytes(Ether(src="02:00:00:00:00:05", dst="01:15:4e:00:01:00", type=0x88FB) / Raw(bytes(46))), 10)
    path = recorded(tmp_path / "ring.pcap", 1, *messages, asks, supervision)
    assert analyze_goose(path, show_status=False).goose_packets == 3
    assert analyze_arp(path, show_status=False).arp_requests == 1
    summary = analyze_protocols(path, show_status=False)
    assert dict(summary.port_protocols) == {"IEC 61850 GOOSE": 3, "ARP": 1, "PRP/HSR supervision": 1}
    ethernet = summary.hierarchy.sub_protocols["Ethernet"]
    assert ethernet.sub_protocols["HSR"].packets == 5


def test_macsec_that_encrypts_stays_closed() -> None:
    assert turned(FRAME[:12] + b"\x88\xe5\x0c\0\0\0\0\1" + bytes(60), 1, 80) is None
    short = FRAME[:12] + b"\x88\xe5\0\x1e\0\0\0\1" + FRAME[12:42] + bytes(16) + b"\xee" * 9  # 30 bytes of content, then padding
    assert turned(short, 1, len(short)).data == FRAME[:42]  # type: ignore[union-attr]


def test_cdp_and_is_is_over_a_line(tmp_path: Path) -> None:
    def value(kind: int, text: bytes) -> bytes:
        return struct.pack(">HH", kind, 4 + len(text)) + text

    cdp = b"\2\xb4\0\0" + value(1, b"R1") + value(3, b"Serial1/0") + value(6, b"Cisco 2811")
    hello = b"\x83\x14\1\0\x11\1\0\0" + b"\1" + bytes.fromhex("111111111111") + b"\0\x1e\0\x14\1"
    hdlc = recorded(tmp_path / "hdlc.pcap", 104, b"\x8f\0\x20\0" + cdp, b"\x0f\0\xfe\xfe\x74" + hello)
    ppp = recorded(tmp_path / "ppp.pcap", 9, b"\xff\3\2\7" + cdp)
    relay = recorded(tmp_path / "relay.pcap", 107, b"\x18\x41\x03\0\x80\0\0\x0c\x20\0" + cdp, b"\x18\x41\x03" + hello)
    for path in (hdlc, ppp, relay):
        (row,) = analyze_lldp_dcp(path, show_status=False).neighbours
        assert (row.name, row.port, row.system, row.mac) == ("R1", "Serial1/0", "Cisco 2811", ""), path.name
    for path in (hdlc, relay):
        routing = analyze_routing(path, show_status=False)
        assert dict(routing.protocols) == {"IS-IS": 1} and [row.identity for row in routing.routers.values()] == ["1111.1111.1111"]
    assert dict(analyze_protocols(hdlc, show_status=False).port_protocols) == {"CDP": 1, "OSI": 1}


@pytest.mark.parametrize("most", [0, 40, 65_535])
def test_a_simple_packet_block(tmp_path: Path, most: int) -> None:
    """The size limit of its interface applies, and 0 is none: scapy left nothing of the packet."""
    path = _pcapng(tmp_path / "a.pcapng", 1, FRAME, simple=True, most=most)
    expected = FRAME[:most] if most == 40 else FRAME
    assert [bytes(record.original) for record in load_records(path, show_status=False)[0]] == [expected]
    assert [bytes(packet) for packet in load_packets(path, show_status=False)[0]] == [expected]


def test_ipv6_over_a_line_and_tags_on_ordinary_frames(tmp_path: Path) -> None:
    packet = bytes(IPv6(src="2001:db8::5", dst="2001:db8::9") / UDP(sport=5, dport=6) / Raw(b"x"))
    path = recorded(tmp_path / "a.pcap", 104, b"\x0f\0\x86\xdd" + packet)
    assert [transport_of(record)[1:5] for record in load_records(path, show_status=False)[0]] == [("2001:db8::5", "2001:db8::9", 5, 6)]
    tagged = bytes(Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09") / Dot1Q(vlan=5, type=0x0800) / PACKET)
    assert turned(tagged, 1, len(tagged)) is None and turned(FRAME, 1, len(FRAME)) is None
    record = LitePacket(FRAME, 1, ("us", 0, 0), len(FRAME))
    assert record.taken is None
