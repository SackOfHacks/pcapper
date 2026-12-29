"""Wi-Fi frames in the fast parser: most carry no packet that anybody can see,
and every answer is the one that scapy gives."""

from __future__ import annotations

import struct

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Raw

from pcapper.lite import UNSUPPORTED, LitePacket, _build_scapy
from pcapper.utils import extract_packet_endpoints, transport_of

A, B, C, D = (bytes([2, 0, 0, 0, 0, n]) for n in range(1, 5))
SNAP = b"\xaa\xaa\x03\0\0\0"
RADIOTAP = struct.pack("<BBHI", 0, 0, 8, 0)
WITH_CHECKSUM = struct.pack("<BBHIBx", 0, 0, 10, 0x02, 0x10)
PADDED = struct.pack("<BBHIBx", 0, 0, 10, 0x02, 0x20)

SEGMENT = bytes(IP(src="10.0.0.5", dst="192.0.2.7") / TCP(sport=40000, dport=9999, flags="PA", seq=7) / Raw(b"hello"))
DATAGRAM = bytes(IPv6(src="fe80::1", dst="fe80::2") / UDP(sport=5000, dport=5001) / Raw(b"hi"))
ASKED = bytes(ARP(op=1, hwsrc="02:00:00:00:00:01", psrc="10.0.0.5", pdst="10.0.0.1"))


def _data(kind: int, flags: int, more: bytes = b"") -> bytes:
    return bytes([kind, flags, 0, 0]) + A + B + C + b"\0\0" + more


FRAMES = {
    "beacon": (127, RADIOTAP + bytes([0x80, 0, 0, 0]) + b"\xff" * 6 + A + A + bytes(2) + bytes(12) + b"\0\4home"),
    "acknowledgement": (127, RADIOTAP + bytes([0xD4, 0, 0, 0]) + A),
    "no data": (105, _data(0x48, 1)),
    "encrypted": (127, RADIOTAP + _data(0x08, 0x41) + bytes(8) + bytes(range(60))),
    "in clear": (105, _data(0x08, 1) + SNAP + b"\x08\x00" + SEGMENT),
    "quality of service": (127, RADIOTAP + _data(0x88, 2) + b"\0\0" + SNAP + b"\x08\x00" + SEGMENT),
    "padded": (127, PADDED + _data(0x88, 2) + b"\0\0" + b"\0\0" + SNAP + b"\x08\x00" + SEGMENT),
    "checksum behind": (127, WITH_CHECKSUM + _data(0x08, 2) + SNAP + b"\x08\x00" + SEGMENT + b"\1\2\3\4"),
    "between access points": (105, _data(0x08, 3, D) + SNAP + b"\x08\x00" + SEGMENT),
    "IPv6": (105, _data(0x08, 1) + SNAP + b"\x86\xdd" + DATAGRAM),
    "ARP": (105, _data(0x08, 1) + SNAP + b"\x08\x06" + ASKED),
    "key handshake": (105, _data(0x08, 1) + SNAP + b"\x88\x8e" + b"\2\3\0\4abcd"),
    "several packets in one": (105, _data(0x88, 2) + b"\x80\0" + A + B + struct.pack(">H", 8 + len(SEGMENT)) + SNAP + b"\x08\x00" + SEGMENT),
    "cut short": (105, _data(0x08, 1)[:20]),
    "nothing": (127, RADIOTAP),
}


@pytest.mark.parametrize("name", FRAMES)
def test_the_answer_is_scapys(name: str) -> None:
    linktype, raw = FRAMES[name]
    lite = LitePacket(raw, linktype, ("us", 1, 0), len(raw))
    real = _build_scapy(lite)
    assert transport_of(lite) == transport_of(real)
    for include_arp in (True, False):
        assert extract_packet_endpoints(lite, include_arp=include_arp) == extract_packet_endpoints(real, include_arp=include_arp)


def test_which_frames_need_scapy() -> None:
    def layers(name: str) -> tuple:
        linktype, raw = FRAMES[name]
        return LitePacket(raw, linktype, ("us", 1, 0), len(raw)).headers()

    assert {name for name in FRAMES if UNSUPPORTED in layers(name)[1:]} == {"key handshake", "padded", "several packets in one", "cut short", "nothing"}
    assert {name for name in FRAMES if layers(name) == (None, None, None)} == {"beacon", "acknowledgement", "no data", "encrypted"}
    assert layers("quality of service")[2][:3] == layers("in clear")[2][:3] == (True, 40000, 9999)
