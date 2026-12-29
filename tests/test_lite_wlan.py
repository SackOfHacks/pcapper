"""Wi-Fi frames in the fast parser: most carry no packet that anybody can see,
and every answer is the one that scapy gives."""

from __future__ import annotations

import struct

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Raw

from pcapper import payloads, protocols
from pcapper.lite import UNSUPPORTED, LitePacket, _build_scapy
from pcapper.utils import extract_packet_endpoints, transport_of
from pcapper.wlan import frame_shape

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


def _managed(kind: int, before: int, *elements: bytes, flags: int = 0) -> bytes:
    return bytes([kind, flags, 0, 0]) + b"\xff" * 6 + A + A + bytes(2) + bytes(before) + b"".join(elements)


def _element(number: int, data: bytes) -> bytes:
    return bytes([number, len(data)]) + data


NAME, RATES, CHANNEL = _element(0, b"home"), _element(1, b"\x82\x84\x8b\x96"), _element(3, b"\6")
RSN = _element(48, bytes.fromhex("0100000fac040100000fac040100000fac020000"))
WPA = _element(221, bytes.fromhex("0050f20101000050f20201000050f20201000050f202"))
SEALED = {"WEP": b"\1\2\3\0", "TKIP": b"\1\x21\3\x20", "CCMP": b"\1\2\0\x20", "of a kind not known": b"\1\2\3\x20"}
SHAPES = {
    "beacon": _managed(0x80, 12, NAME, RATES, CHANNEL), "beacon of another name": _managed(0x80, 12, _element(0, b"next door"), RATES, CHANNEL),
    "beacon with WPA2": _managed(0x80, 12, NAME, RATES, RSN), "beacon with WPA": _managed(0x80, 12, NAME, RATES, WPA),
    "beacon that breaks off": _managed(0x80, 12, NAME, RATES)[:-2], "beacon without elements": _managed(0x80, 12),
    "probe request": _managed(0x40, 0, NAME, RATES), "association request": _managed(0x00, 4, NAME, RATES, RSN), "authentication": _managed(0xB0, 6),
    "deauthentication": _managed(0xC0, 2), "sealed deauthentication": _managed(0xC0, 26, flags=0x40), "action": _managed(0xD0, 3), "action, longer": _managed(0xD0, 30),
    "acknowledgement": bytes([0xD4, 0, 0, 0]) + A, "clear to send": bytes([0xC4, 0, 9, 0]) + A, "request to send": bytes([0xB4, 0, 9, 0]) + A + B,
    "block acknowledgement": bytes([0x94, 0, 9, 0]) + A + B + bytes(12), "no data": _data(0x48, 1), "no data, quality of service": _data(0xC8, 1) + b"\0\0",
    **{f"sealed with {how}": _data(0x08, 0x41) + start + bytes(range(4, 60)) for how, start in SEALED.items()},
    **{f"sealed with {how}, quality of service": _data(0x88, 0x41) + b"\0\0" + start + bytes(range(4, 60)) for how, start in SEALED.items()},
    "sealed, between access points": _data(0x08, 0x43, D) + SEALED["CCMP"] + bytes(range(4, 60)), "sealed, but short": _data(0x08, 0x41) + b"\1\2\3\x20\5",
}


def test_frames_of_one_shape_have_the_same_layers() -> None:
    """Whatever was seen before: each frame is named as scapy names it."""
    known: dict = {}
    for _again in range(2):
        for linktype, front in ((105, b""), (127, RADIOTAP)):
            for name, raw in SHAPES.items():
                lite = LitePacket(front + raw, linktype, ("us", 1, 0), len(front + raw))
                assert protocols._in_the_air(lite, known) == protocols._dissected(_build_scapy(lite)), name
    shapes = {name: frame_shape(raw, 105) for name, raw in SHAPES.items()}
    assert shapes["beacon"] == shapes["beacon of another name"] != shapes["beacon with WPA2"] and shapes["beacon with WPA"] != shapes["beacon with WPA2"]
    assert [name for name, shape in shapes.items() if shape is None] == ["beacon that breaks off", "sealed deauthentication", "action", "action, longer"]
    assert len({shapes[f"sealed with {how}"] for how in SEALED}) == len(SEALED)


def test_what_the_card_measured_makes_no_shape() -> None:
    """Time and signal differ from frame to frame. A header with two words for
    its fields, as cards with several antennas write it, counts like any other."""
    def front(time: int, signal: int, more: bool) -> bytes:
        fields = struct.pack("<QBb", time, 0, signal)  # the time, flags, the signal
        words = struct.pack("<II", 0x80000023, 0) if more else struct.pack("<I", 0x23)
        return struct.pack("<BBH", 0, 0, 4 + len(words) + (4 if more else 0) + len(fields)) + words + (bytes(4) if more else b"") + fields

    for more in (False, True):
        shapes = {frame_shape(front(time, -40 - time % 30, more) + SHAPES["beacon"], 127) for time in range(1, 200)}
        assert len(shapes) == 1 and None not in shapes, more
    assert frame_shape(front(1, -40, False) + SHAPES["beacon"], 127) != frame_shape(front(1, -40, True) + SHAPES["beacon"], 127)


def test_the_payload_of_a_frame_without_a_packet() -> None:
    for name, raw in SHAPES.items():
        lite = LitePacket(RADIOTAP + raw, 127, ("us", 1, 0), len(RADIOTAP + raw))
        assert payloads._without_ports(lite) == payloads._without_ports(_build_scapy(lite)) == ("", "", "Wi-Fi", RADIOTAP + raw), name
