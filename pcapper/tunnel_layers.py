"""Tunnels that scapy doesn't open itself: where the packet or frame inside
begins, and whether it is such a tunnel at all, told by the bytes; and layers
for scapy, in which all that stands in front of it is one field."""

from __future__ import annotations

from typing import Any, Callable

from scapy.fields import ByteField, StrLenField  # type: ignore
from scapy.layers.inet import ICMP, IP, UDP  # type: ignore
from scapy.layers.inet6 import IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting, _IPv6ExtHdr  # type: ignore
from scapy.layers.l2 import GRE, Ether  # type: ignore
from scapy.packet import Packet, Raw, bind_layers, split_layers  # type: ignore

try:
    from scapy.layers.ipsec import AH  # type: ignore
except Exception:  # noqa: BLE001 - without cryptography
    AH = None

GTP, TEREDO = 2152, 3544
_SURE = {0x0806: 0, 0x88CC: 2, 0x9000: 0, 0x8100: -1, 0x88A8: -1}  # types of a frame, with the byte that follows if it is always the same
_LLC = frozenset({b"\xaa\xaa\x03", b"\x42\x42\x03", b"\xfe\xfe\x03"})
_IN_IPV6 = frozenset({0, 6, 17, 43, 44, 50, 51, 58, 59, 60})  # what a packet there may carry


def frame_behind_session(data: bytes, at: int) -> int:
    """Where the frame starts in L2TP's version 3 (RFC 3931): behind the number
    of its session, and behind a cookie and four more bytes if both ends agreed
    on them, of which the packet says nothing. -1 where that can't be told."""
    if data[at : at + 4] == bytes(4):  # the tunnel's own talk
        return -1
    for begin in range(at + 4, min(at + 20, len(data) - 16), 4):
        kind, first = data[begin + 12] << 8 | data[begin + 13], data[begin + 14]
        if kind == 0x0800 and first == 0x45 or kind == 0x86DD and first >> 4 == 6 or _SURE.get(kind, 256) in (-1, first):
            return begin
        if 3 <= kind <= len(data) - begin - 14 and kind <= 1500 and data[begin + 14 : begin + 17] in _LLC:
            return begin
    return -1


def packet_in_gtp(data: bytes, at: int) -> int:
    """Where the packet starts in the user plane of a mobile network (3GPP TS
    29.281). -1: it holds none, or is something else."""
    if len(data) < at + 28 or data[at] >> 4 != 3 or data[at + 1] != 255:
        return -1
    begin, following = at + (12 if data[at] & 7 else 8), data[at + 11] if data[at] & 4 else 0
    while following and begin < len(data) and data[begin]:
        begin += 4 * data[begin]
        following = data[begin - 1] if begin <= len(data) else 0
    size = _size_of_packet(data, begin)
    return begin if size and size == at + 8 + (data[at + 2] << 8 | data[at + 3]) - begin else -1


def packet_in_teredo(data: bytes, at: int) -> int:
    """Where the IPv6 packet starts that crosses an IPv4 network (RFC 4380),
    behind two indicators that may stand in front of it. -1: there is none."""
    if data[at : at + 2] == b"\0\1" and len(data) > at + 13:
        at += 13 + data[at + 2] + data[at + 3]
    if data[at : at + 2] == b"\0\0":
        at += 8
    return at if _size_of_packet(data, at) and data[at] >> 4 == 6 and data[at + 6] in _IN_IPV6 else -1


def _size_of_packet(data: bytes, at: int) -> int:
    """How long the IP packet is that starts there, 0 if none does."""
    if len(data) >= at + 20 and data[at] >> 4 == 4 and data[at] & 15 >= 5:
        return data[at + 2] << 8 | data[at + 3]
    return 40 + (data[at + 4] << 8 | data[at + 5]) if len(data) >= at + 40 and data[at] >> 4 == 6 else 0


class _Wrapper(Packet):
    _begin: Callable[[bytes, int], int]
    fields_desc = [StrLenField("head", b"", length_from=lambda pkt: begin if (begin := type(pkt)._begin(pkt.original, 0)) >= 0 else len(pkt.original))]

    @classmethod
    def dispatch_hook(cls, _pkt: Any = None, *_args: Any, **_kwargs: Any) -> Any:
        return cls if _pkt is None or cls._begin(bytes(_pkt), 0) >= 0 else Raw

    def guess_payload_class(self, payload: bytes) -> Any:
        return {4: IP, 6: IPv6}.get(payload[0] >> 4, Raw) if payload else Raw


class L2TPv3(_Wrapper):
    name = "L2TPv3"
    _begin = staticmethod(frame_behind_session)

    def guess_payload_class(self, payload: bytes) -> Any:
        return Ether


class GtpU(_Wrapper):
    name = "GTP"
    _begin = staticmethod(packet_in_gtp)


class Teredo(_Wrapper):
    name = "Teredo"
    _begin = staticmethod(packet_in_teredo)


class SignedHeader(_IPv6ExtHdr):
    """IPsec's authentication header (RFC 4302): what follows is in clear."""

    name = "IPsec AH"
    fields_desc = [ByteField("nh", 59), ByteField("len", 4), StrLenField("rest", b"", length_from=lambda pkt: 4 * pkt.len + 6)]

    def guess_payload_class(self, payload: bytes) -> Any:
        return {1: ICMP, 41: IPv6, 47: GRE}.get(self.nh) or super().guess_payload_class(payload)


if AH is not None:  # scapy's own leaves what follows as bytes
    split_layers(IP, AH, proto=51)
    split_layers(IPv6, AH, nh=51)
bind_layers(IP, SignedHeader, proto=51)
for _before in (IPv6, IPv6ExtHdrHopByHop, IPv6ExtHdrDestOpt, IPv6ExtHdrRouting, IPv6ExtHdrFragment, SignedHeader):
    bind_layers(_before, SignedHeader, nh=51)
bind_layers(IP, L2TPv3, proto=115)
bind_layers(IPv6, L2TPv3, nh=115)
bind_layers(UDP, GtpU, dport=GTP)
bind_layers(UDP, Teredo, dport=TEREDO)
bind_layers(UDP, Teredo, sport=TEREDO)
