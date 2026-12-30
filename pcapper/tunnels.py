"""What a tunnel carries: where the packets and frames inside it stand, read
from the bytes. A network that is mirrored (ERSPAN, VXLAN, GRE) or carried over
another has all of its traffic in there.

Every report tells of the hosts inside. ``--vpn`` tells of the tunnels
themselves, ``--sizes`` and ``--qos`` of the packets as they cross the wire."""

from __future__ import annotations

from typing import Iterator, NamedTuple, Optional

from .lite import MOST_NESTED, LitePacket, frame_bytes
from .tunnel_layers import GTP, TEREDO, frame_behind_session, packet_in_gtp, packet_in_teredo

_IPV4, _IPV6, _ETHERNET, _MPLS, _PPPOE, _ERSPAN, _ERSPAN_3 = 0x0800, 0x86DD, 0x6558, 0x8847, 0x8864, 0x88BE, 0x22EB
_TAGS = frozenset({0x8100, 0x88A8, 0x9100, 0x9200, 0x9300})
_TAG_BYTES = frozenset(kind.to_bytes(2, "big") for kind in _TAGS)
_PPP = {0x0021: _IPV4, 0x0057: _IPV6}
_BY_VERSION = {4: _IPV4, 6: _IPV6}
_UDP, _GRE, _FRAGMENT = 17, 47, 44
CARRIED = {4: _IPV4, 41: _IPV6, 137: _MPLS}  # IP's protocols for a packet inside
ETHERNET_IN_IP, L2TP_3 = 97, 115  # and for a whole frame
SIGNED = 51
FRAMED = frozenset({ETHERNET_IN_IP, L2TP_3})
_OPTIONS = frozenset({0, 43, 60})  # headers of IPv6 that may stand in front of the one of a fragment
_VXLAN, _GENEVE = frozenset({4789, 8472}), 6081
WRAPS = frozenset(port.to_bytes(2, "big") for port in (*_VXLAN, _GENEVE, GTP, TEREDO))
# By link type: where the kind of the packet stands (-1: nowhere, its version tells) and where the packet starts.
BEGINS = {1: (12, 14), 113: (14, 16), 276: (0, 20), 12: (-1, 0), 101: (-1, 0), 228: (-1, 0), 229: (-1, 0), 0: (-1, 4), 108: (-1, 4)}


class IpHeader(NamedTuple):
    version: int  # 0: the frame carries something else
    at: int  # where it starts
    frame: int  # where the Ethernet header in front of it starts; -1 without one, as in a tunnel for packets alone
    is_part: bool  # of a datagram in fragments, so that what follows is none of a header
    lengths: tuple[int, ...]  # where the headers in front of it say how much follows them


def ip_headers(data: bytes, linktype: int) -> Iterator[IpHeader]:
    """The IP headers of a frame, a tunnel's first and then the one inside it,
    through tags and labels. A frame that is cut short ends them."""
    begins = BEGINS.get(linktype)
    try:
        if begins is None:
            from .frame_heads import read_head

            head = read_head(data, linktype)
            kind, at, frame = head.ethertype if head.version else 0, head.at, head.receiver
        else:
            named, at = begins
            kind = data[named] << 8 | data[named + 1] if named >= 0 else _BY_VERSION.get(data[at] >> 4, 0)
            frame = 0 if linktype == 1 else -1
        yield from _walk(data, kind, at, frame)
    except IndexError:
        return


def _walk(data: bytes, kind: int, at: int, frame: int) -> Iterator[IpHeader]:
    lengths: list[int] = []

    def number_at(place: int) -> int:
        return data[place] << 8 | data[place + 1]

    for _header in range(2 * MOST_NESTED):
        if kind == _IPV4:
            if data[at] >> 4 != 4 or data[at] & 15 < 5:
                return
            is_part = bool(data[at + 6] & 0x3F or data[at + 7])
            data[at + 19]  # all of it is there
            yield IpHeader(4, at, frame, is_part, tuple(lengths))
            if is_part:
                return
            lengths.append(at + 2)
            number, at = data[at + 9], at + (data[at] & 15) * 4
        elif kind == _IPV6:
            if data[at] >> 4 != 6:
                return
            begin, number, at = at, data[at + 6], at + 40
            for _option in range(MOST_NESTED):
                if number not in _OPTIONS:
                    break
                number, at = data[at], at + 8 + 8 * data[at + 1]
            is_part = number == _FRAGMENT and bool(number_at(at + 2) & 0xFFF9)  # else "atomic": whole, with the header all the same
            data[begin + 39]
            yield IpHeader(6, begin, frame, is_part, tuple(lengths))
            if is_part:
                return
            if number == _FRAGMENT:
                number, at = data[at], at + 8
            lengths.append(begin + 4)
        elif kind in _TAGS:
            kind, at = number_at(at + 2), at + 4
            continue
        elif kind == _ETHERNET:
            kind, at, frame = number_at(at + 12), at + 14, at
            continue
        elif kind in (_MPLS, _MPLS + 1):
            for _label in range(MOST_NESTED):
                at += 4
                if data[at - 2] & 1:  # the last one: the version tells what follows
                    break
            else:
                return
            kind = _BY_VERSION.get(data[at] >> 4, 0)
            continue
        elif kind == _PPPOE:
            lengths.append(at + 4)
            kind, at = _PPP.get(number_at(at + 6), 0), at + 8
            continue
        else:
            if lengths and frame > 0:  # a frame without an IP packet
                yield IpHeader(0, at, frame, False, tuple(lengths))
            return
        if number == SIGNED:  # IPsec's authentication header, and what it signs in clear
            number, at = data[at], at + 8 + 4 * data[at + 1]
        # Behind an IP header: another packet, in a tunnel.
        frame = -1
        if number == _GRE:
            flags, version, kind = data[at], data[at + 1], number_at(at + 2)
            at += 4 + 4 * (bool(flags & 0xC0) + bool(flags & 0x20) + bool(flags & 0x10) + bool(version & 0x80))
            if kind == _ERSPAN:
                kind, at = _ETHERNET, at + (8 if flags & 0x10 else 0)  # its first kind has no header of its own
            elif kind == _ERSPAN_3:
                kind, at = _ETHERNET, at + (20 if data[at + 11] & 1 else 12)
        elif number == _UDP and number_at(at + 2) in _VXLAN and data[at + 8] & 8:  # its flag: the port may be a client's
            lengths.append(at + 4)
            kind, at = _ETHERNET, at + 16
        elif number == _UDP and number_at(at + 2) == _GENEVE:
            lengths.append(at + 4)
            kind, at = number_at(at + 10), at + 16 + 4 * (data[at + 8] & 0x3F)
        elif number == _UDP and number_at(at + 2) == GTP or number == _UDP and TEREDO in (number_at(at), number_at(at + 2)):
            begin = (packet_in_gtp if number_at(at + 2) == GTP else packet_in_teredo)(data, at + 8)
            if begin >= 0:
                lengths.append(at + 4)
            kind, at = _BY_VERSION[data[begin] >> 4] if begin >= 0 else 0, max(at, begin)
        elif number == ETHERNET_IN_IP:
            kind, at = _ETHERNET, at + 2
        elif number == L2TP_3:
            at = frame_behind_session(data, at)
            kind = _ETHERNET if at >= 0 else 0
        else:
            kind = CARRIED.get(number, 0)


def may_be_tunnel(data: bytes, version: int, at: int) -> bool:
    """Whether what an IP header carries may be another packet."""
    if version == 4:
        number, ports = data[at + 9], at + (data[at] & 15) * 4
    else:
        number, ports = data[at + 6], at + 40
    return number == _GRE or number in CARRIED or number in FRAMED or number in _OPTIONS or number == SIGNED or number == _UDP and data[ports + 2 : ports + 4] in WRAPS


def frame_in(data: bytes, linktype: int) -> Optional[bytes]:
    """The innermost Ethernet frame that a tunnel carries, None without one."""
    found = None
    for header in ip_headers(data, linktype):
        found = header if header.frame > 0 and header.lengths else found
    if found is None:
        return None
    size = found.lengths[0]  # of the outermost packet: what follows it is padding
    begin = size - 2 if data[size - 2] >> 4 == 4 else size - 4
    says = data[size] << 8 | data[size + 1]
    end = begin + says if data[begin] >> 4 == 4 else begin + 40 + says if data[begin] >> 4 == 6 else 0
    return data[found.frame : end if says and end > found.frame + 14 else len(data)]


def innermost_frame(pkt: object) -> tuple[bytes, int]:
    """A record's bytes and link type; of a tunnel for whole frames, as a
    mirrored port sends them, those of the frame inside it."""
    if type(pkt) is LitePacket:
        inside = pkt.frame_inside()
        return (inside, 1) if inside is not None else (pkt.original, pkt.linktype)
    data, linktype = frame_bytes(pkt, whole=True)
    inside = frame_in(data, linktype)
    return (inside, 1) if inside is not None else (data, linktype)


def payload_of_type(frame: bytes, ethertype: int) -> Optional[tuple[str, str, bytes]]:
    """(source, destination, what it carries) of an Ethernet frame, when that
    is of an EtherType, behind VLAN tags or not."""
    at = 12
    while (frame[at : at + 2] in _TAG_BYTES) and len(frame) >= at + 6:
        at += 4
    if frame[at : at + 2] != ethertype.to_bytes(2, "big"):
        return None
    return frame[6:12].hex(":"), frame[:6].hex(":"), frame[at + 2 :]
