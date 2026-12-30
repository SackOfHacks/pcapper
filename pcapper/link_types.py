"""Frames in the form that every report reads.

Some captures put something in front of the usual frame or packet: taps keep
its preamble and checksum (IEEE 802.3br, netANALYZER), serial lines have a
header of their own (Cisco's HDLC, Frame Relay), and so have the logs of
firewalls and macOS (pflog, NFLOG, enc, pktap). Networks that send each frame
twice tag it for that (HSR, FRER), and MACsec signs it, encrypted or not. The
readers hand on what stands behind all this, once for all reports; the size of
a packet is then that of what is handed on."""

from __future__ import annotations

from typing import Callable, NamedTuple, Optional

ETHERNET, PPP, RAW_IP, COOKED, HDLC, FRAME_RELAY = 1, 9, 101, 113, 104, 107
TAKEN_KEY = "_pcapper_taken"  # in a scapy packet's attributes: as LitePacket.taken
VLAN = b"\x81\x00"
_VLANS = (VLAN, b"\x88\xa8")
_TWICE = {b"\x89\x2f": "HSR", b"\xf1\xc1": "FRER"}
_MACSEC = b"\x88\xe5"
TAGGED = frozenset({*_TWICE, _MACSEC})
_OF_HDLC, _OF_PPP, _OF_FRAME_RELAY = 513, 512, 770  # kinds of links as Linux numbers them
_SLARP = 0x8035  # in HDLC the line's own keepalives
_OSI = b"\xfe\xfe"
_PREAMBLE = 0x55
_STARTS = frozenset({0xD5, 0xE6, 0x4C, 0x7F, 0xB3})  # ends a preamble: a frame begins, one that others may interrupt with the last four
_CHECKSUM = 4


class Taken(NamedTuple):
    """What a record was before."""

    tag: str  # that was taken off the frame
    stored: int  # bytes in the file


class Turned(NamedTuple):
    data: bytes
    linktype: int
    wirelen: int
    tag: str = ""


def _packet(data: bytes, wirelen: int, at: int) -> Optional[Turned]:
    """The IP packet that starts there."""
    return Turned(data[at:], RAW_IP, wirelen - at) if data[at] >> 4 in (4, 6) else None


def _cooked(kind: bytes, content: bytes, wirelen: int, link: int) -> Turned:
    """As Linux records what comes over a link without addresses."""
    return Turned(b"\0\0" + link.to_bytes(2, "big") + bytes(10) + kind + content, COOKED, wirelen + 16)


def _of_type(data: bytes, wirelen: int, at: int, link: int) -> Optional[Turned]:
    """What an EtherType at ``at`` announces."""
    kind = data[at] << 8 | data[at + 1]
    if kind in (0x0800, 0x86DD):
        return _packet(data, wirelen, at + 2)
    return None if kind < 0x600 or kind == _SLARP else _cooked(data[at : at + 2], data[at + 2 :], wirelen - at - 2, link)


def _snap(data: bytes, wirelen: int, at: int, link: int) -> Optional[Turned]:
    """Behind a maker's number and a type: an EtherType, CDP, or a whole frame."""
    maker, kind = data[at : at + 3], data[at + 3 : at + 5]
    if maker == b"\0\x80\xc2" and kind in (b"\0\1", b"\0\7"):  # bridged, the first with its checksum
        return Turned(data[at + 5 :], ETHERNET, wirelen - at - 5)
    return _of_type(data, wirelen, at + 3, link) if maker in (b"\0\0\0", b"\0\0\x0c") else None


def _hdlc(data: bytes, wirelen: int) -> Optional[Turned]:
    """Cisco's: 0F to the other end or 8F to all, 00, an EtherType."""
    return _of_type(data, wirelen, 2, _OF_HDLC) if data[0] in (0x0F, 0x8F) and not data[1] else None


def _frame_relay(data: bytes, wirelen: int) -> Optional[Turned]:
    """RFC 2427, or Cisco's own way: an EtherType behind the address."""
    at = 1 + next(place for place in range(1, 4) if data[place] & 1)
    if data[at] != 3:
        return _of_type(data, wirelen, at, _OF_FRAME_RELAY)
    at += 1 + (not data[at + 1])  # a byte may fill it up
    kind = data[at]
    if kind in (0xCC, 0x8E):
        return _packet(data, wirelen, at + 1)
    if kind == 0x80:
        return _snap(data, wirelen, at + 1, _OF_FRAME_RELAY)
    return _cooked(_OSI, data[at:], wirelen - at, _OF_FRAME_RELAY) if kind in (0x81, 0x82, 0x83) else None


def _llc(data: bytes, wirelen: int) -> Optional[Turned]:  # RFC 2684, ATM
    return _snap(data, wirelen, 3, _OF_PPP) if data[:3] == b"\xaa\xaa\x03" else None


def _pppoe(data: bytes, wirelen: int) -> Optional[Turned]:
    return _cooked(b"\x88\x63" if data[1] else b"\x88\x64", data, wirelen, _OF_PPP) if data[0] == 0x11 else None


def _behind_preamble(data: bytes, wirelen: int, at: int = 0) -> Optional[Turned]:
    begin = at
    while begin < at + 8 and data[begin] == _PREAMBLE:
        begin += 1
    if begin == at or data[begin] not in _STARTS:
        return None
    end = len(data) - _CHECKSUM if wirelen <= len(data) else len(data)  # one that is cut short lost its checksum first
    return Turned(data[begin + 1 : end], ETHERNET, wirelen - begin - 1 - _CHECKSUM)


def _net_analyzer(data: bytes, wirelen: int) -> Optional[Turned]:
    return Turned(data[4 : len(data) - _CHECKSUM if wirelen <= len(data) else len(data)], ETHERNET, wirelen - 4 - _CHECKSUM) if len(data) > 22 else None


def _pflog(data: bytes, wirelen: int) -> Optional[Turned]:
    return _packet(data, wirelen, data[0] + 3 & ~3) if data[0] >= 28 else None


def _nflog(data: bytes, wirelen: int) -> Optional[Turned]:
    """The packet is one of the fields: each a length and a type, in the order
    of bytes of the computer that wrote them."""
    order = "little" if data[5] < data[4] or not data[5] else "big"
    at = 4
    while at + 4 <= len(data):
        size, kind = int.from_bytes(data[at : at + 2], order), int.from_bytes(data[at + 2 : at + 4], order) & 0x7FFF  # type: ignore[arg-type]
        if size < 4:
            return None
        if kind == 9:
            return _packet(data[: at + size], at + size, at + 4)
        at += size + 3 & ~3
    return None


def _pktap(data: bytes, wirelen: int) -> Optional[Turned]:
    """macOS': its size, whether a packet follows, and the type of its link."""
    size, follows, linktype = (int.from_bytes(data[at : at + 4], "little") for at in (0, 4, 8))
    if follows != 1 or not 48 <= size < len(data) or linktype > 0xFFFF:
        return None
    inside = Turned(data[size:], linktype, wirelen - size)
    return turned(*inside[:3]) or inside


def _directed(linktype: int) -> Callable[[bytes, int], Optional[Turned]]:
    """A byte in front says who sent it."""
    def turn(data: bytes, wirelen: int) -> Optional[Turned]:
        return turned(data[1:], linktype, wirelen - 1) or Turned(data[1:], linktype, wirelen - 1)

    return turn


LINKS: dict[int, Callable[[bytes, int], Optional[Turned]]] = {
    HDLC: _hdlc, PPP: _hdlc, 50: _hdlc,  # a line set up for PPP may speak HDLC
    FRAME_RELAY: _frame_relay, 51: _pppoe, 100: _llc, 274: _behind_preamble, 240: _net_analyzer,
    241: lambda data, wirelen: _behind_preamble(data, wirelen, 4), 109: lambda data, wirelen: _packet(data, wirelen, 12),
    226: lambda data, wirelen: _packet(data, wirelen, 24), 117: _pflog, 239: _nflog, 258: _pktap, 149: _pktap,
    204: _directed(PPP), 205: _directed(HDLC), 206: _directed(FRAME_RELAY),
}


def _untagged(data: bytes, wirelen: int) -> Optional[Turned]:
    """An Ethernet frame without the tag of a ring or of MACsec."""
    at = 16 if data[12:14] in _VLANS else 12
    kind = data[at : at + 2]
    if kind in _TWICE:
        return Turned(data[:at] + data[at + 6 :], ETHERNET, wirelen - 6, _TWICE[kind])
    if kind != _MACSEC or data[at + 2] & 0x0C:  # encrypted
        return None
    begin, short = at + (16 if data[at + 2] & 0x20 else 8), data[at + 3] & 0x3F
    end = begin + short if short else len(data) - 16 if wirelen <= len(data) else len(data)
    return Turned(data[:at] + data[begin:end], ETHERNET, wirelen - (begin - at) - (len(data) - end), "MACsec")


def turned(data: bytes, linktype: int, wirelen: int) -> Optional[Turned]:
    """The frame or packet inside a record, None where it is one itself or
    can't be told."""
    turn = _untagged if linktype == ETHERNET else LINKS.get(linktype)
    try:
        found = turn(data, wirelen) if turn is not None else None
    except (IndexError, StopIteration):  # cut short
        return None
    return found if found is not None and found.data else None
