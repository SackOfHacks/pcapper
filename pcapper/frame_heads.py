"""Where the IP header of a frame starts and which priority the link below gives
it, read from the frame's bytes: for reports on what a network does to every
packet (:mod:`pcapper.health`, :mod:`pcapper.qos`, :mod:`pcapper.sizes`), Wi-Fi
frames and rarer link types included. A tunnel's outer header is the one read,
unless a report on hosts asks for the one inside."""

from __future__ import annotations

from functools import lru_cache
from socket import AF_INET, AF_INET6, inet_ntop
from typing import NamedTuple

from .lite import MOST_NESTED, WLAN_LINKTYPES, frame_bytes
from .tunnels import ip_headers, may_be_tunnel
from .wlan import _frame_start

_VLAN = frozenset({0x8100, 0x88A8, 0x9100, 0x9200, 0x9300})
_RAW_IP = frozenset({12, 14, 101, 228, 229})
_LOOPBACK = frozenset({0, 108})
_IP = {0x0800: 4, 0x86DD: 6}
_PPP = {0x0021: 0x0800, 0x0057: 0x86DD}
_ETHERTYPES, _LABELS = {4: 0x0800, 6: 0x86DD}, frozenset({0x8847, 0x8848})  # the latter are MPLS


class Head(NamedTuple):
    version: int  # 4 or 6; 0 without an IP header
    at: int  # where that header starts
    ethertype: int  # what the frame carries, -1 when it doesn't say
    vlan_priority: int  # 802.1p, of the outermost tag; -1 without one
    wifi_priority: int  # 802.11's user priority; -1 without one
    wifi: int  # the first byte of the 802.11 header: type and subtype; -1 for another link
    sender: int = -1  # where the sender's MAC address stands; -1 without one
    receiver: int = -1


_NONE = Head(0, -1, -1, -1, -1, -1)


def _ip(data: bytes, at: int, ethertype: int, vlan: int = -1, wifi_priority: int = -1, wifi: int = -1, sender: int = -1, receiver: int = -1) -> Head:
    version = _IP.get(ethertype, 0)
    # The header must be there in full and say the same.
    if version and (len(data) < at + (20 if version == 4 else 40) or data[at] >> 4 != version):
        version = 0
    return Head(version, at if version else -1, ethertype, vlan, wifi_priority, wifi, sender, receiver)


def _ethernet(data: bytes, at: int, sender: int, receiver: int) -> Head:
    """From the type field at ``at`` on."""
    vlan = -1
    while at + 2 <= len(data):
        kind = (data[at] << 8) | data[at + 1]
        at += 2
        if kind in _VLAN and at + 4 <= len(data):
            vlan = data[at] >> 5 if vlan < 0 else vlan
            at += 2
            continue
        if kind == 0x8864 and at + 8 <= len(data):  # PPPoE
            kind, at = _PPP.get((data[at + 6] << 8) | data[at + 7], kind), at + 8
        elif kind in _LABELS:
            for _label in range(MOST_NESTED):
                at += 4
                if at >= len(data) or data[at - 2] & 1:  # the last one: the version tells what follows
                    break
            kind = _ETHERTYPES.get(data[at] >> 4, kind) if at < len(data) and data[at - 2] & 1 else kind
        return _ip(data, at, kind, vlan, sender=sender, receiver=receiver)
    return _NONE


# Where 802.11's data frames have the addresses of receiver and sender, by the
# bits "to the access point" and "from it".
_ENDS = ((4, 10), (16, 10), (4, 16), (16, 24))


def _wlan(data: bytes, linktype: int) -> Head:
    start = _frame_start(data, linktype)
    at = start.at
    if at < 0 or at + 10 > len(data) or data[at] & 3:
        return _NONE
    kind, flags = data[at], data[at + 1]
    if kind >> 2 & 3 != 2 or kind & 0x40:  # no data frame, or one without content
        return Head(0, -1, -1, -1, -1, kind)
    body, priority = at + (30 if flags & 3 == 3 else 24), -1
    receiver, sender = (at + place if len(data) >= body else -1 for place in _ENDS[flags & 3])
    if kind & 0x80 and body + 2 <= len(data):
        priority = data[body] & 7
        body += 2 + (4 if flags & 0x80 else 0)
        if start.padded:
            body = at + (body - at + 3 & ~3)
    if flags & 0x40 or data[body:body + 6] not in (b"\xaa\xaa\x03\0\0\0", b"\xaa\xaa\x03\0\0\xf8"):  # encrypted, or an aggregate
        return Head(0, -1, -1, -1, priority, kind, sender, receiver)
    return _ip(data, body + 8, (data[body + 6] << 8 | data[body + 7]) if body + 8 <= len(data) else -1, -1, priority, kind, sender, receiver)


def read_head(data: bytes, linktype: int) -> Head:
    if linktype == 1:
        return _ethernet(data, 12, 6, 0)
    if linktype in _RAW_IP:
        version = data[0] >> 4 if data else 0
        return _ip(data, 0, {4: 0x0800, 6: 0x86DD}.get(version, -1))
    if linktype in WLAN_LINKTYPES:
        return _wlan(data, linktype)
    if linktype == 113:
        return _ethernet(data, 14, 6 if data[4:6] == b"\0\x06" else -1, -1)
    if linktype == 276:
        return _ip(data, 20, int.from_bytes(data[:2], "big"))
    if linktype in _LOOPBACK and len(data) > 4:
        return _ip(data, 4, {4: 0x0800, 6: 0x86DD}.get(data[4] >> 4, -1))
    if linktype == 9:
        at = 2 if data[:2] == b"\xff\x03" else 0
        return _ip(data, at + 2, _PPP.get(int.from_bytes(data[at:at + 2], "big"), -1))
    return _NONE


def head_of(pkt: object, inside: bool = False) -> tuple[bytes, Head]:
    """(the frame's bytes, its head) of a lite or a scapy packet; ``inside`` a
    tunnel that of the packet which it carries."""
    data, linktype = frame_bytes(pkt)
    head = read_head(data, linktype)
    if inside and head.version and may_be_tunnel(data, head.version, head.at):
        found = None
        for header in ip_headers(data, linktype):
            found = header if header.version else found
        if found is not None and found.at != head.at:
            head = head._replace(version=found.version, at=found.at, ethertype=_ETHERTYPES[found.version],
                                 sender=found.frame + 6 if found.frame >= 0 else -1, receiver=found.frame)
    return data, head


def mac_ends(data: bytes, head: Head) -> tuple[str, str]:
    """(source, destination) of the link below; "" for what it doesn't say."""
    return tuple(":".join(f"{byte:02x}" for byte in data[at:at + 6]) if at >= 0 else "" for at in (head.sender,
                                                                                                   head.receiver))  # type: ignore[return-value]


def is_empty_radio_frame(pkt: object) -> bool:
    """Whether a Wi-Fi frame carries no packet: a beacon, an acknowledgement."""
    kind = head_of(pkt)[1].wifi
    return kind >= 0 and (kind >> 2 & 3 != 2 or bool(kind & 0x40))


@lru_cache(maxsize=65536)
def _address(raw: bytes) -> str:
    return inet_ntop(AF_INET if len(raw) == 4 else AF_INET6, raw)


def ip_ends(data: bytes, head: Head) -> tuple[str, str]:
    """(source, destination) in the IP header."""
    at = head.at + (12 if head.version == 4 else 8)
    size = 4 if head.version == 4 else 16
    return _address(data[at:at + size]), _address(data[at + size:at + 2 * size])


def traffic_class(data: bytes, head: Head) -> int:
    """The byte that holds DSCP (its upper six bits) and ECN."""
    at = head.at
    return data[at + 1] if head.version == 4 else (data[at] & 0x0F) << 4 | data[at + 1] >> 4


def carried(data: bytes, head: Head) -> tuple[int, int]:
    """(protocol number, where its header starts) behind the IP header and
    IPv6's extension headers; the start is -1 in a later fragment."""
    at = head.at
    if head.version == 4:
        fragment = (data[at + 6] << 8 | data[at + 7]) & 0x1FFF
        return data[at + 9], -1 if fragment else at + (data[at] & 0x0F) * 4
    number, at, later = data[at + 6], at + 40, False
    while number in (0, 43, 44, 51, 60, 135) and at + 8 <= len(data):
        if number == 44:
            later = later or (data[at + 2] << 8 | data[at + 3]) & 0xFFF8 != 0
        number, at = data[at], at + (8 if number == 44 else (data[at + 1] + 2) * 4 if number == 51 else (data[at + 1] + 1) * 8)
    return number, -1 if later else at
