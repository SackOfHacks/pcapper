"""The messages by which routers find each other and tell their routes: OSPF
(RFC 2328, 5340), IS-IS (ISO 10589, RFC 1195, 5305), EIGRP (RFC 7868), BGP
(RFC 4271), RIP (RFC 2453, 2080), PIM and BFD, and those by which several share a
gateway's address: HSRP (RFC 2281), VRRP (RFC 5798), CARP and GLBP.

A reader returns None for what is no message of its protocol: the number of a
protocol or a port alone says nothing."""

from __future__ import annotations

import ipaddress
from typing import NamedTuple, Optional

OSPF, EIGRP, VRRP, PIM, IGMP = 89, 88, 112, 103, 2
BY_IP = frozenset({OSPF, EIGRP, VRRP, PIM, IGMP})
_TUNNELS = frozenset({4, 41, 137})  # IP in IP, IPv6 in IP, MPLS in IP
_VXLAN = (4789, 8472)
_WITHDRAWN_AGE = 3600


def _u16(data: bytes, at: int) -> int:
    return data[at] << 8 | data[at + 1]


def _u32(data: bytes, at: int) -> int:
    if at + 4 > len(data):
        raise IndexError
    return int.from_bytes(data[at : at + 4], "big")


def ip4(data: bytes, at: int = 0) -> str:
    return "%d.%d.%d.%d" % (data[at], data[at + 1], data[at + 2], data[at + 3])


def ip6(data: bytes, at: int = 0) -> str:
    if at + 16 > len(data):
        raise IndexError
    return str(ipaddress.IPv6Address(data[at : at + 16]))


def prefix(address: bytes, bits: int) -> str:
    """ "10.1.0.0/16" of the bytes that carry its first 16 bits."""
    whole = address.ljust(16 if len(address) > 4 else 4, b"\0")
    return str(ipaddress.ip_network((whole, min(bits, len(whole) * 8)), strict=False))


def _bits(mask: bytes) -> int:
    return bin(int.from_bytes(mask, "big")).count("1")


# --- down to the innermost IP packet


class IpPacket(NamedTuple):
    protocol: int
    src: str
    dst: str
    ttl: int
    data: bytes


def _of_type(kind: int, data: bytes, at: int, depth: int) -> Optional[IpPacket]:
    """What an EtherType announces at ``at``."""
    if depth > 8 or at + 4 > len(data):
        return None
    if kind == 0x0800:
        return _ip(data, at, depth)
    if kind == 0x86DD:
        return _ip(data, at, depth)
    if kind in (0x8100, 0x88A8, 0x9100):
        return _of_type(_u16(data, at + 2), data, at + 4, depth + 1)
    if kind == 0x88E7:  # provider backbone bridging: a whole frame behind its tag
        return _of_type(_u16(data, at + 16), data, at + 18, depth + 1) if at + 18 <= len(data) else None
    if kind in (0x8847, 0x8848):
        while at + 4 < len(data):
            at += 4
            if data[at - 2] & 1:
                return _ip(data, at, depth + 1)
        return None
    if kind == 0x8864 and at + 8 < len(data):  # PPPoE
        return _ip(data, at + 8, depth + 1)
    if kind == 0x6558:
        return _of_type(_u16(data, at + 12), data, at + 14, depth + 1) if at + 14 <= len(data) else None
    return None


def _ip(data: bytes, at: int, depth: int = 0) -> Optional[IpPacket]:
    if depth > 8 or at + 20 > len(data):
        return None
    if data[at] >> 4 == 4:
        size, protocol, ttl = (data[at] & 15) * 4, data[at + 9], data[at + 8]
        if size < 20 or _u16(data, at + 6) & 0x1FFF:  # a later fragment
            return None
        end = min(len(data), at + max(_u16(data, at + 2), size))
        body, src, dst = at + size, ip4(data, at + 12), ip4(data, at + 16)
    elif data[at] >> 4 == 6 and at + 40 <= len(data):
        protocol, ttl, body, end = data[at + 6], data[at + 7], at + 40, min(len(data), at + 40 + _u16(data, at + 4))
        src, dst = ip6(data, at + 8), ip6(data, at + 24)
        while protocol in (0, 43, 60) and body + 8 <= end:
            protocol, body = data[body], body + 8 + 8 * data[body + 1]
    else:
        return None
    if protocol == 51 and body + 12 <= end:  # signed by IPsec, and to be read all the same
        protocol, body = data[body], body + 8 + 4 * data[body + 1]
    if protocol == 47 and body + 4 <= end:  # GRE
        flags = data[body]
        inside = body + 4 + 4 * (bool(flags & 0xC0) + bool(flags & 0x20) + bool(flags & 0x10) + bool(data[body + 1] & 0x80))
        found = _of_type(_u16(data, body + 2), data[:end], inside, depth + 1)
        if found is not None:
            return found
    elif protocol == 17 and body + 30 <= end and _u16(data, body + 2) in _VXLAN and data[body + 8] & 8:
        found = _of_type(_u16(data, body + 28), data[:end], body + 30, depth + 1)
        if found is not None:
            return found
    elif protocol in _TUNNELS:
        found = _of_type(0x8847, data[:end], body, depth + 1) if protocol == 137 else _ip(data[:end], body, depth + 1)
        if found is not None:
            return found
    return IpPacket(protocol, src, dst, ttl, data[body:end])


def innermost(data: bytes, linktype: int) -> Optional[IpPacket]:
    """The innermost IP packet of a frame, through VLAN tags, MPLS and tunnels."""
    try:
        if linktype == 1:
            return _of_type(_u16(data, 12), data, 14, 0)
        if linktype == 113:
            return _of_type(_u16(data, 14), data, 16, 0)
        if linktype == 276:
            return _of_type(_u16(data, 0), data, 20, 0)
        if linktype in (12, 14, 101, 228, 229):
            return _ip(data, 0)
        if linktype in (0, 108):
            return _ip(data, 4)
        if linktype == 50 or linktype == 9:  # PPP
            at = 4 if data[:2] == b"\xff\x03" else 2
            return _ip(data, at) if _u16(data, at - 2) in (0x21, 0x57) else None
    except IndexError:
        pass
    return None


def isis_of(data: bytes, linktype: int) -> tuple[str, bytes]:
    """(the sender's MAC address, the message) of a frame that carries IS-IS, ("", b"") of every other."""
    if linktype == 113 and data[14:16] == b"\xfe\xfe":  # over a serial line, with or without a byte in front
        body = data[16 if data[16:17] == b"\x83" else 17 :]
        return ("", body) if body[:1] == b"\x83" and len(body) > 7 else ("", b"")
    if linktype != 1 or len(data) < 25:
        return "", b""
    kind, at = _u16(data, 12), 14
    while kind in (0x8100, 0x88A8) and at + 4 < len(data):
        kind, at = _u16(data, at + 2), at + 4
    if kind <= 1500 and data[at : at + 4] == b"\xfe\xfe\x03\x83":
        body = data[at + 3 : at + kind]
    elif kind in (0x22F4, 0xFEFE) and data[at : at + 1] == b"\x83":  # an EtherType of its own
        body = data[at:]
    else:
        return "", b""
    return ":".join(f"{byte:02x}" for byte in data[6:12]), body


# --- what routers say


class Route(NamedTuple):
    network: str
    by: str  # the router that announces it
    via: str = ""  # next hop, metric, path
    gone: bool = False
    origin: str = ""  # the first AS of the path


class Said(NamedTuple):
    """A message, in the terms that all these protocols share."""

    kind: str  # hello, update, open, ...
    router: str = ""  # the identity of its sender
    area: str = ""  # or the number of the autonomous system
    protection: str = "none"
    password: str = ""  # one that travels in clear
    priority: str = ""
    neighbours: Optional[frozenset[str]] = None  # that the sender hears, None when the message does not tell
    roles: tuple[tuple[str, str], ...] = ()  # (router, role)
    routes: tuple[Route, ...] = ()
    name: str = ""
    note: str = ""


_OSPF_KINDS = {1: "hello", 2: "database description", 3: "link state request", 4: "link state update", 5: "acknowledgment"}


def ospf(data: bytes, _sender: str = "") -> Optional[Said]:
    if len(data) < 16 or data[0] not in (2, 3) or data[1] not in _OSPF_KINDS or _u16(data, 2) < 16:
        return None
    version, size = data[0], min(len(data), _u16(data, 2))
    protection, password, at = "", "", 16
    if version == 2:
        if len(data) < 24 or _u16(data, 14) > 2:
            return None
        how, at = _u16(data, 14), 24
        protection = ("none", "password", "keyed hash")[how]
        password = data[16:24].split(b"\0")[0].decode("latin-1") if how == 1 else ""
    said = Said(_OSPF_KINDS[data[1]], ip4(data, 4), ip4(data, 8), protection, password)
    try:
        if data[1] == 1:
            first = at + 20
            priority = data[at + 7] if version == 2 else data[at + 4]
            designated, backup = ip4(data, first - 8), ip4(data, first - 4)
            roles = tuple((who, role) for who, role in ((designated, "designated router"), (backup, "backup designated router")) if who != "0.0.0.0")
            heard = frozenset(ip4(data, place) for place in range(first, size - 3, 4))
            return said._replace(priority=str(priority), neighbours=heard, roles=roles)
        if data[1] == 4:
            return _ospf_update(said, data, at, size, version)
    except IndexError:
        pass  # cut short
    return said


def _ospf_update(said: Said, data: bytes, at: int, size: int, version: int) -> Said:
    count, at = _u32(data, at), at + 4
    routes: list[Route] = []
    roles: list[tuple[str, str]] = []
    note = ""
    for _ in range(min(count, 1024)):
        if at + 20 > size:
            break
        length = _u16(data, at + 18)
        if length < 20:
            break
        kind = data[at + 3] if version == 2 else _u16(data, at + 2) & 0x1FFF
        by, gone, end = ip4(data, at + 8), _u16(data, at) >= _WITHDRAWN_AGE, min(size, at + length)
        if _u32(data, at + 12) == 0x7FFFFFFF:
            note = f"{by} at the last sequence number"
        body = data[at + 20 : end]
        try:
            _ospf_state(kind, version, body, data[at + 4 : at + 8], by, gone, routes, roles)
        except (IndexError, ValueError):
            pass
        at += length
    return said._replace(routes=tuple(routes), roles=tuple(dict.fromkeys(roles)), note=note)


def _ospf_state(kind: int, version: int, body: bytes, number: bytes, by: str, gone: bool, routes: list[Route],
                roles: list[tuple[str, str]]) -> None:
    """One link state: who it says is what, and the networks in it."""
    if kind == 1:
        roles += [(by, role) for bit, role in ((1, "area border router"), (2, "AS boundary router")) if body[0] & bit]
        at = 4
        for _ in range(_u16(body, 2) if version == 2 else 0):
            if body[at + 8] == 3:  # a network without another router
                routes.append(Route(prefix(body[at : at + 4], _bits(body[at + 4 : at + 8])), by, f"metric {_u16(body, at + 10)}", gone))
            at += 12 + 4 * body[at + 9]
    elif version == 2 and kind == 2:
        routes.append(Route(prefix(number, _bits(body[:4])), by, "network of several routers", gone))
    elif version == 2 and kind in (3, 5, 7):
        metric = _u32(body, 4) & 0xFFFFFF
        routes.append(Route(prefix(number, _bits(body[:4])), by, f"{'other area' if kind == 3 else 'external'}, metric {metric}", gone))
    elif version == 3 and kind in (3, 5, 7, 9):
        if kind == 9:
            count, at = _u16(body, 0), 12
        else:
            count, at = 1, 4
        for _ in range(min(count, 1024)):
            bits = body[at]
            size = (bits + 31) // 32 * 4
            network = prefix(body[at + 4 : at + 4 + size].ljust(16, b"\0"), bits)
            routes.append(Route(network, by, {3: "other area", 9: ""}.get(kind, "external"), gone))
            at += 4 + size


_ISIS_KINDS = {
    15: "hello", 16: "hello", 17: "hello", 18: "link state", 20: "link state", 24: "complete list", 25: "complete list", 26: "partial list",
    27: "partial list",
}


def _system(data: bytes) -> str:
    text = data.hex()
    return ".".join(text[n : n + 4] for n in range(0, len(text), 4))


def isis(data: bytes) -> Optional[Said]:
    if len(data) < 8 or data[0] != 0x83 or data[2] != 1 or data[4] & 0x1F not in _ISIS_KINDS or data[3] not in (0, 6):
        return None
    kind = data[4] & 0x1F
    level = "level 2" if kind in (16, 20, 25, 27) else "level 1" if kind != 17 else "point to point"
    try:
        if kind in (15, 16, 17):
            system, at = _system(data[9:15]), 27 if kind != 17 else 20
            said = Said(_ISIS_KINDS[kind], system, level, priority=str(data[19] & 0x7F) if kind != 17 else "")
            size, gone = _u16(data, 17), False
            if kind != 17 and any(data[20:26]) and data[26]:
                said = said._replace(roles=((_system(data[20:26]), "designated router"),))
        elif kind in (18, 20):
            system, at, size = _system(data[12:18]), 27, _u16(data, 8)
            said = Said(_ISIS_KINDS[kind], system, level)
            gone = _u16(data, 10) == 0  # no life left: it is withdrawn
        else:
            system, at, size, gone = _system(data[10:16]), 33 if kind in (24, 25) else 17, _u16(data, 8), False
            said = Said(_ISIS_KINDS[kind], system, level)
        return _isis_fields(said, data, at, min(len(data), size), gone, kind)
    except IndexError:
        return None


def _isis_fields(said: Said, data: bytes, at: int, end: int, gone: bool, kind: int) -> Said:
    routes: list[Route] = []
    heard: Optional[set[str]] = set() if kind in (15, 16, 17) else None
    area, name, protection, password, note = "", "", "none", "", ""
    while at + 2 <= end:
        what, value = data[at], data[at + 2 : at + 2 + data[at + 1]]
        at += 2 + data[at + 1]
        try:
            if what == 1 and value:
                area = f"{value[1]:02x}" + (f".{_system(value[2 : 1 + value[0]])}" if value[0] > 1 else "")
            elif what == 6 and heard is not None:
                heard |= {":".join(f"{byte:02x}" for byte in value[n : n + 6]) for n in range(0, len(value) - 5, 6)}
            elif what == 240 and heard is not None and value[0] < 3:
                note = ("up", "beginning", "down")[value[0]]
                if len(value) >= 11 and value[0] < 2:
                    heard.add(_system(value[5:11]))
            elif what == 10 and value:
                protection = {1: "password", 54: "keyed hash", 3: "keyed hash"}.get(value[0], "unknown")
                password = value[1:].decode("latin-1") if value[0] == 1 else ""
            elif what == 137:
                name = value.decode("utf-8", "replace")
            elif what in (128, 130):
                for n in range(0, len(value) - 11, 12):
                    how = f"{'external, ' if what == 130 else ''}metric {value[n] & 0x3F}"
                    routes.append(Route(prefix(value[n + 4 : n + 8], _bits(value[n + 8 : n + 12])), said.router, how, gone))
            elif what in (135, 236):
                n = 0
                while n + 5 <= len(value):
                    control = value[n + 4]
                    bits = control & 0x3F if what == 135 else value[n + 5]
                    n += 5 if what == 135 else 6
                    size = (bits + 7) // 8
                    metric = _u32(value, n - (5 if what == 135 else 6))
                    network = prefix(value[n : n + size].ljust(4 if what == 135 else 16, b"\0"), bits)
                    routes.append(Route(network, said.router, f"metric {metric}", gone))
                    n += size
                    if control & (0x40 if what == 135 else 0x20):
                        n += 1 + value[n]
        except (IndexError, ValueError):
            continue
    return said._replace(area=f"{said.area} area {area}" if area else said.area, name=name, protection=protection, password=password,
                         neighbours=frozenset(heard) if heard is not None else None, routes=tuple(routes), note=note)


_EIGRP_KINDS = {1: "update", 2: "request", 3: "query", 4: "reply", 5: "hello", 10: "query (stuck)", 11: "reply (stuck)"}


def eigrp(data: bytes, sender: str) -> Optional[Said]:
    if len(data) < 20 or data[0] != 2 or data[1] not in _EIGRP_KINDS:
        return None
    kind, protection, routes, note = _EIGRP_KINDS[data[1]], "none", [], ""
    if data[1] == 5 and _u32(data, 12):
        kind = "acknowledgment"
    at = 20
    while at + 4 <= len(data):
        what, size = _u16(data, at), _u16(data, at + 2)
        value = data[at + 4 : at + size]
        if size < 4:
            break
        at += size
        try:
            if what == 1 and value[:6] == b"\xff" * 6:
                note = "goodbye"
            elif what == 2:
                protection = "keyed hash"
            elif what in (0x102, 0x103):
                fixed = 20 if what == 0x102 else 40
                delay = _u32(value, 4 if what == 0x102 else 24)
                hop, n = ip4(value, 0), fixed
                while n < len(value):
                    bits = value[n]
                    count = (bits + 7) // 8
                    way = ", ".join((["external"] if what == 0x103 else []) + ([f"via {hop}"] if hop != "0.0.0.0" else []))
                    routes.append(Route(prefix(value[n + 1 : n + 1 + count].ljust(4, b"\0"), bits), sender, way, delay == 0xFFFFFFFF))
                    n += 1 + count
        except (IndexError, ValueError):
            continue
    return Said(kind, "", f"AS {_u16(data, 18)}", protection, routes=tuple(routes), note=note)


def rip(data: bytes, sender: str) -> Optional[Said]:
    if len(data) < 24 or data[0] not in (1, 2) or data[1] not in (1, 2) or (len(data) - 4) % 20:
        return None
    protection, password, routes = "none", "", []
    whole = data[0] == 1 and len(data) == 24 and _u16(data, 4) == 0 and _u32(data, 20) == 16  # a request for the whole table
    for at in range(4, len(data) - 19, 20):
        family = _u16(data, at)
        if family == 0xFFFF:
            how = _u16(data, at + 2)
            if how == 2:
                protection, password = "password", data[at + 4 : at + 20].split(b"\0")[0].decode("latin-1")
            elif how == 3:
                protection = "keyed hash"
            continue
        if family != 2:
            if family or not whole:
                return None if not routes else Said("response", protection=protection, routes=tuple(routes))
            continue
        metric = _u32(data, at + 16)
        if not 1 <= metric <= 16:
            return None
        if data[0] == 2:
            mask = data[at + 8 : at + 12]
            bits = _bits(mask) if data[1] == 2 and any(mask) else _classful(data[at + 4 : at + 8])
            hop = ip4(data, at + 12)
            via = f"metric {metric}" + (f" via {hop}" if hop != "0.0.0.0" else "")
            routes.append(Route(prefix(data[at + 4 : at + 8], bits), sender, via, metric == 16))
    return Said("response" if data[0] == 2 else "request", area=f"version {data[1]}", protection=protection, password=password,
                routes=tuple(routes), note="whole table" if whole else "")


def _classful(address: bytes) -> int:
    return 0 if not any(address) else 8 if address[0] < 128 else 16 if address[0] < 192 else 24


def ripng(data: bytes, sender: str) -> Optional[Said]:
    if len(data) < 24 or data[0] not in (1, 2) or data[1] != 1 or (len(data) - 4) % 20:
        return None
    routes = []
    for at in range(4, len(data) - 19, 20):
        bits, metric = data[at + 18], data[at + 19]
        if metric == 0xFF:  # the next hop of those that follow
            continue
        if bits > 128 or not 1 <= metric <= 16:
            return None
        if data[0] == 2:
            routes.append(Route(prefix(data[at : at + 16], bits), sender, f"metric {metric}", metric == 16))
    whole = data[0] == 1 and len(data) == 24 and not any(data[4:23]) and data[23] == 16
    return Said("response" if data[0] == 2 else "request", area="version 1", routes=tuple(routes), note="whole table" if whole else "")


_PIM_KINDS = (
    "hello", "register", "register stop", "join or prune", "bootstrap", "assert", "graft", "graft acknowledgment", "candidate", "state refresh",
)


def pim(data: bytes, _sender: str = "") -> Optional[Said]:
    if len(data) < 4 or data[0] >> 4 != 2 or data[0] & 15 > 13:
        return None
    kind = _PIM_KINDS[data[0] & 15] if data[0] & 15 < len(_PIM_KINDS) else "other"
    priority, at, roles = "", 4, ()
    if kind == "hello":
        while at + 4 <= len(data):
            what, size = _u16(data, at), _u16(data, at + 2)
            if what == 19 and size == 4 and at + 8 <= len(data):
                priority = str(_u32(data, at + 4))
            at += 4 + size
    elif kind == "bootstrap" and len(data) >= 14 and data[8] == 1:
        roles = ((ip4(data, 10), f"bootstrap router (priority {data[7]})"),)
    return Said(kind, priority=priority, roles=roles)


def bfd(data: bytes) -> Optional[Said]:
    if len(data) < 24 or data[0] >> 5 != 1 or not 24 <= data[3] <= len(data) or not data[2] or not any(data[4:8]):
        return None
    protection, password = "none", ""
    if data[1] & 4 and data[3] > 26:
        protection = "password" if data[24] == 1 else "keyed hash"
        password = data[27 : 24 + data[25]].decode("latin-1") if data[24] == 1 else ""
    return Said("control", protection=protection, password=password, note=("switched off", "down", "beginning", "up")[data[1] >> 6])


# --- BGP, a stream of messages


def bgp_size(data: bytes) -> Optional[int]:
    if len(data) < 19:
        return None if data == b"\xff" * len(data) or data[:16] == b"\xff" * min(16, len(data)) else 0
    size = _u16(data, 16)
    return size if data[:16] == b"\xff" * 16 and 19 <= size <= 65535 and 1 <= data[18] <= 5 else 0


_CEASE = {
    1: "too many prefixes", 2: "shut down by its administrator", 3: "peer removed", 4: "reset by its administrator", 5: "connection rejected",
    6: "configuration changed", 7: "two connections at once", 8: "out of resources", 9: "hard reset", 10: "BFD down",
}
_ERRORS = {
    1: "message not understood", 2: "open not accepted", 3: "update not accepted", 4: "hold time ran out", 5: "message out of place",
    7: "refresh not accepted", 8: "sending stalled",
}


def bgp(data: bytes, sender: str) -> Optional[Said]:
    """One whole message."""
    kind, body = data[18], data[19:]
    try:
        if kind == 1:
            if body[0] != 4:
                return None
            number, at = _u16(body, 1), 10
            end = min(len(body), 10 + body[9])
            while at + 2 <= end:  # the capabilities, one of which holds a number of four bytes
                option, size = body[at], body[at + 1]
                part, at = body[at + 2 : at + 2 + size], at + 2 + size
                n = 0
                while option == 2 and n + 2 <= len(part):
                    if part[n] == 65 and part[n + 1] == 4:
                        number = _u32(part, n + 2)
                    n += 2 + part[n + 1]
            return Said("open", ip4(body, 5), f"AS {number}", note=f"hold time {_u16(body, 3)} s")
        if kind == 2:
            return _bgp_update(body, sender)
        if kind == 3:
            why = _CEASE.get(body[1], "closed") if body[0] == 6 else _ERRORS.get(body[0], f"error {body[0]}")
            text = body[3 : 3 + body[2]].decode("utf-8", "replace") if body[0] == 6 and body[1] in (2, 4) and len(body) > 3 else ""
            return Said("notification", note=why + (f" ({text[:128]})" if text.isprintable() and text else ""))
        return Said("keepalive" if kind == 4 else "route refresh")
    except IndexError:
        return Said({1: "open", 2: "update", 3: "notification"}.get(kind, "keepalive"))


def _prefixes(data: bytes, six: bool = False) -> list[str]:
    out, at = [], 0
    while at < len(data):
        bits = data[at]
        size = (bits + 7) // 8
        if bits > (128 if six else 32) or at + 1 + size > len(data):
            break
        out.append(prefix(data[at + 1 : at + 1 + size].ljust(16 if six else 4, b"\0"), bits))
        at += 1 + size
    return out


def _path(data: bytes) -> list[str]:
    """The numbers of an AS path, whose size no message tells: the one that fits."""
    for size in (4, 2):
        out, at = [], 0
        while at + 2 <= len(data) and data[at] in (1, 2, 3, 4) and at + 2 + size * data[at + 1] <= len(data):
            count = data[at + 1]
            numbers = [str(int.from_bytes(data[at + 2 + size * n : at + 2 + size * (n + 1)], "big")) for n in range(count)]
            out += ["{" + ",".join(numbers) + "}"] if data[at] == 1 else numbers
            at += 2 + size * count
        if at == len(data):
            return out
    return []


def _bgp_update(body: bytes, sender: str) -> Said:
    at = 2 + _u16(body, 0)
    routes = [Route(network, sender, gone=True) for network in _prefixes(body[2:at])]
    end = at + 2 + _u16(body, at)
    given: dict[int, bytes] = {}
    at += 2
    while at + 3 <= min(end, len(body)):
        long = body[at] & 0x10
        size = _u16(body, at + 2) if long else body[at + 2]
        begin = at + (4 if long else 3)
        given[body[at + 1]] = body[begin : begin + size]
        at = begin + size
    path = _path(given.get(2, b""))
    hop = ip4(given[3]) if len(given.get(3, b"")) == 4 else ""
    via, origin = " ".join(path) or "own network", path[-1] if path else ""
    routes += [Route(network, sender, f"{via}, via {hop}" if hop else via, origin=origin) for network in _prefixes(body[end:])]
    more = given.get(14, b"")
    if len(more) > 5 and more[2] == 1:  # the reachable networks of another family, unicast
        six, at = _u16(more, 0) == 2, 5 + more[3]
        hop = ip6(more, 4) if six and more[3] >= 16 else ""
        routes += [Route(network, sender, f"{via}, via {hop}" if hop else via, origin=origin) for network in _prefixes(more[at:], six)]
    less = given.get(15, b"")
    if len(less) > 3 and less[2] == 1:
        routes += [Route(network, sender, gone=True) for network in _prefixes(less[3:], _u16(less, 0) == 2)]
    return Said("update", routes=tuple(routes))


# --- gateways that share an address


class Share(NamedTuple):
    """What a router says about an address it shares with others."""

    group: str
    address: str
    state: str  # active, standby, listen, ...; resigns, takes over
    priority: int
    hold: float  # seconds after which the others take it for gone
    protection: str = "none"
    password: str = ""


def vrrp(data: bytes, ttl: int, six: bool = False) -> Optional[tuple[str, Share]]:
    """(protocol, what is said): VRRP and CARP share their number."""
    if len(data) < 8 or ttl != 255 or data[0] & 15 != 1:
        return None
    version = data[0] >> 4
    if version == 2 and len(data) >= 36 and data[3] == 7:  # CARP: a skew instead of a priority, the least one wins
        return "CARP", Share(str(data[1]), "", "active", 255 - data[2], 3.0 * (data[5] + data[2] / 256), "keyed hash")
    size = 16 if six else 4
    if version not in (2, 3) or not data[1] or not 1 <= data[3] <= 20 or len(data) < 8 + size * data[3]:
        return None
    addresses = [ip6(data, 8 + 16 * n) if six else ip4(data, 8 + 4 * n) for n in range(data[3])]
    priority, end = data[2], 8 + size * data[3]
    protection, password = "none", ""
    if version == 2:
        if data[4] not in (0, 1, 2, 254):
            return None
        protection = {0: "none", 1: "password", 2: "signed header", 254: "keyed hash"}[data[4]]
        password = data[end : end + 8].split(b"\0")[0].decode("latin-1") if data[4] == 1 else ""
        every = float(data[5])
    else:
        every = (_u16(data, 4) & 0x0FFF) / 100
    state, address = "active" if priority else "resigns", ", ".join(addresses[-1:] if six else addresses)
    return "VRRP", Share(str(data[1]), address, state, priority, 3 * every + (256 - priority) / 256, protection, password)


_HSRP_STATES = {0: "starting", 1: "learning", 2: "listening", 4: "speaking", 8: "standby", 16: "active"}
_HSRP2_STATES = {0: "off", 1: "starting", 2: "learning", 3: "listening", 4: "speaking", 5: "standby", 6: "active"}
_DEFAULT_PASSWORD = "cisco"  # what HSRP sends when none is set


def _secret(text: bytes) -> tuple[str, str]:
    password = text.split(b"\0")[0].decode("latin-1")
    return ("none (the default password)", "") if password in ("", _DEFAULT_PASSWORD) else ("password", password)


def hsrp(data: bytes) -> Optional[Share]:
    if len(data) >= 20 and data[0] == 0 and data[1] < 3 and data[2] in _HSRP_STATES:
        state = _HSRP_STATES[data[2]] if data[1] == 0 else "takes over" if data[1] == 1 else "resigns"
        protection, password = _secret(data[8:16])
        if len(data) > 24 and data[20] == 4:
            protection, password = "keyed hash", ""
        return Share(str(data[6]), ip4(data, 16), state, data[5], float(data[4]), protection, password)
    if len(data) < 42 or data[:2] != b"\x01\x28" or data[2] != 2 or data[3] > 2 or data[4] not in _HSRP2_STATES:
        return None
    state = _HSRP2_STATES[data[4]] if data[3] == 0 else "takes over" if data[3] == 1 else "resigns"
    address = ip4(data, 26) if data[5] == 4 else ip6(data, 26)
    protection, password = "none (the default password)", ""
    if len(data) > 44 and data[42] == 3:
        protection, password = _secret(data[44:52])
    elif len(data) > 44 and data[42] == 4:
        protection = "keyed hash"
    return Share(str(_u16(data, 6)), address, state, _u32(data, 14), _u32(data, 22) / 1000, protection, password)


def glbp(data: bytes) -> Optional[Share]:
    if len(data) < 40 or data[0] != 1:
        return None
    group, at, share, protection, password = _u16(data, 2), 12, None, "none", ""
    while at + 2 <= len(data) and data[at + 1] >= 2:
        what, value = data[at], data[at + 2 : at + data[at + 1]]
        at += data[at + 1]
        if what == 1 and len(value) >= 22:
            state = {4: "listening", 8: "speaking", 16: "standby", 32: "active"}.get(value[1], "starting")
            address = ip4(value, 22) if value[20:22] == b"\x01\x04" and len(value) >= 26 else ""
            share = Share(str(group), address, state, value[3], _u32(value, 10) / 1000)
        elif what == 3 and value:
            protection = "password" if value[0] == 1 else "keyed hash"
            password = value[2:].split(b"\0")[0].decode("latin-1") if value[0] == 1 else ""
    return share._replace(protection=protection, password=password) if share else None


def igmp(data: bytes) -> Optional[tuple[str, list[str]]]:
    """(query, joins, leaves; the groups)"""
    if len(data) < 8:
        return None
    if data[0] == 0x11:
        return "asks", [ip4(data, 4)] if any(data[4:8]) else []
    if data[0] in (0x12, 0x16):
        return "joins", [ip4(data, 4)]
    if data[0] == 0x17:
        return "leaves", [ip4(data, 4)]
    if data[0] != 0x22:
        return None
    joins, leaves, at = [], [], 8
    for _ in range(min(_u16(data, 6), 512)):
        if at + 8 > len(data):
            break
        sources = _u16(data, at + 2)
        # "Exclude none" is what a member of the whole group says, "include none" one that leaves it.
        (joins if data[at] in (2, 4) or sources else leaves).append(ip4(data, at + 4))
        at += 8 + 4 * sources + 4 * data[at + 1]
    return ("joins", joins) if joins or not leaves else ("leaves", leaves)
