"""Builders for the messages of routing protocols, byte for byte from their
specifications (see pcapper/routing_wire.py for the numbers)."""

from __future__ import annotations

import ipaddress
import struct

from scapy.all import IP, UDP, Dot3, Ether, IPv6, Raw

MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}
HOLD = 10


def _ip(address: str) -> bytes:
    return ipaddress.ip_address(address).packed


def _layer(src: str, dst: str, proto: int, ttl: int):
    return IPv6(src=src, dst=dst, nh=proto, hlim=ttl) if ":" in src else IP(src=src, dst=dst, proto=proto, ttl=ttl)


def frame(src: str, dst: str, proto: int, data: bytes, ttl: int = 255):
    return Ether(**MACS) / _layer(src, dst, proto, ttl) / Raw(data)


def udp(src: str, dst: str, dport: int, data: bytes, sport: int = 50000):
    return Ether(**MACS) / _layer(src, dst, 17, 255) / UDP(sport=sport, dport=dport) / Raw(data)


def _sum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


# --- OSPF


def ospf(src: str, body: bytes, identity: str, kind: int, *, password: str = "", version: int = 2, area: str = "0.0.0.0"):
    size = len(body) + (24 if version == 2 else 16)
    head = struct.pack(">BBH", version, kind, size) + _ip(identity) + _ip(area)
    if version == 3:
        return frame(src, "ff02::5", 89, head + bytes(4) + body, 1)
    how = struct.pack(">H", 1 if password else 0)
    check = struct.pack(">H", _sum(head + bytes(2) + how + body))
    return frame(src, "224.0.0.5", 89, head + check + how + password.encode().ljust(8, b"\0") + body, 1)


def ospf_hello(*heard: str, priority: int = 1, designated: str = "0.0.0.0", backup: str = "0.0.0.0") -> bytes:
    return bytes([255, 255, 255, 0]) + struct.pack(">HBBI", 10, 2, priority, 40) + _ip(designated) + _ip(backup) + b"".join(map(_ip, heard))


def _state(kind: int, number: str, by: str, body: bytes, age: int, sequence: int) -> bytes:
    return struct.pack(">HBB", age, 2, kind) + _ip(number) + _ip(by) + struct.pack(">IHH", sequence, 0, 20 + len(body)) + body


def ospf_update(*states: bytes) -> bytes:
    return struct.pack(">I", len(states)) + b"".join(states)


def ospf_router(by: str, *networks: tuple[str, str, int], border: bool = False, number: int = 0x80000001) -> bytes:
    links = b"".join(_ip(network) + _ip(mask) + struct.pack(">BBH", 3, 0, metric) for network, mask, metric in networks)
    return _state(1, by, by, struct.pack(">BBH", int(border), 0, len(networks)) + links, 1, number)


def ospf_network(number: str, mask: str, by: str) -> bytes:
    return _state(2, number, by, _ip(mask) + _ip(by), 1, 0x80000001)


def ospf_external(network: str, mask: str, by: str, metric: int, age: int = 1) -> bytes:
    return _state(5, network, by, _ip(mask) + struct.pack(">I", 0x80000000 | metric) + bytes(8), age, 0x80000001)


def ospf3_link_states(by: str, network: str) -> bytes:
    net = ipaddress.ip_network(network)
    size = (net.prefixlen + 31) // 32 * 4
    body = struct.pack(">HH", 1, 0x2001) + bytes(4) + _ip(by) + struct.pack(">BBH", net.prefixlen, 0, 10) + net.network_address.packed[:size]
    return struct.pack(">I", 1) + struct.pack(">HH", 1, 0x2009) + bytes(4) + _ip(by) + struct.pack(">IHH", 0x80000001, 0, 20 + len(body)) + body


# --- IS-IS


def _system(text: str) -> bytes:
    return bytes.fromhex(text.replace(".", ""))


def _field(kind: int, value: bytes) -> bytes:
    return bytes([kind, len(value)]) + value


def isis_frame(mac: str, body: bytes):
    data = b"\xfe\xfe\x03" + body
    return Dot3(src=mac, dst="01:80:c2:00:00:15", len=len(data)) / Raw(data)


def isis_hello(system: str, *heard: str, elected: str = "", password: str = "") -> bytes:
    fields = _field(1, bytes([3, 0x49, 0, 1])) + (_field(6, b"".join(bytes.fromhex(mac.replace(":", "")) for mac in heard)) if heard else b"")
    fields += _field(10, b"\x01" + password.encode()) if password else b""
    lan = _system(elected) + b"\x01" if elected else bytes(7)
    return bytes([0x83, 27, 1, 0, 16, 1, 0, 0, 2]) + _system(system) + struct.pack(">HHB", 30, 27 + len(fields), 64) + lan + fields


def isis_link_state(system: str, name: str, network: str, metric: int, life: int = 1200) -> bytes:
    net = ipaddress.ip_network(network)
    address = net.network_address.packed[: (net.prefixlen + 7) // 8]
    fields = _field(1, bytes([3, 0x49, 0, 1])) + _field(137, name.encode()) + _field(135, struct.pack(">IB", metric, net.prefixlen) + address)
    head = bytes([0x83, 27, 1, 0, 20, 1, 0, 0]) + struct.pack(">HH", 27 + len(fields), life) + _system(system)
    return head + bytes(2) + struct.pack(">IHB", 1, 0, 3) + fields


# --- EIGRP, RIP


def eigrp(kind: int, routes: bytes = b"", goodbye: bool = False) -> bytes:
    more = struct.pack(">HH", 1, 12) + b"\xff" * 6 + struct.pack(">H", 15) if goodbye else b""
    body = bytes([2, kind, 0, 0]) + bytes(12) + struct.pack(">HH", 0, 41) + routes + more
    return body[:2] + struct.pack(">H", _sum(body)) + body[4:]


def eigrp_route(network: str, hop: str = "0.0.0.0", external: bool = False, gone: bool = False) -> bytes:
    net = ipaddress.ip_network(network)
    value = _ip(hop) + (_ip("10.9.9.9") + bytes(12) + bytes([0, 0, 11, 0]) if external else b"")
    value += struct.pack(">II", 0xFFFFFFFF if gone else 256, 256) + b"\x00\x05\xdc" + bytes([1, 255, 1, 0, 0])
    value += bytes([net.prefixlen]) + net.network_address.packed[: (net.prefixlen + 7) // 8]
    return struct.pack(">HH", 0x103 if external else 0x102, 4 + len(value)) + value


def rip(*routes: tuple[str, str, int], password: str = "", request: bool = False) -> bytes:
    if request:
        return bytes([1, 2, 0, 0]) + bytes(16) + struct.pack(">I", 16)
    first = b"\xff\xff" + struct.pack(">H", 2) + password.encode().ljust(16, b"\0") if password else b""
    return bytes([2, 2, 0, 0]) + first + b"".join(struct.pack(">HH", 2, 0) + _ip(network) + _ip(mask) + bytes(4) + struct.pack(">I", metric)
                                                  for network, mask, metric in routes)


def ripng(network: str, metric: int) -> bytes:
    net = ipaddress.ip_network(network)
    return bytes([2, 1, 0, 0]) + net.network_address.packed + struct.pack(">HBB", 0, net.prefixlen, metric)


# --- shared gateways


def vrrp2(group: int, priority: int, virtual: str, password: str = "") -> bytes:
    body = bytes([0x21, group, priority, 1, int(bool(password)), 1, 0, 0]) + _ip(virtual) + password.encode().ljust(8, b"\0")
    return body[:6] + struct.pack(">H", _sum(body)) + body[8:]


def vrrp3(group: int, priority: int, virtual: str) -> bytes:
    return bytes([0x31, group, priority, 1]) + struct.pack(">HH", 100, 0) + _ip(virtual)


def carp(group: int, skew: int) -> bytes:
    return bytes([0x21, group, skew, 7, 0, 1, 0, 0]) + bytes(28)


def hsrp(state: int, priority: int, password: str = "cisco", kind: int = 0, group: int = 1) -> bytes:
    return bytes([0, kind, state, 3, HOLD, priority, group, 0]) + password.encode().ljust(8, b"\0") + _ip("10.0.0.254")


def hsrp2(state: int, priority: int, group: int) -> bytes:
    body = bytes([2, 0, state, 4]) + struct.pack(">H", group) + bytes(6) + struct.pack(">III", priority, 3000, 10000)
    body += _ip("10.0.0.251").ljust(16, b"\0")
    return bytes([1, len(body)]) + body


def glbp(state: int, priority: int, group: int = 10) -> bytes:
    hello = bytes([0, state, 0, priority, 0, 0]) + struct.pack(">IIHHH", 3000, 10000, 600, 14400, 0) + bytes([1, 4]) + _ip("10.0.0.252")
    return bytes([1, 0]) + struct.pack(">HH", group, 0) + bytes(6) + bytes([1, 2 + len(hello)]) + hello


# --- BGP


def bgp(kind: int, body: bytes = b"") -> bytes:
    return b"\xff" * 16 + struct.pack(">HB", 19 + len(body), kind) + body


def bgp_open(system: int, identity: str) -> bytes:
    capability = bytes([2, 6, 65, 4]) + struct.pack(">I", system)
    return bgp(1, struct.pack(">BHH", 4, system if system < 65536 else 23456, 180) + _ip(identity) + bytes([len(capability)]) + capability)


def _prefixes(networks) -> bytes:
    nets = [ipaddress.ip_network(network) for network in networks]
    return b"".join(bytes([net.prefixlen]) + net.network_address.packed[: (net.prefixlen + 7) // 8] for net in nets)


def bgp_update(path: list[int], hop: str, networks, gone=()) -> bytes:
    way = bytes([2, len(path)]) + b"".join(struct.pack(">I", number) for number in path)
    given = bytes([0x40, 1, 1, 0]) + bytes([0x40, 2, len(way)]) + way + bytes([0x40, 3, 4]) + _ip(hop)
    withdrawn = _prefixes(gone)
    return bgp(2, struct.pack(">H", len(withdrawn)) + withdrawn + struct.pack(">H", len(given)) + given + _prefixes(networks))


def notification(code: int, sub: int, text: str = "") -> bytes:
    return bgp(3, bytes([code, sub, len(text)]) + text.encode())


# --- the rest


def bfd(state: int) -> bytes:
    return bytes([0x20, state << 6, 3, 24]) + struct.pack(">IIIII", 1, 1, 300000, 300000, 0)


def pim_hello(priority: int) -> bytes:
    body = bytes([0x20, 0, 0, 0]) + struct.pack(">HHH", 1, 2, 105) + struct.pack(">HHI", 19, 4, priority)
    return body[:2] + struct.pack(">H", _sum(body)) + body[4:]


def pim_bootstrap(router: str, priority: int) -> bytes:
    body = bytes([0x24, 0, 0, 0]) + struct.pack(">HBB", 1, 30, priority) + bytes([1, 0]) + _ip(router)
    return body[:2] + struct.pack(">H", _sum(body)) + body[4:]


def igmp3(group: str, leaves: bool = False) -> bytes:
    body = bytes([0x22, 0, 0, 0, 0, 0, 0, 1, 3 if leaves else 4, 0, 0, 0]) + _ip(group)
    return body[:2] + struct.pack(">H", _sum(body)) + body[4:]
