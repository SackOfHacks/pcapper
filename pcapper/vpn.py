"""Which tunnels a capture shows: of what kind, between whom, whether they came
up, and how much went through them.

A tunnel is known by its own bytes -- an IP protocol number, or a message
whose type, sizes and numbers fit together -- and never by a port alone: QUIC
on 443 is no OpenVPN, and WireGuard has no port of its own. One pair of hosts
with one kind of tunnel is one row, whatever carries it (IKE on UDP 500 and
4500 and the ESP behind it are one IPsec tunnel).
"""

from __future__ import annotations

import re
import socket
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from .certificates import certificate_names
from .lite import UNSUPPORTED, LitePacket, bytes_of, frame_bytes
from . import dns_wire
from .openvpn import client_reset, server_reset
from .pcap_cache import PcapMeta, iter_packets
from .tls_wire import TlsSession, analyze_tls_sessions
from .tunnel_layers import frame_behind_session
from .tunnels import L2TP_3
from .utils import env_int, format_bytes_as_mb as size_of, is_private_ip, is_public_ip, limit_note, memoize_analysis, plural, time_of

try:
    from scapy.layers.inet import IP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = IPv6 = None  # type: ignore

MAX_TUNNELS = env_int("PCAPPER_MAX_VPN_TUNNELS", 20_000, minimum=1)
_MOST_NOTES = 64  # that a tunnel keeps, and algorithms that its server chose
_DEEPEST = 4  # tunnels within tunnels

_ENCRYPTED = frozenset({"WireGuard", "OpenVPN", "IPsec", "Tailscale", "SSTP", "SSL VPN"})
_INSIDE = {
    0x0800: "IPv4", 0x86DD: "IPv6", 0x6558: "Ethernet", 0x8847: "MPLS", 0x8848: "MPLS", 0x880B: "PPP", 0x2001: "NHRP", 0x0000: "keepalive",
}
_MIRRORS = frozenset({0x88BE, 0x22EB})  # ERSPAN: a switch copies traffic to a collector
_PPP = {0x0021: "IPv4", 0x0057: "IPv6", 0x00FD: "encrypted or compressed PPP"}
_TAILSCALE = b"TS\xf0\x9f\x92\xac"  # disco.go: Magic
_PPTP_COOKIE = b"\x1a\x2b\x3c\x4d"
_WIFI_CALLING = re.compile(r"^(?:[a-z0-9-]+\.)?epdg\.epc\.mnc\d+\.mcc\d+\.pub\.3gppnetwork\.org$")

# What IKE calls its choices, and those RFC 8247 rules out (MUST NOT, SHOULD NOT).
_CIPHERS_V1 = {1: "DES", 2: "IDEA", 3: "Blowfish", 4: "RC5", 5: "3DES", 6: "CAST", 7: "AES", 8: "Camellia"}
_HASHES_V1 = {1: "MD5", 2: "SHA-1", 3: "Tiger", 4: "SHA-256", 5: "SHA-384", 6: "SHA-512"}
_CIPHERS_V2 = {1: "DES", 2: "DES", 3: "3DES", 4: "RC5", 5: "IDEA", 6: "CAST", 7: "Blowfish", 11: "no encryption", 12: "AES-CBC", 13: "AES-CTR",
               14: "AES-CCM", 15: "AES-CCM", 16: "AES-CCM", 18: "AES-GCM", 19: "AES-GCM", 20: "AES-GCM", 28: "ChaCha20-Poly1305"}
_HASHES_V2 = {1: "MD5", 2: "SHA-1", 5: "AES-XCBC", 12: "SHA-256", 13: "SHA-384", 14: "SHA-512"}
_RULED_OUT = frozenset({"DES", "MD5", "no encryption", "group 1", "group 2", "group 5"})
_REFUSALS = {1: "unsupported critical payload", 5: "invalid major version", 7: "invalid syntax", 14: "no proposal chosen",
             18: "invalid ID information", 24: "authentication failed"}


@dataclass
class Tunnel:
    """One tunnel. The client opened it; where nothing tells, it sent first."""

    kind: str
    client: str
    server: str
    server_port: int = 0
    inside: str = ""  # the kind of the tunnel around this one
    name: str = ""  # what the server was looked up as
    packets: int = 0
    client_packets: int = 0
    server_packets: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    client_data_packets: int = 0
    server_data_packets: int = 0
    over: Counter[str] = field(default_factory=Counter)
    carries: Counter[str] = field(default_factory=Counter)  # what can be read inside
    refusals: Counter[str] = field(default_factory=Counter)
    notes: List[str] = field(default_factory=list)
    choices: List[str] = field(default_factory=list)  # algorithms the server chose
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def encrypted(self) -> bool:
        return self.kind in _ENCRYPTED and "AH, signed only" not in self.notes

    @property
    def state(self) -> str:
        if self.client_data_packets or self.server_data_packets:
            return "up" if self.client_packets and self.server_packets else "one way only"
        if self.refusals:
            return "refused"
        return "handshake only" if self.server_packets else "no answer"

    def note(self, text: str) -> None:
        if text and text not in self.notes and len(self.notes) < _MOST_NOTES:
            self.notes.append(text)


@dataclass
class VpnSummary:
    path: Path
    total_packets: int = 0
    vpn_packets: int = 0
    tunnels: List[Tunnel] = field(default_factory=list)
    service_counts: Counter[str] = field(default_factory=Counter)  # packets by kind of tunnel
    detections: List[Dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# ---- reading the bytes ------------------------------------------------------


def _outermost(pkt: object) -> bytes:
    """A packet from its first IP header on as it crossed the wire, a fragment
    as the fragment that it is; empty without one."""
    if type(pkt) is LitePacket:
        l3 = pkt.headers()[1]
        if l3 is None:
            return b""
        if l3 is not UNSUPPORTED:
            return pkt.frame[l3[1] - (12 if l3[0] == 4 else 8) :] if l3[0] in (4, 6) else b""
        pkt = pkt.materialize()
    layer = pkt
    while layer:
        if type(layer) in (IP, IPv6):
            data = bytes(getattr(layer, "original", None) or bytes(layer))  # type: ignore[call-overload]
            own, held = frame_bytes(pkt)[0], bytes_of(pkt)
            return data if own == held else own[len(held) - len(data) :]
        layer = getattr(layer, "payload", None)  # type: ignore[assignment]
    return b""


def _ip(data: bytes) -> Optional[Tuple[bytes, int, bytes, int, bool]]:
    """(both addresses, protocol, what follows, its size on the wire, whether it is a later fragment)."""
    version = data[0] >> 4 if data else 0
    if version == 4 and len(data) >= 20:
        header, total = 4 * (data[0] & 15), int.from_bytes(data[2:4], "big") or len(data)
        if header < 20 or total < header:
            return None
        return data[12:20], data[9], data[header:total], total - header, bool(int.from_bytes(data[6:8], "big") & 0x1FFF)
    if version == 6 and len(data) >= 40:
        protocol, at, later = data[6], 40, False
        end = 40 + int.from_bytes(data[4:6], "big") if data[4:6] != b"\0\0" else len(data)
        while protocol in (0, 43, 44, 60) and len(data) >= at + 8:
            later = later or protocol == 44 and int.from_bytes(data[at + 2 : at + 4], "big") > 7
            protocol, at = data[at], at + (8 if protocol == 44 else 8 * (data[at + 1] + 1))
        return data[8:40], protocol, data[at:end], max(0, end - at), later
    return None


def _text(address: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET if len(address) == 4 else socket.AF_INET6, address)


def _ike_payloads(kind: int, data: bytes) -> Iterator[Tuple[int, bytes]]:
    while kind and len(data) >= 4:
        size = int.from_bytes(data[2:4], "big")
        if not 4 <= size <= len(data):
            return
        yield kind, data[4:size]
        kind, data = data[0], data[size:]


def _choices_v1(body: bytes) -> List[str]:
    """The algorithms of an answer's one transform (RFC 2409, appendix A)."""
    proposal = body[8:]  # after the domain of interpretation and the situation
    if len(proposal) < 8:
        return []
    transform = proposal[8 + proposal[6] :]
    found, at = [], 8
    while at + 4 <= min(len(transform), int.from_bytes(transform[2:4], "big")):
        kind, value = int.from_bytes(transform[at : at + 2], "big"), int.from_bytes(transform[at + 2 : at + 4], "big")
        at += 4 if kind & 0x8000 else 4 + value
        name = {1: _CIPHERS_V1.get(value), 2: _HASHES_V1.get(value), 4: f"group {value}"}.get(kind & 0x7FFF)
        found += [name] if name and kind & 0x8000 else []
    return found


def _choices_v2(body: bytes) -> List[str]:
    """The algorithms of an answer's one proposal (RFC 7296, 3.3)."""
    if len(body) < 8:
        return []
    found, at = [], 8 + body[6]
    for _transform in range(body[7]):
        if at + 8 > len(body):
            break
        kind, value, size = body[at + 4], int.from_bytes(body[at + 6 : at + 8], "big"), int.from_bytes(body[at + 2 : at + 4], "big")
        name = {1: _CIPHERS_V2.get(value), 3: _HASHES_V2.get(value), 4: f"group {value}" if value else None}.get(kind)
        found += [name] if name else []
        at += max(size, 8)
    return found


def _ppp(data: bytes) -> Tuple[int, bytes]:
    if data[:2] == b"\xff\x03":
        data = data[2:]
    if data[:1] and data[0] & 1:  # the short form
        return data[0], data[1:]
    return int.from_bytes(data[:2], "big"), data[2:]


class _WireGuard:
    """Two ends that may speak WireGuard: proven by an answer to a handshake,
    or by data messages that count up for one receiver."""

    __slots__ = ("row", "asked", "seen", "proven")

    def __init__(self, row: Tunnel) -> None:
        self.row = row
        self.asked: Dict[bytes, None] = {}  # the numbers that opened handshakes
        self.seen: Dict[str, Tuple[bytes, int, int]] = {}  # sender: (receiver number, counter, messages in order)
        self.proven = False

    def take(self, sender: str, data: bytes) -> None:
        if data[0] == 1:
            self.asked[data[4:8]] = None
        elif data[0] == 2:
            self.proven = self.proven or data[8:12] in self.asked
        elif data[0] == 4 and not self.proven:
            number, counter = data[4:8], int.from_bytes(data[8:16], "little")
            known, last, run = self.seen.get(sender, (number, -1, 0))
            run = run + 1 if number == known and last < counter < last + 1000 or not run else 1
            self.seen[sender] = (number, counter, run)
            self.proven = run >= 4


def _wireguard_kind(data: bytes, size: int) -> int:
    """The type of a WireGuard message, 0 for anything else."""
    if data[1:4] != b"\0\0\0" or not 1 <= data[0] <= 4:
        return 0
    return data[0] if size == {1: 148, 2: 92, 3: 64}.get(data[0], size) and size >= 32 else 0


# ---- the tunnels --------------------------------------------------------------


class _Tunnels:
    def __init__(self) -> None:
        self.rows: Dict[tuple, Tunnel] = {}
        self._maybe: Dict[Tuple[str, int, str, int], Tunnel] = {}  # flows that only a TLS handshake can prove to be OpenVPN
        self.names: Dict[str, str] = {}
        self._openers: set[int] = set()  # the rows whose first message was seen
        self.left_out = 0
        self._wireguard: Dict[tuple, _WireGuard] = {}
        self._openvpn: Dict[Tuple[str, int, str, int], bytes] = {}  # flow: the client's session number
        self._tailscale: Dict[tuple, None] = {}

    def feed(self, data: bytes, ts: Optional[float], inside: str = "", depth: int = 0) -> None:
        """A packet, from an IP header on."""
        packet = _ip(data)
        if packet is None:
            return
        ends, protocol, body, size, later = packet
        if protocol == 17:
            if not later and len(body) > 8:
                self._udp(ends, body, ts, inside, depth)
        elif protocol == 6:
            if not later and len(body) >= 20:
                self._tcp(ends, body, size, ts, inside)
        elif protocol == 47:
            self._gre(ends, body if not later else b"", size, ts, inside, depth, "GRE")
        elif protocol == 50:
            self._count("IPsec", ends, "ESP", size, ts, inside)
        elif protocol == 51:
            row = self._count("IPsec", ends, "AH", size, ts, inside)
            if row and body and body[0] != 50:
                row.note("AH, signed only")
                row.carries["readable"] += 1
        elif protocol in (4, 41):
            kind = f"IPv{4 if protocol == 4 else 6} in IPv{data[0] >> 4}"
            self._carry(self._count(kind, ends, f"IP protocol {protocol}", size, ts, inside), body if not later else b"", kind, ts, depth)
        elif protocol == L2TP_3 and len(body) >= 4:
            control = body[:4] == bytes(4)
            self._l2tp3(ends, body[4:] if control else body, size - 4 * control, "IP protocol 115", ts, inside, depth, control)
        elif protocol == 97 and body:
            row = self._count("Ethernet in IP", ends, "IP protocol 97", size, ts, inside)
            self._ethernet(row, body[2:] if not later else b"", "Ethernet in IP", ts, depth)

    def _count(self, kind: str, ends: bytes, over: str, size: int, ts: Optional[float], inside: str, *, data: bool = True,
               port: int = 0) -> Optional[Tunnel]:
        """The row of a tunnel, with this packet counted. ``data`` tells content from the tunnel's own talk."""
        half = len(ends) // 2
        source, target = _text(ends[:half]), _text(ends[half:])
        key = (kind, inside, min(source, target), max(source, target), port)
        row = self.rows.get(key)
        if row is None:
            if len(self.rows) >= MAX_TUNNELS:
                self.left_out += 1
                return None
            row = self.rows[key] = Tunnel(kind, source, target, port, inside, first_seen=ts, last_seen=ts)
        self._add(row, source, over, size, ts, data)
        return row

    @staticmethod
    def _add(row: Tunnel, source: str, over: str, size: int, ts: Optional[float], data: bool) -> None:
        row.packets += 1
        row.over[over] += 1
        if source == row.client:
            row.client_packets += 1
            row.client_bytes += size
            row.client_data_packets += data
        else:
            row.server_packets += 1
            row.server_bytes += size
            row.server_data_packets += data
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)

    def _opened(self, row: Tunnel, client: str) -> None:
        """This host opened the tunnel, whoever sent first."""
        self._openers.add(id(row))
        if row.client != client:
            row.client, row.server = row.server, row.client
            row.client_packets, row.server_packets = row.server_packets, row.client_packets
            row.client_bytes, row.server_bytes = row.server_bytes, row.client_bytes
            row.client_data_packets, row.server_data_packets = row.server_data_packets, row.client_data_packets

    # -- what an unencrypted tunnel holds --

    def _carry(self, row: Optional[Tunnel], data: bytes, kind: str, ts: Optional[float], depth: int) -> None:
        """An IP packet inside a tunnel."""
        version = data[0] >> 4 if data else 0
        if row is not None and version in (4, 6):
            row.carries[f"IPv{version}"] += 1
        if version in (4, 6) and depth < _DEEPEST:
            self.feed(data, ts, kind, depth + 1)

    def _ethernet(self, row: Optional[Tunnel], data: bytes, kind: str, ts: Optional[float], depth: int) -> None:
        """An Ethernet frame inside a tunnel."""
        if row is not None and data:
            row.carries["Ethernet"] += 1
        at = 12
        while data[at : at + 2] in (b"\x81\x00", b"\x88\xa8"):
            at += 4
        if data[at : at + 2] in (b"\x08\x00", b"\x86\xdd") and depth < _DEEPEST:
            self.feed(data[at + 2 :], ts, kind, depth + 1)

    def _gre(self, ends: bytes, body: bytes, size: int, ts: Optional[float], inside: str, depth: int, over: str) -> None:
        if len(body) < 4:
            self._count("GRE", ends, over, size, ts, inside)
            return
        flags, protocol = int.from_bytes(body[:2], "big"), int.from_bytes(body[2:4], "big")
        at = 4 + 4 * (bool(flags & 0xC000) + bool(flags & 0x2000) + bool(flags & 0x1000) + bool(flags & 0x0080 and flags & 7 == 1))
        if flags & 7 == 1 and protocol == 0x880B:  # the data of PPTP (RFC 2637)
            protocol, content = _ppp(body[at:])
            row = self._count("PPTP", ends, over, size, ts, inside, data=protocol in _PPP)
            if row is not None and protocol in _PPP:
                if protocol == 0x00FD:
                    row.carries[_PPP[protocol]] += 1
                else:
                    self._carry(row, content, "PPTP", ts, depth)
            return
        if protocol in _MIRRORS:
            row = self._count("ERSPAN", ends, over, size, ts, inside)
            if protocol == 0x88BE:
                at += 8 if flags & 0x1000 else 0  # its first kind has no header of its own
            else:
                at += 20 if body[at + 11 : at + 12] and body[at + 11] & 1 else 12
            self._ethernet(row, body[at:], "ERSPAN", ts, depth)
            return
        row = self._count("GRE", ends, over, size, ts, inside)
        if protocol in (0x0800, 0x86DD):
            self._carry(row, body[at:], "GRE", ts, depth)
        elif protocol == 0x6558:
            self._ethernet(row, body[at:], "GRE", ts, depth)
        elif row is not None:
            row.carries[_INSIDE.get(protocol, f"type 0x{protocol:04x}")] += 1

    # -- tunnels over UDP --

    def _udp(self, ends: bytes, body: bytes, ts: Optional[float], inside: str, depth: int) -> None:
        sport, dport, length = (int.from_bytes(body[at : at + 2], "big") for at in (0, 2, 4))
        size = max(length, 8) - 8 if length else len(body) - 8
        data = body[8 : 8 + size]
        if not data:
            return
        ports = {sport, dport}
        half = len(ends) // 2
        if sport == 53 and data[2:3] >= b"\x80":
            message = dns_wire.read(data)
            for named in dns_wire.named_addresses(message) if message else ():
                if named.asked:
                    self.names.setdefault(named.address, named.name)
            return
        if ports & {500, 4500}:
            self._ipsec(ends, data, size, 4500 if 4500 in ports else 500, ts, inside)
            return
        if data[:6] == _TAILSCALE and size >= 62:  # its peers look for a way to each other
            flow = (min(ends[:half], ends[half:]), max(ends[:half], ends[half:]), min(ports), max(ports))
            self._tailscale[flow] = None
            self._count("Tailscale", ends, f"UDP/{dport}", size, ts, inside, data=False)
            return
        if _wireguard_kind(data, size):
            self._wire(ends, sport, dport, data, size, ts, inside)
            return
        if data[0] >> 3 in _OPENVPN_CODES and self._vpn(ends, sport, dport, data, size, "UDP", ts, inside):
            return
        kind = _OVERLAYS.get(dport) or _OVERLAYS.get(sport)
        if kind:
            getattr(self, kind)(ends, data, size, dport if dport in _OVERLAYS else sport, ts, inside, depth)
        elif data[0] >> 4 == 6 and size == 40 + int.from_bytes(data[4:6], "big") and b"\x20\x01\0\0" in (data[8:12], data[24:28]):
            self._teredo(ends, data, size, dport, ts, inside, depth)

    def _ipsec(self, ends: bytes, data: bytes, size: int, port: int, ts: Optional[float], inside: str) -> None:
        over = f"UDP/{port}"
        if port == 4500:
            if data == b"\xff" or len(data) < 4:
                return  # keeps a NAT entry alive
            if data[:4] != b"\0\0\0\0":
                if size >= 16 and data[0] >> 3 not in _OPENVPN_CODES or size % 4 == 0:
                    self._count("IPsec", ends, over, size, ts, inside)
                return
            data, size = data[4:], size - 4
        if len(data) < 28 or data[17] not in (0x10, 0x20) or int.from_bytes(data[24:28], "big") != size:
            return
        row = self._count("IPsec", ends, over, size, ts, inside, data=False)
        if row is None:
            return
        old, exchange, sender = data[17] == 0x10, data[18], _text(ends[: len(ends) // 2])
        first = data[8:16] == bytes(8)
        if first:
            self._opened(row, sender)
        row.note("IKEv1" if old else "IKEv2")
        if exchange not in ((2, 4, 5) if old else (34,)) or old and data[19] & 1:
            return  # encrypted, or nothing of interest
        payloads = list(_ike_payloads(data[16], data[28:]))
        for kind, content in payloads:
            if first or sender == row.client:
                break
            if kind == (1 if old else 33):
                for choice in _choices_v1(content) if old else _choices_v2(content):
                    if choice not in row.choices and len(row.choices) < _MOST_NOTES:
                        row.choices.append(choice)
            elif kind == 8 and old and exchange == 4:
                row.note("Aggressive Mode")
            elif kind == (11 if old else 41) and len(content) >= 4:
                code = int.from_bytes(content[6:8] if old else content[2:4], "big")
                if code in _REFUSALS:
                    row.refusals[_REFUSALS[code]] += 1

    def _wire(self, ends: bytes, sport: int, dport: int, data: bytes, size: int, ts: Optional[float], inside: str) -> None:
        half = len(ends) // 2
        flow = (min(ends[:half], ends[half:]), max(ends[:half], ends[half:]), min(sport, dport), max(sport, dport))
        kind = "Tailscale" if flow in self._tailscale else "WireGuard"
        known = self._wireguard.get(flow)
        port = known.row.server_port if known else dport if dport == 51820 or sport != 51820 else sport
        row = self._count(kind, ends, f"UDP/{port}", size, ts, inside, data=data[0] == 4 and size > 32, port=port if kind == "WireGuard" else 0)
        if row is None:
            return
        sender = _text(ends[:half])
        if known is None:
            known = self._wireguard[flow] = _WireGuard(row)
            if sport == 51820 and dport != 51820:
                self._opened(row, _text(ends[half:]))
            elif data[0] == 1:
                self._opened(row, sender)
        known.take(sender, data)

    def _vpn(self, ends: bytes, sport: int, dport: int, frame: bytes, size: int, over: str, ts: Optional[float], inside: str) -> bool:
        """An OpenVPN message, if it is one: of a connection that began with
        both sides' resets. Whether a TLS handshake proves another one is only
        known at the end: until then its messages are counted aside."""
        half = len(ends) // 2
        source, target = _text(ends[:half]), _text(ends[half:])
        out, back = (source, sport, target, dport), (target, dport, source, sport)
        forward = out in self._openvpn
        if (forward or back not in self._openvpn) and client_reset(frame, size):
            self._openvpn[out] = frame[1:9]  # also when it starts over
            forward = True
        elif not forward and back not in self._openvpn:
            talk = self._maybe.get(out) or self._maybe.get(back)
            if talk is None:
                if len(self._maybe) >= MAX_TUNNELS:
                    return False
                talk = self._maybe[out] = Tunnel("OpenVPN", source, target, dport, inside, first_seen=ts, last_seen=ts)
            self._add(talk, source, f"{over}/{dport}", size, ts, frame[0] >> 3 in (6, 9))
            return False
        if not forward and frame[0] >> 3 in (2, 8) and not server_reset(frame, size, self._openvpn[back]):
            return False
        port = dport if forward else sport
        row = self._count("OpenVPN", ends, f"{over}/{port}", size, ts, inside, data=frame[0] >> 3 in (6, 9), port=port)
        if row is not None:
            self._opened(row, source if forward else target)
        return True

    def _l2tp(self, ends: bytes, data: bytes, size: int, port: int, ts: Optional[float], inside: str, depth: int) -> None:
        flags, at = int.from_bytes(data[:2], "big"), 2
        if flags & 0x000F == 3 and (flags & 0x8000 or data[:4] == b"\0\3\0\0"):
            control = bool(flags & 0x8000)
            self._l2tp3(ends, data if control else data[4:], size - 4 * (not control), f"UDP/{port}", ts, inside, depth, control)
            return
        if flags & 0x000F != 2:
            return
        if flags & 0x4000:
            if int.from_bytes(data[2:4], "big") != size:
                return
            at += 2
        elif flags & 0x8000:
            return  # a control message always tells its length
        at += 4 + 4 * bool(flags & 0x0800)
        if flags & 0x0200:
            at += 2 + int.from_bytes(data[at : at + 2], "big")
        control = bool(flags & 0x8000)
        protocol, content = (0, b"") if control else _ppp(data[at:])
        row = self._count("L2TP", ends, f"UDP/{port}", size, ts, inside, data=protocol in _PPP, port=port)
        if row is None:
            return
        if protocol in (0x0021, 0x0057):
            self._carry(row, content, "L2TP", ts, depth)
        elif protocol in _PPP:
            row.carries[_PPP[protocol]] += 1
        if control:
            self._l2tp_attributes(row, ends, data, at)

    def _l2tp3(self, ends: bytes, data: bytes, size: int, over: str, ts: Optional[float], inside: str, depth: int, control: bool) -> None:
        """Version 3 (RFC 3931): a wire for whole frames. ``data`` from the header of a message or the number of a session on."""
        if control and (len(data) < 12 or data[:2] != b"\xc8\x03" or int.from_bytes(data[2:4], "big") != size):
            return
        row = self._count("L2TPv3", ends, over, size, ts, inside, data=not control)
        if row is None:
            return
        if control:
            self._l2tp_attributes(row, ends, data, 12)
            return
        begin = frame_behind_session(data, 0)
        if begin >= 0:
            self._ethernet(row, data[begin:], "L2TPv3", ts, depth)

    def _l2tp_attributes(self, row: Tunnel, ends: bytes, data: bytes, at: int) -> None:
        while at + 6 <= len(data):  # RFC 2661, 4.1
            length, kind = int.from_bytes(data[at : at + 2], "big") & 0x3FF, int.from_bytes(data[at + 4 : at + 6], "big")
            value = data[at + 6 : at + length]
            if kind == 0 and value == b"\0\x01":
                self._opened(row, _text(ends[: len(ends) // 2]))
            elif kind == 7 and value.isascii() and value:
                row.note(f"host name {value.decode('ascii')}")
            at += max(length, 6)

    def _teredo(self, ends: bytes, data: bytes, size: int, port: int, ts: Optional[float], inside: str, depth: int) -> None:
        """IPv6 through an IPv4 network's NAT (RFC 4380), after its two indicators."""
        if data[:2] == b"\0\x01" and len(data) > 13:
            data = data[4 + data[2] + data[3] + 9 :]
        if data[:2] == b"\0\0":
            data = data[8:]
        if data[:1] and data[0] >> 4 == 6:
            self._carry(self._count("Teredo", ends, f"UDP/{port}", size, ts, inside), data, "Teredo", ts, depth)

    def _vxlan(self, ends: bytes, data: bytes, size: int, port: int, ts: Optional[float], inside: str, depth: int) -> None:
        if data[0] & 0x08 and data[7:8] == b"\0" and (not data[0] & 0x04 or data[3:4] == b"\x03"):  # 0x04: the next protocol is told
            row = self._count("VXLAN", ends, f"UDP/{port}", size, ts, inside)
            if row is not None:
                row.note(f"network {int.from_bytes(data[4:7], 'big')}")
            self._ethernet(row, data[8:], "VXLAN", ts, depth)

    def _geneve(self, ends: bytes, data: bytes, size: int, port: int, ts: Optional[float], inside: str, depth: int) -> None:
        at, protocol = 8 + 4 * (data[0] & 0x3F), int.from_bytes(data[2:4], "big")
        if data[0] >> 6 or protocol not in _INSIDE or at > size:
            return
        row = self._count("Geneve", ends, f"UDP/{port}", size, ts, inside)
        if protocol == 0x6558:
            self._ethernet(row, data[at:], "Geneve", ts, depth)
        elif protocol in (0x0800, 0x86DD):
            self._carry(row, data[at:], "Geneve", ts, depth)

    def _gtp(self, ends: bytes, data: bytes, size: int, port: int, ts: Optional[float], inside: str, depth: int) -> None:
        """The user plane of a mobile network (3GPP TS 29.281)."""
        if data[0] >> 4 != 3 or int.from_bytes(data[2:4], "big") != size - 8:
            return
        at = 12 if data[0] & 7 else 8
        following = data[11:12] if data[0] & 4 else b"\0"
        while following not in (b"\0", b"") and data[at : at + 1] not in (b"\0", b""):
            step = 4 * data[at]
            following, at = data[at + step - 1 : at + step], at + step
        row = self._count("GTP-U", ends, f"UDP/{port}", size, ts, inside, data=data[1] == 255)
        if data[1] == 255:
            self._carry(row, data[at:], "GTP-U", ts, depth)

    def _gre_udp(self, ends: bytes, data: bytes, size: int, port: int, ts: Optional[float], inside: str, depth: int) -> None:
        self._gre(ends, data, size, ts, inside, depth, f"UDP/{port}")

    # -- tunnels over TCP --

    def _tcp(self, ends: bytes, body: bytes, size: int, ts: Optional[float], inside: str) -> None:
        header = 4 * (body[12] >> 4)
        data = body[header:]
        if not data or header < 20:
            return
        sport, dport, size = int.from_bytes(body[:2], "big"), int.from_bytes(body[2:4], "big"), size - header
        if data[4:8] == _PPTP_COOKIE and data[2:4] == b"\0\x01":
            row = self._count("PPTP", ends, "TCP/1723" if 1723 in (sport, dport) else f"TCP/{dport}", size, ts, inside, data=False)
            if row is not None and data[8:10] == b"\0\x01":  # Start-Control-Connection-Request
                self._opened(row, _text(ends[: len(ends) // 2]))
                name = data[28:92].split(b"\0", 1)[0]
                if name.isascii() and name.strip():
                    row.note(f"host name {name.decode('ascii').strip()}")
            return
        if data[:17] == b"SSTP_DUPLEX_POST ":
            row = self._count("SSTP", ends, f"TCP/{dport}", size, ts, inside, port=dport)
            if row is not None:
                row.note("its HTTPS was taken off before this point")
            return
        if len(data) > 2 and (data[2] >> 3 in _OPENVPN_CODES or self._openvpn):
            length = int.from_bytes(data[:2], "big")
            half = len(ends) // 2
            flow = (_text(ends[:half]), sport, _text(ends[half:]), dport) if self._openvpn or self._maybe else None
            if length == size - 2 or flow is not None and any(
                    end in flows for end in (flow, (flow[2], dport, flow[0], sport)) for flows in (self._openvpn, self._maybe)):
                self._vpn(ends, sport, dport, data[2:], length if length <= size - 2 else size - 2, "TCP", ts, inside)

    # -- the result --

    def finish(self, sessions: List[TlsSession]) -> List[Tunnel]:
        unproven = {id(talk.row) for talk in self._wireguard.values()} - {
            id(talk.row) for talk in self._wireguard.values()
            if talk.proven or talk.row.kind == "Tailscale" or talk.asked and talk.row.server_port == 51820}
        rows = [row for row in self.rows.values() if id(row) not in unproven]
        # Tailscale knocks at every address a peer might have.
        rows = [row for row in rows if row.kind != "Tailscale" or row.server_packets]
        over_tcp = {(s.client, s.server, s.server_port) for s in sessions if s.protocol == "TLS" and s.established}
        for session in sessions:
            if session.protocol == "OpenVPN":
                self._prove_openvpn(rows, session)
                self._name_openvpn(rows, session)
            elif session.protocol == "DTLS" and (session.client, session.server, session.server_port) in over_tcp:
                rows.append(_ssl_vpn(session))
        for row in rows:
            if id(row) not in self._openers and is_public_ip(row.client) and is_private_ip(row.server):
                self._opened(row, row.server)  # nothing tells who opened it: the end inside the network is the client
            row.name = self.names.get(row.server, "")
            if _WIFI_CALLING.match(row.name):
                row.note("the phone company's gateway for calls over Wi-Fi")
        return sorted(rows, key=lambda row: (bool(row.inside), -(row.client_bytes + row.server_bytes), row.client, row.server))

    def _prove_openvpn(self, rows: List[Tunnel], session: TlsSession) -> None:
        """What was counted aside belongs to the tunnel this handshake opened."""
        flow = (session.client, session.client_port, session.server, session.server_port)
        part = self._maybe.pop(flow, None) or self._maybe.pop((*flow[2:], *flow[:2]), None)
        if part is None:
            return
        if part.client != session.client:
            self._opened(part, session.client)
        part.over = Counter({f"{next(iter(part.over)).partition('/')[0]}/{session.server_port}": part.packets})
        part.server_port = session.server_port
        whole = next((row for row in rows if (row.kind, row.client, row.server, row.server_port, row.inside) == (
            "OpenVPN", session.client, session.server, session.server_port, part.inside)), None)
        if whole is None:
            self._openers.add(id(part))
            rows.append(part)
            return
        for name in ("packets", "client_packets", "server_packets", "client_bytes", "server_bytes", "client_data_packets", "server_data_packets"):
            setattr(whole, name, getattr(whole, name) + getattr(part, name))
        whole.over.update(part.over)
        whole.first_seen = min((ts for ts in (whole.first_seen, part.first_seen) if ts is not None), default=None)
        whole.last_seen = max((ts for ts in (whole.last_seen, part.last_seen) if ts is not None), default=None)

    @staticmethod
    def _name_openvpn(rows: List[Tunnel], session: TlsSession) -> None:
        for row in rows:
            if (row.kind, row.client, row.server, row.server_port) == ("OpenVPN", session.client, session.server, session.server_port):
                for who, chain in (("server", session.chain), ("client", session.client_chain)):
                    if chain:
                        row.note(f"{who} certificate {certificate_names(chain[0])[0]}")


def _ssl_vpn(session: TlsSession) -> Tunnel:
    """DTLS beside a TLS session with the same server on the same port."""
    return Tunnel(
        "SSL VPN", session.client, session.server, session.server_port, packets=session.packets, client_packets=int(session.sent > 0),
        server_packets=int(session.received > 0), client_bytes=session.sent, server_bytes=session.received,
        client_data_packets=int(session.established), server_data_packets=int(session.established),
        over=Counter({f"UDP/{session.server_port}": session.packets}), notes=[f"{session.version or 'DTLS'} beside HTTPS on the same port"],
        first_seen=session.first, last_seen=session.last,
    )


_OPENVPN_CODES = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
_OVERLAYS = {1701: "_l2tp", 3544: "_teredo", 4754: "_gre_udp", 4789: "_vxlan", 8472: "_vxlan", 6081: "_geneve", 2152: "_gtp"}


# ---- what to look at ------------------------------------------------------------


def _findings(rows: List[Tunnel]) -> List[Dict[str, object]]:
    found: List[Dict[str, object]] = []

    def add(severity: str, summary: str, row: Tunnel, details: str, attack: str = "") -> None:
        found.append({"severity": severity, "summary": summary, "details": details, "src": row.client, "dst": row.server,
                      "ts": row.first_seen, "attack": attack})

    # Anybody who can read a tunnel can read those inside it: that is told once.
    read = {row.kind for row in rows if not row.inside and not row.encrypted and row.kind != "ERSPAN" and (is_public_ip(row.client) or is_public_ip(row.server))}
    for row in rows:
        moved = f"{size_of(row.client_bytes)} sent, {size_of(row.server_bytes)} received"
        over = " and ".join(over for over, _n in row.over.most_common(2))
        named = f" ({row.name})" if row.name else ""
        if row.kind == "PPTP" and (row.server_packets or row.server_data_packets):
            add("warning", "PPTP tunnel", row, f"its usual logon, MS-CHAPv2, can be cracked by whoever records it, and the encryption with it; {moved}")
        elif row.kind == "ERSPAN":
            continue  # a switch sends its traffic to whoever records it
        elif not row.encrypted:
            if row.carries and row.inside not in read and (is_public_ip(row.client) or is_public_ip(row.server)) and not (
                    row.kind in ("Teredo", "IPv6 in IPv4") or row.kind == "GTP-U"):
                add("warning", "Tunnel without encryption over the internet", row,
                    f"{row.kind} with {_list(row.carries)} inside: anybody on the way can read it; {moved}")
            elif row.kind in ("Teredo", "IPv6 in IPv4") and is_private_ip(row.client) and is_public_ip(row.server) and row.state == "up":
                add("low", "IPv6 tunnel past the IPv4 firewall", row, f"{row.kind} over {over}{named}; {moved}")
        elif is_private_ip(row.client) and is_public_ip(row.server) and not _WIFI_CALLING.match(row.name):
            if row.state == "up":
                add("warning", "VPN tunnel to a public host", row,
                    f"{row.kind} over {over}{named}: {moved}, none of it can be checked here", "T1572")
            else:
                add("low", "VPN tunnel to a public host tried", row, f"{row.kind} over {over}{named}: {row.state}")
        if "Aggressive Mode" in row.notes:
            add("warning", "IKE Aggressive Mode with a shared key", row,
                "the server answers with a hash of the pre-shared key in clear text: it can be guessed offline")
        ruled_out = [choice for choice in row.choices if choice in _RULED_OUT]
        if "IKEv1" in row.notes and row.server_packets or ruled_out:
            add("low", "Outdated VPN key exchange", row, ", ".join([note for note in row.notes if note.startswith("IKEv")] + ruled_out)
                + (" chosen by the server" if ruled_out else "") + ("; IKEv1 is historic since RFC 9395" if "IKEv1" in row.notes else ""))
    return found


def _list(counter: Counter[str]) -> str:
    return " and ".join(name for name, _n in counter.most_common(2))


@memoize_analysis
def analyze_vpn(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> VpnSummary:
    tunnels = _Tunnels()
    summary = VpnSummary(path)
    skipped, first_error = 0, ""
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        summary.total_packets += 1
        try:
            data = _outermost(pkt)
            if data:
                tunnels.feed(data, time_of(pkt))
        except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    summary.tunnels = tunnels.finish(analyze_tls_sessions(path, show_status=False, packets=packets, meta=meta).sessions)
    for row in summary.tunnels:
        summary.service_counts[row.kind] += row.packets
        if not row.inside:
            summary.vpn_packets += row.packets
    summary.first_seen = min((row.first_seen for row in summary.tunnels if row.first_seen is not None), default=None)
    summary.last_seen = max((row.last_seen for row in summary.tunnels if row.last_seen is not None), default=None)
    summary.detections = _findings(summary.tunnels)
    if skipped:
        summary.errors.append(f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); counts are lower bounds.")
    if tunnels.left_out:
        summary.errors.append(limit_note(MAX_TUNNELS, "tunnels", "PCAPPER_MAX_VPN_TUNNELS",
                                         f"{plural(tunnels.left_out, 'packet')} of later ones not counted"))
    return summary
