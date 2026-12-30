"""802.1Q VLANs: the segments that a trunk carries, who is in each and what
they talk, which devices stand in several, and what lets a device out of its
own -- a second tag on its frames (VLAN hopping), a switch port that opens a
trunk for whoever asks (DTP), hosts left in the default VLAN."""

from __future__ import annotations

import socket
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .lite import LitePacket, bytes_of
from .lldp_dcp import parse_cdp
from .pcap_cache import PcapMeta, iter_packets
from .services import ethertype_name, ip_protocol_name, port_name
from .transport import sender_serves
from .tunnels import innermost_frame
from .utils import is_public_ip, is_unicast_host_ip, memoize_analysis, packet_length, plural, some, time_of

_TAGS = {b"\x81\x00", b"\x88\xa8", b"\x91\x00", b"\x92\x00"}  # 802.1Q, 802.1ad and what came before it
_VN_TAG = b"\x89\x26"  # Cisco's own tag between switch and virtual machine, six bytes long
_CISCO = b"\xaa\xaa\x03\x00\x00\x0c"  # LLC and SNAP of Cisco's own protocols
_CDP, _DTP = b"\x20\x00", b"\x20\x04"
_DEFAULT = 1  # the VLAN that every switch port starts in, and that a trunk leaves untagged


@dataclass
class Vlan:
    vlan_id: int
    inner_id: int = 0  # of a tag within the tag
    packets: int = 0
    bytes: int = 0
    devices: set[str] = field(default_factory=set)  # MAC addresses that sent
    hosts: set[str] = field(default_factory=set)  # addresses that these devices hold themselves
    protocols: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def label(self) -> str:
        return f"{self.vlan_id} / {self.inner_id}" if self.inner_id else str(self.vlan_id)


@dataclass(frozen=True)
class VlanSummary:
    path: Path
    total_packets: int = 0
    total_tagged_packets: int = 0
    total_tagged_bytes: int = 0
    double_tagged_packets: int = 0
    priority_packets: int = 0  # tagged with a priority alone (VLAN 0)
    vlan_stats: list[Vlan] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _frame(pkt: object) -> tuple[bytes, int]:
    """A frame's bytes, and where its type stands (-1: it is no Ethernet). Of a
    tunnel without a tag of its own, the frame that it carries."""
    if type(pkt) is LitePacket:
        data, at = pkt.original, {1: 12, 113: 14}.get(pkt.linktype, -1)
    else:
        at = {"Ether": 12, "Dot3": 12, "CookedLinux": 14}.get(type(pkt).__name__, -1)
        data = bytes_of(pkt) if at > 0 else b""
    if data[at : at + 2] in _TAGS:
        return data, at
    inside, linktype = innermost_frame(pkt)
    return (inside, 12) if linktype == 1 and at > 0 else (data, at)


def _mac(raw: bytes) -> str:
    return raw.hex(":")


def _inside(raw: bytes, at: int) -> tuple[str, str, str, bool]:
    """(what the frame carries, its sender, its receiver, whether the sender
    tells its own address): ``at`` is where the type of the payload stands."""
    kind, at = int.from_bytes(raw[at : at + 2], "big"), at + 2
    if kind == 0x0806 and len(raw) >= at + 28 and raw[at + 2 : at + 4] == b"\x08\x00":
        return "ARP", socket.inet_ntoa(raw[at + 14 : at + 18]), "", True
    if kind == 0x0800 and len(raw) >= at + 20:
        number, src, dst = raw[at + 9], socket.inet_ntoa(raw[at + 12 : at + 16]), socket.inet_ntoa(raw[at + 16 : at + 20])
        first, at = not raw[at + 6] & 0x1F and not raw[at + 7], at + 4 * (raw[at] & 15)
    elif kind == 0x86DD and len(raw) >= at + 40:
        number, src, dst = raw[at + 6], socket.inet_ntop(socket.AF_INET6, raw[at + 8 : at + 24]), socket.inet_ntop(socket.AF_INET6, raw[at + 24 : at + 40])
        first, at = True, at + 40
    else:
        return ethertype_name(kind), "", "", False
    if number in (6, 17) and first and len(raw) >= at + 4:
        sport, dport = struct.unpack_from("!HH", raw, at)
        serves = sender_serves(sport, dport)
        port = min(sport, dport) if serves is None else sport if serves else dport
        return port_name(port, number == 6) or f"{ip_protocol_name(number)} {port}", src, dst, False
    return ip_protocol_name(number), src, dst, False


class _Reader:
    def __init__(self) -> None:
        self.vlans: dict[tuple[int, int], Vlan] = {}
        self.tagged = self.tagged_bytes = self.double = self.priority = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.own: dict[str, set[str]] = defaultdict(set)  # MAC -> the addresses it claims by ARP
        self.sends: dict[str, set[str]] = defaultdict(set)  # MAC -> addresses that its frames come from
        self.nested: dict[tuple[str, str, int, int], list] = {}  # (from, to, outer, inner) -> [frames, first time, sender, receiver]
        self.native = {_DEFAULT}
        self.trunks: dict[str, list] = {}  # port -> [status, frames, first time]
        self.switches: dict[str, str] = {}  # port -> the switch and port that CDP names

    def feed(self, pkt: object) -> None:
        raw, at = _frame(pkt)
        if at < 0 or len(raw) < at + 2:
            return
        if raw[at : at + 2] == _VN_TAG:
            at += 6
        if raw[at : at + 2] not in _TAGS:
            if raw[at + 2 : at + 8] == _CISCO:
                self._cisco(raw, at + 8, time_of(pkt))
            return
        ids: list[int] = []
        while raw[at : at + 2] in _TAGS and len(raw) >= at + 6:
            ids.append(int.from_bytes(raw[at + 2 : at + 4], "big") & 0xFFF)
            at += 4
            if raw[at : at + 2] == _VN_TAG:
                at += 6
        if not any(ids):
            self.priority += bool(ids)
            return
        ts, size = time_of(pkt), packet_length(pkt)
        outer, inner = ids[0], ids[1] if len(ids) > 1 else 0
        row = self.vlans.get((outer, inner))
        if row is None:
            row = self.vlans[(outer, inner)] = Vlan(outer, inner)
        sender = _mac(raw[6:12])
        what, src, dst, told = _inside(raw, at)
        self.tagged += 1
        self.tagged_bytes += size
        row.packets += 1
        row.bytes += size
        row.devices.add(sender)
        row.protocols[what] += 1
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)
        if src and is_unicast_host_ip(src):
            (self.own if told else self.sends)[sender].add(src)
        if len(ids) > 1:
            self.double += 1
            pair = self.nested.setdefault((sender, _mac(raw[:6]), outer, inner), [0, ts, src, dst])
            pair[0] += 1

    def _cisco(self, raw: bytes, at: int, ts: Optional[float]) -> None:
        kind, sender, body = raw[at : at + 2], _mac(raw[6:12]), raw[at + 2 :]
        if kind == _CDP:
            told = parse_cdp(body)
            if told.get("native_vlan"):
                self.native.add(int(told["native_vlan"]))  # type: ignore[call-overload]
            if told.get("device_id"):
                self.switches[sender] = " ".join(str(told[key]) for key in ("device_id", "port") if told.get(key))
        elif kind == _DTP:
            pos = 1
            while pos + 4 <= len(body):
                field_type, size = struct.unpack_from("!HH", body, pos)
                if field_type == 2 and size == 5 and pos + 5 <= len(body):
                    port = self.trunks.setdefault(sender, [0, 0, ts])
                    port[0] = body[pos + 4]
                    port[1] += 1
                if size < 4:
                    break
                pos += size

    def settle(self) -> None:
        """Give each VLAN its hosts: a device that sends for several addresses
        is a router, whose own address only ARP tells."""
        for row in self.vlans.values():
            for mac in row.devices:
                sends = self.sends[mac]
                routes = sum(":" not in address for address in sends) > 1 or sum(map(is_public_ip, sends)) > 1
                row.hosts |= self.own[mac] | (set() if routes else sends)


def _findings(read: _Reader) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    answered = {(receiver, sender) for sender, receiver, _outer, _inner in read.nested}
    for (sender, receiver, outer, inner), (frames, ts, src, dst) in read.nested.items():
        if outer in read.native and outer != inner and (sender, receiver) not in answered:
            out.append({
                "severity": "high", "summary": "VLAN hopping by a double tag", "src": src or sender, "dst": dst or receiver, "ts": ts,
                "details": f"{plural(frames, 'frame')} from {sender} tagged VLAN {outer} and VLAN {inner}: the switch takes off the first tag, the next one "
                f"passes them on into VLAN {inner}; nothing came back this way",
            })
    for port, (status, frames, ts) in read.trunks.items():
        way = {3: "desirable", 4: "auto"}.get(status & 7)
        name = read.switches.get(port, "")
        if read.sends.get(port) or read.own.get(port):
            inside = [row.label for row in read.vlans.values() if port in row.devices]
            out.append({
                "severity": "high", "summary": "Host asks the switch for a trunk (DTP)", "src": port, "ts": ts,
                "details": f"{plural(frames, 'request')} from a host, not a switch" + (f"; it has sent into VLAN {some(inside)}" if inside else ""),
            })
        elif way:
            out.append({
                "severity": "warning", "summary": "Switch port opens a trunk on request", "src": port, "ts": ts,
                "details": f"{name + ', ' if name else ''}DTP mode dynamic {way}: a device plugged in there can reach every VLAN"
                + ("; it is a trunk now" if status & 0x80 else ""),
            })
    default = read.vlans.get((_DEFAULT, 0))
    if default is not None and default.hosts:
        out.append({
            "severity": "low", "summary": "Hosts in the default VLAN",
            "details": f"VLAN 1 holds {plural(len(default.hosts), 'host')}: {some(sorted(default.hosts))}. Every switch port starts in it, and "
            "switches are managed through it",
        })
    return out


@memoize_analysis
def analyze_vlans(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> VlanSummary:
    read, total_packets, errors = _Reader(), 0, []
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total_packets += 1
            read.feed(pkt)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    read.settle()
    return VlanSummary(
        path=path, total_packets=total_packets, total_tagged_packets=read.tagged, total_tagged_bytes=read.tagged_bytes,
        double_tagged_packets=read.double, priority_packets=read.priority, vlan_stats=sorted(read.vlans.values(), key=lambda row: (-row.packets, row.label)),
        detections=_findings(read), errors=errors, first_seen=read.first, last_seen=read.last,
    )


def in_several(vlans: Iterable[Vlan]) -> list[tuple[str, list[str]]]:
    """Devices that sent into more than one VLAN, with these VLANs: routers,
    firewalls, and hosts on a trunk."""
    seen: dict[str, list[str]] = defaultdict(list)
    for row in vlans:
        for mac in row.devices:
            seen[mac].append(row.label)
    return sorted(((mac, labels) for mac, labels in seen.items() if len(labels) > 1), key=lambda item: (-len(item[1]), item[0]))
