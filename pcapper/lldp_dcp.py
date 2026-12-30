"""Who announces itself at layer 2: the equipment that tells its neighbours
by LLDP (IEEE 802.1AB), Cisco's CDP or PROFINET's DCP its name, the port, the
model and software, its address and VLAN. What is asked and set by DCP is told
by :mod:`.profinet`."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, Optional

from . import profinet_wire
from .lite import LitePacket
from .pcap_cache import PassStats, PcapMeta, iter_packets
from .tunnels import innermost_frame
from .utils import memoize_analysis, plural, text_of, time_of

LLDP, CDP, DCP = "LLDP", "CDP", "DCP"
# CDP: 802.3 to this multicast address, then LLC (AA AA 03) and SNAP (Cisco,
# protocol 0x2000).
CDP_MAC = bytes.fromhex("01000ccccccc")
CDP_SNAP = bytes.fromhex("aaaa0300000c2000")
_TAGS = {b"\x81\x00", b"\x88\xa8"}
_CDP_TYPE = b"\x20\x00"  # as Cisco's HDLC and SNAP number it
_KINDS = {b"\x88\xcc": LLDP, b"\x88\x92": DCP}
CDP_CAPABILITIES = (
    (0x01, "router"), (0x02, "bridge"), (0x04, "source-route bridge"), (0x08, "switch"),
    (0x10, "host"), (0x20, "IGMP"), (0x40, "repeater"), (0x80, "phone"), (0x100, "remotely managed"),
)
_LLDP_CAPABILITIES = (
    (0x01, "other"), (0x02, "repeater"), (0x04, "bridge"), (0x08, "access point"), (0x10, "router"), (0x20, "phone"),
    (0x40, "cable modem"), (0x80, "station"),
)
_FLOOD, _FLOOD_SECONDS = 25, 1.0  # new names in that time: a network has a handful, each heard once a minute
_MOST = 5_000


class Announcement(NamedTuple):
    """What one frame says about the device that sent it."""

    protocol: str
    name: str = ""
    port: str = ""
    system: str = ""  # the model, or how it describes itself
    software: str = ""
    serial: str = ""
    addresses: tuple[str, ...] = ()
    vlan: Optional[int] = None  # that the port leaves untagged
    roles: tuple[str, ...] = ()


@dataclass
class Neighbour:
    """A device on one of its ports, as it announces itself."""

    protocol: str
    name: str
    port: str
    mac: str
    system: str = ""
    software: str = ""
    serial: str = ""
    addresses: list[str] = field(default_factory=list)
    vlan: Optional[int] = None
    roles: list[str] = field(default_factory=list)
    frames: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class LldpDcpSummary:
    path: Path
    total_packets: int = 0
    lldp_packets: int = 0
    cdp_packets: int = 0
    dcp_packets: int = 0  # the announcements among them
    neighbours: list[Neighbour] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def _words(value: bytes) -> str:
    """A text on one line ("" for bytes that are none)."""
    text = " ".join(text_of(value).strip("\0 ").split())
    return text if text.isprintable() else ""


def _mac(data: bytes) -> str:
    return data[:6].hex(":")


# ---- LLDP ----


def _identifier(value: bytes, *, port: bool) -> str:
    """The name in a chassis or port ID, "" where it is only an address."""
    addresses = (3, 4) if port else (4, 5)
    return "" if not value or value[0] in addresses else _words(value[1:])


def _management_address(value: bytes) -> str:
    size, family = value[0] if value else 0, value[1:2]
    raw = value[2 : 1 + size]
    if (family, len(raw)) in ((b"\x01", 4), (b"\x02", 16)) and any(raw):
        return str(ipaddress.ip_address(raw))
    return ""


def parse_lldp(data: bytes) -> Announcement:
    """An LLDPDU: TLVs of a type (7 bits), a length (9 bits) and a value."""
    said: dict[int, str] = {}
    media: dict[int, str] = {}
    addresses: list[str] = []
    vlan, roles, at = None, (), 0
    while at + 2 <= len(data):
        kind, size = data[at] >> 1, (data[at] & 1) << 8 | data[at + 1]
        value = data[at + 2 : at + 2 + size]
        at += 2 + size
        if not kind:
            break
        if kind in (1, 2):
            said[kind] = _identifier(value, port=kind == 2)
        elif kind in (4, 5, 6):  # description of the port, name and description of the system
            said[kind] = _words(value)
        elif kind == 7 and len(value) >= 4:
            bits = int.from_bytes(value[2:4], "big")  # those that are switched on
            roles = tuple(name for bit, name in _LLDP_CAPABILITIES if bits & bit)
        elif kind == 8:
            addresses.append(_management_address(value))
        elif kind == 127 and value[:4] == b"\x00\x80\xc2\x01" and len(value) >= 6:
            vlan = int.from_bytes(value[4:6], "big") or None
        elif kind == 127 and value[:3] == b"\x00\x12\xbb" and len(value) > 4:
            media[value[3]] = _words(value[4:])
    model = " ".join(filter(None, (media.get(9), media.get(10))))
    chassis = said.get(1, "")
    return Announcement(
        LLDP, said.get(5) or (chassis if len(chassis) > 2 else ""), said.get(2) or said.get(4, ""),
        " · ".join(filter(None, (said.get(6), model if model not in said.get(6, "") else ""))), media.get(7) or media.get(6, ""), media.get(8, ""),
        tuple(dict.fromkeys(filter(None, addresses))), vlan, roles)


# ---- CDP ----


def _cdp_addresses(value: bytes) -> list[str]:
    """The addresses of a CDP Addresses or Management Addresses TLV: a count,
    then per address protocol type, length, protocol, address length, address
    (NLPID 0xCC is IPv4; 802.2 with 0x86DD is IPv6)."""
    if len(value) < 4:
        return []
    out: list[str] = []
    pos = 4
    for _ in range(min(int.from_bytes(value[:4], "big"), 16)):
        if pos + 2 > len(value):
            break
        ptype, plen = value[pos], value[pos + 1]
        proto = value[pos + 2 : pos + 2 + plen]
        pos += 2 + plen
        if pos + 2 > len(value):
            break
        alen = int.from_bytes(value[pos : pos + 2], "big")
        addr = value[pos + 2 : pos + 2 + alen]
        pos += 2 + alen
        if ptype == 1 and proto == b"\xcc" and len(addr) == 4 or ptype == 2 and proto.endswith(b"\x86\xdd") and len(addr) == 16:
            out.append(str(ipaddress.ip_address(addr)))
    return out


def parse_cdp(data: bytes) -> dict[str, object]:
    """A CDP PDU: version, TTL, checksum, then type/length/value TLVs (the
    length counts the 4-byte TLV header)."""
    if len(data) < 4:
        return {}
    out: dict[str, object] = {"version": data[0], "ttl": data[1]}
    pos = 4
    while pos + 4 <= len(data):
        kind = int.from_bytes(data[pos : pos + 2], "big")
        size = int.from_bytes(data[pos + 2 : pos + 4], "big")
        if size < 4:
            break
        value = data[pos + 4 : pos + size]
        pos += size
        if kind == 0x0001:
            out["device_id"] = _words(value)
        elif kind in (0x0002, 0x0016):
            addresses = list(out.get("addresses") or [])  # type: ignore[call-overload]
            out["addresses"] = list(dict.fromkeys(addresses + _cdp_addresses(value)))
        elif kind == 0x0003:
            out["port"] = _words(value)
        elif kind == 0x0004 and len(value) >= 4:
            bits = int.from_bytes(value[:4], "big")
            out["capabilities"] = [name for bit, name in CDP_CAPABILITIES if bits & bit]
        elif kind == 0x0005:
            lines = [_words(line) for line in value.splitlines()]
            out["software"] = next((line for line in lines if "version" in line.lower()), next(filter(None, lines), ""))
        elif kind == 0x0006:
            out["platform"] = _words(value)
        elif kind == 0x0009:
            out["vtp_domain"] = _words(value)
        elif kind == 0x000A and len(value) >= 2:
            out["native_vlan"] = int.from_bytes(value[:2], "big")
    return out


def _cdp(data: bytes) -> Announcement:
    told: dict = parse_cdp(data)
    return Announcement(
        CDP, told.get("device_id", ""), told.get("port", ""), told.get("platform", ""), told.get("software", ""), "",
        tuple(address for address in told.get("addresses", ()) if address != "0.0.0.0"), told.get("native_vlan") or None,
        tuple(told.get("capabilities", ())))


# ---- PROFINET DCP ----


def _dcp(frame: bytes) -> Optional[Announcement]:
    """The answer to a search for devices, or a device's Hello."""
    said = profinet_wire.read_dcp(frame)
    if said is None or not (said.service == profinet_wire.HELLO or said.service == profinet_wire.IDENTIFY and said.answer):
        return None
    found = {block.option: block.value for block in said.blocks}
    network = found.get(profinet_wire.IP) or found.get(profinet_wire.IP_SUITE) or b""
    role = found.get(profinet_wire.ROLE, b"")
    return Announcement(
        DCP, _words(found.get(profinet_wire.NAME, b"")), "", _words(found.get(profinet_wire.TYPE, b"")),
        addresses=(str(ipaddress.IPv4Address(network[:4])),) if len(network) >= 4 and any(network[:4]) else (),
        roles=tuple(name for bit, name in enumerate(profinet_wire.ROLES) if role and role[0] >> bit & 1))


# ---- the frames ----


def _behind_tags(frame: bytes) -> int:
    """Where the EtherType (or the length) stands."""
    at = 12
    while frame[at : at + 2] in _TAGS:
        at += 4
    return at


def announcement(frame: bytes) -> Optional[Announcement]:
    """What an Ethernet frame announces, None for any other frame."""
    at = _behind_tags(frame)
    kind = _KINDS.get(frame[at : at + 2])
    if kind == LLDP:
        return parse_lldp(frame[at + 2 :])
    if kind == DCP:
        return _dcp(frame[at + 2 :])
    if frame[at + 2 : at + 10] == CDP_SNAP:
        length = int.from_bytes(frame[at : at + 2], "big")  # of what follows it
        if length <= 1500:
            return _cdp(frame[at + 10 : at + 2 + length] if length >= 12 else frame[at + 10 :])
    return None


def _over_a_line(data: bytes, linktype: int) -> Optional[Announcement]:
    """CDP on a serial line: its message behind a type, no address in front."""
    if linktype == 113 and data[14:16] == _CDP_TYPE:
        return _cdp(data[16:])
    at = 2 if data[:2] == b"\xff\x03" else 0
    return _cdp(data[at + 2 :]) if linktype in (9, 50) and data[at : at + 2] == b"\x02\x07" else None


def _may_announce(record: LitePacket) -> bool:
    data = record.original
    if record.linktype in (9, 50, 113) and (b"\x02\x07" in data[:4] or data[14:16] == _CDP_TYPE):
        return True
    return record.linktype == 1 and (data[12:14] in _KINDS or data[12:14] in _TAGS or data[:6] == CDP_MAC) or record.frame_inside() is not None


def _flood(names: dict[str, tuple[float, str]]) -> Optional[dict[str, object]]:
    """Made-up neighbours: new names faster than devices announce themselves."""
    times = sorted(ts for ts, _mac in names.values())
    if not any(late - early <= _FLOOD_SECONDS for early, late in zip(times, times[_FLOOD - 1 :])):
        return None
    senders = Counter(sender for _ts, sender in names.values())
    worst, _count = senders.most_common(1)[0]
    return {
        "severity": "warning", "summary": "CDP neighbour-table flood", "attack": "T1499 Endpoint Denial of Service", "ts": times[0],
        "src": worst if len(senders) == 1 else "",
        "details": f"{len(names):,} device names from {plural(len(senders), 'sender')} within {times[-1] - times[0]:,.1f} s: "
                   "they fill the neighbour table of a switch",
    }


@memoize_analysis
def analyze_lldp_dcp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> LldpDcpSummary:
    summary = LldpDcpSummary(path)
    rows: dict[tuple[str, str, str, str], Neighbour] = {}
    names: dict[str, tuple[float, str]] = {}  # of CDP: when first, and from where
    counts: Counter[str] = Counter()
    left_out = 0
    stats = PassStats()
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True, prefilter=_may_announce, stats=stats):
        summary.total_packets += 1
        frame, linktype = innermost_frame(pkt)
        said = announcement(frame) if linktype == 1 else _over_a_line(frame, linktype)
        if said is None:
            continue
        ts = time_of(pkt)
        counts[said.protocol] += 1
        key = (said.protocol, said.name, said.port, _mac(frame[6:12]) if linktype == 1 else "")
        row = rows.get(key)
        if row is None:
            if len(rows) >= _MOST:
                left_out += 1
                continue
            row = rows[key] = Neighbour(*key, first_seen=ts)
            if said.protocol == CDP and said.name and ts is not None:
                names.setdefault(said.name, (ts, key[3]))
        row.system, row.software, row.serial = said.system or row.system, said.software or row.software, said.serial or row.serial
        row.addresses += [address for address in said.addresses if address not in row.addresses]
        row.vlan, row.roles = said.vlan or row.vlan, list(said.roles) or row.roles
        row.frames += 1
        if ts is not None:
            row.first_seen, row.last_seen = min(ts, row.first_seen or ts), max(ts, row.last_seen or ts)
    if stats.active:
        summary.total_packets = stats.packets
    summary.lldp_packets, summary.cdp_packets, summary.dcp_packets = counts[LLDP], counts[CDP], counts[DCP]
    summary.neighbours = sorted(rows.values(), key=lambda row: (row.name == "", row.name.lower(), row.protocol, row.port, row.mac))
    times = [ts for row in rows.values() for ts in (row.first_seen, row.last_seen) if ts is not None]
    if times:
        summary.first_seen, summary.last_seen = min(times), max(times)
        summary.duration_seconds = summary.last_seen - summary.first_seen
    if left_out:
        summary.errors.append(f"More than {_MOST:,} neighbours: {plural(left_out, 'frame')} of others left out.")
    flood = _flood(names)
    if flood:
        summary.detections.append(flood)
    return summary
