from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .device_detection import device_fingerprints_from_text
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PassStats, PcapMeta, iter_packets
from .utils import memoize_analysis, safe_float

try:
    from scapy.layers.l2 import Ether  # type: ignore
except Exception:  # pragma: no cover
    Ether = None  # type: ignore


LLDP_ETHERTYPE = 0x88CC
PROFINET_ETHERTYPE = 0x8892
# CDP: 802.3 to this multicast MAC, then LLC (AA AA 03) and SNAP (Cisco OUI,
# PID 0x2000).
CDP_MAC = bytes.fromhex("01000ccccccc")
CDP_SNAP = bytes.fromhex("aaaa0300000c2000")
CDP_CAPABILITIES = (
    (0x01, "router"), (0x02, "bridge"), (0x04, "source-route bridge"), (0x08, "switch"),
    (0x10, "host"), (0x20, "IGMP"), (0x40, "repeater"), (0x80, "phone"), (0x100, "remotely managed"),
)

DCP_SERVICE_IDS = {
    0x03: "Identify",
    0x04: "Set",
    0x05: "Get",
    0x06: "Hello",
    0x07: "Get-Enum",
    0x08: "Reset",
}

DCP_SERVICE_TYPES = {
    0x00: "Request",
    0x01: "Response",
}

DCP_OPTIONS = {
    0x01: "IP",
    0x02: "Device",
    0x03: "DHCP",
    0x04: "Control",
}

DCP_SUBOPTIONS = {
    (0x01, 0x02): "IP Parameters",
    (0x02, 0x01): "Device Vendor",
    (0x02, 0x02): "Device Name",
    (0x02, 0x03): "Device ID",
    (0x04, 0x02): "Reset",
}


@dataclass(frozen=True)
class LldpDcpSummary:
    path: Path
    total_packets: int
    lldp_packets: int
    dcp_packets: int
    system_names: Counter[str]
    chassis_ids: Counter[str]
    port_ids: Counter[str]
    dcp_frame_ids: Counter[str]
    dcp_services: Counter[str]
    dcp_device_names: Counter[str]
    dcp_ips: Counter[str]
    artifacts: list["LldpDcpArtifact"]
    detections: list[dict[str, object]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    cdp_packets: int = 0
    # One record per CDP neighbour (device ID, port, sending MAC): platform,
    # software, addresses, native VLAN, VTP domain, capabilities, frames, window.
    cdp_devices: list[dict[str, object]] = field(default_factory=list)


@dataclass(frozen=True)
class LldpDcpArtifact:
    kind: str
    detail: str
    src: str
    dst: str


def _parse_lldp_tlvs(
    payload: bytes,
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    chassis = None
    port = None
    sysname = None
    idx = 0
    while idx + 2 <= len(payload):
        tlv_header = int.from_bytes(payload[idx : idx + 2], "big")
        tlv_type = (tlv_header >> 9) & 0x7F
        tlv_len = tlv_header & 0x1FF
        idx += 2
        if tlv_len == 0:
            if tlv_type == 0:
                break
            continue
        value = payload[idx : idx + tlv_len]
        idx += tlv_len
        if tlv_type == 1 and value:
            chassis = value[1:].decode("utf-8", errors="ignore")
        elif tlv_type == 2 and value:
            port = value[1:].decode("utf-8", errors="ignore")
        elif tlv_type == 5:
            sysname = value.decode("utf-8", errors="ignore")
    return chassis, port, sysname


def _decode_dcp_blocks(payload: bytes, offset: int) -> list[tuple[int, int, bytes]]:
    blocks: list[tuple[int, int, bytes]] = []
    ptr = offset
    while ptr + 4 <= len(payload):
        option = payload[ptr]
        suboption = payload[ptr + 1]
        block_len = int.from_bytes(payload[ptr + 2 : ptr + 4], "big")
        ptr += 4
        if block_len <= 0 or ptr + block_len > len(payload):
            break
        block = payload[ptr : ptr + block_len]
        ptr += block_len
        blocks.append((option, suboption, block))
    return blocks


def _parse_dcp(payload: bytes) -> tuple[list[str], list[str], list[str]]:
    services: list[str] = []
    names: list[str] = []
    ips: list[str] = []
    if len(payload) < 12:
        return services, names, ips
    service_id = payload[2]
    service_type = payload[3]
    service_name = DCP_SERVICE_IDS.get(service_id, f"Service 0x{service_id:02x}")
    type_name = DCP_SERVICE_TYPES.get(service_type, f"Type 0x{service_type:02x}")
    services.append(f"{service_name} {type_name}")

    data_len = int.from_bytes(payload[10:12], "big")
    block_start = 12
    if data_len and block_start + data_len <= len(payload):
        blocks = _decode_dcp_blocks(payload, block_start)
    else:
        blocks = _decode_dcp_blocks(payload, block_start)

    for option, suboption, block in blocks:
        data = block[2:] if len(block) >= 2 else block
        if (option, suboption) == (0x02, 0x02) and data:
            name = data.decode("utf-8", errors="ignore").strip("\x00").strip()
            if name:
                names.append(name)
        if (option, suboption) == (0x01, 0x02) and len(data) >= 12:
            ip = ".".join(str(b) for b in data[0:4])
            mask = ".".join(str(b) for b in data[4:8])
            gw = ".".join(str(b) for b in data[8:12])
            ips.append(f"{ip} mask {mask} gw {gw}")
    return services, names, ips


def _cdp_payload(frame: bytes) -> Optional[bytes]:
    """The CDP PDU of an 802.3 frame, or None."""
    if len(frame) < 26 or frame[0:6] != CDP_MAC or frame[14:22] != CDP_SNAP:
        return None
    length = int.from_bytes(frame[12:14], "big")  # 802.3: LLC + SNAP + CDP
    if length > 1500:
        return None
    return frame[22 : 14 + length] if length >= 12 else frame[22:]


def _cdp_text(value: bytes) -> str:
    return value.decode("utf-8", errors="replace").strip("\x00").strip()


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
        if ptype == 1 and proto == b"\xcc" and len(addr) == 4:
            out.append(str(ipaddress.IPv4Address(addr)))
        elif ptype == 2 and proto.endswith(b"\x86\xdd") and len(addr) == 16:
            out.append(str(ipaddress.IPv6Address(addr)))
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
            out["device_id"] = _cdp_text(value)
        elif kind in (0x0002, 0x0016):
            addresses = list(out.get("addresses") or [])  # type: ignore[call-overload]
            out["addresses"] = list(dict.fromkeys(addresses + _cdp_addresses(value)))
        elif kind == 0x0003:
            out["port"] = _cdp_text(value)
        elif kind == 0x0004 and len(value) >= 4:
            bits = int.from_bytes(value[:4], "big")
            out["capabilities"] = [name for bit, name in CDP_CAPABILITIES if bits & bit]
        elif kind == 0x0005:
            out["software"] = _cdp_text(value)
        elif kind == 0x0006:
            out["platform"] = _cdp_text(value)
        elif kind == 0x0009:
            out["vtp_domain"] = _cdp_text(value)
        elif kind == 0x000A and len(value) >= 2:
            out["native_vlan"] = int.from_bytes(value[:2], "big")
    return out


_LLDP_DCP_TYPES = frozenset((LLDP_ETHERTYPE, PROFINET_ETHERTYPE))


def _lldp_dcp_prefilter(record: LitePacket) -> bool:
    """Only frames whose first Ethernet header names LLDP or PROFINET can
    count; the rest count toward the capture totals alone."""
    first = record.lite_first_ether()
    if first is UNSUPPORTED:
        return True
    return first is not None and first[0] in _LLDP_DCP_TYPES


@memoize_analysis
def analyze_lldp_dcp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> LldpDcpSummary:
    if Ether is None:
        return LldpDcpSummary(
            path,
            0,
            0,
            0,
            Counter(),
            Counter(),
            Counter(),
            Counter(),
            Counter(),
            Counter(),
            Counter(),
            [],
            [],
            ["Scapy Ether unavailable"],
            None,
            None,
            None,
        )

    total_packets = 0
    lldp_packets = 0
    dcp_packets = 0
    system_names: Counter[str] = Counter()
    chassis_ids: Counter[str] = Counter()
    port_ids: Counter[str] = Counter()
    dcp_frame_ids: Counter[str] = Counter()
    dcp_services: Counter[str] = Counter()
    dcp_device_names: Counter[str] = Counter()
    dcp_ips: Counter[str] = Counter()
    artifacts: list[LldpDcpArtifact] = []
    seen_device_artifacts: set[str] = set()
    detections: list[dict[str, object]] = []
    errors: list[str] = []
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    cdp_packets = 0
    cdp_devices: dict[tuple[str, str, str], dict[str, object]] = {}

    # Read from disk, only LLDP/PROFINET frames are handed over (the totals
    # come from the pass), as lite records parsed from their bytes.
    stats = PassStats()
    for pkt in iter_packets(
        path,
        packets=packets,
        meta=meta,
        show_status=show_status,
        lite=True,
        prefilter=_lldp_dcp_prefilter,
        stats=stats,
    ):
        total_packets += 1
        ts = safe_float(getattr(pkt, "time", None))

        # CDP is 802.3 with LLC/SNAP: read from the frame's own bytes (scapy
        # would make it Dot3, which the Ethernet path below never sees).
        raw = getattr(pkt, "original", None)
        cdp = _cdp_payload(bytes(raw)) if isinstance(raw, (bytes, bytearray)) else None
        if cdp is not None:
            cdp_packets += 1
            if ts is not None:
                first_seen = ts if first_seen is None or ts < first_seen else first_seen
                last_seen = ts if last_seen is None or ts > last_seen else last_seen
            info = parse_cdp(cdp)
            src_mac = ":".join(f"{b:02x}" for b in bytes(raw)[6:12])
            key = (str(info.get("device_id") or ""), str(info.get("port") or ""), src_mac)
            record = cdp_devices.get(key)
            if record is None and len(cdp_devices) < 2000:
                record = cdp_devices[key] = {
                    "device_id": key[0], "port": key[1], "src_mac": src_mac, "frames": 0,
                    "first": ts, "last": ts,
                    **{k: v for k, v in info.items() if k not in ("device_id", "port", "version", "ttl")},
                }
                for text, source in ((info.get("platform"), "CDP platform"), (info.get("device_id"), "CDP device ID")):
                    for detail in device_fingerprints_from_text(str(text or ""), source=source):
                        dkey = f"device:{detail}"
                        if dkey not in seen_device_artifacts:
                            seen_device_artifacts.add(dkey)
                            artifacts.append(LldpDcpArtifact(kind="device", detail=detail, src=src_mac,
                                                             dst="01:00:0c:cc:cc:cc"))
            if record is not None:
                record["frames"] = int(record["frames"]) + 1  # type: ignore[call-overload]
                if ts is not None:
                    record["last"] = ts
            continue

        first = pkt.lite_first_ether() if type(pkt) is LitePacket else UNSUPPORTED
        if first is None:
            continue  # no Ethernet layer anywhere
        if first is not UNSUPPORTED and (first[0] not in _LLDP_DCP_TYPES or first[3] >= 0):  # type: ignore[index]
            eth_type, eth_src, eth_dst, offset = first  # type: ignore[misc]
            if eth_type not in _LLDP_DCP_TYPES:
                continue
            # Left as Raw by scapy: bytes(eth.payload) is the rest of the frame.
            payload = pkt.original[offset:]
        else:
            if type(pkt) is LitePacket:
                pkt = pkt.materialize()
            if not pkt.haslayer(Ether):  # type: ignore[truthy-bool]
                continue
            eth = pkt[Ether]  # type: ignore[index]
            eth_type = int(getattr(eth, "type", 0) or 0)
            try:
                payload = bytes(eth.payload)
            except Exception:
                payload = b""
            eth_src, eth_dst = eth.src, eth.dst

        if eth_type == LLDP_ETHERTYPE:
            lldp_packets += 1
            # The report window spans this protocol's traffic, not every packet.
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts
            chassis, port, sysname = _parse_lldp_tlvs(payload)
            if chassis:
                chassis_ids[chassis] += 1
            if port:
                port_ids[port] += 1
            if sysname:
                system_names[sysname] += 1
                for detail in device_fingerprints_from_text(
                    sysname, source="LLDP system name"
                ):
                    key = f"device:{detail}"
                    if key in seen_device_artifacts:
                        continue
                    seen_device_artifacts.add(key)
                    artifacts.append(
                        LldpDcpArtifact(
                            kind="device", detail=detail, src=eth_src, dst=eth_dst
                        )
                    )

        if eth_type == PROFINET_ETHERTYPE and len(payload) >= 2:
            dcp_packets += 1
            # The report window spans this protocol's traffic, not every packet.
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts
            frame_id = int.from_bytes(payload[0:2], "big")
            dcp_frame_ids[f"0x{frame_id:04x}"] += 1
            if 0xFE00 <= frame_id <= 0xFEFF:
                services, names, ips = _parse_dcp(payload)
                for svc in services:
                    dcp_services[svc] += 1
                for name in names:
                    dcp_device_names[name] += 1
                    for detail in device_fingerprints_from_text(
                        name, source="DCP device name"
                    ):
                        key = f"device:{detail}"
                        if key in seen_device_artifacts:
                            continue
                        seen_device_artifacts.add(key)
                        artifacts.append(
                            LldpDcpArtifact(
                                kind="device",
                                detail=detail,
                                src=eth_src,
                                dst=eth_dst,
                            )
                        )
                for ip in ips:
                    dcp_ips[ip] += 1
    if stats.active:
        total_packets = stats.packets

    if lldp_packets:
        detections.append(
            {
                "severity": "info",
                "summary": "LLDP asset discovery traffic observed",
                "details": f"{lldp_packets} LLDP frames detected.",
            }
        )
    if dcp_packets:
        detections.append(
            {
                "severity": "info",
                "summary": "PROFINET DCP discovery traffic observed",
                "details": f"{dcp_packets} PROFINET DCP frames detected.",
            }
        )
    if len(system_names) >= 25 or len(chassis_ids) >= 25:
        detections.append(
            {
                "severity": "warning",
                "summary": "LLDP Reconnaissance Pattern",
                "details": f"Large LLDP inventory footprint (systems={len(system_names)} chassis={len(chassis_ids)}).",
            }
        )
    if cdp_packets:
        detections.append(
            {
                "severity": "info",
                "summary": "CDP neighbour announcements observed",
                "details": f"{cdp_packets} CDP frames from {len(cdp_devices)} neighbour(s).",
            }
        )
    # A CDP table flood (Yersinia's attack) announces thousands of device IDs
    # to exhaust a switch's neighbour table; a network has a handful.
    cdp_ids = {key[0] for key in cdp_devices}
    if len(cdp_ids) >= 25:
        macs = Counter(key[2] for key in cdp_devices)
        detections.append(
            {
                "severity": "warning",
                "summary": "CDP neighbour-table flood",
                "details": (f"{len(cdp_ids)} distinct CDP device IDs (most from {macs.most_common(1)[0][0]}): "
                            "a flood that fills a switch's neighbour table (Yersinia), or a spoofer."),
            }
        )
    if dcp_packets >= 500 or len(dcp_frame_ids) >= 20:
        detections.append(
            {
                "severity": "warning",
                "summary": "DCP Activity Spike",
                "details": f"High DCP activity (frames={dcp_packets} unique_frame_ids={len(dcp_frame_ids)}).",
            }
        )

    duration = (
        (last_seen - first_seen)
        if first_seen is not None and last_seen is not None
        else None
    )
    return LldpDcpSummary(
        path=path,
        total_packets=total_packets,
        lldp_packets=lldp_packets,
        dcp_packets=dcp_packets,
        system_names=system_names,
        chassis_ids=chassis_ids,
        port_ids=port_ids,
        dcp_frame_ids=dcp_frame_ids,
        dcp_services=dcp_services,
        dcp_device_names=dcp_device_names,
        dcp_ips=dcp_ips,
        artifacts=artifacts,
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration,
        cdp_packets=cdp_packets,
        cdp_devices=sorted(cdp_devices.values(), key=lambda r: (-int(r["frames"]), str(r["device_id"]))),  # type: ignore[call-overload]
    )
