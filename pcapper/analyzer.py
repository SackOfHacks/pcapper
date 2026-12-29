"""The capture as a whole, for the report without any flag: how many packets
and when, on which interfaces, how many of them cut short, the file's hashes.
Its protocols and its bytes are those of --protocols."""

from __future__ import annotations

from collections import Counter, defaultdict
from numbers import Real
from pathlib import Path
from typing import Optional

from .capture_parts import capture_size
from .lite import frame_bytes
from .models import InterfaceStat, PcapSummary
from .pcap_cache import PcapMeta, capture_hashes, iter_packets, load_capture_meta
from .pcapmeta import Ending
from .protocols import analyze_protocols
from .utils import call_with_packet_view, detect_file_type, memoize_analysis, packet_length, packet_wirelen, safe_float

_TAGS = frozenset({0x8100, 0x88A8, 0x9100})
_LINUX_COOKED_V2 = 276


def _vlan_of(data: bytes) -> int:
    """The number in an Ethernet frame's first 802.1Q tag, 0 without one."""
    at = 12
    while (kind := int.from_bytes(data[at : at + 2], "big")) in _TAGS:
        if kind == 0x8100:
            return int.from_bytes(data[at + 2 : at + 4], "big") & 0x0FFF
        at += 4
    return 0


def _interface_of(pkt: object, data: bytes, linktype: int) -> str:
    """The interface that a pcapng names, or the number of the one that
    Linux writes into a capture of all of them."""
    name = getattr(pkt, "sniffed_on", None)
    if name:
        return str(name)
    return f"interface {int.from_bytes(data[4:8], 'big')}" if linktype == _LINUX_COOKED_V2 and len(data) >= 8 else "unknown"


def _normalize_iface_name(value: object) -> str:
    return str(value) if value is not None else "unknown"


def _as_text(value: object | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def _iface_get(iface: object, *keys: str) -> object | None:
    for key in keys:
        if isinstance(iface, dict) and key in iface:
            return iface.get(key)
        if hasattr(iface, key):
            return getattr(iface, key)
    return None


def _as_int(value: object | None) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except Exception:
        return None


def _capture_meta(path: Path) -> PcapMeta | None:
    try:
        return load_capture_meta(path)
    except Exception:
        return None


@memoize_analysis
def analyze_pcap(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> PcapSummary:
    capture_meta = meta if meta is not None or packets is None else _capture_meta(path)
    # Read from disk, the capture's metadata is taken after the loop: a
    # pcapng's interfaces and section options come from the loop's own read
    # of the file then, not a walk of the whole file before it.
    file_type = capture_meta.file_type if capture_meta else detect_file_type(path)
    size_bytes = capture_meta.size_bytes if capture_meta else capture_size(path)
    packet_count = truncated_packets = 0
    start_ts: Optional[float] = None
    end_ts: Optional[float] = None
    iface_counts: dict[str, int] = defaultdict(int)
    iface_vlans: dict[str, set[int]] = defaultdict(set)
    ending = Ending()
    for pkt in iter_packets(path, packets=packets, meta=capture_meta, show_status=show_status, lite=True):
        packet_count += 1
        ending.add(packet_length(pkt))
        truncated_packets += packet_wirelen(pkt) > packet_length(pkt)
        ts = safe_float(getattr(pkt, "time", None))
        if ts is not None:
            start_ts = ts if start_ts is None or ts < start_ts else start_ts
            end_ts = ts if end_ts is None or ts > end_ts else end_ts
        data, linktype = frame_bytes(pkt)
        interface = _interface_of(pkt, data, linktype)
        iface_counts[interface] += 1
        vlan = _vlan_of(data) if linktype == 1 else 0
        if vlan:
            iface_vlans[interface].add(vlan)

    protocols = call_with_packet_view(analyze_protocols, path, packets=packets, meta=meta, show_status=False)
    if capture_meta is None:
        capture_meta = _capture_meta(path)

    interface_stats: list[InterfaceStat] = []

    def _collect_iface_counts(keys: list[object]) -> tuple[Optional[int], list[int]]:
        total: Optional[int] = None
        vlan_ids: set[int] = set()
        for key in keys:
            if total is None and key in iface_counts:
                total = iface_counts.get(key, 0)
            vlan_ids.update(iface_vlans.get(key, set()))
        return total, sorted(vlan_ids)

    interfaces = (
        capture_meta.interfaces if capture_meta else None
    )
    if interfaces and len(interfaces) > 0:
        all_vlan_ids: set[int] = set()
        for vlan_set in iface_vlans.values():
            all_vlan_ids.update(vlan_set)
        for idx, iface in enumerate(interfaces):
            name = _iface_get(iface, "name", "if_name")
            description = _iface_get(iface, "description", "if_description")
            if not name and description:
                name = description
            if not name:
                name = f"if{idx}"
            linktype = _iface_get(iface, "linktype", "if_linktype")
            snaplen = _iface_get(iface, "snaplen", "if_snaplen")
            speed = _iface_get(iface, "speed", "if_speed")
            mac = _iface_get(iface, "mac", "if_macaddr", "if_mac")
            os = _iface_get(iface, "os", "if_os")
            dropcount = _iface_get(
                iface, "dropcount", "if_dropcount", "if_drops", "if_drop"
            )
            capture_filter = _iface_get(iface, "filter", "if_filter")

            iface_id = _iface_get(iface, "id", "if_id", "ifid", "if_index", "ifindex")
            iface_keys = [str(name), str(idx), *([str(iface_id)] if iface_id is not None else [])]
            iface_count, vlan_ids = _collect_iface_counts(iface_keys)
            if len(interfaces) == 1:
                if iface_count is None:
                    iface_count = packet_count if packet_count else None
                if not vlan_ids and all_vlan_ids:
                    vlan_ids = sorted(all_vlan_ids)
            speed_bps: Optional[int] = None
            if isinstance(speed, Real):
                try:
                    speed_bps = int(speed)
                except Exception:
                    speed_bps = None
            elif speed is not None:
                try:
                    speed_bps = int(float(speed))
                except Exception:
                    speed_bps = None

            interface_stats.append(
                InterfaceStat(
                    name=_normalize_iface_name(name),
                    linktype=_as_text(linktype)
                    or _as_text(capture_meta.linktype if capture_meta else None),
                    snaplen=snaplen
                    if snaplen is not None
                    else (capture_meta.snaplen if capture_meta else None),
                    packet_count=iface_count,
                    dropped_packets=_as_int(dropcount),
                    capture_filter=_as_text(capture_filter),
                    description=_as_text(description),
                    speed_bps=speed_bps,
                    mac=_as_text(mac),
                    os=_as_text(os),
                    vlan_ids=vlan_ids,
                )
            )
    else:
        linktype = (
            capture_meta.linktype if capture_meta else None
        )
        snaplen = (
            capture_meta.snaplen if capture_meta else None
        )
        observed_ifaces = list(iface_counts.keys()) or ["unknown"]
        for iface_key in sorted(observed_ifaces, key=lambda value: str(value)):
            iface_count, vlan_ids = _collect_iface_counts([iface_key])
            interface_stats.append(
                InterfaceStat(
                    name=_normalize_iface_name(iface_key),
                    linktype=str(linktype) if linktype is not None else None,
                    snaplen=snaplen,
                    packet_count=iface_count
                    or (packet_count if packet_count else None),
                    dropped_packets=None,
                    capture_filter=None,
                    description=None,
                    speed_bps=None,
                    mac=None,
                    os=None,
                    vlan_ids=vlan_ids,
                )
            )

    # After the loop: a whole read of the capture that the run wanted hashes
    # for has computed them on the way (pcap_cache.capture_file).
    hash_sha256, hash_sha1 = capture_hashes(path)
    damage = ending.told(path)
    return PcapSummary(
        path=path,
        errors=[damage[0].upper() + damage[1:]] if damage else [],
        file_type=file_type,
        size_bytes=size_bytes,
        packet_count=packet_count,
        start_ts=start_ts,
        end_ts=end_ts,
        duration_seconds=end_ts - start_ts if start_ts is not None and end_ts is not None else None,
        interface_stats=interface_stats,
        protocol_counts=Counter(dict(protocols.port_protocols)),
        total_bytes=protocols.hierarchy.bytes,
        capture_hardware=getattr(capture_meta, "capture_hardware", None),
        capture_os=getattr(capture_meta, "capture_os", None),
        capture_application=getattr(capture_meta, "capture_application", None),
        hash_sha256=hash_sha256,
        hash_sha1=hash_sha1,
        truncated_packets=truncated_packets,
    )


# It reports the capture's hashes, which come from the read the run makes in
# its own process: a --jobs plan keeps it there.
analyze_pcap.reports_hashes = True  # type: ignore[attr-defined]


def merge_pcap_summaries(summaries: list[PcapSummary]) -> PcapSummary:
    if not summaries:
        return PcapSummary(
            path=Path("ALL_PCAPS_0"),
            file_type="pcap",
            size_bytes=0,
            packet_count=0,
            start_ts=None,
            end_ts=None,
            duration_seconds=0.0,
            interface_stats=[],
            protocol_counts=Counter(),
            capture_hardware=None,
            capture_os=None,
            capture_application=None,
            hash_sha256=None,
            hash_sha1=None,
        )

    file_types = {summary.file_type for summary in summaries if summary.file_type}
    merged_file_type = file_types.pop() if len(file_types) == 1 else "mixed"
    merged_size = sum(summary.size_bytes for summary in summaries)
    merged_packets = sum(summary.packet_count for summary in summaries)

    start_values = [
        summary.start_ts for summary in summaries if summary.start_ts is not None
    ]
    end_values = [summary.end_ts for summary in summaries if summary.end_ts is not None]
    merged_start = min(start_values) if start_values else None
    merged_end = max(end_values) if end_values else None
    if merged_start is not None and merged_end is not None:
        merged_duration = max(0.0, merged_end - merged_start)
    else:
        merged_duration = sum(
            (summary.duration_seconds or 0.0) for summary in summaries
        )

    merged_protocols: Counter[str] = Counter()
    for summary in summaries:
        merged_protocols.update(summary.protocol_counts)

    def _merge_capture_field(field_name: str) -> str | None:
        # One value across all captures -> that value; several -> "multiple".
        values = sorted(
            {
                str(getattr(summary, field_name, "") or "").strip()
                for summary in summaries
                if str(getattr(summary, field_name, "") or "").strip()
            }
        )
        if not values:
            return None
        if len(values) == 1:
            return values[0]
        return "multiple"

    iface_data: dict[str, dict[str, object]] = {}
    for summary in summaries:
        for iface in summary.interface_stats:
            data = iface_data.setdefault(
                iface.name,
                {
                    "linktypes": set(),
                    "snaplens": set(),
                    "packet_count": 0,
                    "dropped_packets": 0,
                    "has_dropped": False,
                    "capture_filters": set(),
                    "descriptions": set(),
                    "speeds": set(),
                    "macs": set(),
                    "oses": set(),
                    "vlan_ids": set(),
                },
            )

            if iface.linktype:
                data["linktypes"].add(iface.linktype)
            if iface.snaplen is not None:
                data["snaplens"].add(iface.snaplen)
            if iface.packet_count is not None:
                data["packet_count"] = int(data["packet_count"]) + iface.packet_count
            if iface.dropped_packets is not None:
                data["has_dropped"] = True
                data["dropped_packets"] = (
                    int(data["dropped_packets"]) + iface.dropped_packets
                )
            if iface.capture_filter:
                data["capture_filters"].add(iface.capture_filter)
            if iface.description:
                data["descriptions"].add(iface.description)
            if iface.speed_bps is not None:
                data["speeds"].add(iface.speed_bps)
            if iface.mac:
                data["macs"].add(iface.mac)
            if iface.os:
                data["oses"].add(iface.os)
            data["vlan_ids"].update(iface.vlan_ids)

    merged_interfaces: list[InterfaceStat] = []
    for name in sorted(iface_data.keys()):
        data = iface_data[name]
        linktypes = sorted(data["linktypes"])
        snaplens = sorted(data["snaplens"])
        capture_filters = sorted(data["capture_filters"])
        descriptions = sorted(data["descriptions"])
        speeds = sorted(data["speeds"])
        macs = sorted(data["macs"])
        oses = sorted(data["oses"])
        vlan_ids = sorted(data["vlan_ids"])

        merged_interfaces.append(
            InterfaceStat(
                name=name,
                linktype=linktypes[0]
                if len(linktypes) == 1
                else ("mixed" if linktypes else None),
                snaplen=snaplens[0]
                if len(snaplens) == 1
                else (max(snaplens) if snaplens else None),
                packet_count=int(data["packet_count"])
                if int(data["packet_count"]) > 0
                else None,
                dropped_packets=int(data["dropped_packets"])
                if bool(data["has_dropped"])
                else None,
                capture_filter=(
                    capture_filters[0]
                    if len(capture_filters) == 1
                    else ("multiple" if capture_filters else None)
                ),
                description=(
                    descriptions[0]
                    if len(descriptions) == 1
                    else ("multiple" if descriptions else None)
                ),
                speed_bps=speeds[0] if len(speeds) == 1 else None,
                mac=macs[0] if len(macs) == 1 else None,
                os=oses[0] if len(oses) == 1 else None,
                vlan_ids=vlan_ids,
            )
        )

    return PcapSummary(
        path=Path(f"ALL_PCAPS_{len(summaries)}"),
        file_type=merged_file_type,
        size_bytes=merged_size,
        packet_count=merged_packets,
        start_ts=merged_start,
        end_ts=merged_end,
        duration_seconds=merged_duration,
        interface_stats=merged_interfaces,
        protocol_counts=merged_protocols,
        total_bytes=sum(summary.total_bytes for summary in summaries),
        capture_hardware=_merge_capture_field("capture_hardware"),
        capture_os=_merge_capture_field("capture_os"),
        capture_application=_merge_capture_field("capture_application"),
        errors=[f"{one.path.name}: {error}" for one in summaries for error in one.errors],
        captures=[
            {"name": one.path.name, "packets": one.packet_count, "size_bytes": one.size_bytes, "start_ts": one.start_ts, "end_ts": one.end_ts,
             "sha256": one.hash_sha256, "sha1": one.hash_sha1} for one in summaries
        ],
        truncated_packets=sum(int(getattr(s, "truncated_packets", 0) or 0) for s in summaries),
    )
