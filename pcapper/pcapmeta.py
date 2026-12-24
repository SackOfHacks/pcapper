from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .pcap_cache import capture_hashes, iter_packets, load_capture_meta
from .utils import safe_float


@dataclass(frozen=True)
class PcapMetaSummary:
    path: Path
    file_type: str
    size_bytes: int
    linktype: Optional[int]
    snaplen: Optional[int]
    interface_count: int
    interface_names: list[str]
    interface_details: list[dict[str, object]]
    dropcount: Optional[int]
    errors: list[str]
    # Chain of custody and completeness (one pass over the records).
    sha256: Optional[str] = None
    sha1: Optional[str] = None
    packet_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    out_of_order: int = 0  # packets earlier than the one before them
    truncated: int = 0  # packets shorter on disk than on the wire
    bad_times: int = 0  # before 1990 or more than a day ahead of this clock
    capture_filters: list[str] = field(default_factory=list)


def analyze_pcapmeta(path: Path, show_status: bool = True) -> PcapMetaSummary:
    errors: list[str] = []
    try:
        meta = load_capture_meta(path)
    except Exception as exc:
        return PcapMetaSummary(
            path=path,
            file_type="unknown",
            size_bytes=0,
            linktype=None,
            snaplen=None,
            interface_count=0,
            interface_names=[],
            interface_details=[],
            dropcount=None,
            errors=[f"Error reading pcap metadata: {exc}"],
        )

    linktype = int(meta.linktype) if isinstance(meta.linktype, int) else None
    snaplen = int(meta.snaplen) if isinstance(meta.snaplen, int) else None
    interfaces: list[dict[str, object]] = []
    interface_names: list[str] = []
    dropcount: Optional[int] = None

    if isinstance(meta.interfaces, list):
        for iface in meta.interfaces:
            if isinstance(iface, dict):
                interfaces.append(dict(iface))
                name = (
                    iface.get("if_name")
                    or iface.get("if_description")
                    or iface.get("name")
                )
                if name:
                    interface_names.append(str(name))
                if iface.get("dropcount") is not None:
                    # Summed across interfaces; it used to keep only the
                    # last interface's figure.
                    try:
                        dropcount = (dropcount or 0) + int(iface.get("dropcount"))
                    except (TypeError, ValueError):
                        pass
            else:
                interfaces.append({"detail": str(iface)})

    packet_count = out_of_order = truncated = bad_times = 0
    first_seen = last_seen = previous = None
    future = time.time() + 86400
    try:
        for pkt in iter_packets(path, show_status=show_status, lite=True):
            packet_count += 1
            ts = safe_float(getattr(pkt, "time", None))
            if ts is not None:
                if previous is not None and ts < previous:
                    out_of_order += 1
                previous = ts
                first_seen = ts if first_seen is None else min(first_seen, ts)
                last_seen = ts if last_seen is None else max(last_seen, ts)
                if ts < 631152000 or ts > future:  # 1990-01-01, or a day ahead
                    bad_times += 1
            wirelen = getattr(pkt, "wirelen", None)
            original = getattr(pkt, "original", None)
            if isinstance(wirelen, int) and isinstance(original, (bytes, bytearray)) and len(original) < wirelen:
                truncated += 1
    except Exception as exc:  # noqa: BLE001 - metadata still stands without the pass
        errors.append(f"Record scan stopped: {exc}")
    try:
        sha256, sha1 = capture_hashes(path)
    except Exception as exc:  # noqa: BLE001
        sha256 = sha1 = None
        errors.append(f"Hashing failed: {exc}")
    filters = sorted({str(i.get("if_filter")) for i in interfaces if isinstance(i, dict) and i.get("if_filter")})

    return PcapMetaSummary(
        path=path,
        file_type=meta.file_type,
        size_bytes=meta.size_bytes,
        linktype=linktype,
        snaplen=snaplen,
        interface_count=len(interfaces),
        interface_names=sorted(set(interface_names)),
        interface_details=interfaces,
        dropcount=dropcount,
        errors=errors,
        sha256=sha256,
        sha1=sha1,
        packet_count=packet_count,
        first_seen=first_seen,
        last_seen=last_seen,
        out_of_order=out_of_order,
        truncated=truncated,
        bad_times=bad_times,
        capture_filters=filters,
    )
