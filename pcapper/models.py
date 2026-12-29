from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


@dataclass(frozen=True)
class InterfaceStat:
    name: str
    linktype: Optional[str]
    snaplen: Optional[int]
    packet_count: Optional[int]
    dropped_packets: Optional[int]
    capture_filter: Optional[str]
    description: Optional[str]
    speed_bps: Optional[int]
    mac: Optional[str]
    os: Optional[str]
    vlan_ids: list[int]


@dataclass(frozen=True)
class PcapSummary:
    path: Path
    file_type: str
    size_bytes: int
    packet_count: int
    start_ts: Optional[float]
    end_ts: Optional[float]
    duration_seconds: Optional[float]
    interface_stats: list[InterfaceStat]
    protocol_counts: Counter[str]
    total_bytes: int = 0  # of the packets as captured; the file has its headers besides
    capture_hardware: Optional[str] = None
    capture_os: Optional[str] = None
    capture_application: Optional[str] = None
    hash_sha256: Optional[str] = None
    hash_sha1: Optional[str] = None
    # Packets whose on-wire length exceeds the captured length: the capture
    # was taken with a snaplen and every byte total derived from it is a
    # lower bound. Zero for a full-length capture.
    truncated_packets: int = 0
    errors: list[str] = field(default_factory=list)
    # Of several captures as one: name, packets, size_bytes, start_ts, end_ts, sha256 and sha1 of each.
    captures: list[dict[str, Any]] = field(default_factory=list)
