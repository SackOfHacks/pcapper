"""EtherNet/IP: the devices that speak it with what they say they are, the
sessions, the I/O connections and their data.

The analysis is that of :mod:`pcapper.cip`, whose report tells what the
controllers were asked to do."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .cip import CIPAnalysis, analyze_cip
from .pcap_cache import PcapMeta
from .utils import memoize_analysis


@memoize_analysis
def analyze_enip(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> CIPAnalysis:
    """The CIP analysis with the findings about sessions as its own, those
    about CIP as told by that report, and its requests and changes left to it."""
    found = analyze_cip(path, show_status=show_status, packets=packets, meta=meta)
    return replace(found, operations=[], actions=[], anomalies=[replace(one, told_by="" if one.told_by else "CIP") for one in found.anomalies])
