"""CDA, over which the servers and stations of Honeywell's Experion talk (TCP
55565)."""

from __future__ import annotations

from pathlib import Path

from .industrial_helpers import IndustrialAnalysis
from .ot_unread import analyze_unread
from .utils import memoize_analysis

HONEYWELL_CDA_PORT = 55565


@memoize_analysis
def analyze_honeywell(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_unread(path, "honeywell", "Honeywell CDA", "Honeywell's CDA is not public", tcp_ports={HONEYWELL_CDA_PORT},
                          show_status=show_status)
