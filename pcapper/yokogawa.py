"""Vnet/IP, the control network of Yokogawa's CENTUM and ProSafe-RS (UDP 5313)."""

from __future__ import annotations

from pathlib import Path

from .industrial_helpers import IndustrialAnalysis
from .ot_unread import analyze_unread
from .utils import memoize_analysis

YOKOGAWA_VNET_IP_UDP_PORT = 5313


@memoize_analysis
def analyze_yokogawa(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_unread(path, "yokogawa", "Yokogawa Vnet/IP", "Yokogawa's Vnet/IP is not public", udp_ports={YOKOGAWA_VNET_IP_UDP_PORT},
                          show_status=show_status)
