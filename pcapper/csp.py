"""CSP (AB/Ethernet), which carries PCCC commands to the first Allen-Bradley
controllers with Ethernet. What stands before the command is not public."""

from __future__ import annotations

from pathlib import Path

from .industrial_helpers import IndustrialAnalysis
from .ot_unread import analyze_unread
from .utils import memoize_analysis

CSP_PORT = 2222


@memoize_analysis
def analyze_csp(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_unread(path, "csp", "CSP", "how CSP frames its commands is not public", tcp_ports={CSP_PORT}, show_status=show_status)
