"""Rendered output for --udp (see ``_transport``)."""

from __future__ import annotations

from ..udp import UdpSummary
from ._transport import transport_report


def render_udp_summary(summary: UdpSummary, limit: int = 12, verbose: bool = False) -> str:
    return transport_report("UDP", summary, packets=summary.udp_packets, total_bytes=summary.udp_bytes, payload_bytes=summary.udp_payload_bytes,
                            tcp=False)
