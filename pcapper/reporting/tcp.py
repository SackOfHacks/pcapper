"""Rendered output for --tcp (see ``_transport``)."""

from __future__ import annotations

from ..tcp import TcpSummary
from ._transport import transport_report


def render_tcp_summary(summary: TcpSummary, limit: int = 12, verbose: bool = False) -> str:
    return transport_report(
        "TCP", summary, packets=summary.tcp_packets, total_bytes=summary.tcp_bytes, payload_bytes=summary.tcp_payload_bytes, tcp=True,
        counters=[("SYNs sent by", summary.syn_counts), ("Resets sent by", summary.rst_counts)],
    )
