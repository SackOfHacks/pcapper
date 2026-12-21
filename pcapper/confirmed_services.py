"""Service endpoints proven from payload by the protocol analyzers.

``--protocols`` and ``--services`` name traffic from a port table: a VNC
repeater on 5500, or VNC moved to any other port, was "TCP/5500" while
``--vnc`` had read the RFB handshake off the same flow. This module hands
those reports what the protocol analyses proved, keyed by the endpoint that
serves it (the listening side), so a label follows the protocol, not the
port. The port table stays the fallback for everything not listed here.

Only payload evidence counts: a flow ``--vnc`` tracks because of its port
alone (5900 with no RFB seen) is not "confirmed".
"""

from __future__ import annotations

from pathlib import Path

from .pcap_cache import PcapMeta
from .utils import call_with_packet_view
from .vnc import analyze_vnc


def confirmed_tcp_endpoints(
    path: Path,
    *,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> dict[tuple[str, int], str]:
    """``{(server_ip, server_port): label}`` for TCP services a protocol
    analysis proved from payload in ``path``."""
    found: dict[tuple[str, int], str] = {}
    try:
        summary = call_with_packet_view(analyze_vnc, path, show_status=False, packets=packets, meta=meta)
    except Exception:  # noqa: BLE001 - a label source must never break --protocols
        return found
    for conv in getattr(summary, "conversations", None) or []:
        if not (conv.server_banner or conv.client_banner or conv.repeater_id):
            continue
        # The listening side: the viewer / repeater of a reverse connection,
        # the desktop otherwise.
        if conv.reverse:
            found[(conv.client_ip, int(conv.client_port))] = "VNC"
        else:
            found[(conv.server_ip, int(conv.server_port))] = "VNC"
    return found
