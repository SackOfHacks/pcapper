"""Which protocol a port really carries, proven by its messages.

``--protocols`` names traffic by the server's port. A viewer or a TLS server on
a port of its own is then just "TCP", and something else on port 443 is
"HTTPS". What ``--services`` heard there goes before the port. Calls of RPC can
make up a protocol of their own, WMI for one: which connection carries it, no
port tells, since a process answers all its callers on the same one."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .dns import analyze_dns_traffic
from .pcap_cache import PcapMeta
from .port_overrides import HOME_PORTS, overrides
from .services import analyze_services, port_name
from .utils import call_with_packet_view
from .vnc import analyze_vnc


def confirmed_tcp_endpoints(
    path: Path,
    *,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> dict[tuple[str, int], str]:
    """``{(server address, port): protocol}`` of the servers whose messages
    tell more than their port."""
    found: dict[tuple[str, int], str] = {}
    view: dict[str, object] = {"packets": packets, "meta": meta, "show_status": False}
    for asset in call_with_packet_view(analyze_services, path, **view).assets:
        if asset.protocol != "TCP":
            continue
        if asset.service_name.startswith("not "):  # what its port is for
            found[asset.ip, asset.port] = "TCP"
        elif any(asset.heard):
            found[asset.ip, asset.port] = "RPC" if asset.calls else asset.service_name
    for conv in call_with_packet_view(analyze_vnc, path, **view).conversations:
        if conv.reverse:  # the viewer (or a repeater) listens
            found[conv.client_ip, conv.client_port] = "VNC"
    return found


def name_servers_elsewhere(
    path: Path,
    *,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> frozenset[tuple[str, int]]:
    """(address, port) of the name servers whose messages prove them on a port
    that isn't for DNS."""
    return frozenset(call_with_packet_view(analyze_dns_traffic, path, packets=packets, meta=meta, show_status=False).elsewhere)


def protocols_within_rpc(
    path: Path,
    *,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> dict[tuple, str]:
    """``{(a socket, the other one): protocol}`` of the connections whose calls
    of RPC make up another protocol; the lower socket comes first."""
    return call_with_packet_view(analyze_services, path, packets=packets, meta=meta, show_status=False).within_rpc


def moved_ports(path: Path) -> dict[tuple[bool, int], Optional[str]]:
    """``{(is TCP, port): protocol}`` of the ports whose messages prove an OT
    protocol, or that --decode-as declares."""
    return {(one.transport == "tcp", one.port): port_name(HOME_PORTS[one.step], one.transport == "tcp")
            for one in overrides(path) if one.step in HOME_PORTS}
