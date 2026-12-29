"""What a capture holds and where to start (``--overview``).

The entry point to all other reports: what happened, in order of time
(:mod:`pcapper.story`), the findings of every report with the worst first, the
hosts they name with their part in the traffic, and the protocols with the
report that shows each."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .coloring import severity_rank
from .data_flows import DataTalk, analyze_data_flows, is_unknown, service_of
from .enip import analyze_enip
from .ips import IpSummary, analyze_ips, host_role, merge_ips_summaries
from .pcap_cache import PcapMeta
from .progress import run_with_busy_status
from .protocols import ProtocolSummary, analyze_protocols, merge_protocols_summaries
from .rpc import analyze_rpc
from .smb import analyze_smb
from .story import Spoken, Story, tell
from .threats import ThreatSummary, analyze_threats, hosts_of, merge_threats_summaries
from .utils import call_with_packet_view, fan_out, is_public_ip, is_unicast_host_ip, memoize_analysis


@dataclass(frozen=True)
class OverviewHost:
    address: str
    side: str  # "internal" or "public"
    role: str
    names: list[str]  # the best first
    system: str  # its operating system or product
    serves: list[str]  # the ports it answered on
    finding_counts: dict[str, int]  # severity -> findings that name it
    sent_bytes: int
    received_bytes: int
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class OverviewSummary:
    path: Path
    threats: ThreatSummary
    protocols: ProtocolSummary
    hosts: list[OverviewHost]  # those the worst findings name first, then by volume
    story: Story = field(default_factory=Story)  # what happened, by time
    internal_host_count: int = 0
    public_host_count: int = 0
    silent_count: int = 0  # addresses that were asked and never sent anything
    total_packets: int = 0
    total_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    errors: list[str] = field(default_factory=list)
    # What a merge of several captures starts from.
    ips: Optional[IpSummary] = field(default=None, repr=False, compare=False, metadata={"export": False})
    products: dict[str, str] = field(default_factory=dict, repr=False, compare=False, metadata={"export": False})
    unread: dict[str, tuple[int, int]] = field(default_factory=dict)  # kind of message -> how many are sealed, and of how many
    spoken: Spoken = field(default_factory=dict, repr=False, compare=False, metadata={"export": False})

    @property
    def ot_protocols(self) -> dict[str, int]:
        """The OT protocols the capture holds, with their packets."""
        return self.threats.ot_protocol_counts


def _accused(rows: Iterable[dict[str, object]]) -> dict[str, dict[str, int]]:
    """Host -> severity -> how many findings name it."""
    named: dict[str, dict[str, set[str]]] = {}
    for row in rows:
        for host in hosts_of(row):
            named.setdefault(host, {}).setdefault(str(row["severity"]), set()).add(str(row["summary"]))
    return {host: {severity: len(titles) for severity, titles in found.items()} for host, found in named.items()}


_TRANSFERS = {(True, 21): "FTP", (False, 69): "TFTP"}  # begun on one port, carried over any other


def _spoken(protocols: ProtocolSummary, flows: Iterable[DataTalk]) -> Spoken:
    """The protocol of the conversations that --protocols knows by their ports
    alone: calls, which their data shows, and the transfers of FTP and TFTP."""
    flows = list(flows)
    begun = {(frozenset((flow.client, flow.server)), flow.tcp): name for flow in flows if (name := _TRANSFERS.get((flow.tcp, flow.port)))}
    sizes: dict[tuple[frozenset[str], str], Counter[str]] = {
        (frozenset((talk.src, talk.dst)), talk.protocol): Counter() for talk in protocols.conversations if talk.protocol in ("TCP", "UDP")}
    for flow in flows:
        ends = frozenset((flow.client, flow.server))
        found, name = sizes.get((ends, "TCP" if flow.tcp else "UDP")), service_of(flow)
        if found is not None:
            found[begun.get((ends, flow.tcp), "") if is_unknown(name) else name.partition(" on port ")[0]] += flow.sent + flow.received
    return {key: name for key, found in sizes.items() for name, _size in found.most_common(1) if name}


def _overview(
    threats: ThreatSummary, ips: IpSummary, protocols: ProtocolSummary, products: dict[str, str], unread: dict[str, tuple[int, int]],
    spoken: Spoken,
) -> OverviewSummary:
    accused = _accused(threats.detections)
    hosts = []
    silent = 0
    for one in ips.endpoints:
        if not is_unicast_host_ip(one.ip):
            continue
        if not one.packets_sent and one.ip not in accused:
            silent += 1
            continue
        role = "domain controller" if one.ip in threats.domain_controllers else host_role(ips, one.ip)
        hosts.append(OverviewHost(
            address=one.ip,
            side="public" if is_public_ip(one.ip) else "internal",
            role=role,
            names=list(ips.ip_hostnames.get(one.ip, [])),
            system=products.get(one.ip) or ips.ip_os.get(one.ip, ""),
            serves=[str(port) for port in ips.confirmed_tcp_service_ports.get(one.ip, [])]
            + [f"udp {port}" for port in ips.confirmed_udp_service_ports.get(one.ip, [])],
            finding_counts=accused.get(one.ip, {}),
            sent_bytes=one.bytes_sent,
            received_bytes=one.bytes_recv,
            first_seen=one.first_seen,
            last_seen=one.last_seen,
        ))

    def _rank(host: OverviewHost) -> tuple:
        counts = {severity_rank(severity): n for severity, n in host.finding_counts.items()}
        return (*(-counts.get(rank, 0) for rank in (4, 3, 2)), -(host.sent_bytes + host.received_bytes), host.address)

    hosts.sort(key=_rank)
    return OverviewSummary(
        path=threats.path,
        threats=threats,
        protocols=protocols,
        hosts=hosts,
        story=tell(threats.detections, threats.domain_controllers, threats.ot_protocol_counts, ips, protocols, unread, spoken),
        internal_host_count=sum(host.side == "internal" for host in hosts),
        public_host_count=sum(host.side == "public" for host in hosts),
        silent_count=silent,
        total_packets=threats.total_packets,
        total_bytes=protocols.hierarchy.bytes,
        first_seen=threats.first_seen,
        last_seen=threats.last_seen,
        errors=list(dict.fromkeys([*threats.errors, *protocols.errors, *(
            error for error in ips.errors if not any(error in known for known in threats.errors))])),
        ips=ips,
        products=products,
        unread=unread,
        spoken=spoken,
    )


@fan_out
@memoize_analysis
def analyze_overview(
    path: Path,
    show_status: bool = True,
    vt_lookup: bool = False,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> OverviewSummary:
    if show_status:
        return run_with_busy_status(
            path, True, "Overview", analyze_overview, path, show_status=False, vt_lookup=vt_lookup, packets=packets, meta=meta)
    view: dict[str, object] = {"packets": packets, "meta": meta, "show_status": False}
    threats = call_with_packet_view(analyze_threats, path, vt_lookup=vt_lookup, **view)
    ips = call_with_packet_view(analyze_ips, path, **view)
    protocols = call_with_packet_view(analyze_protocols, path, **view)
    enip = call_with_packet_view(analyze_enip, path, **view)
    products = {}
    for device in getattr(enip, "identities", None) or []:
        if device.product_name and not device.place:  # not a module behind the address
            products.setdefault(device.src_ip, f"{device.product_name} ({device.vendor_name})")
    rpc, smb = (call_with_packet_view(analyze, path, **view) for analyze in (analyze_rpc, analyze_smb))
    unread = {what: (sealed, count) for what, sealed, count in (
        ("RPC calls", rpc.sealed_count, rpc.call_count), ("SMB messages", smb.encrypted_packets, sum(smb.commands.values()))) if sealed}
    flows = call_with_packet_view(analyze_data_flows, path, **view)
    return _overview(threats, ips, protocols, products, unread, _spoken(protocols, flows.talks))


def merge_overview_summaries(summaries: Iterable[OverviewSummary]) -> OverviewSummary:
    items = list(summaries)
    products: dict[str, str] = {}
    unread: dict[str, tuple[int, int]] = {}
    for item in items:
        for address, product in item.products.items():
            products.setdefault(address, product)
        for what, (sealed, count) in item.unread.items():
            before = unread.get(what, (0, 0))
            unread[what] = before[0] + sealed, before[1] + count
    return _overview(
        merge_threats_summaries([item.threats for item in items]),
        merge_ips_summaries([item.ips for item in items if item.ips is not None]),
        merge_protocols_summaries([item.protocols for item in items]),
        products,
        unread,
        {key: name for item in reversed(items) for key, name in item.spoken.items()},
    )
