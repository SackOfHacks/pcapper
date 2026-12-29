"""Rendered output for VLANs: ways out of a segment first, then each VLAN with
its hosts and protocols, and the devices that stand in several."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from ..ipmac import mac_manufacturer
from ..vlan import VlanSummary, in_several
from . import _style as st
from ._kv import findings_for


def _who(hosts: Iterable[str]) -> str:
    """One or two hosts by address, more by the network they share: a VLAN is
    one network as a rule, and another one in it stands out."""
    known = sorted(hosts)
    if len(known) <= 2 and not any(":" in host for host in known):
        return ", ".join(known) or "-"
    if len(known) == 1:
        return known[0]
    return st.top(Counter(host.rpartition(".")[0] + ".x" if ":" not in host else "IPv6" for host in known), 2)


def render_vlan_summary(summary: VlanSummary) -> str:
    rep = st.Report("VLAN", summary.path)
    findings = findings_for(summary)
    vlans = summary.vlan_stats
    if not vlans and not findings and not summary.priority_packets:
        return rep.absent("VLAN tags", summary.errors)
    severity, text = st.verdict(findings, high="a device breaks out of its VLAN", medium="VLAN setup to review")
    rep.headline(severity, text, st.join([
        f"{st.plural(summary.total_tagged_packets, 'tagged frame')} of {st.count(summary.total_packets)}" if vlans else "no tagged frames",
        st.size(summary.total_tagged_bytes) if vlans else "", st.plural(len(vlans), "VLAN") if vlans else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(summary.double_tagged_packets, 'frame')} with a tag within a tag, as a provider's trunk has them" if summary.double_tagged_packets
        and not any("double tag" in f.title for f in findings) else "",
        f"{st.plural(summary.priority_packets, 'frame')} tagged with a priority only (VLAN 0)" if summary.priority_packets else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("VLANs", st.table(
        ["VLAN", "Frames", "Size", "Devices", "Hosts", "Protocols", "First", "Last"],
        [[row.label, st.count(row.packets), st.size(row.bytes), st.count(len(row.devices)), _who(row.hosts),
          st.top(row.protocols, 4), st.ts(row.first_seen), st.ts(row.last_seen)] for row in vlans],
        align="lrrrllll", noun="VLAN",
    ))
    rep.section("Devices in several VLANs", st.table(
        ["Device", "Maker", "VLANs"], [[mac, mac_manufacturer(mac), ", ".join(labels)] for mac, labels in in_several(vlans)], noun="device",
    ))
    rep.section("Devices", [line for row in vlans for line in (
        [f"  {st.strong('VLAN ' + row.label)}"] + st.kv([("Devices", ", ".join(sorted(row.devices))), ("Hosts", ", ".join(sorted(row.hosts)) or "-"),
                                                        ("Protocols", st.top(row.protocols, None))], indent=4))], detail=True)
    host = st.focus_host(findings)
    rep.chain(
        (f"--timeline -ip {host}", "what that host did") if host else None,
        ("--lldp", "the switches, their ports and native VLANs, as they announce themselves"),
        ("--arp", "who holds which address, and who claims another's"),
    )
    return rep.render()
