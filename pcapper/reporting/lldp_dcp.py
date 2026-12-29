"""The equipment that announces itself at layer 2, port by port."""

from __future__ import annotations

from ..lldp_dcp import LldpDcpSummary, Neighbour
from . import _style as st
from ._kv import findings_for


def _description(row: Neighbour) -> str:
    """The model, the software and what it works as, on one line."""
    software = "" if row.software in row.system else row.software if "version" in row.software.lower() else f"software {row.software}"
    return st.folded(st.join([row.system, software, f"serial {row.serial}" if row.serial else "", ", ".join(row.roles)]))


def render_lldp_dcp_summary(summary: LldpDcpSummary, verbose: bool = False) -> str:
    rep = st.Report("LLDP/CDP/DCP", summary.path)
    findings = findings_for(summary)
    rows = summary.neighbours
    if not rows:
        return rep.absent("LLDP, CDP or PROFINET DCP announcements", summary.errors)
    severity, text = st.verdict(findings, high="made-up neighbours", medium="made-up neighbours")
    rep.headline(severity, text, st.join([
        st.plural(summary.lldp_packets, "LLDP frame") if summary.lldp_packets else "",
        st.plural(summary.cdp_packets, "CDP frame") if summary.cdp_packets else "",
        st.plural(summary.dcp_packets, "DCP frame") if summary.dcp_packets else "",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    named = {row.name for row in rows if row.name}
    nameless = {row.mac for row in rows if not row.name}
    rep.scope(st.join([
        f"{st.plural(len(named), 'device')} by name" if named else "",
        f"{st.count(len(nameless))} without a name" if nameless else "",
        f"{st.plural(len(rows), 'port')} seen",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    beneath = [_description(row) for row in rows]
    rep.section("Neighbours", st.table(
        ["Device", "By", "Port", "Address", "VLAN", "Sent by", "Frames", "Last seen"],
        [[row.name or "-", row.protocol, row.port or "-", st.listing(row.addresses, 1) if row.addresses else "-", str(row.vlan or "-"), row.mac,
          st.count(row.frames), st.ts(row.last_seen)] for row in rows],
        align="llllrlrl", noun="port", spare=("Port", "Address", "VLAN"), keep=("Device",),
        beneath=[text if not at or text != beneath[at - 1] else "" for at, text in enumerate(beneath)],
    ))
    rep.chain(
        ("--profinet", "what was asked of these devices, and what was set") if summary.dcp_packets else None,
        ("--vlan", "the VLANs and trunks between them") if any(row.vlan for row in rows) else None,
        ("--hostnames", "every other name in the capture"),
        ("--arp", "which address belongs to which MAC address"),
    )
    return rep.render()
