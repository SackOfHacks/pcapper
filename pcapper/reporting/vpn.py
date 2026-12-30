"""Rendered output for VPN and tunnel analysis: which tunnels there are,
between whom, whether they came up, and how much went through them."""

from __future__ import annotations

from ..utils import is_public_ip
from ..vpn import Tunnel, VpnSummary
from . import _style as st
from ._kv import findings_for


def _about(row: Tunnel) -> str:
    return st.join([
        row.name, f"inside {row.inside}" if row.inside else "", *row.notes, ", ".join(row.choices),
        f"carries {st.top(row.carries, 3, fmt=lambda kind, _n: str(kind))}" if row.carries else "",
        "said " + ", ".join(row.refusals) if row.refusals else "",
    ], "; ")


def render_vpn_summary(summary: VpnSummary) -> str:
    rep = st.Report("VPN and tunnels", summary.path)
    findings = findings_for(summary)
    rows = summary.tunnels
    if not rows:
        return rep.absent("VPN or tunnel traffic", summary.errors)
    severity, text = st.verdict(findings, high="high-severity tunnel activity: investigate",
                                medium="a tunnel leads out of the network, or gives away what it should protect", low="tunnels with minor faults",
                                clean="tunnels present, none that stands out")
    kinds = st.top(st.Counter(row.kind for row in rows), 4)
    rep.headline(severity, text, st.join([
        st.plural(len(rows), "tunnel"), kinds, st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    outer = [row for row in rows if not row.inside]
    abroad = {end for row in outer for end in (row.client, row.server) if is_public_ip(end)}
    rep.scope(st.join([
        f"{st.size(sum(row.client_bytes for row in outer))} sent, {st.size(sum(row.server_bytes for row in outer))} received by the clients",
        st.plural(len(abroad), "public host") if abroad else "no public host",
        f"{st.count(sum(row.state == 'up' for row in rows))} up",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    more = ["Packets", "First", "Last"] if st.verbose() else []
    rep.section("Tunnels", st.ranked(
        ["Tunnel", "Client", "Server", "Over", "State", "Sent", "Received", "Lasted", "About", *more],
        [[row.kind, row.client, row.server, st.several(row.over), row.state, st.size(row.client_bytes), st.size(row.server_bytes),
          st.duration(row.last_seen - row.first_seen) if row.packets > 1 and row.first_seen and row.last_seen else "-", _about(row) or "-"]
         + ([st.count(row.packets), st.ts(row.first_seen), st.ts(row.last_seen)] if more else []) for row in rows],
        align="lllllrrrlrll", noun="tunnel", spare=("About",),
    ))
    client = next((row.client for row in rows if not is_public_ip(row.client)), "")
    rep.chain(
        (f"--hostdetails -ip {client}", "the host that opened it") if client else None,
        ("--exfil", "how much left the network, by any way") if abroad else None,
        ("--icmp --dns", "tunnels that hide in pings and lookups"),
    )
    return rep.render()
