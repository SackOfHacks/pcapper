"""Rendered output for VNC: findings, who looked at which desktop and how the
logon went, desktops that called out (reverse connections, UltraVNC repeaters),
what was typed, pasted or moved, and the desktops with their name and size."""

from __future__ import annotations

from typing import Dict, List

from ..vnc import VncConversation, VncSummary, link_facts
from . import _style as st
from ._kv import findings_for


def _place(address: str, port: int) -> str:
    return address if port in (0, 5900) else f"{address}:{port}"


def _links(summary: VncSummary) -> List[str]:
    """Each desktop that called a viewer or a repeater, with what it did there."""
    links: Dict[tuple, List[VncConversation]] = {}
    for row in summary.conversations:
        if row.reverse:
            links.setdefault((row.server_ip, row.client_ip, row.client_port), []).append(row)
    lines: List[str] = []
    for (desktop, peer, port), rows in links.items():
        role = next((row.peer_role for row in rows if row.repeater_id), rows[0].peer_role)
        lines += ([""] if lines else []) + [f"  {st.strong(f'{desktop} -> {peer}:{port}')}  {st.dim(role)}"] + st.kv(link_facts(rows), indent=4)
    return lines


def render_vnc_summary(summary: VncSummary) -> str:
    rep = st.Report("VNC", summary.path)
    if not summary.conversations and not summary.others:
        return rep.absent("VNC traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="desktops open to others", medium="VNC activity to review", low="desktops shown without encryption")
    rep.headline(severity, text, st.join([
        st.plural(len(summary.conversations), "connection") if summary.conversations else "no connection of its own",
        f"{st.plural(len(summary.client_counts), 'viewer')} -> {st.plural(len(summary.server_counts), 'desktop')}" if summary.conversations else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        st.plural(summary.vnc_packets, "packet"),
        f"{st.plural(summary.keepalives, 'TCP keep-alive')} among them" if summary.keepalives else "",
        f"{st.plural(summary.duplicate_frames, 'frame')} captured twice, counted once" if summary.duplicate_frames else "",
    ]) if summary.conversations else "")
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Logons", st.table(
        ["First", "Viewer", "Desktop", "Way", "Logon", "Account", "Connections", "Keys typed", "Sent", "Received"] + (["Last"] if st.verbose() else []),
        [[st.ts(row.first_seen), row.client, _place(row.server, row.server_port), row.security or "-",
          st.caution(row.logon) if row.logon == "refused" else row.logon, st.several(row.accounts), st.count(row.session_count),
          st.count(row.keys_count) if row.keys_count else "-", st.size(row.client_bytes), st.size(row.server_bytes)]
         + ([st.ts(row.last_seen)] if st.verbose() else []) for row in summary.logons],
        align="llllllrrrrl", noun="logon", spare=("Way", "Account", "Keys typed"), keep=("Logon",),
    ))
    rep.section("Desktops that called out", _links(summary))
    rep.section("Desktops", st.table(
        ["Desktop", "Name", "Screen", "Version", "Offers", "Connections"],
        [[_place(row.address, row.port), st.several(row.names), st.several(row.screens), st.several(row.versions), ", ".join(row.offers) or "-",
          st.count(row.session_count)] for row in summary.desktops],
        align="lllllr", noun="desktop", spare=("Name", "Screen", "Offers"), keep=("Name",),
    ))
    several = len({(row.client, row.server) for row in summary.inputs}) > 1  # else the logons name them
    rep.section("Typed, pasted, moved", st.table(
        ["Time", "Packet", "Viewer", "Desktop", "What", "Text"],
        [[st.ts(row.ts), st.count(row.packet), row.client if several else "-", row.server if several else "-", row.kind, " ".join(row.text.split())]
         for row in summary.inputs],
        align="lrllll", widths=(None, None, None, None, None, 70), noun="line", spare=("Viewer", "Desktop"),
    ))
    rep.section("Something else on VNC's port", st.table(
        ["Client", "Server", "Spoke", "Connections", "Sent", "Received", "First"],
        [[row.client, f"{row.server}:{row.server_port}", row.spoken, st.count(row.connection_count), st.size(row.client_bytes), st.size(row.server_bytes),
          st.ts(row.first_seen)] for row in summary.others],
        align="lllrrrl", noun="row",
    ))
    rep.section("Connections", st.table(
        ["Start", "Viewer", "Desktop", "How far", "Packets", "Sent", "Received", "Lasted", "Closed by", "Packet"],
        [[st.ts(row.first_seen), f"{row.client_ip}:{row.client_port}", f"{row.server_ip}:{row.server_port}",
          row.handshake + (", the desktop called" if row.reverse else ""), st.count(row.packets), st.size(row.client_bytes), st.size(row.server_bytes),
          st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0)), row.closed_by or "-", st.count(row.packet)] for row in summary.conversations],
        align="llllrrrllr", noun="connection",
    ), detail=True)
    host = st.focus_host(findings) or next((row.client for row in summary.logons), "")
    rep.chain(
        ("--creds", "the logons that can be guessed offline") if summary.logins else None,
        (f"--hostdetails -ip {host}", "the host behind it") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
    )
    return rep.render()
