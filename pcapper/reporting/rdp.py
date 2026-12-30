"""Rendered output for RDP: findings, who connected to which desktop under which
protection and how the logon went, what the clients say about themselves where
no TLS hides it, and the servers with the name in their certificate."""

from __future__ import annotations

from ..rdp import RdpSummary
from . import _style as st
from ._kv import findings_for


def _place(address: str, port: int) -> str:
    return address if port == 3389 else f"{address}:{port}"


def render_rdp_summary(summary: RdpSummary) -> str:
    rep = st.Report("RDP", summary.path)
    if not summary.session_count and not summary.logons and not summary.others:
        return rep.absent("RDP traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="desktops attacked or open to the internet", medium="RDP activity to review", low="weak spots of the RDP servers")
    rep.headline(severity, text, st.join([
        st.plural(summary.session_count, "connection") if summary.session_count else "no TCP connection of its own",
        f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len(summary.server_counts), 'server')}" if summary.logons else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(summary.rdp_packets, 'packet')} with data, {st.size(summary.client_bytes)} sent, {st.size(summary.server_bytes)} received"
        if summary.session_count else "",
        f"{st.plural(summary.datagram_count, 'datagram')} over UDP, {st.size(summary.datagram_bytes)}" if summary.datagram_count else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    logons = st.table(
        ["First", "Client", "Server", "Account", "Security", "Logon", "Connections", "Sent", "Received", "Over UDP"] + (["Last"] if st.verbose() else []),
        [[st.ts(row.first_seen), row.client, _place(row.server, row.server_port), row.account or "-", row.security or "no answer",
          st.caution(row.logon) if row.logon == "refused" else row.logon, st.count(row.session_count), st.size(row.client_bytes),
          st.size(row.server_bytes), st.size(row.datagram_bytes) if row.datagram_bytes else "-"]
         + ([st.ts(row.last_seen)] if st.verbose() else []) for row in summary.logons],
        align="llllllrrrrl", noun="logon", spare=("Account", "Over UDP"), keep=("Account", "Logon"),
    )
    if any(row.logon in ("accepted", "refused") for row in summary.logons):
        logons.append(st.dim("  with NLA, how a logon went is read from the number of messages; the account is the name in the client's cookie"))
    rep.section("Logons", logons)
    rep.section("Clients", st.table(
        ["Client", "Name", "System", "Keyboard", "Screen", "Channels", "Connections"] + (["Product ID"] if st.verbose() else []),
        [[row.address, row.name or "-", f"{row.system} (build {row.build})".strip() if row.build else "-", row.keyboard or "-", row.screen,
          ", ".join(row.channels) or "-", st.count(row.session_count)] + ([row.product or "-"] if st.verbose() else []) for row in summary.clients],
        align="llllllrl", noun="client", keep=("Name",),
    ))
    rep.section("Servers", st.table(
        ["Server", "Name in its certificate", "Security", "Refused with", "Connections", "Clients"],
        [[f"{row.address}:{row.port}", st.several(row.names), st.several(row.securities, 2), st.several(row.refusals), st.count(row.session_count),
          st.several(row.clients)] for row in summary.servers],
        align="llllrl", noun="server", spare=("Name in its certificate", "Refused with"),
    ))
    rep.section("Something else on RDP's port", st.table(
        ["Client", "Server", "Spoke", "Connections", "Sent", "Received", "First"],
        [[row.client, f"{row.server}:{row.server_port}", row.spoken, st.count(row.connection_count), st.size(row.client_bytes), st.size(row.server_bytes),
          st.ts(row.first_seen)] for row in summary.others],
        align="lllrrrl", noun="row",
    ))
    rep.section("Connections", st.table(
        ["Start", "Client", "Server", "Account", "Asked for", "Security", "Logon", "Sent", "Received", "Lasted", "Packet", "Routed to"],
        [[st.ts(row.first_seen), f"{row.client}:{row.client_port}", f"{row.server}:{row.server_port}", row.account or "-", row.asked or "-",
          row.security or "no answer", row.logon, st.size(row.client_bytes), st.size(row.server_bytes),
          st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0)), st.count(row.packet), row.routed_to or "-"] for row in summary.connections],
        align="lllllllrrlrl", noun="connection", spare=("Routed to",),
    ), detail=True)
    host = st.focus_host(findings) or next((row.client for row in summary.logons), "")
    rep.chain(
        (f"--hostdetails -ip {host}", "the host behind it") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
        ("--certificates", "the servers' certificates") if any(row.names for row in summary.servers) else None,
    )
    return rep.render()
