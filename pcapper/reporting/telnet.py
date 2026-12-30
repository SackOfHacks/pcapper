"""Rendered output for Telnet: findings, who logged on where, the commands that
were typed, what the devices say they are, and what else was spoken on Telnet's
port. The passwords are --creds' to list."""

from __future__ import annotations

from ..telnet import TelnetSummary
from . import _style as st
from ._kv import findings_for


def _place(address: str, port: int) -> str:
    return address if port == 23 else f"{address}:{port}"


def render_telnet_summary(summary: TelnetSummary) -> str:
    rep = st.Report("Telnet", summary.path)
    if not summary.session_count and not summary.others:
        return rep.absent("Telnet traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="Telnet service attacked or misused", medium="Telnet activity to review", low="passwords and output in clear text")
    rep.headline(severity, text, st.join([
        st.plural(summary.session_count, "session"),
        f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len({row.address for row in summary.servers}), 'server')}"
        if summary.session_count else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(summary.telnet_packets, 'packet')} with data, {st.size(summary.client_bytes)} sent, {st.size(summary.server_bytes)} received"
        if summary.session_count else "",
        f"{st.plural(len(summary.commands), 'command')} typed" if summary.commands else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Logons", st.table(
        ["First", "Client", "Server", "Account", "Logon", "Sessions", "Passwords", "Commands", "Longest", "Terminal"] + (["Last"] if st.verbose() else []),
        [[st.ts(row.first_seen), row.client, _place(row.server, row.server_port), row.account or "-",
          st.caution(row.logon) if row.logon == "refused" else row.logon, st.count(row.session_count),
          st.count(row.attempt_count) if row.attempt_count > row.session_count else "-", st.count(row.command_count) if row.command_count else "-",
          st.duration(row.max_seconds), st.several(row.terminals)]
         + ([st.ts(row.last_seen)] if st.verbose() else []) for row in summary.logons],
        align="lllllrrrrl", noun="logon", spare=("Passwords", "Commands", "Terminal"), keep=("Account",),
    ))
    several = len({(row.client, row.server) for row in summary.logons}) > 1  # else the logons name them
    rep.section("Commands typed", st.table(
        ["Time", "Packet", "Client", "Server", "Account", "Command"],
        [[st.ts(row.ts), st.count(row.packet), row.client if several else "-", row.server if several else "-", row.account or "-", row.command]
         for row in summary.commands],
        align="lrllll", widths=(None, None, None, None, None, 70), noun="command", spare=("Client", "Server", "Account"),
    ))
    rep.section("Devices", st.table(
        ["Server", "What it says", "Sessions", "Clients"],
        [[f"{row.address}:{row.port}", (row.banner or row.welcome or "-")[:120], st.count(row.session_count), st.several(row.clients)]
         for row in summary.servers],
        align="llrl", noun="server",
    ))
    rep.section("What the devices say", [line for row in summary.servers for line in (
        [f"  {st.strong(f'{row.address}:{row.port}')}"] + st.kv([
            ("Before the logon", row.banner), ("After it", row.welcome), ("Options", ", ".join(sorted(row.options)))], indent=4))], detail=True)
    rep.section("Something else on Telnet's port", st.table(
        ["Client", "Server", "Spoke", "Connections", "Sent", "Received", "First"],
        [[row.client, f"{row.server}:{row.server_port}", row.spoken, st.count(row.connection_count), st.size(row.client_bytes), st.size(row.server_bytes),
          st.ts(row.first_seen)] for row in summary.others],
        align="lllrrrl", noun="row",
    ))
    host = st.focus_host(findings) or next((row.client for row in summary.logons), "")
    rep.chain(
        ("--creds", "the passwords, and what they are worth") if any(login.secret for login in summary.logins) else None,
        (f"--hostdetails -ip {host}", "the client behind it") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
    )
    return rep.render()
