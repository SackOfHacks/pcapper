"""Rendered output for WinRM: commands that crossed the wire in clear or ran
without a logon, and who had a session at which server with which account."""

from __future__ import annotations

from ..winrm import RemoteCommand, WinrmSession, WinrmSummary, shortened
from . import _style as st
from ._kv import findings_for


def logon_text(row: WinrmSession) -> str:
    """How a session logged on, and what the server made of it."""
    if row.sealed == "TLS":
        return "hidden by TLS"
    if row.logon in ("", "none"):
        return "none" if row.logon else "not captured"
    refused = f"{row.refused_count:,} refused" if row.refused_count > 1 else "refused" if row.refused_count else ""
    return st.join([f"{row.logon} accepted" if row.accepted_count else row.logon if refused else f"{row.logon}, no answer captured", refused], ", ")


def content_text(row: WinrmSession) -> str:
    if row.sealed:
        return "TLS" if row.sealed == "TLS" else f"sealed ({row.sealed})" + (", some in clear" if row.clear_count else "")
    return "in clear" if row.clear_count else "-"


def command_rows(commands: list[RemoteCommand]) -> list[list[object]]:
    return [[st.ts(row.ts), st.flow(row.client, row.server), row.through, shortened(row.text), row.outcome, row.output or "-"] for row in commands]


def render_winrm_summary(summary: WinrmSummary, verbose: bool = False) -> str:
    rep = st.Report("WinRM", summary.path)
    findings = findings_for(summary)
    if not summary.sessions:
        return rep.absent("WinRM traffic", summary.errors)
    severity, text = st.verdict(findings, high="remote commands to investigate", medium="remote administration to review")
    first, last = summary.first_seen, summary.last_seen
    rep.headline(severity, text, st.join([
        f"{st.plural(summary.request_count, 'request')}, {st.plural(summary.answer_count, 'answer')}" if summary.request_count else "",
        st.duration(last - first) if first is not None and last is not None else "", st.ts_range(first, last) if first is not None else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(len({row.client for row in summary.sessions}), 'client')} -> "
        f"{st.plural(len({row.server for row in summary.sessions}), 'server')}",
        f"{st.plural(len(summary.sessions), 'session')} over {st.plural(sum(row.connection_count for row in summary.sessions), 'connection')}",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Commands in clear", st.table(
        ["Time", "Client -> server", "Through", "Command", "Outcome", "Output"], command_rows(summary.commands), noun="command",
        keep=("Command",), below={"Output": [row.output for row in summary.commands]}, spare=("Output",),
    ))
    uses = [f"{row.use} {row.powershell}".strip() or "-" for row in summary.sessions]
    rep.section("Sessions", st.table(
        ["Start", "Client -> server", "Account", "Logon", "For", "Content", "Requests", "Duration"],
        [[st.ts(row.first_seen), st.flow(row.client, f"{row.server}:{row.port}"), row.account or "-", logon_text(row), use, content_text(row),
          st.count(row.request_count) if row.request_count else "-", st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0))]
         for row, use in zip(summary.sessions, uses)],
        align="llllllrr", noun="session", keep=("Account",),
        below={"For": [f"for {use}" if use != "-" else "" for use in uses], "Requests": ()},
    ))
    rep.section("Session details", st.table(
        ["Client", "Server", "Account", "Program", "Connections", "Sent", "Received", "Last"],
        [[row.client, row.server, row.account or "-",
          st.join([row.program, f"written as {row.library} does" if row.library and row.library != "Windows" else ""], ", ") or "-",
          st.count(row.connection_count), st.size(row.client_bytes),
          st.size(row.server_bytes), st.ts(row.last_seen)] for row in summary.sessions],
        align="llllrrrl", max_rows=None,
    ), detail=True)
    logons = {row.logon for row in summary.sessions}
    host = st.focus_host(findings) or next((row.client for row in summary.sessions), "")
    rep.chain(
        ("--creds", "the passwords that Basic logons gave away") if "Basic" in logons else None,
        ("--ntlm", "the NTLM logons of these sessions") if "NTLM" in logons else None,
        ("--kerberos", "the tickets these sessions were opened with") if "Kerberos" in logons else None,
        (f"--timeline -ip {host}", "what the client did before and after") if host else None,
        ("--tls", "the certificates of the servers") if any(row.sealed == "TLS" for row in summary.sessions) else None,
    )
    return rep.render()
