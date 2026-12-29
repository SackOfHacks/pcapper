"""Rendered output for PowerShell: the scripts that crossed the wire with their
hash and what their code does, command lines with what an encoded one hides,
and who had a remoting session where."""

from __future__ import annotations

from ..command_lines import CommandLine
from ..powershell import PowershellScript, PowershellSummary
from ..winrm import shortened
from . import _style as st
from ._kv import findings_for
from .winrm import content_text, logon_text


def _beneath_script(row: PowershellScript) -> str:
    lines = [f"sha256 {row.sha256}" + ("" if row.whole else "  (part of the file: not an IOC)")] if row.sha256 else []
    if st.verbose():
        lines += row.lines
    return "\n".join(lines)


def _beneath_command(command: CommandLine) -> str:
    return f"decoded: {shortened(command.decoded)}" if command.decoded else ""


def render_powershell_summary(summary: PowershellSummary, verbose: bool = False) -> str:
    rep = st.Report("PowerShell", summary.path)
    findings = findings_for(summary)
    if not (summary.scripts or summary.commands or summary.sessions):
        return rep.absent("PowerShell script, command line or remoting session", summary.errors)
    severity, text = st.verdict(findings, high="PowerShell activity to investigate", medium="PowerShell activity to review")
    first, last = summary.first_seen, summary.last_seen
    rep.headline(severity, text, st.join([
        st.plural(len(summary.scripts), "script") if summary.scripts else "",
        st.plural(len(summary.commands), "command line") if summary.commands else "",
        st.plural(len(summary.sessions), "remoting session") if summary.sessions else "",
        st.ts_range(first, last) if first is not None else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Scripts", st.table(
        ["Time", "Packet", "Name", "Size", "Flow", "Does"],
        [[st.ts(row.ts), st.count(row.packet), row.name, st.size(row.size), st.flow(row.src, row.dst), ", ".join(row.does) or "-"]
         for row in summary.scripts],
        align="lrlrll", noun="script", beneath=[_beneath_script(row) for row in summary.scripts],
    ))
    rep.section("Command lines", st.table(
        ["Time", "Packet", "Flow", "Service", "Command"],
        [[st.ts(row.ts), st.count(row.packet), st.flow(row.src, row.dst), row.service, shortened(row.text)] for row in summary.commands],
        align="lrlll", noun="command line", beneath=[_beneath_command(row) for row in summary.commands], below={"Service": ()},
    ))
    rep.section("Remoting sessions", st.table(
        ["Start", "Client -> server", "Account", "Logon", "Version", "Content", "Requests"],
        [[st.ts(row.first_seen), st.flow(row.client, f"{row.server}:{row.port}"), row.account or "-", logon_text(row), row.powershell or "-",
          content_text(row), st.count(row.request_count)] for row in summary.sessions],
        align="llllllr", noun="session", keep=("Account",), below={"Requests": ()},
    ))
    names = [row.name for row in summary.scripts]
    rep.chain(
        (f'--files -extract "{names[0]}"', "writes the script to disk") if names else None,
        ("--malware", "the other commands and the programs") if summary.scripts or summary.commands else None,
        ("--winrm", "the sessions in detail") if summary.sessions else None,
    )
    return rep.render()
