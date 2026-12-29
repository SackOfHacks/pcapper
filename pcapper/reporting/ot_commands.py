"""Rendered output for --ot-commands: what was changed at the devices of
every OT protocol, by whom, and what the devices answered."""

from __future__ import annotations

from ..ot_commands import OtCommandSummary, who_changes_what
from . import _style as st
from ._kv import findings_for
from ._ot import changes_section, changing_text, requests_section


def render_ot_commands_summary(summary: OtCommandSummary, session_limit: int = 10) -> str:
    rep = st.Report("OT commands", summary.path)
    if not summary.protocol_packets:
        return rep.absent("OT protocol traffic", summary.errors)
    findings = findings_for(summary)
    changing = [row for row in summary.commands if row.changes]
    clean = "requests that change a device, none of them a finding" if changing else (
        "devices were only read" if summary.commands else "nothing was asked of a device")
    severity, text = st.verdict(findings, high="devices were changed", medium="commands to review", clean=clean)
    protocols = list(summary.protocol_packets)
    # With one protocol its name stands above the tables, not in every row.
    named = len(protocols) > 1
    rep.headline(severity, text, st.join([
        st.plural(len(protocols), "OT protocol") if named else protocols[0],
        st.plural(sum(row.request_count for row in summary.commands), "request"),
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    refused, silent = (sum(getattr(row, name) for row in changing) for name in ("refused_count", "unanswered_count"))
    rep.scope(st.join([
        changing_text(changing),
        f"{st.count(refused)} of them refused" if refused else "",
        f"{st.count(silent)} without a captured answer" if silent else "",
    ]))
    if summary.fast_mode:
        rep.note("Fast", "only the most common protocols were read; --ot-commands reads all")
    if summary.published:
        rep.note("Published", f"{st.join(summary.published, ', ')} {'sends' if len(summary.published) == 1 else 'send'} values to a group without being asked")
    rep.errors(summary.errors)
    rep.findings(findings)
    changes_section(rep, summary.actions, protocols=named)
    rep.section("Who changes what", st.table(
        ["Client", "Device", "Protocol", "Requests", "Mostly", "First", "Last"],
        [[client, device, protocol if named else "-", st.count(sum(names.values())), st.several(names, 2), st.ts(first), st.ts(last)]
         for client, device, protocol, names, first, last in who_changes_what(summary.commands)],
        align="lllrlll", noun="pair", max_rows=session_limit, spare=("Protocol",),
    ))
    requests_section(rep, summary.commands, protocols=named)
    rep.section("Protocols", st.kv([("Packets", st.top(summary.protocol_packets, 8))]))
    host = st.focus_host(findings, exclude={row.dst for row in summary.actions} - {row.src for row in summary.actions})
    rep.chain(
        (f"--timeline -ip {host}", "these commands among everything else that host did") if host else None,
        ("--control-loop", "how the values of the process moved"),
        ("--baseline-diff <baseline>", "which of these are new against a known-good capture") if changing else None,
    )
    return rep.render()
