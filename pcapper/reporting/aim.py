"""Rendered output for AIM and ICQ: what was written to whom, the files that
went from one user to another, and who was logged on."""

from __future__ import annotations

from ..aim import AimMessage, AimSummary
from . import _style as st
from ._kv import findings_for


def _ends(row: AimMessage) -> tuple[str, str]:
    own = row.account or row.client
    return (own, row.other) if row.outgoing else (row.other, own)


def render_aim_summary(summary: AimSummary, verbose: bool = False) -> str:
    rep = st.Report("AIM", summary.path)
    findings = findings_for(summary)
    if not summary.sessions and not summary.files:
        return rep.absent("AIM or ICQ traffic", summary.errors)
    severity, text = st.verdict(findings, high="instant messages to investigate", medium="instant messages to review")
    first, last = summary.first_seen, summary.last_seen
    rep.headline(severity, text, st.join([
        st.plural(len(summary.messages), "message"), st.plural(len(summary.files), "file") if summary.files else "",
        st.duration(last - first) if first is not None and last is not None else "", st.ts_range(first, last) if first is not None else "",
    ]))
    if summary.sessions:
        rep.scope(f"{st.plural(len({row.client for row in summary.sessions}), 'client')} -> "
                  f"{st.plural(len({row.server for row in summary.sessions}), 'server')}")
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Messages", st.table(
        ["Time", "Packet", "From", "To", "Text"],
        [[st.ts(row.ts), st.count(row.packet), *_ends(row), row.text] for row in summary.messages], align="lr", noun="message", max_rows=30))
    rep.section("Files", st.table(
        ["Time", "Packet", "Name", "Size", "From", "To", "For", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.name, st.size(row.size), row.src or "-", row.dst or "-", row.offered_to or "-", row.outcome]
         for row in summary.files],
        align="lrlr", noun="file", spare=("For",), beneath=[f"sha256 {row.sha256}" if row.sha256 else "" for row in summary.files],
    ))
    rep.section("Sessions", st.table(
        ["Start", "Client -> server", "Account", "Logon", "Program", "Written", "Received", "Duration"],
        [[st.ts(row.first_seen), st.flow(row.client, f"{row.server}:{row.port}"), row.account or "-", row.logon or "-", row.program or "-",
          st.count(row.sent_count), st.count(row.received_count), st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0))]
          for row in summary.sessions],
        align="lllllrrr", noun="session", spare=("Account", "Logon", "Program"),
    ))
    sent = [row for row in summary.files if row.outcome.startswith("sent")]
    host = st.focus_host(findings) or next((row.client for row in summary.sessions), "")
    rep.chain(
        (f'--files -extract "{sent[0].name}"', "writes the file to disk") if sent else None,
        (f"--timeline -ip {host}", "what else this host did") if host else None,
    )
    return rep.render()
