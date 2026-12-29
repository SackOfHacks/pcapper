"""Rendered output for TeamViewer: the hosts that run it, and its connections."""

from __future__ import annotations

from ..teamviewer import TeamviewerSummary
from . import _style as st
from ._kv import findings_for


def render_teamviewer_summary(summary: TeamviewerSummary) -> str:
    rep = st.Report("TeamViewer", summary.path)
    if not summary.hosts:
        return rep.absent("TeamViewer traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="remote control by TeamViewer", medium="remote control: check whether it is allowed")
    span = summary.last_seen - summary.first_seen if summary.first_seen is not None and summary.last_seen is not None else 0.0
    rep.headline(severity, text, st.join([
        f"{st.plural(len(summary.hosts), 'host')} with TeamViewer", st.plural(summary.tv_packets, "packet"), st.duration(span) if span else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Hosts", st.table(
        ["Host", "Version", "System", "ID", "Its server says", "Looks up", "Lookups", "In vain", "First", "Last"],
        [[row.address, st.several(row.versions), st.several(row.systems), ", ".join(sorted(row.ids)) or "-", st.several(row.replies), st.several(row.lookups),
          st.count(sum(row.lookups.values())), st.count(row.unanswered_lookup_count), st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.hosts],
        align="llllllrrll", noun="host", spare=("Version", "System", "ID", "Its server says", "Looks up"),
    ))
    rep.section("Connections", st.table(
        ["Client", "Server", "Name", "By", "Connections", "Sent", "Received", "First", "Last"],
        [[row.client, f"{row.server}:{row.server_port}", row.name or "-", row.way, st.count(row.session_count), st.size(row.sent_bytes),
          st.size(row.received_bytes), st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.sessions],
        align="llllrrrll", noun="connection", spare=("Name",),
    ))
    host = summary.hosts[0].address
    rep.chain(
        (f"--timeline -ip {host}", "how it got there, and what the host did next"),
        ("--files", "the programs that were downloaded, with their hashes"),
        (f"--hostdetails -ip {host}", "the host that runs it"),
    )
    return rep.render()
