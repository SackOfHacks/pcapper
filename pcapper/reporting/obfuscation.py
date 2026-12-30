"""Rendered output for what hides: the code found behind an encoding with the
file it stood in, and connections that open with nothing known."""

from __future__ import annotations

from ..obfuscation import ObfuscationSummary
from . import _style as st
from ._kv import findings_for


def render_obfuscation_summary(summary: ObfuscationSummary) -> str:
    rep = st.Report("Obfuscation", summary.path)
    findings = findings_for(summary)
    if not (summary.hidden or summary.odd or findings):
        return rep.absent("code behind an encoding and no connection in an unknown protocol", summary.errors)
    severity, text = st.verdict(findings, high="hidden code reached a host", medium="hidden code or disguised traffic to review",
                                low="minor oddities", clean="no hidden code")
    rep.headline(severity, text, st.join([
        f"{st.plural(len(summary.hidden), 'hidden piece')} of code" if summary.hidden else "",
        f"{st.plural(sum(row.connection_count for row in summary.odd), 'connection')} in no known protocol" if summary.odd else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(f"looked into {st.plural(summary.file_count, 'file')} and the beginning of {st.plural(summary.connection_count, 'connection')} to servers outside")
    rep.errors(summary.errors)
    rep.findings(findings)

    more, hidden = st.verbose(), sorted(summary.hidden, key=lambda row: (row.ts or 0.0, row.packet))
    rep.section("Hidden by encoding", st.table(
        ["Time", "Packet", "From", "To", "File", "Holds", "As", "Size", "Address in it"],
        [[st.ts(row.ts), st.count(row.packet), row.host or row.src, row.dst, row.filename, row.what, row.encoding, st.size(row.size_bytes), row.address or "-"]
         for row in hidden],
        align="lrlllllrl", noun="piece", spare=("Address in it",), keep=("Holds", "As"), beneath=[f"sha256 {row.sha256}" for row in hidden] if more else (),
    ))
    rep.section("In no known protocol", st.table(
        ["Client", "Server", "Port", "Is for", "Spoken", "Begins with", "Sent", "Received", "Connections", "First"],
        [[row.client, row.server, row.server_port, row.expected or "-", row.spoken or "-", row.begins, st.size(row.client_bytes), st.size(row.server_bytes),
          st.count(row.connection_count), st.ts(row.first_seen)]
         for row in sorted(summary.odd, key=lambda row: (not row.expected, -row.client_bytes - row.server_bytes, row.client, row.server))],
        align="llrlllrrrl", noun="server", spare=("Is for", "Spoken"), keep=("Begins with",),
    ))

    host = st.focus_host(findings) or next((row.client for row in summary.odd), None) or next((row.dst for row in summary.hidden), None)
    rep.chain(
        (f"--files -ip {host}", "the files the host got, with their hashes") if host and summary.hidden else None,
        (f"--timeline -ip {host}", "what the host did before and after") if host else None,
        (f"--beacon -ip {host}", "whether the odd connections come back again and again") if host and summary.odd else None,
        ("--tcp", "how much each connection moved") if summary.odd else None,
    )
    return rep.render()
