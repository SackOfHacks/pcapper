"""Rendered output for data that leaves the network: the uploads worth a look,
who sent how much to whom over what, and the files that are known to be gone. -v
adds what the network's own servers handed out and what moved inside."""

from __future__ import annotations

from ..exfil import DataFlow, ExfilSummary
from . import _style as st
from ._kv import findings_for

_AS_SERVER = "Handed out by the network's servers"


def _lasted(row: DataFlow) -> str:
    return st.duration(row.last_seen - row.first_seen) if row.first_seen is not None and row.last_seen is not None else "-"


def render_exfil_summary(summary: ExfilSummary) -> str:
    rep = st.Report("Exfiltration", summary.path)
    findings = findings_for(summary)
    sent, received = sum(summary.sent_by.values()), sum(summary.received_by.values())
    if not (summary.outbound or summary.served or findings):
        return rep.absent("traffic with a server outside", summary.errors)
    severity, text = st.verdict(findings, high="data left the network in a way to investigate", medium="uploads to review",
                                low="minor uploads", clean="no unusual upload")
    servers = len({row.server for row in summary.outbound})
    rep.headline(severity, text, st.join([
        f"{st.size(sent)} sent to {st.plural(servers, 'server')} outside, {st.size(received)} back" if servers else "nothing sent to servers outside",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"most by {', '.join(f'{host} ({st.size(size)})' for host, size in summary.sent_by.most_common(2))}" if len(summary.sent_by) > 1 else "",
        f"{st.plural(len(summary.files), 'file')} known to be sent out" if summary.files else "",
        f"{st.size(sum(row.server_bytes for row in summary.served))} handed out by the network's own servers" if summary.served else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    several, more = len(summary.sent_by) > 1, st.verbose()
    outbound = sorted(summary.outbound, key=lambda row: (-row.client_bytes, row.client, row.server))
    rep.section("Sent to servers outside", st.table(
        ["Host", "Server", "Name", "Over", "Sent", "Back", "Share", "First", "Lasted"] + (["Port", "Connections"] if more else []),
        [[row.client, row.server, row.name or st.dim("not known"), row.protocol.replace(" on port ", ":"), st.size(row.client_bytes), st.size(row.server_bytes),
          st.share(row.client_bytes, summary.sent_by[row.client]), st.ts(row.first_seen), _lasted(row)]
         + ([row.server_port, st.count(row.connection_count)] if more else []) for row in outbound if row.client_bytes],
        align="llllrrrlrrr", noun="flow", keep=("Over",),
    ))
    files = sorted(summary.files, key=lambda item: (item.ts or 0.0, item.packet))
    rep.section("Files sent out", st.table(
        ["Time", "Packet", "Host", "Server", "Over", "File", "Type", "Size"],
        [[st.ts(item.ts), st.count(item.packet), item.client, item.server, item.protocol, item.filename, item.file_type, st.size(item.size_bytes)]
         for item in files],
        align="lrlllllr", noun="file", keep=("File",), beneath=[item.sha256 for item in files] if more else (),
    ))
    rep.section("Hosts", st.table(
        ["Host", "Sent", "Back", "Servers"],
        [[host, st.size(size), st.size(summary.received_by[host]), st.count(len({row.server for row in summary.outbound if row.client == host}))]
         for host, size in summary.sent_by.most_common()] if several else [],
        align="lrrr", noun="host",
    ))
    rep.section(_AS_SERVER, st.table(
        ["Server", "Over", "Client", "Handed out", "Received", "Connections", "First", "Lasted"],
        [[f"{row.server}:{row.server_port}", row.protocol, row.client, st.size(row.server_bytes), st.size(row.client_bytes), st.count(row.connection_count),
          st.ts(row.first_seen), _lasted(row)] for row in sorted(summary.served, key=lambda row: (-row.server_bytes, row.server, row.client))],
        align="lllrrrlr", noun="flow",
    ), detail=True)
    rep.section("Between hosts of the network", st.table(
        ["Client", "Server", "Over", "Sent", "Received", "Connections", "First", "Lasted"],
        [[row.client, f"{row.server}:{row.server_port}", row.protocol, st.size(row.client_bytes), st.size(row.server_bytes), st.count(row.connection_count),
          st.ts(row.first_seen), _lasted(row)]
         for row in sorted(summary.internal, key=lambda row: (-row.client_bytes - row.server_bytes, row.client, row.server))],
        align="lllrrrlr", noun="flow",
    ), detail=True)

    host = st.focus_host(findings) or next((host for host, _size in summary.sent_by.most_common(1)), None)
    material = any(st.sev_rank(finding.severity) >= 2 for finding in findings)
    rep.chain(
        (f"--timeline -ip {host}", "what the host did before the data left") if host and material else None,
        (f"--files -ip {host}", "the files it sent and received, with their hashes") if host and summary.files else None,
        ("--dns", "tunnels through name lookups, which are not counted here"),
        (f"--beacon -ip {host}", "whether something calls the same servers again and again") if host else None,
    )
    return rep.render()
