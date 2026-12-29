"""Rendered output for NFS: what was planted, refused or given away, then who
mounted what, and what was done to which file with the server's answer."""

from __future__ import annotations

from collections import Counter

from ..nfs import NfsClient, NfsFileOp, NfsSummary, RpcService
from . import _style as st
from ._kv import counter_line, findings_for


def _user(user: object) -> str:
    return "-" if user is None else st.caution("0 (root)") if user == 0 else str(user)


def _outcome(text: str) -> str:
    return st.dim(text) if text.startswith("no answer") else st.caution(text) if text.startswith("refused") else text


def _file(row: NfsFileOp) -> str:
    """The file, where a rename or a link leads, and what was set or moved."""
    moved = st.size(row.bytes) + (f" in {st.plural(row.call_count, 'call')}" if row.call_count > 1 else "") if row.action in ("read", "write") else ""
    said = st.join([row.detail, moved], sep=", ")
    return row.name + (f" -> {row.target}" if row.target else "") + (f" ({said})" if said else "")


def _port(row: RpcService) -> str:
    return str(row.port) if row.port else "none" if row.answer_count else st.dim("no answer captured")


def _users(row: NfsClient) -> str:
    return st.listing(["0 (root)" if user == 0 else str(user) for user in sorted(row.users)], 4) or "-"


def render_nfs_summary(summary: NfsSummary) -> str:
    rep = st.Report("NFS", summary.path)
    findings = findings_for(summary)
    if not summary.message_count:
        return rep.absent("NFS traffic", summary.errors)
    severity, text = st.verdict(findings, high="files on an export attacked", medium="NFS activity to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.call_count, "call"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    done = Counter(row.action for row in summary.files if row.outcome == "done")
    clients, servers = {row.client for row in summary.clients}, {row.server for row in summary.clients}
    rep.scope(st.join([
        f"{st.plural(len(clients), 'client')} -> {st.plural(len(servers), 'server')}" if clients else "no NFS, only the port mapper",
        st.top(summary.versions, None),
        f"{st.plural(summary.unanswered_count, 'call')} without a captured answer" if summary.unanswered_count else "",
    ]))
    moved = [f"{label} {st.plural(done[action], 'file')}, {st.size(sum(row.bytes for row in summary.files if row.action == action))}"
             for action, label in (("read", "read"), ("write", "wrote")) if done[action]]
    others = (("create", "created"), ("delete", "deleted"), ("rename", "renamed"))
    rep.scope(st.join(moved + [f"{st.count(done[action])} {label}" for action, label in others if done[action]]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rep.section("Clients", st.table(
        ["Client", "Calls itself", "Users it claims", "Server", "Version", "Calls", "Refused", "First", "Last"],
        [[row.client, st.several(row.machines, 2) or "-", _users(row), row.server, st.several(row.versions, 3), st.count(row.call_count),
          st.count(row.refused_count) if row.refused_count else "-", st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.clients],
        align="lllllrrll", noun="client", spare=("Refused",), below={"Last": ()},
    ))
    rep.section("Exports", st.table(
        ["Server", "Path", "Open to"],
        [[row.server, row.path, st.caution(row.open_to) if row.open_to == "everybody" else row.open_to]
         for row in sorted(summary.exports, key=lambda row: (row.server, row.path))], noun="export",
    ))
    rep.section("Mounts", st.table(
        ["Time", "Packet", "Client", "Calls itself", "What", "Server", "Path", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.client, row.machine or "-", row.what, row.server, row.path, _outcome(row.outcome)]
         for row in summary.mounts],
        align="lrllllll", noun="mount", spare=("Calls itself",),
    ))
    files = [_file(row) for row in summary.files]
    rep.section("Files", st.table(
        ["Time", "Packet", "Client", "User", "Action", "File", "Owner", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.client, _user(row.user), row.action, file, row.owner or "-", _outcome(row.outcome)]
         for row, file in zip(summary.files, files)],
        align="lrllllll", noun="file operation", spare=("Owner",), keep=("File",), below={"File": files},
    ))
    rep.section("Services asked of port mappers", st.table(
        ["Client", "Server", "Service", "Over", "Port", "Asked", "First"],
        [[row.client, row.server, row.service, row.protocol or "-", _port(row), st.count(row.asked_count) if row.asked_count else "listed",
          st.ts(row.first_seen)]
         for row in sorted(summary.services, key=lambda row: (not row.port, row.client, row.server, row.service))],
        align="lllllrl", noun="service",
    ))
    rep.section("Procedures and answers", st.kv([
        counter_line("Procedures", summary.procedures, None), counter_line("Answers", summary.outcomes, None)]), detail=True)

    host = st.focus_host(findings)
    searched = any(finding.title == "RPC service looked for on many hosts" for finding in findings)
    rep.chain(
        (f"--timeline -ip {host}", "what it did before and after") if host and st.material(findings) else None,
        ("--files", "the files beside those of the other protocols") if summary.files else None,
        ("--scan", "whether the same client asked for other ports, too") if searched else None,
    )
    return rep.render()
