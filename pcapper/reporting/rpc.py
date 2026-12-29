"""Rendered output for DCE/RPC: what remote calls did to Windows hosts, then who
called which interface, and which services the endpoint mapper was asked for."""

from __future__ import annotations

from ..rpc import RpcAct, RpcSummary, RpcTalk
from . import _style as st
from ._common import _redact_in_text
from ._kv import findings_for


def _outcome(act: RpcAct) -> str:
    return st.dim(act.outcome) if act.outcome.startswith("no answer") else act.outcome


def _refused(talk: RpcTalk) -> str:
    return f"{st.count(talk.refused_count)} ({st.several(talk.refusals)})" if talk.refused_count else st.several(talk.refusals) or "-"


def render_rpc_summary(summary: RpcSummary) -> str:
    rep = st.Report("RPC", summary.path)
    findings = findings_for(summary)
    if not summary.talks:
        return rep.absent("DCE/RPC traffic", summary.errors)
    severity, text = st.verdict(findings, high="hosts attacked or run from afar over RPC", medium="RPC calls to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.call_count, "RPC call"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len(summary.server_counts), 'server')}",
        f"{st.count(summary.sealed_count)} sealed: only the operation is in clear" if summary.sealed_count else "",
        f"{st.count(summary.refused_count)} refused" if summary.refused_count else "",
        f"{st.count(summary.unanswered_count)} without a captured answer" if summary.unanswered_count else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    details = [_redact_in_text(act.detail) for act in summary.acts]
    rep.section("What the calls did", st.table(
        ["Time", "Packet", "Client", "Server", "What", "Detail", "Outcome", "Account"],
        [[st.ts(act.ts), st.count(act.packet), act.client, act.server, act.what, detail or "-", _outcome(act), act.account or "-"]
         for act, detail in zip(summary.acts, details)],
        align="lrllllll", noun="act", spare=("Detail", "Account"), keep=("What",), below={"Detail": details},
    ))
    rep.section("Calls", st.table(
        ["Client", "Server", "Interface", "For", "Calls", "Sealed", "Refused", "Operations", "Over", "Account"]
        + (["First", "Last"] if st.verbose() else []),
        [[talk.client, talk.server, talk.interface, talk.purpose or "-", st.count(talk.call_count) if talk.call_count else st.dim("bound only"),
          st.count(talk.sealed_count) if talk.sealed_count else "-", _refused(talk),
          st.top(talk.operations, None) if st.verbose() else st.several(talk.operations, 3) or "-", st.several(talk.ways) or "-",
          st.several(talk.accounts) or "-"]
         + ([st.ts(talk.first_seen), st.ts(talk.last_seen)] if st.verbose() else []) for talk in summary.talks],
        align="llllrrllllll", noun="row", spare=("Sealed", "Refused", "Account"), keep=("Interface",),
        below={"Operations": [st.top(talk.operations, 6) for talk in summary.talks], "Account": (), "Over": ()},
    ))
    rep.section("Services looked up", st.table(
        ["Client", "Server", "Asked for", "For", "Times", "Told", "First"],
        [[row.client, row.server, row.interface, row.purpose or "-", st.count(row.query_count), st.several(row.ports, 2), st.ts(row.first_seen)]
         for row in summary.endpoints],
        align="llllrll", noun="row",
    ), detail=True)

    host = st.focus_host(findings)
    over_smb = any(way.startswith(("pipe", "a pipe")) for talk in summary.talks for way in talk.ways)
    made_services = any(act.what.startswith(("Service", "Created")) for act in summary.acts)
    material = st.material(findings)
    rep.chain(
        (f"--timeline -ip {host}", "what it did before and after") if host and material else None,
        ("--smb", "the shares and files of the same sessions") if over_smb or made_services else None,
        ("--wmic", "what the calls of WMI did") if summary.wmi_calls else None,
        ("--creds", "the logons, and what they give away") if any(talk.accounts for talk in summary.talks) else None,
        ("--scan", "whether the same client asked many hosts") if any(act.what == "Services listed" for act in summary.acts) else None,
    )
    return rep.render()
