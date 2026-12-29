"""Rendered output for CIP: what was done to the controllers, what they were
asked for and answered, and the tags that were written."""

from __future__ import annotations

from ..cip import CIPAnalysis
from . import _style as st
from ._kv import findings_for
from ._ot import changes_section, requests_section, timeline_step


def render_cip_summary(summary: CIPAnalysis) -> str:
    rep = st.Report("CIP", summary.path)
    if not summary.requests and not summary.lone_answers:
        return rep.absent("CIP requests", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="controllers were changed or exposed", medium="CIP activity to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.requests, "CIP request"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(len(summary.client_ips), 'client')} -> {st.plural(len(summary.server_ips), 'device')}",
        f"{st.count(summary.refused)} refused" if summary.refused else "none refused" if summary.requests else "",
        f"{st.count(summary.unanswered)} without a captured answer" if summary.unanswered else "",
        f"{st.plural(summary.lone_answers, 'answer')} without a captured request" if summary.lone_answers else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    changes_section(rep, summary.actions)
    rep.section("Engineering software", st.table(
        ["Client", "Device", "User", "Computer", "Program", "First"],
        [[row.client, row.device, row.user, row.station or "-", row.program or "-", st.ts(row.first_seen)] for row in summary.engineers],
        align="llllll", noun="logon",
    ))
    written = [row for row in summary.tags if row.write_count]
    rep.section("Tags written", st.table(
        ["Tag", "Device", "Writes", "Refused", "Values", "By", "Last"],
        [[row.name, row.device, st.count(row.write_count), st.count(row.refused_count) if row.refused_count else "-",
          st.several(row.values, 2), st.several(row.clients), st.ts(row.last_seen)] for row in written],
        align="llrrlll", noun="tag", spare=("Refused", "Values"),
    ))
    requests_section(rep, summary.operations)
    rep.section("Tags read", st.table(
        ["Tag", "Device", "Reads", "Refused", "By", "First", "Last"],
        [[row.name, row.device, st.count(row.read_count), st.count(row.refused_count) if row.refused_count else "-", st.several(row.clients),
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.tags if row.read_count],
        align="llrrlll", noun="tag", spare=("Refused",),
    ), detail=True)
    host = st.focus_host(findings, exclude=summary.server_ips)
    rep.chain(
        ("--enip", "the devices with what they say they are, sessions and I/O connections"),
        (f"--hostdetails -ip {host}", "what else that host did") if host else None,
        ("--ot-commands", "every protocol's commands that change a device"),
        timeline_step(summary, host, "the changes among everything else"),
    )
    return rep.render()
