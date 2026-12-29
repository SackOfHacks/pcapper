"""The report of IEC 61850 Sampled Values: findings, and which merging unit
publishes which stream."""

from __future__ import annotations

from ..sv import SvStream, SvSummary
from . import _style as st
from ._kv import findings_for


def _rate(row: SvStream) -> str:
    seconds = (row.last_seen or 0.0) - (row.first_seen or 0.0)
    return f"{(row.sample_count - 1) / seconds:,.0f}/s" if seconds > 0 and row.sample_count > 1 else "-"


def render_sv_summary(summary: SvSummary, verbose: bool = False) -> str:
    rep = st.Report("Sampled Values", summary.path)
    findings = findings_for(summary)
    if not summary.sv_packets and not st.material(findings):
        return rep.absent("Sampled Values traffic", summary.errors)
    severity, text = st.verdict(findings, high="samples that the merging unit didn't send", medium="sampled values to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.sv_packets, "frame") + " of sampled values", st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rows = summary.streams
    rep.scope(st.join([
        f"{st.plural(len({row.publisher for row in rows}), 'publisher')} -> {st.plural(len({row.group for row in rows}), 'group')}",
        st.plural(len({(row.sv_id, row.app_id) for row in rows}), "stream"), st.plural(sum(row.sample_count for row in rows), "sample"),
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Streams", st.table(
        ["Stream", "Publisher", "Group", "APPID", "Mark", "Data set", "Samples", "Rate", "Missing", "Timed by", "First", "Last"],
        [[row.sv_id, row.publisher, row.group, row.app_id, row.marks or "-", row.dataset or "-", st.count(row.sample_count), _rate(row),
          st.count(row.missing_count) if row.missing_count else "-", ", ".join(row.sync) or "-", st.ts(row.first_seen), st.ts(row.last_seen)] for row in rows],
        align="llllllrrrlll", noun="stream", spare=("Mark", "Data set", "Missing"), keep=("Stream",), below={"First": (), "Last": ()},
    ))
    rep.chain(("--goose", "what the devices on the same network tell each other"), ("--ptp", "the clocks that time the samples"))
    return rep.render()
