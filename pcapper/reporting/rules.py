"""Rendered output for --rules: the findings that the user's rules match, graded
as the rules say, and how often each rule did."""

from __future__ import annotations

from ..rules import RulesSummary
from . import _style as st


def render_rules_summary(summary: RulesSummary) -> str:
    if not summary:
        return ""
    rep = st.Report("Rules", summary.path)
    scope = st.join([f"{st.plural(summary.total_rules, 'rule')} applied to {st.plural(summary.findings_seen, 'finding')}"])
    if summary.hits:
        matched = sum(hit.count for hit in summary.hits)
        rep.headline(summary.hits[0].severity, f"{st.plural(matched, 'match', 'matches')} of {st.plural(len(summary.hits), 'rule')}", scope)
    else:
        rep.headline(False, "no rule matched" if summary.findings_seen else "nothing to judge: no report of this run found anything", scope)
    rep.errors(summary.errors)
    rep.findings([st.finding(row) for row in summary.detections])
    rep.section("Rules", st.table(
        ["Severity", "Rule", "Matches", "Findings of"],
        [[st.badge(hit.severity), hit.title, st.count(hit.count), st.listing(hit.sources, 6)] for hit in summary.hits],
        align="llrl", max_rows=None, noun="rule",
    ), detail=True)
    rep.section("Rules without a match", st.bullets(summary.silent, max_items=None), detail=True)
    if not summary.findings_seen:
        rep.chain(("--threats --rules PACK", "the rules applied to everything pcapper finds"))
    return rep.render()
