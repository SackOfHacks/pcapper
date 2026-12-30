"""Rendered output for --ioc: which indicators of the user's own list were seen,
with whom, when, how and how often, and which weren't."""

from __future__ import annotations

from ..ioc import KINDS, IocSummary, Sighting
from . import _style as st
from ._kv import findings_for

_FLAGS = {"file hash": "--files", "TLS fingerprint": "--tls", "mail address": "--email", "link": "--webrequests", "domain": "--dns"}


def _how(row: Sighting) -> str:
    answer = "" if row.answered is None or row.how in ("came in", "looked up") and row.answered else "" if row.answered else ", no answer"
    return row.how + answer


def render_ioc_summary(summary: IocSummary) -> str:
    rep = st.Report("Listed indicators", summary.path)
    findings = findings_for(summary)
    listed = len(summary.indicators)
    if not listed:
        return rep.absent("indicators to look for", summary.errors)
    seen = summary.seen
    severity, text = st.verdict(findings, high="hosts had to do with listed indicators", medium="traces of listed indicators",
                                low="listed indicators only named", clean="none of the listed indicators seen")
    kinds = {kind: sum(item.kind == kind for item in summary.indicators) for kind in KINDS}
    rep.headline(severity, text, st.join([
        f"{len(seen):,} of {st.plural(listed, 'indicator')} seen", f"{st.plural(summary.total_packets, 'packet')} read",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope("the list: " + ", ".join(st.plural(count, kind, "file hashes" if kind == "file hash" else None) for kind, count in kinds.items()
                                       if count))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Indicators seen", st.table(
        ["Indicator", "Host", "How", "Seen as", "Times", "Packet", "First", "Last"],
        [[row.indicator, row.host, _how(row), row.seen_as or "-", st.count(row.count), st.count(row.packet), st.ts(row.first_seen),
          st.ts(row.last_seen)]
         for row in summary.sightings],
        align="llllrrll", noun="sighting", spare=("Seen as",),
    ))
    rep.section("Not seen", st.table(
        ["Indicator", "Kind", "Source"], [[item.value, item.kind, item.source or "-"] for item in summary.indicators if item.value not in seen],
        noun="indicator", spare=("Source",),
    ), detail=True)
    host = st.focus_host(findings)
    kind = next((row.kind for row in summary.sightings if row.kind in _FLAGS), "")
    rep.chain(
        (f"--hostdetails -ip {host}", "everything about the host behind the findings") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
        (_FLAGS[kind], "the traffic with it") if kind else None,
    )
    return rep.render()
