"""``--threats``: every finding of every report, once, the worst first.

Default view: the verdict with the host most findings name, the findings from
MEDIUM up with the report that holds the evidence of each, and how many each
report has. ``-v`` lists every occurrence with its evidence, and the
low-severity findings."""

from __future__ import annotations

from collections import Counter, defaultdict

from ..coloring import severity_rank
from ..threats import ThreatSummary, flag_of, hosts_of, sources
from . import _style as st


def told_by(row: dict[str, object]) -> st.Finding:
    """A finding with the report that tells of it in front of its detail."""
    found = st.finding(row)
    found.detail = f"{row.get('source')}: {found.detail}" if found.detail else str(row.get("source") or "")
    return found


def controllers_named(summary: ThreatSummary, rows: list[dict[str, object]]) -> str:
    """The domain controllers the findings name, with how many findings each."""
    named = Counter()  # type: ignore[var-annotated]
    for _title, hosts in {(str(row["summary"]), frozenset(hosts_of(row))) for row in rows}:
        named.update(host for host in hosts if host in summary.domain_controllers)
    return ", ".join(
        " ".join(filter(None, (host, name and f"({name})"))) + f" stands in {st.plural(n, 'finding')}"
        for host, n in named.most_common(3) for name in [summary.domain_controllers[host]])


def _reports(rows: list[dict[str, object]]) -> list[str]:
    """How many findings each report has, by severity, and the flag that
    prints it."""
    titles: dict[str, dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))
    for row in rows:
        titles[str(row["source"])][severity_rank(row["severity"])].add(str(row["summary"]))
    grades = ((4, "Critical"), (3, "High"), (2, "Medium"), (1, "Low"))
    ordered = sorted(titles.items(), key=lambda pair: ([-len(pair[1][rank]) for rank, _word in grades], pair[0]))
    return st.table(
        ["Report", *(word for _rank, word in grades), "Shown by"],
        [[name, *(st.count(len(found[rank])) if found[rank] else "-" for rank, _word in grades), flag_of(name) or "-"]
         for name, found in ordered],
        align="lrrrrl", spare=tuple(word for _rank, word in grades), noun="report")


def render_threats_summary(summary: ThreatSummary, verbose: bool = False) -> str:
    del verbose  # the CLI sets it for every report (_common.set_verbose_output)
    rep = st.Report("Threats", summary.path)
    rows = summary.detections
    findings = [told_by(row) for row in rows]
    scope = st.join([
        st.plural(summary.total_packets, "packet"),
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ])
    if findings:
        reports = {str(row["source"]) for row in rows}
        focus = st.focus_host(findings)
        naming = st.finding_count(found for found, row in zip(findings, rows) if focus and focus in hosts_of(row))
        rep.headline(findings[0].severity, st.join([
            f"{st.plural(st.finding_count(findings), 'finding')} in {st.plural(len(reports), 'report')}",
            st.naming(naming, st.finding_count(findings), focus),
        ]), scope)
    else:
        rep.headline(None, f"no findings in {st.plural(len(sources()), 'report')}", scope)
    if summary.ot_protocol_counts:
        rep.scope("OT protocols: " + st.top(summary.ot_protocol_counts, None if st.verbose() else 6))
    controllers = controllers_named(summary, rows)
    if controllers:
        rep.note("DC", f"domain controller {controllers}")
    rep.errors(summary.errors)

    # Low-severity findings are left to their reports, unless there is
    # nothing else to show or -v asks for all.
    worth = [found for found in findings if severity_rank(found.severity) >= 2]
    shown_findings = findings if st.verbose() or not worth else worth
    severe = st.finding_count(found for found in shown_findings if severity_rank(found.severity) >= 3)
    rep.findings(shown_findings, keep_order=True, max_groups=max(12, severe))
    left = st.finding_count(findings) - st.finding_count(shown_findings)
    if left:
        rep.section("Low severity", [st.more(left, "low-severity finding")])
    rep.section("Reports", _reports(rows))

    host = st.focus_host(findings)
    rep.chain(
        ("--compromised", "the hosts these findings accuse, and in which order it happened") if worth else None,
        (f"--timeline -ip {host}", "what the host in most findings did") if host else None,
        ("--mitre", "the findings by ATT&CK tactic and technique") if any(row.get("attack") for row in rows) else None,
        *((f"{flag_of(row['source'])}", f"the evidence for: {row['summary']}") for row in rows[:3] if flag_of(row["source"])),
    )
    return rep.render()
