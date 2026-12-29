"""--mitre: the findings of all reports by ATT&CK tactic and technique."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from ..mitre import KILL_CHAIN, MitreSummary, TechniqueUse
from ..threats import flag_of
from . import _style as st


def _told(use: TechniqueUse) -> str:
    """"Credential Access · ARP poisoning ×2, SMB relay · --arp, --smb"."""
    titles = Counter(finding.title for finding in use.findings)
    flags = dict.fromkeys(filter(None, (flag_of(finding.source) for finding in use.findings)))
    return st.folded(st.join([" / ".join(use.tactics[:2]), "; ".join(title + (f" ×{count:,}" if count > 1 else "") for title, count in titles.most_common()), ", ".join(flags)]))


def _hosts(hosts: Iterable[str]) -> str:
    hosts = list(hosts)
    return hosts[0] + (f" +{len(hosts) - 1}" if len(hosts) > 1 else "") if hosts else "-"


def render_mitre_summary(summary: MitreSummary, verbose: bool = False) -> str:
    rep = st.Report("MITRE ATT&CK", summary.path)
    uses = summary.uses
    done, openings = [use for use in uses if not use.is_opening], [use for use in uses if use.is_opening]
    named = len({(finding.title, finding.detail, finding.ts, *finding.by, *finding.on) for use in uses for finding in use.findings})
    scope = st.join([
        f"{st.count(named)} of {st.plural(summary.finding_count, 'finding')} {'names' if named == 1 else 'name'} a technique" if named
        else f"{st.plural(summary.finding_count, 'finding')}, none of which names a technique" if summary.finding_count else "no findings",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
        f"ATT&CK v{summary.enterprise_version}" + (f", ICS v{summary.ics_version}" if summary.ics_version != summary.enterprise_version else ""),
    ])
    if done:
        seen = {use.tactics[0] for use in done}
        worst = max(done, key=lambda use: st.sev_rank(use.severity)).severity
        rep.headline(worst, f"{st.plural(len(done), 'technique')} of {st.plural(len(seen), 'tactic')}", scope)
        rep.scope(" -> ".join(sorted(seen, key=KILL_CHAIN.index)))
    else:
        rep.headline(None, "no technique seen in use" + (f", {st.plural(len(openings), 'opening')}" if openings else ""), scope)
    rep.errors(summary.errors)

    def table(rows: list[TechniqueUse], first: str) -> list[str]:
        return st.table(
            ["Technique", "Severity", "Findings", first, "On", "First"],
            [[f"{use.technique_id} {use.technique}", st.badge(use.severity), st.count(len(use.findings)),
              _hosts(use.by), _hosts(use.on), st.ts(use.first_seen) if use.first_seen else "-"] for use in rows],
            align="llrlll", max_rows=None, noun="technique", keep=("Technique",), beneath=[_told(use) for use in rows], below={"First": ()},
        )

    rep.section("Techniques", table(done, "By"))
    rep.section("Openings: nobody was seen using them", table(openings, "From"))
    hosts = summary.host_tactics
    rep.section("Hosts", st.table(
        ["Host", "Name", "Tactics"], [[host, summary.names.get(host, "-"), ", ".join(names)] for host, names in hosts.items()],
        align="lll", noun="host", spare=("Name",),
    ))
    rep.section("Findings", st.table(
        ["Technique", "Severity", "Finding", "By", "On", "Time", "Detail"],
        [[finding.technique_id, st.badge(finding.severity), finding.title, _hosts(finding.by), _hosts(finding.on),
          st.ts(finding.ts) if finding.ts else "-", finding.detail or "-"] for use in uses for finding in use.findings],
        align="lllllll", max_rows=None,
    ), detail=True)
    worst_use = max(done, key=lambda use: st.sev_rank(use.severity), default=None)
    flag = flag_of(worst_use.findings[0].source) if worst_use else ""
    rep.chain(
        ("--compromised", "the hosts behind it, and what happened to each in order") if done else None,
        (flag, f"the evidence for: {worst_use.findings[0].title}") if flag and worst_use else None,
        ("--threats", "every finding, also those without a technique") if summary.finding_count else None,
    )
    return rep.render()
