"""The report of PTP: findings, the grandmasters and how far their time is
off, settings that were changed, and the clocks that take part."""

from __future__ import annotations

from ..ptp import PtpSummary
from ..utils import is_valid_ip
from . import _style as st
from ._kv import findings_for
from ._ot import changes_section


def _off(seconds: float) -> str:
    if abs(seconds) < 0.0005:
        return "-"
    return f"{st.duration(abs(seconds))} {'ahead' if seconds > 0 else 'behind'}"


def render_ptp_summary(summary: PtpSummary, verbose: bool = False) -> str:
    rep = st.Report("PTP", summary.path)
    findings = findings_for(summary)
    if not summary.ptp_packets and not st.material(findings):
        return rep.absent("PTP traffic", summary.errors)
    severity, text = st.verdict(findings, high="the time of a domain was changed", medium="PTP clocks to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.ptp_packets, "PTP message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        st.plural(len({row.identity.partition("-")[0] for row in summary.clocks}), "clock"), st.plural(len({row.domain for row in summary.clocks}), "domain"),
        st.plural(len({row.identity for row in summary.grandmasters}), "grandmaster"),
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    changes_section(rep, summary.actions)
    rep.section("Grandmasters", st.table(
        ["Domain", "Grandmaster", "Announced by", "Rank", "Time from", "Time to the capture", "Announced", "First", "Last"],
        [[row.domain, row.identity, st.several(row.announcers), row.rank, row.time_source, _off(row.apart[0]) if row.apart else "-",
          st.count(row.announce_count), st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.grandmasters],
        align="llllllrll", noun="grandmaster", spare=("Time to the capture",), below={"First": (), "Last": ()},
    ))
    rep.section("Clocks", st.table(
        ["Address", "Clock", "Domain", "Role", "Sent", "First", "Last"],
        [[row.address, row.identity, row.domain, row.role, ", ".join(f"{name} {st.count(count)}" for name, count in row.messages.most_common()),
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.clocks],
        align="lllllll", noun="clock", below={"First": (), "Last": ()},
    ))
    host = st.focus_host(findings) or next((row.address for row in summary.clocks if is_valid_ip(row.address)), "")
    rep.chain(
        (f"--hostdetails -ip {host}", "what else that clock did") if host and st.material(findings) else None,
        ("--ntp", "the other clocks of the network"),
        ("--sv", "the samples that these clocks time"),
    )
    return rep.render()
