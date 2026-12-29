"""``--overview``: what the capture is, what stands out in it, the hosts to look
at first and the protocols with the report that shows each. ``-v`` lists every
finding, host and protocol."""

from __future__ import annotations

from ..coloring import severity_rank
from ..overview import OverviewHost, OverviewSummary
from ..threats import flag_of, hosts_of
from . import _style as st
from .protocols import protocol_table, shown_by
from .threats import controllers_named, told_by

_IOT = frozenset({"MQTT", "CoAP"})  # used in offices and homes too
_SHOWN_FINDINGS = 8


def _kind(summary: OverviewSummary) -> str:
    spoken = set(summary.ot_protocols)
    return "OT/ICS capture" if spoken - _IOT else "IT/IoT capture" if spoken else "IT/enterprise capture"


def _findings_cell(host: OverviewHost) -> str:
    """``6 high +11``: how many of the worst grade, and how many others."""
    ranked = sorted(host.finding_counts.items(), key=lambda pair: -severity_rank(pair[0]))
    if st.verbose():
        return ", ".join(f"{n} {st.sev_code(severity).lower()}" for severity, n in ranked) or "-"
    rest = sum(n for _severity, n in ranked[1:])
    return f"{ranked[0][1]} {st.sev_code(ranked[0][0]).lower()}" + (f" +{rest}" if rest else "") if ranked else "-"


def _role(host: OverviewHost) -> str:
    return st.join([host.side if host.side == "public" else "", host.role if host.role != "-" else ""], " ") or "-"


def _hosts(summary: OverviewSummary) -> list[str]:
    detail = st.verbose()
    return st.table(
        ["Host", "Findings", "Role", "Name", "System", "Serves", "Sent", "Received"] + (["First", "Last"] if detail else []),
        [[host.address, _findings_cell(host), _role(host), (", ".join(host.names) if detail else "".join(host.names[:1])) or "-", host.system or "-", st.listing(host.serves, 4) or "-",
          st.size(host.sent_bytes), st.size(host.received_bytes)]
         + ([st.ts(host.first_seen), st.ts(host.last_seen)] if detail else []) for host in summary.hosts],
        align="llllllrrll", max_rows=st.DEFAULT_ROWS, widths=(None, None, None, 34, 28, 22), noun="host",
        spare=("Name", "System", "Serves", "Findings"),
    )


def render_overview_summary(summary: OverviewSummary) -> str:
    rep = st.Report("Overview", summary.path)
    if not summary.total_packets:
        return rep.absent("packets", summary.errors)
    rows = summary.threats.detections
    findings = [told_by(row) for row in rows]
    scope = st.join([
        _kind(summary), st.plural(summary.total_packets, "packet"), st.size(summary.total_bytes),
        st.duration(summary.last_seen - summary.first_seen) if summary.first_seen is not None and summary.last_seen is not None else "",
        f"{st.plural(len(summary.hosts), 'host')} ({summary.internal_host_count:,} internal, {summary.public_host_count:,} public)",
        f"{summary.silent_count:,} silent" if summary.silent_count else "",
    ])
    focus = st.focus_host(findings)
    if findings:
        naming = st.finding_count(found for found, row in zip(findings, rows) if focus and focus in hosts_of(row))
        rep.headline(findings[0].severity, st.join([
            st.plural(st.finding_count(findings), "finding"), st.naming(naming, st.finding_count(findings), focus)]), scope)
    else:
        rep.headline(None, "no findings", scope)
    if summary.first_seen:
        rep.scope(st.ts_range(summary.first_seen, summary.last_seen))
    if summary.ot_protocols:
        rep.scope("OT protocols: " + st.top(summary.ot_protocols, None if st.verbose() else 6))
    controllers = controllers_named(summary.threats, rows)
    if controllers:
        rep.note("DC", f"domain controller {controllers}")
    rep.errors(summary.errors)
    worth = st.finding_count(found for found in findings if severity_rank(found.severity) >= 2)
    rep.findings(findings, keep_order=True, max_groups=min(worth, _SHOWN_FINDINGS) or _SHOWN_FINDINGS, more_hint="--threats")
    rep.section("Hosts to look at" if any(host.finding_counts for host in summary.hosts) else "Hosts", _hosts(summary))
    rep.section("Protocols", protocol_table(summary.protocols))

    named = [name for name, _count in summary.protocols.port_protocols]
    ot_flags = [flag for flag in map(flag_of, summary.ot_protocols) if flag]
    rep.chain(
        ("--threats", "every finding with its evidence and the report it comes from") if findings else None,
        (f"--timeline -ip {focus}", "what the host in most findings did, in order") if focus else None,
        (f"--hostdetails -ip {focus}", "everything known about that host") if focus else None,
        (" ".join(dict.fromkeys(ot_flags[:3])), "the OT traffic, protocol by protocol") if ot_flags else None,
        ("--ot-commands", "who sent which command to which device") if set(summary.ot_protocols) - _IOT else None,
        *((shown_by(name), f"the {name} traffic") for name in named[:3] if shown_by(name)),
        ("--ips", "every host, its role and what it serves"),
    )
    return rep.render()
