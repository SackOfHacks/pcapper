"""``--overview``: what the capture is, what happened in it by time, what stands
out, the hosts to look at first and the protocols with the report that shows
each. ``-v`` lists every step, finding, host and protocol."""

from __future__ import annotations

import textwrap

from ..coloring import severity_rank
from ..overview import OverviewHost, OverviewSummary
from ..story import Step, Story
from ..threats import flag_of, hosts_of
from . import _style as st
from .protocols import protocol_table, shown_by
from .threats import controllers_named, told_by

_IOT = frozenset({"MQTT", "CoAP"})  # used in offices and homes too
_SHOWN_FINDINGS = 8
_SHOWN_STEPS = 8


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


def _brief(text: str, room: int = 70) -> str:
    """The beginning of a detail, cut where a part of it ends."""
    if len(text) <= room:
        return text
    begun = text[:room]
    if begun.count('"') % 2 and begun.rindex('"') < room - 12:  # what somebody ran, say: its beginning tells more than nothing
        return f'{st.cut(text, room - 1)}"'
    if " (" in begun and begun.rindex(" (") > begun.rfind(")"):
        return begun[: begun.rindex(" (")].rstrip(",:")
    at = max(begun.rfind(mark) for mark in (", ", ": ", " ("))
    return begun[:at] if at >= 20 else st.cut(text, room)


def _step(step: Step, when: str) -> list[str]:
    """``12:54:41Z  a got a file from b: executable received from a public host, 8.exe``;
    of several findings the first has its detail behind it in brackets."""
    first, *others = step.what or ("",)
    alone = not [text for text in others if text != "no answer captured"]
    detail = step.detail if st.verbose() else _brief(step.detail, 70 if alone else 45)
    if detail:
        first = f"{first}, {detail}" if alone else f"{first} ({detail})"
    room = st.LINE_WIDTH - len(when) - 4
    said = st.plain(f"{step.text}: {', '.join([first, *others])}" if first else step.text)
    head, *more = textwrap.wrap(said, room, break_long_words=False, break_on_hyphens=False) or [""]
    paint = st.bad if st.sev_rank(step.severity) >= 3 else st.caution
    return [f"  {paint(when)}  {head}", *(" " * (len(when) + 4) + line for line in more)]


def _story(story: Story, days: int) -> list[str]:
    """The setting, the steps with their times, and what it comes to. The
    default view keeps the gravest steps."""
    steps = list(story.steps)
    if not st.verbose() and len(steps) > _SHOWN_STEPS:
        kept = {id(step) for step in sorted(steps, key=lambda step: -st.sev_rank(step.severity))[:_SHOWN_STEPS]}
        steps = [step for step in steps if id(step) in kept]
    # The day stands in the headline; here only when there are several.
    times = [st.ts(step.ts) if step.ts else "" for step in steps]
    times = [when if days > 1 or st.verbose() else when.partition("T")[2] for when in times]
    width = max(map(len, times), default=0)
    lines = [f"  {line}" for text in story.setting for line in textwrap.wrap(text, st.LINE_WIDTH - 2, break_long_words=False, break_on_hyphens=False)]
    for step, when in zip(steps, times):
        lines += _step(step, when.ljust(width))
    if len(steps) < len(story.steps):
        lines.append(st.more(len(story.steps) - len(steps), "step"))
    return lines + [f"  {line}" for text in story.ending
                    for line in textwrap.wrap(text, st.LINE_WIDTH - 2, break_long_words=False, break_on_hyphens=False)]


def _hosts(summary: OverviewSummary) -> list[str]:
    detail = st.verbose()
    return st.table(
        ["Host", "Findings", "Role", "Name", "System", "Serves", "Sent", "Received"] + (["First", "Last"] if detail else []),
        [[host.address, _findings_cell(host), _role(host), (", ".join(host.names) if detail else "".join(host.names[:1])) or "-",
          host.system or "-", st.listing(host.serves, 4) or "-",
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
    days = len({st.ts(ts)[:10] for ts in (summary.first_seen, summary.last_seen) if ts})
    rep.section("What happened", _story(summary.story, days))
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
