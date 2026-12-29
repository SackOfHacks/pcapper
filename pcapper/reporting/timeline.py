"""--timeline: the findings that name the host, then what it did and what was
done to it, in time order. The default view keeps the events that say most;
-v lists them all."""

from __future__ import annotations

import math
from collections import Counter

from ..timeline import TimelineEvent, TimelineSummary
from ..utils import count_hosts, is_public_ip, sparkline
from . import _style as st

EVENT_ROWS = 60


def _bars(summary: TimelineSummary) -> str:
    """The host's packets over time: ``▂▁█▁ one bar: 2m 13s``."""
    if not summary.activity or not summary.duration:
        return ""
    first, last = min(summary.activity), max(summary.activity)
    wide = max(1, math.ceil((last - first + 1) / summary.bins))
    bars = [0] * ((last - first) // wide + 1)
    for number, packets in summary.activity.items():
        bars[(number - first) // wide] += packets
    return f"activity {sparkline(bars)} one bar: {st.duration(wide * summary.span)}" if len(bars) > 2 else ""


def _peer(event: TimelineEvent) -> str:
    return f"{'<-' if event.inbound else '->'} {event.peer}" if event.peer else "-"


def _detail(event: TimelineEvent, summary: TimelineSummary) -> str:
    """What happened, behind the peer's name where that says more: its own
    one in the network, the whole one outside."""
    address = event.peer if event.peer in summary.peer_names else event.peer.rpartition(":")[0]
    names = summary.peer_names.get(address) if event.category in ("Connection", "Remote access") else None
    named = "" if not names else names[0] if st.verbose() or is_public_ip(address) else names[0].partition(".")[0]
    return st.join([named, event.detail], ", ") or "-"


def _chosen(events: list[TimelineEvent], most: int) -> list[TimelineEvent]:
    """The events that say most, in time order."""
    if st.verbose() or len(events) <= most:
        return events
    places = sorted(range(len(events)), key=lambda at: (events[at].weight, at))[:most]
    return [events[at] for at in sorted(places)]


def render_timeline_summary(summary: TimelineSummary, limit: int = EVENT_ROWS, verbose: bool = False) -> str:
    host = summary.target_ip
    rep = st.Report("TIMELINE", summary.path)
    findings = [st.finding(row) for row in summary.detections]
    if not summary.total_packets and not findings and not summary.events:
        return rep.absent(f"packet from or to {host}", summary.errors)
    grave = [finding for finding in findings if st.sev_rank(finding.severity) >= 2]
    low = [finding for finding in findings if st.sev_rank(finding.severity) < 2]
    count = st.finding_count(grave)
    if grave:
        worst = st.worst(grave)
        start = next(finding for finding in grave if st.sev_rank(finding.severity) == worst)
        when = f" at {st.ts(start.ts)}" if start.ts is not None else ""
        rep.headline(start.severity, f"{st.plural(count, 'finding')} {'names' if count == 1 else 'name'} {host} · {start.title}{when}")
    else:
        rep.headline("low" if low else None, (f"nothing grave names {host}" if low else f"no finding names {host}") + (" among these events" if summary.kinds else ""))
    rep.scope(summary.kinds)
    inside, public = count_hosts(summary.peers)
    rep.scope(st.join([
        host, *summary.names[:2], *summary.macs[:1], st.plural(summary.total_packets, "packet"), st.size(summary.total_bytes),
        st.duration(summary.duration) if summary.duration else "", st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    who = [f"{st.count(number)} {kind}" for number, kind in ((inside, "internal"), (public, "public")) if number]
    rep.scope(st.join([f"{' and '.join(who)} {st.noun_for(public or inside, 'peer')}" if who else "", _bars(summary)]))
    rep.errors(summary.errors)
    rep.findings(grave, keep_order=True)
    rep.section("Low severity", st.findings_block(low, keep_order=True), detail=True)

    shown = _chosen(summary.events, limit)
    lines = []
    if summary.events:
        marked = any(event.finding for event in shown)
        said = [f"the {st.count(len(shown))} of {st.count(len(summary.events))} events that say most" if len(shown) < len(summary.events)
                else st.plural(len(summary.events), "event"), "-> to the peer, <- from it", "! the peer stands in a HIGH finding" if marked else ""]
        lines.append("  " + st.dim(st.join(said)))
    lines += st.table(
        ["Time", "Last", "Packet", "", "What", "Peer", "Times", "Detail"],
        [[st.ts(event.ts), st.ts(event.last) if verbose and event.last is not None else "-", st.count(event.packet) if event.packet else "-",
          st.bad("!") if event.finding else "", (st.bad if event.finding else st.strong if event.weight == 0 else str)(event.what),
          st.external(_peer(event)) if is_public_ip(event.peer.partition(":")[0]) else _peer(event), st.count(event.count) if event.count > 1 else "-",
          _detail(event, summary)] for event in shown],
        align="llrlllrl", widths=(None, None, None, None, 30, 30, None, None), max_rows=None, spare=("Last", "Packet", "", "Times"), keep=("Time", "What", "Peer"))
    if len(shown) < len(summary.events):
        lines.append(st.more(len(summary.events) - len(shown), "event"))
    rep.section("Activity", lines)

    kinds = Counter(event.category for event in summary.events)
    rep.section("Events by kind", st.table(["Kind", "Events"], [[name, st.count(number)] for name, number in kinds.most_common()], align="lr", noun="kind"), detail=True)
    rep.section("Peers", st.table(
        ["Peer", "Name", "Packets"], [[peer, st.listing(summary.peer_names.get(peer, []), 2) or "-", st.count(packets)] for peer, packets in summary.peers.most_common()],
        align="llr", noun="peer", spare=("Name",)), detail=True)
    rep.chain(
        (f"--hostdetails -ip {host}", "who the host is, what it serves and whom it talks to"),
        (f"--files -ip {host}", "its files with their hashes") if kinds["File Transfer"] else None,
        (f"--dnsqueries -ip {host}", "each of its lookups with the answer") if kinds["DNS"] else None,
        ("--compromised", "the hosts that the findings accuse") if grave else None,
    )
    return rep.render()
