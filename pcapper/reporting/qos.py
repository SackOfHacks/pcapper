"""Rendered output for --qos: the priorities that packets ask for, who asks for
which traffic, and where the network changed them."""

from __future__ import annotations

from collections import Counter

from ..qos import QosSummary
from ..utils import ip_object
from . import _style as st


def _marks(marks: Counter[str]) -> str:
    """"EF" when a side always sets it, "EF 98.0%, none 2.0%" otherwise."""
    total = sum(marks.values())
    if not total:
        return "-"
    if len(marks) == 1:
        return next(iter(marks))
    ranked = sorted(marks.items(), key=lambda kv: (-kv[1], kv[0]))
    return st.listing([f"{name} {st.share(count, total)}" for name, count in ranked], None if st.verbose() else 3)


def render_qos_summary(summary: QosSummary, verbose: bool = False) -> str:
    rep = st.Report("QoS", summary.path)
    if not summary.marked_packets and not summary.changes and not summary.congested_packets:
        return rep.absent("priority marks", summary.errors)
    parts = [f"{st.share(summary.marked_packets, summary.total_packets)} of the packets ask for a priority" if summary.marked_packets
             else "no packet asks for a priority",
             "the network changes marks on the way" if summary.changes else "",
             "a queue on the way was full" if summary.congested_packets else ""]
    rep.headline(False, st.join(parts, ", "), st.join([
        f"{st.count(summary.marked_packets)} of {st.plural(summary.total_packets, 'packet')} marked",
        f"{st.count(summary.able_packets)} understand congestion marks (ECN)" + (f", {st.count(summary.congested_packets)} got one"
                                                                                 if summary.congested_packets else "")
        if summary.able_packets else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.section("Marks", st.table(
        ["Kind", "Mark", "Number", "Meant for", "Packets", "Share", "Size", "Senders", "Mostly"],
        [[row.kind, row.name if row.name != str(row.value) else "-", row.value, row.meant_for, st.count(row.packets),
          st.share(row.packets, summary.total_packets),
          st.size(row.bytes), st.count(len(row.senders)), st.several(row.senders)] for row in summary.marks],
        align="llrlrrrrl", noun="mark", spare=("Mark",),
    ))
    rep.section("Who asks for what", st.table(
        ["Client", "Server", "Service", "Client's marks", "Server's marks", "Packets", "First"] + (["Last"] if st.verbose() else []),
        [[row.client, row.server, row.service, _marks(row.client_marks), _marks(row.server_marks),
          st.count(sum(row.client_marks.values()) + sum(row.server_marks.values())), st.ts(row.first_seen)]
         + ([st.ts(row.last_seen)] if st.verbose() else []) for row in summary.talks],
        align="lllllrll", noun="talk", below={"First": (), "Packets": ()},
    ))
    rep.section("Changed on the way", st.table(
        ["Sender", "Receiver", "Sent as", "Arrived as", "Seen", "Packets", "First"],
        [[row.sender, row.receiver, row.sent, row.arrived, row.where, st.count(row.packets), st.ts(row.first_seen)] for row in summary.changes],
        align="lllllrl", noun="change", below={"First": ()},
    ))
    rep.section("Full queues on the way", st.table(
        ["Flow", "Marked packets"], [[flow, st.count(count)] for flow, count in summary.congested.most_common()], align="lr", noun="flow"))
    talk = next(iter(summary.talks), None)
    rep.chain(
        (f"--timeline -ip {talk.client}", "what the host with the most marked traffic did") if talk and ip_object(talk.client) else None,
        ("--health", "what got lost or had to wait"),
        ("--voip", "how good the calls were") if any(row.service in ("SIP", "SIP-TLS") for row in summary.talks) else None,
        ("--vlan", "the networks behind the tags") if any(row.kind == "VLAN priority" for row in summary.marks) else None,
    )
    return rep.render()
