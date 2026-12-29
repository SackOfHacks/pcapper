"""Rendered output for --health: where segments get lost, how long servers take,
whether control traffic keeps its cycle, and when it went wrong."""

from __future__ import annotations

from ..cycles import Cycle
from ..health import HealthSummary
from ..tcp_quality import ServiceTimes, TcpWay
from ..transport import size_stats
from ..utils import format_speed_bps
from . import _style as st
from ._kv import findings_for
from ._transport import outcome_text


def _waited(micros: float) -> str:
    return st.duration(micros / 1_000_000)


def _ends(way: TcpWay) -> tuple[str, str]:
    """Sender and receiver, with the port of the service at its end."""
    return (f"{way.sender}:{way.port}", way.receiver) if way.by_server else (way.sender, f"{way.receiver}:{way.port}")


def _losses(rep: st.Report, ways: list[TcpWay]) -> None:
    rows = [way for way in ways if way.again_count or way.missing_count or way.full_count or way.reordered_count or way.deserted_count]
    rep.section("Losses", st.table(
        ["Sender", "Receiver", "Segments", "Again", "Share", "Lost before", "Lost after", "Needless", "Overtaken", "Holes", "Fell silent",
         "Buffer full", "Stalled"],
        [[*_ends(way), st.count(way.segments), st.count(way.again_count), st.share(way.again_count, way.segments) if way.again_count else "-",
          st.count(way.unseen_count) if way.unseen_count else "-",
          st.count(way.again_count - way.unseen_count - way.needless_count) if way.again_count > way.unseen_count + way.needless_count else "-",
          st.count(way.needless_count) if way.needless_count else "-", st.count(way.reordered_count) if way.reordered_count else "-",
          st.count(way.missing_count) if way.missing_count else "-",
          st.count(way.deserted_count) if way.deserted_count else "-", st.count(way.full_count) if way.full_count else "-",
          st.duration(way.stalled) if way.stalled else "-"] for way in rows],
        align="llrrrrrrrrrrr", noun="direction",
        spare=("Again", "Share", "Lost before", "Lost after", "Needless", "Overtaken", "Holes", "Fell silent", "Buffer full", "Stalled"),
        below={"Overtaken": (), "Fell silent": ()},
    ))


def _waits(rep: st.Report, services: list[ServiceTimes]) -> None:
    rows = []
    for row in services:
        answers, opened = size_stats(row.replies), size_stats(row.handshakes)
        silent = row.requests - sum(row.replies.values()) if row.transport == "UDP" else row.silent_count + row.refused_count
        if not (row.replies or row.handshakes or silent or row.cut_count):
            continue
        rows.append([f"{row.server}:{row.port}", row.service or row.transport, st.count(len(row.clients)),
                     st.count(row.connections) if row.transport == "TCP" else "-", _waited(opened["p50"]) if row.handshakes else "-",
                     st.count(answers["count"]), _waited(answers["p50"]) if row.replies else "-", _waited(answers["p95"]) if row.replies else "-",
                     _waited(answers["max"]) if row.replies else "-", st.count(silent) if silent else "-",
                     st.count(row.cut_count) if row.cut_count else "-"])
    rep.section("Waiting times", st.table(
        ["Server", "Service", "Clients", "Connections", "Handshake", "Answers", "Median", "95% in", "Longest", "No answer", "Cut off"], rows,
        align="llrrrrrrrrr", noun="service", spare=("Connections", "Handshake", "No answer", "Cut off"), below={"Clients": ()},
    ))


def _cycles(rep: st.Report, cycles: list[Cycle]) -> None:
    rep.section("Control cycles", st.table(
        ["Protocol", "From", "To", "What", "Every", "95% within", "Longest", "At", "Late", "Turns"],
        [[row.protocol, row.sender, row.receiver, row.what, st.duration(row.every), "±" + st.duration(row.jitter),
          st.duration(row.longest[0][0]) if row.longest else "-", st.ts(row.longest[0][1]) if row.longest else "-",
          st.count(row.later_than(2)) if row.later_than(2) else "-", st.count(row.frames)] for row in cycles],
        align="llllrrrlrr", noun="cycle", spare=("Late",), below={"At": ()},
    ))


def _course(rep: st.Report, summary: HealthSummary) -> None:
    slices = summary.slices
    if len(slices) < 2:
        return
    lines = []
    for name, field, noun in (("Packets", "packets", "packet"), ("Sent again", "again_count", "segment"), ("Resets", "reset_count", "reset"),
                              ("Full buffers", "full_count", "time")):
        values = [getattr(one, field) for one in slices]
        if any(values):
            most = max(values)
            lines.append((name, f"{st.sparkline_of(values)}  up to {st.plural(most, noun)}, from {st.ts(slices[values.index(most)].start)}"))
    rep.section(f"Over time, by {st.duration(slices[0].seconds)}", st.kv(lines))


def render_health_summary(summary: HealthSummary) -> str:
    rep = st.Report("Health", summary.path)
    findings = findings_for(summary)
    if not summary.total_packets:
        return rep.absent("packets", summary.errors)
    segments, again = sum(way.segments for way in summary.ways), sum(way.again_count for way in summary.ways)
    severity, text = st.verdict(findings, high="somebody interferes with connections", medium="the network or a host on it has trouble",
                                clean="little gets lost, nothing is stuck" if again else "nothing gets lost or stuck", low="small trouble")
    seconds = summary.duration_seconds
    rep.headline(severity, text, st.join([
        st.plural(summary.total_packets, "packet"), st.size(summary.total_bytes), st.duration(seconds) if seconds else "",
        format_speed_bps(round(summary.total_bytes * 8 / seconds)) if seconds and summary.slices else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(summary.connections, 'TCP connection')}{': ' if len(summary.outcomes) > 1 else ', '}{outcome_text(summary.outcomes)}"
        if summary.connections else "no TCP",
        (f"{st.count(again)} of {st.plural(segments, 'segment')} sent again ({st.share(again, segments)})" if again else
         f"{st.plural(segments, 'segment')}, none sent again") if segments else "",
        st.plural(summary.reset_count, "reset") if summary.reset_count else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    _losses(rep, summary.ways)
    _waits(rep, summary.services)
    _cycles(rep, summary.cycles)
    _course(rep, summary)
    changing = [way for way in summary.ways if len(way.distances) > 1]
    rep.section("Changing distances", st.table(
        ["Sender", "Receiver", "TTL (packets)"], [[*_ends(way), st.top(way.distances, 6)] for way in changing], max_rows=None), detail=True)
    rep.section("Packets captured twice", st.kv([("Between", st.top(summary.copied_pairs, None))]) if summary.copied_pairs else [], detail=True)
    host = st.focus_host(findings)
    rep.chain(
        (f"--timeline -ip {host}", "what the host in the findings did") if host else None,
        ("--certificates", f"{st.plural(summary.expired_certificates, 'certificate')} had expired when it was used") if summary.expired_certificates
        else None,
        ("--tcp", "who talks to whom, and which services are closed") if summary.connections else None,
        ("--icmp", "what routers say about packets they could not deliver") if summary.ip_packets else None,
        ("--qos", "which traffic goes first, and whether the network keeps to it") if summary.ip_packets else None,
        ("--ethercat", "which slaves miss their data") if any(row.protocol == "EtherCAT" for row in summary.cycles) else None,
        ("--profinet", "whose data they are") if any(row.protocol == "PROFINET" for row in summary.cycles) else None,
    )
    return rep.render()
