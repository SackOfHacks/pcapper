"""Rendered output for NTP: attacks through the time service, how far the
capture's own clock is off, and every time server with its clients."""

from __future__ import annotations

from ..ntp import NtpSummary, TimeServer, capture_clock
from ..utils import is_public_ip
from . import _style as st
from ._kv import counter_line, findings_for

_IN_STEP = 2.0  # seconds that a capture's clock may differ before it is worth a word


def _off(seconds: float) -> str:
    if abs(seconds) < _IN_STEP:
        return "in step"
    return f"{st.duration(abs(seconds))} {'ahead' if seconds > 0 else 'behind'}"


def _clock(row: TimeServer) -> str:
    return _off(row.clock["p50"]) if row.clock else "-"


def render_ntp_summary(summary: NtpSummary) -> str:
    rep = st.Report("NTP", summary.path)
    findings = findings_for(summary)
    if not summary.ntp_packets and not findings:
        return rep.absent("NTP traffic", summary.errors)
    severity, text = st.verdict(findings, high="time service attacked or misused", medium="time service to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.ntp_packets, "NTP message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    public = sum(is_public_ip(row.server) for row in summary.servers)
    silent = sum(not row.replies and not row.broadcast_packets for row in summary.servers)
    rep.scope(st.join([
        f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len(summary.servers), 'time server')}"
        + (f" ({public:,} public)" if public else "") if summary.servers else "control messages only",
        f"{silent:,} without an answer" if silent else "",
    ]))
    off, told_by = capture_clock(summary.servers)
    if abs(off) >= 60 and not rep.rollup:
        rep.note("CLOCK", f"this capture's clock is {st.duration(abs(off))} {'behind' if off > 0 else 'ahead of'} "
                          f"{'its time server' if told_by == 1 else f'its {told_by:,} time servers'}: mind that when comparing it with other logs")
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Time servers", st.table(
        ["Server", "Side", "Clients", "Asked", "Answered", "Broadcast", "Stratum", "Takes time from", "Version", "Its clock"]
        + (["First", "Last"] if st.verbose() else []),
        [[row.server, "public" if is_public_ip(row.server) else "internal", st.count(len(row.clients)), st.count(row.requests),
          st.count(row.replies) if row.replies or row.broadcast_packets else st.caution("0"), st.count(row.broadcast_packets) if row.broadcast_packets else "-",
          st.several(row.strata), st.several(row.references) or "-", st.several(row.versions) or "-", _clock(row)]
         + ([st.ts(row.first_seen), st.ts(row.last_seen)] if st.verbose() else []) for row in summary.servers],
        align="llrrrrllllll", noun="server", spare=("Broadcast",),
    ))
    rep.section("Control messages", st.table(
        ["Client", "Server", "Message", "Asked", "Answered", "Refused", "Sent", "Received"],
        [[talk.client, talk.server, talk.what, st.count(talk.requests), st.count(talk.replies), st.count(talk.refusals), st.size(talk.sent_bytes),
          st.size(talk.received_bytes)] for talk in summary.control],
        align="lllrrrrr", noun="kind",
    ))
    rep.section("Clients", st.kv([counter_line("Clients", summary.client_counts, None)]), detail=True)
    rep.section("Counters", st.kv([counter_line("Messages", summary.mode_counts, None), counter_line("Versions", summary.version_counts, None)]),
                detail=True)
    host = st.focus_host(findings)
    rep.chain(
        (f"--hostdetails -ip {host}", "the host behind the finding") if host else None,
        ("--udp", "how much a time server answers, and to whom") if any("monlist" in f.title.lower() for f in findings) else None,
        ("--dhcp", "whether a DHCP server hands these time servers out"),
    )
    return rep.render()
