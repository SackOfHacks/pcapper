"""Rendered output for Modbus: what was written, who polls what and how
often, what the devices said they are and what they refused."""

from __future__ import annotations

from collections import Counter
from typing import Optional

from ..modbus import MODBUS_TCP_PORT, ModbusAnalysis, median_interval
from ..utils import some
from . import _style as st
from ._kv import findings_for
from ._ot import changes_section, requests_section, timeline_step


def _every(intervals: Counter[int]) -> str:
    interval: Optional[float] = median_interval(intervals)
    return st.duration(interval) if interval is not None else "-"


def _some(number: int) -> str:
    return st.count(number) if number else "-"


def render_modbus_summary(summary: ModbusAnalysis, verbose: bool = False) -> str:
    rep = st.Report("Modbus", summary.path)
    findings = findings_for(summary)
    if not summary.modbus_packets and not findings:
        return rep.absent("Modbus traffic", summary.errors)
    writes = sum(row.write_count for row in summary.writes)
    unknown = sum(row.request_count for row in summary.operations if row.kind == "other")
    severity, text = st.verdict(findings, high="devices were disturbed or exposed", medium="writes or probing to check",
                                clean="no findings" if writes else "nothing written by plain Modbus" if unknown else "polling only, nothing was written")
    rep.headline(severity, text, st.join([
        st.plural(summary.modbus_packets, "Modbus packet"), st.duration(summary.duration) if summary.duration else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(len(summary.client_ips), 'client')} -> {st.plural(len(summary.server_ips), 'device')}",
        st.plural(summary.request_count, "request"),
        st.plural(writes, "write") if writes else "no write",
        f"{st.count(unknown)} whose effect is not known" if unknown else "",
        f"{st.count(summary.refused_count)} refused" if summary.refused_count else "",
        f"{st.count(summary.unanswered_count)} without a captured answer" if summary.unanswered_count else "",
        f"{st.plural(summary.lone_count, 'answer')} without a captured request" if summary.lone_count else "",
    ]))
    writers = {row.client for row in summary.writes}
    if len(writers) > 1:
        rep.note("NOTE", f"{len(writers):,} clients write: each should be a known operator station")
    rep.errors(summary.errors)
    rep.findings(findings)
    changes_section(rep, summary.actions)
    rep.section("Values written", st.table(
        ["Client", "Device", "Unit", "Function", "Where", "Value", "Writes", "Refused", "First", "Last"],
        [[row.client, row.server, str(row.unit), row.function, st.several(row.places), st.several(row.values), st.count(row.write_count),
          _some(row.refused_count), st.ts(row.first_seen), st.ts(row.last_seen) if row.last_seen != row.first_seen else "-"] for row in summary.writes],
        align="llrlllrrll", noun="kind of write", spare=("Refused", "Last"),
    ), detail=True)
    rep.section("Conversations", st.table(
        ["Client", "Device", "Port", "Units", "Polls every", "Requests", "Writes", "Refused", "No answer", "Size", "First", "Last"],
        [[row.client, row.server, str(row.port) if row.port != MODBUS_TCP_PORT else "-", some(sorted(row.units)) or "-", _every(row.intervals),
          st.count(row.request_count), _some(row.write_count), _some(row.refused_count), _some(row.unanswered_count), st.size(row.bytes),
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.talks],
        align="llrlrrrrrrll", noun="conversation", spare=("Port", "Polls every", "Writes", "Refused", "No answer"), below={"Size": (), "First": ()},
    ))
    requests_section(rep, summary.operations)
    told = [row for row in summary.devices if row.identity or row.texts]
    rep.section("Devices", st.table(
        ["Device", "Unit", "Identity", "Text in its registers", "Requests", "Refused"],
        [[row.server, str(row.unit), row.identity or "-", st.several(row.texts), st.count(row.request_count), _some(row.refused_count)]
         for row in (summary.devices if st.verbose() else told)],
        align="lrllrr", noun="device", spare=("Identity", "Text in its registers", "Refused"),
    ))
    rep.section("Polled ranges", st.table(
        ["Device", "Unit", "Range", "Every", "Reads", "Refused", "By", "First", "Last"],
        [[row.server, str(row.unit), row.place, _every(row.intervals), st.count(row.read_count), _some(row.refused_count), st.several(row.clients),
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.reads],
        align="lrlrrrlll", noun="range", spare=("Every", "Refused"),
    ), detail=True)
    rep.section("Response times", st.table(
        ["Device", "Answers", "Median", "95 %", "Longest"],
        [[server, st.count(int(stats["count"])), *(st.duration(stats[name] / 1000) for name in ("p50", "p95", "max"))]
         for server, stats in summary.rtt_by_server.items()],
        align="lrrrr", noun="device",
    ), detail=True)
    rep.section("Single writes", st.table(
        ["Time", "Packet", "Client", "Device", "Unit", "Function", "Where", "Value", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.client, row.server, str(row.unit), row.function, row.place, row.value or "-", row.outcome]
         for row in summary.write_log],
        align="lrllrllll", noun="write",
    ), detail=True)
    host = st.focus_host(findings, exclude=summary.server_ips)
    rep.chain(
        ("--control-loop", "where those values stood before, and which others moved") if summary.value_writes else None,
        ("--modicon", "the Schneider UMAS requests by name") if any(row.told_by for row in summary.operations) else None,
        (f"--hostdetails -ip {host}", "what else that host did") if host else None,
        ("--ot-commands", "every protocol's commands that change a device"),
        timeline_step(summary, host),
    )
    return rep.render()
