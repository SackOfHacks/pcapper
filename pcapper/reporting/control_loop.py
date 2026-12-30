"""Rendered output for --control-loop: the points that were written and by
whom, and the measured ones that moved."""

from __future__ import annotations

from ..control_loop import PROTOCOLS, ControlLoopSummary, number_text
from ..process_values import ProcessValue
from . import _style as st
from ._kv import findings_for


def _range(row: ProcessValue) -> str:
    low, high = number_text(row.min_value), number_text(row.max_value)
    return low if low == high else f"{low} to {high}"


def render_control_loop_summary(summary: ControlLoopSummary) -> str:
    rep = st.Report("Control loop", summary.path)
    if not summary.protocol_packets:
        *most, last = PROTOCOLS
        return rep.absent(f"{', '.join(most)} or {last} traffic", summary.errors)
    findings = findings_for(summary)
    written = [row for row in summary.values if row.write_count]
    others = [row for row in summary.values if not row.write_count]
    clients = {client for row in written for client in row.writers}
    clean = "values were written, none far outside its range" if written else "no value was written"
    severity, text = st.verdict(findings, high="values were moved", medium="written values to check", clean=clean)
    several = len(summary.protocol_packets) > 1
    rep.headline(severity, text, st.join([
        st.plural(len(summary.protocol_packets), "protocol") if several else next(iter(summary.protocol_packets)),
        st.duration(summary.last_seen - summary.first_seen) if summary.first_seen and summary.last_seen else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(len(written), 'point')} written by {st.plural(len(clients), 'client')}" if written else "",
        f"{st.plural(len(others), 'other point' if written else 'point')} moved" if others else "" if written else "no point moved",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Points written", st.table(
        ["Protocol", "Device", "Point", "Written by", "Writes", "Changes", "Range", "Last", "Last seen"],
        [[row.protocol if several else "-", row.device, row.place, st.several(row.writers), st.count(row.write_count), st.count(row.change_count),
          _range(row), number_text(row.last_value), st.ts(row.last_seen)] for row in written],
        align="llllrrrrl", noun="point", spare=("Protocol",), keep=("Point",),
    ))
    rep.section("Other points that moved" if written else "Points that moved", st.table(
        ["Protocol", "Device", "Point", "Seen", "Changes", "Range", "Last", "Last seen"],
        [[row.protocol if several else "-", row.device, row.place, st.count(row.seen_count), st.count(row.change_count),
          _range(row), number_text(row.last_value), st.ts(row.last_seen)] for row in others],
        align="lllrrrrl", noun="point", spare=("Protocol",), keep=("Point",),
    ))
    rep.section("Single writes", st.table(
        ["Time", "Packet", "Protocol", "Client", "Device", "Point", "Before", "Written"],
        [[st.ts(row.ts), st.count(row.packet), row.protocol if several else "-", row.client, row.device, row.place,
          number_text(row.old), number_text(row.new)] for row in summary.writes],
        align="lrllllrr", noun="write", spare=("Protocol",), keep=("Point",),
    ), detail=True)
    host = st.focus_host(findings, exclude={row.device for row in summary.values})
    rep.chain(
        ("--ot-commands", "every command that changed a device, and the device's answer"),
        (f"--timeline -ip {host}", "these writes among everything else that host did") if host else None,
        ("--baseline-diff <baseline>", "which registers left the range of a known-good capture") if "Modbus" in summary.protocol_packets else None,
    )
    return rep.render()
