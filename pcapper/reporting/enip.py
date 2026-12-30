"""Rendered output for EtherNet/IP: the devices with what they say they are,
sessions, I/O connections and their data, and how fast the devices answer."""

from __future__ import annotations

from ..cip import CIPAnalysis
from . import _style as st
from ._kv import findings_for


def _rate(milliseconds: float) -> str:
    return f"every {st.duration(milliseconds / 1000)}" if milliseconds else "-"


def render_enip_summary(summary: CIPAnalysis) -> str:
    rep = st.Report("EtherNet/IP", summary.path)
    if not summary.enip_packets:
        return rep.absent("EtherNet/IP traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="controllers were changed or exposed", medium="EtherNet/IP activity to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.enip_packets, "EtherNet/IP packet"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(len(summary.client_ips), 'client')} -> {st.plural(len(summary.server_ips), 'device')}" if summary.sessions else "",
        st.plural(summary.requests, "CIP request") if summary.requests else "",
        st.plural(summary.io_packets, "I/O packet") if summary.io_packets else "no I/O data",
        f"{st.plural(summary.secured_packets, 'packet')} of EtherNet/IP over TLS, which can't be read" if summary.secured_packets else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Devices", st.table(
        ["Device", "Slot", "Name", "Type", "Vendor", "Revision", "Serial", "Own address"],
        [[row.src_ip, row.place.removeprefix("slot ") or "-", row.product_name or "-", row.device_type_name, row.vendor_name, row.revision,
          f"{row.serial_number:08X}", row.own_address or "-"] for row in summary.identities],
        align="llllllll", noun="device", spare=("Slot", "Own address"),
    ))
    rep.section("Sessions", st.table(
        ["Client", "Device", "Port", "Opened", "Refused", "Messages", "Packets", "Size", "First", "Last"],
        [[row.client, row.device, str(row.port), st.count(row.opened_count) if row.opened_count else "-",
          st.count(row.refused_count) if row.refused_count else "-", st.count(row.message_count), st.count(row.packets), st.size(row.bytes),
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.sessions],
        align="llrrrrrrll", noun="session", spare=("Opened", "Refused"),
    ))
    rep.section("Connections", st.table(
        ["Client", "Device", "Way", "For", "Assemblies", "To device", "To client", "Opened", "Refused", "Why refused", "First"],
        [[row.originator, row.target, row.place or "-", row.kind, row.points or "-", _rate(row.to_target_ms), _rate(row.to_originator_ms),
          st.count(row.open_count), st.count(row.refused_count) if row.refused_count else "-", st.several(row.refusals),
          st.ts(row.first_seen)] for row in summary.connections],
        align="lllllrrrrll", noun="connection", spare=("Way", "Assemblies", "Refused", "Why refused"),
    ))
    rep.section("I/O data", st.table(
        ["From", "To", "Connections", "Packets", "Size", "First", "Last"],
        [[row.producer, row.consumer, st.count(len(row.connections)), st.count(row.packets), st.size(row.bytes), st.ts(row.first_seen),
          st.ts(row.last_seen)] for row in summary.io_flows],
        align="llrrrll", noun="flow",
    ))
    rep.section("Answers", st.table(
        ["Device", "Requests", "Median", "95% within", "Slowest"],
        [[server, st.count(stats["count"]), *(st.duration(stats[name] / 1000) for name in ("p50", "p95", "max"))]
         for server, stats in sorted(summary.rtt_by_server.items(), key=lambda pair: -pair[1]["count"])],
        align="lrrrr", noun="device",
    ))
    rep.section("Messages", st.kv([
        ("Requests", ", ".join(f"{name} {st.count(n)}" for name, n in summary.enip_commands.most_common())),
        ("Errors", ", ".join(f"{name} {st.count(n)}" for name, n in summary.enip_errors.most_common())),
    ]), detail=True)
    host = st.focus_host(findings, exclude=summary.server_ips)
    rep.chain(
        ("--cip", "what the devices were asked to do, and what they answered") if summary.requests else None,
        (f"--hostdetails -ip {host}", "what else that host did") if host else None,
        ("--control-loop", "whether the I/O data keeps its rhythm") if summary.io_packets else None,
    )
    return rep.render()
