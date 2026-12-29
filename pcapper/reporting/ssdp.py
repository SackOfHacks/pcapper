"""Rendered output for SSDP: abuse of the device search, the UPnP devices with
what they say they are, and who looks for what."""

from __future__ import annotations

from ..ssdp import SsdpSummary
from . import _style as st
from ._kv import counter_line, findings_for


def render_ssdp_summary(summary: SsdpSummary) -> str:
    rep = st.Report("SSDP", summary.path)
    findings = findings_for(summary)
    if not summary.ssdp_packets:
        return rep.absent("SSDP traffic", summary.errors)
    severity, text = st.verdict(findings, high="UPnP device search attacked", medium="UPnP exposure to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.ssdp_packets, "SSDP message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        st.plural(len(summary.devices), "UPnP device") if summary.devices else "no UPnP device announced itself or answered",
        f"{st.plural(len(summary.searchers), 'host')} searched" if summary.searchers else "",
        f"{st.plural(summary.msearch_count, 'search', 'searches')}, {st.plural(summary.response_count, 'answer')}, "
        f"{st.plural(summary.notify_count, 'announcement')}",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("UPnP devices", st.table(
        ["Device", "Is", "Server", "Description", "Announced", "Answered"] + (["First", "Last"] if st.verbose() else []),
        [[row.address, st.several(row.kinds or row.services), st.several(row.servers), st.several(row.locations), st.count(row.announcement_count),
          st.count(row.answer_count)] + ([st.ts(row.first_seen), st.ts(row.last_seen)] if st.verbose() else []) for row in summary.devices],
        align="llllrrll", noun="device",
    ))
    rep.section("Searches", st.table(
        ["Host", "Looks for", "Program", "Searches", "Answers", "First", "Last"],
        [[row.address, st.several(row.wanted, 2), st.several(row.programs), st.count(row.search_count), st.count(row.answer_count),
          st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.searchers],
        align="lllrrll", noun="host", spare=("Program",),
    ))
    rep.section("Device details", [line for row in summary.devices for line in (
        [f"  {st.strong(row.address)}"] + st.kv([
            counter_line("Server", row.servers, None), counter_line("Description", row.locations, None), counter_line("Kinds", row.kinds, None),
            counter_line("Services", row.services, None), ("UUIDs", ", ".join(sorted(row.uuids)))], indent=4))], detail=True)
    host = st.focus_host(findings) or next((row.address for row in summary.devices), None)
    rep.chain(
        (f"--http -ip {host}", "whether a description was fetched, and what was asked of the device") if host else None,
        ("--udp", "how much each side sent"),
    )
    return rep.render()
