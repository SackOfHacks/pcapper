"""Rendered output for the capture summary (the report with no analyzer
flag): what the capture is -- size, packets, time span, who captured it on
what -- its hashes for chain of custody, the protocols present, and what the
capture lacks (drops, packets cut by the snaplen), which bounds every later
conclusion. Interface detail and the full protocol table are -v."""

from __future__ import annotations

from ..capture_parts import capture_parts
from ..models import PcapSummary
from ..utils import format_duration, format_ts, is_gzip_file
from . import _style as st
from .pcapmeta import linktype_text
from .protocols import shown_by


def render_summary(summary: PcapSummary, protocol_limit: int = st.DEFAULT_ROWS) -> str:
    rep = st.Report("Capture", summary.path)
    parts = capture_parts(summary.path)
    ifaces = list(summary.interface_stats or [])
    linktypes = sorted({i.linktype for i in ifaces if i.linktype}, key=str)
    snaplens = sorted({i.snaplen for i in ifaces if i.snaplen is not None})
    drops = [i.dropped_packets for i in ifaces if i.dropped_packets is not None]
    vlans = sorted({v for i in ifaces for v in i.vlan_ids})
    gzipped = " (gzip)" if is_gzip_file(summary.path) else ""
    rep.headline(False, st.join([
        f"{st.plural(summary.packet_count, 'packet')}", st.size(summary.total_bytes) if summary.total_bytes else "",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.start_ts, summary.end_ts) if summary.start_ts else "",
    ]), st.join([
        f"{summary.file_type}{gzipped} of {st.size(summary.size_bytes)}", ", ".join(linktype_text(v, number=False) for v in linktypes),
        f"snaplen {', '.join(str(v) for v in snaplens)}" if snaplens else "",
        st.plural(len(ifaces), "interface") if ifaces else "",
        (st.bad(f"{st.plural(sum(drops), 'packet')} dropped") if sum(drops) else "no drops recorded") if drops else "",
        f"{'VLAN' if len(vlans) == 1 else 'VLANs'} {st.listing(vlans, 12)}" if vlans else "",
    ]))
    if len(parts) > 1:
        rep.scope(f"{len(parts)} split-capture parts joined as one ({parts[0].name} .. {parts[-1].name})")
    origin = st.join([summary.capture_application, f"on {summary.capture_os}" if summary.capture_os else "",
                      f"({summary.capture_hardware})" if summary.capture_hardware else ""], " ")
    if origin:
        rep.scope(st.cut(f"captured with {origin}", st.LINE_WIDTH - len(st.INDENT)))
    truncated = int(getattr(summary, "truncated_packets", 0) or 0)
    if truncated:
        rep.scope(st.caution(f"{st.plural(truncated, 'packet')} cut short by the snaplen: byte totals are lower bounds"))

    rep.errors(summary.errors)
    if summary.captures:
        rep.section("Captures", st.table(
            ["File", "Packets", "Size", "First", "Last"],
            [[one["name"], st.count(one["packets"]), st.size(one["size_bytes"]), st.ts(one["start_ts"]), st.ts(one["end_ts"])] for one in summary.captures],
            align="lrrll", noun="capture", keep=("File",),
            beneath=["\n".join(f"{kind} {one[kind]}" for kind in (("sha256", "sha1") if st.verbose() else ("sha256",)) if one[kind]) for one in summary.captures],
        ))
    else:
        hash_note = st.dim(" (all parts, in order)") if len(parts) > 1 else ""
        rep.section("Integrity", st.kv([("SHA-256", (summary.hash_sha256 or "-") + hash_note), ("SHA-1", (summary.hash_sha1 or "-") + hash_note)]))
    rep.section("Protocols", st.table(
        ["Protocol", "Packets", "Share", "Shown by"],
        [[name, st.count(n), st.share(n, summary.packet_count or 1), shown_by(name) or "-"] for name, n in summary.protocol_counts.most_common()],
        align="lrrl", max_rows=max(1, protocol_limit), noun="protocol",
    ))

    def _dropped(i) -> str:
        if i.dropped_packets is not None:
            return str(i.dropped_packets)
        return "not recorded" if summary.file_type == "pcap" else "-"

    rep.section("Interfaces", st.table(
        ["Name", "Link type", "Snaplen", "Packets", "Dropped", "Filter", "Description", "Speed", "MAC", "OS"],
        [[i.name, linktype_text(i.linktype), i.snaplen if i.snaplen is not None else "-", i.packet_count if i.packet_count is not None else "-",
          _dropped(i), i.capture_filter or ("not recorded" if summary.file_type == "pcap" else "-"), i.description or "-",
          f"{i.speed_bps} bps" if i.speed_bps else "-", i.mac or "-", i.os or "-"] for i in ifaces],
        max_rows=None, spare=("Description", "Speed", "MAC", "OS"),
    ), detail=True)
    rep.chain(
        ("--overview", "its hosts and their roles, the gravest findings, where to look next"),
        ("--threats", "the findings of every report"),
        ("--protocols", "who speaks which protocol to whom"),
        ("--health", "what was lost or sent again, and who was slow"),
    )
    rep.section("File", st.kv([
        st.path_field(summary), ("Type", f"{summary.file_type}{gzipped}"), ("Size", f"{st.plural(summary.size_bytes, 'byte')}"),
        ("Start / end", f"{format_ts(summary.start_ts)} / {format_ts(summary.end_ts)}"),
        ("Duration", format_duration(summary.duration_seconds)),
        ("Capture hardware / OS / application", " / ".join(str(v or "not recorded") for v in
                                                           (summary.capture_hardware, summary.capture_os, summary.capture_application))),
    ]), detail=True)
    return rep.render()
