"""Rendered output for --carve: the files that were cut out of the TCP streams,
and whether each is whole."""

from __future__ import annotations

from ..carving import CarveSummary
from ..payloads import service_flow
from . import _style as st
from ._kv import findings_for


def render_carve_summary(summary: CarveSummary) -> str:
    rep = st.Report("Stream carving", summary.path)
    if not summary.hits:
        return rep.absent(f"files known by how they begin in {st.plural(summary.stream_count, 'TCP stream')}", summary.errors)
    whole = sum(hit.whole for hit in summary.hits)
    saved = [hit.saved_as for hit in summary.hits if hit.saved_as]
    count = f"{st.plural(len(summary.hits), 'file')} cut out, {'all' if whole == len(summary.hits) else st.count(whole) if whole else 'none'} whole"
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="a program came over an unknown protocol", medium="a program went over an unknown protocol")
    rep.headline(severity if findings else False, text if findings else count, st.join([
        count if findings else "", f"{st.plural(summary.stream_count, 'TCP stream')} searched",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    if whole < len(summary.hits):
        rep.scope("the SHA-256 of a file that isn't whole is only that of the bytes that were cut out")
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Files", st.table(
        ["Type", "Size", "Whole", "Packet", "Flow", "Offset", "First"],
        [[hit.file_type, st.size(hit.length), "yes" if hit.whole else st.caution(f"no, {hit.problem}"), st.count(hit.packet) if hit.packet else "-",
          service_flow((hit.src, hit.src_port, hit.dst, hit.dst_port, "TCP"), hit.from_server), st.count(hit.offset), st.ts(hit.first_seen)]
         for hit in summary.hits],
        align="lrlrlrl", noun="file", spare=("Packet",), beneath=[f"sha256 {hit.sha256}" for hit in summary.hits],
    ))
    rep.section("Written, readable by you only", st.bullets(saved, noun="file"))
    rep.chain(
        ("--files", "the files of HTTP, SMB, FTP and mail with their names, put together as the protocol says"),
        ("--streams -id N", "the stream a file was cut out of"),
    )
    return rep.render()
