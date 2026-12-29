"""Rendered output for --ctf: every flag once, with what it was encoded in and
where it stood, and the files named like one of a challenge."""

from __future__ import annotations

from ..ctf import CtfSummary, FlagHit
from ..payloads import sealed_text, service_flow
from ..transport import sender_serves
from . import _style as st


def _flow(hit: FlagHit) -> str:
    ends = (hit.src, hit.src_port, hit.dst, hit.dst_port, hit.protocol)
    return service_flow(ends, sender_serves(hit.src_port, hit.dst_port)) if hit.src else "-"


def render_ctf_summary(summary: CtfSummary) -> str:
    rep = st.Report("CTF", summary.path)
    if not summary.total_packets:
        return rep.absent("packets", summary.errors)
    flags: dict[str, list[FlagHit]] = {}
    for hit in summary.flags:
        flags.setdefault(hit.flag, []).append(hit)
    text = f"{st.plural(len(flags), 'flag')} found" if flags else "no flag found"
    rep.headline(False, st.good(text) if flags else text, st.join([
        f"{st.plural(summary.total_packets, 'packet')} searched" + (f", but for {sealed_text(summary.sealed)}" if summary.sealed else ""),
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    # Several places of one flag are one row, but with -v.
    shown = [(hits, hit) for hits in flags.values() for hit in (hits if st.verbose() else hits[:1])]
    merged = st.is_rollup(summary)
    rep.section("Flags", st.table(
        ["Flag", "Encoded as", "Where", "Seen"] + (["Capture"] if merged else []) + ["Packet", "Flow", "First"],
        [[st.strong(hit.flag), "-" if hit.how == "in clear" else hit.how, hit.where or hit.protocol,
          st.count(hit.count if st.verbose() else sum(other.count for other in hits))] + ([hit.capture] if merged else [])
         + [st.count(hit.packet), _flow(hit), st.ts(hit.first_seen)] for hits, hit in shown],
        align="lllr" + ("l" if merged else "") + "rll", noun="flag", spare=("Encoded as",), keep=("Flag",),
    ))
    rep.section("Files named like a challenge's", st.bullets(summary.file_hints, noun="file"))
    rep.chain(
        ("--files", "every file that was carried, to extract and look into"),
        ("--strings", "the readable text by conversation, to find a flag of another form"),
        ("--creds", "the logons, often the next step of a challenge"),
        ("--secrets", "the encoded texts, decoded"),
    )
    return rep.render()
