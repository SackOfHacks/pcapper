"""Rendered output for --strings: who talks in clear text and what about, then
the paths, links, addresses and names in it, the rarest first."""

from __future__ import annotations

from ..payloads import sealed_text, service_flow
from ..strings import HOST, LINK, MAIL, PATH, TEXT, FoundString, StringsSummary, TextFlow
from . import _style as st
from .protocols import shown_by

_KINDS = ((PATH, "Paths and files", "Path", "path"), (LINK, "Links", "Link", "link"), (MAIL, "Mail addresses", "Address", "mail address"),
          (HOST, "Host names", "Name", "host name"), (TEXT, "All text", "Text", "string"))
_SAMPLE_WIDTH = 112


def _text_table(rows: list[FoundString], head: str, noun: str) -> list[str]:
    return st.table(
        [head, "Times", "Packet", "Flow", "First"],
        [[row.value, st.count(row.count), st.count(row.packet) if row.packet else "-",
          service_flow(row.ends, row.from_server) + (f" +{len(row.pairs) - 1}" if len(row.pairs) > 1 else ""), st.ts(row.first_seen)]
          for row in rows],
        align="lrrll", noun=noun, spare=("Packet",), keep=("Flow",),
    )


def _place(row: TextFlow) -> str:
    return (f"{row.server}:{row.port}" if row.port else row.server) + ("/udp" if row.protocol == "UDP" else "")


def render_strings_summary(summary: StringsSummary) -> str:
    rep = st.Report("Strings", summary.path)
    sealed = sealed_text(summary.sealed)
    if not summary.strings:
        return rep.absent("readable text" + (f" outside of {sealed}" if sealed else ""), summary.errors)
    counts = {kind: len(summary.of(kind)) for kind, *_rest in _KINDS}
    talks = st.plural(len(summary.flows), "conversation") if summary.flows else "no conversation"
    rep.headline(False, f"{talks} in clear text, {st.plural(counts[TEXT], 'different string')}", st.join([
        st.plural(summary.payload_packets, "packet") + " with data", st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([", ".join(st.plural(counts[kind], noun) for kind, _title, _head, noun in _KINDS[:-1] if counts[kind]),
                       f"{sealed} passed over" if sealed else ""]))
    rep.errors(summary.errors)
    # First those that no other report reads.
    flows = sorted(summary.flows, key=lambda row: bool(shown_by(row.service)))
    rep.section("Conversations in clear text", st.table(
        ["Client", "Server", "Service", "Strings", "Text", "Readable", "First", "Shown by"],
        [[row.client, _place(row), row.service or "-", st.count(row.string_count), st.size(row.text_bytes),
          st.share(min(row.text_bytes, row.payload_bytes), row.payload_bytes) if row.payload_bytes else "-", st.ts(row.first_seen),
          shown_by(row.service) or "-"] for row in flows],
        align="lllrrrll", noun="conversation", beneath=["\n".join(st.cut(text, _SAMPLE_WIDTH) for text in row.samples) for row in flows],
    ))
    for kind, title, head, noun in _KINDS:
        rep.section(title, _text_table(summary.of(kind), head, noun), detail=kind == TEXT)
    rep.chain(
        ("--search TEXT", "the packets that hold a text, and what stands around it"),
        ("--creds", "the logons among it, with their outcome"),
        ("--webrequests", "the requests behind the links") if counts[LINK] else None,
    )
    return rep.render()
