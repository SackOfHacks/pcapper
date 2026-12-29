"""Rendered output for --search: every place where the text stands, with what
stands around it, and between whom."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from ..payloads import service_flow
from ..search import SearchHit, SearchSummary
from ..services import port_name
from . import _style as st

_BEFORE, _AFTER = 24, 40  # characters shown around a match, but for -v
_ROWS = 20


def _context(hit: SearchHit) -> str:
    before, after = (hit.before, hit.after) if st.verbose() else (hit.before[-_BEFORE:], hit.after[:_AFTER])
    return ("…" if len(before) < len(hit.before) else "") + before + st.good(hit.text) + after + ("…" if len(after) < len(hit.after) else "")


def _spoken(hit: SearchHit) -> str:
    port = hit.src_port if hit.from_server else hit.dst_port
    return (port_name(port, hit.protocol == "TCP") if port else "") or hit.protocol


def _matches(rows: list[tuple[str, SearchHit]], captures: bool) -> list[str]:
    return st.table(
        (["Capture"] if captures else []) + ["Packet", "Flow", "Protocol", "Match", "Time"],
        [([name] if captures else []) + [st.count(hit.packet), service_flow((hit.src, hit.src_port, hit.dst, hit.dst_port, hit.protocol),
                                                                            hit.from_server),
                                         _spoken(hit), _context(hit), st.ts(hit.ts)] for name, hit in rows],
        align=("l" if captures else "") + "rllll", max_rows=_ROWS, noun="match", keep=("Match",),
    )


def _between(flows: Counter[tuple[str, str, str]]) -> list[str]:
    return st.table(["From", "To", "Protocol", "Matches"], [[src, dst, protocol, st.count(count)] for (src, dst, protocol),
                                                            count in flows.most_common()],
                    align="lllr", noun="flow") if len(flows) > 1 else []


def _headline(rep: st.Report, summary: SearchSummary, matches: int, scope: list[str]) -> None:
    text = f'{st.plural(matches, "match")} of "{summary.query}"' if matches else f'"{summary.query}" stands nowhere'
    rep.headline(False, text, st.join([*scope, "case matters" if summary.case_sensitive else ""]))


def render_search_summary(summary: SearchSummary) -> str:
    rep = st.Report("Search", summary.path)
    _headline(rep, summary, summary.match_count, [
        f"in {st.plural(summary.packet_count, 'packet')} of {summary.total_packets:,}" if summary.match_count
        else f"{st.plural(summary.total_packets, 'packet')} searched"])
    rep.errors(summary.errors)
    rep.section("Matches", _matches([("", hit) for hit in summary.hits], False))
    rep.section("Between", _between(summary.flows))
    first = next(iter(summary.hits), None)
    rep.chain(
        (f"--packet {first.packet}", "the first packet with it, whole") if first else None,
        ("--streams -search TEXT", "the TCP streams that hold it") if any(hit.protocol == "TCP" for hit in summary.hits) else None,
        ("--files", "the files, unpacked: a search doesn't see into compressed or encrypted data"),
    )
    return rep.render()


def render_search_rollup(summaries: Iterable[SearchSummary]) -> str:
    items = list(summaries)
    rep = st.Report("Search", st.ROLLUP_NAME + f"_{len(items)}")
    if not items:
        return rep.absent("search")
    found = [item for item in items if item.match_count]
    _headline(rep, items[0], sum(item.match_count for item in items), [f"in {len(found):,} of {st.plural(len(items), 'capture')}",
                                                                       f"{st.plural(sum(item.total_packets for item in items), 'packet')} searched"])
    rep.errors([f"{item.path.name}: {error}" for item in items for error in item.errors])
    rep.section("Captures", st.table(
        ["Capture", "Matches", "With it", "Packets"],
        [[item.path.name, st.count(item.match_count), st.count(item.packet_count), st.count(item.total_packets)]
         for item in sorted(items, key=lambda item: -item.match_count)], align="lrrr", noun="capture",
    ))
    rep.section("Matches", _matches([(item.path.name, hit) for item in found for hit in item.hits], True))
    flows: Counter[tuple[str, str, str]] = Counter()
    for item in items:
        flows.update(item.flows)
    rep.section("Between", _between(flows))
    return rep.render()
