"""Rendered output for --sizes: how the packet sizes spread, what is usual for
each protocol and direction, and the sizes that come most often."""

from __future__ import annotations

from collections import Counter

from ..sizes import LARGEST_FRAME, SIZE_RANGES, SizeRow, SizeSummary, all_sizes, size_range
from ..transport import size_stats
from . import _style as st


def _spread(row: SizeRow, total: int) -> list[object]:
    """Packets, share, size, and the median, 95th percentile, largest and commonest packet."""
    stats = size_stats(row.sizes)
    size, times = min(row.sizes.most_common(), key=lambda kv: (-kv[1], kv[0]))
    return [st.count(row.packets), st.share(row.packets, total), st.size(row.bytes), st.stat(stats, "p50", ",.0f"), st.stat(stats, "p95", ",.0f"),
            st.stat(stats, "max", ",.0f"), f"{size:,} ({st.share(times, row.packets)})"]


_SPREAD = ["Packets", "Share", "Size", "Median", "95% up to", "Largest", "Commonest"]


def render_sizes_summary(summary: SizeSummary, limit: int = 12, verbose: bool = False) -> str:
    rep = st.Report("Packet sizes", summary.path)
    total = summary.total_packets
    if not total:
        return rep.absent("packets", summary.errors)
    sizes = all_sizes(summary.directions)
    stats = size_stats(sizes)
    rep.headline(False, f"half of the packets have up to {stats['p50']:,.0f} bytes, 95% up to {stats['p95']:,.0f}, the largest {stats['max']:,.0f}",
                 st.join([
        st.plural(total, "packet"), f"{st.size(summary.total_bytes)} on the wire", f"{stats['avg']:,.0f} bytes on average",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
    ]))
    if summary.joined_packets:
        joined = st.plural(summary.joined_packets, "packet")
        rep.note("NOTE", f"{joined} with more data than one segment may carry here ({summary.max_segment:,} bytes)")
        rep.scope("the capturing host's network card joined them (segmentation offload): on the wire they were several packets each")
    elif stats["max"] > LARGEST_FRAME:
        more = st.plural(sum(n for size, n in sizes.items() if size > LARGEST_FRAME), "packet")
        rep.note("NOTE", f"{more} above Ethernet's {LARGEST_FRAME:,} bytes: jumbo frames, or segments that a network card joined")
    rep.errors(summary.errors)

    packets: Counter[str] = Counter()
    volume: Counter[str] = Counter()
    for size, count in sizes.items():
        packets[size_range(size)] += count
        volume[size_range(size)] += size * count
    rep.section("Sizes", st.table(
        ["Bytes", "Packets", "Share", "", "Size", "Share of size"],
        [[label, st.count(packets[label]), st.share(packets[label], total), "█" * max(1, round(30 * packets[label] / total)),
          st.size(volume[label]), st.share(volume[label], summary.total_bytes)] for _ceiling, label in SIZE_RANGES if packets[label]],
        align="lrrlrr", max_rows=None,
    ))
    rep.section("Directions", st.table(["Way"] + _SPREAD, [[row.direction, *_spread(row, total)] for row in summary.directions],
                                       align="lrrrrrrl", max_rows=None))
    rep.section("Protocols", st.table(["Protocol", "Way"] + _SPREAD,
                                      [[row.protocol, row.direction or "-", *_spread(row, total)] for row in summary.protocols],
                                      align="llrrrrrrl", noun="row"))
    whose: dict[int, Counter[str]] = {}
    for row in summary.protocols:
        for size, count in row.sizes.items():
            whose.setdefault(size, Counter())[f"{row.protocol} {row.direction}".rstrip()] += count
    rep.section("Commonest sizes", st.table(
        ["Bytes", "Packets", "Share", "Mostly"],
        [[f"{size:,}", st.count(count), st.share(count, total), st.top(whose.get(size), 3)]
         for size, count in sorted(sizes.items(), key=lambda kv: (-kv[1], kv[0]))],
        align="rrrl", noun="size",
    ))
    rep.chain(("--protocols", "what these protocols are, and who speaks them"), ("--health", "losses, waiting times and cycles"),
              ("--exfil", "who sent much, and where to"))
    return rep.render()
