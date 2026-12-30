"""Rendered output for --streams: the TCP connections with how each came about and
what went each way, or one of them with its packets and what was said in it."""

from __future__ import annotations

from collections import Counter

from ..services import port_name
from ..streams import STATES, Said, StreamRecord, StreamSummary
from ..utils import hexdump
from . import _style as st

_LINES, _FOLLOWED_LINES = 24, 200  # of content, but for -v
_VIEWED = 10  # streams whose content is shown with -view, but for -v


def _end(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _row(row: StreamRecord, wide: bool) -> list[object]:
    return ([row.capture] if row.capture else []) + [
        row.number, _end(row.client, row.client_port), _end(row.server, row.server_port), row.state,
        st.count(row.packets), st.size(row.data_sent) if row.data_sent else "-", st.size(row.data_received) if row.data_received else "-",
        st.size(row.missing_bytes) if row.missing_bytes else "-", st.ts(row.first_seen), st.duration(row.duration),
    ] + ([port_name(row.server_port, True) or "-", st.size(row.bytes), st.count(row.first_packet), row.closed_by or "-", st.ts(row.last_seen)] if wide
         else [])


def _talk(said: list[Said], most: int) -> list[str]:
    """Who said what in turn: text as it is, anything else as hex."""
    out: list[str] = []
    for part in said:
        out.append(st.dim(f"  {'client' if part.from_client else 'server'}, packet {part.packet:,}, {st.plural(len(part.data), 'byte')}"))
        try:
            text = part.data.decode("utf-8")
        except UnicodeDecodeError:
            text = ""
        if text and all(char.isprintable() or char in "\r\n\t" for char in text):
            lines = text.expandtabs(4).rstrip().splitlines()
        else:
            lines = hexdump(part.data[: 16 * (most + 1)] if not st.verbose() else part.data).splitlines()
        out += [f"    {st.cut(line, st.LINE_WIDTH - 4)}" for line in lines]
        if not st.verbose() and len(out) > most:
            break
    total = sum(len(part.data) for part in said)
    if not st.verbose() and len(out) > most:
        out = out[:most] + [st.dim(f"  … {st.size(total)} in all (-v shows it whole)")]
    return out


def render_streams_summary(summary: StreamSummary, verbose: bool = False) -> str:
    rep = st.Report("TCP streams", summary.path)
    wide = st.verbose() or verbose
    if summary.followed is not None:
        return _followed(rep, summary, summary.followed, wide)
    if not summary.stream_count or summary.wanted:
        return rep.absent("TCP" if not summary.stream_count else "such stream", summary.errors)
    rows = summary.streams
    states = Counter(row.state for row in rows)
    rep.headline(False, st.plural(len(rows), "TCP stream") + (f" of {summary.stream_count:,}" if len(rows) < summary.stream_count else "")
                 + (f": {', '.join(summary.filters)}" if summary.filters else ""),
                 ", ".join(f"{states[state]:,} {state}" for state in STATES if states[state]))
    missing = sum(row.missing_bytes for row in rows)
    rep.scope(st.join([st.plural(sum(row.packets for row in rows), "packet"),
                       f"{st.size(sum(row.data_sent + row.data_received for row in rows))} of data",
                       f"{st.size(missing)} more in {st.plural(sum(row.missing_bytes > 0 for row in rows), 'stream')} missing in the capture"
                       if missing else ""]))
    rep.errors(summary.errors)
    shown = rows if wide or summary.every_row else sorted(rows, key=lambda row: (-row.bytes, row.number))
    merged = any(row.capture for row in rows)
    rep.section("Streams", st.table(
        (["Capture"] if merged else []) + ["No.", "Client", "Server", "State", "Packets", "Sent", "Received", "Missing", "Start", "Duration"]
        + (["Port is for", "Bytes", "First packet", "Closed by", "End"] if wide else []),
        [_row(row, wide) for row in shown], align=("l" if merged else "") + "rlllrrrrlrlrrll", max_rows=None if summary.every_row
        else st.DEFAULT_ROWS, noun="stream",
        spare=("Missing", "Port is for"),
    ) + ([st.dim("  the largest first; the number is Wireshark's tcp.stream")] if not (wide or summary.every_row) and len(rows) > 1 else []))
    if summary.content_wanted:
        blocks: list[str] = []
        viewed = [row for row in shown if row.said]
        for row in viewed if wide else viewed[:_VIEWED]:
            name = f"stream {row.number}" + (f" of {row.capture}" if row.capture else "")
            blocks.append(f"  {st.strong(name)}  {_end(row.client, row.client_port)} -> {_end(row.server, row.server_port)}")
            blocks += _talk(row.said or [], _LINES)
        if len(viewed) > _VIEWED and not wide:
            blocks.append(st.more(len(viewed) - _VIEWED, "stream"))
        rep.section("Content", blocks or [st.dim("  no data in these streams")])
    largest = max(rows, key=lambda row: (row.data_sent + row.data_received, -row.number), default=None)
    rep.chain(
        (f"{f'pcapper {st.quoted(largest.capture)} ' if largest.capture else ''}--streams -id {largest.number}",
         "the one with the most data: its packets and what was said") if largest else None,
        ("--files", "the files that the streams carried"),
        ("--tcp", "who connects to whom, and what is wrong with it"),
    )
    return rep.render()


def _followed(rep: st.Report, summary: StreamSummary, row: StreamRecord, wide: bool) -> str:
    rep.headline(False, f"stream {row.number}: {_end(row.client, row.client_port)} -> {_end(row.server, row.server_port)}, {row.state}", st.join([
        st.plural(row.packets, "packet"), st.duration(row.duration), st.ts_range(row.first_seen, row.last_seen) if row.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.section("Stream", st.kv([
        ("Service", port_name(row.server_port, True) or ""),
        ("From the client", f"{st.plural(row.packets_sent, 'packet')}, {st.size(row.data_sent)} of data"),
        ("From the server", f"{st.plural(row.packets_received, 'packet')}, {st.size(row.data_received)} of data"),
        ("Missing", f"{st.plural(row.missing_bytes, 'byte')} of data that the capture lacks" if row.missing_bytes else ""),
        ("Closed by", row.closed_by), ("In Wireshark", f"tcp.stream == {row.number}"),
    ]))
    rep.section("Packets", st.table(
        ["Packet", "Time", "From", "Flags", "Seq", "Ack", "Window", "Bytes", "Data"],
        [[st.count(item.packet), st.ts(item.ts), "client" if item.from_client else "server", item.flags, st.count(item.seq), st.count(item.ack),
          st.count(item.window), st.count(item.bytes), st.count(item.data)] for item in summary.followed_packets],
        align="rlllrrrrr", max_rows=40, noun="packet",
    ))
    rep.section("What was said", _talk(row.said or [], _FOLLOWED_LINES) or [st.dim("  nothing")])
    rep.chain(
        ("--files", "the files that the streams carried"), (f"--timeline -ip {row.client}", "what the client did around it"),
        ("--streams -v", "all streams, in order"),
    )
    return rep.render()
