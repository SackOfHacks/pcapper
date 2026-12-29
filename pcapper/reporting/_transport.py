"""The report of the TCP and UDP analyses: findings, then who talks to whom
and on which ports. Endpoints, one-way flows, packet sizes and the counters
of the protocol are -v."""

from __future__ import annotations

from collections import Counter
from typing import Optional, Sequence

from ..services import port_name
from ..transport import SIZE_BUCKETS, Exchange, exchanges, searchers
from . import _style as st
from ._kv import counter_line, findings_for


def _grouped(conversations: Sequence[object], scanners: set[str]) -> list[tuple[tuple[str, str, int], list[Exchange]]]:
    """Exchanges by client, server and service, most bytes first."""
    groups: dict[tuple[str, str, int], list[Exchange]] = {}
    for exchange in exchanges(conversations, scanners):
        groups.setdefault((exchange.client, exchange.server, exchange.server_port), []).append(exchange)
    return sorted(groups.items(), key=lambda item: (-sum(x.sent + x.received for x in item[1]), -sum(x.packets for x in item[1]), item[0]))


def _window(group: Sequence[Exchange]) -> tuple[Optional[float], Optional[float]]:
    return (min((x.first_seen for x in group if x.first_seen is not None), default=None),
            max((x.last_seen for x in group if x.last_seen is not None), default=None))


def outcome_text(outcomes: Counter[str], width: int = 0) -> str:
    """"answered" when all connections were, "2 answered, 1 refused" otherwise."""
    seen = [("no answer" if name == "silent" else name, n) for name, n in outcomes.most_common() if n]
    if len(seen) == 1:
        return seen[0][0]
    return st.listing([f"{st.count(n)} {name}" for name, n in seen], None, width or st.LINE_WIDTH)


def transport_report(name: str, summary: object, *, packets: int, total_bytes: int, payload_bytes: int, tcp: bool,
                     counters: Sequence[tuple[str, object]] = ()) -> str:
    rep = st.Report(name, getattr(summary, "path", "") or "")
    findings = findings_for(summary)
    if not packets and not st.material(findings):
        return rep.absent(f"{name} traffic", getattr(summary, "errors", None))
    severity, text = st.verdict(findings, high="an attack or an infected host shows in the connections" if tcp else "an attack shows in the traffic",
                                medium="connections to review" if tcp else "traffic to review", low="nothing that needs action")
    capture_packets = int(getattr(summary, "total_packets", 0) or 0)
    capture_bytes = int(getattr(summary, "total_bytes", 0) or 0)
    seconds = getattr(summary, "duration_seconds", None)
    first, last = getattr(summary, "first_seen", None), getattr(summary, "last_seen", None)
    rep.headline(severity, text, st.join([
        f"{st.count(packets)} {st.plural(name, 'packet')}" + (f" ({st.share(packets, capture_packets)} of the capture)" if capture_packets and not st.limited() else ""),
        st.size(total_bytes),
        st.duration(seconds) if seconds else "",
        st.ts_range(first, last) if first else "",
    ]))
    conversations = list(getattr(summary, "conversations", None) or [])
    groups = _grouped(conversations, searchers(summary.detections))  # type: ignore[attr-defined]
    outcomes = getattr(summary, "outcomes", None) or Counter()
    total = sum(len(group) for _key, group in groups)
    rep.scope(st.join([
        f"{st.plural(len(getattr(summary, 'client_counts', {}) or {}), 'client')} -> "
        f"{st.plural(len(getattr(summary, 'server_counts', {}) or {}), 'server')}",
        st.plural(total, "connection" if tcp else "exchange") + (": " + outcome_text(outcomes) if len(outcomes) > 1 else
                                                                 ", " + outcome_text(outcomes) if outcomes else ""),
    ]))
    errors = list(getattr(summary, "errors", None) or [])
    rep.errors(errors)
    rep.findings(findings)

    verbose = st.verbose()
    rows = []
    for (client, server, port), group in groups:
        start, end = _window(group)
        row = [client, f"{server}:{port}", st.count(len(group)), st.count(sum(x.packets for x in group)),
               st.size(sum(x.sent for x in group)), st.size(sum(x.received for x in group)),
               st.duration(end - start) if start is not None and end is not None else "-"]
        if tcp:
            ends = Counter(x.outcome for x in group)
            shown = outcome_text(ends, 36)
            row.append(st.caution(shown) if ends["refused"] + ends["silent"] and not ends["answered"] else shown)
        if verbose:
            row += ([f"{sum(x.syn for x in group)}/{sum(x.syn_ack for x in group)}/{sum(x.rst for x in group)}/{sum(x.fin for x in group)}"]
                    if tcp else []) + [st.ts(start), st.ts(end)]
        rows.append(row)
    rep.section("Conversations", st.table(
        ["Client", "Server", "Flows", "Packets", "Sent", "Received", "Duration"] + (["Outcome"] if tcp else [])
        + (["SYN/SYN-ACK/RST/FIN"] if tcp and verbose else []) + (["First", "Last"] if verbose else []), rows,
        align="llrrrrr" + ("l" if tcp else "") + ("l" if tcp and verbose else "") + ("ll" if verbose else ""),
        max_rows=st.TOP_ROWS, tail=st.TOP_ROWS, noun="conversation",
    ))
    port_counts = getattr(summary, "port_counts", None) or Counter()
    port_dsts = getattr(summary, "port_destinations", None) or {}
    rep.section("Destination ports", st.table(
        ["Port", "Service", "Packets", "Hosts", "Top hosts"],
        [[port, port_name(int(port), tcp) or "-", st.count(n), st.count(len(port_dsts.get(port, {}) or {})),
          st.listing([f"{host} ({st.count(k)})" for host, k in (port_dsts.get(port) or Counter()).most_common()], None, 60)]
         for port, n in port_counts.most_common()],
        align="llrrl", max_rows=st.TOP_ROWS, tail=st.TOP_ROWS, noun="port", spare=("Service",),
    ))

    # ---- reference (-v) --------------------------------------------------
    client_counts, server_counts = getattr(summary, "client_counts", None) or Counter(), getattr(summary, "server_counts", None) or Counter()
    client_bytes, server_bytes = getattr(summary, "client_bytes", None) or Counter(), getattr(summary, "server_bytes", None) or Counter()
    hosts = sorted(set(client_counts) | set(server_counts), key=lambda ip: (-(client_counts.get(ip, 0) + server_counts.get(ip, 0)), str(ip)))
    rep.section("Endpoints", st.table(
        ["Host", "Packets as client", "Bytes as client", "Packets as server", "Bytes as server"],
        [[ip, st.count(client_counts.get(ip, 0)), st.size(client_bytes.get(ip, 0)), st.count(server_counts.get(ip, 0)),
          st.size(server_bytes.get(ip, 0))] for ip in hosts], align="lrrrr", max_rows=None,
    ), detail=True)
    rep.section("Flows", st.table(
        ["Source", "Destination", "Packets", "Bytes"] + (["SYN", "SYN-ACK", "RST", "FIN"] if tcp else []) + ["First", "Last"],
        [[f"{c.src_ip}:{c.src_port}", f"{c.dst_ip}:{c.dst_port}", st.count(c.packets), st.size(c.bytes)]  # type: ignore[attr-defined]
         + ([c.syn, c.syn_ack, c.rst, c.fin] if tcp else []) + [st.ts(c.first_seen), st.ts(c.last_seen)]  # type: ignore[attr-defined]
         for c in sorted(conversations, key=lambda c: (c.first_seen or 0.0))],  # type: ignore[attr-defined]
        align="llrr" + ("rrrr" if tcp else "") + "ll", max_rows=None, noun="flow",
    ), detail=True)
    size_lines: list[tuple[str, str]] = []
    labels = [label for _size, label in SIZE_BUCKETS]
    for label_text, hist_name, stats_name in (("Packet sizes", "packet_size_hist", "packet_size_stats"),
                                              ("Payload sizes", "payload_size_hist", "payload_size_stats")):
        hist, stats = getattr(summary, hist_name, None) or {}, getattr(summary, stats_name, None) or {}
        if hist:
            size_lines.append((label_text, ", ".join(f"{label} ({st.count(hist[label])})" for label in labels if hist.get(label))))
            size_lines.append(("", f"smallest {st.stat(stats, 'min')}, median {st.stat(stats, 'p50')}, 95% up to {st.stat(stats, 'p95')}, "
                                   f"largest {st.stat(stats, 'max')} bytes"))
    zero = int(getattr(summary, "zero_payload_packets", 0) or 0)
    rep.section("Traffic", st.kv([
        ("Packets", f"{st.count(packets)} {name} of {st.count(capture_packets)} ({packets / capture_packets:.1%})" if capture_packets else st.count(packets)),
        ("Bytes", f"{st.size(total_bytes)} of {st.size(capture_bytes)} ({total_bytes / capture_bytes:.1%})" if capture_bytes else st.size(total_bytes)),
        ("Payload", f"{st.size(payload_bytes)}; {st.plural(zero, 'packet')} without any" if zero else st.size(payload_bytes)),
        ("Rate", f"{packets / seconds:,.1f} packets/s, {st.size(round(total_bytes / seconds))}/s" if seconds else ""),
    ] + size_lines), detail=True)
    rep.section("Counters", st.kv([counter_line(label, counter, None) for label, counter in counters]), detail=True)

    focus = st.focus_host(findings)
    rep.chain(
        (f"--hostdetails -ip {focus}", "the host behind the finding") if focus else None,
        ("--streams", "each session, with its state and content"),
        ("--services", "the servers, with their software"),
        ("--scan", "who searched the network, and what was found") if any(item.get("from") == "Scan" for item in summary.detections) else None,  # type: ignore[attr-defined]
    )
    return rep.render()
