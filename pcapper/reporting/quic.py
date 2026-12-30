"""Rendered output for QUIC: findings, the servers by the name that each
connection asked for, with what it was for and what moved, and the client
programs by their fingerprint, as --tls shows TLS over TCP. -v adds every
connection."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..quic import QuicSummary, application
from . import _style as st
from ._kv import counter_line, findings_for


def _name(names: Counter[str]) -> str:
    return st.several(names) if names else st.dim("no name")


def _by(rows: list[dict[str, Any]], *keys: str) -> list[tuple[tuple, list[dict[str, Any]]]]:
    """The connections by some of their fields, the most first."""
    groups: dict[tuple, list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault(tuple(row[key] for key in keys), []).append(row)
    return sorted(groups.items(), key=lambda item: (-len(item[1]), str(item[0])))


def render_quic_summary(summary: QuicSummary) -> str:
    rep = st.Report("QUIC", summary.path)
    findings = findings_for(summary)
    rows = summary.connections
    if not rows and not summary.unproven_packets:
        return rep.absent("QUIC traffic", summary.errors)
    severity, text = st.verdict(findings, high="QUIC activity to investigate", medium="QUIC connections to review", low="minor QUIC oddities")
    rep.headline(severity, text, st.join([
        st.plural(len(rows), "connection"), f"{st.plural(len(summary.clients), 'client')} -> {st.plural(len(summary.servers), 'server')}" if rows else "",
        st.plural(summary.quic_packets, "packet"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    outcomes = Counter(str(row["outcome"]) for row in rows)
    rep.scope(st.join([
        st.top(summary.versions, 4), *(f"{st.count(n)} {kind}" for kind, n in outcomes.most_common() if kind != "answered"),
        f"{st.count(sum(bool(row['ech']) for row in rows))} with Encrypted Client Hello" if any(row["ech"] for row in rows) else "",
        f"{st.plural(summary.unproven_packets, 'packet')} on port 443 that may be QUIC, their beginning isn't captured" if summary.unproven_packets else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    several = len(summary.clients) > 1
    rep.section("Servers", st.ranked(
        ["Server", "Name", "For", "Connections", "Clients", "Sent", "Received", "Outcome"],
        [[f"{server}:{port}", _name(Counter(row["sni"] for row in group if row["sni"])), st.several(Counter(filter(None, map(application, group)))) or "-",
          st.count(len(group)), st.count(len({row["client"] for row in group})) if several else "-", st.size(sum(row["client_bytes"] for row in group)),
          st.size(sum(row["server_bytes"] for row in group)), st.several(Counter(str(row["outcome"]) for row in group))]
         for (server, port), group in _by(rows, "server", "server_port")],
        align="lllrrrrl", noun="server", spare=("Clients",),
    ))
    rep.section("Client fingerprints", st.ranked(
        ["JA4", "Connections", "Clients", "Name"],
        [[ja4, st.count(len(group)), st.several(Counter(row["client"] for row in group)) if several else "-",
          _name(Counter(row["sni"] for row in group if row["sni"]))] for (ja4,), group in _by([row for row in rows if row["ja4"]], "ja4")],
        align="lrll", noun="fingerprint", spare=("Clients",),
    ))
    rep.section("Connections", st.table(
        ["Time", "Packet", "Client", "Server", "Name", "Version", "Offers", "Sent", "Received", "Lasted", "Outcome", "JA4"],
        [[st.ts(row["ts"]), st.count(row["packet"]), f"{row['client']}:{row['client_port']}", f"{row['server']}:{row['server_port']}", row["sni"] or "-",
          row["version"], ", ".join(row["alpn"]) or "-", st.size(row["client_bytes"]), st.size(row["server_bytes"]),
          st.duration(row["last_seen"] - row["first_seen"]) if row["first_seen"] is not None else "-", row["outcome"], row["ja4"] or "-"] for row in rows],
        align="lrlllllrrlll", noun="connection",
    ), detail=True)
    rep.section("Counters", st.kv([
        ("Packets", f"{st.count(summary.total_packets)} in the capture, {st.count(summary.quic_packets)} of QUIC"),
        counter_line("Clients", summary.clients, None), counter_line("Versions", summary.versions, None), counter_line("Outcomes", outcomes, None),
    ]), detail=True)

    host = st.focus_host(findings) or next((client for client, _n in summary.clients.most_common(1)), None)
    material = any(st.sev_rank(f.severity) >= 2 for f in findings)
    rep.chain(
        (f"--timeline -ip {host}", "what the client did before and after") if host and material else None,
        (f"--dnsqueries -ip {host}", "the names it looked up before") if host else None,
        ("--tls", "the same servers over TLS on TCP"),
    )
    return rep.render()
