"""Rendered output for ICMP: tunnels, redirects, sweeps and floods first; then
who told whom that something can't be reached, the routes that expired packets
give away, and the echo sessions with the data they carry."""

from __future__ import annotations

from ..icmp import IcmpSummary, code_name, type_name
from . import _style as st
from ._kv import counter_line, findings_for


def _label(key: object, times: object) -> str:
    """``ICMPv4 Echo request [8] (13)`` for the counter key ``icmpv4:8``."""
    family, *numbers = str(key).split(":")
    version = 6 if family == "icmpv6" else 4
    if not numbers[0].isdigit():
        return f"ICMPv{version} later fragments ({st.count(times)})"
    kind = int(numbers[0])
    name = type_name(version, kind)
    if len(numbers) > 1:
        name = f"{name}: {code_name(version, kind, int(numbers[1]))}"
    return f"ICMPv{version} {name} [{'/'.join(numbers)}] ({st.count(times)})"


def _hosts(ranked: object) -> str:
    pairs = list(ranked or [])  # type: ignore[call-overload]
    return ", ".join(f"{ip} ({st.count(n)})" for ip, n in pairs) or "-"


def _first_bytes(payload: dict) -> str:
    """Text as text, anything else in hex: the dots of a binary header say nothing."""
    data = bytes.fromhex(str(payload["payload_hex"]))
    if sum(32 <= byte <= 126 for byte in data) >= 0.7 * len(data):
        return str(payload["payload_preview"])
    return data[:16].hex(" ", 4) + ("…" if len(data) > 16 else "")


def _busiest(rows: object) -> list[dict]:
    return sorted(rows or [], key=lambda r: (-r.get("packets", 0), r.get("first_seen") or 0.0))  # type: ignore[call-overload]


def render_icmp_summary(summary: IcmpSummary, limit: int = 12, verbose: bool = False) -> str:
    rep = st.Report("ICMP", summary.path)
    if not summary.total_packets:
        return rep.absent("ICMP traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="tunnel, interception or flood over ICMP: investigate",
                                medium="ICMP activity to review")
    dur = summary.duration_seconds
    rep.headline(severity, text, st.join([
        f"{st.plural(summary.total_packets, 'ICMP packet')} ({st.count(summary.ipv4_packets)} v4, {st.count(summary.ipv6_packets)} v6)",
        st.size(summary.total_bytes),
        st.duration(dur) if dur else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(len(summary.src_ips), 'source')} -> {st.plural(len(summary.dst_ips), 'destination')}",
        f"{st.plural(summary.echo_messages, 'echo message')} " + (
            f"with {summary.echo_data_bytes / summary.echo_messages:,.0f} bytes on average, {summary.max_payload_bytes:,} at most"
            if summary.echo_data_bytes else "without data") if summary.echo_messages else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rep.section("Types", st.kv([("Types", st.top(summary.type_counts, 8, fmt=_label))]))
    tunnels = sorted(summary.tunnels, key=lambda t: -t["bytes"])
    rep.section("Echo data of its own", st.table(
        ["Flow", "Requests", "Changing", "Replies", "Own data", "Volume", "First", "Last"],
        [[st.flow(t["src"], t["dst"]), st.count(t["requests"]), st.count(t["changing"]), st.count(t["replies"]),
          st.bad(st.count(t["foreign"])) if t["foreign"] else "0", st.size(t["bytes"]), st.ts(t["first_seen"]), st.ts(t["last_seen"])]
         for t in tunnels], align="lrrrrrll", noun="flow", beneath=[f"carries {t['carries']}" if t["carries"] else "" for t in tunnels],
    ))
    rep.section("Redirects", st.table(
        ["Sent by", "To", "For traffic to", "New gateway", "Times", "First", "Last"],
        [[r["src"], r["dst"], r["target"], st.caution(r["gateway"]) if r["gateway"] != r["target"] else "direct", st.count(r["packets"]),
          st.ts(r["first_seen"]), st.ts(r["last_seen"])] for r in _busiest(summary.redirects)], align="llllrll", noun="redirect",
    ))
    rep.section("Unreachable", st.table(
        ["Flow", "Service", "Problem", "Reported by", "Times", "First", "Last"],
        [[st.flow(r["src"], r["dst"]), r["service"], r["problem"], "the destination" if r["reporter"] == r["dst"] else r["reporter"],
          st.count(r["packets"]), st.ts(r["first_seen"]), st.ts(r["last_seen"])]
         for r in _busiest(summary.unreachable) if r["problem"] != "TTL exceeded in transit" and r["problem"] != "Hop limit exceeded"],
        align="llllrll", noun="flow",
    ))
    rep.section("Routes", st.table(
        ["From", "To", "Routers", "Answered by"],
        [[t["src"], t["dst"], len(t["routers"]), ", ".join(map(str, t["routers"]))]
         for t in sorted(summary.traces, key=lambda t: -len(t["routers"]))], align="llrl", noun="route",
    ))
    rep.section("Routers", st.table(
        ["Router", "Announces", "Lifetime", "Times", "First", "Last"],
        [[r["router"], r["offers"] or "-", f"{r['lifetime']}s", st.count(r["packets"]), st.ts(r["first_seen"]), st.ts(r["last_seen"])]
         for r in _busiest(summary.routers)], align="llrrll", noun="router",
    ))
    rep.section("Echo sessions", st.table(
        ["Flow", "ID", "Requests", "Replies", "First", "Last"],
        [[st.flow(s["src"], s["dst"]), s["id"], st.count(s["requests"]), st.count(s["replies"]), st.ts(s["first_seen"]), st.ts(s["last_seen"])]
         for s in _busiest(summary.sessions)], align="lrrrll", noun="session",
    ))
    rep.section("Echo data", st.table(
        ["Data (first bytes)", "Count", "Size", "Entropy", "Sources", "Destinations"],
        [[_first_bytes(p), st.count(p["count"]), st.count(p["size"]), f"{p['entropy']:.2f}", _hosts(p["top_sources"]),
          _hosts(p["top_destinations"])] for p in summary.payload_summaries],
        align="lrrrll", widths=(38, None, None, None, 26, 26), noun="payload", max_rows=5, tail=5, total=summary.payload_digests or None,
    ))

    # ---- reference (-v) --------------------------------------------------
    rep.section("Codes", st.kv([("Codes", st.top(summary.code_counts, None, fmt=_label))]), detail=True)
    categories = sorted(set(summary.request_counts) | set(summary.response_counts))
    rep.section("Requests and replies", st.table(
        ["Category", "Requests", "Replies"],
        [[c, st.count(summary.request_counts.get(c, 0)), st.count(summary.response_counts.get(c, 0))] for c in categories],
        align="lrr", max_rows=None,
    ), detail=True)
    rep.section("Conversations", st.table(
        ["Flow", "Protocol", "Packets", "Bytes", "First", "Last"],
        [[st.flow(c["src"], c["dst"]), str(c["protocol"]).replace("icmp", "ICMP"), st.count(c["packets"]), st.size(c["bytes"]),
          st.ts(c["first_seen"]), st.ts(c["last_seen"])] for c in _busiest(summary.conversations)],
        align="llrrll", max_rows=None,
    ), detail=True)
    rep.section("Endpoints", st.kv([
        counter_line("Sources", summary.src_ip_counts, None), counter_line("Destinations", summary.dst_ip_counts, None),
        counter_line("Users in echo data", summary.observed_users, None), ("Files in echo data", ", ".join(summary.files_discovered)),
    ]), detail=True)

    victim = next((str(t["src"]) for t in summary.tunnels if t["foreign"]), "") or st.focus_host(findings)
    rep.chain(
        (f"--hostdetails -ip {victim}", "the host behind the finding") if victim else None,
        (f"--timeline -ip {victim}", "what it did before and after") if victim else None,
        ("--arp", "whether ARP was spoofed to get between the two") if any(f.attack == "T1557.002" for f in findings) else None,
        ("--scan", "what else the sweeping host looked for") if any(f.title == "Ping sweep" for f in findings) else None,
    )
    return rep.render()
