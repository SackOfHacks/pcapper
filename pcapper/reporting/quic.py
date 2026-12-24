"""Rendered output for QUIC analysis.

Findings first, then the servers by the name each handshake asked for
(SNI), the application protocol offered (ALPN) and the client stacks (JA4),
read from the connections' decrypted Initial packets -- the same view
``--tls`` gives of TLS over TCP. Each handshake is ``-v``."""

from __future__ import annotations

from collections import Counter

from ..quic import QuicSummary, quic_version_name
from . import _style as st
from ._kv import counter_line, findings_for, window


def _lead(counter: Counter) -> str:
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    return str(items[0][0]) if items else ""


def _alpn(offered: object) -> str:
    """The first protocol a client offered (the server's pick is in its
    encrypted reply), with how many more it offered."""
    items = [str(a) for a in (offered or [])]  # type: ignore[union-attr]
    if not items:
        return "-"
    return items[0] + (st.dim(f" +{len(items) - 1}") if len(items) > 1 else "")


def render_quic_summary(summary: QuicSummary) -> str:
    rep = st.Report("QUIC", getattr(summary, "path", "") or "")
    findings = findings_for(summary, ot=False)
    errors = list(getattr(summary, "errors", None) or [])
    if not summary.quic_packets and not st.material(findings):
        return rep.absent("QUIC traffic", errors)
    conns = list(getattr(summary, "connections", None) or [])
    severity, text = st.verdict(findings, high="QUIC activity to investigate", medium="QUIC connections to review")
    dur = summary.duration_seconds
    rep.headline(severity, text, st.join([
        f"{st.count(summary.quic_packets)} QUIC packets",
        st.plural(len(conns), "handshake") if conns else "no handshake seen",
        st.duration(dur) if dur else "", window(summary),
    ]))
    rep.scope(f"{st.plural(len(summary.clients), 'client')} -> {st.plural(len(summary.servers), 'server')}")
    if errors:
        rep.section("Errors", [f"  {st.bad('!')} {e}" for e in errors])
    rep.findings(findings)

    # Flows ("client->server:port") give every server and its clients,
    # handshake seen or not; the handshakes add the names.
    packets: Counter[str] = Counter()
    servers: dict[str, dict] = {}

    def _server(key: str) -> dict:
        return servers.setdefault(key, {"names": Counter(), "alpn": [], "clients": set(), "hellos": 0})

    for flow, n in (summary.flow_counts or {}).items():
        client, _, key = str(flow).partition("->")
        packets[key] += int(n)
        _server(key)["clients"].add(client)
    for c in conns:
        e = _server(f"{c['server']}:{c['server_port']}")
        e["hellos"] += 1
        e["clients"].add(str(c["client"]))
        if c["sni"]:
            e["names"][str(c["sni"])] += 1
        if not e["alpn"]:
            e["alpn"] = list(c["alpn"] or [])

    def _names(e: dict) -> str:
        if not e["hellos"]:
            return st.dim("(no handshake seen)")
        if not e["names"]:
            return st.caution("no SNI")
        more = len(e["names"]) - 1
        return st.cut(_lead(e["names"]), 30) + (st.dim(f" +{more}") if more else "")

    # Ranked by handshakes, so the server a client keeps reconnecting to leads.
    rep.section("Servers", st.ranked(
        ["Server", "Names", "Hellos", "Clients", "ALPN", "Packets"],
        [[k, _names(e), st.count(e["hellos"]), st.count(len(e["clients"])),
          _alpn(e["alpn"]), st.count(packets.get(k, 0))]
         for k, e in sorted(servers.items(), key=lambda kv: (-kv[1]["hellos"], -packets.get(kv[0], 0), kv[0]))],
        align="llrrlr", widths=(40, None, None, None, 16, None), noun="server",
    ))

    ja4_hellos: Counter[str] = Counter()
    ja4_clients: dict[str, Counter] = {}
    ja4_names: dict[str, Counter] = {}
    for c in conns:
        ja4 = str(c["ja4"])
        ja4_hellos[ja4] += 1
        ja4_clients.setdefault(ja4, Counter())[str(c["client"])] += 1
        ja4_names.setdefault(ja4, Counter())[str(c["sni"] or "")] += 1
    rep.section("Client fingerprints (JA4)", st.ranked(
        ["JA4", "Hellos", "Clients", "Names", "Top name"],
        [[h, st.count(n), _lead(ja4_clients[h]), st.count(len([x for x in ja4_names[h] if x])),
          _lead(Counter({k: v for k, v in ja4_names[h].items() if k})) or st.caution("no SNI")]
         for h, n in sorted(ja4_hellos.items(), key=lambda kv: (-kv[1], kv[0]))],
        align="lrlrl", widths=(38, None, 24, None, 34), noun="fingerprint",
    ))

    versions: Counter[str] = Counter()
    for version, n in (summary.versions or {}).items():
        versions[quic_version_name(version)] += int(n)
    rep.section("Activity", st.kv([counter_line("Versions", versions), counter_line("Clients", summary.clients)]))

    rep.section("Handshakes", st.table(
        ["Time", "Client -> server", "Server name", "Version", "ALPN", "JA4"],
        [[st.ts(c["ts"]), f"{c['client']}:{c['client_port']} -> {c['server']}:{c['server_port']}",
          str(c["sni"] or "") or st.caution("no SNI"), str(c["version"]), _alpn(c["alpn"]), str(c["ja4"])]
         for c in sorted(conns, key=lambda c: float(c["ts"] or 0))],
        align="llllll", max_rows=None, noun="handshake",
    ), detail=True)
    rep.section("Details", st.kv([counter_line("Flows", summary.flow_counts, None),
                                  ("Total packets", st.count(summary.total_packets))]), detail=True)

    unnamed = next((f for f in findings if f.title.startswith("QUIC to a bare IP")), None)
    if unnamed is not None and unnamed.src:
        rep.chain(
            (f"--hostdetails -ip {unnamed.src}", "the host that dialed the bare IP"),
            (f"--timeline -ip {unnamed.src}", "what it did around those connections"),
            ("--dnsqueries", f"whether any name the clients looked up answers {unnamed.dst}"),
        )
    else:
        top_client = _lead(Counter(dict(summary.clients or {})))
        rep.chain(
            ("--dnsqueries", "the names the clients resolved before connecting"),
            ("--tls", "the same servers over TLS on TCP"),
            *([(f"--hostdetails -ip {top_client}", "the busiest QUIC client")] if top_client else []),
        )
    return rep.render()
