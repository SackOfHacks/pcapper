"""Rendered output for TLS: findings, then the servers with the names they were
asked for, the versions they chose and who issued their certificates, then the
clients' fingerprints. -v adds every name, client and conversation, the ciphers
and the alerts; --certificates holds the certificates themselves."""

from __future__ import annotations

from collections import Counter
from typing import Dict, List, Union

from ..tls import TlsConversation, TlsServer, TlsSummary
from ..tls_names import BROKEN_VERSIONS, OLD_VERSIONS
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for


def _versions(versions: Counter[str]) -> str:
    text = st.several(versions)
    return st.caution(text) if (BROKEN_VERSIONS | OLD_VERSIONS) & set(versions) else text


def _inside(row: Union[TlsConversation, TlsServer]) -> str:
    """What carries the handshake where it is not TCP itself."""
    return f"proxy {row.server_ip}" if row.asked else {"DTLS": "UDP", "OpenVPN": "OpenVPN"}.get(row.protocol, "-")


def _server(row: Union[TlsConversation, TlsServer]) -> str:
    return row.asked or f"{row.server_ip}:{row.server_port}"


def _name(names: Counter[str]) -> str:
    return _redact_in_text(st.several(names)) if names else st.dim("no name")


def _clients(summary: TlsSummary) -> List[List[object]]:
    rows: Dict[str, Dict[str, Counter[str]]] = {}
    for one in summary.conversations:
        row = rows.setdefault(one.client_ip, {key: Counter() for key in ("names", "servers", "ja4", "volume")})
        row["servers"][one.asked or one.server_ip] += one.session_count
        row["ja4"].update(one.ja4)
        row["volume"].update({"out": one.client_bytes, "in": one.server_bytes, "nameless": 0 if one.sni else one.session_count})
        if one.sni:
            row["names"][one.sni] += one.session_count
    return [[client, st.count(n), st.count(len(row["servers"])), st.count(len(row["names"])), st.count(row["volume"]["nameless"]),
             st.count(len(row["ja4"])), st.size(row["volume"]["out"]), st.size(row["volume"]["in"]), st.top(row["names"], 3) or "-"]
            for client, n in summary.client_counts.most_common() for row in (rows[client],)]


def render_tls_summary(summary: TlsSummary) -> str:
    rep = st.Report("TLS", summary.path)
    if not summary.session_count and not summary.others:
        return rep.absent("TLS traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="something hides in or behind the encryption", medium="TLS sessions to review",
                                low="minor TLS faults")
    rep.headline(severity, text, st.join([
        st.plural(summary.session_count, "session"),
        f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len(summary.server_counts), 'server')}",
        st.plural(len(summary.sni_counts), "server name"), st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    unanswered = summary.session_count - summary.server_hellos
    rep.scope(st.join([
        st.top(summary.versions, 4),
        f"{st.count(unanswered)} without the server's hello" if unanswered > 0 else "",
        f"{st.count(summary.resumed_count)} resumed" if summary.resumed_count else "",
        f"{st.count(summary.nameless_count)} asked for no name" if summary.nameless_count else "",
        f"{st.count(summary.ech_count)} with Encrypted Client Hello" if summary.ech_count else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    several = len(summary.client_counts) > 1
    rep.section("Servers", st.ranked(
        ["Server", "Inside", "Name", "Sessions", "Clients", "Version", "Sent", "Received", "Issued by"],
        [[_server(row), _inside(row), _name(row.names),
          st.count(row.session_count), st.count(len(row.clients)) if several else "-", _versions(row.versions), st.size(row.client_bytes),
          st.size(row.server_bytes), st.caution("itself") if "itself" in row.issuers else _redact_in_text(st.several(row.issuers))]
         for row in summary.servers],
        align="lllrrlrrl", widths=(None, None, 34, None, None, None, None, None, 24), noun="server", spare=("Inside", "Clients"),
    ))
    rep.section("Port 443 without TLS", st.table(
        ["Client", "Server", "Spoke", "Connections", "Sent", "Received", "First"],
        [[row.client_ip, row.server_ip, row.spoken, st.count(row.connection_count), st.size(row.client_bytes), st.size(row.server_bytes),
          st.ts(row.first_seen)] for row in summary.others],
        align="lllrrrl", noun="row",
    ))
    rep.section("Client fingerprints", st.ranked(
        ["JA4", "JA3", "Sessions", "Clients", "Name"],
        [[row.ja4, st.several(row.ja3), st.count(row.session_count), st.several(row.clients) if several else "-", _name(row.names)]
         for row in summary.fingerprints],
        align="llrll", widths=(None, None, None, None, 34), noun="fingerprint", spare=("Clients",),
    ))
    marked = sorted(((int(str(info.get("malicious") or 0)), int(str(info.get("suspicious") or 0)), name, info)
                     for name, info in summary.vt_results.items()), key=lambda row: (-row[0], -row[1], row[2]))
    rep.section("VirusTotal", st.table(
        ["Name", "Malicious", "Suspicious", "Reputation", "Report"],
        [[name, st.bad(st.count(bad)) if bad else "0", st.count(doubtful), info.get("reputation", "-"), info.get("report_url", "-")]
         for bad, doubtful, name, info in marked if bad or doubtful or st.verbose()],
        align="lrrrl", max_rows=15, noun="name",
    ))

    # ---- reference (-v) --------------------------------------------------
    rep.section("Clients", st.table(
        ["Client", "Sessions", "Servers", "Names", "No name", "Fingerprints", "Sent", "Received", "Top names"], _clients(summary),
        align="lrrrrrrrl", noun="client",
    ), detail=True)
    rep.section("Server names", st.table(
        ["Name", "Sessions"], [[_redact_in_text(name), st.count(n)] for name, n in summary.sni_counts.most_common()], align="lr", noun="name",
    ), detail=True)
    rep.section("Conversations", st.table(
        ["Client", "Server", "Inside", "Name", "Sessions", "With data", "Packets", "Sent", "Received", "First", "Last", "Version", "Cipher", "ALPN",
         "Issued by", "JA4", "JA3", "JA4S"],
        [[row.client_ip, _server(row), _inside(row), _redact_in_text(row.sni) or "-", st.count(row.session_count), st.count(row.established_count), st.count(row.packets),
          st.size(row.client_bytes), st.size(row.server_bytes), st.ts(row.first_seen), st.ts(row.last_seen),
          *(st.top(counter, None) or "-" for counter in (row.versions, row.ciphers, row.alpn, row.issuers, row.ja4, row.ja3, row.ja4s))]
         for row in summary.conversations],
        align="llllrrrrr", noun="conversation", spare=("Inside",),
    ), detail=True)
    rep.section("Counters", st.kv([
        ("Packets", f"{st.count(summary.total_packets)} in the capture, {st.count(summary.tls_packets)} of TLS"),
        ("Hellos", f"{st.count(summary.client_hellos)} by clients, {st.count(summary.server_hellos)} by servers"),
        ("Sessions", f"{st.count(summary.established_count)} of {st.count(summary.session_count)} with data both ways"),
        counter_line("Versions", summary.versions, None),
        counter_line("Ciphers", summary.ciphers, None),
        counter_line("ALPN", summary.alpn_counts, None),
        counter_line("Alerts", summary.alert_counts, None),
        counter_line("JA4S", summary.ja4s_counts, None),
    ]), detail=True)

    host = st.focus_host(findings)
    material = any(st.sev_rank(f.severity) >= 2 for f in findings)
    rep.chain(
        (f"--hostdetails -ip {host}", "the client behind the finding") if host and material else None,
        (f"--timeline -ip {host}", "what it did before and after") if host and material else None,
        ("--beacon", "how regularly it comes back") if any("check-in" in f.title.lower() for f in findings) else None,
        ("--certificates", "the certificates, with their hashes") if any(row.issuers for row in summary.servers) else None,
        ("--quic --encrypted-dns", "encrypted traffic that isn't TLS over TCP"),
    )
    return rep.render()
