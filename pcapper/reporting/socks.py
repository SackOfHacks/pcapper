"""Rendered output for SOCKS: which proxies there are and who uses them, each
connection they were asked for with its outcome and what went through."""

from __future__ import annotations

from collections import Counter

from ..socks import SocksConnection, SocksSummary
from . import _style as st
from ._kv import findings_for


def _outcome(row: SocksConnection) -> str:
    text = row.outcome or "-"
    return st.good(text) if text == "granted" else st.bad(text) if "refused" in text else text


def render_socks_summary(summary: SocksSummary) -> str:
    rep = st.Report("SOCKS", summary.path)
    findings = findings_for(summary)
    rows = summary.connections
    if not rows:
        return rep.absent("SOCKS proxy traffic", summary.errors)
    severity, text = st.verdict(findings, high="proxy use to investigate", medium="proxy use to review")
    first, last = summary.first_seen, summary.last_seen
    rep.headline(severity, text, st.join([
        st.plural(len(rows), "connection"), st.top(Counter(row.version for row in rows), 3),
        st.duration(last - first) if first is not None and last is not None else "", st.ts_range(first, last) if first is not None else "",
    ]))
    rep.scope(f"{st.plural(len({row.client for row in rows}), 'client')} -> "
              f"{st.plural(len({(row.server, row.port) for row in rows}), 'proxy', 'proxies')}")
    rep.errors(summary.errors)
    rep.findings(findings)
    proxies: dict[tuple[str, object], list[SocksConnection]] = {}
    for row in rows:  # one that dials out has another port each time
        proxies.setdefault((row.server, "dials out" if row.dialled_out else row.port), []).append(row)
    rep.section("Proxies", st.table(
        ["Proxy", "Port", "Version", "Logon by", "Clients", "Connections", "Granted", "Targets", "Sent", "Received"],
        [[server, port, ", ".join(sorted({row.version for row in theirs})), ", ".join(sorted({row.method for row in theirs if row.method})) or "-",
          st.several(Counter(row.client for row in theirs)), st.count(len(theirs)), st.count(sum(row.outcome == "granted" for row in theirs)),
          st.count(len({(row.target, row.target_port) for row in theirs if row.target})), st.size(sum(row.client_bytes for row in theirs)),
          st.size(sum(row.server_bytes for row in theirs))]
         for (server, port), theirs in sorted(proxies.items(), key=lambda pair: -len(pair[1]))],
        align="lllllrrrrr", noun="proxy", below={"Version": ()},
    ))
    rep.section("Connections", st.table(
        ["Time", "Client -> proxy", "Target", "Outcome", "Carries", "Account", "Sent", "Received", "Duration"],
        [[st.ts(row.first_seen), st.flow(row.client, f"{row.server}:{row.port}"),
          (f"[{row.target}]" if ":" in row.target else row.target) + f":{row.target_port}" if row.target else "-", _outcome(row), row.carries or "-",
          row.account or "-",
          st.size(row.client_bytes), st.size(row.server_bytes), st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0))] for row in rows],
        align="llllllrrr", noun="connection", spare=("Carries", "Account"), keep=("Target", "Outcome"),
        below={"Duration": (), "Carries": [row.carries for row in rows], "Received": (), "Sent": ()},
    ))
    host = st.focus_host(findings) or rows[0].client
    rep.chain(
        ("--creds", "the passwords given to the proxy") if summary.logons else None,
        ("--tls", "the certificates of what went through") if any(row.carries.startswith("TLS") for row in rows) else None,
        (f"--timeline -ip {host}", "what else this host did"),
    )
    return rep.render()
