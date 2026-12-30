"""Rendered output for encrypted DNS: who asks which resolver over HTTPS, TLS or
QUIC, where a DNS sensor sees nothing, and past which name server."""

from __future__ import annotations

from ..encrypted_dns import EncryptedDnsSummary
from . import _style as st
from ._kv import findings_for


def render_encrypted_dns_summary(summary: EncryptedDnsSummary) -> str:
    rep = st.Report("Encrypted DNS", summary.path)
    if not summary.resolvers:
        return rep.absent("encrypted DNS", summary.errors)
    findings = findings_for(summary)
    resolvers = sorted(summary.resolvers, key=lambda row: (-row.connection_count, -row.client_bytes, row.client, row.server))
    severity, text = st.verdict(findings, high="lookups that hide", medium="encrypted lookups to review", low="lookups that the network's name server doesn't see")
    rep.headline(severity, text, st.join([
        st.plural(sum(row.connection_count for row in summary.resolvers), "connection"),
        f"{st.plural(len(summary.clients), 'client')} -> {st.plural(len({row.server for row in summary.resolvers}), 'resolver')}",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Resolvers", st.table(
        ["Client", "Resolver", "Name", "Run by", "Over", "Connections", "Answered", "Sent", "Received", "First"] + (["Last"] if st.verbose() else []),
        [[row.client, f"{row.server}:{row.server_port}", row.name or "-", row.owner or "-", row.way, st.count(row.connection_count),
          st.count(row.answered_count), st.size(row.client_bytes), st.size(row.server_bytes) if row.way != "HTTP" else "-", st.ts(row.first_seen)]
         + ([st.ts(row.last_seen)] if st.verbose() else []) for row in resolvers],
        align="lllllrrrrll", noun="resolver", spare=("Name", "Run by"),
    ))
    rep.section("Name servers in clear text", st.table(
        ["Client", "Asks"], [[client, server] for client, server in summary.own_servers.items()], align="ll", noun="client",
    ), detail=True)
    host = st.focus_host(findings) or resolvers[0].client
    rep.chain(
        (f"--dnsqueries -ip {host}", "what it asks in clear text") if summary.own_servers else None,
        ("--tls --quic", "the connections themselves, with the client's fingerprint"),
    )
    return rep.render()
