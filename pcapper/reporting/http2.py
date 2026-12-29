"""Rendered output for HTTP/2 in clear text: attacks, then every request with its
answer, the connections, and how much HTTP/2 stays hidden inside TLS."""

from __future__ import annotations

from ..http2 import Http2Request, Http2Summary
from . import _style as st
from ._common import _redact_in_text
from ._kv import findings_for


def _answer(row: Http2Request) -> str:
    parts = [str(row.status) if row.status is not None else "", f"gRPC status {row.grpc_status}" if row.grpc_status else "", row.ended_by]
    return ", ".join(part for part in parts if part) or "-"


def render_http2_summary(summary: Http2Summary) -> str:
    rep = st.Report("HTTP/2", summary.path)
    hidden = sum(summary.tls_clients.values())
    inside = f"{st.plural(hidden, 'connection')} of {st.plural(len(summary.tls_clients), 'client')}" if hidden else ""
    if not summary.connections and not hidden:
        return rep.absent("HTTP/2", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="attacks over HTTP/2", medium="HTTP/2 requests to review")
    if not summary.connections:
        severity, text = False, f"HTTP/2 only inside TLS: {inside}"
    elif not findings:
        severity, text = False, f"{st.plural(len(summary.requests), 'request')} in clear text"
    rep.headline(severity, text, st.join([
        f"{st.plural(len(summary.connections), 'connection')} in clear text" if summary.connections else "",
        st.plural(len(summary.requests), "request") if findings else "", st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen
        else "",
    ]))
    rep.scope(f"{inside} more inside TLS" if hidden and summary.connections else "")
    rep.errors(summary.errors)
    rep.findings(findings)
    wide = st.verbose()
    rep.section("Requests", st.table(
        ["Time", "Packet", "Client", "Method", "Request", "Answer", "Sent", "Received", "Type"] + (["Server", "Stream", "User agent", "Last"] if wide
                                                                                                   else []),
        [[st.ts(row.first_seen), st.count(row.packet), row.client, row.method or "-", _redact_in_text(f"{row.host}{row.path}") or "-", _answer(row),
          st.size(row.sent) if row.sent else "-", st.size(row.received) if row.received else "-", row.content_type.partition(";")[0] or "-"]
         + ([f"{row.server}:{row.port}", row.stream, row.user_agent or "-", st.ts(row.last_seen)] if wide else []) for row in summary.requests],
        align="lrllllrrllrll", noun="request", spare=("Sent",),
    ))
    rep.section("Connections", st.table(
        ["Client", "Server", "Began", "Requests", "Ended by", "First", "Last"],
        [[f"{row.client}:{row.client_port}", f"{row.server}:{row.port}", row.began, st.count(row.stream_count), row.ended_by or "-",
          st.ts(row.first_seen),
          st.ts(row.last_seen)] for row in summary.connections],
        align="lllrlll", noun="connection",
    ))
    rep.section("Inside TLS", st.table(
        ["Client", "Connections"], [[client, st.count(count)] for client, count in summary.tls_clients.most_common()], align="lr", noun="client",
    ), detail=True)
    rep.chain(
        ("--files", "the files that came over HTTP/2, too") if summary.connections else None,
        ("--tls", "whom the hidden connections went to") if hidden else None,
        ("--decrypt --tls-keylog FILE", "what they said, with the keys of a client") if hidden else None,
        ("--http", "the requests over HTTP/1"),
    )
    return rep.render()
