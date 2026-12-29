"""Rendered output for HTTP analysis.

Default view: findings, programs downloaded, POST payloads, the hosts that were
asked and the URLs (frequent and rare), user agents with the hosts each one
reached, clients, the method and status mix and session tokens. -v adds
conversations, servers, referrers, server software and every file.
"""

from __future__ import annotations

from collections import Counter

from ..file_types import EXECUTABLE_FILE_TYPES
from ..http import HttpSummary
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for

_HTTP_STATUS_TEXT = {
    100: "Continue",
    101: "Switching Protocols",
    102: "Processing",
    103: "Early Hints",
    200: "OK",
    201: "Created",
    202: "Accepted",
    203: "Non-Authoritative Information",
    204: "No Content",
    205: "Reset Content",
    206: "Partial Content",
    207: "Multi-Status",
    208: "Already Reported",
    226: "IM Used",
    300: "Multiple Choices",
    301: "Moved Permanently",
    302: "Found",
    303: "See Other",
    304: "Not Modified",
    305: "Use Proxy",
    307: "Temporary Redirect",
    308: "Permanent Redirect",
    400: "Bad Request",
    401: "Unauthorized",
    402: "Payment Required",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    406: "Not Acceptable",
    407: "Proxy Authentication Required",
    408: "Request Timeout",
    409: "Conflict",
    410: "Gone",
    411: "Length Required",
    412: "Precondition Failed",
    413: "Payload Too Large",
    414: "URI Too Long",
    415: "Unsupported Media Type",
    416: "Range Not Satisfiable",
    417: "Expectation Failed",
    418: "I'm a Teapot",
    421: "Misdirected Request",
    422: "Unprocessable Entity",
    423: "Locked",
    424: "Failed Dependency",
    425: "Too Early",
    426: "Upgrade Required",
    428: "Precondition Required",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    451: "Unavailable For Legal Reasons",
    500: "Internal Server Error",
    501: "Not Implemented",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
    505: "HTTP Version Not Supported",
    506: "Variant Also Negotiates",
    507: "Insufficient Storage",
    508: "Loop Detected",
    510: "Not Extended",
    511: "Network Authentication Required",
}


# A certificate check asks for a new URL each time (RFC 6960, A.1: the request in
# Base64); this is its hash algorithm, SHA-1, as it stands in all of them.
_OCSP_MARK = "BgUrDgMCGg"


def _http_status_text(value: object) -> str:
    try:
        return _HTTP_STATUS_TEXT.get(int(str(value).strip()), "-")
    except ValueError:
        return "-"


def _status_mix(statuses: Counter) -> str:
    return st.top(statuses, 3, lambda code, n: f"{code} ({st.count(n)})")


def _urls(url_counts: Counter) -> Counter:
    """The URLs, certificate checks folded to one row for each responder."""
    folded: Counter = Counter()
    for url, n in url_counts.items():
        text = str(url)
        if _OCSP_MARK in text:
            scheme, _, rest = text.partition("://")
            text = f"{scheme}://{rest.split('/', 1)[0]}/<certificate check>"
        folded[text] += n
    return folded


def _clients(summary: HttpSummary) -> list[dict]:
    rows: dict[str, dict] = {}
    for conv in summary.conversations:
        row = rows.setdefault(conv.client_ip, {
            "client": conv.client_ip, "requests": 0, "responses": 0, "servers": 0, "sent": 0, "received": 0, "first": None, "last": None})
        row["requests"] += conv.requests
        row["responses"] += conv.responses
        row["servers"] += 1
        row["sent"] += conv.sent_bytes
        row["received"] += conv.received_bytes
        for name, value, pick in (("first", conv.first_seen, min), ("last", conv.last_seen, max)):
            if value is not None:
                row[name] = value if row[name] is None else pick(row[name], value)
    return sorted(rows.values(), key=lambda row: (-row["requests"], row["client"]))


def render_http_summary(summary: HttpSummary, limit: int = 12, verbose: bool = False) -> str:
    rep = st.Report("HTTP", summary.path)
    findings = findings_for(summary)
    if not summary.total_requests and not summary.total_responses and not st.material(findings):
        return rep.absent("HTTP traffic", summary.errors)
    rows = None if (st.verbose() or verbose) else 8
    # Ranked artifacts: the top 10 and the bottom 10 (the rarest) by default.
    every = {"max_rows": None} if rows is None else {}
    severity, text = st.verdict(findings, high="an attack or malware over HTTP", medium="suspicious HTTP activity to review")
    rep.headline(severity, text, st.join([
        f"{st.plural(summary.total_requests, 'request')} / {st.plural(summary.total_responses, 'response')}",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(summary.unique_clients, 'client')} -> {st.plural(summary.unique_servers, 'server')}",
        st.plural(len(summary.host_counts), "host name"),
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    # A vendor's own updater is no finding, but it is a program: listed too.
    risky = [d for d in summary.downloads if d.get("disguise") or d.get("detected_type") in EXECUTABLE_FILE_TYPES]
    rep.section("Programs and disguised files", st.table(
        ["Flow", "File", "Type", "Disguise", "Bytes", "Packet"],
        [[st.flow(d.get("src", "-"), d.get("dst", "-")), _redact_in_text(str(d.get("filename", "-"))),
          st.bad(str(d.get("detected_type", "-"))), st.bad(str(d.get("disguise"))) if d.get("disguise") else "-",
          st.count(d.get("bytes", 0)), d.get("packet", "-")] for d in risky],
        align="llllrr", max_rows=rows, widths=(None, 48), noun="download",
    ))
    # One row per check-in target: a beacon POSTing every two minutes is one
    # row with its count, not nine identical rows.
    posts: dict[tuple, dict] = {}
    for p in summary.post_payloads:
        entry = posts.setdefault((p.get("src"), p.get("dst"), p.get("host"), p.get("uri"), p.get("content_type")),
                                 {"n": 0, "bytes": 0, "sample": p.get("sample") or "-"})
        entry["n"] += 1
        entry["bytes"] += int(p.get("bytes", 0) or 0)
    rep.section("POST payloads", st.table(
        ["Flow", "Host", "URI", "Posts", "Bytes", "Sample"],
        [[st.flow(src or "-", dst or "-"), host or "-", _redact_in_text(uri or "-"), st.count(e["n"]), st.count(e["bytes"]),
          _redact_in_text(e["sample"])] for (src, dst, host, uri, _ct), e in sorted(posts.items(), key=lambda kv: -kv[1]["n"])],
        align="lllrrl", max_rows=rows, widths=(None, 26, 30, None, None, 36), noun="POST target",
    ))

    rep.section("Hosts", st.ranked(
        ["Host", "Address", "Requests", "Answers", "Clients", "First"],
        [[h.host, st.several(h.addresses), st.count(h.requests), _status_mix(h.statuses), st.several(h.clients), st.ts(h.first_seen)]
         for h in summary.hosts],
        align="llrlll", widths=(40, None, None, 26), noun="host", **every,
    ))
    rep.section("URLs", st.ranked(["URL", "Requests"],
                                  [[_redact_in_text(u), st.count(n)] for u, n in _urls(summary.url_counts).most_common()],
                                  align="lr", widths=(100,), noun="URL", **every))
    rep.section("User agents", st.ranked(
        ["User-Agent", "Requests", "Clients", "Hosts"],
        [[a.user_agent, st.count(a.requests), st.several(a.clients), st.several(a.hosts)] for a in summary.agents],
        align="lrll", widths=(52, None, None, 32), noun="user agent", **every))
    rep.section("Clients", st.ranked(
        ["Client", "Requests", "Responses", "Servers", "Sent", "Received", "First", "Last"],
        [[c["client"], st.count(c["requests"]), st.count(c["responses"]), st.count(c["servers"]), st.size(c["sent"]),
          st.size(c["received"]), st.ts(c["first"]), st.ts(c["last"])] for c in _clients(summary)],
        align="lrrrrrll", noun="client", **every))
    rep.section("Requests and responses", st.kv([
        counter_line("Methods", summary.method_counts, 8),
        ("Statuses", st.top(summary.status_counts, 8, lambda k, v: f"{k} {_http_status_text(k)} ({st.count(v)})".replace(" - (", " ("))),
        counter_line("Versions", summary.version_counts, 4),
    ]))
    rep.section("Session tokens", st.ranked(
        ["Token", "Seen"], [[_redact_in_text(t), st.count(n)] for t, n in summary.session_tokens.most_common()],
        align="lr", widths=(100,), noun="token", **every))

    # ---- reference material (-v) ----------------------------------------
    rep.section("Conversations", st.table(
        ["Flow", "Requests", "Responses", "Methods", "Answers", "Sent", "Received", "First", "Last"],
        [[st.flow(c.client_ip, c.server_ip), st.count(c.requests), st.count(c.responses), st.top(c.methods, 3), _status_mix(c.statuses),
          st.size(c.sent_bytes), st.size(c.received_bytes), st.ts(c.first_seen), st.ts(c.last_seen)]
         for c in sorted(summary.conversations, key=lambda c: (-c.requests, -c.responses))],
        align="lrrllrrll", max_rows=None), detail=True)
    rep.section("Servers", st.table(
        ["Server", "Responses", "Hosts"],
        [[server, st.count(n), st.several(summary.server_host_counts.get(server) or Counter(), 5)]
         for server, n in summary.server_counts.most_common()], align="lrl", max_rows=None), detail=True)
    rep.section("Referrers", st.table(
        ["Referrer", "Asked for", "Requests"],
        [[_redact_in_text(ref), st.several(summary.referrer_request_host_counts.get(ref) or Counter(), 2), st.count(n)]
         for ref, n in summary.referrer_counts.most_common()], align="llr", max_rows=None), detail=True)
    rep.section("Server software", st.kv([
        counter_line("Server headers", summary.server_headers, None),
        counter_line("Content types", summary.content_types, None),
    ]), detail=True)
    rep.section("Downloads", st.table(
        ["Flow", "File", "Type", "Disguise", "Content-Type", "Bytes", "Packet"],
        [[st.flow(d.get("src"), d.get("dst")), _redact_in_text(str(d.get("filename", "-"))), d.get("detected_type", "-"), d.get("disguise") or "-",
          d.get("content_type") or "-", st.count(d.get("bytes", 0)), d.get("packet", "-")] for d in summary.downloads],
        align="lllllrr", max_rows=None), detail=True)
    rep.section("File names", st.table(
        ["Name", "Times"], [[_redact_in_text(str(name)), st.count(n)] for name, n in summary.file_artifacts.most_common()],
        align="lr", max_rows=None), detail=True)

    host = st.focus_host(findings) or (str(summary.client_counts.most_common(1)[0][0]) if summary.client_counts else "")
    rep.chain(
        ("--files", "the objects these responses carried, hashed and extractable") if summary.downloads or summary.file_artifacts else None,
        (f"--webrequests -ip {host}", "every request that host made, in order, with headers") if host else None,
        ("--beacon", "the cadence of the check-ins") if any("check-ins" in f.title for f in findings) else None,
        ("--creds", "the accounts and passwords in these requests") if any("logon" in f.title or "password" in f.title for f in findings) else None,
        ("--tls", "the HTTPS the same hosts used"),
    )
    return rep.render()
