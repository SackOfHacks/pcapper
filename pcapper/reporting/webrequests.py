"""Rendered output for --webrequests: the requests that show something by
themselves, each with what it is, then every request with its answer, one per row
or in full with headers and body."""

from __future__ import annotations

from ..webrequests import MARKS, PROGRAM, WebRequestEntry, WebRequestSummary
from . import _style as st
from ._common import _redact_in_text

_FIRST_HEADERS = ("host", "referer", "user-agent", "content-type", "content-length", "origin", "cookie", "authorization")
_ROWS = 15


def _status(item: WebRequestEntry) -> str:
    return "-" if item.response_code is None else f"{item.response_code} {item.response_name}".strip()


def _address(item: WebRequestEntry) -> str:
    return _redact_in_text(f"{item.host}{item.uri}" if item.host != "-" and "://" not in item.uri[:9] and item.method != "CONNECT" else item.uri)


def _flow(item: WebRequestEntry) -> str:
    return st.flow(item.src_ip, f"{item.dst_ip}:{item.dst_port}" if item.dst_port else item.dst_ip)


def _marked(requests: list[WebRequestEntry]) -> list[str]:
    """What shows something by itself, the same request sent again as one row."""
    groups: dict[tuple, list[WebRequestEntry]] = {}
    for item in requests:
        if item.marks:
            groups.setdefault((item.method, _address(item), _flow(item), tuple(map(tuple, item.marks))), []).append(item)
    ranked = sorted(groups.items(), key=lambda group: (MARKS.index(group[0][3][0][0]), group[1][0].ts or 0.0))
    return st.table(
        ["First", "Method", "Request", "Flow", "Times", "Answer"],
        [[st.ts(items[0].ts), method, address, flow, st.count(len(items)), next((_status(item) for item in items if item.response_code is not None),
                                                                                "-")]
         for (method, address, flow, _marks), items in ranked],
        align="llllrl", noun="request", beneath=[_redact_in_text("; ".join(text for _kind, text in marks)) for (*_rest, marks), _items in ranked])


def _in_full(item: WebRequestEntry, number: int) -> list[str]:
    out = [f"  {st.strong(f'[{number}]')} {st.ts(item.ts)}  {item.method} {_address(item)}"]
    out += st.kv([
        ("Flow", f"{item.src_ip}:{item.src_port or '-'} -> {item.dst_ip}:{item.dst_port or '-'}"), ("Packet", st.count(item.packet_number)),
        ("Request line", _redact_in_text(item.request_line)), ("Answer", _status(item)), ("Sent on to", item.response_location),
        ("Look at", _redact_in_text("; ".join(text for _kind, text in item.marks))),
        ("Parameters", _redact_in_text(", ".join(f"{key}={value}" for key, value in item.params))),
    ], indent=4)
    names = [name for name in _FIRST_HEADERS if item.headers.get(name)] + sorted(name for name, value in item.headers.items()
                                                                                 if name not in _FIRST_HEADERS and value)
    if names:
        out.append(f"    {st.dim('headers')}")
        out += [f"      {name}: {st.cut(_redact_in_text(item.headers[name]), 100)}" for name in names]
    if item.body:
        characters, most = (6000, 200) if st.verbose() else (1500, 60)
        lines = item.body[:characters].splitlines() or [item.body[:characters]]
        out.append(f"    {st.dim('body')}")
        out += [f"      {st.cut(_redact_in_text(line), 112)}" for line in lines[:most]]
        if len(item.body) > characters or len(lines) > most:
            out.append(st.dim(f"      … {len(item.body):,} characters in all" + ("" if st.verbose() else " (-v shows more)")))
    return [*out, ""]


def render_webrequests_summary(summary: WebRequestSummary, limit: int = _ROWS, verbose: bool = False, view: str = "minimal") -> str:
    """One request per row, or (``view="full"``) one block each."""
    rep = st.Report("Web requests", summary.path)
    asked = st.join([f"from or to {summary.target_ip}" if summary.target_ip else "", f'with "{summary.search_query}"' if summary.search_query else "",
                     "POST only" if summary.post_only else "", "that attack, search or give something away" if summary.marked_only else ""], ", ")
    if not summary.matched_requests:
        return rep.absent("HTTP request " + asked if asked else "HTTP requests", summary.errors)
    rep.headline(False, st.plural(summary.matched_requests, "request") + (f" {asked}" if asked else "")
                 + (f", {summary.marked_requests:,} to look at" if summary.marked_requests and not summary.marked_only else ""), st.join([
                     st.top(summary.method_counts, 6),
                     f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len(summary.server_counts), 'server')}"]))
    rep.scope("hosts " + st.top(summary.host_counts, 4) if summary.host_counts else "")
    rep.errors(summary.errors)
    rep.section("To look at", _marked(summary.requests))
    ranked = sorted(summary.vt_results.items(), key=lambda row: (-int(row[1].get("malicious", 0) or 0), -int(row[1].get("suspicious", 0) or 0),
                                                                 row[0]))  # type: ignore[call-overload]
    rep.section("VirusTotal", st.table(
        ["Domain", "Malicious", "Suspicious", "Reputation", "Report"],
        [[name, st.bad(str(row.get("malicious", 0))) if row.get("malicious") else "0", row.get("suspicious", 0), row.get("reputation", "-"),
          row.get("report_url", "-")]
         for name, row in ranked if st.verbose() or row.get("malicious") or row.get("suspicious")],
        align="lrrrl", noun="domain",
    ) + st.bullets(summary.vt_errors))
    wide = st.verbose() or verbose
    if view == "full":
        shown = summary.requests if wide else summary.requests[:limit]
        blocks = [line for number, item in enumerate(shown, 1) for line in _in_full(item, number)]
        rep.section("Requests", blocks + ([st.more(len(summary.requests) - len(shown), "request")] if len(shown) < len(summary.requests) else []))
    else:
        rep.section("Requests", st.table(
            ["Time", "Packet", "Client", "Method", "Request", "Answer", "User agent"] + (["Server", "Referer"] if wide else []),
            [[st.ts(item.ts), st.count(item.packet_number), item.src_ip, item.method, _address(item), _status(item), item.headers.get("user-agent")
              or "-"]
             + ([f"{item.dst_ip}:{item.dst_port}", item.headers.get("referer") or "-"] if wide else []) for item in summary.requests],
            align="lrlllll", widths=(None, None, None, None, None, None, 24), max_rows=None if wide else limit, noun="request",
        ))
    rep.chain(
        ("--http", "what the requests show together: attacks, guessing, programs that pose as a browser"),
        ("--files", "the programs that came back, with their hashes") if summary.mark_counts[PROGRAM] else None,
        ("--webrequests -host", "each request with its headers and body") if view != "full" else None,
        ("--webrequests -post", "only what was sent with POST") if summary.method_counts["POST"] and not summary.post_only else None,
    )
    return rep.render()
