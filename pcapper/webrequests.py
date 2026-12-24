from __future__ import annotations


import re
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import parse_qsl, urlsplit

from .dns import _vt_lookup_domains, vt_lookup_candidate
from .pcap_cache import PcapMeta, iter_packets
from .utils import (
    env_int,
    extract_packet_endpoints,
    is_public_ip,
    memoize_analysis,
    network_egress_allowed,
    safe_float,
)
from .utils import vt_api_key

try:
    from scapy.layers.inet import TCP  # type: ignore
    from scapy.packet import Packet, Raw  # type: ignore
except Exception:  # pragma: no cover
    TCP = None  # type: ignore
    Raw = None  # type: ignore
    Packet = object  # type: ignore

# Every parsed request is kept as a WebRequestEntry (the report and the JSON
# export list them); a proxy log of a busy segment can hold millions.
MAX_WEB_REQUESTS = env_int("PCAPPER_MAX_WEB_REQUESTS", 50000, minimum=1)
# Requests waiting for their response, per conversation.
_MAX_UNANSWERED = 256


HTTP_REQUEST_LINE_RE = re.compile(
    r"(?im)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+([^\s]+)\s+HTTP/(\d(?:\.\d+)?)"
)
HTTP_RESPONSE_LINE_RE = re.compile(
    r"(?im)HTTP/(\d(?:\.\d+)?)\s+(\d{3})(?:\s+([^\r\n]*))?"
)
COMMON_HTTP_PROXY_PORTS = {
    80,
    81,
    443,
    591,
    593,
    8000,
    8008,
    8080,
    8081,
    8082,
    8083,
    8118,
    8123,
    8443,
    8880,
    8888,
    3128,
    3129,
}

_SUSPICIOUS_UA_RE = re.compile(
    r"(?i)\b(sqlmap|nikto|nmap|masscan|acunetix|havij|wpscan|dirbuster|gobuster|curl/|wget/|python-requests)\b"
)
_SQLI_RE = re.compile(
    r"(?i)(\bunion\s+select\b|\bor\s+1=1\b|information_schema|sleep\(|benchmark\(|'\s*or\s*'1'='1)"
)
_TRAVERSAL_RE = re.compile(r"(?i)(\.\./|%2e%2e%2f|%252e%252e%252f)")
_CMD_INJECT_RE = re.compile(
    r"(?i)(;|\|\||&&|\$\(|`)(?:[^\\n\\r]{0,80})(cmd|sh|bash|powershell|whoami|curl|wget)"
)
# SSRF target indicators. Require the loopback/unspecified host to follow a
# scheme (http://) or a param assignment (=) and be a whole token, so benign
# paths like /api/localhost-monitor or fields like localhostname=x don't match.
# The cloud-metadata IP (169.254.169.254) is an unambiguous SSRF target and is
# matched wherever it appears.
_SSRF_RE = re.compile(
    r"(?i)(?:https?://|=)(?:127\.0\.0\.1|localhost|0\.0\.0\.0)(?![\w.-])"
    r"|169\.254\.169\.254"
)
_LONG_B64_RE = re.compile(r"\b[A-Za-z0-9+/]{200,}={0,2}\b")
_CRED_KEYS = {
    "password",
    "passwd",
    "pwd",
    "token",
    "api_key",
    "apikey",
    "secret",
    "auth",
    "authorization",
}


@dataclass(frozen=True)
class WebRequestEntry:
    packet_number: int
    ts: Optional[float]
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    target_role: str
    method: str
    host: str
    uri: str
    http_version: str
    params: list[tuple[str, str]]
    headers: dict[str, str]
    request_line: str
    body: str
    response_code: Optional[int]
    response_name: str
    response_location: str
    risk_score: int
    risk_level: str
    risk_reasons: list[str]


@dataclass(frozen=True)
class WebRequestSummary:
    path: Path
    target_ip: str
    post_only: bool
    scoped: bool
    total_packets: int
    http_packets: int
    matched_requests: int
    method_counts: Counter[str]
    request_port_counts: Counter[int]
    proxy_port_counts: Counter[int]
    host_counts: Counter[str]
    uri_counts: Counter[str]
    client_counts: Counter[str]
    server_counts: Counter[str]
    risk_level_counts: Counter[str]
    suspicious_requests: int
    requests: list[WebRequestEntry]
    errors: list[str]
    high_only: bool = False
    search_query: str = ""
    vt_lookup_enabled: bool = False
    vt_results: dict[str, dict[str, object]] = field(default_factory=dict)
    vt_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "target_ip": self.target_ip,
            "scoped": self.scoped,
            "high_only": self.high_only,
            "search_query": self.search_query,
            "total_packets": self.total_packets,
            "http_packets": self.http_packets,
            "matched_requests": self.matched_requests,
            "method_counts": dict(self.method_counts),
            "request_port_counts": dict(self.request_port_counts),
            "proxy_port_counts": dict(self.proxy_port_counts),
            "host_counts": dict(self.host_counts),
            "uri_counts": dict(self.uri_counts),
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "risk_level_counts": dict(self.risk_level_counts),
            "suspicious_requests": self.suspicious_requests,
            "requests": [
                {
                    "packet_number": item.packet_number,
                    "ts": item.ts,
                    "src_ip": item.src_ip,
                    "dst_ip": item.dst_ip,
                    "src_port": item.src_port,
                    "dst_port": item.dst_port,
                    "target_role": item.target_role,
                    "method": item.method,
                    "host": item.host,
                    "uri": item.uri,
                    "http_version": item.http_version,
                    "params": list(item.params),
                    "headers": dict(item.headers),
                    "request_line": item.request_line,
                    "body": item.body,
                    "response_code": item.response_code,
                    "response_name": item.response_name,
                    "response_location": item.response_location,
                    "risk_score": item.risk_score,
                    "risk_level": item.risk_level,
                    "risk_reasons": list(item.risk_reasons),
                }
                for item in self.requests
            ],
            "errors": list(self.errors),
            "vt_lookup_enabled": self.vt_lookup_enabled,
            "vt_results": dict(self.vt_results),
            "vt_errors": list(self.vt_errors),
        }


def _score_request(
    method: str,
    dst_ip: str,
    uri: str,
    headers: dict[str, str],
    params: list[tuple[str, str]],
    body: str,
) -> tuple[int, str, list[str]]:
    score = 0
    reasons: list[str] = []
    method_u = str(method or "").upper()
    uri_t = str(uri or "")
    body_t = str(body or "")
    ua = str(headers.get("user-agent", "") or "")
    content_type = str(headers.get("content-type", "") or "")
    combined = f"{uri_t}\n{body_t}"

    if method_u in {"TRACE", "CONNECT"}:
        score += 2
        reasons.append(f"uncommon_method={method_u}")
    # NB: a plain POST is NOT scored — every form submit / API call / telemetry
    # beacon is a POST, so an unconditional +3 made every benign POST "medium"
    # and every POST-to-a-public-IP "high". POST is context only; the real
    # indicators below (SQLi/traversal/cmd-inject/cred-in-body/encoded payload)
    # drive the score. Outbound POST to a public IP is a weak lead (+1) that
    # must be corroborated to reach medium/high.
    if method_u == "POST" and is_public_ip(str(dst_ip).strip()):
        score += 1
        reasons.append(f"post_to_public_ip={dst_ip}")
    if _SQLI_RE.search(combined):
        score += 3
        reasons.append("sqli_pattern")
    if _TRAVERSAL_RE.search(combined):
        score += 3
        reasons.append("path_traversal_pattern")
    if _CMD_INJECT_RE.search(combined):
        score += 3
        reasons.append("command_injection_pattern")
    if _SSRF_RE.search(combined):
        score += 3
        reasons.append("ssrf_internal_target")
    if _SUSPICIOUS_UA_RE.search(ua):
        score += 2
        reasons.append(f"suspicious_user_agent={ua[:60]}")

    for key, value in params:
        k = str(key or "").strip().lower()
        v = str(value or "")
        if k in _CRED_KEYS and v:
            if method_u == "GET":
                score += 3
                reasons.append(f"credential_in_get_param={k}")
            else:
                score += 1
                reasons.append(f"credential_param={k}")
        if _SSRF_RE.search(v):
            score += 2
            reasons.append(f"ssrf_param={k}")

    body_l = body_t.lower()
    for key in _CRED_KEYS:
        if f"{key}=" in body_l or f'"{key}"' in body_l:
            score += 2 if method_u == "GET" else 1
            reasons.append(f"credential_marker_in_body={key}")
            break
    if _LONG_B64_RE.search(body_t):
        score += 2
        reasons.append("long_base64_blob")
    if len(body_t) >= 50000:
        score += 1
        reasons.append(f"large_body={len(body_t)}")
    if "multipart/form-data" in content_type.lower() and (
        "../" in uri_t or _TRAVERSAL_RE.search(body_t)
    ):
        score += 2
        reasons.append("suspicious_upload_pattern")

    if score >= 6:
        level = "high"
    elif score >= 3:
        level = "medium"
    else:
        level = "low"
    return score, level, reasons


def _ip_pair(pkt: Packet) -> tuple[str, str]:
    src_ip, dst_ip = extract_packet_endpoints(pkt)
    return src_ip or "0.0.0.0", dst_ip or "0.0.0.0"


def _payload(tcp_layer) -> bytes:
    raw_layer = tcp_layer.getlayer(Raw) if Raw is not None else None
    try:
        if raw_layer is not None:
            return bytes(raw_layer)
        return bytes(tcp_layer.payload)
    except Exception:
        return b""


def _parse_headers(lines: list[str]) -> tuple[dict[str, str], int]:
    headers: dict[str, str] = {}
    body_start = len(lines)
    for idx, line in enumerate(lines):
        if not line.strip():
            body_start = idx + 1
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key_n = key.strip().lower()
        value_n = value.strip()
        if key_n and value_n:
            headers[key_n] = value_n
    return headers, body_start


def _extract_request_from_block(
    method: str, uri: str, http_version: str, block: str, body: str
) -> dict[str, object]:
    lines = block.splitlines()
    headers, body_start = _parse_headers(lines[1:])
    host = headers.get("host", "").strip()
    parsed = None
    try:
        parsed = urlsplit(uri)
    except Exception:
        parsed = None
    if (not host) and parsed is not None and parsed.hostname:
        host = str(parsed.hostname)
    params: list[tuple[str, str]] = []
    try:
        if parsed is None:
            parsed = urlsplit(uri)
        params = [
            (str(k), str(v)) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        ]
    except Exception:
        params = []
    return {
        "method": method,
        "uri": uri,
        "http_version": http_version,
        "host": host,
        "headers": headers,
        "params": params,
        "request_line": lines[0] if lines else f"{method} {uri} HTTP/{http_version}",
        "body": body,
    }


# Header bytes read before a message without an end to them is given up on.
_MAX_HEADER_CHARS = 65536
# What is kept of a request's body (an upload's rest is skipped, not held).
MAX_REQUEST_BODY = env_int("PCAPPER_MAX_WEB_REQUEST_BODY", 1024 * 1024, minimum=1)
# Text held back over all streams, waiting for the rest of its message.
_MAX_HELD_CHARS = 256 * 1024 * 1024


# A segment that opens a message, as nearly every message does.
_MESSAGE_START_RE = re.compile(r"HTTP/1\.[01] \d{3}[ \r]|[A-Z]{3,16} \S{1,8192} HTTP/1\.[01]\r?\n")


class _HttpDirection:
    """The text of one direction of a connection not parsed yet.

    A message is parsed when all of it that is needed is there, not tried
    again with every segment: a download was joined and searched from its
    start for each of its packets, 20 s for 16 MB and four times that for
    twice the size.
    """

    __slots__ = ("parts", "size", "need", "skip")

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.size = 0
        self.need = 0  # characters the message at the start is known to take
        self.skip = 0  # characters of a body nobody reads, still to come

    def add(self, text: str) -> Optional[str]:
        """The held text with ``text``, once there is something to parse."""
        if self.skip and _MESSAGE_START_RE.match(text):
            # The body ended early: an answer to HEAD declares a length and has
            # none, and segments missing from the capture are not counted.
            self.skip = 0
        if self.skip:
            dropped = min(self.skip, len(text))
            self.skip -= dropped
            text = text[dropped:]
            if not text:
                return None
        self.parts.append(text)
        self.size += len(text)
        if self.size < self.need:
            return None
        return self.parts[0] if len(self.parts) == 1 else "".join(self.parts)

    def hold(self, text: str, need: int, skip: int) -> None:
        self.parts = [text] if text else []
        self.size = len(text)
        self.need = need
        self.skip = skip


def _unfinished_line(text: str) -> str:
    """The end of ``text`` a message could still start in: a start line is one
    line, so its last one."""
    return text[text.rfind("\n") + 1 :][-_MAX_HEADER_CHARS // 4 :]


def _header_block(buffer: str, start: int) -> Optional[tuple[int, dict[str, str]]]:
    """(end of the header block of the message at ``start``, its headers);
    None while the block is incomplete."""
    line_end = buffer.find("\n", start)
    if line_end == -1:
        return None
    header_end = buffer.find("\r\n\r\n", line_end - 1 if buffer[line_end - 1] == "\r" else line_end)
    term_len = 4
    if header_end == -1:
        header_end = buffer.find("\n\n", line_end)
        term_len = 2
    if header_end == -1:
        return None
    end = header_end + term_len
    headers, _body_start = _parse_headers(buffer[start:end].splitlines()[1:])
    return end, headers


def _content_length(headers: dict[str, str]) -> int:
    text = str(headers.get("content-length", "") or "").strip()
    if not (text.isascii() and text.isdigit()) or len(text) > 18:
        return 0
    return int(text)


def _consume_http_requests(buffer: str) -> tuple[list[dict[str, object]], str, int, int]:
    """(the complete requests in ``buffer``, the text to hold for the next
    segment, the length that text must reach, the characters to skip)."""
    out: list[dict[str, object]] = []
    cursor = 0
    while "HTTP/" in buffer:
        match = HTTP_REQUEST_LINE_RE.search(buffer, cursor)
        if not match:
            break
        start = match.start()
        block = _header_block(buffer, start)
        if block is None:
            held = buffer[start:]
            return out, held if len(held) <= _MAX_HEADER_CHARS else "", 0, 0
        header_end, headers = block
        content_length = _content_length(headers)
        kept = min(content_length, MAX_REQUEST_BODY)
        if header_end + kept > len(buffer):
            return out, buffer[start:], header_end + kept - start, 0
        out.append(
            _extract_request_from_block(
                str(match.group(1) or "").upper(),
                str(match.group(2) or "").strip(),
                str(match.group(3) or "").strip(),
                buffer[start:header_end],
                buffer[header_end : header_end + kept],
            )
        )
        cursor = header_end + content_length
        if cursor > len(buffer):
            return out, "", 0, cursor - len(buffer)
    return out, _unfinished_line(buffer[cursor:]), 0, 0


def _consume_http_responses(buffer: str) -> tuple[list[tuple[int, str, str]], str, int, int]:
    """As :func:`_consume_http_requests`, for (code, reason, location) of the
    final responses. A response counts once its headers are read; its body is
    skipped, not held."""
    out: list[tuple[int, str, str]] = []
    cursor = 0
    while "HTTP/" in buffer:
        match = HTTP_RESPONSE_LINE_RE.search(buffer, cursor)
        if not match:
            break
        start = match.start()
        block = _header_block(buffer, start)
        if block is None:
            held = buffer[start:]
            return out, held if len(held) <= _MAX_HEADER_CHARS else "", 0, 0
        header_end, headers = block
        code = int(match.group(2))
        if code >= 200:  # 1xx: the final response is still to come
            out.append(
                (code, str(match.group(3) or "").strip(), str(headers.get("location", "") or "").strip())
            )
        # RFC 9112 section 6.3: these have no body, whatever their headers say.
        cursor = header_end + (0 if code < 200 or code in (204, 304) else _content_length(headers))
        if cursor > len(buffer):
            return out, "", 0, cursor - len(buffer)
    return out, _unfinished_line(buffer[cursor:]), 0, 0


@memoize_analysis
def analyze_webrequests(
    path: Path,
    target_ip: str | None = None,
    post_only: bool = False,
    high_only: bool = False,
    search_query: str | None = None,
    vt_lookup: bool = False,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> WebRequestSummary:
    requested_target_ip = str(target_ip or "").strip()
    errors: list[str] = []
    search_text = str(search_query or "").strip()
    search_token = search_text.lower()
    search_all_requests = bool(search_token)
    # When search is active we must search across all HTTP requests, regardless of
    # optional scope/high/post filters.
    target_ip_value = "" if search_all_requests else requested_target_ip
    scoped = bool(target_ip_value)
    post_filter_enabled = bool(post_only and not search_all_requests)
    high_filter_enabled = bool(high_only and not search_all_requests)

    def _matches_search(
        *,
        method: str,
        host: str,
        uri: str,
        request_line: str,
        headers: dict[str, str],
        params: list[tuple[str, str]],
        body: str,
        response_code: Optional[int],
        response_name: str,
        response_location: str,
    ) -> bool:
        if not search_token:
            return True
        host_t = str(host or "")
        uri_t = str(uri or "")
        combined_target = f"{host_t}{uri_t}" if host_t else uri_t
        haystack_parts: list[str] = [
            str(method or ""),
            host_t,
            uri_t,
            combined_target,
            str(request_line or ""),
            str(body or ""),
            str(response_name or ""),
            str(response_location or ""),
            str(response_code if response_code is not None else ""),
        ]
        if host_t and uri_t.startswith("/"):
            haystack_parts.append(f"http://{host_t}{uri_t}")
            haystack_parts.append(f"https://{host_t}{uri_t}")
        if headers:
            for key, value in headers.items():
                haystack_parts.append(f"{key}: {value}")
        if params:
            for key, value in params:
                haystack_parts.append(f"{key}={value}")
        haystack = "\n".join(haystack_parts).lower()
        return search_token in haystack

    if TCP is None:
        return WebRequestSummary(
            path=path,
            target_ip=target_ip_value or "ALL",
            post_only=post_filter_enabled,
            high_only=high_filter_enabled,
            scoped=scoped,
            total_packets=0,
            http_packets=0,
            matched_requests=0,
            method_counts=Counter(),
            request_port_counts=Counter(),
            proxy_port_counts=Counter(),
            host_counts=Counter(),
            uri_counts=Counter(),
            client_counts=Counter(),
            server_counts=Counter(),
            risk_level_counts=Counter(),
            suspicious_requests=0,
            requests=[],
            errors=[
                "Scapy TCP layers unavailable; install scapy for web request analysis."
            ],
            search_query=search_text,
            vt_lookup_enabled=bool(vt_lookup),
            vt_results={},
            vt_errors=[],
        )

    total_packets = 0
    http_packets = 0
    method_counts: Counter[str] = Counter()
    request_port_counts: Counter[int] = Counter()
    proxy_port_counts: Counter[int] = Counter()
    host_counts: Counter[str] = Counter()
    uri_counts: Counter[str] = Counter()
    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    risk_level_counts: Counter[str] = Counter()
    requests: list[WebRequestEntry] = []
    Flow = tuple[str, str, int, int]
    request_streams: dict[Flow, _HttpDirection] = {}
    response_streams: dict[Flow, _HttpDirection] = {}
    # Requests in the order sent; HTTP/1.1 answers in that order.
    unanswered: dict[Flow, deque[dict[str, object]]] = {}
    held_chars = 0
    dropped_requests = 0
    skipped_packets = 0
    first_skip_error: str | None = None

    def _parse_segment(streams, key, text, consume):  # type: ignore[no-untyped-def]
        """The messages ``text`` completes in its direction's stream."""
        nonlocal held_chars
        stream = streams.get(key) or _HttpDirection()
        held_chars -= stream.size
        joined = stream.add(text)
        found: list = []
        if joined is not None:
            found, rest, need, skip = consume(joined)
            stream.hold(rest, need, skip)
        streams.pop(key, None)  # re-inserted last: the first one is the longest idle
        if stream.size or stream.skip:
            streams[key] = stream
            held_chars += stream.size
        while held_chars > _MAX_HELD_CHARS and streams:
            held_chars -= streams.pop(next(iter(streams))).size
        return found

    def _record(entry: dict[str, object], answer: Optional[tuple[int, str, str]]) -> None:
        """Count and list a request whose response is known, or known not to come."""
        nonlocal dropped_requests
        code, reason, location = answer or (None, "", "")
        entry.update(response_code=code, response_name=reason or "-", response_location=location)
        if not _matches_search(
            **{
                name: entry[name]
                for name in (
                    "method", "host", "uri", "request_line", "headers", "params", "body",
                    "response_code", "response_name", "response_location",
                )
            }  # type: ignore[arg-type]
        ):
            return
        method, host, uri = str(entry["method"]), str(entry["host"]), str(entry["uri"])
        if post_filter_enabled and method.upper() != "POST":
            return
        if high_filter_enabled and str(entry["risk_level"]).lower() == "low":
            return
        risk_level_counts[str(entry["risk_level"])] += 1
        method_counts[method] += 1
        port = int(entry["dst_port"] or 0)  # type: ignore[call-overload]
        if port > 0:
            request_port_counts[port] += 1
            if port in COMMON_HTTP_PROXY_PORTS:
                proxy_port_counts[port] += 1
        if host and host != "-":
            host_counts[host] += 1
        if uri and uri != "-":
            uri_counts[uri] += 1
        client_counts[str(entry["src_ip"])] += 1
        server_counts[str(entry["dst_ip"])] += 1
        if len(requests) >= MAX_WEB_REQUESTS:
            dropped_requests += 1
            return
        requests.append(WebRequestEntry(**entry))  # type: ignore[arg-type]

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status):
        total_packets += 1
        tcp_layer = pkt.getlayer(TCP)  # type: ignore[arg-type]
        if tcp_layer is None:
            continue
        try:
            src_ip, dst_ip = _ip_pair(pkt)  # type: ignore[arg-type]
            if scoped and src_ip != target_ip_value and dst_ip != target_ip_value:
                continue

            payload = _payload(tcp_layer)
            if not payload:
                continue
            text = payload.decode("latin-1", errors="ignore")
            src_port = int(getattr(tcp_layer, "sport", 0) or 0)
            dst_port = int(getattr(tcp_layer, "dport", 0) or 0)
            s_port, d_port = src_port, dst_port
            stream_key = (src_ip, dst_ip, s_port, d_port)

            answers = _parse_segment(response_streams, stream_key, text, _consume_http_responses)
            waiting = unanswered.get((dst_ip, src_ip, d_port, s_port)) if answers else None
            for answer in answers:
                if not waiting:
                    break  # its request is not in the capture
                _record(waiting.popleft(), answer)

            parsed_requests = _parse_segment(request_streams, stream_key, text, _consume_http_requests)
            if not parsed_requests:
                continue
            http_packets += 1
            ts = safe_float(getattr(pkt, "time", None))
            target_role = (
                "client"
                if (scoped and src_ip == target_ip_value)
                else ("server" if scoped else "unscoped")
            )
            for item in parsed_requests:
                method = str(item.get("method", "") or "-")
                host = str(item.get("host", "") or "-")
                uri = str(item.get("uri", "") or "-")
                headers = dict(item.get("headers", {}) or {})
                params = list(item.get("params", []) or [])
                body = str(item.get("body", "") or "")
                risk_score, risk_level, risk_reasons = _score_request(
                    method, dst_ip, uri, headers, params, body
                )
                queue = unanswered.setdefault(stream_key, deque())
                if len(queue) >= _MAX_UNANSWERED:
                    _record(queue.popleft(), None)
                queue.append(
                    {
                        "packet_number": total_packets,
                        "ts": ts,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "target_role": target_role,
                        "method": method,
                        "host": host,
                        "uri": uri,
                        "http_version": str(item.get("http_version", "") or "-"),
                        "params": params,
                        "headers": headers,
                        "request_line": str(item.get("request_line", "") or ""),
                        "body": body,
                        "risk_score": risk_score,
                        "risk_level": risk_level,
                        "risk_reasons": risk_reasons,
                    }
                )
        except Exception as exc:  # noqa: BLE001 — one malformed segment must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    for queue in unanswered.values():
        for entry in queue:
            _record(entry, None)

    if skipped_packets:
        errors.append(
            f"{skipped_packets} TCP segment(s) skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if dropped_requests:
        errors.append(
            f"{dropped_requests} request(s) beyond the first {MAX_WEB_REQUESTS} were counted "
            "but not listed (PCAPPER_MAX_WEB_REQUESTS)."
        )

    requests.sort(
        key=lambda item: (
            item.packet_number,
            item.src_ip,
            item.dst_ip,
            item.method,
            item.uri,
        )
    )

    vt_results: dict[str, dict[str, object]] = {}
    vt_errors: list[str] = []
    if vt_lookup:
        if not network_egress_allowed():
            vt_errors.append("VirusTotal lookups skipped: network egress is disabled.")
        elif not (api_key := vt_api_key()):
            vt_errors.append("VT_API_KEY is not set; skipping VirusTotal lookups.")
        else:
            def _normalized_domain(host_value: str) -> str:
                host_text = str(host_value or "").strip().lower()
                if host_text.startswith("[") and "]" in host_text:
                    host_text = host_text[1 : host_text.index("]")]
                elif host_text.count(":") == 1:
                    candidate, maybe_port = host_text.rsplit(":", 1)
                    if maybe_port.isdigit():
                        host_text = candidate
                host_text = host_text.strip(".")
                # Public hostnames only (no IP literals, local TLDs or
                # single labels), decided before the top-80 slice so internal
                # hosts do not use up the lookup slots.
                return host_text if vt_lookup_candidate(host_text) else ""

            vt_domains: list[str] = []
            for host, _count in host_counts.most_common():
                domain = _normalized_domain(host)
                if domain and domain not in vt_domains:
                    vt_domains.append(domain)
                if len(vt_domains) >= 80:
                    break
            if vt_domains:
                vt_results, vt_errors = _vt_lookup_domains(vt_domains, api_key)
                errors.extend(vt_errors)

    return WebRequestSummary(
        path=path,
        target_ip=target_ip_value or "ALL",
        post_only=post_filter_enabled,
        high_only=high_filter_enabled,
        scoped=scoped,
        total_packets=total_packets,
        http_packets=http_packets,
        matched_requests=len(requests),
        method_counts=method_counts,
        request_port_counts=request_port_counts,
        proxy_port_counts=proxy_port_counts,
        host_counts=host_counts,
        uri_counts=uri_counts,
        client_counts=client_counts,
        server_counts=server_counts,
        risk_level_counts=risk_level_counts,
        suspicious_requests=sum(
            1 for req in requests if req.risk_level in {"medium", "high"}
        ),
        requests=requests,
        errors=errors,
        search_query=search_text,
        vt_lookup_enabled=bool(vt_lookup),
        vt_results=vt_results,
        vt_errors=vt_errors,
    )


def merge_webrequests_summaries(
    summaries: Iterable[WebRequestSummary],
) -> WebRequestSummary:
    summary_list = list(summaries)
    if not summary_list:
        return WebRequestSummary(
            path=Path("ALL_PCAPS_0"),
            target_ip="-",
            post_only=False,
            high_only=False,
            scoped=False,
            total_packets=0,
            http_packets=0,
            matched_requests=0,
            method_counts=Counter(),
            request_port_counts=Counter(),
            proxy_port_counts=Counter(),
            host_counts=Counter(),
            uri_counts=Counter(),
            client_counts=Counter(),
            server_counts=Counter(),
            risk_level_counts=Counter(),
            suspicious_requests=0,
            requests=[],
            errors=[],
            search_query="",
            vt_lookup_enabled=False,
            vt_results={},
            vt_errors=[],
        )

    total_packets = sum(int(item.total_packets) for item in summary_list)
    http_packets = sum(int(item.http_packets) for item in summary_list)
    method_counts: Counter[str] = Counter()
    request_port_counts: Counter[int] = Counter()
    proxy_port_counts: Counter[int] = Counter()
    host_counts: Counter[str] = Counter()
    uri_counts: Counter[str] = Counter()
    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    risk_level_counts: Counter[str] = Counter()
    requests: list[WebRequestEntry] = []
    errors: set[str] = set()
    target_ip = str(summary_list[0].target_ip)
    post_only = bool(summary_list[0].post_only)
    high_only = bool(getattr(summary_list[0], "high_only", False))
    search_query = str(getattr(summary_list[0], "search_query", "") or "")
    vt_lookup_enabled = any(
        bool(getattr(item, "vt_lookup_enabled", False)) for item in summary_list
    )
    merged_vt_results: dict[str, dict[str, object]] = {}
    merged_vt_errors: set[str] = set()
    scoped = bool(summary_list[0].scoped)

    seen_requests: set[tuple[object, ...]] = set()
    for item in summary_list:
        method_counts.update(item.method_counts)
        request_port_counts.update(item.request_port_counts)
        proxy_port_counts.update(item.proxy_port_counts)
        host_counts.update(item.host_counts)
        uri_counts.update(item.uri_counts)
        client_counts.update(item.client_counts)
        server_counts.update(item.server_counts)
        risk_level_counts.update(
            getattr(item, "risk_level_counts", Counter()) or Counter()
        )
        errors.update(str(err) for err in item.errors if str(err).strip())
        merged_vt_results.update(dict(getattr(item, "vt_results", {}) or {}))
        merged_vt_errors.update(
            str(err).strip()
            for err in list(getattr(item, "vt_errors", []) or [])
            if str(err).strip()
        )
        for req in item.requests:
            key = (
                int(req.packet_number),
                req.src_ip,
                req.dst_ip,
                req.src_port,
                req.dst_port,
                req.method,
                req.host,
                req.uri,
                req.http_version,
                req.request_line,
                req.response_code,
                req.response_name,
                req.response_location,
                req.risk_score,
                req.risk_level,
            )
            if key in seen_requests:
                continue
            seen_requests.add(key)
            requests.append(req)

    requests.sort(
        key=lambda item: (
            item.packet_number,
            item.src_ip,
            item.dst_ip,
            item.method,
            item.uri,
        )
    )
    return WebRequestSummary(
        path=Path(f"ALL_PCAPS_{len(summary_list)}"),
        target_ip=target_ip,
        post_only=post_only,
        high_only=high_only,
        scoped=scoped,
        total_packets=total_packets,
        http_packets=http_packets,
        matched_requests=len(requests),
        method_counts=method_counts,
        request_port_counts=request_port_counts,
        proxy_port_counts=proxy_port_counts,
        host_counts=host_counts,
        uri_counts=uri_counts,
        client_counts=client_counts,
        server_counts=server_counts,
        risk_level_counts=risk_level_counts,
        suspicious_requests=sum(
            1 for req in requests if req.risk_level in {"medium", "high"}
        ),
        requests=requests,
        errors=sorted(errors),
        search_query=search_query,
        vt_lookup_enabled=vt_lookup_enabled,
        vt_results=merged_vt_results,
        vt_errors=sorted(merged_vt_errors),
    )
