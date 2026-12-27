from __future__ import annotations


import re
from collections import Counter, deque
from dataclasses import dataclass, field
from heapq import heappop, heappush
from pathlib import Path
from typing import Callable, Iterable, Optional, Union
from urllib.parse import parse_qsl, urlsplit

from .dns import _vt_lookup_domains, vt_lookup_candidate
from .pcap_cache import PcapMeta, iter_packets
from .reassembly import SEQ_MODULO, relative_seq
from .utils import (
    env_int,
    extract_packet_endpoints,
    is_public_ip,
    memoize_analysis,
    network_egress_allowed,
    safe_float,
    transport_payload,
)
from .utils import vt_api_key

try:
    from scapy.layers.inet import TCP  # type: ignore
    from scapy.packet import Packet  # type: ignore
except Exception:  # pragma: no cover
    TCP = None  # type: ignore
    Packet = object  # type: ignore

# Every parsed request is kept as a WebRequestEntry (the report and the JSON
# export list them); a proxy log of a busy segment can hold millions.
MAX_WEB_REQUESTS = env_int("PCAPPER_MAX_WEB_REQUESTS", 50000, minimum=1)
# Requests waiting for their response, per conversation.
_MAX_UNANSWERED = 256


# The first line of a request (method, target, version) or answer (code, reason).
_MESSAGE_RE = re.compile(
    r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+([^\s]+)\s+HTTP/(\d(?:\.\d+)?)"
    r"|HTTP/\d(?:\.\d+)?\s+(\d{3})(?:[ \t]+([^\r\n]*))?",
    re.IGNORECASE,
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


# Header bytes read before a message is taken without waiting for their end.
_MAX_HEADER_CHARS = 65536
# What is kept of a request's body (an upload's rest is skipped, not held), and
# of all the bodies listed; those after that are cut to _SHORT_BODY.
MAX_REQUEST_BODY = env_int("PCAPPER_MAX_WEB_REQUEST_BODY", 1024 * 1024, minimum=1)
_MAX_LISTED_BODIES = 256 * 1024 * 1024
_SHORT_BODY = 4096
# What all connections hold: text waiting for the rest of its message, requests
# for their answer, and _CONNECTION_CHARS for each connection that is followed.
_MAX_HELD_CHARS = 256 * 1024 * 1024
_CONNECTION_CHARS = 4096
# Segments of one direction held back while one before them is missing.
_MAX_AHEAD = 128
# Answers kept per connection that were captured before their request, and
# places of missing segments that may still turn up.
_MAX_EARLY = 64
_MAX_HOLES = 16
# Segments that start like a message, remembered until the numbers add up.
_MAX_STARTS = 16
# Sequence numbers further apart than any window are another connection's.
_MAX_JUMP = 1 << 26

# The first line of a message as nearly every client and server writes it.
_MESSAGE_START_RE = re.compile(r"HTTP/1\.[01] \d{3}[ \r]|[A-Z]{3,16} \S{1,8192} HTTP/1\.[01]\r?\n")
_ASKING_RE = re.compile(r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT) \S")
_HEADER_END_RE = re.compile(r"\r?\n\r?\n")
# The line before each chunk of a body, with the end of the chunk before it.
_CHUNK_RE = re.compile(r"(?:\r?\n)?([0-9A-Fa-f]{1,15})[ \t]*(?:;[^\r\n]{0,1024})?\r?\n")
_MAX_CHUNK_LINE = 1100
_FIRST_WORDS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT", "HTTP/")

_Stamp = tuple[int, Optional[float]]  # packet number, time


def _open_line(text: str, start: int) -> int:
    """Where from ``start`` on a message begins whose first line goes on in the
    next segment; the end of ``text`` if nowhere."""
    begin = max(text.rfind("\n", start) + 1, start)
    word = text[begin : begin + 8].upper()
    if word and any(word.startswith(first[: len(word)]) for first in _FIRST_WORDS):
        return begin
    return len(text)


def _content_length(headers: dict[str, str]) -> int:
    text = headers.get("content-length", "")
    if not (text.isascii() and text.isdigit()) or len(text) > 18:
        return 0
    return int(text)


class _Request:
    """A request, followed until it is known how it was answered."""

    __slots__ = (
        "message", "source", "target", "position", "ack", "stamp", "body", "room", "sending", "answered", "answer",
        "listed", "size",
    )

    def __init__(
        self, message: dict[str, object], source: tuple[str, int], target: tuple[str, int],
        position: Optional[int], ack: Optional[int], stamp: _Stamp,
    ) -> None:
        self.message = message
        self.source = source
        self.target = target
        self.position = position  # in what the client sent
        self.ack = ack  # the server's bytes the client had: its answer starts there
        self.stamp = stamp  # of the packet that completed it
        self.body: list[str] = []
        self.room = MAX_REQUEST_BODY  # below 0: what of the body was not kept
        self.size = 1024  # about what it takes in memory
        self.sending = True
        self.listed = True  # False: too little of it is there, but it was answered too
        self.answered = False  # or known not to be
        self.answer: Optional[_Answer] = None

    def add(self, text: str, stamp: _Stamp) -> int:
        """Take a part of the body; returns what it takes in memory."""
        if not text:
            return 0
        self.stamp = stamp
        part = text[: max(self.room, 0)]
        self.room -= len(text)
        if not part:
            return 0
        self.body.append(part)
        self.size += len(part) + 64
        return len(part) + 64


class _Answer:
    """A final answer, and which of the server's bytes it is."""

    __slots__ = ("code", "reason", "location", "body", "end")

    def __init__(self, code: int, reason: str, location: str, body: Optional[int]) -> None:
        self.code = code
        self.reason = reason
        self.location = location
        self.body = body  # position of its body
        self.end = body  # and behind it; None while unknown

    @property
    def size(self) -> int:
        """About what it takes in memory."""
        return 256 + len(self.reason) + len(self.location)


class _Side:
    """What one end of a connection sent, in the order it was sent."""

    __slots__ = (
        "first", "next", "holes", "ahead", "size", "head", "head_ack", "searched", "stamp", "left", "chunked", "request",
        "asks", "last", "end", "answer", "adds_up", "starts",
    )

    def __init__(self, seq: int) -> None:
        self.first = seq
        self.next = seq  # position of the next byte; goes on where sequence numbers wrap
        self.holes = [(seq - _MAX_JUMP, seq)]  # what was gone past without having it
        self.ahead: list[tuple[int, int, str, Optional[int], _Stamp]] = []  # a heap, by position
        self.size = 0  # characters in it
        self.head = ""  # the start of a message that goes on in the next segment
        self.head_ack: Optional[int] = None  # what its first segment acknowledged
        self.searched = 0  # where to look on for the end of its headers; 0: its first line is open
        self.stamp: _Stamp = (0, None)
        self.left = 0  # bytes of a body, or of its current chunk, still to come
        self.chunked = False  # more chunks follow
        self.request: Optional[_Request] = None  # whose body it is; None: nobody reads it
        self.asks: Optional[bool] = None  # it sends requests, or answers
        self.last: Optional[int] = None  # position of its last message
        self.end: Optional[int] = None  # where that message ends, once known
        self.answer: Optional[_Answer] = None  # the message, if it is one
        self.adds_up = False  # its numbers match what it sent
        self.starts: dict[int, str] = {}  # first words of the segments that start like a message

    def contradicts(self, position: int, text: str) -> bool:
        """Whether a message claims a place where another text was read: the
        numbers were made up, this is no segment sent again."""
        if self.adds_up or not _MESSAGE_START_RE.match(text):
            return False
        words = self.starts.get(position)
        if words is not None:
            return not (text.startswith(words) or words.startswith(text))
        last = self.next - len(self.head) if self.head else self.last
        if last is not None and last <= position < self.next:
            return True
        if len(self.starts) < _MAX_STARTS:
            self.starts[position] = text[:64]
        return False

    def expect_body(self, headers: dict[str, str], position: Optional[int], block: str) -> None:
        self.chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        self.left = 0 if self.chunked else _content_length(headers)
        if position is not None and not self.chunked:
            self.ends_at(position + len(block) + self.left)

    def no_body(self) -> None:
        """The last answer has none, whatever it declared: it is to a HEAD."""
        self.left, self.chunked = 0, False
        if self.answer is not None and self.answer.body is not None:
            self.ends_at(self.answer.body)

    def ends_at(self, position: int) -> None:
        self.end = position
        if self.answer is not None:
            self.answer.end = position

    def find(self, text: str, start: int) -> Optional[re.Match[str]]:
        """The next first line of a message of the kind this side sends."""
        while text.find("HTTP/", start) >= 0:
            match = _MESSAGE_RE.search(text, start)
            if match is None or self.asks is None or self.asks == (match.group(1) is not None):
                return match
            start = match.end()
        return None


class _Connection:
    """The requests of a TCP connection, each with the answer it got.

    Read by sequence number, not in the order of the capture: a segment sent or
    mirrored twice is read once, and one the capture lacks does not give every
    request after it the answer to the one before. A request acknowledges all
    the server sent before it, so its answer starts at that very number.
    """

    __slots__ = (
        "ends", "done", "sides", "waiting", "early", "numbered", "pipelined", "lost", "unasked", "late", "last_ack",
        "answered", "followed", "packets", "counted", "kept",
    )

    def __init__(self, ends: tuple[tuple[str, int], tuple[str, int]], done: Callable[[_Request], None]) -> None:
        self.ends = ends
        self.done = done  # called with each request once all is known of it
        self.sides: list[Optional[_Side]] = [None, None]
        self.waiting: deque[_Request] = deque()  # for their answer, in the order sent
        # Answers without a request yet, by sequence number; for an interim one
        # that of the answer after it.
        self.early: dict[int, Union[_Answer, int]] = {}
        self.numbered = True  # the capture has sequence numbers that add up
        self.pipelined = False  # requests do not wait for the answer to the one before
        self.lost = False  # bytes are missing where the next answer may have been
        self.unasked = False  # a request is missing: there is an answer to it as well
        self.late = False  # reading what was sent before what was read last
        self.last_ack: Optional[int] = None  # of the last request
        self.answered: Optional[_Request] = None  # the last one settled
        self.followed = False  # a message was read
        self.packets = 0  # that completed a request
        self.counted = 0  # the last of them
        self.kept = 0  # what the requests and early answers take

    @property
    def held(self) -> int:
        """What the connection counts for in _MAX_HELD_CHARS."""
        kept = self.kept + sum(len(side.head) + side.size for side in self.sides if side is not None)
        return kept + _CONNECTION_CHARS if kept or self.followed else 0

    def superseded(self, who: int, seq: int, ack: Optional[int], syn: bool) -> bool:
        """Whether a segment is of a later connection between the same ports."""
        side = self.sides[who]
        if syn:
            if side is None:
                return ack is None
            return (seq + 1) % SEQ_MODULO not in (side.first % SEQ_MODULO, side.next % SEQ_MODULO)
        return (
            side is not None and self.numbered and (side.adds_up or side.asks is not False)
            and abs(relative_seq(seq, side.next)) > _MAX_JUMP
        )

    def segment(self, who: int, seq: int, ack: Optional[int], text: str, stamp: _Stamp) -> None:
        """Read a segment that end ``who`` sent."""
        if self.numbered:
            # scapy's segments acknowledge 0 by default, real ones only where the numbers wrap around.
            other = self.sides[1 - who]
            wraps = other is not None and (other.adds_up or 0 < -other.first % SEQ_MODULO < _MAX_JUMP)
            if (ack or (seq and ack is None) or wraps) and self._place(who, seq, ack, text, stamp):
                return
            self.numbered = False  # made up: what is left is the order of the capture
            self._drain()
            self.lost = False
        if self.sides[who] is None:
            self.sides[who] = _Side(seq)
        self._read(who, text, None, None, stamp)

    def _place(self, who: int, seq: int, ack: Optional[int], text: str, stamp: _Stamp) -> bool:
        """Read a segment when its turn comes; False if its numbers do not add up."""
        side, other = self.sides[who], self.sides[1 - who]
        if side is None:
            side = self.sides[who] = _Side(seq)
        if other is not None and ack is not None:
            acked = other.next + relative_seq(ack, other.next)
            if other.first < other.next <= acked <= other.next + _MAX_JUMP:
                other.adds_up = True
            # These bytes arrived: any the capture lacks by now are missing in it.
            self._read_on(1 - who, acked)
        position = side.next + relative_seq(seq, side.next)
        for hole in side.holes if position < side.next else ():
            if hole[0] <= position < hole[1]:
                self._read_late(side, who, hole, position, text, ack, stamp)
                return True
        side.adds_up = side.adds_up or side.first < side.next == position
        if abs(position - side.next) > _MAX_JUMP or side.contradicts(position, text):
            return False
        heappush(side.ahead, (position, stamp[0], text, ack, stamp))
        side.size += len(text)
        self._read_on(who, side.ahead[0][0] + 1 if len(side.ahead) > _MAX_AHEAD else None)
        return True

    def close(self) -> None:
        """Nothing more will come: settle every request."""
        self._drain()
        asking = int(self.sides[1] is not None and self.sides[1].asks is True)
        self._cut(asking)
        self._cut(1 - asking)
        while self.waiting:
            self._settle(self.waiting.popleft(), None)

    def _drain(self) -> None:
        """Read what waits behind missing segments, in the order it was captured."""
        while True:
            held = [(side.ahead[0][1], who) for who, side in enumerate(self.sides) if side is not None and side.ahead]
            if not held:
                return
            _number, who = min(held)
            self._read_on(who, self.sides[who].ahead[0][0] + 1)  # type: ignore[union-attr]

    def _read_on(self, who: int, upto: Optional[int] = None) -> None:
        """Read the segments whose turn it is, and any that starts before
        position ``upto`` whatever is missing in front of it."""
        side = self.sides[who]
        assert side is not None
        while side.ahead:
            position, _number, text, ack, stamp = side.ahead[0]
            missing = position - side.next
            unread = side.request is None and missing <= side.left  # of a body nobody reads
            if missing > 0 and not unread and (upto is None or position >= upto):
                return
            heappop(side.ahead)
            side.size -= len(text)
            if missing < 0:
                text = text[-missing:]
            elif missing > 0:
                if missing > side.left:
                    if side.asks and side.end is not None and side.next <= side.end:
                        self.unasked = True  # it lies behind the end of the last one
                    self._cut(who)
                    self.lost = True
                    side.holes.append((side.next, position))
                    del side.holes[:-_MAX_HOLES]
                else:
                    side.left -= missing
                side.next = position
            if text:
                start = side.next
                side.next += len(text)
                self._read(who, text, start, ack, stamp)

    def _read_late(
        self, side: _Side, who: int, hole: tuple[int, int], position: int, text: str, ack: Optional[int], stamp: _Stamp
    ) -> None:
        """Read a segment for a hole that was gone past, by itself."""
        text = text[: hole[1] - position]
        late, lost = _Side(position), self.lost
        late.asks, late.next = side.asks, position + len(text)
        side.holes.remove(hole)
        side.holes += [part for part in ((hole[0], position), (late.next, hole[1])) if part[0] < part[1]]
        del side.holes[:-_MAX_HOLES]
        self.sides[who], self.late = late, True
        try:
            self._read(who, text, position, ack, stamp)
            self._cut(who)
        finally:
            self.sides[who], self.late, self.lost = side, False, lost

    def _cut(self, who: int) -> None:
        """The message end ``who`` was sending has no more to it. One whose
        first line is there still counts (a snap length cuts every header)."""
        side = self.sides[who]
        if side is None:
            return
        head, side.head, side.searched = side.head, "", 0
        match = _MESSAGE_RE.match(head) if _MESSAGE_START_RE.match(head) else None
        position = side.next - len(head) if self.numbered else None
        if match is not None:
            whole_lines = head[: head.rfind("\n") + 1] or head
            self._message(who, match, whole_lines, position, side.head_ack, side.stamp)
            side.end = None  # it is not known how much was cut
        elif _ASKING_RE.match(head):
            method, target = head.split(None, 2)[:2]
            message = _extract_request_from_block(method, target, "", head, "")
            request = _Request(message, self.ends[who], self.ends[1 - who], position, side.head_ack, side.stamp)
            request.size += 2 * len(head)
            request.listed = len(head) > _MAX_HEADER_CHARS
            request.sending = False
            self._ask(request, self.sides[1 - who])
            side.end = None
        request, side.request, side.left, side.chunked = side.request, None, 0, False
        if request is not None:
            self._sent(request)

    def _read(self, who: int, text: str, position: Optional[int], ack: Optional[int], stamp: _Stamp) -> None:
        """Read the next bytes of end ``who``: at ``position``, in a segment
        that acknowledged ``ack`` (None: the capture has no numbers)."""
        side = self.sides[who]
        assert side is not None
        if position is None and (side.left or side.chunked) and _MESSAGE_START_RE.match(text):
            side.left, side.chunked = 0, False  # no numbers to tell a missing segment by: the body has ended
        held, searched = len(side.head), side.searched
        if held:
            text, side.head, side.searched = side.head + text, "", 0
            if position is not None:
                position -= held
        start, size = 0, len(text)
        while True:
            end = min(start + side.left, size)
            if side.request is not None:
                self.kept += side.request.add(text[start:end], stamp)
            side.left -= end - start
            start = end
            if side.left or (side.chunked and start >= size):
                return
            if side.chunked:
                chunk = _CHUNK_RE.match(text, start)
                side.left = int(chunk.group(1), 16) if chunk is not None else 0
                if chunk is not None and side.left:
                    start = chunk.end()
                    continue
                last = _HEADER_END_RE.search(text, chunk.end(1)) if chunk is not None else None
                if last is None and size - start < _MAX_CHUNK_LINE and (chunk or text.find("\n", start + 2) < 0):
                    begin, searched = start, 0
                    break
                side.chunked = False  # behind the last one, or what follows is no chunk
                if last is not None:
                    start = last.end()
                    if position is not None:
                        side.ends_at(position + start)
                continue
            if side.request is not None:
                request, side.request = side.request, None
                self._sent(request)
            if start >= size:
                return
            if searched and _HEADER_END_RE.search(text, searched) is None:
                begin, searched = 0, size
                break
            if held and not start and text.find("\n", held) < 0:
                begin = 0  # its first line still has no end
                break
            match = side.find(text, start)
            if match is None:
                begin, searched = _open_line(text, start), 0
                break
            begin = match.start()
            header_end = _HEADER_END_RE.search(text, match.end())
            if header_end is None:
                searched = size
                break
            if side.asks is None and begin == start and _MESSAGE_START_RE.match(text, begin):
                side.asks = match.group(1) is not None
            start, searched = header_end.end(), 0
            self._message(
                who, match, text[begin:start], None if position is None else position + begin,
                side.head_ack if begin < held else ack, stamp,
            )
        # From ``begin`` on it is a message that goes on in the next segment.
        if begin >= held:
            side.head_ack = ack
        side.head = text[begin:]
        side.searched = max(searched - begin - 3, 1) if searched else 0
        side.stamp = stamp
        if size - begin > _MAX_HEADER_CHARS:
            self._cut(who)

    def _message(
        self, who: int, match: re.Match[str], block: str, position: Optional[int], ack: Optional[int], stamp: _Stamp
    ) -> None:
        """Take a message whose header block was read; its body comes next."""
        side = self.sides[who]
        assert side is not None
        self.followed = True
        if position is not None:
            side.last, side.end, side.answer = position, None, None
        method = match.group(1)
        if method is not None:
            message = _extract_request_from_block(method.upper(), match.group(2), match.group(3), block, "")
            request = _Request(message, self.ends[who], self.ends[1 - who], position, ack, stamp)
            request.size += 2 * len(block) + 128 * (len(message["headers"]) + len(message["params"]))  # type: ignore[arg-type]
            side.expect_body(message["headers"], position, block)  # type: ignore[arg-type]
            request.sending = side.left > 0 or side.chunked
            side.request = request if request.sending else None
            self._ask(request, self.sides[1 - who])
            if self.sides[1 - who] is None and ack is not None:
                self.sides[1 - who] = _Side(ack)
            return
        code = int(match.group(4))
        headers, _body_start = _parse_headers(block.splitlines()[1:])
        asked = self._asked(position)
        method = str(asked.message["method"]) if asked is not None else ""
        if code >= 200 or code == 101:
            answer = side.answer = _Answer(
                code, str(match.group(5) or "").strip(), headers.get("location", ""),
                None if position is None else position + len(block),
            )
            if asked is not None:
                self.waiting.popleft()
                self._settle(asked, answer)
            elif position is not None:
                self._keep(position, answer)
        elif position is not None:  # an interim answer: the final one follows it
            behind = (position + len(block)) % SEQ_MODULO
            if asked is not None:
                asked.ack = behind
            else:
                self._keep(position, behind)
        if code == 101 or (method == "CONNECT" and 200 <= code < 300):
            for end in self.sides:
                if end is not None:
                    end.asks = None  # another protocol from here on, maybe HTTP again
        else:  # RFC 9112 section 6.3: these have no body, whatever they declare
            bodyless = code < 200 or code in (204, 304) or method == "HEAD"
            side.expect_body({} if bodyless else headers, position, block)

    def _ask(self, request: _Request, server: Optional[_Side]) -> None:
        """Queue a request for its answer."""
        self.kept += request.size
        if request.listed and request.stamp[0] != self.counted:
            self.counted = request.stamp[0]
            self.packets += 1
        if not self.numbered or request.ack is None:
            self.pipelined = True  # nothing tells whose an answer is but the order
        else:
            due = self._due(request)
            if request.ack == self.last_ack or due != request.ack:
                self.pipelined = True  # sent before all of the last answer had come
            if not self.late:
                self.last_ack = request.ack
                if self.unasked and not self.waiting and self._starts_at(server) in (due, request.ack):
                    self.pipelined = self.lost = True  # what comes next answers the missing one
                self.unasked = False
            if not self.waiting or (self.waiting[0].position or 0) > (request.position or 0):
                request.ack = due  # no other is before it
                answer = None if self.pipelined and self.lost else self._take(due)
                while isinstance(answer, int):
                    request.ack = answer
                    answer = self._take(answer)
                if answer is not None:
                    if request.message["method"] == "HEAD":
                        answer.end = answer.body
                        if server is not None and server.answer is answer:
                            server.no_body()
                    self._settle(request, answer)
                    return
            if self.late and server is not None and relative_seq(server.next - len(server.head), request.ack) > 0:
                self._settle(request, None)  # its answer went by unseen
                return
            if server is not None and not (self.pipelined or self.late):
                self._expect_answer(server, server.next + relative_seq(request.ack, server.next))
        if len(self.waiting) >= _MAX_UNANSWERED:
            self._settle(self.waiting.popleft(), None)
            self.lost = self.lost or self.pipelined
        index = len(self.waiting)
        while index and request.position is not None and (self.waiting[index - 1].position or 0) > request.position:
            index -= 1  # captured behind requests that were sent after it
        self.waiting.insert(index, request)

    def _expect_answer(self, server: _Side, position: int) -> None:
        """A request was sent when the client had the server's bytes up to
        ``position``: all of the last answer, unless it does not wait for them."""
        answer = server.answer
        if answer is not None and answer.body == position and (self.answered is None or self.answered.answer is not answer):
            server.no_body()  # the client went on where one would start: the HEAD is missing, so far
        if position > server.next or (position == server.next and (self.lost or not (server.left or server.chunked))):
            if not self.waiting or position == server.next:
                # Whatever the bytes before were taken for, the answer starts here.
                server.left, server.chunked = position - server.next, False
                server.head, server.searched = "", 0
                self.lost = False
        elif server.last is not None and server.last < position and (server.end is None or position < server.end):
            self.pipelined = True  # sent before the end of the last answer
        else:
            self.lost = True  # the answer went by unseen

    def _starts_at(self, server: Optional[_Side]) -> Optional[int]:
        """Where the answer behind the last one that found its request starts."""
        if self.answered is None:
            return None if server is None else server.first % SEQ_MODULO
        answer = self.answered.answer
        return None if answer is None or answer.end is None else answer.end % SEQ_MODULO

    def _due(self, request: _Request) -> Optional[int]:
        """Where the answer to ``request`` starts: behind all the client had by
        then, and behind the answer to the request before it."""
        last = self.answered
        if last is None or last.answer is None or last.answer.end is None or request.ack is None:
            return request.ack
        if (last.position or 0) >= (request.position or 0) or relative_seq(last.answer.end, request.ack) <= 0:
            return request.ack
        return last.answer.end % SEQ_MODULO

    def _asked(self, position: Optional[int]) -> Optional[_Request]:
        """The request that an answer at ``position`` of the server's bytes is for."""
        waiting = self.waiting
        if not waiting:
            return None
        if position is None:
            return None if self.lost else waiting[0]
        if self.pipelined:
            waiting[0].ack = self._due(waiting[0])
            return waiting[0] if not self.lost and waiting[0].ack in (None, position % SEQ_MODULO) else None
        while len(waiting) > 1 and relative_seq(position, waiting[1].ack or 0) >= 0:
            # The client had its answer before it sent the next: the capture lacks it.
            self._settle(waiting.popleft(), None)
        behind = relative_seq(position, waiting[0].ack or 0)
        if behind < 0 or (behind and self.lost):
            return None
        self.lost = False
        return waiting[0]

    def _keep(self, position: int, answer: Union[_Answer, int]) -> None:
        """Hold an answer whose request may still come."""
        self._take(position % SEQ_MODULO)
        self.early[position % SEQ_MODULO] = answer
        self.kept += 256 if isinstance(answer, int) else answer.size
        if len(self.early) > _MAX_EARLY:
            self._take(next(iter(self.early)))

    def _take(self, position: Optional[int]) -> Union[_Answer, int, None]:
        answer = self.early.pop(position, None) if position is not None else None
        if answer is not None:
            self.kept -= 256 if isinstance(answer, int) else answer.size
        return answer

    def _settle(self, request: _Request, answer: Optional[_Answer]) -> None:
        request.answer, request.answered = answer, True
        self.answered = request
        if not request.sending:
            self._finish(request)

    def _sent(self, request: _Request) -> None:
        request.sending = False
        if request.answered:
            self._finish(request)

    def _finish(self, request: _Request) -> None:
        self.kept -= request.size
        if request.listed:
            self.done(request)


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
    connections: dict[tuple[tuple[str, int], tuple[str, int]], _Connection] = {}
    held_chars = 0
    listed_bodies = 0
    cut_bodies = 0
    dropped_requests = 0
    skipped_packets = 0
    first_skip_error: str | None = None

    def _record(request: _Request) -> None:
        """Count and list a request whose answer is known, or known not to come."""
        nonlocal dropped_requests, listed_bodies, cut_bodies
        message = request.message
        method = str(message["method"] or "-")
        host = str(message["host"] or "-")
        uri = str(message["uri"] or "-")
        request_line = str(message["request_line"])
        headers: dict[str, str] = message["headers"]  # type: ignore[assignment]
        params: list[tuple[str, str]] = message["params"]  # type: ignore[assignment]
        body = "".join(request.body)
        answer = request.answer
        code, reason, location = (answer.code, answer.reason, answer.location) if answer else (None, "", "")
        if not _matches_search(
            method=method, host=host, uri=uri, request_line=request_line, headers=headers, params=params,
            body=body, response_code=code, response_name=reason or "-", response_location=location,
        ):
            return
        if post_filter_enabled and method != "POST":
            return
        (src_ip, src_port), (dst_ip, dst_port) = request.source, request.target
        risk_score, risk_level, risk_reasons = _score_request(method, dst_ip, uri, headers, params, body)
        if high_filter_enabled and risk_level.lower() == "low":
            return
        risk_level_counts[risk_level] += 1
        method_counts[method] += 1
        if dst_port > 0:
            request_port_counts[dst_port] += 1
            if dst_port in COMMON_HTTP_PROXY_PORTS:
                proxy_port_counts[dst_port] += 1
        if host != "-":
            host_counts[host] += 1
        if uri != "-":
            uri_counts[uri] += 1
        client_counts[src_ip] += 1
        server_counts[dst_ip] += 1
        if len(requests) >= MAX_WEB_REQUESTS:
            dropped_requests += 1
            return
        short = listed_bodies >= _MAX_LISTED_BODIES and len(body) > _SHORT_BODY
        if short:
            body = body[:_SHORT_BODY]
        listed_bodies += len(body)
        cut_bodies += int(short or request.room < 0)
        role = ("client" if src_ip == target_ip_value else "server") if scoped else "unscoped"
        requests.append(
            WebRequestEntry(
                packet_number=request.stamp[0], ts=request.stamp[1], src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port, target_role=role, method=method, host=host, uri=uri,
                http_version=str(message["http_version"] or "-"), params=params, headers=headers,
                request_line=request_line, body=body, response_code=code, response_name=reason or "-",
                response_location=location, risk_score=risk_score, risk_level=risk_level,
                risk_reasons=risk_reasons,
            )
        )

    def _close(connection: _Connection) -> None:
        nonlocal http_packets
        connection.close()
        http_packets += connection.packets

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status):
        total_packets += 1
        tcp_layer = pkt.getlayer(TCP)  # type: ignore[arg-type]
        if tcp_layer is None:
            continue
        try:
            src_ip, dst_ip = _ip_pair(pkt)  # type: ignore[arg-type]
            if scoped and src_ip != target_ip_value and dst_ip != target_ip_value:
                continue

            payload = transport_payload(tcp_layer)
            flags = int(getattr(tcp_layer, "flags", 0) or 0)
            seq = int(getattr(tcp_layer, "seq", 0) or 0)
            syn = bool(flags & 0x02 and seq)  # scapy's default is a SYN numbered 0, data or not
            if not payload and not syn:
                continue
            text = payload.decode("latin-1")
            ack = int(getattr(tcp_layer, "ack", 0) or 0) if flags & 0x10 else None
            source = (src_ip, int(getattr(tcp_layer, "sport", 0) or 0))
            target = (dst_ip, int(getattr(tcp_layer, "dport", 0) or 0))
            who = int(source > target)
            ends = (target, source) if who else (source, target)
            connection = connections.pop(ends, None)
            if connection is not None:
                held_chars -= connection.held
                if connection.superseded(who, seq, ack, syn):
                    _close(connection)
                    connection = None
            if connection is None:
                if "HTTP/" not in text and _open_line(text, 0) == len(text):
                    continue
                connection = _Connection(ends, _record)
            try:
                if text:
                    stamp = (total_packets, safe_float(getattr(pkt, "time", None)))
                    connection.segment(who, seq + 1 if syn else seq, ack, text, stamp)
            finally:
                if connection.held:  # re-inserted last: the first one is the longest idle
                    connections[ends] = connection
                    held_chars += connection.held
            while held_chars > _MAX_HELD_CHARS and connections:
                connection = connections.pop(next(iter(connections)))
                held_chars -= connection.held
                _close(connection)
        except Exception as exc:  # noqa: BLE001 — one malformed segment must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    for connection in connections.values():
        _close(connection)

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
    if cut_bodies:
        errors.append(
            f"{cut_bodies} request bod{'y is' if cut_bodies == 1 else 'ies are'} listed in part: up to "
            f"{MAX_REQUEST_BODY} bytes of each are kept (PCAPPER_MAX_WEB_REQUEST_BODY), {_MAX_LISTED_BODIES} of all."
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
