"""The web requests of a capture (HTTP/1), each with the answer it got, and what a
single one shows by itself: an attack, a scanner, a program fetched, a password
in clear. What only many of them show together is ``--http``'s to tell, which
reads them with the same :class:`WebReader`."""

from __future__ import annotations

import re
from collections import Counter, deque
from dataclasses import asdict, dataclass, field, replace
from heapq import heappop, heappush
from pathlib import Path
from typing import Callable, Iterable, NamedTuple, Optional, Union
from urllib.parse import unquote, urlsplit

from .dns import _vt_lookup_domains, vt_lookup_candidate
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .reassembly import SEQ_MODULO, relative_seq
from .rollup import rollup_path
from .vendor_hosts import is_vendor_domain
from .utils import (
    REQUEST_TARGET,
    env_int,
    form_fields,
    is_public_ip,
    is_public_name,
    lines_of,
    memoize_analysis,
    network_egress_allowed,
    plural,
    tcp_ack_of,
    time_of,
    transport_of,
)
from .utils import vt_api_key
from .web_attacks import asks_own_address, attacks_in, client_of, scanner_of

# Every parsed request is kept as a WebRequestEntry (the report and the JSON
# export list them); a proxy log of a busy segment can hold millions.
MAX_WEB_REQUESTS = env_int("PCAPPER_MAX_WEB_REQUESTS", 50000, minimum=1)
# Requests waiting for their response, per conversation.
_MAX_UNANSWERED = 256


# Those that Microsoft made up: uploads by BITS, SCCM's clients, Outlook's RPC
# over HTTP; then HTTP's own methods and WebDAV's (RFC 4918, 3253, 5323).
_MADE_UP = ("BITS_POST", "CCM_POST", "RPC_IN_DATA", "RPC_OUT_DATA")
HTTP_METHODS = (
    *_MADE_UP,
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT",
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH",
)
# The first line of a request (method, target, version) or answer (code, reason).
_MESSAGE_RE = re.compile(
    rf"({'|'.join(HTTP_METHODS)})\s+({REQUEST_TARGET})\s+HTTP/(\d(?:\.\d+)?)"
    r"|HTTP/\d(?:\.\d+)?\s+(\d{3})(?:[ \t]+([^\r\n]*))?",
    re.IGNORECASE | re.ASCII,  # to Latin-1, byte 0xA0 is white space: "/voil\xc3\xa0" would end there
)
# A program or script by its name, and what a script's client is told by.
_PROGRAM_RE = re.compile(r"(?i)\.(?:exe|dll|scr|msi|pif|cpl|sys|jar|apk|elf|hta|ps1|vbs|vbe|jse|wsf|bat|cmd)$")
_PASSWORD_PARAMETERS = frozenset({"password", "passwd", "pwd", "passphrase", "userpassword", "user_password"})
_FETCHERS = ("PowerShell", "certutil", "BITS")  # that a person doesn't browse with
_USER_PARAMETERS = frozenset({"user", "username", "login", "email", "uname", "userid", "user_id", "log", "account"})


# What a request shows by itself, the gravest first.
ATTACK, SCANNER, LOGON, PROGRAM, OWN_ADDRESS, BARE_ADDRESS = MARKS = ("attack", "scanner", "logon", "program", "own address", "bare address")


@dataclass(frozen=True)
class WebRequestEntry:
    packet_number: int
    ts: Optional[float]
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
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
    marks: list[tuple[str, str]] = field(default_factory=list)  # (one of MARKS, what shows it)


@dataclass(frozen=True)
class WebRequestSummary:
    path: Path
    target_ip: str = ""  # only requests from or to it
    post_only: bool = False
    marked_only: bool = False
    search_query: str = ""
    total_packets: int = 0
    http_packets: int = 0
    matched_requests: int = 0
    method_counts: Counter[str] = field(default_factory=Counter)
    host_counts: Counter[str] = field(default_factory=Counter)
    client_counts: Counter[str] = field(default_factory=Counter)
    server_counts: Counter[str] = field(default_factory=Counter)
    mark_counts: Counter[str] = field(default_factory=Counter)  # requests that show it
    marked_requests: int = 0
    requests: list[WebRequestEntry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    vt_lookup_enabled: bool = False
    vt_results: dict[str, dict[str, object]] = field(default_factory=dict)
    vt_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "path": str(self.path)}


def marks_of(
    method: str, dst_ip: str, uri: str, host: str, headers: dict[str, str], params: list[tuple[str, str]], body: str, code: Optional[int] = None,
) -> list[tuple[str, str]]:
    """What one request shows by itself, the gravest first."""
    found = [(ATTACK, f"{attack.what}: {attack.text}") for attack in attacks_in(method, uri, headers, params, body)]
    agent = str(headers.get("user-agent", "") or "")
    tool, program = scanner_of(agent), client_of(agent)
    name = (host or dst_ip).strip().lower()
    through = "://" in uri[:9] and is_public_name(_host_name(name))  # asked of a proxy
    outside = (is_public_ip(str(dst_ip).strip()) or through) and not is_vendor_domain(name)
    if tool:
        found.append((SCANNER, f"sent by the scanner {tool}"))
    fields = list(params)
    if body and "urlencoded" in headers.get("content-type", "").lower():
        fields += form_fields(body[:8192], most=200)
    names = {key.strip().lower() for key, _value in fields}
    # "pass" is also a word: a password beside a user's name.
    secrets = _PASSWORD_PARAMETERS | ({"pass"} if names & _USER_PARAMETERS else set())
    secret = next((key for key, value in fields if value and key.strip().lower() in secrets), "")
    if secret:
        found.append((LOGON, f"password sent in clear text ({'URL' if any(key == secret for key, _v in params) else 'form'} field {secret})"))
    elif headers.get("authorization", "").lower().startswith("basic "):
        found.append((LOGON, "password sent in clear text (Basic logon)"))
    path = unquote(uri.split("?", 1)[0].split("#", 1)[0]).rstrip("/")
    if outside and method in ("GET", "POST") and _PROGRAM_RE.search(path):
        got = "fetches" if code is not None and 200 <= code < 300 else "asks for"
        found.append((PROGRAM, f"{got} a program ({path.rsplit('/', 1)[-1]})" + (f" with {program}" if program in _FETCHERS else "")))
    elif outside and program in _FETCHERS:
        found.append((PROGRAM, f"sent by {program}"))
    if asks_own_address(_host_name(name)):
        found.append((OWN_ADDRESS, "asks for the own public address"))
    if outside and is_public_ip(_host_name(name)):
        found.append((BARE_ADDRESS, "the host is given as an address"))
    return found


def _host_name(host: str) -> str:
    """The host of a Host header, without its port."""
    text = str(host or "").strip().lower()
    if text.startswith("["):
        return text[1:].partition("]")[0]
    return text.partition(":")[0] if text.count(":") == 1 else text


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
    lines = lines_of(block)
    headers, body_start = _parse_headers(lines[1:])
    host = headers.get("host", "").strip()
    parsed = None
    try:
        parsed = urlsplit(uri)
    except Exception:
        parsed = None
    if (not host) and parsed is not None and parsed.hostname:
        host = str(parsed.hostname)
    params = form_fields(uri.partition("?")[2].partition("#")[0], blank=True)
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
# Kept of what an answer's body begins with.
_BODY_START = 2048

# The first line of a message as nearly every client and server writes it.
_MESSAGE_START_RE = re.compile(rf"HTTP/1\.[01] \d{{3}}[ \r]|[A-Z_]{{3,16}} {REQUEST_TARGET} HTTP/1\.[01]\r?\n", re.ASCII)
_ASKING_RE = re.compile(rf"(?:{'|'.join(HTTP_METHODS)}) \S", re.ASCII)
_HEADER_END_RE = re.compile(r"\r?\n\r?\n")
# The line before each chunk of a body, with the end of the chunk before it.
_CHUNK_RE = re.compile(r"(?:\r?\n)?([0-9A-Fa-f]{1,15})[ \t]*(?:;[^\r\n]{0,1024})?\r?\n")
_MAX_CHUNK_LINE = 1100
_FIRST_WORDS = (*(word for word in HTTP_METHODS if word not in _MADE_UP), "HTTP/")
_FIRST_LETTERS = frozenset(word[0] for word in _FIRST_WORDS)

_Stamp = tuple[int, Optional[float]]  # packet number, time


def _open_line(text: str, start: int) -> int:
    """Where from ``start`` on a message begins whose first line goes on in the
    next segment; the end of ``text`` if nowhere."""
    begin = max(text.rfind("\n", start) + 1, start)
    word = text[begin : begin + 8].upper()
    if word and word[0] in _FIRST_LETTERS and any(word.startswith(first[: len(word)]) for first in _FIRST_WORDS):
        return begin
    if len(word) > 4 and any(word.startswith(first[: len(word)]) for first in _MADE_UP):  # "b" alone more likely ends a body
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

    __slots__ = ("code", "reason", "location", "headers", "start", "body", "end")

    def __init__(self, code: int, reason: str, headers: dict[str, str], start: str, body: Optional[int]) -> None:
        self.code = code
        self.reason = reason
        self.location = headers.get("location", "")
        self.headers = headers
        self.start = start  # of its body, as far as the same segment held it
        self.body = body  # position of its body
        self.end = body  # and behind it; None while unknown

    @property
    def size(self) -> int:
        """About what it takes in memory."""
        return 256 + len(self.reason) + len(self.start) + 160 * len(self.headers)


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


class Response(NamedTuple):
    """A status line as it was read, also an interim one (100) and one whose
    request (``asked``) the capture lacks."""

    code: int
    version: str
    headers: dict[str, str]
    source: tuple[str, int]
    target: tuple[str, int]
    stamp: _Stamp
    asked: Optional[_Request]


class _Connection:
    """The requests of a TCP connection, each with the answer it got.

    Read by sequence number, not in the order of the capture: a segment sent or
    mirrored twice is read once, and one the capture lacks does not give every
    request after it the answer to the one before. A request acknowledges all
    the server sent before it, so its answer starts at that very number.
    """

    __slots__ = (
        "ends", "done", "heard", "sides", "waiting", "early", "numbered", "pipelined", "lost", "unasked", "late", "last_ack",
        "answered", "followed", "packets", "counted", "kept", "sent", "first", "last",
    )

    def __init__(
        self, ends: tuple[tuple[str, int], tuple[str, int]], done: Callable[[_Request], None],
        heard: Optional[Callable[["Response"], None]] = None,
    ) -> None:
        self.ends = ends
        self.done = done  # called with each request once all is known of it
        self.heard = heard  # called with each status line
        self.sent = [0, 0]  # bytes, by end
        self.first: Optional[float] = None  # when it was first heard of
        self.last: Optional[float] = None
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
                side.head_ack if begin < held else ack, stamp, text[start : start + _BODY_START],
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
        self, who: int, match: re.Match[str], block: str, position: Optional[int], ack: Optional[int], stamp: _Stamp,
        start: str = "",
    ) -> None:
        """Take a message whose header block was read; its body comes next, and
        begins with ``start``."""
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
        headers, _body_start = _parse_headers(lines_of(block)[1:])
        asked = self._asked(position)
        method = str(asked.message["method"]) if asked is not None else ""
        if self.heard is not None:
            self.heard(Response(code, block[:8].upper(), headers, self.ends[who], self.ends[1 - who], stamp, asked))
        if code >= 200 or code == 101:
            answer = side.answer = _Answer(
                code, str(match.group(5) or "").strip(), headers, start, None if position is None else position + len(block),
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


class WebReader:
    """The HTTP/1 messages of a capture, read from its TCP segments in the
    order they were sent: ``asked`` is called with every request once its
    answer is known (or known not to come), ``heard`` with every status line,
    ``closed`` with every connection that carried a message."""

    def __init__(
        self, asked: Callable[[_Request], None], heard: Optional[Callable[[Response], None]] = None,
        closed: Optional[Callable[[_Connection], None]] = None,
    ) -> None:
        self.asked = asked
        self.heard = heard
        self.closed = closed
        self.packets = 0  # that completed a request
        self.held = 0
        self.open: dict[tuple[tuple[str, int], tuple[str, int]], _Connection] = {}
        self.skipped = 0
        self.first_error: Optional[str] = None

    @property
    def errors(self) -> list[str]:
        return [
            f"{plural(self.skipped, 'TCP segment')} skipped after a parse error "
            f"(first: {self.first_error}); counts are lower bounds."
        ] if self.skipped else []

    def feed(self, pkt: object, number: int, only: str = "") -> bool:
        """Read a packet; with ``only`` just those from or to that address.
        Says whether it is of a connection that carries HTTP."""
        try:
            segment = transport_of(pkt)
            if segment is None or not segment[0]:
                return False
            _tcp, src, dst, sport, dport, seq, flags, payload, _lost = segment
            if only and only not in (src, dst):
                return False
            syn = bool(flags & 0x02 and seq)  # scapy's default is a SYN numbered 0, data or not
            if not payload and not syn:
                return False
            text = payload.decode("latin-1")
            source, target = (src, sport), (dst, dport)
            who = int(source > target)
            ends = (target, source) if who else (source, target)
            connection = self.open.pop(ends, None)
            ack: Optional[int] = None
            if connection is not None:
                ack = tcp_ack_of(pkt) if flags & 0x10 else None
                self.held -= connection.held
                if connection.superseded(who, seq, ack, syn):
                    self._close(connection)
                    connection = None
            if connection is None:
                if "HTTP/" not in text and _open_line(text, 0) == len(text):
                    return False
                ack = tcp_ack_of(pkt) if flags & 0x10 else None
                connection = _Connection(ends, self.asked, self.heard)
            try:
                if text:
                    ts = time_of(pkt)
                    connection.sent[who] += len(text)
                    connection.first = ts if connection.first is None else connection.first
                    connection.last = ts if ts is not None else connection.last
                    connection.segment(who, seq + 1 if syn else seq, ack, text, (number, ts))
            finally:
                if connection.held:  # re-inserted last: the first one is the longest idle
                    self.open[ends] = connection
                    self.held += connection.held
            is_http = connection.followed
            while self.held > _MAX_HELD_CHARS and self.open:
                connection = self.open.pop(next(iter(self.open)))
                self.held -= connection.held
                self._close(connection)
            return is_http
        except Exception as exc:  # noqa: BLE001 — one malformed segment must not end the pass
            self.skipped += 1
            if self.first_error is None:
                self.first_error = f"{type(exc).__name__}: {exc}"
            return False

    def _close(self, connection: _Connection) -> None:
        connection.close()
        self.packets += connection.packets
        if self.closed is not None and connection.followed:
            self.closed(connection)

    def close(self) -> None:
        """The capture has ended: settle every request."""
        for connection in self.open.values():
            self._close(connection)
        self.open.clear()


def _holds(entry: WebRequestEntry, text: str) -> bool:
    """Whether a request or its answer has a text (in small letters) in it."""
    where = f"{entry.host}{entry.uri}" if entry.host != "-" and entry.uri.startswith("/") else entry.uri
    parts = [entry.request_line, entry.method, where, f"http://{where}", entry.body, entry.response_name, entry.response_location,
             str(entry.response_code or "")]
    parts += [f"{key}: {value}" for key, value in entry.headers.items()] + [f"{key}={value}" for key, value in entry.params]
    return text in "\n".join(parts).lower()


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
    """``high_only`` lists the requests that show something by themselves. A
    search goes through all requests, whatever else was asked for."""
    wanted = str(search_query or "").strip()
    only = "" if wanted else str(target_ip or "").strip()
    post_only, high_only = post_only and not wanted, high_only and not wanted
    errors: list[str] = []
    methods: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    clients: Counter[str] = Counter()
    servers: Counter[str] = Counter()
    marked: Counter[str] = Counter()
    requests: list[WebRequestEntry] = []
    listed_bodies = cut_bodies = dropped = total_packets = marked_requests = 0

    def record(request: _Request) -> None:
        """Count and list a request whose answer is known, or known not to come."""
        nonlocal dropped, listed_bodies, cut_bodies, marked_requests
        message, answer = request.message, request.answer
        host, uri, method = str(message["host"] or ""), str(message["uri"] or "-"), str(message["method"] or "-")
        body = "".join(request.body)
        (src, sport), (dst, dport) = request.source, request.target
        code = answer.code if answer else None
        entry = WebRequestEntry(
            packet_number=request.stamp[0], ts=request.stamp[1], src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, method=method,
            host=host or "-", uri=uri,
            http_version=str(message["http_version"] or "-"), params=message["params"], headers=message["headers"],  # type: ignore[arg-type]
            request_line=str(message["request_line"]), body=body, response_code=code, response_name=answer.reason if answer else "",
            response_location=answer.location if answer else "",
            marks=marks_of(method, dst, uri, host, message["headers"], message["params"], body, code))  # type: ignore[arg-type]
        if post_only and method != "POST" or high_only and not entry.marks or wanted and not _holds(entry, wanted.lower()):
            return
        methods[method] += 1
        clients[src] += 1
        servers[dst] += 1
        if host:
            hosts[host] += 1
        marked.update({kind for kind, _text in entry.marks})
        marked_requests += bool(entry.marks)
        if len(requests) >= MAX_WEB_REQUESTS:
            dropped += 1
            return
        short = listed_bodies >= _MAX_LISTED_BODIES and len(body) > _SHORT_BODY
        if short:
            entry = replace(entry, body=body[:_SHORT_BODY])
        listed_bodies += len(entry.body)
        cut_bodies += int(short or request.room < 0)
        requests.append(entry)

    reader = WebReader(record)
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total_packets += 1
        reader.feed(pkt, frame_number(pkt, total_packets), only)
    reader.close()
    errors.extend(reader.errors)
    if dropped:
        errors.append(f"{plural(dropped, 'request')} beyond the first {MAX_WEB_REQUESTS} were counted but not listed (PCAPPER_MAX_WEB_REQUESTS).")
    if cut_bodies:
        errors.append(
            f"{cut_bodies} request bod{'y is' if cut_bodies == 1 else 'ies are'} listed in part: up to "
            f"{plural(MAX_REQUEST_BODY, 'byte')} of each are kept (PCAPPER_MAX_WEB_REQUEST_BODY), {_MAX_LISTED_BODIES} of all.")
    vt_results: dict[str, dict[str, object]] = {}
    vt_errors: list[str] = []
    if vt_lookup:
        api_key = vt_api_key()
        # Public names only, chosen before the list is cut, so that internal
        # hosts don't use up the lookups.
        names = [name for name in dict.fromkeys(_host_name(host).strip(".") for host, _count in hosts.most_common())
                 if vt_lookup_candidate(name)][:80]
        if not network_egress_allowed():
            vt_errors.append("VirusTotal lookups skipped: network egress is disabled.")
        elif not api_key:
            vt_errors.append("VT_API_KEY is not set; skipping VirusTotal lookups.")
        elif names:
            vt_results, vt_errors = _vt_lookup_domains(names, api_key)
            errors.extend(vt_errors)
    return WebRequestSummary(
        path=path, target_ip=only, post_only=post_only, marked_only=high_only, search_query=wanted, total_packets=total_packets,
        http_packets=reader.packets,
        matched_requests=len(requests) + dropped, method_counts=methods, host_counts=hosts, client_counts=clients, server_counts=servers,
        mark_counts=marked,
        marked_requests=marked_requests, requests=sorted(requests, key=lambda row: (row.packet_number, row.src_ip, row.dst_ip, row.method, row.uri)),
        errors=errors, vt_lookup_enabled=bool(vt_lookup), vt_results=vt_results, vt_errors=vt_errors,
    )


def merge_webrequests_summaries(summaries: Iterable[WebRequestSummary]) -> WebRequestSummary:
    items = list(summaries)
    if not items:
        return WebRequestSummary(rollup_path(0))

    def added(name: str) -> Counter[str]:
        out: Counter[str] = Counter()
        for item in items:
            out.update(getattr(item, name))
        return out

    return replace(
        items[0], path=rollup_path(len(items)), total_packets=sum(item.total_packets for item in items),
        http_packets=sum(item.http_packets for item in items),
        matched_requests=sum(item.matched_requests for item in items), method_counts=added("method_counts"), host_counts=added("host_counts"),
        client_counts=added("client_counts"), server_counts=added("server_counts"), mark_counts=added("mark_counts"),
        marked_requests=sum(item.marked_requests for item in items),
        requests=sorted((row for item in items for row in item.requests), key=lambda row: (row.ts or 0.0, row.packet_number, row.src_ip, row.dst_ip,
                                                                                           row.uri)),
        errors=list(dict.fromkeys(error for item in items for error in item.errors)), vt_lookup_enabled=any(item.vt_lookup_enabled for item in items),
        vt_results={name: row for item in items for name, row in item.vt_results.items()},
        vt_errors=list(dict.fromkeys(error for item in items for error in item.vt_errors)),
    )
