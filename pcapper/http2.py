"""HTTP/2 in clear text (RFC 9113): the requests with their answers, read frame by
frame and with their packed headers (HPACK, RFC 7541) as far as the start of the
connection was captured; what attacks in it look like, and how many connections
hide HTTP/2 inside TLS."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from .http2_wire import PREFACE, HeaderDecoder
from .pcap_cache import PcapMeta
from .payloads import Direction, Payloads
from .tls import analyze_tls
from .utils import env_int, fan_out, form_fields, is_public_ip, memoize_analysis, plural, whole_number
from .web_attacks import attacks_in, scanner_of

MAX_REQUESTS = env_int("PCAPPER_MAX_HTTP2_REQUESTS", 50_000, minimum=1)
MAX_CONNECTIONS = env_int("PCAPPER_MAX_HTTP2_CONNECTIONS", 50_000, minimum=1)

_DATA, _HEADERS, _PRIORITY, _RESET, _SETTINGS, _PUSH, _PING, _GOAWAY, _WINDOW, _CONTINUATION = range(10)
_END_STREAM, _END_HEADERS, _PADDED, _WITH_PRIORITY = 0x1, 0x4, 0x8, 0x20
_ERRORS = ("no error", "protocol error", "internal error", "flow control error", "settings timeout", "stream closed", "frame size error",
           "refused stream",
           "cancelled", "compression error", "connect error", "enhance your calm", "inadequate security", "HTTP/1.1 required")
_CHANGES_OVER = b"HTTP/1.1 101 "
_TO_HTTP2_RE = re.compile(rb"\r\nupgrade:[ \t]{0,20}h2c[ \t]{0,20}\r\n", re.IGNORECASE)
_ASKED_RE = re.compile(rb"([A-Z]{3,10}) (\S+) HTTP/1\.1\r\n((?:[^\r\n]+\r\n)*)\r\n")
_KEPT_BODY = 65536
# Streams that a client opens and takes back at once: a few are a browser's, a
# flood of them keeps the server at work (CVE-2023-44487).
_TAKEN_BACK, _SHARE = 100, 0.8


@dataclass
class Http2Request:
    client: str
    server: str
    port: int
    stream: int
    method: str = ""
    host: str = ""
    path: str = ""
    status: Optional[int] = None
    content_type: str = ""  # of the answer
    grpc_status: str = ""  # gRPC's own result, "0" for a call that worked
    sent: int = 0  # bytes of content
    received: int = 0
    user_agent: str = ""
    ended_by: str = ""  # why the stream was broken off
    packet: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    # What --creds looks for logons in; no report prints it.
    headers: dict[str, str] = field(default_factory=dict, repr=False, metadata={"export": False})
    body: str = field(default="", repr=False, metadata={"export": False})


@dataclass
class Http2Connection:
    client: str
    client_port: int
    server: str
    port: int
    began: str  # "right away" or "upgrade from HTTP/1.1"
    stream_count: int = 0
    taken_back: int = 0  # requests that the client itself reset
    ended_by: str = ""  # what a GOAWAY said
    unread: bool = False  # headers that refer to what the capture lacks
    packet: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class Http2Summary:
    path: Path
    total_packets: int = 0
    connections: list[Http2Connection] = field(default_factory=list)
    requests: list[Http2Request] = field(default_factory=list)
    tls_clients: Counter[str] = field(default_factory=Counter)  # connections inside TLS that agreed on it, or asked for it under TLS 1.3
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


class _Frames(Direction):
    """The frames of one direction, once it speaks HTTP/2: behind the client's
    preface, or the server's answer that it changes over."""

    def __init__(self, sealed: Optional[set[frozenset]] = None) -> None:
        super().__init__(sealed)
        self._buffer = bytearray()
        self._speaks = False
        self._tried = 0  # bytes that were no HTTP/2
        self._seen = 0  # how much of the buffer was looked through for a beginning
        self._changes = False  # an answer 101 stands in it
        self._left = 0  # of a content that goes on in the next segment
        self._stream = 0  # whose it is
        self._place: Any = None

    def read(self, data: bytes, origin: Any) -> list:
        out: list = []
        if self._left:
            passed = data[: self._left]
            self._left -= len(passed)
            data = data[len(passed) :]
            out.append((self.key, "more", (self._stream, passed), origin))
        if not self._buffer:
            self._place = origin
        self._buffer += data
        if not self._speaks and not self._begins(out, origin):
            return out
        while len(self._buffer) >= 9:
            size, kind, flags = int.from_bytes(self._buffer[:3], "big"), self._buffer[3], self._buffer[4]
            stream = int.from_bytes(self._buffer[5:9], "big") & 0x7FFFFFFF
            if kind != _DATA and len(self._buffer) < 9 + size:
                break
            out.append((self.key, "frame", (kind, flags, stream, size, bytes(self._buffer[9 : 9 + size])), self._place))
            self._left, self._stream = max(0, 9 + size - len(self._buffer)), stream
            del self._buffer[: 9 + size]
            self._place = origin
        return out

    def _begins(self, out: list, origin: Any) -> bool:
        since = max(0, self._seen - len(PREFACE))
        at = self._buffer.find(PREFACE, since)
        if at >= 0:
            # The last request before it asked for the upgrade.
            ends = self._buffer.rfind(b"\r\n\r\n", 0, at)
            begins = self._buffer.rfind(b"\r\n\r\n", 0, max(0, ends)) + 4 if ends > 0 else 0
            asked = _ASKED_RE.search(self._buffer, begins if begins > 3 else 0, at)
            out.append((self.key, "preface", (asked[1].decode(), asked[2].decode("latin-1"), asked[3].decode("latin-1")) if asked else None, origin))
            del self._buffer[: at + len(PREFACE)]
        else:
            self._changes = self._changes or self._buffer.find(_CHANGES_OVER, since) >= 0
            switched = self._changed_over() if self._changes else 0
            settings = len(self._buffer) >= 9 and self._buffer[3:9] == b"\x04\0\0\0\0\0" and int.from_bytes(self._buffer[:3],
                "big") % 6 == 0 and not self._tried
            if not switched and not settings:
                self._seen = len(self._buffer)
                if len(self._buffer) > 16384:  # it speaks something else
                    self._tried += len(self._buffer)
                    self._forget()
                return False
            if switched:
                del self._buffer[:switched]
        self._speaks = True
        self._place = origin
        return True

    def _changed_over(self) -> int:
        """Where the server's answer that it changes over ends; 0 without one."""
        at = self._buffer.find(_CHANGES_OVER)
        while at >= 0:
            end = self._buffer.find(b"\r\n\r\n", at)
            if end < 0:
                return 0
            if _TO_HTTP2_RE.search(self._buffer, at, end + 2):
                return end + 4
            at = self._buffer.find(_CHANGES_OVER, end)
        return 0

    def _forget(self) -> None:
        self._buffer.clear()
        self._seen, self._changes = 0, False

    def skip(self, missing: int, origin: Any) -> list:
        """Inside of a content the frames go on behind it, else nothing tells where."""
        if missing <= self._left:
            self._left -= missing
            return []
        self._forget()
        self._left = 0
        was, self._speaks, self._tried = self._speaks, False, 1
        return [(self.key, "lost", None, origin)] if was else []


class _Reader:
    def __init__(self) -> None:
        self.connections: dict[tuple, Http2Connection] = {}
        self.requests: dict[tuple, Http2Request] = {}
        self.bodies: dict[tuple, bytearray] = {}
        self.fields: dict[tuple, list[tuple[str, str]]] = {}
        self._decoders: dict[tuple, HeaderDecoder] = {}
        self._blocks: dict[tuple, tuple[int, int, Optional[float], bytearray]] = {}  # a header block that goes on in the next frame
        self._early: dict[tuple, list] = {}  # what a server said before the client's preface
        self.full = False

    def take(self, event: tuple) -> None:
        key, what, value, (packet, ts) = event
        way = key[:4]
        back = (*key[2:4], *key[:2])
        if what == "preface":
            self._begin(way, value, packet, ts)
            for early in self._early.pop(back, ()):
                self.take(early)
            return
        connection = self.connections.get(way) or self.connections.get(back)
        if connection is None:
            if len(self._early.setdefault(way, [])) < 50 and len(self._early) < 1000:
                self._early[way].append(event)
            return
        if ts is not None:
            connection.last_seen = ts if connection.last_seen is None else max(connection.last_seen, ts)
        if what == "lost":
            connection.unread = True
            self._decoders.setdefault(way, HeaderDecoder()).broken = True
        elif what == "more":
            if way in self.connections:
                self._content((way, value[0]), value[1])
        else:
            self._frame(connection, way, way in self.connections, *value, packet, ts)

    def _begin(self, way: tuple, asked: Optional[tuple[str, str, str]], packet: int, ts: Optional[float]) -> None:
        if len(self.connections) >= MAX_CONNECTIONS:
            self.full = True
            return
        client, client_port, server, port = way
        self.connections[way] = Http2Connection(client, client_port, server, port, "upgrade from HTTP/1.1" if asked else "right away", packet=packet,
                                                first_seen=ts, last_seen=ts)
        if asked:  # the request that asked for the upgrade is the first stream (RFC 7540, 3.2)
            request = self._request(self.connections[way], way, 1, packet, ts)
            headers = dict(re.findall(r"(?im)^([\w-]+):[ \t]*([^\r\n]*)", asked[2]))
            request.method, request.path = asked[0], asked[1]
            request.host = next((value for name, value in headers.items() if name.lower() == "host"), "")
            request.user_agent = next((value for name, value in headers.items() if name.lower() == "user-agent"), "")[:200]

    def _request(self, connection: Http2Connection, way: tuple, stream: int, packet: int, ts: Optional[float]) -> Http2Request:
        request = self.requests.get((way, stream))
        if request is None:
            request = Http2Request(connection.client, connection.server, connection.port, stream, packet=packet, first_seen=ts, last_seen=ts)
            connection.stream_count += 1
            if len(self.requests) < MAX_REQUESTS:
                self.requests[way, stream] = request
            else:
                self.full = True
        if ts is not None:
            request.last_seen = ts if request.last_seen is None else max(request.last_seen, ts)
        return request

    def _frame(self, connection: Http2Connection, way: tuple, by_client: bool, kind: int, flags: int, stream: int, size: int, payload: bytes,
               packet: int,
               ts: Optional[float]) -> None:
        root = way if by_client else (*way[2:4], *way[:2])
        if kind == _GOAWAY and len(payload) >= 8:
            code = int.from_bytes(payload[4:8], "big")
            if code or not connection.ended_by:
                connection.ended_by = f"{'client' if by_client else 'server'}: {_ERRORS[code] if code < len(_ERRORS) else f'error {code}'}"
        if not stream or kind not in (_DATA, _HEADERS, _RESET, _PUSH, _CONTINUATION):
            return
        if kind == _RESET:
            request = self.requests.get((root, stream))
            if request is not None and len(payload) >= 4:
                code = int.from_bytes(payload[:4], "big")
                request.ended_by = f"{'client' if by_client else 'server'}: {_ERRORS[code] if code < len(_ERRORS) else f'error {code}'}"
                connection.taken_back += by_client and request.status is None
            return
        padded = payload[0] if kind != _CONTINUATION and flags & _PADDED and payload else -1
        if padded >= 0:
            payload = payload[1 : max(1, len(payload) - padded)]
        if kind == _DATA:
            request = self._request(connection, root, stream, packet, ts)
            size -= padded + 1  # the padding and the byte that says how long it is
            if by_client:
                request.sent += size
                self._content((root, stream), payload)
            else:
                request.received += size
            return
        if kind == _CONTINUATION:
            open_block = self._blocks.get(way)
            if open_block is None:
                return
            open_block[3].extend(payload)
        else:
            if kind == _HEADERS and flags & _WITH_PRIORITY:
                payload = payload[5:]
            promised = int.from_bytes(payload[:4], "big") & 0x7FFFFFFF if kind == _PUSH else 0
            self._blocks[way] = (promised or stream, packet, ts, bytearray(payload[4:] if promised else payload))
        if not flags & _END_HEADERS:
            return
        stream, packet, ts, block = self._blocks.pop(way)
        decoder = self._decoders.setdefault(way, HeaderDecoder())
        fields = decoder.decode(bytes(block))
        connection.unread = connection.unread or decoder.broken
        self._headers(self._request(connection, root, stream, packet, ts), (root, stream), fields)

    def _content(self, key: tuple, data: bytes) -> None:
        """The first of what a client sent, to look into."""
        body = self.bodies.setdefault(key, bytearray())
        body += data[: max(0, _KEPT_BODY - len(body))]

    def _headers(self, request: Http2Request, key: tuple, fields: list[tuple[str, str]]) -> None:
        said = dict(fields)
        if ":method" in said or ":path" in said:  # a request, or one that the server answers before it is made
            request.method, request.path = said.get(":method", ""), said.get(":path", "")
            request.host, request.user_agent = said.get(":authority") or said.get("host", ""), said.get("user-agent", "")[:200]
            self.fields[key] = fields
            request.headers = {name: value for name, value in fields if not name.startswith(":")}
        if (status := whole_number(said.get(":status", ""), 3)) is not None:
            request.status = status
            request.content_type = said.get("content-type", "")[:100]
        request.grpc_status = said.get("grpc-status", request.grpc_status)[:10]

    def findings(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        attacks: dict[tuple, list[tuple[Http2Request, str]]] = {}
        for key, request in self.requests.items():
            query = form_fields(urlsplit(request.path).query if request.path.startswith("/") else "", blank=True)
            request.body = self.bodies.get(key, b"").decode("latin-1")
            for attack in attacks_in(request.method, request.path, request.headers, query, request.body):
                attacks.setdefault((request.client, request.server, attack.what), []).append((request, attack.text))
            tool = scanner_of(request.user_agent)
            if tool:
                attacks.setdefault((request.client, request.server, f"Scan with {tool}"), []).append((request, request.path))
        for (client, server, what), found in attacks.items():
            first, shown = found[0]
            codes = Counter(request.status for request, _text in found if request.status is not None)
            worked = not codes or any(code < 400 for code in codes)
            scan = what.startswith("Scan")
            out.append({
                "severity": "high" if worked and not scan else "warning",
                "summary": what if scan else f"{what} in a web request" + ("" if worked else ", refused"), "src": client, "dst": server,
                "ts": first.first_seen, "packet": first.packet, "attack": "T1595.002" if scan else "T1190" if is_public_ip(client)
                or is_public_ip(server) else "T1210",
                "details": f"{shown!r} over HTTP/2 to {first.host or server}: {plural(len(found), 'request')}, "
                + (f"answered with {', '.join(str(code) for code, _n in codes.most_common(3))}" if codes else "no answer captured"),
            })
        for connection in self.connections.values():
            if connection.taken_back >= _TAKEN_BACK and connection.taken_back >= _SHARE * connection.stream_count:
                seconds = (connection.last_seen or 0.0) - (connection.first_seen or 0.0)
                out.append({
                    "severity": "high", "summary": "HTTP/2 rapid reset", "src": connection.client, "dst": connection.server,
                    "ts": connection.first_seen,
                    "packet": connection.packet, "attack": "T1499.003",
                    "details": f"{connection.taken_back:,} of {plural(connection.stream_count, 'request')} taken back before an answer "
                               f"in {seconds:.1f} s, "
                    "which keeps the server at work for nothing (CVE-2023-44487)",
                })
        return sorted(out, key=lambda row: (row["severity"] != "high", row["ts"] or 0.0))


@memoize_analysis
def read_http2(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> Http2Summary:
    """What is said in clear text: all but ``tls_clients``."""
    errors: list[str] = []
    read = _Reader()
    payloads = Payloads(path, _Frames, packets=packets, meta=meta, show_status=show_status)
    try:
        for event in payloads:
            if event[0][4] == "TCP":
                read.take(event)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    unread = sum(connection.unread for connection in read.connections.values())
    if unread:
        errors.append(f"{plural(unread, 'connection')} with a gap in the capture: later headers refer to what is missing and can't be read.")
    if read.full:
        errors.append(f"More than {MAX_CONNECTIONS:,} connections or {MAX_REQUESTS:,} requests: only the first are listed "
                      "(PCAPPER_MAX_HTTP2_CONNECTIONS, PCAPPER_MAX_HTTP2_REQUESTS).")
    connections = list(read.connections.values())
    return Http2Summary(
        path=path, total_packets=payloads.packets, connections=connections,
        requests=sorted(read.requests.values(), key=lambda row: (row.packet, row.stream)),
        detections=read.findings(), errors=errors + payloads.errors,
        first_seen=min((row.first_seen for row in connections if row.first_seen is not None), default=None),
        last_seen=max((row.last_seen for row in connections if row.last_seen is not None), default=None),
    )


@fan_out
@memoize_analysis
def analyze_http2(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> Http2Summary:
    summary = read_http2(path, show_status=show_status, packets=packets, meta=meta)
    inside: Counter[str] = Counter()
    for row in analyze_tls(path, show_status=False, packets=packets, meta=meta).conversations:
        if row.alpn["h2"]:
            inside[row.client_ip] += row.alpn["h2"]
    return replace(summary, tls_clients=inside)
