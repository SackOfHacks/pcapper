"""TLS on the wire: the handshake of every connection that speaks it, read from
the bytes in the order they were sent. The port does not matter, nor whether
TLS starts in the middle of a connection (STARTTLS, a proxy's CONNECT, RDP). A
hello may span several segments: a current browser's always does. What else is
said on TLS's own port is kept too.

:func:`analyze_tls_sessions` reads a capture once for every report that needs a
handshake; :func:`client_hello` reads one message for QUIC and the beacons."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from .openvpn import ControlChannel, openvpn_tcp_session_start
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import SEQ, Directions, InOrder
from .tls_names import CERTIFICATE_ALERTS, alert_name, version_name
from .utils import REQUEST_TARGET, asked_of_a_proxy, env_int, ip_object, is_public_name, memoize_analysis, plural, tcp_ack_of, time_of, transport_of

MAX_SESSIONS = env_int("PCAPPER_TLS_MAX_SESSIONS", 100_000, minimum=1)

_CHANGE_CIPHER, _ALERT, _HANDSHAKE, _DATA, _HEARTBEAT = range(20, 25)
_HELLO, _ANSWER, _VERIFY_REQUEST, _CERTIFICATE = 1, 2, 3, 11
_MESSAGES = frozenset({0, 1, 2, 3, 4, 5, 8, 11, 12, 13, 14, 15, 16, 20, 21, 22, 23, 24, 25, 67})
_TELLING = frozenset({_HELLO, _ANSWER, _VERIFY_REQUEST, _CERTIFICATE})  # those that are read
_FROM_CLIENT = frozenset({_HELLO, 15, 16})
_LONGEST_RECORD = 0x4000 + 2048
_LONGEST_MESSAGE = 1 << 18
_CUT = -1  # a hello of which the capture holds only the beginning
_SSL2_HELLO, _SSL2_ANSWER = -2, -3
_PLAIN = -4  # no TLS
_OWN_PORT = 443
# Servers' ports above the range where a client's begin.
_SERVER_PORTS = frozenset({4433, 4443, 5061, 5223, 5228, 5349, 5671, 5986, 6514, 6697, 8443, 8883, 9443})
# The random of a ServerHello that asks for another hello (RFC 8446, 4.1.3),
# and how one ends that could have done better than what was agreed on.
_RETRY = hashlib.sha256(b"HelloRetryRequest").digest()
_DOWNGRADED = (b"DOWNGRD\x01", b"DOWNGRD\x00")


# ---- messages ------------------------------------------------------------


@dataclass(frozen=True)
class ClientHello:
    version: int  # the highest one offered
    name: str = ""  # the server's, as the client asked for it (SNI)
    alpn: Tuple[str, ...] = ()
    suites: Tuple[int, ...] = ()
    session: bytes = b""
    ech: bool = False
    ja3: str = ""
    ja3_text: str = ""
    ja4: str = ""


@dataclass(frozen=True)
class ServerHello:
    version: int
    suite: int
    alpn: str = ""
    session: bytes = b""
    retry: bool = False
    downgraded: bool = False
    ja4s: str = ""


class _Short(Exception):
    """The message ends before what it announces."""


class _Fields:
    """The fields of a message, one after another."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        if self.at + size > len(self.data):
            raise _Short
        self.at += size
        return self.data[self.at - size : self.at]

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def vector(self, size: int) -> bytes:
        return self.take(self.number(size))

    def extensions(self) -> Any:
        if self.at == len(self.data):
            return  # SSL 3.0 has none
        end = self.at + 2 + self.number(2)
        while self.at < end:
            yield self.number(2), self.vector(2)


def _is_grease(value: int) -> bool:
    """RFC 8701: 0x0a0a, 0x1a1a ... 0xfafa, which mean nothing."""
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def _numbers(data: bytes) -> List[int]:
    values = [int.from_bytes(data[at : at + 2], "big") for at in range(0, len(data) - 1, 2)]
    return [value for value in values if not _is_grease(value)]


def _server_name(data: bytes) -> str:
    entry = _Fields(_Fields(data).vector(2))
    while entry.at < len(entry.data):
        kind, name = entry.number(1), entry.vector(2)
        if kind == 0:
            return name.decode("utf-8", "replace").strip(".").lower()
    return ""


def _protocols(data: bytes) -> List[bytes]:
    names = _Fields(_Fields(data).vector(2))
    out = []
    while names.at < len(names.data):
        out.append(names.vector(1))
    return out


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


def _codes(values: List[int]) -> str:
    return ",".join(f"{value:04x}" for value in values)


_JA4_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
                 0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}


def _ja4_alpn(protocols: List[bytes]) -> str:
    name = protocols[0] if protocols else b""
    if not name:
        return "00"
    text = name.decode("latin-1")
    ends = text[0] + text[-1]
    return ends if ends.isascii() and ends.isalnum() else name.hex()[0] + name.hex()[-1]


def client_hello(body: bytes, transport: str = "t") -> Optional[ClientHello]:
    """A ClientHello message without its four-byte header. ``transport`` is
    JA4's letter: "t" for TCP, "q" for QUIC, "d" for DTLS. Of one that the
    capture cut short, what is there (without fingerprints)."""
    fields = _Fields(body)
    protocols: List[bytes] = []
    kinds: List[int] = []
    offered: List[int] = []
    groups: List[int] = []
    points: List[int] = []
    signatures: List[int] = []
    name, ech, named, whole = "", False, False, True
    legacy, session, suites = 0, b"", []
    try:
        legacy = fields.number(2)
        fields.take(32)
        session = fields.vector(1)
        if transport == "d":
            fields.vector(1)  # the cookie
        suites = _numbers(fields.vector(2))
        fields.vector(1)
        for kind, data in fields.extensions():
            if _is_grease(kind):
                continue
            kinds.append(kind)
            try:
                if kind == 0:
                    name, named = _server_name(data), True
                elif kind == 16:
                    protocols = _protocols(data)
                elif kind == 43:
                    offered = _numbers(_Fields(data).vector(1))
                elif kind == 10:
                    groups = _numbers(_Fields(data).vector(2))
                elif kind == 11:
                    points = list(_Fields(data).vector(1))
                elif kind == 13:
                    signatures = _numbers(_Fields(data).vector(2))
                elif kind == 0xFE0D:
                    ech = True
            except _Short:
                continue  # an extension that does not say what it should
    except _Short:
        whole = False
    if not suites or not legacy >> 8 in (3, 0xFE):
        return None
    datagrams = [version for version in offered if version >> 8 == 0xFE]
    version = min(datagrams) if datagrams else max(offered, default=legacy)
    ja3 = ja4 = text = ""
    if whole:
        text = ",".join([str(legacy)] + ["-".join(map(str, values)) for values in (suites, kinds, groups, points)])
        ja3 = hashlib.md5(text.encode("ascii"), usedforsecurity=False).hexdigest()
        others = _codes(sorted(kind for kind in kinds if kind not in (0, 16)))
        if others and signatures:
            others += "_" + _codes(signatures)
        ja4 = "_".join([
            f"{transport}{_JA4_VERSIONS.get(version, '00')}{'d' if named else 'i'}{min(len(suites), 99):02d}"
            f"{min(len(kinds), 99):02d}{_ja4_alpn(protocols)}",
            _digest(_codes(sorted(suites))), _digest(others) if others else "0" * 12,
        ])
    alpn = tuple(protocol.decode("utf-8", "replace") for protocol in protocols)
    return ClientHello(version, name, alpn, tuple(suites), session, ech, ja3, text, ja4)


def server_hello(body: bytes, transport: str = "t") -> Optional[ServerHello]:
    """A ServerHello message without its four-byte header."""
    fields = _Fields(body)
    protocols: List[bytes] = []
    kinds: List[int] = []
    try:
        legacy = version = fields.number(2)
        random = fields.take(32)
        draft = legacy >> 8 == 0x7F  # of TLS 1.3, which had neither of the two
        session = b"" if draft else fields.vector(1)
        suite = fields.number(2)
        fields.take(0 if draft else 1)
        for kind, data in fields.extensions():
            if _is_grease(kind):
                continue
            kinds.append(kind)
            if kind == 43 and len(data) == 2:
                version = int.from_bytes(data, "big")
            elif kind == 16:
                protocols = _protocols(data)
    except _Short:
        return None
    if legacy >> 8 not in (3, 0x7F, 0xFE):
        return None
    ja4s = "_".join([
        f"{transport}{_JA4_VERSIONS.get(version, '00')}{min(len(kinds), 99):02d}{_ja4_alpn(protocols)}", f"{suite:04x}",
        _digest(_codes(kinds)) if kinds else "0" * 12,
    ])
    alpn = protocols[0].decode("utf-8", "replace") if protocols else ""
    return ServerHello(version, suite, alpn, session, random == _RETRY, random[24:] in _DOWNGRADED, ja4s)


def _certificates(body: bytes) -> Tuple[bytes, ...]:
    """The certificates (DER) of a Certificate message up to TLS 1.2, the
    sender's own first."""
    out = []
    try:
        chain = _Fields(_Fields(body).vector(3))
        while chain.at < len(chain.data):
            out.append(chain.vector(3))
    except _Short:
        pass
    return tuple(out)


def _ssl2_hello(data: bytes) -> Optional[Tuple[ClientHello, int]]:
    """A hello in SSL 2.0's own form, which old clients also open TLS with
    (RFC 5246, E.2), and its size."""
    if len(data) < 11 or not data[0] & 0x80 or data[2] != 1:
        return None
    size = (data[0] & 0x7F) << 8 | data[1]
    version, suites, session, challenge = (int.from_bytes(data[at : at + 2], "big") for at in (3, 5, 7, 9))
    if (version != 2 and version >> 8 != 3) or not suites or suites % 3 or session not in (0, 16):
        return None
    if not 16 <= challenge <= 32 or size != 9 + suites + session + challenge:
        return None
    specs = data[11 : 11 + suites]
    known = [int.from_bytes(specs[at + 1 : at + 3], "big") for at in range(0, len(specs) - 2, 3) if not specs[at]]
    return ClientHello(version, suites=tuple(known)), size + 2


def _ssl2_answer(data: bytes) -> Optional[Tuple[bytes, ...]]:
    """The certificate of a server that speaks SSL 2.0; None: it does not."""
    if len(data) < 13 or not data[0] & 0x80 or data[2] != 4 or data[3] > 1 or data[5:7] != b"\x00\x02":
        return None
    certificate, suites, session = (int.from_bytes(data[at : at + 2], "big") for at in (7, 9, 11))
    if (data[0] & 0x7F) << 8 | data[1] != 11 + certificate + suites + session:
        return None
    return (data[13 : 13 + certificate],) if 0 < certificate <= len(data) - 13 else ()


# ---- sessions ------------------------------------------------------------


class TlsAlert(NamedTuple):
    from_client: bool
    fatal: bool
    code: int
    packet: int
    ts: Optional[float]

    @property
    def name(self) -> str:
        return alert_name(self.code)


class Heartbeat(NamedTuple):
    from_client: bool
    asks: bool  # a request; else a response, or sealed (then nobody can tell)
    claimed: Optional[int]  # bytes of payload it says it has; None: sealed
    size: int  # of the record
    packet: int
    ts: Optional[float]


@dataclass
class TlsSession:
    client: str
    client_port: int
    server: str
    server_port: int
    carrier: str = "TCP"  # or "UDP" (DTLS), or "OpenVPN" and the key's number: its control channel
    packet: int = 0  # the first one
    first: Optional[float] = None
    last: Optional[float] = None
    packets: int = 0
    sent: int = 0  # by the client: bytes since TLS began
    received: int = 0
    hello: Optional[ClientHello] = None
    hello_packet: int = 0
    retried: bool = False  # the server wanted another hello first
    answer: Optional[ServerHello] = None
    answer_packet: int = 0
    chain: Tuple[bytes, ...] = ()  # the server's certificates (DER), its own first
    chain_packet: int = 0
    chain_ts: Optional[float] = None
    client_chain: Tuple[bytes, ...] = ()
    alerts: List[TlsAlert] = field(default_factory=list)  # those sent in clear
    heartbeats: List[Heartbeat] = field(default_factory=list)
    sealed: Dict[bool, bool] = field(default_factory=dict)  # by "from the client": encrypted from here on
    data: Dict[bool, int] = field(default_factory=lambda: {True: 0, False: 0})  # application data, bytes
    plain: bytes = b""  # what the server said instead of TLS
    follower: Optional["TlsSession"] = None
    asked: Optional[Tuple[str, int]] = None  # the server is a proxy, which was to connect to this host and port

    @property
    def name(self) -> str:
        return self.hello.name if self.hello else ""

    @property
    def wanted(self) -> str:
        """The server's name, given in the hello or to the proxy."""
        return self.name or (self.asked[0] if self.asked and ip_object(self.asked[0]) is None else "")

    @property
    def place(self) -> Tuple[str, int]:
        """Where the client got to: the server and its port, or what it had a proxy connect it to."""
        return self.asked or (self.server, self.server_port)

    @property
    def public(self) -> bool:
        """Whether that is on the internet."""
        return is_public_name(self.place[0])

    @property
    def protocol(self) -> str:
        return {"TCP": "TLS", "UDP": "DTLS"}.get(self.carrier, "OpenVPN")

    @property
    def version(self) -> str:
        """The version the server chose, "" where the capture lacks its hello."""
        return version_name(self.answer.version) if self.answer else ""

    @property
    def established(self) -> bool:
        """Both sides sent application data. TLS 1.3 sends the rest of the
        handshake as such, so there more than that is needed."""
        least = 200 if self.answer and self.answer.version in (0x0304, 0xFEFC) else 0
        return self.data[True] > least and self.data[False] > least

    @property
    def refusal(self) -> Optional[TlsAlert]:
        """The alert that ended the handshake."""
        if self.established:
            return None
        return next((alert for alert in self.alerts if alert.fatal and alert.code), None)

    @property
    def certificate_refused(self) -> bool:
        refusal = self.refusal
        return refusal is not None and refusal.from_client and refusal.code in CERTIFICATE_ALERTS

    @property
    def resumed(self) -> bool:
        """An earlier session goes on, so no certificate is sent."""
        return bool(self.hello and self.answer and self.answer.version < 0x0304 and self.answer.session
                    and self.answer.session == self.hello.session and not self.chain)


# How other programs open: what has its own report, or is known to use port 443.
_OPENINGS: Tuple[Tuple[bytes, str], ...] = (
    (b"SSH-", "SSH"), (b"\x03\x00\x00", "RDP or another protocol over TPKT"), (b"\x05\x01\x00", "SOCKS"), (b"\x04\x01", "SOCKS"),
    (b"*\x01", "AIM or ICQ"), (b"*\x02", "AIM or ICQ"), (b"1QTV", "Facebook Zero"), (b"\x13BitTorrent", "BitTorrent"),
    (b"\x17\x24", "TeamViewer"), (b"\x11\x30", "TeamViewer"), (b"CONNECT ", "HTTP to a proxy"),
    (b"PRI * HTTP/2.0\r\n", "HTTP/2"),
)
HTTP_REQUEST = re.compile(rf"((?i:GET|POST|HEAD|PUT|OPTIONS|DELETE|PATCH)) ({REQUEST_TARGET}) HTTP/1\.[01]\r\n".encode())  # "Get" is wrong, but servers take it
_LONG_REQUEST = re.compile(rb"((?i:GET|POST|HEAD|PUT|OPTIONS|DELETE|PATCH)) ((?:/|https?://)[!-~]{100,})$")  # that goes on in the next segment
_TEXT_COMMAND = re.compile(rb"(?:USER|EHLO|HELO|NICK|PASS|CAPA|AUTH) ?[^\r\n]{0,60}\r?\n")


def spoken_by(opening: bytes) -> str:
    """What the first bytes of a connection are."""
    if _starts_record(opening) or _ssl2_hello(opening):
        return "TLS"
    request = HTTP_REQUEST.match(opening) or _LONG_REQUEST.match(opening)
    if request:
        return "HTTP" if request[2][:1] == b"/" else "HTTP to a proxy"
    known = next((name for start, name in _OPENINGS if opening.startswith(start)), "")
    return known or ("a text protocol" if _TEXT_COMMAND.match(opening) else "unknown")


@dataclass
class OtherTalk:
    """A connection to port 443 whose client opened with something else."""

    client: str
    client_port: int
    server: str
    server_port: int
    start: int  # the number of the client's first byte
    opening: bytes = b""  # what it said first
    packet: int = 0
    first: Optional[float] = None
    last: Optional[float] = None
    sent: int = 0  # by the client: bytes of data, repeated ones once
    received: int = 0
    heard: int = 0  # of what it received, before the client began
    tunnel: bool = False  # TLS came later: through a proxy, or after a STARTTLS
    ends: Dict[bool, int] = field(default_factory=dict)  # by "from the client": the next byte's number


# ---- records -------------------------------------------------------------


def _follows(rest: bytes) -> bool:
    """Whether what comes behind a record can be the next one."""
    return len(rest) < 2 or (rest[0] in range(_CHANGE_CIPHER, _HEARTBEAT + 1) and rest[1] in (3, 0xFE))


def _starts_record(data: bytes) -> bool:
    """Whether a segment starts with a TLS record whose content is in clear or
    marked as application data."""
    if len(data) < 6 or data[1] != 3 or data[2] > 4:
        return False
    kind, size = data[0], int.from_bytes(data[3:5], "big")
    if kind == _HANDSHAKE:
        fits = 4 <= size <= _LONGEST_RECORD and data[5] in _MESSAGES and not data[6:7] > b"\x03"
    elif kind == _DATA:
        fits = 0 < size <= _LONGEST_RECORD and data[2] > 0
    elif kind == _ALERT:
        fits = size == 2 and data[5] in (1, 2)
    else:
        fits = kind == _CHANGE_CIPHER and size == 1 and data[5] == 1
    return fits and _follows(data[5 + size : 7 + size])


def _starts_datagram(data: bytes) -> bool:
    if len(data) < 14 or data[1] != 0xFE or data[2] not in (0xFF, 0xFD):
        return False
    kind, sealed, size = data[0], data[3:5] != b"\x00\x00", int.from_bytes(data[11:13], "big")
    if not 0 < size <= _LONGEST_RECORD or 13 + size > len(data) or not _follows(data[13 + size : 15 + size]):
        return False
    return kind == _DATA if sealed else kind == _HANDSHAKE and data[13] in _MESSAGES


def _header(data: Any) -> bool:
    """Whether these bytes can be a record's header, whatever is in it."""
    return (len(data) >= 5 and data[0] in range(_CHANGE_CIPHER, _HEARTBEAT + 1) and data[1] == 3 and data[2] <= 4
            and 0 < int.from_bytes(data[3:5], "big") <= _LONGEST_RECORD)


class _Records(InOrder):
    """One direction of a connection, cut into records and these into messages:
    ``(origin, kind, value)`` with the kind of the record, or of the message
    and its body for one of the handshake."""

    def __init__(self) -> None:
        super().__init__()
        self.speaks = False  # TLS: not before a STARTTLS, nor behind a gap
        self.spoke = False
        self.sealed = False
        self.buffer = bytearray()  # an unfinished record
        self.message = bytearray()  # an unfinished handshake message
        self.rest = 0  # bytes to come of a record whose content nobody needs
        self.origin: Any = None

    def take(self, data: bytes, origin: Any) -> list:
        self.origin = origin
        out: list = []
        if not self.speaks:
            old = None if self.spoke else _ssl2_hello(data)
            if old:
                out.append((origin, _SSL2_HELLO, old[0]))
                data = data[old[1] :]
            elif not self.spoke and (answer := _ssl2_answer(data)) is not None:
                return [(origin, _SSL2_ANSWER, answer)]
            elif not (_header(data) if self.spoke else _starts_record(data)):
                return [] if self.spoke else [(origin, _PLAIN, data)]
            self.speaks = self.spoke = True
        known = min(self.rest, len(data))
        self.rest -= known
        self.buffer += data[known:]
        while len(self.buffer) >= 5:
            if not _header(self.buffer):
                self._lose()
                break
            kind, size = self.buffer[0], int.from_bytes(self.buffer[3:5], "big")
            if kind == _DATA:
                out.append((origin, _DATA, size))
                self.rest = max(0, 5 + size - len(self.buffer))
                del self.buffer[: 5 + size]
                continue
            if len(self.buffer) < 5 + size:
                break
            content = bytes(self.buffer[5 : 5 + size])
            del self.buffer[: 5 + size]
            if kind == _HANDSHAKE:
                out += self._messages(content, origin)
            else:
                self.sealed = self.sealed or kind == _CHANGE_CIPHER
                out.append((origin, kind, content))
        return out

    def skip(self, missing: int, origin: Any) -> list:
        if self.rest >= missing:
            self.rest -= missing
            return []
        out = self.flush()
        self._lose()
        return out

    def flush(self) -> list:
        """A hello whose end is missing still names the server."""
        begun = bytes(self.message)
        if self.buffer[:1] == b"\x16":
            begun += self.buffer[5:]
        self.buffer.clear()
        self.message.clear()
        return [(self.origin, _CUT, begun[4:])] if begun[:1] == b"\x01" and not self.sealed else []

    def _lose(self) -> None:
        self.speaks, self.rest = False, 0
        self.buffer.clear()
        self.message.clear()

    def _messages(self, content: bytes, origin: Any) -> list:
        hello = content[0] in (_HELLO, _ANSWER) and int.from_bytes(content[1:4], "big") == len(content) - 4
        if self.sealed and not hello:  # the one after a HelloRetryRequest is in clear
            return []
        out = []
        self.message += content
        while len(self.message) >= 4:
            kind, size = self.message[0], int.from_bytes(self.message[1:4], "big")
            if kind not in _MESSAGES or size > _LONGEST_MESSAGE:
                self.message.clear()
                break
            if len(self.message) < 4 + size:
                break
            if kind in _TELLING:  # the others' numbers mean something else as those of a record
                out.append((origin, kind, bytes(self.message[4 : 4 + size])))
            del self.message[: 4 + size]
        return out


class _Datagrams:
    """The same for one direction of a DTLS connection (RFC 6347): a message
    may come in fragments, and again until it is answered."""

    def __init__(self) -> None:
        self.done: set[int] = set()
        self.parts: Dict[int, Dict[int, bytes]] = {}

    def take(self, data: bytes, origin: Any) -> list:
        out: list = []
        while len(data) >= 14 and data[1] == 0xFE:
            kind, sealed, size = data[0], data[3:5] != b"\x00\x00", int.from_bytes(data[11:13], "big")
            content, data = data[13 : 13 + size], data[13 + size :]
            if kind == _DATA:
                out.append((origin, _DATA, size))
            elif kind != _HANDSHAKE:
                out.append((origin, kind, content))
            elif not sealed:
                out += self._messages(content, origin)
        return out

    def _messages(self, content: bytes, origin: Any) -> list:
        out = []
        while len(content) >= 12:
            kind, size, number = content[0], int.from_bytes(content[1:4], "big"), int.from_bytes(content[4:6], "big")
            offset, length = int.from_bytes(content[6:9], "big"), int.from_bytes(content[9:12], "big")
            part, content = content[12 : 12 + length], content[12 + length :]
            if number in self.done or size > _LONGEST_MESSAGE or len(part) < length or kind not in _MESSAGES:
                continue
            parts = self.parts.setdefault(number, {})
            parts[offset] = part
            body = b""
            for at in sorted(parts):
                if at > len(body):
                    break
                body = body[:at] + parts[at] if at + len(parts[at]) > len(body) else body
            if len(body) >= size:
                self.done.add(number)
                del self.parts[number]
                if kind in _TELLING:
                    out.append((origin, kind, body))
        return out


class _Frames(InOrder):
    """One direction of OpenVPN over TCP, cut into its frames."""

    def __init__(self) -> None:
        super().__init__()
        self.buffer = bytearray()
        self.lost = False

    def take(self, data: bytes, origin: Any) -> list:
        out: list = []
        if self.lost:
            return out
        self.buffer += data
        while len(self.buffer) >= 2:
            end = 2 + int.from_bytes(self.buffer[:2], "big")
            if len(self.buffer) < end:
                break
            out.append((origin, bytes(self.buffer[2:end])))
            del self.buffer[:end]
        return out

    def skip(self, missing: int, origin: Any) -> list:
        self.lost = True
        return []

    def flush(self) -> list:
        return []


def _speaks_tls(data: bytes) -> bool:
    """Whether a client's first bytes are TLS, if only the start of a record."""
    return _starts_record(data) or data[:2] == b"\x16\x03" or data[:1] == b"\x16" == data or bool(_ssl2_hello(data))


def _opens_openvpn(data: bytes) -> bool:
    """Whether a segment starts an OpenVPN connection, or its TLS."""
    size = int.from_bytes(data[:2], "big")
    if not 14 <= size <= min(4096, len(data) - 2):
        return False
    return openvpn_tcp_session_start(data) or ControlChannel().reads(data[2 : 2 + size])


# ---- the capture ---------------------------------------------------------


class TlsSessions:
    """The TLS sessions among the segments fed to it."""

    def __init__(self, most: int = 0) -> None:
        self.full = False
        self.packets = 0
        self._most = most or MAX_SESSIONS
        self._sessions: List[TlsSession] = []
        self._open: Dict[tuple, TlsSession] = {}  # by direction and carrier
        self._records = Directions(_Records)
        self._datagrams: Dict[tuple, _Datagrams] = {}
        self._frames = Directions(_Frames)
        self._channels: Dict[tuple, ControlChannel] = {}
        self._seen: Dict[bytes, bytes] = {}  # one copy of every certificate
        self._others: Dict[tuple, OtherTalk] = {}  # by the client's direction
        self._asked: Dict[tuple, Tuple[str, int]] = {}  # likewise: what a proxy is to connect to, until TLS begins

    def feed(self, src: str, dst: str, sport: int, dport: int, seq: int, data: bytes, *, lost: int = 0, flags: int = 0,
             ack: Optional[int] = None, packet: int = 0, ts: Optional[float] = None) -> Optional[TlsSession]:
        """The session that a TCP segment belongs to, if it is one of TLS."""
        key, back = (src, sport, dst, dport, "TCP"), (dst, dport, src, sport, "TCP")
        session = self._open.get(key)
        if session is not None and flags & 0x02 and self._records.opens(key, seq):
            self._read(self._records.restart(key) + self._records.restart(back))
            self._open.pop(key, None)
            self._open.pop(back, None)
            session = None
        if session is None and (dport == _OWN_PORT or sport == _OWN_PORT):
            self._other(key, back, seq, data, lost, flags, packet, ts)
        if not data and not lost:
            return session
        if session is None:
            if key in self._frames or _opens_openvpn(data):
                if ack:
                    self._frames.begins(back, ack)
                frames = self._frames.feed(key, seq or self._frames.due(key), data, lost, (packet, ts))
                for (number, when), frame in frames:
                    session = self._control(src, dst, sport, dport, frame, number, when) or session
                return session
            if not (_starts_record(data) or _ssl2_hello(data)):
                if data[:8] == b"CONNECT " and len(self._asked) < self._most and (asked := asked_of_a_proxy(data)):
                    self._asked[key] = asked
                return None
            session = self._begin(key, data[5] if data[0] == _HANDSHAKE else _HELLO if data[0] & 0x80 else 0, packet)
            if session is None:
                return None
            if ack:
                self._records.begins(back, ack)
        # Made-up segments are all numbered 0: they come in their own order.
        seq = (seq + (flags >> 1 & 1)) % SEQ if seq else self._records.due(key)
        from_client = self._count(session, key, len(data) + lost, ts)
        self._read(self._records.feed(key, seq, data, lost, (session, from_client, packet, ts)))
        return self._open.get(key)

    def _other(self, key: tuple, back: tuple, seq: int, data: bytes, lost: int, flags: int, packet: int,
               ts: Optional[float]) -> None:
        """A segment to or from port 443 that belongs to no session (yet)."""
        if flags & 0x02:
            if not flags & 0x10 and key[3] == _OWN_PORT and len(self._others) < self._most:
                self._others[key] = OtherTalk(*key[:4], start=(seq + 1) % SEQ, first=ts)
            return
        from_client = key in self._others
        talk = self._others.get(key) or self._others.get(back)
        if talk is None or not data:
            return
        if from_client and not talk.opening and seq == talk.start:
            talk.opening, talk.packet, talk.heard = data[:512], packet, talk.received
        elif from_client and len(talk.opening) < 512 and talk.received == talk.heard and seq == (talk.start + len(talk.opening)) % SEQ:
            talk.opening += data[: 512 - len(talk.opening)]  # it came in pieces
        end = (seq + len(data) + lost) % SEQ
        fresh = (end - talk.ends.get(from_client, seq)) % SEQ
        if fresh < SEQ // 2:
            talk.ends[from_client] = end
            if from_client:
                talk.sent += fresh
            else:
                talk.received += fresh
        talk.last = ts

    def feed_datagram(self, src: str, dst: str, sport: int, dport: int, data: bytes, *, packet: int = 0,
                      ts: Optional[float] = None) -> Optional[TlsSession]:
        """The session that a UDP datagram belongs to, if it is one of DTLS or
        of an OpenVPN control channel."""
        key = (src, sport, dst, dport, "UDP")
        session = self._open.get(key)
        if session is None:
            if ControlChannel.carries(data):
                return self._control(src, dst, sport, dport, data, packet, ts)
            if not _starts_datagram(data):
                return None
            session = self._begin(key, data[13] if data[0] == _HANDSHAKE else 0, packet)
            if session is None:
                return None
        from_client = self._count(session, key, len(data), ts)
        reader = self._datagrams.setdefault(key, _Datagrams())
        self._read(reader.take(data, (session, from_client, packet, ts)))
        return self._open.get(key)

    def _control(self, src: str, dst: str, sport: int, dport: int, frame: bytes, packet: int,
                 ts: Optional[float]) -> Optional[TlsSession]:
        """A frame of an OpenVPN control channel."""
        if not ControlChannel.carries(frame):
            return None
        # Each side numbers its messages anew for every session and every key.
        number = (src, sport, dst, dport, frame[1:9], frame[0] & 7)
        channel = self._channels.get(number) or ControlChannel()
        data = channel.take(frame)
        if not data:
            return None
        self._channels[number] = channel
        carrier = f"OpenVPN {frame[0] & 7}"
        key = (src, sport, dst, dport, carrier)
        session = self._open.get(key)
        if session is None:
            session = self._begin(key, data[5], packet) if data[:2] == b"\x16\x03" and len(data) > 5 else None
            if session is None:
                return None
        from_client = self._count(session, key, len(data), ts)
        self._read(self._records.feed(key, self._records.due(key), data, 0, (session, from_client, packet, ts)))
        return session

    def finish(self) -> List[TlsSession]:
        """The sessions of the capture, in the order they began."""
        self._read(self._records.finish())
        return self._sessions

    def others(self) -> List[OtherTalk]:
        """The connections to port 443 that began with something else."""
        return [talk for talk in self._others.values() if talk.opening and not talk.tunnel and not _speaks_tls(talk.opening)
                and not _opens_openvpn(talk.opening)]

    def _begin(self, key: tuple, message: int, packet: int) -> Optional[TlsSession]:
        """A new session, which the handshake message ``message`` (0: other
        data) in the direction ``key`` opens."""
        if len(self._sessions) >= self._most:
            self.full = True
            return None
        src, sport, dst, dport, carrier = key
        if message:
            from_client = message in _FROM_CLIENT
        elif (sport in _SERVER_PORTS) != (dport in _SERVER_PORTS):
            from_client = dport in _SERVER_PORTS
        else:
            from_client = dport <= sport
        ends = (src, sport, dst, dport) if from_client else (dst, dport, src, sport)
        talk = self._others.get((*ends, carrier))
        if talk is not None:
            if _speaks_tls(talk.opening) or not talk.opening:
                del self._others[(*ends, carrier)]
            else:
                talk.tunnel = True
        session = TlsSession(*ends, carrier=carrier, packet=packet, asked=self._asked.pop((*ends, carrier), None))
        self._sessions.append(session)
        self._open[key] = self._open[(dst, dport, src, sport, carrier)] = session
        return session

    def _count(self, session: TlsSession, key: tuple, size: int, ts: Optional[float]) -> bool:
        from_client = key[:2] == (session.client, session.client_port)
        self.packets += 1
        session.packets += 1
        if from_client:
            session.sent += size
        else:
            session.received += size
        if ts is not None:
            session.first = ts if session.first is None else min(session.first, ts)
            session.last = ts if session.last is None else max(session.last, ts)
        return from_client

    def _again(self, session: TlsSession, packet: int) -> TlsSession:
        """Another hello on the same ports: a new session, whose start the
        capture does not show."""
        ends = (session.client, session.client_port, session.server, session.server_port, session.carrier)
        session.follower = self._begin(ends, _HELLO, packet)
        if session.follower is None:
            return session
        session.follower.asked = session.asked
        return session.follower

    def _read(self, events: list) -> None:
        for (session, from_client, packet, ts), kind, value in events:
            while session.follower is not None:
                session = session.follower
            if kind in (_HELLO, _CUT, _SSL2_HELLO):
                hello = value if kind == _SSL2_HELLO else client_hello(value, "d" if session.carrier == "UDP" else "t")
                if hello is None or not from_client:
                    continue
                if session.hello is not None and not session.retried:
                    session = self._again(session, packet)
                    session.first = session.last = ts
                if session.hello is None:
                    session.hello, session.hello_packet = hello, packet
            elif kind == _ANSWER or kind == _SSL2_ANSWER:
                old = kind == _SSL2_ANSWER
                answer = ServerHello(2, 0) if old else server_hello(value, "d" if session.carrier == "UDP" else "t")
                if answer is None or from_client:
                    continue
                if answer.retry:
                    session.retried = True
                elif session.answer is None:
                    session.answer, session.answer_packet = answer, packet
                    if old and value:
                        session.chain, session.chain_packet, session.chain_ts = value, packet, ts
            elif kind == _VERIFY_REQUEST:
                session.retried = True
            elif kind == _CERTIFICATE:
                chain = tuple(self._seen.setdefault(der, der) for der in _certificates(value))
                if from_client:
                    session.client_chain = session.client_chain or chain
                elif not session.chain:
                    session.chain, session.chain_packet, session.chain_ts = chain, packet, ts
            elif kind == _CHANGE_CIPHER:
                session.sealed[from_client] = True
            elif kind == _DATA:
                session.data[from_client] += value
            elif kind == _ALERT:
                if len(value) == 2 and value[0] in (1, 2):
                    session.alerts.append(TlsAlert(from_client, value[0] == 2, value[1], packet, ts))
            elif kind == _HEARTBEAT:
                clear = not session.sealed.get(from_client) and len(value) >= 3 and value[0] in (1, 2)
                claimed = int.from_bytes(value[1:3], "big") if clear else None
                asks = clear and value[0] == 1
                session.heartbeats.append(Heartbeat(from_client, asks, claimed, len(value), packet, ts))
            elif kind == _PLAIN and not from_client and session.answer is None and not session.plain:
                session.plain = value[:64]


@dataclass(frozen=True)
class TlsReading:
    path: Path
    total_packets: int
    tls_packets: int
    sessions: List[TlsSession]
    others: List[OtherTalk]  # on TLS's port, but no TLS
    errors: List[str]


@memoize_analysis
def analyze_tls_sessions(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> TlsReading:
    """Every TLS session of a capture: over TCP on any port, and DTLS."""
    sessions = TlsSessions()
    total = skipped = 0
    first_error = ""
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total += 1
        try:
            segment = transport_of(pkt)
            if segment is None:
                continue
            is_tcp, src, dst, sport, dport, seq, flags, payload, lost = segment
            if is_tcp:
                opens = payload[:1] in (b"\x16", b"\x00") or payload[:1] >= b"\x80"
                ack = tcp_ack_of(pkt) if opens and flags & 0x10 else None
                sessions.feed(src, dst, sport, dport, seq, payload, lost=lost, flags=flags, ack=ack,
                              packet=frame_number(pkt, total), ts=time_of(pkt))
            elif payload:
                sessions.feed_datagram(src, dst, sport, dport, payload, packet=frame_number(pkt, total),
                                       ts=time_of(pkt))
        except Exception as exc:  # noqa: BLE001 — one malformed segment must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    found = sessions.finish()
    errors = []
    if skipped:
        errors.append(f"{plural(skipped, 'segment')} skipped after a parse error (first: {first_error}); "
                      "counts are lower bounds.")
    if sessions.full:
        errors.append(f"Only the first {MAX_SESSIONS:,} TLS sessions are listed (PCAPPER_TLS_MAX_SESSIONS raises the limit).")
    return TlsReading(path, total, sessions.packets, found, sessions.others(), errors)


def first_hello(data: bytes) -> Tuple[Optional[ClientHello], bool]:
    """The hello that a client's bytes start with, and whether more of them
    could still complete it."""
    for _origin, kind, value in (reader := _Records()).take(data, None):
        if kind == _HELLO:
            return client_hello(value), False
        if kind == _SSL2_HELLO:
            return value, False
    return None, reader.speaks and len(data) < _LONGEST_RECORD
