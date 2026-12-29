"""VNC (the RFB protocol): who looked at which desktop, how the logon went, the
desktop's name and size, the keys typed and the clipboard where nothing hides
them; and desktops that call out, to a viewer that listens or to an UltraVNC
repeater.

RFC 6143; github.com/rfbproto/rfbproto for Tight, VeNCrypt and later messages;
LibVNC's rfbproto.h for UltraVNC's. The server is the desktop, the client looks
at it."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .lite import UNSUPPORTED, LitePacket
from .logon_tries import Try, guessing_findings
from .pcap_cache import PcapMeta
from .talks import End, Origin, OtherService, Talk, finding, others_of, read_talks, seen
from .utils import env_int, extract_ascii_strings, format_duration, is_outside, is_public_ip, memoize_analysis, plural, some, text_of
from .utils import format_bytes_as_mb as size_of

VNC_PORTS = frozenset({*range(5900, 5910), 5800})
_HOME = frozenset({5900})
_LISTENING = 5500  # a viewer that waits for desktops, or the side of a repeater that they call
_MAX_SESSIONS = env_int("PCAPPER_MAX_VNC_SESSIONS", 50_000, minimum=1)
_MAX_LINES = env_int("PCAPPER_MAX_VNC_TYPED_LINES", 10_000, minimum=1)

_VERSION = re.compile(rb"RFB (\d{3})\.(\d{3})\n")
_HELLO = re.compile(rb"ID:(\d{1,12})\x00")
_HELLO_BYTES = 250  # of a desktop to a repeater, and of a viewer to it: "ID:" with a number, then whatever stood in the memory
_VIEWERS_PORT = 5901  # of a repeater, as it comes

# The IANA's registry of RFB security types, and Tight's and VeNCrypt's own.
_SECURITY = {
    1: "none", 2: "VNC password", 5: "RA2", 6: "RA2ne", 16: "Tight", 17: "Ultra", 18: "TLS", 19: "VeNCrypt", 20: "SASL", 21: "MD5 hash",
    22: "xvp", 23: "Secure Tunnel", 24: "SSH", 30: "Apple Remote Desktop", 33: "Apple SRP", 35: "Apple Kerberos", 113: "MS-Logon II", 129: "Unix password",
}
_INSIDE_TLS = {257: "TLS", 258: "TLS, VNC password", 259: "TLS, account", 260: "TLS, certificate", 261: "TLS, certificate, VNC password",
               262: "TLS, certificate, account", 263: "TLS, SASL", 264: "TLS, SASL"}
_PLAIN = 256
_SEALED = frozenset({5, 18, 23, 24})

# The length of what a client sends, by its first byte; the others follow from
# what stands in the message.
_FIXED = {0: 20, 3: 10, 4: 8, 5: 6, 8: 4, 9: 4, 10: 6, 15: 4, 150: 10, 250: 4}
_KEYS = {0xFF0D: "\n", 0xFF8D: "\n", 0xFF09: "\t"}
_HOLDING = {0xFFE3: "Ctrl", 0xFFE4: "Ctrl", 0xFFE9: "Alt", 0xFFEA: "Alt", 0xFFEB: "Win", 0xFFEC: "Win"}

_DUPLICATE_WITHIN = 0.05  # seconds: the same frame from another tap
_PAUSE = 30.0  # seconds between two keys that don't belong together


@dataclass
class VncConversation:
    """One connection between a viewer and a desktop, whoever dialled."""

    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    packet: int  # the first one, and its time
    ts: Optional[float]
    packets: int  # all of them, each counted once
    client_bytes: int
    server_bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    version: str = ""  # that both speak
    security: str = ""
    offered: Tuple[str, ...] = ()
    logon: str = ""  # accepted, refused, no answer; empty: it didn't come to that
    account: str = ""
    desktop: str = ""
    screen: str = ""  # "1920x1080"
    keys_typed: int = 0
    encrypted: bool = False
    handshake: str = ""  # how far it got
    reverse: bool = False  # the desktop dialled
    repeater_id: str = ""  # under which a desktop registered, or that a viewer asked for
    peer_role: str = ""  # who was called: "UltraVNC repeater", "listening viewer"
    id_strength: str = ""  # why the ID is easy to guess
    hello_leak_bytes: int = 0
    hello_strings: Tuple[str, ...] = ()
    mid_stream: bool = False  # it began before the capture
    standby: bool = False  # no viewer ever came
    duplicate_frames: int = 0
    data_bytes: int = 0
    keepalives: int = 0
    keepalive_interval: Optional[float] = None
    keepalive_sender: str = ""
    closed_by: str = ""
    closed_at: Optional[float] = None


@dataclass
class VncLogon:
    """The connections of one viewer to one desktop that went alike."""

    client: str
    server: str
    server_port: int
    security: str
    logon: str  # accepted, refused, no answer, none, before the capture
    session_count: int = 0
    keys_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    accounts: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class VncDesktop:
    address: str
    port: int
    names: Counter[str] = field(default_factory=Counter)
    screens: Counter[str] = field(default_factory=Counter)
    versions: Counter[str] = field(default_factory=Counter)
    offers: Counter[str] = field(default_factory=Counter)  # ways to log on
    session_count: int = 0


@dataclass
class VncInput:
    """What was typed at a desktop, or pasted to it."""

    packet: int
    ts: Optional[float]
    client: str
    server: str
    kind: str  # typed, clipboard, chat, file to the desktop, file from the desktop
    text: str


@dataclass
class VncLogin:
    """A proof of a password, for --creds."""

    packet: int
    ts: Optional[float]
    client: str
    client_port: int
    server: str
    server_port: int
    kind: str
    account: str
    secret: str = field(repr=False, metadata={"export": False})
    challenge: bytes = field(default=b"", repr=False, metadata={"export": False})
    accepted: Optional[bool] = None


@dataclass
class VncSummary:
    path: Path
    total_packets: int = 0
    vnc_packets: int = 0
    duplicate_frames: int = 0
    keepalives: int = 0
    conversations: List[VncConversation] = field(default_factory=list)
    logons: List[VncLogon] = field(default_factory=list)
    logins: List[VncLogin] = field(default_factory=list)
    desktops: List[VncDesktop] = field(default_factory=list)
    inputs: List[VncInput] = field(default_factory=list)
    others: List[OtherService] = field(default_factory=list)
    client_counts: Counter[str] = field(default_factory=Counter)  # sessions
    server_counts: Counter[str] = field(default_factory=Counter)
    server_ports: Counter[int] = field(default_factory=Counter)  # packets, by the port that was called
    detections: List[dict] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _ip_id(pkt: object) -> int:
    """The number of an IPv4 packet, which only its copies share."""
    if type(pkt) is LitePacket:
        l3 = pkt.headers()[1]
        return int.from_bytes(pkt.original[l3[1] - 8:l3[1] - 6], "big") if l3 not in (None, UNSUPPORTED) and l3[0] == 4 else 0
    layer = pkt.getlayer("IP") if hasattr(pkt, "getlayer") else None  # type: ignore[attr-defined]
    return int(getattr(layer, "id", 0) or 0)


def _median(values: Sequence[float]) -> Optional[float]:
    ordered = sorted(values)
    middle = len(ordered) // 2
    return None if not ordered else ordered[middle] if len(ordered) % 2 else (ordered[middle - 1] + ordered[middle]) / 2


def _guessable_id(value: str) -> str:
    """Why a repeater ID is easy to guess, empty when it isn't. It is all that
    pairs a viewer with a desktop at the repeater."""
    if not value:
        return ""
    if len(set(value)) == 1:
        return "one repeated digit"
    steps = {int(later) - int(one) for one, later in zip(value, value[1:])}
    if len(value) >= 3 and steps in ({1}, {-1}):
        return "sequential digits"
    return f"only {len(value)} digits" if len(value) <= 4 else ""


def _whole_orders(data: bytes) -> int:
    """How many messages of a viewer a segment holds, if it holds nothing else."""
    at = count = 0
    while at < len(data):
        kind = data[at]
        if kind not in (3, 4, 5) or kind != 5 and data[at + 1:at + 2] > b"\x01" or kind == 4 and data[at + 2:at + 4] != b"\0\0":
            return 0
        at += _FIXED[kind]
        count += 1
    return count if at == len(data) else 0


class _Session(Talk):
    """One connection. What it says is read by :meth:`_read`, a generator that
    asks for the bytes of one side after the other."""

    def __init__(self, client: End, server: End) -> None:
        super().__init__(client, server)
        self.proven = False
        self.midway = False  # proven by the viewer's messages alone: it began before the capture
        self.reverse = False
        self.duplicates = 0
        self.keepalives: Counter[End] = Counter()
        self.keepalive_times: Dict[End, List[float]] = {}
        self.data: Counter[End] = Counter()
        self.versions: Dict[bool, Tuple[int, int]] = {}  # of the server (False) and the viewer (True)
        self.repeater_id = self.sibling_id = ""
        self.leak = 0
        self.leaked: Tuple[str, ...] = ()
        self.offered: List[int] = []
        self.chosen: Optional[int] = None
        self.inside = ""  # what TLS protects, or what Tight chose
        self.result: Optional[bool] = None
        self.reason = ""
        self.login: Optional[VncLogin] = None
        self.sealed = False
        self.name = self.screen = ""
        self.inputs: List[VncInput] = []
        self.keys = 0
        self._recent: Dict[tuple, float] = {}
        self._due: Dict[End, int] = {}
        self._buffers: Dict[bool, bytearray] = {True: bytearray(), False: bytearray()}  # the viewer's, the server's
        self._origins: Dict[bool, Origin] = {}
        self._reader = None  # type: ignore[var-annotated]
        self._wants: Optional[Tuple[bool, int]] = None
        self._line: List[str] = []
        self._line_begun: Optional[Origin] = None
        self._last_key: Optional[float] = None
        self._held: set[str] = set()
        self._asked = 0  # messages of a viewer that stand for themselves

    # ---- the packets -------------------------------------------------------

    def frame(self, end: End, seq: int, flags: int, data: bytes, pkt: object, origin: Origin) -> bool:
        ts = origin[1]
        mark = (end, seq, flags, len(data), _ip_id(pkt))
        before = self._recent.get(mark)
        if before is not None and (ts is None or ts - before <= _DUPLICATE_WITHIN):
            self.duplicates += 1
            return False
        if len(self._recent) >= 64:
            self._recent.clear()
        self._recent[mark] = ts or 0.0
        super().frame(end, seq, flags, data, pkt, origin)
        # A keep-alive has the number before the next one, and no data, or one
        # byte that means nothing (Windows). Where the capture begins later
        # than the connection, a lone zero tells it.
        due = self._due.get(end)
        alive = not flags & 0x0F and len(data) <= 1 and (((seq + 1) & 0xFFFFFFFF) == due if due is not None else data == b"\0")
        after = (seq + len(data) + bool(flags & 0x03)) & 0xFFFFFFFF
        if due is None or 0 < ((after - due) & 0xFFFFFFFF) < 0x80000000:
            self._due[end] = after
        if alive:
            self.keepalives[end] += 1
            times = self.keepalive_times.setdefault(end, [])
            if ts is not None and len(times) < 5000:
                times.append(ts)
            return False
        self.data[end] += len(data)
        return True

    def says(self, end: End, data: bytes, origin: Origin) -> None:
        if not self.proven:
            self._recognize(end, data)
            if not self.proven:
                self._join(end, data, origin)
                return
        by_client = self.by_client(end)
        if self._wants is None or not by_client and self.name + self.screen:
            return  # nothing more is read: of the server, once the picture begins
        self._buffers[by_client] += data
        self._origins[by_client] = origin
        self._go()

    def misses(self, end: End, count: int, origin: Origin) -> None:
        self._wants = None
        self._reader = None

    def over(self) -> None:
        self._end_line()

    def _recognize(self, end: End, data: bytes) -> None:
        """The server speaks first: its version, or a desktop's hello to a
        repeater. If it dialled, it is a reverse connection."""
        if not data.startswith(b"RFB ") and not _HELLO.match(data):
            return
        self.proven = True
        if self.by_client(end) and self.server_port in VNC_PORTS and not self.missing and _HELLO.match(data) is None:
            self._reader = None  # a viewer; what the desktop said before is not in the capture
            return
        if self.by_client(end):
            self.turn()
        ports = {self.client_port, self.server_port}
        self.reverse = self.dialler == end if self.dialler else self.client_port == _LISTENING or (
            not ports & VNC_PORTS and self.server_port > self.client_port)
        self._reader = self._read()
        self._wants = next(self._reader)

    def _join(self, end: End, data: bytes, origin: Origin) -> None:
        """Take up a session that began before the capture: a viewer keeps asking
        for the picture, and points and types in messages of known length."""
        if self.dialler is not None or self.server_port not in VNC_PORTS or not self.by_client(end):
            return
        count = _whole_orders(data)
        self._asked = self._asked + count if count else -1000
        if self._asked >= 3:
            self.proven = self.midway = True
            self._reader = self._orders()
            self._wants = next(self._reader)

    def _go(self) -> None:
        while self._wants is not None and self._reader is not None:
            by_client, size = self._wants
            buffer = self._buffers[by_client]
            if len(buffer) < size:
                return
            piece = bytes(buffer[:size])
            del buffer[:size]
            try:
                self._wants = self._reader.send(piece)
            except StopIteration:
                self._wants = None

    # ---- the dialog --------------------------------------------------------

    def _read(self):  # type: ignore[no-untyped-def]
        """Yields (from the viewer, so many bytes) and gets them."""
        opening = yield False, 3
        if opening == b"ID:":
            block = opening + (yield False, _HELLO_BYTES - 3)
            self._registered(block)
            opening = yield False, 3
        while True:
            version = _VERSION.match(opening + (yield False, 9))
            if version is None:
                return
            theirs = int(version[1]), int(version[2])
            if theirs != (0, 0):
                break
            asked = _HELLO.match((yield True, _HELLO_BYTES))  # a repeater asks the viewer whom it wants
            self.repeater_id = asked[1].decode() if asked else ""
            opening = yield False, 3
        self.versions[False] = theirs
        version = _VERSION.match((yield True, 12))
        if version is None:
            return
        self.versions[True] = spoken = int(version[1]), int(version[2])
        if spoken < (3, 7):
            kind = int.from_bytes((yield False, 4), "big")
            self.offered = [kind] if kind else []
        else:
            count = (yield False, 1)[0]
            self.offered = list((yield False, count)) if count else []
            kind = (yield True, 1)[0] if count else 0
        if not kind:  # the server wants nothing to do with it, and says why
            size = int.from_bytes((yield False, 4), "big")
            self.reason = " ".join(text_of((yield False, min(size, 1000))).replace("\0", " ").split())
            self.result = False
            return
        self.chosen = kind
        if not (yield from self._authenticate(kind)):
            return
        if spoken >= (3, 8) or kind != 1:
            result = int.from_bytes((yield False, 4), "big")
            self.result = result == 0
            if self.login:
                self.login.accepted = self.result
            if result:
                if spoken >= (3, 8):
                    size = int.from_bytes((yield False, 4), "big")
                    self.reason = " ".join(text_of((yield False, min(size, 1000))).replace("\0", " ").split())
                return
        else:
            self.result = True
        yield True, 1  # whether others may look on
        head = yield False, 24
        self.screen = f"{int.from_bytes(head[:2], 'big')}x{int.from_bytes(head[2:4], 'big')}"
        name = text_of((yield False, min(int.from_bytes(head[20:24], "big"), 4096)))
        self.name = re.split(r"[\x00-\x1f\x7f-\x9f]+", name.rstrip("\0 \n"))[-1].strip()  # Apple puts numbers in front of it
        yield from self._orders()

    def _authenticate(self, kind: int):  # type: ignore[no-untyped-def]
        """Whether what follows can be read."""
        if kind == 1:
            return True
        if kind == 2:
            challenge = yield False, 16
            response = yield True, 16
            self._proof("VNC Authentication Challenge Response", "", response.hex(), challenge)
            return True
        if kind == 30:  # Diffie-Hellman; the account is encrypted with the key
            head = yield False, 4
            size = int.from_bytes(head[2:], "big")
            yield False, 2 * size
            yield True, 128 + size
            return True
        if kind == 16:
            return (yield from self._tight())
        if kind == 19:
            return (yield from self._vencrypt())
        self.sealed = kind in _SEALED
        return False

    def _tight(self):  # type: ignore[no-untyped-def]
        tunnels = int.from_bytes((yield False, 4), "big")
        if tunnels:
            yield False, 16 * min(tunnels, 64)
            if int.from_bytes((yield True, 4), "big"):
                self.sealed = True
                return False
        ways = int.from_bytes((yield False, 4), "big")
        if not ways:
            self.inside = "none"
            return True
        yield False, 16 * min(ways, 64)
        kind = int.from_bytes((yield True, 4), "big")
        self.inside = _SECURITY.get(kind, f"type {kind}")
        if kind == 129:
            sizes = yield True, 8
            yield from self._account(sizes)
            return True
        return (yield from self._authenticate(kind))

    def _vencrypt(self):  # type: ignore[no-untyped-def]
        yield False, 2
        chosen = yield True, 2
        if chosen != b"\0\x02" or (yield False, 1) != b"\0":
            return False
        yield False, 4 * (yield False, 1)[0]
        kind = int.from_bytes((yield True, 4), "big")
        if kind == _PLAIN:
            self.inside = "account in clear text"
            yield from self._account((yield True, 8))
            return True
        self.inside = _INSIDE_TLS.get(kind, _SECURITY.get(kind, f"type {kind}"))
        self.sealed = kind in _INSIDE_TLS
        return False if self.sealed else (yield from self._authenticate(kind))

    def _account(self, sizes: bytes):  # type: ignore[no-untyped-def]
        user = yield True, min(int.from_bytes(sizes[:4], "big"), 1024)
        password = yield True, min(int.from_bytes(sizes[4:], "big"), 1024)
        self._proof("VNC Account", text_of(user), text_of(password))

    def _proof(self, kind: str, account: str, secret: str, challenge: bytes = b"") -> None:
        packet, ts = self._origins.get(True, (self.packet, self.first))
        self.login = VncLogin(packet, ts, self.client, self.client_port, self.server, self.server_port, kind, account, secret, challenge)

    def _orders(self):  # type: ignore[no-untyped-def]
        """What the viewer sends once it is in: it types, points and pastes."""
        while True:
            kind = (yield True, 1)[0]
            if kind in _FIXED:
                body = yield True, _FIXED[kind] - 1
                if kind == 4:
                    self._key(bool(body[0]), int.from_bytes(body[3:7], "big"))
            elif kind == 2:  # the encodings it knows
                count = int.from_bytes((yield True, 3)[1:], "big")
                yield True, 4 * count
            elif kind == 6:  # the clipboard
                size = int.from_bytes((yield True, 7)[3:], "big", signed=True)
                if abs(size) > 1 << 24:
                    return
                text = yield True, abs(size)
                if size > 0:
                    self._note("clipboard", text)
            elif kind == 7:  # UltraVNC moves a file
                head = yield True, 11
                size = int.from_bytes(head[7:], "big")
                if size > 1 << 24:
                    return
                body = yield True, size
                if head[0] == 3:
                    self._note("file from the desktop", body)
                elif head[0] == 8:  # what comes behind the name depends on the version
                    self._note("file to the desktop", body.partition(b",")[0])
                    return
            elif kind == 11:  # UltraVNC's chat; -1 to -3 open and close it
                size = int.from_bytes((yield True, 7)[3:], "big")
                if size < 0xFFFFFFFD:
                    if size > 1 << 16:
                        return
                    self._note("chat", (yield True, size))
            elif kind == 248:  # Fence
                yield True, (yield True, 8)[7]
            elif kind == 251:  # SetDesktopSize
                yield True, 16 * (yield True, 7)[5]
            elif kind == 253:  # gii
                head = yield True, 3
                yield True, int.from_bytes(head[1:], "big" if head[0] & 0x80 else "little")
            elif kind == 255:  # QEMU
                sub = (yield True, 1)[0]
                if sub == 0:
                    body = yield True, 10
                    self._key(bool(body[1]), int.from_bytes(body[2:6], "big"))
                elif sub == 1:
                    yield True, 6 if (yield True, 2) == b"\0\x02" else 0
                else:
                    return
            else:
                return  # not known here, nor where the next one starts

    def _note(self, kind: str, text: bytes) -> None:
        if text.strip(b" \r\n\0") and len(self.inputs) < _MAX_LINES:
            self.inputs.append(VncInput(*self._origins[True], self.client, self.server, kind, text_of(text[:2000].rstrip(b"\0"))))

    # ---- what is typed -----------------------------------------------------

    def _key(self, down: bool, symbol: int) -> None:
        if symbol in _HOLDING:
            (self._held.add if down else self._held.discard)(_HOLDING[symbol])
            return
        if not down:
            return
        self.keys += 1
        origin = self._origins[True]
        if self._last_key is not None and origin[1] is not None and origin[1] - self._last_key > _PAUSE:
            self._end_line()
        self._last_key = origin[1]
        if symbol == 0xFF08:  # BackSpace
            if self._line:
                self._line.pop()
            return
        char = _KEYS.get(symbol) or (chr(symbol) if 0x20 <= symbol <= 0x7E or 0xA0 <= symbol <= 0xFF else
                                     chr(symbol - 0x1000000) if 0x1000100 <= symbol <= 0x110FFFF else "")
        if not char:
            return
        if self._held:
            char = f"<{'+'.join(sorted(self._held))}+{char.strip() or 'Enter'}>"
        if self._line_begun is None:
            self._line_begun = origin
        if char == "\n":
            self._end_line()
        else:
            self._line.append(char)

    def _end_line(self) -> None:
        text = "".join(self._line).strip()
        if text and self._line_begun and len(self.inputs) < _MAX_LINES:
            self.inputs.append(VncInput(*self._line_begun, self.client, self.server, "typed", text[:1000]))
        self._line, self._line_begun = [], None

    # ---- the repeater ------------------------------------------------------

    def _registered(self, block: bytes) -> None:
        match = _HELLO.match(block)
        if match is None:
            return
        self.repeater_id = match[1].decode()
        rest = block[match.end():]
        self.leak = sum(1 for byte in rest if byte)
        self.leaked = tuple(text for text in extract_ascii_strings(rest, min_len=4)[:8] if any(char.isalpha() for char in text))

    @property
    def security(self) -> str:
        if self.chosen is None:
            return ""
        return _SECURITY.get(self.chosen, f"type {self.chosen}") + (f" ({self.inside})" if self.inside else "")

    @property
    def open_to_all(self) -> bool:
        """Let in without a password."""
        return self.result is not False and (self.chosen == 1 or self.inside == "none")

    @property
    def logon(self) -> str:
        if self.result is not None:
            return "accepted" if self.result else "refused"
        return "no answer" if self.login else ""

    @property
    def standby(self) -> bool:
        """A desktop called, and nobody ever looked."""
        return self.reverse and True not in self.versions and not self.data[(self.client, self.client_port)]

    @property
    def handshake(self) -> str:
        if self.midway or self.dialler is None and not self.versions and not self.repeater_id:
            return "began before the capture"
        if self.logon:
            return f"logon {self.logon}" + (f" ({self.reason})" if self.reason else "") if self.logon != "no answer" else "logon, no answer"
        if self.security:
            return f"security: {self.security}"
        if self.offered:
            return "ways to log on offered"
        if True in self.versions:
            return "versions exchanged"
        if False in self.versions:
            return "viewer never answered"
        return "repeater hello only" if self.repeater_id else "no handshake"

    def row(self) -> VncConversation:
        repeater_id = self.repeater_id or self.sibling_id
        prober, probes = self.keepalives.most_common(1)[0] if self.keepalives else (("", 0), 0)
        times = sorted(self.keepalive_times.get(prober, ()))
        spoken = min(self.versions.values()) if len(self.versions) == 2 else self.versions.get(False)
        return VncConversation(
            self.client, self.client_port, self.server, self.server_port, self.packet, self.first, self.frames, self.sent, self.received,
            self.first, self.last,
            version=f"{spoken[0]}.{spoken[1]}" if spoken else "", security=self.security,
            offered=tuple(_SECURITY.get(kind, f"type {kind}") for kind in self.offered), logon=self.logon,
            account=self.login.account if self.login else "", desktop=self.name, screen=self.screen, keys_typed=self.keys, encrypted=self.sealed,
            handshake=self.handshake, reverse=self.reverse, repeater_id=self.repeater_id,
            peer_role=("UltraVNC repeater" if repeater_id else "listening viewer") if self.reverse else "", id_strength=_guessable_id(repeater_id),
            hello_leak_bytes=self.leak, hello_strings=self.leaked, mid_stream=self.dialler is None, standby=self.standby,
            duplicate_frames=self.duplicates, data_bytes=sum(self.data.values()), keepalives=sum(self.keepalives.values()),
            keepalive_interval=_median([later - one for one, later in zip(times, times[1:]) if later > one]), keepalive_sender=prober[0] if probes else "",
            closed_by=self.closed_by[0] if self.closed_by else "", closed_at=self.closed)


# ---- what it amounts to ---------------------------------------------------


def link_facts(rows: Sequence[VncConversation]) -> List[Tuple[str, str]]:
    """What there is to say of a desktop that called the same place once or
    more often, for the finding and the report."""
    rows = sorted(rows, key=lambda row: row.first_seen or 0.0)
    desktop = rows[0].server_ip
    repeater_id = next((row.repeater_id for row in rows if row.repeater_id), "")
    attached = [row for row in rows if not row.standby]
    out = [("Repeater ID", repeater_id + (f", easy to guess ({_guessable_id(repeater_id)})" if _guessable_id(repeater_id) else "")),
           ("Viewer", f"came in {plural(len(attached), 'connection')}: {attached[0].handshake}" if attached else
            "no viewer attached: the desktop waits for whoever " + (f"gives the repeater the ID {repeater_id}" if repeater_id else "listens there")),
           ("Calls", f"{len(rows):,}" + (", the first one before the capture" if any(row.mid_stream for row in rows) else ""))]
    probes = sum(row.keepalives for row in rows)
    interval = _median([row.keepalive_interval for row in rows if row.keepalive_interval])
    senders = sorted({row.keepalive_sender for row in rows if row.keepalive_sender})
    if probes:
        out.append(("Kept open", f"by {plural(probes, 'TCP keep-alive')} of {some(senders)}" + (f", one every {format_duration(interval)}" if interval else "")))
    closers = Counter(row.closed_by for row in rows if row.closed_by)
    lived = _median([row.closed_at - row.first_seen for row in rows if row.closed_at and row.first_seen and not row.mid_stream])
    # From the first FIN on: the other side may take its time to close.
    gaps = [later.first_seen - one.closed_at for one, later in zip(rows, rows[1:]) if later.first_seen and one.closed_at and not later.mid_stream]
    if closers:
        closer, count = closers.most_common(1)[0]
        text = f"by {closer}, {plural(count, 'time')}" + (f", after {format_duration(lived)}" if lived else "")
        out.append(("Closed", text + (f"; {desktop} re-dialled within {format_duration(max(gaps))} (auto-reconnect)" if gaps else "")))
    leak = max(row.hello_leak_bytes for row in rows)
    if leak:
        strings = sorted({text for row in rows for text in row.hello_strings})
        out.append(("Hello", f"carries {plural(leak, 'byte')} of the desktop's memory" + (f": {some(strings)}" if strings else "")))
    copies = sum(row.duplicate_frames for row in rows)
    if copies:
        out.append(("Copies", f"{plural(copies, 'frame')} captured twice, counted once"))
    return [(name, text) for name, text in out if text]


def _reversed(sessions: Sequence[_Session]) -> List[dict]:
    """Desktops that call out: how remote help works, and how malware gets past
    a firewall (hVNC)."""
    links: Dict[tuple, List[_Session]] = {}
    for session in sessions:
        if session.reverse:
            links.setdefault((session.server, session.client, session.client_port), []).append(session)
    out = []
    for (desktop, peer, port), group in links.items():
        rows = [session.row() for session in group]
        outside = is_outside(peer, desktop)
        repeater_id = next((row.repeater_id for row in rows if row.repeater_id), "")
        times = [session.first for session in group if session.first is not None]
        span = max((session.last or 0.0 for session in group), default=0.0) - min(times, default=0.0)
        text = f"the desktop called port {port} {plural(len(group), 'time')}" + (f" in {format_duration(span)}" if span else "") + (
            f" under ID {repeater_id}" if repeater_id else "") + ": " + (
            "no viewer attached" if all(row.standby for row in rows) else "a viewer attached")
        item = finding("high" if outside else "warning", f"Reverse VNC to a {'repeater' if repeater_id else 'viewer'}", group, text, "T1219",
                       [f"{name}: {fact}" for name, fact in link_facts(rows)]
                       + ([f"the viewers of the repeater call its port {_VIEWERS_PORT} as a rule"] if repeater_id else []))
        out.append({**item, "src": desktop, "dst": peer})
    return sorted(out, key=lambda item: item["ts"] or 0.0)


def _exposure(sessions: Sequence[_Session]) -> List[dict]:
    out = []
    called = [session for session in sessions if not session.reverse]

    def tell(severity: str, title: str, picked: Sequence[_Session], text: Callable[[List[_Session]], str], attack: str = "") -> None:
        groups: Dict[tuple, List[_Session]] = {}
        for session in picked:
            groups.setdefault((session.server, session.client if attack else ""), []).append(session)
        for group in groups.values():
            out.append(finding(severity, title, group, text(group), attack))

    outside = [session for session in called if is_public_ip(session.client) and not is_public_ip(session.server) and False in session.versions]
    inside = [session for session in outside if session.result]
    tell("high", "VNC session from the internet", inside, lambda group: f"{plural(len(group), 'session')} on port {group[0].server_port}"
         + (f' at "{group[0].name}"' if group[0].name else "") + f", {group[0].security}", "T1133")
    tell("warning", "VNC answers the internet", [session for session in outside if session.client not in {one.client for one in inside}],
         lambda group: f"{plural(len(group), 'connection')} to port {group[0].server_port}, nobody let in")
    unlocked = [session for session in sessions if session.open_to_all]
    tell("high", "VNC desktop without a password", unlocked, lambda group: "whoever reaches it has the screen, the keyboard and the mouse: "
         + plural(len(group), "session") + (f' at "{group[0].name}"' if group[0].name else ""))
    known = {session.server for session in unlocked}
    tell("warning", "VNC access without a password offered", [session for session in sessions if 1 in session.offered and session.server not in known],
         lambda group: "the viewer used another way, but anyone may take this one")
    readable = [session for session in sessions if (session.result or session.midway) and not session.sealed]
    tell("low", "Session without encryption", readable, lambda group: f"{plural(len(group), 'VNC session')}: whoever is on the way sees the screen"
         + (f" and the {plural(sum(one.keys for one in group), 'key')} that were typed" if any(one.keys for one in group) else ""))
    borrowed = {80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 25: "SMTP", 21: "FTP", 8080: "HTTP"}
    tell("warning", "VNC on an unusual port", [session for session in called if session.server_port in borrowed and is_outside(session.server, session.client)
                                               and not is_public_ip(session.client)],
         lambda group: f"port {group[0].server_port}, where {borrowed[group[0].server_port]} belongs; {plural(len(group), 'connection')}, "
         f"{size_of(sum(one.sent for one in group))} out, {size_of(sum(one.received for one in group))} in", "T1571")
    return out


def _add(summary: VncSummary, sessions: Sequence[_Session]) -> None:
    logons: Dict[tuple, VncLogon] = {}
    desktops: Dict[tuple, VncDesktop] = {}
    for session in sessions:
        row = session.row()
        summary.conversations.append(row)
        summary.vnc_packets += row.packets
        summary.duplicate_frames += row.duplicate_frames
        summary.keepalives += row.keepalives
        summary.client_counts[row.client_ip] += 1
        summary.server_counts[row.server_ip] += 1
        # Of a reverse connection the port that the viewer or the repeater
        # listens on, not the one that the desktop called from.
        summary.server_ports[row.client_port if row.reverse else row.server_port] += row.packets
        seen(summary, row.first_seen, row.last_seen)
        if session.login:
            summary.logins.append(session.login)
        if len(summary.inputs) < _MAX_LINES:
            summary.inputs += session.inputs
        if row.reverse:
            continue
        key = (row.client_ip, row.server_ip, row.server_port, row.security, row.logon or ("before the capture" if session.midway else "none"))
        logon = logons.setdefault(key, VncLogon(*key))
        logon.session_count += 1
        logon.keys_count += row.keys_typed
        logon.client_bytes += row.client_bytes
        logon.server_bytes += row.server_bytes
        if row.account:
            logon.accounts[row.account] += 1
        seen(logon, row.first_seen, row.last_seen)
    for row in summary.conversations:
        place = (row.server_ip, 0 if row.reverse else row.server_port)
        desktop = desktops.setdefault(place, VncDesktop(*place))
        desktop.session_count += 1
        desktop.offers.update(row.offered)
        for counter, value in ((desktop.names, row.desktop), (desktop.screens, row.screen), (desktop.versions, row.version)):
            if value:
                counter[value] += 1
    summary.logons = sorted(logons.values(), key=lambda row: (row.first_seen or 0.0, row.client, row.server))
    summary.desktops = sorted(desktops.values(), key=lambda row: (-row.session_count, row.address))
    summary.inputs.sort(key=lambda row: row.packet)
    if len(summary.inputs) >= _MAX_LINES:
        summary.errors.append(f"Only the first {_MAX_LINES:,} typed lines are kept (PCAPPER_MAX_VNC_TYPED_LINES).")


def _opens(data: bytes, sport: int, dport: int) -> bool:
    """RFB, a desktop's hello to a repeater, or a call to the port for these: a
    link that stood before the capture began may say nothing more."""
    return data.startswith(b"RFB ") or _HELLO.match(data) is not None or (dport if sport > dport else sport) == _LISTENING


@memoize_analysis
def analyze_vnc(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> VncSummary:
    reading = read_talks(path, _Session, _HOME, _opens, limit=_MAX_SESSIONS, limit_name="PCAPPER_MAX_VNC_SESSIONS", name="VNC",
                         packets=packets, meta=meta, show_status=show_status)
    summary = VncSummary(path, reading.total_packets, errors=reading.errors)
    sessions: List[_Session] = [talk for talk in reading.talks if talk.proven]
    # A link that a desktop held open before the capture began: known by the
    # call that came after it.
    links = {(session.client, session.client_port, session.server): session for session in sessions if session.reverse}
    rest = []
    for talk in reading.talks:
        if talk.proven:
            continue
        if talk.server_port == _LISTENING:
            talk.turn()
        later = links.get((talk.client, talk.client_port, talk.server))
        if later is not None and talk.dialler is None:
            talk.reverse, talk.sibling_id = True, later.repeater_id
            sessions.append(talk)
        else:
            rest.append(talk)
    sessions.sort(key=lambda session: session.packet)
    _add(summary, sessions)
    summary.others, strange = others_of([talk for talk in rest if talk.server_port == 5900], 5900, "VNC")
    tries = [Try(session.client, session.server, session.result, session.login.account or None if session.login else None, None, session.packet, session.first)
             for session in sessions if session.login or session.result is False]
    summary.detections = guessing_findings("VNC", tries) + _reversed(sessions) + _exposure(sessions) + strange
    return summary
