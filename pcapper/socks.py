"""SOCKS: who has a proxy open connections for him, to where, and whether the
proxy is one that dialled out itself, as a hacked computer does that hands its
network on.

A connection is known by its handshake (SOCKS4, 4a and 5, RFC 1928 and 1929) on
any port, never by the port alone: what the client asks must be answered by the
other side in the form that the version has.

EarthWorm hands a network on through a connection of its own, over which its
server asks for a new one for each user (NCSC, "Pygmy Goat", 2024): messages of
six bytes, 1, what it is, and the number of the user's connection. In what
follows it is a proxy that dialled out."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import SEQ, Directions, InOrder
from .tls_wire import client_hello
from .utils import (
    LATERAL_PORTS,
    env_int,
    ip_object,
    is_outside,
    is_private_ip,
    is_public_ip,
    memoize_analysis,
    plural,
    some,
    tcp_ack_of,
    time_of,
    transport_of,
)

_MOST_CONNECTIONS = env_int("PCAPPER_MAX_SOCKS_CONNECTIONS", 50_000, minimum=1)
_MOST_ANSWERS = 500_000  # connections whose answered SYN is remembered
_KEPT = 2048  # bytes of each direction
_PORTS = frozenset({1080, 1081, 9050, 9150})  # where a proxy waits, as a rule: there a greeting that is answered will do
_COMMANDS = {1: "connect", 2: "wait for a connection", 3: "relay UDP"}
_METHODS = {0: "none", 1: "Kerberos", 2: "password"}
NO_ANSWER = "no answer captured"
_REPLIES_5 = {0: "granted", 1: "failed", 2: "refused (not allowed)", 3: "failed (network unreachable)", 4: "failed (host unreachable)",
              5: "failed (target refused)", 6: "failed (time to live expired)", 7: "refused (command not supported)",
              8: "refused (address type not supported)"}
_REPLIES_4 = {90: "granted", 91: "failed", 92: "refused (no identd)", 93: "refused (wrong user)"}
_REQUEST_LINE_RE = re.compile(rb"[A-Z]{3,8} \S{1,4000} HTTP/1\.")
_HOST_RE = re.compile(rb"\r\nHost: ?([\w.:\[\]-]{1,255})", re.IGNORECASE)
_SEARCHED, _SEARCHED_IN_VAIN = 20, 10  # targets of a scan


@dataclass
class SocksConnection:
    """One connection to a proxy, and the one that it was asked for."""

    client: str
    client_port: int
    server: str
    port: int
    version: str
    method: str = ""  # of the logon
    account: str = ""
    logon: str = ""  # accepted, refused, NO_ANSWER; empty: there was none
    command: str = ""
    target: str = ""  # an address or a name
    target_port: int = 0
    outcome: str = ""
    carries: str = ""  # by what went through
    dialled_out: bool = False  # the proxy opened the connection, not its client
    client_bytes: int = 0
    server_bytes: int = 0
    packet: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SocksLogon:
    """A user name with its password (RFC 1929), for --creds."""

    client: str
    server: str
    port: int
    account: str
    secret: str = field(repr=False, metadata={"export": False})
    outcome: str = NO_ANSWER
    packet: int = 0
    ts: Optional[float] = None


@dataclass
class SocksSummary:
    path: Path
    connections: list[SocksConnection] = field(default_factory=list)
    logons: list[SocksLogon] = field(default_factory=list)
    worms: list[EarthWorm] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class EarthWorm:
    """The agent of EarthWorm in a network, and the server that it serves."""

    agent: str
    server: str
    port: int
    registered: int = 0  # connections over which it takes orders
    asked_for: int = 0  # users' connections that the server ordered
    tunnels: int = 0  # that were made
    packet: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


WORM = "Reverse SOCKS proxy of EarthWorm"
_REGISTERS, _WELCOME, _ORDERS, _OPENS, _OPENED = range(1, 6)
_WORM_BEGINS = (b"\1\1", b"\1\4")  # what the agent says first on a connection
_MOST_WORM_MESSAGES = 100  # in one segment


def _worm_messages(payload: bytes) -> list[tuple[int, bytes]]:
    """EarthWorm's messages at the start of a payload: what each is, and the
    number of the connection."""
    found: list[tuple[int, bytes]] = []
    for at in range(0, min(len(payload) - 5, 6 * _MOST_WORM_MESSAGES), 6):
        kind, number = payload[at + 1], payload[at + 2 : at + 6]
        if payload[at] != 1 or not _REGISTERS <= kind <= _OPENED or kind <= _WELCOME and any(number):
            break
        found.append((kind, number))
    return found


class _Head(InOrder):
    """What a direction began with, as far as the capture has it whole."""

    def __init__(self) -> None:
        super().__init__()
        self.data = bytearray()
        self.parts: list[tuple[int, Any]] = []  # where each segment begins, and its packet and time
        self.cut = False

    def take(self, data: bytes, origin: Any) -> list:
        if not self.cut and len(self.data) < _KEPT:
            self.parts.append((len(self.data), origin))
            self.data += data[: _KEPT - len(self.data)]
        return []

    def skip(self, missing: int, origin: Any) -> list:
        self.cut = True
        return []

    def flush(self) -> list:
        done = [(bytes(self.data), self.parts)]
        self.data, self.parts, self.cut = bytearray(), [], False
        return done


class _Talk:
    """A connection that begins like one to a proxy."""

    def __init__(self, row: SocksConnection, asked: bytes) -> None:
        self.row, self.greeting = row, asked
        self.heads: dict[bool, tuple[bytes, list]] = {True: (b"", []), False: (b"", [])}  # of the client and of the proxy
        self.answered = False


def _asks(payload: bytes) -> bool:
    """Whether a payload begins as a client of a proxy does."""
    if len(payload) < 3:
        return False
    if payload[0] == 5:
        ways = payload[1]
        return 0 < ways <= len(payload) - 2 and (len(payload) == 2 + ways or payload[2 + ways] in (1, 5))
    return payload[0] == 4 and payload[1] in (1, 2) and len(payload) >= 9 and b"\0" in payload[8:]


def _answers(asked: bytes, payload: bytes) -> bool:
    """Whether the first answer is that of a proxy."""
    if asked[0] == 5:
        return payload[:1] == b"\5" and len(payload) == 2 and (payload[1] == 0xFF or payload[1] in asked[2 : 2 + asked[1]])
    return payload[:1] == b"\0" and len(payload) >= 8 and payload[1] in _REPLIES_4


def _address(data: bytes, at: int) -> Optional[tuple[str, int, int]]:
    """(address or name, port, place behind them) of a message of SOCKS5."""
    kind = data[at : at + 1]
    size = {b"\1": 4, b"\4": 16}.get(kind, 0) or (data[at + 1] if kind == b"\3" and len(data) > at + 1 else 0)
    start = at + (2 if kind == b"\3" else 1)
    end = start + size
    if not size or len(data) < end + 2:
        return None
    raw = data[start:end]
    if kind == b"\3" and not all(33 <= octet < 127 for octet in raw):
        return None
    return raw.decode("ascii") if kind == b"\3" else str(ip_address(bytes(raw))), int.from_bytes(data[end : end + 2], "big"), end + 2


def _carried(asked: bytes, answered: bytes) -> str:
    """What went through, by how both sides began."""
    if asked[:2] == b"\x16\x03" and asked[5:6] == b"\1":
        hello = client_hello(asked[9:])
        return f"TLS ({hello.name})" if hello and hello.name else "TLS"
    if _REQUEST_LINE_RE.match(asked):
        host = _HOST_RE.search(asked)
        return f"HTTP ({host[1].decode('ascii')})" if host else "HTTP"
    if asked[:4] == b"SSH-" or answered[:4] == b"SSH-":
        return "SSH"
    if asked[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "SMB"
    if asked[:2] == b"\3\0" and asked[5:6] == b"\xe0":
        return "RDP"
    if answered[:3] == b"220":
        return "SMTP" if asked[:4].upper() in (b"EHLO", b"HELO") else "FTP or SMTP"
    return ""


def _read(row: SocksConnection, asked: bytes, answered: bytes, parts: list[tuple[int, Any]]) -> tuple[bool, Optional[SocksLogon]]:
    """Fill in a connection from what both sides began with; whether that
    proves a proxy, and the logon. ``parts`` tells the packets of ``asked``."""
    if asked[0] == 4:
        names = asked[8:].split(b"\0")
        row.command, row.target_port = _COMMANDS[asked[1]], int.from_bytes(asked[2:4], "big")
        row.target, row.account = str(ip_address(asked[4:8])), names[0].decode("latin-1")
        behind = 9 + len(names[0])
        if asked[4:7] == b"\0\0\0" and asked[7] and len(names) > 2:  # the proxy looks the name up
            row.version, row.target = "SOCKS4a", names[1].decode("latin-1")
            behind += 1 + len(names[1])
        row.outcome = _REPLIES_4.get(answered[1], "") if answered else NO_ANSWER
        row.carries = _carried(asked[behind:], answered[8:])
        return bool(answered), None
    at = 2 + asked[1]
    if not answered:
        return False, None
    method, back, logon = answered[1], 2, None
    if method == 0xFF:
        row.outcome = "refused (no common logon)"
        return True, None
    row.method = _METHODS.get(method, f"method {method}")
    if method == 2:
        end = asked[at + 1] if len(asked) > at + 1 else 0
        size = asked[at + 2 + end] if len(asked) > at + 2 + end else -1
        if asked[at : at + 1] != b"\1" or size < 0 or len(asked) < at + 3 + end + size:
            return row.port in _PORTS and len(asked) == at, None
        row.account = asked[at + 2 : at + 2 + end].decode("latin-1")
        secret = asked[at + 3 + end : at + 3 + end + size].decode("latin-1")
        row.logon = NO_ANSWER if len(answered) < 4 else "accepted" if answered[3] == 0 else "refused"
        packet, ts = next(origin for begin, origin in reversed(parts) if begin <= at)
        logon = SocksLogon(row.client, row.server, row.port, row.account, secret, row.logon, packet, ts)
        at, back = at + 3 + end + size, 4
        if row.logon == "refused":
            row.outcome = "logon refused"
            return True, logon
    elif method:  # Kerberos seals what follows
        return method == 1 or row.port in _PORTS, None
    rest = asked[at:]
    if not rest:
        row.outcome = "nothing asked for"
        return logon is not None or row.port in _PORTS, logon
    found = _address(asked, at + 3) if rest[:1] == b"\5" and rest[1:2] and rest[1] in _COMMANDS and rest[2:3] == b"\0" else None
    if found is None:
        return logon is not None, logon
    row.command, (row.target, row.target_port, at) = _COMMANDS[rest[1]], found
    reply = answered[back:]
    row.outcome = _REPLIES_5.get(reply[1], f"failed (code {reply[1]})") if len(reply) > 1 and reply[0] == 5 else NO_ANSWER
    if row.outcome == "granted" and (bound := _address(answered, back + 3)):
        row.carries = _carried(asked[at:], answered[bound[2]:])
    return True, logon


class _Reader:
    def __init__(self) -> None:
        self.talks: dict[tuple, tuple[_Talk, bool]] = {}  # direction -> its connection, whether it is the client's
        self.connections: list[SocksConnection] = []
        self.logons: list[SocksLogon] = []
        self.ports: set[tuple[int, int]] = set()  # of the connections being read
        self.left_out = 0
        self.worms: dict[tuple[str, str, int], EarthWorm] = {}
        self._said: dict[tuple, tuple[int, bytes, int, Optional[float]]] = {}  # direction -> what EarthWorm's agent said there
        self._accepted: set[tuple] = set()  # directions that answered a SYN
        self._streams = Directions(_Head, most=2 * _MOST_CONNECTIONS)

    def _worm(self, key: tuple, back: tuple, payload: bytes, packet: int, ts: Optional[float]) -> int:
        """Follow EarthWorm; how many bytes of ``payload`` are its own."""
        messages = _worm_messages(payload)
        if not messages:
            return 0
        kind, number = messages[0]
        if kind in (_REGISTERS, _OPENS) and len(payload) == 6:
            if len(self._said) < _MOST_CONNECTIONS:
                self._said[key] = (kind, number, packet, ts)
                self.ports |= {(key[1], key[3]), (key[3], key[1])}
            return 6
        asked = self._said.get(back)
        if asked is None or (asked[0], kind) not in ((_REGISTERS, _WELCOME), (_REGISTERS, _ORDERS), (_OPENS, _OPENED)):
            return 0
        if kind == _OPENED and number != asked[1]:  # the answer names the connection that it is for
            return 0
        worm = self.worms.setdefault((back[0], key[0], key[1]), EarthWorm(back[0], key[0], key[1], packet=asked[2], first_seen=asked[3]))
        worm.registered += kind == _WELCOME
        worm.asked_for += sum(one == _ORDERS for one, _number in messages)
        worm.tunnels += kind == _OPENED
        worm.last_seen = ts if worm.last_seen is None or ts is None else max(worm.last_seen, ts)
        return 6 * len(messages)

    def feed(self, found: tuple, ack: int, packet: int, ts: Optional[float]) -> None:
        _tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        key, back = (src, sport, dst, dport), (dst, dport, src, sport)
        if flags & 0x12 == 0x12 and len(self._accepted) < _MOST_ANSWERS:
            self._accepted.add(key)
        if flags & 0x02 and key in self.talks and self._streams.opens(key, seq):
            self._end(key)
        if ack and back in self._streams.waiting:
            self._streams.acknowledged(back, ack)
        if not payload and not lost:
            return
        if key not in self.talks and payload[:1] == b"\1" and (own := self._worm(key, back, payload, packet, ts)):
            payload, seq = payload[own:], seq + own
            if not payload:
                return
        if key not in self.talks:
            if not _asks(payload):
                return
            if len(self.connections) + len(self.talks) // 2 >= _MOST_CONNECTIONS:
                self.left_out += 1
                return
            talk = _Talk(SocksConnection(src, sport, dst, dport, f"SOCKS{payload[0]}", dialled_out=key in self._accepted, packet=packet), payload)
            self.talks[key], self.talks[back] = (talk, True), (talk, False)
            self.ports |= {(sport, dport), (dport, sport)}
        talk, by_client = self.talks[key]
        if not by_client and not talk.answered:
            talk.answered = True
            if not _answers(talk.greeting, payload):  # something else that began with the same bytes
                for end in (key, back):
                    self._streams.restart(end)
                    del self.talks[end]
                return
        row = talk.row
        if by_client:
            row.client_bytes += len(payload) + lost
        else:
            row.server_bytes += len(payload) + lost
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
        self._streams.feed(key, (seq + (flags >> 1 & 1)) % SEQ, payload, lost, (packet, ts))

    def _end(self, key: tuple) -> None:
        talk, by_client = self.talks.pop(key)
        back = (*key[2:], *key[:2])
        self.talks.pop(back, None)
        for side, of_client in ((key, by_client), (back, not by_client)):
            for head in self._streams.restart(side):
                talk.heads[of_client] = head
        (asked, parts), (answered, _parts) = talk.heads[True], talk.heads[False]
        if len(asked) < 3:
            return
        try:
            proven, logon = _read(talk.row, asked, answered, parts)
        except (IndexError, ValueError):
            return
        if proven:
            self.connections.append(talk.row)
            self.logons += [logon] if logon else []

    def finish(self) -> None:
        while self.talks:
            self._end(next(iter(self.talks)))
        self.connections.sort(key=lambda row: row.packet)
        self.logons.sort(key=lambda row: row.packet)


# --- what speaks against somebody ----------------------------------------------------


def _is_inside(target: str) -> bool:
    if is_private_ip(target):
        return True
    return ":" not in target and not is_public_ip(target) and ("." not in target or target.lower().endswith((".local", ".lan", ".internal", ".corp")))


def _targets(rows: list[SocksConnection]) -> str:
    return some(dict.fromkeys(f"{row.target}:{row.target_port}" for row in rows if row.target), 3) or "no target captured"


def _worm_findings(worms: list[EarthWorm], connections: list[SocksConnection]) -> Iterator[dict[str, object]]:
    served: dict[tuple[str, str, int], list[SocksConnection]] = {}
    for row in connections:
        if row.dialled_out:
            served.setdefault((row.server, row.client, row.client_port), []).append(row)
    for worm in worms:
        through = served.get((worm.agent, worm.server, worm.port), [])
        granted = [row for row in through if row.outcome == "granted"]
        done = f"{plural(len(through), 'connection')} for its users: {_targets(granted or through)}" if through else (
            f"{plural(worm.tunnels, 'connection')} for its users" if worm.tunnels else "no user came while the capture ran")
        yield {
            "severity": "critical" if through or worm.tunnels else "high", "summary": WORM, "attack": "T1090", "src": worm.agent, "dst": worm.server,
            "ts": worm.first_seen, "packet": worm.packet,
            "details": f"called {worm.server}:{worm.port} and hands the network on as its SOCKS proxy; {done}",
            "evidence": [f"packet {worm.packet:,}: EarthWorm's own greeting, answered by the server"]
                        + [f"packet {row.packet:,}: {row.target or '-'}:{row.target_port}, {row.outcome}" + (f", {row.carries}" if row.carries else "")
                           for row in through[:200]]}


def _findings(connections: list[SocksConnection]) -> Iterator[dict[str, object]]:
    pairs: dict[tuple[str, str, bool], list[SocksConnection]] = {}
    for row in connections:
        pairs.setdefault((row.client, row.server, row.dialled_out), []).append(row)
    for (client, server, dialled_out), rows in pairs.items():
        first, granted = rows[0], [row for row in rows if row.outcome == "granted"]
        ends = {"src": client, "dst": server, "ts": first.first_seen, "packet": first.packet,
                "evidence": [f"packet {row.packet:,}: {row.target or '-'}:{row.target_port}, {row.outcome}"
                             + (f", {row.carries}" if row.carries else "")
                             for row in rows[:200]]}
        accounts = [row.account for row in rows if row.account]
        by = f", as {some(dict.fromkeys(accounts), 2)}" if accounts else ""
        opened = f"{plural(len(granted) or len(rows), 'connection')}{by}: {_targets(granted or rows)}"
        if dialled_out:
            yield {
                "severity": "high", "summary": "Reverse SOCKS proxy", "attack": "T1090", **ends, "src": server, "dst": client,
                "details": f"called {client}:{first.client_port} and serves as its proxy; {opened}"}
            continue
        # Addresses, or many ports of one host: a browser asks for names.
        searched = {(row.target, row.target_port) for row in rows if ip_object(row.target) is not None}
        ports = Counter(target for target, _port in {(row.target, row.target_port) for row in rows if row.target})
        if (len(searched) >= _SEARCHED or max(ports.values(), default=0) >= _SEARCHED) and len(rows) - len(granted) >= _SEARCHED_IN_VAIN:
            yield {
                "severity": "high", "summary": "Scan through a SOCKS proxy", "attack": "T1046", **ends,
                "details": f"{plural(sum(ports.values()), 'target')}, {len(rows) - len(granted):,} of {plural(len(rows), 'connection')} "
                f"not granted: {_targets(rows)}"}
        if is_outside(client, server):
            by_logon = any(row.logon == "accepted" for row in rows)
            yield {
                "severity": "low" if not granted else "warning" if by_logon else "high", **ends, **({"attack": "T1090"} if granted else {}),
                "summary": "SOCKS proxy used from the internet, refused" if not granted else "SOCKS proxy used from the internet" if by_logon
                else "Open SOCKS proxy used from the internet",
                "details": opened if granted else f"{plural(len(rows), 'connection')}{by}, {rows[-1].outcome or NO_ANSWER}"}
        elif is_outside(server, client):
            yield {
                "severity": "warning" if granted else "low", **({"attack": "T1090.002"} if granted else {}), **ends,
                "summary": "SOCKS proxy on the internet used" + ("" if granted else ", refused"),
                "details": opened if granted else f"{opened}; {rows[-1].outcome or NO_ANSWER}"}
        reached = [row for row in rows if row.target_port in LATERAL_PORTS and row.target != client and _is_inside(row.target)]
        if reached:
            let_in = [row for row in reached if row.outcome == "granted"]
            services = Counter(f"{LATERAL_PORTS[row.target_port]} on {row.target}" for row in let_in or reached)
            yield {
                "severity": "warning" if let_in else "low", **({"attack": "T1090.001"} if let_in else {}), **ends, "packet": reached[0].packet,
                "ts": reached[0].first_seen, "summary": "Admin service reached through a SOCKS proxy" + ("" if let_in else ", refused"),
                "details": some(services, 3) + ("" if let_in else f"; {reached[-1].outcome or NO_ANSWER}")}


# --- the analysis ---------------------------------------------------------------------


@memoize_analysis
def analyze_socks(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> SocksSummary:
    summary, read = SocksSummary(path), _Reader()
    ports = read.ports
    try:
        for position, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), 1):
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                # Besides the connections that are read, an answered SYN and what begins like a greeting matter.
                if l4 is None or l4 is not UNSUPPORTED and (not l4[0] or (l4[1], l4[2]) not in ports and l4[4] & 0x12 != 0x12
                                                            and pkt.original[l4[7] : l4[7] + 1] not in (b"\4", b"\5")
                                                            and pkt.original[l4[7] : l4[7] + 2] not in _WORM_BEGINS):
                    continue
            found = transport_of(pkt)
            if found is not None and found[0]:
                read.feed(found, tcp_ack_of(pkt) or 0, frame_number(pkt, position), time_of(pkt))
    except Exception as exc:  # noqa: BLE001 - what was read so far is still reported
        summary.errors.append(f"The capture could not be read to its end: {type(exc).__name__}: {exc}")
    read.finish()
    if read.left_out:
        summary.errors.append(f"More than {_MOST_CONNECTIONS:,} SOCKS connections: the later ones are not read (PCAPPER_MAX_SOCKS_CONNECTIONS).")
    summary.connections, summary.logons = read.connections, read.logons
    summary.first_seen = min((row.first_seen for row in read.connections if row.first_seen is not None), default=None)
    summary.last_seen = max((row.last_seen for row in read.connections if row.last_seen is not None), default=None)
    summary.worms = list(read.worms.values())
    told = {(worm.agent, worm.server) for worm in summary.worms}
    dialled = {(worm.agent, worm.server, worm.port) for worm in summary.worms}
    for row in read.connections:  # EarthWorm's own words show who called whom, where the capture lacks the handshake
        row.dialled_out = row.dialled_out or (row.server, row.client, row.client_port) in dialled
    summary.detections = [*_worm_findings(summary.worms, read.connections), *_findings(
        [row for row in read.connections if not row.dialled_out or (row.server, row.client) not in told])]
    return summary
