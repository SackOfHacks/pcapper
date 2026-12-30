"""What the packets of a capture carry, for the tools that read content whatever
protocol it belongs to (``--strings``, ``--secrets``, ``--ctf``, ``--search``,
``--ioc``): every direction of a TCP connection once and in the order it was
sent, any other packet's payload by itself. :class:`Payloads` reads the capture
and hands out what its reader makes of it: the bytes (:class:`Bytes`), or the
readable text a line at a time (:class:`TextLines`), whole also where a line
runs on into the next segment."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, NamedTuple, Optional

from . import dns_wire
from .icmp import icmp_message
from .lite import UNSUPPORTED, WLAN_LINKTYPES, LitePacket, frame_bytes, is_piece
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .services import ethertype_name, ip_protocol_name
from .tcp_order import SEQ, Directions, InOrder
from .tls_wire import spoken_by
from .transport import sender_serves
from .utils import plural, tcp_ack_of, time_of, transport_of
from .wlan import _frame_start

try:
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP
except Exception:  # pragma: no cover
    IP = IPv6 = ARP = None  # type: ignore[assignment,misc]

LEAST = 4  # characters of a line
LONGEST = 1 << 16  # a longer line is handed out in pieces
_LONGEST_NAME = 4096  # of UTF-16 text that runs on into the next segment
_ECHO = {(4, 0), (4, 8), (6, 128), (6, 129)}
QUOTING = {(4, 3), (4, 4), (4, 5), (4, 11), (4, 12), (6, 1), (6, 2), (6, 3), (6, 4), (6, 137)}  # a packet of the other side
_FRAGMENT = 0x1FFF
_MOST_ENDS = 200_000
_DNS_PORTS = frozenset({53, 5353, 5355})
_TEXT_RECORDS = frozenset({13, dns_wire.TXT, dns_wire.SPF, 257})  # HINFO, TXT, SPF, CAA
_NAME_RECORDS = frozenset({dns_wire.A, dns_wire.AAAA, dns_wire.NS, dns_wire.CNAME, dns_wire.PTR, dns_wire.MX, dns_wire.SRV})

_BREAK_RE = re.compile("[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]+")
_RUN_RE = re.compile(rb"[\t\x20-\x7e]{%d,}" % LEAST)
_HEAD_RE = re.compile(rb"[\t\x20-\x7e]*")
_WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % LEAST)
_PLAIN = bytes([9, 10, 13, *range(0x20, 0x7F)])
_SSH_RE = re.compile(rb"SSH-[\x20-\x7e]+\r?\n?")
_SOUND = frozenset({0, 3, 4, 8, 9, 15, 18, *range(96, 128)})  # RTP's payload types that are in use


class Part(NamedTuple):
    ends: tuple  # (source, its port, destination, its port, "TCP"); a port is 0 where the protocol has none
    data: bytes
    joins: bool  # it goes on where the part of the same ends before it stopped
    packet: int
    ts: Optional[float]


class Line(NamedTuple):
    text: str
    ends: tuple
    packet: int  # in which it begins
    ts: Optional[float]


class Direction(InOrder):
    """One direction of a connection, up to where its encryption begins: behind
    the start of TLS, and behind SSH's first line. ``sealed`` collects the
    connections that have it; with None everything is read."""

    def __init__(self, sealed: Optional[set[frozenset]] = None) -> None:
        super().__init__()
        self._sealed, self._begun, self._over = sealed, False, False

    def alone(self, data: bytes, origin: Any) -> list:
        """What a datagram holds, which has nothing before or behind it."""
        return self.read(data, origin) + self.flush()

    def take(self, data: bytes, origin: Any) -> list:
        if self._over:
            return []
        if self._sealed is not None:
            banner = _SSH_RE.match(data) if not self._begun else None
            self._begun = True
            if banner or data[1:2] == b"\x03" and spoken_by(data) == "TLS":
                self._over = True
                self._sealed.add(frozenset((self.key[:2], self.key[2:4])))
                return (self.read(banner.group(), origin) if banner else []) + self.flush()
        return self.read(data, origin)

    def read(self, data: bytes, origin: Any) -> list:
        raise NotImplementedError


class Bytes(Direction):
    """The bytes themselves, as :class:`Part`."""

    def __init__(self, sealed: Optional[set[frozenset]] = None) -> None:
        super().__init__(sealed)
        self._joined = False

    def read(self, data: bytes, origin: Any) -> list[Part]:
        part = Part(self.key, data, self._joined, *origin)
        self._joined = True
        return [part]

    def skip(self, missing: int, origin: Any) -> list[Part]:
        self._joined = False
        return []


def _whole(text: str, before: bytes) -> str:
    """A string of binary data without the bytes next to it that read as
    characters: what follows it, where the length in front of it (``before``
    ends with) says so, and the length itself ("(" for 40)."""
    size = before.rstrip(b"\0")[-1:]
    if size and LEAST <= size[0] < len(text) <= size[0] + 4:
        return text[: size[0]]
    size, rest = ord(text[0]), text[1:]
    if size < 0x20 or not -1 <= len(rest) - size <= 4 or text[0].isalpha() and size < len(rest) and rest[size] != "0":
        return text
    return rest[:size]


def _whole_wide(text: str) -> str:
    """The same for UTF-16, whose length counts bytes or characters."""
    size, rest = ord(text[0]), len(text) - 1
    return text[1:] if size in (rest, rest + 1, 2 * rest, 2 * rest + 2) else text


class TextLines(Direction):
    """The readable text of one direction as :class:`Line`: UTF-8 (else
    Latin-1) up to the next control character, runs of ASCII between binary
    data, and the UTF-16 in which Windows writes names. DNS cuts names into
    pieces: of its messages the texts are handed out, with ``names`` the whole
    names and the addresses, too."""

    names = False
    runs = _RUN_RE  # what counts between binary data: a picture has a short one every few bytes

    def __init__(self, sealed: Optional[set[frozenset]] = None) -> None:
        super().__init__(sealed)
        self._open: list[str] = []  # the line under way
        self._size = 0
        self._origin: Any = None  # of its first character
        self._rest = b""  # a character of which the segment held the first bytes only
        self._wide = b""
        self._wide_origin: Any = None
        self._dns: Optional[bool] = None  # over TCP

    def alone(self, data: bytes, origin: Any) -> list[Line]:
        if self.key[1] in _DNS_PORTS or self.key[3] in _DNS_PORTS:
            message = dns_wire.read(data)
            if message is not None and message.whole:
                return self._of_dns(message, data, origin)
        return super().alone(data, origin)

    def _of_dns(self, message: dns_wire.Message, data: bytes, origin: Any) -> list[Line]:
        said = [record.value for record in message.records if record.kind in _TEXT_RECORDS]
        if self.names:
            said += _names_asked(data, len(message.questions))
            said += [record.value for record in message.records if record.kind in _NAME_RECORDS]
        return [Line(text, self.key, *origin) for text in said if len(text) >= LEAST]

    def read(self, data: bytes, origin: Any) -> list[Line]:
        if self._dns is None:
            self._dns = 53 in (self.key[1], self.key[3]) and dns_wire.read(data[2:]) is not None and int.from_bytes(data[:2], "big") > 11
        if self._dns:
            message = dns_wire.read(data[2:])
            return self._of_dns(message, data[2:], origin) if message is not None and message.whole else []
        out: list[Line] = []
        if b"\x00" in data or self._wide:
            self._read_wide(data, origin, out)
        data, self._rest = self._rest + data, b""
        text = self._decoded(data)
        if text is not None:
            first, *others = _BREAK_RE.split(text)
            self._more(first, origin, out)
            for index, line in enumerate(others, 1):
                self._ended(out)
                if index < len(others):
                    if len(line) >= LEAST:
                        out.append(Line(line, self.key, *origin))
                else:
                    self._more(line, origin, out)
            return out
        head = _HEAD_RE.match(data).end()  # type: ignore[union-attr]
        self._more(data[:head].decode("ascii"), origin, out)
        self._ended(out)
        end = head
        for run in self.runs.finditer(data, head):
            end = run.end()
            if end < len(data):
                out.append(Line(_whole(run.group().decode("ascii"), data[max(0, run.start() - 4) : run.start()]), self.key, *origin))
            else:
                self._more(run.group().decode("ascii"), origin, out)
        if end < len(data):  # a line that begins with the segment's last bytes
            tail = data[-(LEAST - 1) :]
            while tail and not _HEAD_RE.fullmatch(tail):
                tail = tail[1:]
            self._more(tail.decode("ascii"), origin, out)
        return out

    def skip(self, missing: int, origin: Any) -> list[Line]:
        return self.flush()

    def flush(self) -> list[Line]:
        out: list[Line] = []
        self._ended(out)
        wide = _WIDE_RE.match(self._wide)
        if wide:
            out.append(Line(_whole_wide(wide.group()[::2].decode("ascii")), self.key, *self._wide_origin))
        self._rest = self._wide = b""
        return out

    def _decoded(self, data: bytes) -> Optional[str]:
        """The segment as text, None when it holds binary data."""
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            if exc.reason == "unexpected end of data" and exc.start > 0:
                self._rest = data[exc.start :]
                return data[: exc.start].decode("utf-8")
        others = data.translate(None, _PLAIN)
        if len(others) * 8 <= len(data) and min(others) >= 0xA0:
            return data.decode("latin-1")
        return None

    def _more(self, text: str, origin: Any, out: list[Line]) -> None:
        if not text:
            return
        if not self._open:
            self._origin = origin
        self._open.append(text)
        self._size += len(text)
        if self._size >= LONGEST:
            self._ended(out)

    def _ended(self, out: list[Line]) -> None:
        if self._size >= LEAST:
            out.append(Line("".join(self._open), self.key, *self._origin))
        self._open.clear()
        self._size = 0

    def _read_wide(self, data: bytes, origin: Any, out: list[Line]) -> None:
        before = len(self._wide)
        data = self._wide + data
        end = len(data)
        if end and data[-1] and _HEAD_RE.fullmatch(data[-1:]):
            end -= 1
        while end >= 2 and not data[end - 1] and 0x20 <= data[end - 2] <= 0x7E and len(data) - end < _LONGEST_NAME:
            end -= 2
        for run in _WIDE_RE.finditer(data, 0, end):
            out.append(Line(_whole_wide(run.group()[::2].decode("ascii")), self.key, *(self._wide_origin if run.start() < before else origin)))
        if end >= before:
            self._wide_origin = origin
        self._wide = data[end:]


def _names_asked(data: bytes, count: int) -> list[str]:
    """The names in the questions of a DNS message, in the letters they were
    sent in: one that carries data tells them apart."""
    names, at = [], 12
    for _question in range(count):
        labels = []
        while at < len(data) and 0 < data[at] < 64:
            labels.append(data[at + 1 : at + 1 + data[at]].decode("latin-1"))
            at += 1 + data[at]
        at += 5 if data[at : at + 1] == b"\0" else 6  # the end or a pointer, then type and class
        names.append(".".join(labels))
    return names


def _without_ports(pkt: object) -> Optional[tuple[str, str, str, bytes]]:
    """(source, destination, protocol, payload) of a packet that is neither TCP
    nor UDP; None for ARP and for an error that quotes another packet."""
    if type(pkt) is LitePacket:
        l3 = pkt.headers()[1]
        if l3 is not UNSUPPORTED and l3 is not None and l3[0] == 1:
            return None
    message = icmp_message(pkt)
    if message is not None:
        kind = (message.version, message.type)
        if kind in QUOTING:
            return None
        return message.src, message.dst, "ICMP" if message.version == 4 else "ICMPv6", message.body[4:] if kind in _ECHO else message.body
    if is_piece(pkt):
        return None  # another packet has all of the datagram
    data, linktype = frame_bytes(pkt, whole=True)
    if type(pkt) is LitePacket:
        ether, l3, _l4 = pkt.headers()
        if l3 is None and ether not in (None, UNSUPPORTED) and ether[0] is not UNSUPPORTED:
            return data[6:12].hex(":"), data[:6].hex(":"), ethertype_name(ether[0]), data[ether[1] if ether[1] > 0 else 14 :]
        if l3 is None and ether is None and linktype in WLAN_LINKTYPES:
            return "", "", "Wi-Fi", data
        pkt = pkt.materialize()
    ip, layer = None, pkt
    while layer:
        if type(layer) in (IP, IPv6):
            ip = layer
        elif type(layer) is ARP:
            return None
        layer = getattr(layer, "payload", None)
    if ip is not None:
        number = int((ip.proto if type(ip) is IP else ip.nh) or 0)
        name = ip_protocol_name(number) + (" fragment" if type(ip) is IP and int(ip.frag or 0) & _FRAGMENT else "")
        inside = ip.payload
        return str(ip.src), str(ip.dst), name, bytes(getattr(inside, "original", b"") or bytes(inside))
    if linktype == 1 and len(data) > 14:
        return data[6:12].hex(":"), data[:6].hex(":"), ethertype_name(int.from_bytes(data[12:14], "big")), data[14:]
    return "", "", "Wi-Fi" if linktype in WLAN_LINKTYPES else f"link type {linktype}", data


def _sealed_radio(pkt: object) -> Optional[bool]:
    """Whether it is an encrypted Wi-Fi frame; None for one that was received
    with errors."""
    data, linktype = frame_bytes(pkt)
    if linktype not in WLAN_LINKTYPES:
        return False
    at = _frame_start(data, linktype).at
    return None if at < 0 else at + 2 <= len(data) and bool(data[at + 1] & 0x40)


def sealed_text(sealed: Mapping[str, int]) -> str:
    """"12 encrypted connections and 300 encrypted Wi-Fi frames"."""
    return " and ".join(plural(count, name) for name, count in sealed.items())


class Payloads:
    """What ``reader`` makes of a capture's payloads, in one read of it; the
    counts stand in the fields once it was iterated. What is encrypted (TLS,
    SSH) and the sound and pictures of RTP are passed over, unless
    ``everything`` is wanted."""

    def __init__(self, path: Path, reader: Callable[[Optional[set[frozenset]]], Direction], *, packets: list[object] | None = None,
                 meta: PcapMeta | None = None, show_status: bool = True, everything: bool = False) -> None:
        self.packets = 0
        self.payloads = 0  # packets that carried something
        self.sizes: Counter[tuple] = Counter()  # bytes, by ends
        self.first_seen: Optional[float] = None
        self.last_seen: Optional[float] = None
        self.sealed: set[frozenset] = set()  # the encrypted connections, by their two ends
        self.sealed_frames = 0  # of Wi-Fi
        self.errors: list[str] = []
        self.also: Optional[Callable[[object, int], object]] = None  # is handed every packet, too, with its number
        self._packets = lambda: iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True)
        self._everything = everything
        self._media: dict[tuple, int] = {}  # ends: the number of the last packet
        self._servers: set[tuple[str, int]] = set()  # that a SYN was sent to
        self._reader = lambda: reader(None if everything else self.sealed)
        self._streams = Directions(self._reader)

    def __iter__(self) -> Iterator[Any]:
        failed, reason = 0, ""
        for pkt in self._packets():
            self.packets += 1
            number = frame_number(pkt, self.packets)
            if self.also is not None:
                self.also(pkt, number)
            try:
                found = self._feed(pkt, number)
            except Exception as exc:  # noqa: BLE001 -- one malformed packet must not end the read
                failed, reason = failed + 1, reason or f"{type(exc).__name__}: {exc}"
                continue
            if found:
                yield from found
        yield from self._streams.finish()
        if failed:
            self.errors.append(f"{plural(failed, 'packet')} not read (first: {reason}).")

    def _feed(self, pkt: object, number: int) -> list:
        ts = time_of(pkt)
        if ts is not None:
            if self.first_seen is None or ts < self.first_seen:
                self.first_seen = ts
            if self.last_seen is None or ts > self.last_seen:
                self.last_seen = ts
        found = transport_of(pkt)
        if found is None:
            sealed = not self._everything and _sealed_radio(pkt)
            if sealed is not False:
                self.sealed_frames += bool(sealed)
                return []
            other = _without_ports(pkt)
            return self._alone((other[0], 0, other[1], 0, other[2]), other[3], (number, ts)) if other else []
        is_tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        if not is_tcp:
            ends = (src, sport, dst, dport, "UDP")
            return self._alone(ends, payload, (number, ts)) if self._everything or not self._is_media(ends, payload) else []
        key = (src, sport, dst, dport, "TCP")
        if payload:
            self._count(key, payload)
        out: list = []
        syn = flags >> 1 & 1
        if syn:
            if len(self._servers) < _MOST_ENDS:
                self._servers.add((src, sport) if flags & 0x10 else (dst, dport))
            if self._streams.opens(key, seq):
                out += self._streams.restart(key)
            self._streams.begins(key, (seq + 1) % SEQ)
        elif self._streams.waiting and flags & 0x10:
            out += self._streams.acknowledged((dst, dport, src, sport, "TCP"), tcp_ack_of(pkt) or 0)
        if payload or lost:
            # Made-up segments are all numbered 0: they come in their own order.
            out += self._streams.feed(key, (seq + syn) % SEQ if seq else self._streams.due(key), payload, lost, (number, ts))
        return out

    @property
    def passed_over(self) -> Counter[str]:
        """What is encrypted and wasn't read."""
        return Counter({name: count for name, count in (("encrypted connection", len(self.sealed)), ("encrypted Wi-Fi frame", self.sealed_frames))
                        if count})

    def from_server(self, ends: tuple) -> Optional[bool]:
        """Whether the server sent it: by who opened the connection, else by the
        ports; None when they don't tell."""
        ours, theirs = ends[:2] in self._servers, ends[2:4] in self._servers
        return ours if ours != theirs else sender_serves(ends[1], ends[3])

    def _is_media(self, ends: tuple, payload: bytes) -> bool:
        """A packet of RTP (RFC 3550) that follows another one."""
        if len(payload) < 13 or payload[0] >> 6 != 2 or payload[1] & 0x7F not in _SOUND or ends[1] < 1024 or ends[3] < 1024:
            return False
        number = payload[2] << 8 | payload[3]
        before = self._media.get(ends)
        if before is not None or len(self._media) < _MOST_ENDS:
            self._media[ends] = number
        return before is not None and 0 < (number - before) % 65536 < 64

    def _count(self, ends: tuple, payload: bytes) -> None:
        self.payloads += 1
        if ends in self.sizes or len(self.sizes) < _MOST_ENDS:
            self.sizes[ends] += len(payload)

    def _alone(self, ends: tuple, payload: bytes, origin: tuple) -> list:
        if not payload:
            return []
        self._count(ends, payload)
        reader = self._reader()
        reader.key = ends
        return reader.alone(payload, origin)


def service_flow(ends: tuple, from_server: Optional[bool]) -> str:
    """``10.0.0.5 -> 10.0.0.9:4444``: who sent it to whom, with the port of the
    server; with both ports where it isn't known which end that is."""
    src, sport, dst, dport, _protocol = ends
    if not sport and not dport:
        return f"{src} -> {dst}"
    ends_of = [f"[{host}]:{port}" if ":" in host else f"{host}:{port}" for host, port in ((src, sport), (dst, dport))]
    return f"{src if from_server is False else ends_of[0]} -> {dst if from_server else ends_of[1]}"
