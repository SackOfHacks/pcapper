"""What every connection carried: how much each way, how it began and which host
it asked for; datagrams between two sockets count as one. --exfil weighs it,
--obfuscation looks at the beginnings."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import implants, meterpreter
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .port_heuristics import fit_of
from .services import is_service_port, port_name
from .tcp_order import SEQ
from .tls_wire import spoken_by
from .transport import sender_serves
from .utils import env_int, is_unicast_host_ip, memoize_analysis, plural, time_of, transport_of

MAX_CONNECTIONS = env_int("PCAPPER_MAX_DATA_FLOWS", 200_000, minimum=100)
_MOST_BEGUN = 65_536  # connections remembered of which only the beginning was seen
_GAP = 64 << 20  # a hole in the numbers wider than this is no lost data
_OPENING = 64  # bytes kept of what each side says first
_WHOLE, _MOST_HEAD = 536, 2048  # a segment that nobody cut has so many bytes, if there are more to send; as many are put together
_FTP_DATA = 20  # from which the server dials the client
_NOT_KNOWN = (None, "", "unknown")
_FIRST_PIECES = 20  # of a connection that nothing is known of: one may be a packet of Meterpreter's, also where the capture lacks the beginning
_CHATTY = frozenset({53, 123, 161, 514})  # datagrams to them come from ever new ports: one row for each pair of hosts
WEB_PORTS = frozenset({53, 80, 443, 8000, 8080, 8081, 8443, 8888})  # what else is spoken there is not the service of the port's name
_HTTP_HOST = re.compile(rb"\r\n[Hh]ost:[ \t]*([^\s]+)[ \t]*\r")
_TARGET = re.compile(rb"[A-Z]{3,7} (?:https?://)?([^\s/]+)[\s/]")  # what a proxy is asked for


class DataTalk:
    """One connection, or the datagrams between two sockets."""

    __slots__ = ("client", "client_port", "server", "port", "tcp", "sent", "received", "sent_packets", "received_packets", "packet", "first", "last",
                 "start", "answered", "says", "host", "opening", "reply", "ends", "ports", "longest", "_run", "source",
                 "steady", "obeys", "greeted", "knock", "fit", "_head", "_head_at")

    def __init__(self, client: str, client_port: int, server: str, port: int, tcp: bool, start: Optional[int] = None, answered: bool = False) -> None:
        self.client, self.client_port, self.server, self.port, self.tcp = client, client_port, server, port, tcp
        self.sent = self.received = self.sent_packets = self.received_packets = self.packet = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.start = start  # the number of the client's first byte; None when the capture lacks the beginning
        self.answered = answered  # the server's side is in the capture
        self.says: Optional[str] = None  # what the client's first bytes are, "" when they don't tell
        self.host = ""  # that the client asked for
        self.opening = b""  # the client's first bytes, if they are known to be the first
        self.reply = b""  # the first bytes of the server that the capture holds
        self.ends: dict[bool, tuple[int, int]] = {}  # by "from the client": the numbers of the first byte and behind the last
        self.ports: set[int] = set()  # the client's, where they are not told apart
        self.longest = self._run = 0  # bytes that the client sent before the server said something again: the most, and right now
        self.source, self.steady = b"", 0  # the source that datagrams name if they are RTP, and how many name the same
        self.obeys: Optional[bool] = None  # in a session of Meterpreter: whether the client is the controlled side
        self.greeted = 0  # as an implant of Sliver does: 1 by the client, 2 by the server, 3 by both
        self.knock = ""  # the address that a magic packet for BPFDoor names
        self.fit = fit_of(tcp, port)  # on the port of a plant protocol: whether it is that
        self._head, self._head_at = b"", 0  # what the client says first, as long as it comes in small pieces

    def __repr__(self) -> str:
        return f"DataTalk({', '.join(f'{name}={getattr(self, name)!r}' for name in self.__slots__)})"

    def add(self, by_client: bool, seq: int, data: bytes, size: int, packet: int, ts: Optional[float]) -> None:
        if ts is not None:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)
        if by_client:
            self.packet = self.packet or packet
            if self.says is None and data:
                self._opens(seq, data)
                if self.tcp and len(data) < _WHOLE:
                    self._head, self._head_at = data, seq
            elif self._head:
                self._goes_on(seq, data)
            if not self.tcp and len(data) >= 12 and data[0] >> 6 == 2:
                self.steady += data[8:12] == self.source
                self.source = data[8:12]
        if self.sent_packets + self.received_packets < _FIRST_PIECES:
            if self.tcp and implants.greets(data):
                self.says = implants.SLIVER
                self.greeted |= 1 if by_client else 2
            elif by_client and not self.knock:
                self.knock = implants.knocks(data, self.tcp)
        if self.tcp and (self.says == meterpreter.NAME or self.says in _NOT_KNOWN and self.sent_packets + self.received_packets < _FIRST_PIECES):
            answer = meterpreter.answers(data)
            if answer is not None:
                self.says = meterpreter.NAME
                if answer or self.obeys is None:
                    self.obeys = by_client if answer else not by_client
        if self.fit is not None:
            self.fit.see(data, size, by_client)
        fresh = size if not self.tcp or not seq else self._fresh(by_client, seq, size)
        if by_client:
            self.sent += fresh
            self.sent_packets += 1
            self._run += fresh
            self.longest = max(self.longest, self._run)
        else:
            self.received += fresh
            self.received_packets += 1
            self.answered = True
            self._run, self._head = 0, b""
            self.reply = self.reply or data[:_OPENING]

    def _fresh(self, by_client: bool, seq: int, size: int) -> int:
        """How many bytes a segment adds to what a side sent so far: none when
        it is sent again, more than its own when others before it were lost."""
        begin, end = self.ends.get(by_client) or ((self.start, self.start) if by_client and self.start else (seq, seq))
        after = (seq + size - end) % SEQ
        if after < SEQ // 2:
            self.ends[by_client] = (begin, (seq + size) % SEQ)
            return after if after < size + _GAP else size
        before = (begin - seq) % SEQ
        if before < _GAP and (self.sent if by_client else self.received) < _GAP:  # it was overtaken at the very start
            self.ends[by_client] = (seq, end)
            return before
        return 0

    def _goes_on(self, seq: int, data: bytes) -> None:
        """More of a beginning that was cut into pieces."""
        if (seq - self._head_at) % SEQ != len(self._head) or self.says in (meterpreter.NAME, implants.SLIVER):
            return
        self._head += data
        self._opens(self._head_at, self._head)
        if len(self._head) >= (_OPENING if self.host else _MOST_HEAD):
            self._head = b""

    def _opens(self, seq: int, data: bytes) -> None:
        if not self.tcp:
            self.says = "STUN" if data[4:8] == b"\x21\x12\xa4\x42" else "DTLS" if data[1:3] in (b"\xfe\xff", b"\xfe\xfd") else ""
            return
        says = spoken_by(data)
        if says.startswith("HTTP"):
            asked = (_TARGET if says == "HTTP to a proxy" else _HTTP_HOST).search(data)
            self.host = asked.group(1).decode("latin-1").rpartition("@")[2].lower() if asked else ""
        if self.start is not None and (seq == self.start or not self.start):
            self.opening = data[:_OPENING]
        # That nothing is known of it can be said of a beginning only.
        self.says = says if says != "unknown" or self.opening else ""


class _Reader:
    """Adds up the data of the capture, connection by connection."""

    def __init__(self) -> None:
        self.talks: list[DataTalk] = []
        self.unlisted = 0
        self._open: dict[tuple, tuple[DataTalk, bool]] = {}  # by direction: the connection, and whether its client sends this way
        # By the direction of the first packet: whether the client sent it, the
        # number of the first byte that follows, whether the server answered.
        self._begun: dict[tuple, tuple[bool, int, bool]] = {}
        self._rest: dict[tuple, DataTalk] = {}  # by client, server and service: what is beyond the limit

    def feed(self, segment: tuple, packet: int, ts: Optional[float]) -> None:
        tcp, src, dst, sport, dport, seq, flags, data, lost = segment
        one_of = 0
        if not tcp and (sport in _CHATTY) != (dport in _CHATTY):
            one_of, sport, dport = (dport, sport, 0) if sport in _CHATTY else (sport, 0, dport)
        key, back = (src, sport, dst, dport, tcp), (dst, dport, src, sport, tcp)
        if tcp and flags & 0x02:
            seq = (seq + 1) % SEQ
            if not flags & 0x10:  # perhaps on the ports of an older one
                self._open.pop(key, None)
                self._open.pop(back, None)
            if flags & 0x10 and back in self._begun:
                self._begun[back] = (*self._begun[back][:2], True)
            else:
                if len(self._begun) >= _MOST_BEGUN:
                    del self._begun[next(iter(self._begun))]
                self._begun[key] = (not flags & 0x10, seq, bool(flags & 0x10))
        size = len(data) + lost
        if not size or src == dst:
            return
        talk, by_client = self._open.get(key) or self._find(key, back)
        if talk is not None:
            talk.add(by_client, seq if talk.client_port else 0, data, size, packet, ts)
            if one_of:
                talk.ports.add(one_of)

    def _find(self, key: tuple, back: tuple) -> tuple[Optional[DataTalk], bool]:
        """The connection that the first data of a direction belongs to."""
        src, sport, dst, dport, tcp = key
        begun, answered = self._begun.pop(key, None), self._begun.pop(back, None)
        start: Optional[int] = None
        if begun or answered:
            by_client = begun[0] if begun else not answered[0]  # type: ignore[index]
            start = next((way[1] for way in (begun, answered) if way and way[0]), 0)
            if tcp and (sport if by_client else dport) == _FTP_DATA:
                by_client, start = not by_client, 0
        else:
            serves = sender_serves(sport, dport)
            by_client = serves is not True
        client, client_port, server, port = (src, sport, dst, dport) if by_client else (dst, dport, src, sport)
        if not tcp and not (is_unicast_host_ip(client) and is_unicast_host_ip(server)):
            return None, by_client
        if len(self.talks) >= MAX_CONNECTIONS:
            self.unlisted += 1
            return self._rest.setdefault((client, server, port, tcp), DataTalk(client, 0, server, port, tcp)), by_client
        talk = DataTalk(client, client_port, server, port, tcp, start, any(way and way[2] for way in (begun, answered)))
        self.talks.append(talk)
        self._open[key], self._open[back] = (talk, by_client), (talk, not by_client)
        return talk, by_client

    def finish(self) -> list[DataTalk]:
        return self.talks + list(self._rest.values())


_USUAL = {"TLS": (443, "HTTPS"), "HTTP": (80, "HTTP"), "HTTP/2": (0, "HTTP"), "HTTP to a proxy": (0, "HTTP through a proxy"), "SSH": (22, "SSH"),
          "QUIC": (443, "QUIC")}


def service_of(talk: DataTalk) -> str:
    """What a connection is, as an analyst says it: its first bytes tell, else
    the port. An unknown one is called by its port alone."""
    port, says = talk.port, talk.says or ""
    if not talk.tcp and says == "" and talk.steady >= 8 and talk.steady >= 0.8 * talk.sent_packets:
        says = "RTP"
    if says in _USUAL:
        home, name = _USUAL[says]
        return name if port == home or not home else f"{'TLS' if says == 'TLS' else name} on port {port}"
    service = (port_name(port, talk.tcp) if is_service_port(port) else "") or ""
    if talk.fit is not None and talk.fit.is_another:
        service = ""
    if service and (says == "a text protocol" or not (talk.tcp and says == "unknown" and port in WEB_PORTS)):
        return service
    if says not in ("", "unknown"):
        return f"{says} on port {port}"
    return f"{'TCP' if talk.tcp else 'UDP'} port {port}"


def is_unknown(service: str) -> bool:
    """Whether :func:`service_of` knew no more than the port."""
    return service.startswith(("TCP port ", "UDP port "))


@dataclass
class DataFlows:
    path: Path
    total_packets: int = 0
    talks: list[DataTalk] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@memoize_analysis
def analyze_data_flows(
    path: Path,
    show_status: bool = True,
    packets: Optional[list[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> DataFlows:
    summary, reader = DataFlows(path), _Reader()
    skipped, first_error = 0, ""
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        summary.total_packets += 1
        try:
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or (l4 is not UNSUPPORTED and l4[0] and l4[5] == l4[6] >= 0 and not (l4[4] or 0) & 0x02):
                    continue  # neither data (-1: of a kind that scapy reads further) nor the start of a connection
            segment = transport_of(pkt)
            if segment is not None:
                reader.feed(segment, frame_number(pkt, summary.total_packets), time_of(pkt))
        except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    if skipped:
        summary.errors.append(f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); counts are lower bounds.")
    if reader.unlisted:
        summary.errors.append(f"More than {MAX_CONNECTIONS:,} connections with data: the later ones are counted by host and port only "
                              "(PCAPPER_MAX_DATA_FLOWS).")
    summary.talks = reader.finish()
    return summary
