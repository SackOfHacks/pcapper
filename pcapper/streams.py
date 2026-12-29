"""The TCP streams of a capture, numbered as Wireshark numbers them: who opened
each, whether it came about, what went each way and what of it the capture lacks;
and on request one of them packet by packet, with what the two sides said."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from .pcap_cache import PcapMeta, frame_number, iter_packets
from .rollup import rollup_path
from .tcp_order import SEQ, Directions, InOrder
from .transport import sender_serves
from .utils import env_int, memoize_analysis, packet_wirelen, plural, safe_float, tcp_ack_of, tcp_flags_text, transport_of

MAX_CONTENT = env_int("PCAPPER_STREAM_TOTAL_MAX_BYTES", 512 * 1024 * 1024, minimum=1)  # kept of all streams that are shown
_SHOWN_CONTENT = 64 * 1024  # of each stream with -view
_FIN, _SYN, _RST, _ACK = 0x01, 0x02, 0x04, 0x10

ESTABLISHED, NOT_COMPLETED, REFUSED, SILENT, OPEN_BEFORE, ONE_SIDE = STATES = (
    "established", "not completed", "refused", "silent", "open before", "one side only")


@dataclass
class Said:
    """What one side said until the other one did."""

    from_client: bool
    packet: int
    data: bytes


@dataclass
class StreamRecord:
    number: int  # Wireshark's tcp.stream
    client: str
    client_port: int
    server: str
    server_port: int
    state: str = ""
    packets_sent: int = 0  # by the client
    packets_received: int = 0
    bytes_sent: int = 0  # whole frames, as they were on the wire
    bytes_received: int = 0
    data_sent: int = 0  # payload, each byte once
    data_received: int = 0
    missing_bytes: int = 0  # payload that the capture lacks
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    first_packet: int = 0
    closed_by: str = ""  # "FIN" or "RST"
    said: Optional[list[Said]] = None  # with -id and -view
    capture: str = ""  # its file, with -summarize: every capture counts from 0

    @property
    def packets(self) -> int:
        return self.packets_sent + self.packets_received

    @property
    def bytes(self) -> int:
        return self.bytes_sent + self.bytes_received

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen if self.first_seen is not None and self.last_seen is not None else 0.0


@dataclass
class StreamPacket:
    packet: int
    ts: Optional[float]
    from_client: bool
    flags: str
    seq: int  # counted from the side's first
    ack: int
    window: int
    bytes: int
    data: int


@dataclass(frozen=True)
class StreamSummary:
    path: Path
    total_packets: int = 0
    stream_count: int = 0  # in the capture; ``streams`` are those that were asked for
    streams: list[StreamRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    wanted: str = ""  # the stream that was asked for
    followed: Optional[StreamRecord] = None
    followed_packets: list[StreamPacket] = field(default_factory=list)
    content_wanted: bool = False
    every_row: bool = False  # --streams-full
    filters: list[str] = field(default_factory=list)  # in words


class _Side(InOrder):
    """The payload of one direction, handed on as it is due."""

    def take(self, data: bytes, origin: Any) -> list[tuple[Any, bytes, int]]:
        return [(origin, data, 0)]

    def skip(self, missing: int, origin: Any) -> list[tuple[Any, bytes, int]]:
        return [(origin, b"", missing)]


class _Stream:
    """A connection while it is read. Its ends are ``a``, which spoke first, and
    ``b``; who is the client is known when all was seen."""

    __slots__ = ("number", "ends", "bases", "opener", "syn", "syn_ack", "completed", "reset", "refused", "fin", "packets", "bytes", "data", "missing",
                 "first", "last", "first_packet", "said", "kept", "found", "tails", "wanted")

    def __init__(self, number: int, a: tuple[str, int], b: tuple[str, int], packet: int) -> None:
        self.number, self.ends, self.first_packet = number, (a, b), packet
        self.bases: list[Optional[int]] = [None, None]  # the first sequence number of each end
        self.opener: Optional[int] = None  # 0 or 1: which end sent a SYN, or was answered with one
        self.syn = self.syn_ack = self.completed = self.reset = self.refused = self.fin = False
        self.packets, self.bytes, self.data, self.missing = [0, 0], [0, 0], [0, 0], 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.said: Optional[list[tuple[int, int, bytearray]]] = None  # (which end, packet, what)
        self.kept = 0
        self.found = False
        self.tails: Optional[list[bytes]] = None  # what a text may have begun in
        self.wanted = True

    def record(self) -> StreamRecord:
        (a, b), client = self.ends, self.opener
        if client is None:
            client = int(bool(sender_serves(a[1], b[1])))  # the one who spoke first, but for a server's port
        ours, theirs = (a, b) if client == 0 else (b, a)
        other = 1 - client
        both = self.data[0] > 0 and self.data[1] > 0
        state = (
            ESTABLISHED if self.completed else NOT_COMPLETED if self.syn_ack else REFUSED if self.syn and self.refused else
            (ESTABLISHED if both else SILENT) if self.syn else OPEN_BEFORE if self.packets[0] and self.packets[1] else ONE_SIDE)
        return StreamRecord(
            self.number, *ours, *theirs, state, self.packets[client], self.packets[other], self.bytes[client], self.bytes[other], self.data[client],
            self.data[other], self.missing, self.first, self.last, self.first_packet, "RST" if self.reset else "FIN" if self.fin else "")


class _Reader:
    def __init__(self, wanted: Callable[[_Stream], bool], number: Optional[int], term: bytes, content: bool) -> None:
        self.wanted, self.number, self.term, self.content = wanted, number, term, content
        self.streams: list[_Stream] = []
        self.live: dict[tuple, _Stream] = {}
        self.sides = Directions(_Side, most=100_000)
        self.packets: list[StreamPacket] = []
        self.held = 0
        self.cut = 0

    def feed(self, pkt: object, number: int, ts: Optional[float]) -> None:
        found = transport_of(pkt)
        if found is None or not found[0]:
            return
        _tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        a, b = (src, sport), (dst, dport)
        key = (a, b) if a <= b else (b, a)
        stream = self.live.get(key)
        opens = flags & (_SYN | _ACK)
        known = stream.bases[a != stream.ends[0]] if stream is not None else None
        # As Wireshark counts: ports that are used again, or after a reset, are
        # another stream, also where only the answer to the new SYN was captured.
        if stream is None or known is not None and (opens == _SYN and (known != seq or stream.reset) or opens == _SYN | _ACK and known != seq):
            stream = self._begin(key, a, b, number)
        who = int(a != stream.ends[0])
        if stream.bases[who] is None:
            stream.bases[who] = seq
        size = packet_wirelen(pkt)
        stream.packets[who] += 1
        stream.bytes[who] += size
        if ts is not None:
            stream.first = ts if stream.first is None else min(stream.first, ts)
            stream.last = ts if stream.last is None else max(stream.last, ts)
        self._handshake(stream, who, flags, seq)
        if stream.number == self.number:
            ack, layer, base = tcp_ack_of(pkt) or 0, pkt["TCP"], stream.bases[1 - who]  # type: ignore[index]
            self.packets.append(StreamPacket(
                number, ts, who == 0, tcp_flags_text(flags), (seq - (stream.bases[who] or 0)) % SEQ,
                (ack - base) % SEQ if flags & _ACK and base is not None else 0, int(getattr(layer, "window", 0) or 0), size, len(payload) + lost))
        way = (stream.number, who)
        if self.sides.waiting and flags & _ACK:
            self._take(self.sides.acknowledged((stream.number, 1 - who), tcp_ack_of(pkt) or 0))
        if flags & _SYN:
            self.sides.begins(way, (seq + 1) % SEQ)
        if payload or lost:
            due = (seq + (flags >> 1 & 1)) % SEQ if seq else self.sides.due(way)
            self._take(self.sides.feed(way, due, payload, lost, (stream, who, number)))

    def _begin(self, key: tuple, a: tuple[str, int], b: tuple[str, int], number: int) -> _Stream:
        before = self.live.get(key)
        if before is not None:
            self._take(self.sides.restart((before.number, 0)) + self.sides.restart((before.number, 1)))
        stream = self.live[key] = _Stream(len(self.streams), a, b, number)
        stream.wanted = self.wanted(stream)
        self.streams.append(stream)
        return stream

    @staticmethod
    def _handshake(stream: _Stream, who: int, flags: int, seq: int) -> None:
        if flags & _SYN:
            stream.opener = (1 - who if flags & _ACK else who) if stream.opener is None else stream.opener
            stream.syn = stream.syn or not flags & _ACK
            stream.syn_ack = stream.syn_ack or bool(flags & _ACK)
        elif flags & _ACK and stream.syn_ack and who == stream.opener and not flags & _RST:
            stream.completed = True
        if flags & _RST:
            stream.reset = True
            stream.refused = stream.refused or stream.opener is not None and who != stream.opener and not stream.syn_ack
        stream.fin = stream.fin or bool(flags & _FIN)

    def _take(self, pieces: list) -> None:
        for (stream, who, number), data, missing in pieces:
            stream.missing += missing
            stream.data[who] += len(data)
            if self.term and not stream.found:
                stream.tails = stream.tails or [b"", b""]
                joined = stream.tails[who] + data.lower()
                stream.found = self.term in joined
                stream.tails[who] = joined[-len(self.term) + 1 :] if len(self.term) > 1 and not missing else b""
            most = MAX_CONTENT if stream.number == self.number else _SHOWN_CONTENT if self.content and stream.wanted else 0
            if not data or not most:
                continue
            room = max(0, min(most - stream.kept, MAX_CONTENT - self.held))
            if stream.number == self.number:
                self.cut += max(0, len(data) - room)
            if not room:
                continue
            stream.kept += min(len(data), room)
            self.held += min(len(data), room)
            stream.said = stream.said or []
            if not stream.said or stream.said[-1][0] != who:
                stream.said.append((who, number, bytearray()))
            stream.said[-1][2].extend(data[:room])


@memoize_analysis
def analyze_streams(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    stream_id: Optional[str] = None,
    stream_search: Optional[str] = None,
    streams_full: bool = False,
    filter_ip: Optional[str] = None,
    filter_port: Optional[int] = None,
    established_only: bool = False,
    view_content: bool = False,
) -> StreamSummary:
    wanted_text = str(stream_id or "").strip()
    number = int(wanted_text) if wanted_text.isdecimal() else None
    term = (stream_search or "").strip()
    errors: list[str] = []

    def wanted(stream: _Stream) -> bool:
        return (not filter_ip or filter_ip in (stream.ends[0][0], stream.ends[1][0])) and (
            filter_port is None or filter_port in (stream.ends[0][1], stream.ends[1][1]))

    read = _Reader(wanted, number, term.encode().lower(), view_content)
    total = 0
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total += 1
            read.feed(pkt, frame_number(pkt, total), safe_float(getattr(pkt, "time", None)))
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"The capture could not be read to its end: {type(exc).__name__}: {exc}")
    read._take(read.sides.finish())
    if read.cut:
        errors.append(f"The last {plural(read.cut, 'byte')} of stream {number} are not shown (PCAPPER_STREAM_TOTAL_MAX_BYTES).")
    if wanted_text and number is None:
        errors.append(f'"{wanted_text}" is no number of a stream: -id takes the one in the first column, Wireshark\'s tcp.stream.')
    elif number is not None and number >= len(read.streams):
        errors.append(f"There is no stream {number}: the capture has {plural(len(read.streams), 'TCP stream')}, counted from 0.")
    shown: list[StreamRecord] = []
    followed: Optional[StreamRecord] = None
    ends = read.streams[number].ends if number is not None and number < len(read.streams) else None
    count = len(read.streams)
    read.live.clear()
    read.streams.reverse()
    while read.streams:  # what is told needs no second place
        stream = read.streams.pop()
        chosen = stream.number == number
        record = stream.record()
        if chosen:
            followed = record
        if not chosen and not (stream.wanted and (not term or stream.found) and (not established_only or record.state == ESTABLISHED)):
            continue
        shown.append(record)
        if stream.said and (chosen or view_content):
            client = int((record.client, record.client_port) != stream.ends[0])
            record.said = [Said(who == client, packet, bytes(data)) for who, packet, data in stream.said]
    if followed is not None and ends is not None and (followed.client, followed.client_port) != ends[0]:
        for item in read.packets:
            item.from_client = not item.from_client
    filters = [f"host {filter_ip}" if filter_ip else "", f"port {filter_port}" if filter_port is not None else "",
               f'with "{term}" in it' if term else "", "completed handshakes only" if established_only else ""]
    return StreamSummary(
        path=path, total_packets=total, stream_count=count, streams=shown, errors=errors, wanted=wanted_text, followed=followed,
        followed_packets=read.packets, content_wanted=view_content, every_row=streams_full,
        filters=[text for text in filters if text],
    )


def merge_streams_summaries(summaries: Iterable[StreamSummary]) -> StreamSummary:
    """Every stream of every capture; with -id the one of that number in each."""
    items = list(summaries)
    wanted = next((item.wanted for item in items if item.wanted), "")
    rows = [replace(row, capture=item.path.name) for item in items for row in (item.streams if not wanted else [item.followed] if item.followed
                                                                               else [])]
    return StreamSummary(
        path=rollup_path(len(items)), total_packets=sum(item.total_packets for item in items), stream_count=sum(item.stream_count for item in items),
        streams=rows, errors=[f"{item.path.name}: {error}" for item in items for error in item.errors],
        content_wanted=bool(wanted) or any(item.content_wanted for item in items), every_row=any(item.every_row for item in items),
        filters=[*(items[0].filters if items else []), *([f"number {wanted}"] if wanted else [])],
    )
