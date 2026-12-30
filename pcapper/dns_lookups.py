"""DNS, mDNS and LLMNR as lookups: every question of a capture with what came
back for it.

:class:`Lookups` reads the packets. A query and its answers belong together by
their addresses, ports, number and question; what was asked of everybody on the
network (LLMNR, mDNS) may be answered by anybody. Messages over TCP are put
together first, which a zone transfer needs. What is said on port 53 without
being DNS goes to :meth:`Lookups.stranger`."""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, NamedTuple, Optional

from . import dns_wire as wire
from .lite import UNSUPPORTED, LitePacket
from .services import is_service_port
from .tcp_order import Directions, Messages, Piece
from .utils import plural, time_of, transport_of

PORTS = {53: "DNS", 5353: "mDNS", 5355: "LLMNR"}
GROUPS = frozenset({"224.0.0.251", "ff02::fb", "224.0.0.252", "ff02::1:3"})
_OPERATIONS = frozenset({0, 1, 2, 4, 5, 6})
IODINE_RAW = b"\x10\xd1\x9e"  # what a tunnel of iodine sends over UDP once it has left DNS
_MOST_WAITING = 100_000  # queries whose answers are waited for, by where they went
_MOST_ALIKE = 256  # with one number from one port: some clients number every query 0
_MOST_ANSWERS = 20  # that a row lists
_SOON = 5.0  # seconds in which a host answers over mDNS
_SWAPPED = 0.05  # and by which a capture may show an answer before its question: two network cards, or two queues of one
_MOST_ELSEWHERE = 5000  # questions on ports of no protocol that wait for an answer
_ALIKE_PORTS = frozenset({137, 138})  # NetBIOS writes its messages like DNS


class Said(NamedTuple):
    """A message and the way it went."""

    message: wire.Message
    src: str
    dst: str
    sport: int
    dport: int
    tcp: bool
    size: int
    packet: int
    ts: Optional[float]

    @property
    def protocol(self) -> str:
        ports = (self.sport, self.dport) if self.message.answers else (self.dport, self.sport)
        return PORTS.get(ports[0]) or PORTS.get(ports[1]) or "DNS"

    @property
    def client(self) -> str:
        return self.dst if self.message.answers else self.src

    @property
    def server(self) -> str:
        return self.src if self.message.answers else self.dst


@dataclass
class Elsewhere:
    """A name server on a port of its own, which its messages prove."""

    packet: int
    ts: Optional[float]
    clients: Counter[str] = field(default_factory=Counter)  # with the number of messages


class _Asked:
    """A query, sent once or again and again until it was answered."""

    __slots__ = ("questions", "rows", "ts", "sent", "replies", "first")

    def __init__(self, said: Said) -> None:
        self.questions = said.message.questions
        self.rows: list[dict[str, Any]] = []
        self.ts = said.ts
        self.sent = self.replies = 0
        self.first: Optional[Said] = None  # the first response


def answer_text(record: wire.Record) -> str:
    """A record as an analyst names it: the address says it all, others need
    their type."""
    if record.kind in (wire.A, wire.AAAA):
        return record.value
    if record.kind == wire.SRV and record.value and len(record.data) > 5:
        return f"SRV {record.value}:{record.data[4] << 8 | record.data[5]}"
    kind = wire.type_name(record.kind)
    if record.value or record.kind in (wire.TXT, wire.SPF):
        return f"{kind} {record.value or '(empty)'}"
    return f"{kind}, {plural(len(record.data), 'byte')}"


def _size(data: bytes) -> Optional[int]:
    """How long the message is that TCP bytes open with: two bytes in front of
    it say so (RFC 1035, 4.2.2)."""
    size = data[0] << 8 | data[1] if len(data) > 1 else 12
    if size < 12:
        return 0
    if len(data) < 8:
        return None
    return size + 2 if data[4] >> 3 & 15 in _OPERATIONS and not data[5] & 0x40 and data[6] == 0 and data[7] < 5 else 0


class _Stream(Messages):
    """One direction of a connection; what is left at its end is a message
    that isn't whole."""

    def flush(self) -> list[Piece]:
        left, self.buffer = bytes(self.buffer), bytearray()
        return [Piece(left, False, self.key, self.origin)] if left and not self.adrift else []


def _is_dns(message: Optional[wire.Message]) -> bool:
    """A message that a snaplen or a fragment cut short still opens like one;
    other bytes on the port rarely read as anything."""
    return message is not None and (message.whole or (
        message.operation in _OPERATIONS and not message.flags & 0x40 and message.counts[0] < 2 and bool(message.questions)))


class Lookups:
    """A subclass counts: :meth:`heard` gets every message, :meth:`done` every
    lookup once it is answered or never will be, :meth:`again` what else came
    back for one."""

    def __init__(self, most: int) -> None:
        self.most = most
        self.rows: list[dict[str, Any]] = []
        self.unlisted = 0
        self._streams = Directions(lambda: _Stream(_size))
        self._asked: OrderedDict[tuple, list[_Asked]] = OrderedDict()
        self._called: dict[tuple[str, int], list[_Asked]] = {}  # over mDNS: by name and type
        self._early: OrderedDict[tuple, tuple[Said, list[dict[str, Any]]]] = OrderedDict()  # answers without a question, by its key
        self.elsewhere: dict[tuple[str, int], Elsewhere] = {}
        self._elsewhere_ports: set[int] = set()
        self._perhaps: OrderedDict[tuple[str, int], dict[tuple, Said]] = OrderedDict()  # what looks like a message to or from one
        self._perhaps_count = 0

    # what the subclass does with it

    def heard(self, said: Said) -> None:
        """A message, of whatever kind."""

    def done(self, row: dict[str, Any], said: Optional[Said]) -> None:
        """A question that this capture shows, with its response."""

    def again(self, row: dict[str, Any], first: Said, said: Said, unasked: bool) -> None:
        """Another response; ``unasked`` when there are more of them than queries."""

    def stranger(self, data: bytes, src: str, dst: str, sport: int, dport: int, tcp: bool, packet: int, ts: Optional[float]) -> None:
        """Bytes on a port of DNS that are none of its messages."""

    # the packets

    def feed(self, pkt: object, packet: int) -> None:
        if type(pkt) is LitePacket:
            l4 = pkt.lite_ports()
            if l4 is None or (l4 is not UNSUPPORTED and l4[1] not in PORTS and l4[2] not in PORTS
                              and (l4[0] or not wire.may_be_dns(pkt.original, l4[7]) and self._elsewhere_ports.isdisjoint((l4[1], l4[2])))):
                return
        segment = transport_of(pkt)
        if segment is None:
            return
        tcp, src, dst, sport, dport, seq, flags, data, lost = segment
        ts = time_of(pkt)
        if sport not in PORTS and dport not in PORTS:
            if not tcp and data:
                self._on_another_port(data, src, dst, sport, dport, packet, ts)
            return
        if not tcp:
            if data:
                self._message(data, src, dst, sport, dport, False, packet, ts)
            return
        key = (src, dst, sport, dport)
        if flags & 0x02:
            self._pieces(self._streams.renews(key, seq) or [])
        elif data:
            self._pieces(self._streams.feed(key, seq, data, lost, (packet, ts)))

    def _on_another_port(self, data: bytes, src: str, dst: str, sport: int, dport: int, packet: int, ts: Optional[float]) -> None:
        """A lookup with its answer proves a name server on a port of its own;
        from then on all that goes there is read."""
        if (dst, dport) in self.elsewhere or (src, sport) in self.elsewhere:
            self._message(data, src, dst, sport, dport, False, packet, ts)
            return
        message = wire.alone(data) if _ALIKE_PORTS.isdisjoint((sport, dport)) else None
        if message is None:
            return
        said = Said(message, src, dst, sport, dport, False, len(data), packet, ts)
        client, server = ((dst, dport), (src, sport)) if message.answers else ((src, sport), (dst, dport))
        waiting = self._perhaps.setdefault(server, {})
        other = waiting.get((client, message.number, not message.answers))
        if other is None or other.message.questions != message.questions:
            self._perhaps_count += (client, message.number, message.answers) not in waiting
            waiting[client, message.number, message.answers] = said
            while self._perhaps_count > _MOST_ELSEWHERE:
                self._perhaps_count -= len(self._perhaps.popitem(last=False)[1])
            return
        self._perhaps_count -= len(self._perhaps.pop(server))
        self.elsewhere[server] = Elsewhere(min(other.packet, packet), other.ts)
        self._elsewhere_ports.add(server[1])
        for one in (*waiting.values(), said):
            self._take(one)

    def finish(self) -> None:
        self._pieces(self._streams.finish())
        for asked in [one for alike in (*self._asked.values(), *self._called.values()) for one in alike]:
            self._give_up(asked)
        self._asked.clear()
        self._called.clear()

    def _pieces(self, pieces: list[Piece]) -> None:
        for piece in pieces:
            if piece.data is not None:
                self._message(piece.data, *piece.key, True, *piece.origin)

    def _message(self, data: bytes, src: str, dst: str, sport: int, dport: int, tcp: bool, packet: int, ts: Optional[float]) -> None:
        message = wire.read(data[2:] if tcp else data) if data[:3] != IODINE_RAW else None
        if message is None or not _is_dns(message):
            # Scanners send from port 53, too, to pass firewalls.
            if (dst, dport) in self.elsewhere or (src, sport) in self.elsewhere or not is_service_port(sport if dport in PORTS else dport):
                self.stranger(data, src, dst, sport, dport, tcp, packet, ts)
            return
        self._take(Said(message, src, dst, sport, dport, tcp, len(data) - 2 * tcp, packet, ts))

    def _take(self, said: Said) -> None:
        message = said.message
        if self.elsewhere:
            place = self.elsewhere.get((said.src, said.sport) if message.answers else (said.dst, said.dport))
            if place is not None:
                place.clients[said.client] += 1
        self.heard(said)
        if message.operation == wire.QUERY:
            if not message.answers:
                self._ask(said)
            elif message.questions or message.records:
                self._reply(said)

    # queries and their answers

    def _row(self, said: Said, name: str, kind: int) -> dict[str, Any]:
        message = said.message
        ports = (said.dport, said.sport) if message.answers else (said.sport, said.dport)
        row = {
            "ts": said.ts, "packet": said.packet, "client": said.client, "client_port": ports[0], "server": said.server, "server_port": ports[1],
            "transport": "TCP" if said.tcp else "UDP", "protocol": said.protocol, "id": message.number, "name": name or ".",
            "qtype": wire.type_name(kind), "status": "no response", "rcode": "", "answers": [], "rtt_ms": None, "answer_packet": None,
        }
        if len(self.rows) < self.most:
            self.rows.append(row)
        else:
            self.unlisted += 1
        return row

    def _ask(self, said: Said) -> None:
        questions, everybody = said.message.questions, said.dst in GROUPS
        if everybody and said.sport == 5353:  # the answer goes to everybody, without the question
            for name, kind in questions:
                row = self._row(said, name, kind)
                if said.message.counts[2]:  # its own name, before it takes it: a claim, no question (RFC 6762, 8.1)
                    self.done(row, None)
                    continue
                asked = _Asked(said)
                asked.sent = 1
                asked.rows.append(row)
                self._called.setdefault((name, kind), []).append(asked)
            return
        key = (said.src, said.sport, "" if everybody else said.dst, said.dport, said.tcp, said.message.number)
        alike = self._asked.setdefault(key, [])
        asked = next((one for one in reversed(alike) if one.questions == questions and one.first is None), None)
        if asked is None:
            asked = _Asked(said)
            alike.append(asked)
            if len(alike) > _MOST_ALIKE:
                self._give_up(alike.pop(0))
            if len(self._asked) > _MOST_WAITING:
                for one in self._asked.popitem(last=False)[1]:
                    self._give_up(one)
        asked.sent += 1
        early = self._early.pop(key, None) if self._early else None
        if early is None or early[0].message.questions != questions or None in (said.ts, early[0].ts) \
                or not 0 <= said.ts - early[0].ts <= _SWAPPED:  # type: ignore[operator]
            asked.rows += [self._row(said, name, kind) for name, kind in questions]
            return
        for row in early[1]:  # the capture shows the answer first: it has its rows already
            row.update(ts=said.ts, packet=said.packet)
        asked.rows += early[1]
        self._reply(early[0])

    def _reply(self, said: Said) -> None:
        questions, number = said.message.questions, said.message.number
        alike = self._asked.get((said.dst, said.dport, said.src, said.sport, said.tcp, number)) \
            or self._asked.get((said.dst, said.dport, "", said.sport, said.tcp, number)) or ()
        asked = next((one for one in reversed(alike) if one.questions == questions or not questions), None)
        if asked is None:  # some proxies answer a reverse lookup as if an address had been asked for
            names = [name for name, _kind in questions]
            asked = next((one for one in reversed(alike) if [name for name, _kind in one.questions] == names), None)
        if asked is None:
            if said.protocol != "mDNS" or not self._hear(said):
                first = questions or tuple((record.name, record.kind) for record in said.message.records[:1])
                rows: list[dict[str, Any]] = []
                self._early[(said.dst, said.dport, said.src, said.sport, said.tcp, number)] = (said, rows)
                if len(self._early) > 1000:
                    self._early.popitem(last=False)
                for name, kind in first:
                    row = self._row(said, name, kind)
                    row.update(status="response only", rcode=wire.result_name(said.message.result), answers=self._answers(said))
                    rows.append(row)
            return
        asked.replies += 1
        if asked.first is None:
            asked.first = said
            for row in asked.rows:
                self._answer(row, said, self._answers(said))
        elif asked.rows:
            if asked.rows[0]["server"] != said.src:  # LLMNR: another host answers, too
                for row in asked.rows:
                    row["answers"] = list(dict.fromkeys([*row["answers"], *self._answers(said)]))[:_MOST_ANSWERS]
            self.again(asked.rows[-1], asked.first, said, asked.replies > asked.sent)

    def _hear(self, said: Said) -> bool:
        """An answer over mDNS, given to the questions that it fits."""
        found = False
        for name, kind in dict.fromkeys((record.name, record.kind) for record in said.message.records if record.section == 1):
            for key in ((name, kind), (name, wire.ANY)):
                for asked in self._called.pop(key, ()):
                    late = said.ts is None or asked.ts is None or not 0 <= said.ts - asked.ts <= _SOON
                    if late or (said.dst not in GROUPS and said.dst != asked.rows[0]["client"]):
                        self._give_up(asked)
                        continue
                    found = True
                    asked.first = said
                    self._answer(asked.rows[0], said, self._answers(said, name))
        return found

    def _answer(self, row: dict[str, Any], said: Said, answers: list[str]) -> None:
        row.update(status="answered", rcode=wire.result_name(said.message.result), answers=answers, answer_packet=said.packet)
        if row["server"] in GROUPS:
            row["server"] = said.src
        if said.ts is not None and row["ts"] is not None:
            row["rtt_ms"] = round(max(0.0, said.ts - row["ts"]) * 1000.0, 3)
        self.done(row, said)

    def _give_up(self, asked: _Asked) -> None:
        if asked.first is None:
            for row in asked.rows:
                self.done(row, None)

    @staticmethod
    def _answers(said: Said, name: str = "") -> list[str]:
        records = [record for record in said.message.records if record.section == 1 and (not name or record.name == name)]
        return [answer_text(record) for record in records[:_MOST_ANSWERS]]
