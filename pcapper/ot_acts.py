"""What was asked of a device and what came back: the tallies, rows and
findings that the readers of OT protocols share, and the frame of such a
reader."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Iterable, NamedTuple, Optional

from .industrial_helpers import IndustrialAnomaly, IndustrialArtifact
from .process_values import Values
from .tcp_order import Directions, Messages, Piece
from .utils import format_duration, is_unicast_host_ip, is_valid_ip, plural, some

if TYPE_CHECKING:
    from .industrial_helpers import IndustrialAnalysis

LOWER = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}  # the grade of an act that was refused


class _Sent(str):
    """Falsy like the "" of an accepted request, and told apart from it."""


SENT = _Sent("")  # in the place of a refusal: the request asks for no answer, so nobody can know what came of it


@dataclass
class OtOperation:
    """A command of a protocol: how often it was asked for, by whom, and what
    came back."""

    name: str
    kind: str = "read"  # "control", "write", "setup" (the conversation itself), "read" or "other" (what it does is not known)
    request_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    flows: Counter[str] = field(default_factory=Counter)
    refusals: Counter[str] = field(default_factory=Counter)
    windows: dict[str, dict[str, float]] = field(default_factory=dict)  # first and last time by flow
    told_by: str = ""  # the analysis that names these requests one by one, when this one only counts them

    def add(self, client: str, device: str, refusal: Optional[str], ts: Optional[float] = None) -> None:
        self.request_count += 1
        flow = f"{client} -> {device}"
        self.flows[flow] += 1
        if ts is not None:
            window = self.windows.setdefault(flow, {"first_seen": ts, "last_seen": ts})
            window["first_seen"], window["last_seen"] = min(window["first_seen"], ts), max(window["last_seen"], ts)
        if refusal is None:
            self.unanswered_count += 1
        elif refusal:
            self.refused_count += 1
            self.refusals[refusal] += 1

    def join(self, client: str, device: str, tally: "Tally") -> None:
        """Several requests of one client at once."""
        flow = f"{client} -> {device}"
        self.request_count += tally.asked
        self.refused_count += sum(tally.refused.values())
        self.unanswered_count += tally.unanswered
        self.flows[flow] += tally.asked
        self.refusals.update(tally.refused)
        if tally.first is not None and tally.last is not None:
            window = self.windows.setdefault(flow, {"first_seen": tally.first, "last_seen": tally.last})
            window["first_seen"], window["last_seen"] = min(window["first_seen"], tally.first), max(window["last_seen"], tally.last)


@dataclass
class OtAction:
    """One thing that was done to a device, not merely read from it."""

    ts: Optional[float]
    packet: int
    src: str
    dst: str
    action: str
    detail: str
    outcome: str
    protocol: str = ""
    told_by: str = ""  # the analysis that lists it, when this one repeats it


class Tally:
    """How often something was asked for, and what the device said to it. An
    ``origin`` is a packet's number and time; a refusal is its reason, "" for
    an accepted request, :data:`SENT` for one that asks for no answer and None
    for one without a captured answer."""

    __slots__ = ("asked", "accepted", "sent", "refused", "first", "last", "packet")

    def __init__(self) -> None:
        self.asked = self.accepted = self.sent = self.packet = 0
        self.refused: Counter[str] = Counter()
        self.first: Optional[float] = None
        self.last: Optional[float] = None

    def add(self, origin: Any, refusal: Optional[str]) -> "Tally":
        packet, ts = origin
        if not self.asked or packet < self.packet:
            self.packet = packet
        if ts is not None:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)
        self.asked += 1
        if refusal is SENT:
            self.sent += 1
        elif refusal:
            self.refused[refusal] += 1
        elif refusal is not None:
            self.accepted += 1
        return self

    def join(self, other: "Tally") -> "Tally":
        """Take in what another tally counted."""
        if other.asked:
            self.packet = min(self.packet, other.packet) if self.asked else other.packet
            self.first = min((ts for ts in (self.first, other.first) if ts is not None), default=None)
            self.last = max((ts for ts in (self.last, other.last) if ts is not None), default=None)
            self.asked += other.asked
            self.accepted += other.accepted
            self.sent += other.sent
            self.refused.update(other.refused)
        return self

    @property
    def failed(self) -> bool:
        """The device said no, to all of it or, where the capture lacks an
        answer, to most."""
        return not self.accepted and not self.sent and sum(self.refused.values()) > self.unanswered

    @property
    def unanswered(self) -> int:
        return self.asked - self.accepted - self.sent - sum(self.refused.values())

    def __str__(self) -> str:
        no, silent = sum(self.refused.values()), self.unanswered
        why, sent = f" ({some(self.refused, 2)})", "sent (no answer asked for)"
        if self.asked == 1:
            return "accepted" if self.accepted else "refused" + why if no else sent if self.sent else "no answer captured"
        return ", ".join(text for text, count in ((f"{self.accepted:,} accepted", self.accepted), (f"{no:,} refused{why}", no),
                                                  (f"{self.sent:,} {sent}", self.sent), (f"{silent:,} unanswered", silent)) if count)


class Acts:
    """What was done to the devices, in order of time and as findings."""

    def __init__(self) -> None:
        self.actions: list[OtAction] = []
        self.anomalies: list[IndustrialAnomaly] = []
        self.word = "accepted"  # or "answered", where nobody knows how a protocol's answers say no

    def tell(self, client: str, device: str, tally: Tally, severity: str, title: str, action: str, detail: str, attack: str,
             counted: Optional[Counter[str]] = None, outcome: str = "", told_by: str = "") -> None:
        """An act; ``severity`` is that of an accepted one ("" is no finding),
        an empty ``action`` keeps it out of the list of acts."""
        said = outcome or str(tally).replace("accepted", self.word)
        each = counted if counted and (len(counted) > 3 or max(counted.values()) > 1) else {}  # else the detail says it all
        if action:
            self.actions.append(OtAction(tally.first, tally.packet, client, device, action, detail, said))
        if severity:
            self.anomalies.append(IndustrialAnomaly(
                severity=LOWER[severity] if tally.failed else severity, title=title + (" refused" if tally.failed else ""),
                description="; ".join(text for text in (detail, said) if text), src=client, dst=device, ts=tally.first or 0.0,
                attack="" if tally.failed else attack,
                evidence=[f"packet {tally.packet}"] + [
                    name + (f" ×{count:,}" if count > 1 else "") for name, count in Counter(each).most_common(8)],
                told_by=told_by))

    def note(self, client: str, device: str, tally: Tally, severity: str, title: str, detail: str, attack: str = "") -> None:
        """A finding about what was tried, told as it stands whatever the
        device answered."""
        no = sum(tally.refused.values())
        said = f"{plural(no, 'request')} refused: {some(tally.refused, 2)}" if no else ""
        self.anomalies.append(IndustrialAnomaly(
            severity, title, "; ".join(text for text in (detail, said) if text), client, device, tally.first or 0.0,
            attack=attack, evidence=[f"packet {tally.packet}"]))

    def in_order(self) -> list[OtAction]:
        return sorted(self.actions, key=lambda act: (act.ts is None, act.ts or 0.0, act.packet))


class Place(NamedTuple):
    """A point of a station; ``what`` it is called in the protocol. Where the
    points have names, both are texts: "LD0", "XCBR1.Pos"."""

    station: Any
    what: str = ""
    number: Any = 0


def places_text(protocol_word: str, places: Iterable[Place]) -> str:
    """"station 3 points 4600, 4601 +2, station 5"; without a word for the
    stations, "LD0/XCBR1.Pos, LD0/XCBR2.Pos"."""
    if not protocol_word:
        return some([f"{place.station}/{place.number}" if place.station else str(place.number) for place in places])
    by_station: dict[tuple[int, str], list[str]] = {}
    for place in places:
        by_station.setdefault((place.station, place.what), []).append(f"{place.number:d}")
    return some([f"{protocol_word} {station}" + (f" {what}{'s' if len(numbers) > 1 else ''} {some(numbers)}" if what else "")
                 for (station, what), numbers in by_station.items()], 2)


class PointOrders:
    """What was commanded at the points of stations, for the telecontrol
    protocols: an act for each command and value, a finding for each client,
    device and kind of command."""

    DONE = {"switch": "Point{} switched", "setpoint": "Setpoint{} written", "command": "Point{} commanded", "parameter": "Parameter{} written",
            "clock": "Clock set"}
    MANY = 20  # switched by one client: more than an operator at a screen does
    ROW, PACE = 8, 6.0  # so many in a row, each within so many seconds of the one before, all to the same state: nor is that one
    IN_VAIN = 10  # different stations or points that a device does not have

    def __init__(self, protocol: str, station: str = "station") -> None:
        self.protocol, self.station = protocol, station
        self.tallies: dict[tuple[tuple[str, str], str], tuple[Tally, dict[Place, int]]] = {}
        self.acts: dict[tuple, tuple[Tally, dict[Place, None]]] = {}
        self.selected: dict[tuple[str, str], dict[Place, Any]] = {}
        self.executed: dict[tuple[str, str], dict[Place, None]] = {}
        self.rows: dict[tuple[str, str], list[Any]] = {}  # [state, when the last point was commanded, points in this row, longest row]
        self.missing: dict[tuple[tuple[str, str], str], tuple[Tally, set[Place]]] = {}

    def settle(self, pair: tuple[str, str], about: str, value: str, places: list[Place], origin: Any, refusal: Optional[str], select: bool = False) -> None:
        """A command with its answer. ``about`` is "switch", "setpoint",
        "command" (either of them), "parameter", "reset" or "clock"."""
        if select:
            for place in places:
                self.selected.setdefault(pair, {}).setdefault(place, (origin, refusal))
            return
        if about in ("switch", "command"):
            self._in_a_row(pair, value, [place for place in places if place not in self.executed.get(pair, ())], origin[1])
        if about in ("switch", "setpoint", "command"):
            self.executed.setdefault(pair, {}).update(dict.fromkeys(places))
        tally, where = self.tallies.setdefault((pair, about), (Tally(), {}))
        tally.add(origin, refusal)
        act, points = self.acts.setdefault((pair, about, value if about != "clock" else "", places[0].station), (Tally(), {}))
        act.add(origin, refusal)
        for place in places:
            where[place] = where.get(place, 0) + 1
            points[place] = None

    def _in_a_row(self, pair: tuple[str, str], value: str, new: list[Place], ts: Optional[float]) -> None:
        """Follows how many points were commanded one after another, each for
        the first time: a program that goes through all of them does that."""
        row = self.rows.setdefault(pair, [value, ts, 0, 0])
        if not new or ts is None:
            return
        if value != row[0] or row[1] is None or not 0 <= ts - row[1] <= self.PACE:
            row[2] = 0
        row[0], row[1], row[2] = value, ts, row[2] + len(new)
        row[3] = max(row[3], row[2])

    def vain(self, pair: tuple[str, str], what: str, places: Iterable[Place], origin: Any, refusal: Optional[str]) -> None:
        """A request for ``what`` ("stations", "points") the device does not have."""
        tally, missing = self.missing.setdefault((pair, what), (Tally(), set()))
        tally.add(origin, refusal)
        missing.update(places)

    def targets(self) -> Counter[str]:
        """The points by how often they were commanded: "10.0.0.5 station 3 point 7"."""
        found: Counter[str] = Counter()
        for ((_client, device), about), (_tally, where) in self.tallies.items():
            if about != "clock":
                for place, count in where.items():
                    found[f"{device} {places_text(self.station, [place])}"] += count
        return found

    def tell(self, reader: "OtReader") -> None:
        acts = reader.acts
        reader.targets.update(self.targets())
        name = self.station.capitalize()
        for (pair, about, value, _station), (tally, points) in self.acts.items():
            action = self.DONE[about].format("s" if len(points) > 1 else "") if about in self.DONE else f"{name} restarted"
            acts.tell(*pair, tally, "", "", action, ": ".join(filter(None, (places_text(self.station, points), value))), "")
        for (pair, about), (tally, where) in self.tallies.items():
            shown = places_text(self.station, sorted(where, key=lambda place: -where[place]))
            if tally.asked > 1:
                shown += f": {plural(tally.asked, 'command')}"
            counted = Counter({places_text(self.station, [place]): count for place, count in where.items()})
            points = len(self.executed.get(pair, ()))
            if about in ("switch", "command") and points >= self.MANY:
                acts.tell(*pair, tally, "HIGH", f"Many points {about}ed over {self.protocol}", "",
                          f"{points:,} points, more than an operator at a screen does: {shown}", "T0831", counted)
                continue
            if about in ("switch", "command") and self.rows[pair][3] >= self.ROW:
                acts.tell(*pair, tally, "HIGH", f"Points {about}ed one after another over {self.protocol}", "",
                          f"{self.rows[pair][3]} in a row, at the pace of a program: {shown}", "T0806", counted)
                continue
            severity, title, attack = {
                "switch": ("MEDIUM", "Points switched", "T1692.001"), "setpoint": ("MEDIUM", "Setpoints written", "T0836"),
                "command": ("MEDIUM", "Points commanded", "T1692.001"),
                "parameter": ("MEDIUM", "Parameters written", "T0836"), "reset": ("HIGH", f"{name} restarted", "T0816"),
                "clock": ("LOW", f"{name} clock set", ""),
            }[about]
            acts.tell(*pair, tally, severity, f"{title} over {self.protocol}", "", shown, attack, counted)
        for pair, armed in self.selected.items():
            idle = [place for place in armed if place not in self.executed.get(pair, ())]
            if idle:
                tally = Tally()
                for place in idle:
                    tally.add(*armed[place])
                acts.tell(*pair, tally, "LOW", f"Points armed, not switched, over {self.protocol}", "Points armed", places_text(self.station, idle), "")
        for (pair, what), (tally, missing) in self.missing.items():
            if len(missing) >= self.IN_VAIN:
                acts.note(*pair, tally, "MEDIUM", f"{self.protocol} {what} tried in vain", f"{len(missing):,} {what} that the device does not have",
                          "T0861" if what == "points" else "T0846")


class Talk(NamedTuple):
    """A client at a device; ``client_port`` tells its connections apart."""

    client: str
    client_port: int
    server: str
    port: int

    @property
    def pair(self) -> tuple[str, str]:
        return self.client, self.server

    def turned(self) -> "Talk":
        """Seen from the other end, which may ask as well."""
        return Talk(self.server, self.port, self.client, self.client_port)


class Foreign:
    """Bytes of a connection that belong to no message of its protocol."""

    __slots__ = ("asked", "answered", "opening", "origin")

    def __init__(self) -> None:
        self.asked = self.answered = 0
        self.opening = b""
        self.origin: Any = (0, None)

    def add(self, data: bytes, asks: bool, origin: Any) -> None:
        if not self.opening:
            self.opening, self.origin = data[:64], origin
        if asks:
            self.asked += len(data)
        else:
            self.answered += len(data)

    def speaks(self) -> str:
        """The protocol that the bytes belong to instead: its name, "unknown"
        when both sides spoke one that is not known, "" when they are more
        likely messages gone wrong, or a try that nobody answered in kind."""
        from .tls_wire import spoken_by

        what = spoken_by(self.opening)
        return what if what != "unknown" or self.asked and self.answered else ""


def foreign_anomalies(protocol: str, connections: Iterable[tuple[Talk, Foreign, bool]], tls: bool = False) -> list[IndustrialAnomaly]:
    """What the ports of a protocol carried besides it; with each connection
    whether it carried the protocol, too. ``tls`` when that is no stranger
    there."""
    broken: dict[tuple[str, str], Foreign] = {}
    others: dict[tuple[str, str, int, str], Foreign] = {}
    for talk, foreign, speaks in connections:
        what = foreign.speaks()
        if tls and what == "TLS":
            continue
        ours = speaks or not what
        total = broken.setdefault(talk.pair, Foreign()) if ours else others.setdefault((*talk.pair, talk.port, what), Foreign())
        total.add(foreign.opening, True, foreign.origin)
        total.asked += foreign.asked + foreign.answered - len(foreign.opening)
    return [IndustrialAnomaly(
        "LOW", f"Malformed {protocol} messages", f"{plural(foreign.asked, 'byte')} outside any {protocol} message", *pair,
        foreign.origin[1] or 0.0, evidence=[f"packet {foreign.origin[0]}"]) for pair, foreign in broken.items()] + [IndustrialAnomaly(
            "MEDIUM", f"Something other than {protocol} on port {port}", "a protocol that is not known" if what == "unknown" else what,
            client, server, foreign.origin[1] or 0.0, attack="T1571", evidence=[f"packet {foreign.origin[0]}"])
            for (client, server, port, what), foreign in others.items()]


class _Unrelated(Foreign):
    """What a port that the protocol shares with others carried for them."""

    def speaks(self) -> str:
        return "another protocol"


class OtReader:
    """A protocol read message by message, each direction in the order it was
    sent. :func:`.industrial_helpers.analyze_port_protocol` hands it the
    packets; a subclass says how long a message is (:meth:`size`, as for
    :class:`.tcp_order.Messages`), what one means (:meth:`message`), and at
    the end what is worth telling (:meth:`tell`)."""

    home: frozenset[int] = frozenset()  # ports where nothing but the protocol belongs
    shared: frozenset[int] = frozenset()  # ports of others as well: what is not the protocol's there doesn't count, nor is it told
    by_port = False  # whose port is the protocol's is the device; :meth:`role` is for packets between two such ports
    tls = False  # the protocol protects itself with TLS on these very ports
    one_port = 0  # a device that is asked on this port answers, and is asked again, on others

    def __init__(self) -> None:
        self.acts = Acts()
        self.operations: dict[str, OtOperation] = {}
        self.targets: Counter[str] = Counter()  # what was written to or switched: "10.0.0.5 register 40"
        self.values = Values()  # of the process, by (device, place in words)
        self.foreign: dict[Talk, Foreign] = {}
        self.spoken: set[Talk] = set()  # connections that carried whole messages
        self._late: Counter[str] = Counter()  # names of messages that other packets than their own brought to light
        self._artifacts: dict[tuple[str, str, str, str], IndustrialArtifact] = {}
        self._streams = Directions(lambda: Messages(self.size))

    def size(self, data: bytes) -> Optional[int]:
        raise NotImplementedError

    def ours(self, data: bytes) -> bool:
        """Whether bytes open a message of the protocol, for one that shares
        its connections with another (``within`` of the engine)."""
        return True

    def begun(self, payload: bytes, talk: Talk, asks: bool) -> bool:
        """Whether a packet holds a part of such a message."""
        return self.ours(payload) or self.ours(self._streams.begun((talk, asks)))

    def role(self, payload: bytes) -> Optional[bool]:
        """Whether what a packet says makes its sender the client (or, False,
        the device); None leaves that to the ports."""
        return None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        """The names under which the message counts. ``asks`` when the client
        sent it; ``origin`` is the number and time of its packet."""
        raise NotImplementedError

    def misread(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> None:
        """Bytes that are no message, or one with nothing sensible in it."""
        if talk.port in self.home:
            self.foreign.setdefault(talk, Foreign()).add(raw, asks, origin)
        elif talk.port in self.shared:
            self.foreign.setdefault(talk, _Unrelated())

    def tell(self) -> None:
        """Say with ``self.acts`` what was done to the devices."""

    def gap(self, talk: Talk, asks: bool) -> None:
        """What one side says from here on doesn't go on from what it said
        before: bytes are missing, or a connection began."""

    def begins(self, talk: Talk) -> None:
        """A client opens a connection, perhaps on ports that it used before."""

    def operation(self, name: str, kind: str, talk: Talk, refusal: Optional[str], origin: Any = (0, None)) -> None:
        self.operations.setdefault(name, OtOperation(name, kind)).add(talk.client, talk.server, refusal, origin[1])

    def artifact(self, kind: str, text: str, src: str, dst: str, origin: Any) -> None:
        """What a device says about itself ("device"), or something else seen
        in the messages; each once for a flow."""
        if text and len(self._artifacts) < 10_000:
            self._artifacts.setdefault((kind, text, src, dst), IndustrialArtifact(kind, text, src, dst, origin[1] or 0.0))

    def opened(self, talk: Talk, asks: bool, seq: int) -> None:
        """A SYN: another connection on these ports, unless it was only sent
        or captured twice."""
        if (left := self._streams.renews((talk, asks), seq)) is not None:
            self._read(left)
            self.gap(talk, asks)
            if asks:
                self.begins(talk)

    @property
    def waiting(self) -> bool:
        """Whether a segment is held back for one that has not come."""
        return bool(self._streams.waiting)

    def acknowledged(self, talk: Talk, asks: bool, ack: int) -> None:
        """The sender of a packet has all that the other side sent before ``ack``."""
        self._read(self._streams.acknowledged((talk, not asks), ack))

    def feed(self, payload: bytes, talk: Talk, asks: bool, origin: Any, seq: Optional[int], lost: int) -> list[str]:
        """A payload; ``seq`` is None for a datagram, which holds whole messages."""
        if seq is not None:
            return self._read(self._streams.feed((talk, asks), seq, payload, lost, origin), (talk, asks))
        datagram = Messages(self.size)
        datagram.key = key = talk, asks
        pieces = datagram.feed(0, payload, lost, origin)
        if datagram.buffer and not lost:  # part of a message, and nothing can follow it
            pieces.append(Piece(bytes(datagram.buffer), False, key, origin))
        return self._read(pieces, key)

    def _read(self, pieces: Iterable[Piece], key: Any = None) -> list[str]:
        """Returns the names of the messages that went the way of ``key``."""
        names: list[str] = []
        for data, whole, (talk, asks), origin in pieces:
            if whole:
                self.spoken.add(talk)
                said = self.message(data or b"", talk, asks, origin)
                if (talk, asks) == key:
                    names += said
                else:
                    self._late.update(said)
            elif data is None:
                self.gap(talk, asks)
            else:
                self.misread(data, talk, asks, origin)
        return names

    def disown(self, analysis: "IndustrialAnalysis") -> None:
        """Take out what was counted for the protocol because of its port but
        turned out to speak something else. A datagram's port can be anyone's,
        so there nothing counts, nor is told, where a device never spoke it."""
        for talk, _asks in self._streams:  # what began on a shared port, but never became a message
            if talk.port in self.shared and talk not in self.spoken:
                self.foreign.setdefault(talk, _Unrelated())
        proven = {(talk.server, talk.port) for talk in self.spoken}
        datagrams = {(flow.client, flow.server, flow.port) for flow in analysis.flows if flow.transport == "UDP"} - {
            (flow.client, flow.server, flow.port) for flow in analysis.flows if flow.transport != "UDP"}
        strangers: dict[tuple[str, str, int], bool] = {}
        for talk in {**self.foreign, **dict.fromkeys(self.spoken)}:
            ends = talk.client, talk.server, talk.port
            anyones = ends in datagrams and ends[1:] not in proven
            stranger = talk not in self.spoken and (anyones or self.foreign[talk].speaks() not in ("", "TLS" if self.tls else ""))
            strangers[ends] = strangers.get(ends, True) and stranger
            if anyones or type(self.foreign.get(talk)) is _Unrelated:
                del self.foreign[talk]
        for flow in [flow for flow in analysis.flows if strangers.get((flow.client, flow.server, flow.port))]:
            analysis.flows.remove(flow)
            analysis.protocol_packets -= flow.packets
            analysis.protocol_bytes -= flow.bytes
            for hosts, name in ((analysis.client_ips, flow.client), (analysis.server_ips, flow.server)):
                hosts[name] -= flow.packets
                if hosts[name] <= 0:
                    del hosts[name]

    def finish(self, analysis: "IndustrialAnalysis") -> None:
        self._read(sorted(self._streams.finish(), key=lambda piece: piece.origin[0]))
        self.tell()
        analysis.commands.update(self._late)
        analysis.operations = sorted(self.operations.values(), key=lambda row: (-row.request_count, row.name))
        analysis.actions = self.acts.in_order()
        analysis.targets = self.targets
        analysis.values, analysis.value_writes = self.values.rows(), self.values.writes
        if self.values.full:
            analysis.errors.append("Not all process values could be kept (PCAPPER_MAX_VALUE_CHANGES).")
        if self.tls:
            sealed = Counter(talk.pair for talk, foreign in self.foreign.items() if talk not in self.spoken and foreign.speaks() == "TLS")
            analysis.errors += [f"{plural(count, f'{analysis.protocol} connection')} between {client} and {device} not read: encrypted (TLS)."
                                for (client, device), count in sealed.items()]
        analysis.artifacts += self._artifacts.values()
        analysis.anomalies = self.acts.anomalies + analysis.anomalies + foreign_anomalies(
            analysis.protocol, [(talk, foreign, talk in self.spoken) for talk, foreign in self.foreign.items() if type(foreign) is not _Unrelated], self.tls)


class Identities:
    """What the devices say about themselves, one line for each address, and
    for each ``part`` of it: a gateway speaks for the devices behind it."""

    order: tuple[str, ...] = ()  # of the facts in it; the others stand behind as they came

    def __init__(self) -> None:
        self.facts: dict[Any, dict[str, str]] = {}  # by address, or (address, part)
        self.heard: dict[Any, tuple[str, Any]] = {}  # who was told first, and when

    def learn(self, address: str, what: str, text: str, to: str, origin: Any, part: str = "") -> None:
        if text and (is_unicast_host_ip(address) or not is_valid_ip(address)):  # else everyone's address stands as the sender's
            who = (address, part) if part else address
            self.facts.setdefault(who, {})[what] = text
            self.heard.setdefault(who, (to, origin))

    def tell(self, reader: OtReader) -> None:
        for who, (to, origin) in self.heard.items():
            address, part = who if isinstance(who, tuple) else (who, "")
            facts = self.facts[who]
            named = [facts[what] for what in self.order if what in facts]
            text = ", ".join(named + [text for what, text in facts.items() if what not in self.order])
            reader.artifact("device", f"{part}: {text}" if part else text, address, to, origin)


class Lookers:
    """Clients that ask devices who they are or what they offer. One that does
    nothing else takes stock of them."""

    def __init__(self) -> None:
        self.asked: dict[str, tuple[Tally, Counter[str]]] = {}  # by client: the questions, and to whom
        self.busy: set[str] = set()  # clients that did something else, too
        self.besides: dict[str, str] = {}  # by client: what it did that makes no difference

    def ask(self, talk: Talk, origin: Any) -> None:
        tally, devices = self.asked.setdefault(talk.client, (Tally(), Counter()))
        tally.add(origin, SENT)
        devices[talk.server] += 1

    def tell(self, acts: Acts, title: str, what: str = "who they are") -> None:
        for client, (tally, devices) in self.asked.items():
            if client not in self.busy:
                acts.anomalies.append(IndustrialAnomaly(
                    "MEDIUM", title, f"{plural(tally.asked, 'request')} {what}; {self.besides.get(client, 'this client did nothing else')}", client,
                    "" if len(devices) > 1 else next(iter(devices)), tally.first or 0.0, attack="T0888", evidence=[f"packet {tally.packet}"],
                    top_destinations=devices.most_common() if len(devices) > 1 else []))


class Act(NamedTuple):
    """What a request does to a device, and how that is told: ``severity`` is
    that of an accepted one ("" is no finding), ``action`` its name among the
    changes ("" is none), ``told_by`` the report that raises the finding."""

    severity: str
    title: str
    action: str
    attack: str = ""
    told_by: str = ""


# A controller is stopped or started: told together, by Exchanges.tell().
STOPPED, STARTED = Act("", "", "Controller stopped"), Act("", "", "Controller started")


# Acts whose detail says how, not where.
_NOT_AT_A_PLACE = frozenset({"Clock set", "Controller started", "Controller stopped", "Device restarted", "Device silenced", "Mode changed"})


class Password(str):
    """What a client shows to be let in: the ``about`` of a request."""

    user = ""  # whose it is
    hidden = False  # only its encrypted form was seen, which is another one every time

    @classmethod
    def of(cls, user: str, secret: Optional[str]) -> "Password":
        """The password of an account; None for a hidden one."""
        password = cls(secret or "")
        password.user, password.hidden = user, secret is None
        return password


class _Shown:
    """The passwords that a client showed to a device."""

    __slots__ = ("tally", "all", "vain", "refused", "accepted")

    def __init__(self) -> None:
        self.tally = Tally()
        self.all: set[tuple[str, str]] = set()  # each account with each password
        self.vain: set[tuple[str, str]] = set()
        self.refused: Counter[tuple[str, bool, str]] = Counter()  # the account, whether its password was hidden, and what the device said
        self.accepted: set[str] = set()


class Passwords:
    """The passwords that clients showed to devices. Different ones are
    guesses, the same one again and again is a job with a wrong setting. None
    is ever written out here: ``--creds`` lists them."""

    GUESSES, MANY = 10, 5  # different ones; accounts or devices that refuse them: as in :mod:`.creds`

    def __init__(self) -> None:
        self._shown: dict[str, dict[str, _Shown]] = {}  # by client and device

    def show(self, client: str, device: str, password: Password, origin: Any, refusal: Optional[str]) -> None:
        row = self._shown.setdefault(client, {}).setdefault(device, _Shown())
        row.tally.add(origin, refusal)
        row.all.add((password.user, str(password)))
        if refusal or refusal is None:
            row.vain.add((password.user, str(password)))
        else:
            row.accepted.add(password.user)
        if refusal:
            row.refused[password.user, password.hidden, refusal] += 1

    def tell(self, acts: Acts, protocol: str, wrong: Iterable[str]) -> None:
        """``wrong`` is what a device says to a password that is not right.
        One password without an answer is no guess: each device may have one
        of its own."""
        wrong = frozenset(wrong)
        for client, devices in self._shown.items():
            refusing = {device: row for device, row in devices.items() if any(no in wrong for _user, _hidden, no in row.refused)}
            tried = {device: row for device, row in devices.items() if device in refusing or len(row.vain) > 1}
            vain: set[tuple[str, str]] = set().union(*(row.vain for row in tried.values()))
            accounts = {user for row in refusing.values() for user, _hidden, no in row.refused if no in wrong}
            guessing = max(Counter(user for user, _password in vain).values(), default=0) >= self.GUESSES \
                or len(vain) >= self.GUESSES and len(accounts) < self.MANY
            if not guessing and max(len(accounts), len(refusing)) < self.MANY:
                for device, row in refusing.items():
                    often = any(hidden and no in wrong and count >= self.GUESSES for (_user, hidden, no), count in row.refused.items())
                    self._note(acts, client, {device: row}, *(("MEDIUM", f"{protocol} password refused many times", "T1110") if often else
                                                              ("LOW", f"{protocol} password refused", "")))
                continue
            won = sum(len(row.accepted) for row in tried.values())
            self._note(acts, client, tried, "CRITICAL" if won else "HIGH",
                       f"{protocol} password {'guessing' if guessing else 'spraying'}" + (", one accepted" if won == 1 else ", several accepted" if won else ""),
                       "T1110.001" if guessing else "T1110.003")

    @staticmethod
    def _note(acts: Acts, client: str, tried: dict[str, _Shown], severity: str, title: str, attack: str) -> None:
        total, shown = Tally(), set().union(*(row.all for row in tried.values()))
        for row in tried.values():
            total.join(row.tally)
        passwords, accounts = {password for _user, password in shown}, sorted({user for user, _password in shown if user})
        hidden = any(hidden for row in tried.values() for _user, hidden, _no in row.refused)
        texts = ["" if hidden else f"{len(passwords):,} different passwords" if len(passwords) > 1 else
                 "" if total.asked == 1 else "one password" if len(tried) > 1 or len(accounts) > 1 else "always the same password"]
        if accounts:
            texts.append(f"for {len(accounts):,} accounts" if len(accounts) > 1 else f'for "{accounts[0]}"')
        if len(tried) > 1:
            texts.append(f"at {len(tried):,} devices")
        text = " ".join(filter(None, texts)) + ("; encrypted, so they may differ" if hidden and total.asked > 1 else "")
        devices = Counter({device: row.tally.asked for device, row in tried.items()})
        acts.anomalies.append(IndustrialAnomaly(
            severity, title, "; ".join(part for part in (text, str(total)) if part), client, next(iter(tried)) if len(tried) == 1 else "",
            total.first or 0.0, attack=attack,
            evidence=[f"packet {total.packet}"] + ([f"{device}: {tried[device].tally}" for device, _count in devices.most_common(8)] if len(tried) > 1 else []),
            top_destinations=devices.most_common() if len(tried) > 1 else []))


class _Asked(NamedTuple):
    name: str
    kind: str
    act: Optional[Act]
    detail: str
    origin: Any
    about: Any = None  # what the module needs to read the answer


class Exchanges(OtReader):
    """A protocol of requests and answers. Its :meth:`message` calls
    :meth:`asked` for the one and :meth:`answered` for the other, with the
    number that belongs to both."""

    WAITING, OPEN = 50_000, 1_000  # requests whose answer may still come: of all connections, of one
    IN_VAIN = 8  # different commands a device does not have: more than a wrong setting
    unknown: frozenset[str] = frozenset()  # the refusals that say so
    ADDRESSES_IN_VAIN = 10
    wrong: frozenset[str] = frozenset()  # the refusals of a password
    absent: frozenset[str] = frozenset()  # the refusals that say a device has no such address
    protocol = ""

    def __init__(self) -> None:
        super().__init__()
        self._vain: dict[tuple[str, str], tuple[Tally, dict[str, None]]] = {}
        self._nowhere: dict[tuple[str, str], tuple[Tally, dict[str, None]]] = {}
        self._waiting: dict[Talk, dict[Any, _Asked]] = {}  # by connection and number
        self._open = 0  # all of them
        self._told: dict[tuple[str, str, Act], tuple[Tally, Counter[str]]] = {}
        self._passwords = Passwords()

    def asked(self, talk: Talk, number: Any, name: str, kind: str, origin: Any, act: Optional[Act] = None, detail: str = "",
              about: Any = None) -> None:
        """A request; ``detail`` is what it goes to, and behind ": " the
        value. One without a name is a part of another, which counts alone."""
        waiting = self._taken(talk, number)
        if waiting is not None:
            self._settle(talk, waiting, None)
        else:
            full = talk if len(self._waiting.get(talk, ())) >= self.OPEN else next(iter(self._waiting)) if self._open >= self.WAITING else None
            if full is not None:
                self.answered(full, next(iter(self._waiting[full])), None)
        self._waiting.setdefault(talk, {})[number] = _Asked(name, kind, act, detail, origin, about)
        self._open += 1

    def waits(self, talk: Talk, number: Any) -> Optional[_Asked]:
        """The request with this number when its answer has not come yet."""
        return self._waiting.get(talk, {}).get(number)

    def open_numbers(self, talk: Talk) -> list[Any]:
        """Those of a connection's requests that wait for their answers."""
        return list(self._waiting.get(talk, ()))

    def _taken(self, talk: Talk, number: Any) -> Optional[_Asked]:
        numbers = self._waiting.get(talk)
        request = numbers.pop(number, None) if numbers else None
        if request is not None:
            self._open -= 1
            if not numbers:
                del self._waiting[talk]
        return request

    def begins(self, talk: Talk) -> None:
        self.dropped(talk, None)  # nobody answers any more what was asked before

    def dropped(self, talk: Talk, refusal: Optional[str]) -> None:
        """The connection ends, and with it all that is still open."""
        for number in self.open_numbers(talk):
            self.answered(talk, number, refusal)

    def answered(self, talk: Talk, number: Any, refusal: Optional[str] = "") -> Optional[_Asked]:
        """The request that was answered, None when it was not captured."""
        request = self._taken(talk, number)
        if request is not None:
            self._settle(talk, request, refusal)
        return request

    def answered_each(self, talk: Talk, number: Any, refusal: str, results: list[str]) -> Optional[_Asked]:
        """The answer to a request whose parts, asked as (number, 0),
        (number, 1) and so on, have a result each."""
        index = 0
        while self.waits(talk, (number, index)) is not None:
            self.answered(talk, (number, index), refusal or (results[index] if index < len(results) else ""))
            index += 1
        return self.answered(talk, number, refusal or next(filter(None, results), ""))

    def done(self, talk: Talk, name: str, kind: str, origin: Any, act: Optional[Act] = None, detail: str = "", refusal: Optional[str] = SENT,
             about: Any = None) -> None:
        """A request that asks for no answer, or whose answer is known at once."""
        self._settle(talk, _Asked(name, kind, act, detail, origin, about), refusal)

    def nowhere(self, talk: Talk, place: str, refusal: str, origin: Any) -> None:
        """An address that the device does not have."""
        tally, places = self._nowhere.setdefault(talk.pair, (Tally(), {}))
        tally.add(origin, refusal)
        if len(places) < 1_000:
            places[place] = None

    def _settle(self, talk: Talk, request: _Asked, refusal: Optional[str]) -> None:
        if request.name:
            self.operation(request.name, request.kind, talk, refusal, request.origin)
            if refusal in self.unknown:
                tally, names = self._vain.setdefault(talk.pair, (Tally(), {}))
                tally.add(request.origin, refusal)
                names[request.name] = None
        if isinstance(request.about, Password):
            self._passwords.show(*talk.pair, request.about, request.origin, refusal)
        if refusal in self.absent and request.detail:
            self.nowhere(talk, request.detail.partition(": ")[0], refusal, request.origin)
        if request.act is not None:
            tally, details = self._told.setdefault((*talk.pair, request.act), (Tally(), Counter()))
            tally.add(request.origin, refusal)
            if request.detail:
                details[request.detail] += 1
                if request.kind in ("control", "write") and request.act.action not in _NOT_AT_A_PLACE:
                    self.targets[f"{talk.server} {request.detail.partition(': ')[0]}"] += 1

    def _give_up(self) -> None:
        """No answer comes any more."""
        for talk in list(self._waiting):
            self.dropped(talk, None)

    def tell(self) -> None:
        self._give_up()
        self._passwords.tell(self.acts, self.protocol, self.wrong)
        for (client, device, act), (tally, details) in self._told.items():
            self.acts.tell(client, device, tally, act.severity, act.title, act.action, some(details), act.attack, details, told_by=act.told_by)
        for client, device in dict.fromkeys((client, device) for client, device, act in self._told if act in (STOPPED, STARTED)):
            self._modes_told(client, device)
        for pair, (tally, names) in self._vain.items():
            if len(names) >= self.IN_VAIN:
                self.acts.note(*pair, tally, "MEDIUM", f"{self.protocol} commands tried in vain",
                               f"{len(names):,} commands that the device does not have", "T0888")
        for pair, (tally, places) in self._nowhere.items():
            if len(places) >= self.ADDRESSES_IN_VAIN:
                self.acts.note(*pair, tally, "MEDIUM", f"{self.protocol} addresses tried in vain",
                               f"{len(places):,} addresses that the device does not have: {some(places)}", "T0861")

    def _modes_told(self, client: str, device: str) -> None:
        """One finding for a stop and the start that ends it."""
        rows = [(*self._told[client, device, act], word) for act, word in ((STOPPED, "stopped"), (STARTED, "started"))
                if (client, device, act) in self._told]
        done = sorted([row for row in rows if not row[0].failed] or rows, key=lambda row: row[0].packet)
        total = Tally()
        for tally, _details, _word in done:
            total.join(tally)
        if total.asked == len(done) and total.asked in (total.accepted, total.sent):  # one stop, one start
            total.asked, total.accepted, total.sent = 1, min(total.accepted, 1), min(total.sent, 1)
        texts = [some(details) for _tally, details, _word in done if details]
        stopped, started = done[0][0].first, done[-1][0].first
        if len(done) == 2 and done[0][2] == "stopped" and stopped is not None and started is not None:
            texts.insert(0, f"stopped for {format_duration(started - stopped)}")
        self.acts.tell(client, device, total, "HIGH", f"Controller {' and '.join(word for *_rest, word in done)} over {self.protocol}", "",
                       ", then ".join(texts), "T0858")
