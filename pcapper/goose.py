"""IEC 61850 GOOSE: which device publishes what, how its states change, and
messages that the publisher can't have sent.

A publisher repeats a message with a rising sequence number (sqNum) until a
value changes; then the state number (stNum) rises by one and the sequence
number begins again (IEC 61850-8-1). Whoever sends in its name falls out of
that order: the publisher goes on as if nothing had been. The routed form,
R-GOOSE (IEC 61850-90-5), carries the same messages in UDP, signed.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, NamedTuple, Optional

from .industrial_helpers import IndustrialAnomaly, IndustrialFlow, exposure_anomaly, unusual_port_anomalies
from .lite import UNSUPPORTED, LitePacket
from .mms_wire import data_text, integer, read_tlv, tlvs
from .pcap_cache import PassStats, PcapMeta, frame_number, iter_packets
from .utils import env_int, format_duration, memoize_analysis, plural, some, text_of, time_of, transport_of

GOOSE_ETHERTYPE = 0x88B8
RGOOSE_PORT = 102  # over UDP
_VLAN = (b"\x81\x00", b"\x88\xa8", b"\x91\x00")
_COPY = 0.05  # seconds in which the same message once more is a copy: seen on two paths, or captured twice
_LOST = 100  # states that a capture may lack, but for a publisher that nobody heard for long
_MANY = 10  # copies of each message
_FLOOD, _FLOOD_RATE = 1_000, 100  # messages, and messages a second: more than the quickest repetition of a state lasts
_HABIT = 3  # changes of value without a new state: a data set of measured values, which are not told as states
_MOST_CHANGES = env_int("PCAPPER_MAX_GOOSE_CHANGES", 20_000, minimum=1)


# ---- the routed form ---------------------------------------------------------------


_SESSIONS = {0xA0: "tunnelled", 0xA1: "GOOSE", 0xA2: "SV", 0xA3: "management"}
_GOOSE, _SV, _TUNNELLED, _MANAGEMENT = 0x81, 0x82, 0x83, 0x84


class RGooseApdu(NamedTuple):
    tag: int
    app_id: int
    apdu: bytes


class RGooseSession(NamedTuple):
    """What a datagram of IEC 61850-90-5 holds."""

    session_id: int
    spdu_number: int
    key_id: int
    apdus: tuple[RGooseApdu, ...]
    signature: bytes
    encrypted: bool


def parse_rgoose(payload: bytes) -> Optional[RGooseSession]:
    """A datagram of IEC 61850-90-5, None when it is none. The lengths in it
    must account for every byte; layout as in Wireshark's dissector."""
    if len(payload) < 31 or payload[:2] != b"\x01\x40" or payload[2] not in _SESSIONS or payload[4] != 0x80:
        return None
    start = 27 + payload[26] + 4  # behind the initialization vector and the length of what follows
    end = start + int.from_bytes(payload[start - 4:start], "big")
    if start > len(payload) or end > len(payload):
        return None
    tail = payload[end:]
    if tail and (tail[0] != 0x85 or len(tail) < 2 or tail[1] + 2 != len(tail)):
        return None
    apdus, at = [], start
    while at + 6 <= end and payload[at] in (_GOOSE, _SV, _TUNNELLED, _MANAGEMENT):
        body = at + 6
        # Some count the two bytes of the length in it: the message itself says how long it is.
        tag, _value, stop = read_tlv(payload[body:end], 0) if payload[at] in (_GOOSE, _SV) else (None, b"", 0)
        length = int.from_bytes(payload[at + 4:at + 6], "big")
        stop = body + stop if tag is not None else body + length if body + length <= end else end
        apdus.append(RGooseApdu(payload[at], int.from_bytes(payload[at + 2:at + 4], "big"), bytes(payload[body:stop])))
        at = stop
    return RGooseSession(payload[2], int.from_bytes(payload[10:14], "big"), int.from_bytes(payload[22:26], "big"), tuple(apdus), bytes(tail[2:]),
                         bool(payload[26]) and at != end)


def _routed(pkt: object) -> Optional[tuple[RGooseSession, str, str, int]]:
    """The session in a UDP datagram, with who sent it to whom on which port."""
    if type(pkt) is LitePacket:
        l4 = pkt.lite_l4()
        if l4 is None or l4 is not UNSUPPORTED and (l4[0] or pkt.original[l4[7]:l4[7] + 2] != b"\x01\x40"):
            return None
    found = transport_of(pkt)
    if found is None or found[0] or found[7][:2] != b"\x01\x40":
        return None
    session = parse_rgoose(found[7])
    return (session, found[1], found[2], found[4]) if session is not None else None


# ---- a message ---------------------------------------------------------------------


class GooseMessage(NamedTuple):
    control_block: str
    app_id: int
    ttl: float  # seconds within which the next one has to come
    dataset: str
    state: int
    number: int
    simulated: bool
    revision: int
    uncommissioned: bool
    data: bytes


def parse_goose(payload: bytes) -> Optional[GooseMessage]:
    """The message behind the EtherType: APPID, length, two reserved words,
    then the PDU. None when it isn't whole."""
    size = int.from_bytes(payload[2:4], "big")
    if len(payload) < 8 or not 8 <= size <= len(payload):
        return None
    return _message(int.from_bytes(payload[:2], "big"), payload[8:size])


def _message(app_id: int, pdu: bytes) -> Optional[GooseMessage]:
    tag, body, _end = read_tlv(pdu, 0)
    if tag != 0x61:
        return None
    said = dict(tlvs(body))
    state, number = integer(said.get(0x85, b""), False), integer(said.get(0x86, b""), False)
    if state is None or number is None or 0xAB not in said:
        return None
    return GooseMessage(
        text_of(said.get(0x80, b"")).strip("\0"), app_id, (integer(said.get(0x81, b""), False) or 0) / 1000, text_of(said.get(0x82, b"")).strip("\0"),
        state, number, any(said.get(0x87, b"")), integer(said.get(0x88, b""), False) or 0, any(said.get(0x89, b"")), said[0xAB])


def entries(data: bytes) -> list[str]:
    """The values of a data set, in order; a structure is one of them."""
    return [data_text(tag, value) for tag, value in tlvs(data)]


def _changed(old: bytes, new: bytes) -> str:
    """"entry 3: off -> on"; the data set has no names on the wire."""
    before, after = entries(old), entries(new)
    if len(before) != len(after):
        return f"{plural(len(before), 'entry', 'entries')} -> {len(after)}"
    return some([f"entry {index}: {was} -> {now}" for index, (was, now) in enumerate(zip(before, after), 1) if was != now]) or "the same values"


# ---- what the analysis finds --------------------------------------------------------


@dataclass
class GoosePublisher:
    """A control block, and who publishes it."""

    control_block: str
    publisher: str
    group: str
    app_id: str
    dataset: str
    marks: str = ""  # "simulated", "routed"
    frames: int = 0
    change_count: int = 0
    missing_count: int = 0  # messages that the capture lacks, by their numbers
    min_state: int = 0
    max_state: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    values: list[str] = field(default_factory=list)  # the last ones
    copy_count: int = 0  # messages that came once more within a moment, which ``frames`` leaves out


@dataclass
class GooseChange:
    ts: Optional[float]
    packet: int
    publisher: str
    control_block: str
    state: str
    what: str


@dataclass
class RoutedGoose:
    publisher: str
    group: str
    port: str
    messages: int = 0
    signed_count: int = 0
    encrypted_count: int = 0
    sv_count: int = 0
    key_ids: list[str] = field(default_factory=list)


@dataclass
class GooseSummary:
    path: Path
    total_packets: int = 0
    goose_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None
    publishers: list[GoosePublisher] = field(default_factory=list)
    changes: list[GooseChange] = field(default_factory=list)
    routed: list[RoutedGoose] = field(default_factory=list)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class _Seen(NamedTuple):
    """One message where it was captured."""

    said: GooseMessage
    packet: int
    ts: Optional[float]


class _Line:
    """Messages that follow each other as those of one sender do."""

    def __init__(self, seen: _Seen, what: str = "") -> None:
        self.first = self.last = seen
        self.what = what  # is other in its first message than in the one before
        self.begins = seen.said.number  # the lowest number of the present state
        self.frames, self.missing = 1, 0
        self.numbers: OrderedDict[tuple[int, int], tuple[bytes, Optional[float]]] = OrderedDict()
        self._note(seen)
        self.changes: list[tuple[_Seen, str]] = []  # of state, with what else changed
        self.before: Optional[tuple[_Seen, int, int]] = None  # the last message of the state before, the frames and the changes until then
        self.foreign = False
        self.pending: Optional[tuple[_Seen, bytes]] = None  # values that changed inside a state, and what they were
        self.reverted: list[_Seen] = []
        self.kept: list[_Seen] = []
        self.twins: list[_Seen] = []
        self.copies, self.copied = 0, seen.ts  # messages that came once more within a moment; when the last did
        self.leap: Optional[tuple[_Seen, _Seen, int, int]] = None  # the message before one that skipped numbers, that one, what was missing until then, and
        self.strays: list[_Seen] = []  # ... how many went on from the former: then it wasn't the publisher's
        self.span: tuple[Optional[float], Optional[float]] = (seen.ts, seen.ts)

    def _note(self, seen: _Seen) -> None:
        self.numbers[seen.said.state, seen.said.number] = seen.said.data, seen.ts
        if len(self.numbers) > 8_192:
            self.numbers.popitem(last=False)

    def takes(self, seen: _Seen) -> str:
        """How a message goes on from the line: "next", "change", "copy",
        "late", "twin", or "" when it does not."""
        said, last = seen.said, self.last.said
        if said.state == last.state:
            if said.number > last.number:
                return "next"
            known = self.numbers.get((said.state, said.number))
            if known is None:
                return "late" if self.begins < said.number else ""
            if known[0] != said.data:
                return "twin" if said.number == last.number else ""
            soon = seen.ts is None or known[1] is None or abs(seen.ts - known[1]) <= _COPY
            return "copy" if soon or said.number == last.number and (self.frames == 1 or self.twins) else ""
        silent = seen.ts is not None and self.last.ts is not None and seen.ts - self.last.ts > max(last.ttl, 0.001)
        if said.state > last.state and (said.number <= 1 and said.state - last.state <= _LOST or silent):
            return "change"
        return "copy" if self.numbers.get((said.state, said.number), (None,))[0] == said.data and self._soon(seen) else ""

    def _soon(self, seen: _Seen) -> bool:
        ts = self.numbers[seen.said.state, seen.said.number][1]
        return ts is None or seen.ts is None or abs(seen.ts - ts) <= _COPY

    def add(self, seen: _Seen, how: str) -> None:
        if how == "copy":
            self.copies, self.copied = self.copies + 1, seen.ts if seen.ts is not None else self.copied
            self._note(seen)  # the next one within a moment of this one is another
            return
        said, last = seen.said, self.last.said
        self.frames += 1
        self.span = (self.span[0], seen.ts if self.span[1] is None or seen.ts is None else max(self.span[1], seen.ts))
        if how == "twin":
            self.twins.append(seen)
            return
        if how == "late":
            self.missing -= self.missing > 0
            self._note(seen)
            self._goes_on(seen)
            return
        if how == "change":
            self.before = self.last, self.frames - 1, len(self.changes)
            self.changes.append((seen, _changed(last.data, said.data)))
            self.pending, self.begins = None, said.number
        else:
            self.leap = (self.last, seen, self.missing, 0) if said.number > last.number + 1 else None
            self.missing += said.number - last.number - 1
            self._inside(seen, last.data)
        self._note(seen)
        self.last = seen

    def _goes_on(self, seen: _Seen) -> None:
        """A message with a number far ahead has the devices ignore those of
        the publisher, which goes on with its own."""
        if self.leap is None:
            return
        before, leaping, missing, count = self.leap
        if seen.said.number != before.said.number + 1 + count:
            return
        self.leap = before, leaping, missing, count + 1
        if count:  # the second in a row
            self.strays.append(leaping)
            self.last, self.missing, self.pending, self.leap = seen, missing, None, None

    def _inside(self, seen: _Seen, old: bytes) -> None:
        """Values must not change without a new state. A publisher that sends
        them one message early is only untidy, measured values may do it all
        the time, and one that takes them back never sent them."""
        if self.pending is not None:
            first, was = self.pending
            if seen.said.data == was:
                self.reverted.append(first)
                self.pending = None
                return
            if seen.said.data != first.said.data:
                self.kept.append(first)
                self.pending = None
        if self.pending is None and seen.said.data != old:
            self.pending = seen, old

    @property
    def seconds(self) -> float:
        return (self.span[1] or 0.0) - (self.span[0] or 0.0)

    @property
    def flood(self) -> bool:
        return self.frames >= _FLOOD and self.frames >= _FLOOD_RATE * self.seconds

    @property
    def flood_of_copies(self) -> bool:
        """More than a mirror port or a second path makes."""
        return self.copies >= _FLOOD and self.copies >= _MANY * self.frames and self.copies >= _FLOOD_RATE * ((self.copied or 0.0) - (self.span[0] or 0.0))

    def steps(self) -> list[str]:
        """The first message and the changes, as evidence."""
        said = self.first.said
        return [f"packet {self.first.packet}: state {said.state:,}, number {said.number:,}"] + [
            f"packet {seen.packet}: state {seen.said.state:,}, {what}" for seen, what in self.changes[:7] if seen is not self.first]

    def resumes(self, seen: _Seen) -> bool:
        """The state before the last change goes on: that change was somebody
        else's."""
        return self.before is not None and seen.said.state == self.before[0].said.state and seen.said.number > self.before[0].said.number

    def split(self) -> "_Line":
        """The messages since the last change as a line of their own, which
        this one is without them."""
        assert self.before is not None
        last, frames, changes = self.before
        other = _Line(*self.changes[changes])
        other.last, other.frames, other.foreign = self.last, self.frames - frames, True
        other.numbers = OrderedDict((key, self.numbers.pop(key)) for key in [key for key in self.numbers if key[0] > last.said.state])
        other.changes = self.changes[changes:]
        other.span = (other.first.ts, self.span[1])
        self.last, self.frames, self.changes, self.before = last, frames, self.changes[:changes], None
        self.begins, self.pending = min(self.begins, last.said.number), None
        return other


class _Stream:
    """The messages of one control block from one address."""

    def __init__(self, group: str, routed: bool) -> None:
        self.group, self.routed = group, routed
        self.lines: list[_Line] = []  # the one used last is the last

    def add(self, seen: _Seen) -> None:
        ways = [(line, how) for line in reversed(self.lines) for how in [line.takes(seen)] if how]
        if ways:  # rather one more of a state than the next state, and rather the next number than a later one
            self._use(*min(ways, key=lambda way: (way[1] == "change", seen.said.number - way[0].last.said.number if way[1] == "next" else 0)), seen)
            return
        for line in reversed(self.lines):
            if line.resumes(seen):
                self.lines.append(line.split())
                self._use(line, "next", seen)
                return
        self.lines.append(_Line(seen, _changed(self.lines[-1].last.said.data, seen.said.data) if self.lines else ""))

    def _use(self, line: _Line, how: str, seen: _Seen) -> None:
        line.add(seen, how)
        if how != "copy" and line is not self.lines[-1]:
            for other in self.lines[self.lines.index(line) + 1:]:
                other.foreign = other.foreign or other.first.packet > line.first.packet
            self.lines.remove(line)
            self.lines.append(line)

    @property
    def own(self) -> list[_Line]:
        """The lines of the publisher itself, in order of time: a second one
        after a restart."""
        return sorted((line for line in self.lines if not line.foreign), key=lambda line: line.first.packet)


class _Reader:
    def __init__(self, path: Path) -> None:
        self.out = GooseSummary(path)
        self.streams: dict[tuple[str, int, bool, str], _Stream] = {}  # control block, APPID, simulated, publisher
        self.damaged = 0
        self.routed: dict[tuple[str, str, int], RoutedGoose] = {}
        self.flows: dict[tuple[str, str, int], IndustrialFlow] = {}
        self.sessions: dict[tuple[str, str, int], OrderedDict[int, tuple[int, Optional[float]]]] = {}
        self.replayed: dict[tuple[str, str, int], list[_Seen]] = {}
        self.setups: dict[tuple[str, str], tuple[int, _Seen]] = {}
        self.moved: dict[tuple[str, str], tuple[str, _Seen]] = {}

    def frame(self, publisher: str, group: str, said: Optional[GooseMessage], packet: int, ts: Optional[float], routed: bool = False) -> None:
        out = self.out
        out.goose_packets += 1
        if ts is not None:
            out.first_seen = ts if out.first_seen is None else min(out.first_seen, ts)
            out.last_seen = ts if out.last_seen is None else max(out.last_seen, ts)
        if said is None:
            self.damaged += 1
            return
        seen = _Seen(said, packet, ts)
        self.streams.setdefault((said.control_block, said.app_id, said.simulated, publisher), _Stream(group, routed)).add(seen)

    def session(self, found: tuple[RGooseSession, str, str, int], packet: int, ts: Optional[float], size: int) -> None:
        said, src, dst, port = found
        ends = src, dst, port
        row = self.routed.setdefault(ends, RoutedGoose(src, dst, f"UDP {port}"))
        row.messages += 1
        row.signed_count += bool(said.signature)
        row.encrypted_count += said.encrypted
        if str(said.key_id) not in row.key_ids and len(row.key_ids) < 50:
            row.key_ids.append(str(said.key_id))
        flow = self.flows.setdefault(ends, IndustrialFlow(src, dst, port, "UDP", first_seen=ts))
        flow.packets, flow.bytes = flow.packets + 1, flow.bytes + size
        numbers = self.sessions.setdefault(ends, OrderedDict())
        print_of = hash((said.apdus, said.signature))
        earlier = numbers.get(said.spdu_number)
        copy = earlier is not None and earlier[0] == print_of and (ts is None or earlier[1] is None or abs(ts - earlier[1]) <= _COPY)
        if copy:
            return
        numbers[said.spdu_number] = print_of, ts
        if len(numbers) > 1_024:
            numbers.popitem(last=False)
        for one in said.apdus:
            message, publisher = None, src
            if one.tag == _GOOSE:
                message = _message(one.app_id, one.apdu)
            elif one.tag == _TUNNELLED:
                at = 12
                while one.apdu[at:at + 2] in _VLAN:
                    at += 4
                if one.apdu[at:at + 2] != b"\x88\xb8":
                    continue
                message, publisher = parse_goose(one.apdu[at + 2:]), f"{src} ({one.apdu[6:12].hex(':')})"
            else:
                row.sv_count += one.tag == _SV
                continue
            if earlier is not None and message is not None:
                self.replayed.setdefault(ends, []).append(_Seen(message, packet, ts))
                self.out.goose_packets += 1
            else:
                self.frame(publisher, dst, message, packet, ts, True)

    # ---- the end ----

    def note(self, severity: str, title: str, text: str, src: str, dst: str, seen: Iterable[_Seen], attack: str = "",
             evidence: Iterable[str] = ()) -> None:
        first = next(iter(seen), None)
        self.out.anomalies.append(IndustrialAnomaly(severity, title, text, src, dst, (first.ts if first else None) or 0.0, attack=attack,
                                                    evidence=list(evidence) or ([f"packet {first.packet}"] if first else [])))

    def finish(self) -> GooseSummary:
        out = self.out
        if self.damaged:
            out.errors.append(f"{plural(self.damaged, 'GOOSE message')} not read: cut short, or not as long as they say.")
        blocks: dict[tuple[str, int, bool], list[tuple[str, _Stream]]] = {}
        for (name, app_id, simulated, publisher), stream in self.streams.items():
            blocks.setdefault((name, app_id, simulated), []).append((publisher, stream))
        for (name, app_id, simulated), senders in blocks.items():
            senders.sort(key=lambda sender: min(line.first.packet for line in sender[1].lines))
            for publisher, stream in senders:
                self._row(name, app_id, simulated, publisher, stream)
                self._judge(name, publisher, stream, simulated, senders[0][0])
        self._routes()
        out.publishers.sort(key=lambda row: (row.control_block, row.first_seen or 0.0))
        if len(out.changes) > _MOST_CHANGES:
            out.errors.append(f"Changes of state beyond the first {_MOST_CHANGES:,} not listed (PCAPPER_MAX_GOOSE_CHANGES).")
        out.changes = sorted(out.changes, key=lambda row: row.packet)[:_MOST_CHANGES]
        if out.first_seen is not None and out.last_seen is not None:
            out.duration_seconds = out.last_seen - out.first_seen
        return out

    def _row(self, name: str, app_id: int, simulated: bool, publisher: str, stream: _Stream) -> None:
        lines = stream.own or stream.lines
        last = lines[-1].last
        states = [state for line in lines for state in (line.first.said.state, line.last.said.state)]
        marks = ", ".join(text for text, on in (("simulated", simulated), ("routed", stream.routed)) if on)
        self.out.publishers.append(GoosePublisher(
            name or "(no name)", publisher, stream.group, f"0x{app_id:04X}", last.said.dataset, marks, sum(line.frames for line in stream.lines),
            sum(len(line.changes) for line in lines), sum(line.missing for line in lines), min(states), max(states),
            min((line.span[0] for line in stream.lines if line.span[0] is not None), default=None),
            max((line.span[1] for line in stream.lines if line.span[1] is not None), default=None), entries(last.said.data)[:64],
            sum(line.copies for line in stream.lines)))
        for line in lines:
            self.out.changes += [GooseChange(seen.ts, seen.packet, publisher, name, str(seen.said.state), what) for seen, what in line.changes]

    def _judge(self, name: str, publisher: str, stream: _Stream, simulated: bool, first_sender: str) -> None:
        group, own = stream.group, stream.own
        ordered = sorted(stream.lines, key=lambda line: line.first.packet)
        if simulated:
            self.note("MEDIUM", "Simulated GOOSE messages", f"{name}: {plural(sum(line.frames for line in ordered), 'message')} with the test bit; "
                      "a device in test mode acts on them instead of the real ones", publisher, group, [ordered[0].first])
            return
        stranger = publisher != first_sender
        strange = ordered if stranger else [line for line in ordered if line.foreign]
        besides = f"besides those of {first_sender}" if stranger else ""
        if own and not stranger:
            besides = f"while the publisher went on with state {own[0].last.said.state:,}"
        for line in [line for line in ordered if line.flood]:
            self.note("HIGH", "GOOSE flood", f"{name}: {plural(line.frames, 'message')} within {format_duration(line.seconds)}"
                      + (f", {besides}" if line in strange else ""), publisher, group, [line.first], "T0814", line.steps())
        for line in [line for line in ordered if line.flood_of_copies]:
            self.note("HIGH", "GOOSE flood", f"{name}: {line.copies + line.frames:,} times the same {plural(line.frames, 'message').removeprefix('1 ')} within "
                      f"{format_duration((line.copied or 0.0) - (line.span[0] or 0.0))}", publisher, group, [line.first], "T0814", line.steps())
        strange = [line for line in strange if not line.flood]
        if strange:
            states = list(dict.fromkeys(f"{seen.said.state:,}" for line in strange for seen in (line.first, line.last)))
            what = "" if stranger else f" ({strange[0].what})"
            again = own and all(own[0].numbers.get(key, (None,))[0] == data for line in strange for key, (data, _ts) in line.numbers.items())
            title = "Second sender of a GOOSE control block" if stranger else "GOOSE messages replayed" if again else "GOOSE messages forged"
            self.note("HIGH", title, f"{name}: {plural(sum(line.frames for line in strange), 'message')} in state "
                      f"{' and '.join(states) if len(states) < 3 else some(states)}{what}, {besides}", publisher, group,
                      [strange[0].first], "T1692.002", [step for line in strange for step in line.steps()][:8])
        if stranger:
            return
        for before, line in zip(own, own[1:]):
            self.note("MEDIUM", "GOOSE publisher restarted", f"{name}: state {line.first.said.state:,}, number {line.first.said.number:,} "
                      f"after state {before.last.said.state:,}, number {before.last.said.number:,}", "", publisher, [line.first])
        for line in own:
            self._inside(name, publisher, group, line)
        revisions = list(dict.fromkeys(seen.said.revision for line in own for seen in (line.first, line.last)))
        if len(revisions) > 1:
            self.note("MEDIUM", "GOOSE configuration changed", f"{name}: revision {revisions[0]} -> {revisions[-1]}", "", publisher, [own[-1].last])
        if own and own[-1].last.said.uncommissioned:
            self.note("LOW", "GOOSE control block not commissioned", f"{name}: the publisher itself says so", "", publisher, [own[0].first])

    def _inside(self, name: str, publisher: str, group: str, line: _Line) -> None:
        """What is wrong within a state."""
        if len(line.twins) >= _HABIT and 2 * len(line.twins) > line.frames:  # nobody else's messages, then
            self.note("LOW", "GOOSE messages not numbered", f"{name}: {len(line.twins):,} of {plural(line.frames, 'message')} have the number of the one before, "
                      "though the values are others: none can be told from a forged one", "", publisher, line.twins)
        elif line.twins:
            self.note("HIGH", "GOOSE messages forged", f"{name}: {plural(len(line.twins), 'number')} used twice, with other values the second time",
                      publisher, group, line.twins, "T1692.002")
        if line.strays:
            numbers = some(list(dict.fromkeys(f"{seen.said.number:,}" for seen in line.strays)))
            self.note("HIGH", "GOOSE messages forged", f"{name}: {plural(len(line.strays), 'message')} with number {numbers} in state "
                      f"{line.strays[0].said.state:,}, while the publisher went on with its own", publisher, group, line.strays, "T1692.002")
        kept = line.kept + ([line.pending[0]] if line.pending is not None and line.pending[0] is not line.last else [])
        if len(kept) >= _HABIT:
            return
        if line.reverted:
            self.note("HIGH", "GOOSE messages forged", f"{name}: {plural(len(line.reverted), 'message')} with other values in state "
                      f"{line.reverted[0].said.state:,}, taken back by the next", publisher, group, line.reverted, "T1692.002")
        if kept:
            self.note("MEDIUM", "GOOSE values changed without a new state",
                      f"{name}: {plural(len(kept), 'time')}, first in state {kept[0].said.state:,}, "
                      f"number {kept[0].said.number:,}", publisher, group, kept)

    def _routes(self) -> None:
        out = self.out
        out.routed = sorted(self.routed.values(), key=lambda row: -row.messages)
        for (src, dst, _port), again in self.replayed.items():
            self.note("HIGH", "R-GOOSE messages replayed", f"{plural(len(again), 'message')} under a number that was used before", src, dst, again,
                      "T1692.002")
        flows = [IndustrialFlow(*ends, "UDP", flow.packets, flow.bytes, flow.first_seen) for ends, flow in self.flows.items()]
        exposed = exposure_anomaly("R-GOOSE", [(flow.client, flow.server, flow.packets, flow.first_seen) for flow in flows])
        out.anomalies += [exposed] if exposed is not None else []
        out.anomalies += unusual_port_anomalies("R-GOOSE", "goose", out.path, flows, frozenset({("UDP", RGOOSE_PORT)}))
        for row in out.routed:
            if row.signed_count < row.messages:
                self.note("LOW", "R-GOOSE without a signature",
                          f"{row.messages - row.signed_count:,} of {plural(row.messages, 'message')}: whoever reaches "
                          "the group can send such messages, too", row.publisher, row.group, [])
                out.anomalies[-1].ts = self.flows[next(ends for ends, one in self.routed.items() if one is row)].first_seen or 0.0


def _keep(record: LitePacket) -> bool:
    """GOOSE frames, datagrams that open as R-GOOSE does, and what the headers
    leave open."""
    if record.lite_ether(GOOSE_ETHERTYPE) is not None:
        return True
    l4 = record.lite_l4()
    return l4 is UNSUPPORTED or l4 is not None and not l4[0] and record.original[l4[7]:l4[7] + 2] == b"\x01\x40"


def ethernet_payload(pkt: object, ethertype: int) -> Optional[tuple[str, str, bytes]]:
    """(source, destination, bytes behind the EtherType) of a frame that has
    this one, VLAN tags or not."""
    from .industrial_helpers import _match_ethertype

    found = _match_ethertype(pkt, ethertype)
    return (found.src, found.dst, found.payload) if found is not None else None


@memoize_analysis
def analyze_goose(path: Path, show_status: bool = True, packets: Optional[list[object]] = None, meta: Optional[PcapMeta] = None) -> GooseSummary:
    reader, stats, counted = _Reader(path), PassStats(), 0
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True, prefilter=_keep, stats=stats):
        counted += 1
        number, ts = frame_number(pkt, stats.position(counted)), time_of(pkt)
        found = ethernet_payload(pkt, GOOSE_ETHERTYPE)
        if found is not None:
            reader.frame(*found[:2], parse_goose(found[2]), number, ts)
            continue
        session = _routed(pkt)
        if session is not None:
            reader.session(session, number, ts, len(getattr(pkt, "original", b"") or b""))
    reader.out.total_packets = stats.packets if stats.active else counted
    return reader.finish()
