"""How steadily control traffic keeps its cycle: the frames that a controller
and its devices send each other all the time (PROFINET, EtherNet/IP, EtherCAT,
POWERLINK, C37.118, Sampled Values), and the requests that a station repeats
(Modbus, S7, FINS, ADS, DNP3, EtherNet/IP)."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from typing import NamedTuple, Optional

from .modbus_wire import FUNCTIONS
from .tcp_quality import micros, spans
from .utils import plural

LEAST = 10  # intervals: fewer show no cycle
_STEADY = 0.9  # ... of which this share has to stay within half a cycle of the median
_KEPT = 3  # the longest intervals told

REAL_TIME = "sent"  # by its sender's own clock: whoever waits for it stops when it stays away
POLL = "asked"


class Beat(NamedTuple):
    """One turn of something that may be a cycle."""

    protocol: str
    kind: str
    sender: str
    receiver: str
    what: object  # tells its streams apart
    port: int = 0  # the asking side's: a station may ask the same on several connections, each in its own time


@dataclass
class Cycle:
    protocol: str
    kind: str
    sender: str
    receiver: str
    what: str
    frames: int = 1
    requests: int = 0  # different ones that keep this time
    intervals: Counter[int] = field(default_factory=Counter)  # microseconds, to three digits
    longest: list[tuple[float, float]] = field(default_factory=list)  # (seconds, when it began)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def every(self) -> float:
        """The usual interval, in seconds."""
        return _middle(self.intervals, 0.5) / 1_000_000

    @property
    def jitter(self) -> float:
        """How far 95% of the intervals stay from it at most."""
        usual = _middle(self.intervals, 0.5)
        strays: Counter[int] = Counter()
        for value, count in self.intervals.items():
            strays[abs(value - usual)] += count
        return _middle(strays, 0.95) / 1_000_000

    @property
    def is_steady(self) -> bool:
        total = sum(self.intervals.values())
        if total < LEAST:
            return False
        usual = _middle(self.intervals, 0.5)
        return usual > 0 and sum(count for value, count in self.intervals.items() if abs(value - usual) <= usual / 2) >= _STEADY * total

    def later_than(self, times: float) -> int:
        """Intervals longer than ``times`` the usual one."""
        usual = _middle(self.intervals, 0.5)
        return sum(count for value, count in self.intervals.items() if value > times * usual)


def _middle(values: Counter[int], share: float) -> int:
    """The value below which ``share`` of all lie."""
    wanted, passed = share * (sum(values.values()) - 1), 0
    for value, count in sorted(values.items()):
        passed += count
        if passed > wanted:
            return value
    return 0


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def frame_beat(ethertype: int, data: bytes) -> Optional[Beat]:
    """Of an Ethernet frame that needs no IP. What it carries starts behind the
    type field, and behind VLAN tags."""
    at = 14
    while data[at - 2:at] in (b"\x81\x00", b"\x88\xa8") and at + 4 <= len(data):
        at += 4
    sender, receiver, body = data[6:12], data[:6], data[at:at + 32]
    if len(body) < 12:
        return None
    if ethertype == 0x8892:
        frame_id = body[0] << 8 | body[1]
        # Cyclic data of the real-time classes; alarms and DCP have higher numbers.
        return Beat("PROFINET", REAL_TIME, _mac(sender), _mac(receiver), f"frame 0x{frame_id:04X}") if 0x0100 <= frame_id <= 0xFBFF else None
    if ethertype == 0x88A4:
        if body[1] >> 4 != 1 or sender[0] & 2:  # no datagrams; or on its way back, marked by the first slave
            return None
        command, address, length = body[2], int.from_bytes(body[4:8], "little"), int.from_bytes(body[8:10], "little") & 0x07FF
        return Beat("EtherCAT", REAL_TIME, _mac(sender), "all slaves", (command, address, length)) if command in (10, 11, 12) else None
    if ethertype == 0x88AB:
        return Beat("POWERLINK", REAL_TIME, _mac(sender), "all nodes", "start of cycle") if body[0] & 0x7F == 1 else None
    if ethertype == 0x88BA:
        return Beat("Sampled Values", REAL_TIME, _mac(sender), _mac(receiver), f"APPID 0x{body[0] << 8 | body[1]:04X}")
    return None


def datagram_beat(src: str, dst: str, sport: int, dport: int, body: bytes) -> Optional[Beat]:
    if dport == 2222 and len(body) >= 18 and body[:4] == b"\x02\x00\x02\x80":  # a sequenced address, then connected data
        return Beat("EtherNet/IP", REAL_TIME, src, dst, f"connection 0x{int.from_bytes(body[6:10], 'little'):08X}")
    if {sport, dport} & {4712, 4713}:
        return _synchrophasor(src, dst, body)
    if dport == 9600 and len(body) >= 12 and body[0] & 0xC0 == 0x80 and body[2] <= 7:
        return Beat("FINS", POLL, src, dst, (body[:9], body[10:80]))
    return None


def _synchrophasor(src: str, dst: str, body: bytes) -> Optional[Beat]:
    if len(body) < 16 or body[0] != 0xAA or body[1] >> 4 & 7:  # data frames only
        return None
    return Beat("C37.118", REAL_TIME, src, dst, f"stream {body[4] << 8 | body[5]}")


def segment_beat(src: str, dst: str, sport: int, dport: int, body: bytes) -> Optional[Beat]:
    """Of a TCP segment that begins with a request. Its running number is left
    out, so that the same request reads the same."""
    if dport == 502:
        if len(body) < 12 or body[2:4] != b"\0\0" or body[4] << 8 | body[5] != len(body) - 6 or body[7] not in FUNCTIONS:
            return None
        return Beat("Modbus", POLL, src, dst, (body[6:8], body[8:80]), sport)
    if dport == 102:
        if len(body) < 17 or body[:2] != b"\x03\0" or body[5] != 0xF0 or body[7:9] != b"\x32\x01":
            return None
        return Beat("S7", POLL, src, dst, (body[9:11], body[13:200]), sport)
    if dport == 9600:
        return Beat("FINS", POLL, src, dst, (body[16:25], body[26:96]), sport) if len(body) >= 28 and body[:4] == b"FINS" and body[11] == 2 else None
    if dport == 48898:
        return Beat("ADS", POLL, src, dst, (body[6:34], body[38:120]), sport) if len(body) >= 38 and body[24] & 1 == 0 else None
    if dport == 20000:
        # The transport and application numbers go with their block's checksum.
        return Beat("DNP3", POLL, src, dst, (body[2:8], body[12:-2]), sport) if 15 <= len(body) <= 28 and body[:2] == b"\x05\x64" else None
    if dport == 44818:
        return Beat("EtherNet/IP", POLL, src, dst, body[46:200], sport) if len(body) >= 48 and body[:2] == b"\x70\0" else None
    if {sport, dport} & {4712, 4713}:
        return _synchrophasor(src, dst, body)
    return None


def _described(beat: Beat, body: tuple) -> str:
    """What is asked again and again, in words."""
    if beat.protocol == "Modbus" and len(body[1]) >= 4:
        unit, function = body[0]
        first, count = body[1][0] << 8 | body[1][1], body[1][2] << 8 | body[1][3]
        span = f" {first}" + (f"-{first + count - 1}" if count > 1 else "") if function in (1, 2, 3, 4) else ""
        return f"{FUNCTIONS[function].lower()}{span}, unit {unit}"
    if beat.kind == POLL:
        return "a request"
    if beat.protocol == "EtherCAT":
        command, address, length = beat.what  # type: ignore[misc]
        return f"{ {10: 'LRD', 11: 'LWR', 12: 'LRW'}[command]} 0x{address:08X}, {plural(length, 'byte')}"
    return ""


class CycleReader:
    def __init__(self, most: int) -> None:
        self.most, self.full = most, False
        self.streams: dict[Beat, Cycle] = {}

    def beat(self, beat: Beat, ts: float) -> None:
        self._turn(beat, ts)
        if beat.port:  # or it asks on a new connection each time
            self._turn(beat._replace(port=0), ts)

    def _turn(self, beat: Beat, ts: float) -> None:
        row = self.streams.get(beat)
        if row is None:
            if len(self.streams) >= self.most:
                self.full = True
                return
            what = beat.what if isinstance(beat.what, str) else _described(beat, beat.what if isinstance(beat.what, tuple) else ())
            row = self.streams[beat] = Cycle(beat.protocol, beat.kind, beat.sender, beat.receiver, what)
            spans(row, ts)
            return
        row.frames += 1
        waited = ts - (row.last_seen or ts)
        spans(row, ts)
        if waited < 0:
            return
        row.intervals[micros(waited)] += 1
        if len(row.longest) < _KEPT or waited > row.longest[-1][0]:
            row.longest = sorted([*row.longest, (waited, ts - waited)], key=lambda one: -one[0])[:_KEPT]

    def cycles(self) -> list[Cycle]:
        """The steady streams. Requests of one station to one device that keep
        the same time are one cycle."""
        steady = {beat: row for beat, row in self.streams.items() if row.is_steady}
        by_connection = {beat._replace(port=0) for beat in steady if beat.port}
        out: list[Cycle] = []
        polls: dict[tuple, Cycle] = {}
        for beat, row in steady.items():
            if not beat.port and beat in by_connection:
                continue
            if row.kind != POLL:
                out.append(row)
                continue
            key = (row.protocol, row.sender, row.receiver, round(4 * math.log2(row.every)))
            have = polls.get(key)
            if have is None:
                polls[key] = row
                out.append(row)
                row.requests = 1
                continue
            have.requests += 1
            have.what = f"{have.requests} requests"
            have.frames += row.frames
            have.intervals.update(row.intervals)
            have.longest = sorted(have.longest + row.longest, key=lambda one: -one[0])[:_KEPT]
            for ts in (row.first_seen, row.last_seen):
                if ts is not None:
                    spans(have, ts)
        return out
