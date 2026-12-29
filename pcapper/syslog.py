"""Syslog: the devices that send their logs, what kinds of messages they send,
and what those prove: logons taken and refused, commands given on the devices,
connections that a firewall stopped, logs that were cleared."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import syslog_text
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .syslog_text import LEVELS, LogLine, Saying
from .tcp_order import SEQ, Directions, Messages, Piece
from .utils import env_int, is_outside, is_valid_ip, memoize_analysis, plural, safe_float, some, text_of, transport_of

MAX_MESSAGES = env_int("PCAPPER_MAX_SYSLOG_MESSAGES", 5_000, minimum=100)
MAX_ROWS = env_int("PCAPPER_MAX_SYSLOG_ROWS", 20_000, minimum=100)
_COLLECTORS = frozenset({514, 5514})  # UDP ports where every text counts; elsewhere a message needs a header
_STREAMS = frozenset({514, 601, 1468, 5514})
_LONGEST = 1_024  # characters that are kept of a message
_GUESSES, _SPRAYED = 10, 5  # as for the passwords that travel in clear
_NUMBERS = re.compile(r"0x[0-9a-fA-F]+|\b(?=[0-9a-f]*\d)[0-9a-f]{6,}\b|\d+")
_COUNTED = re.compile(rb"(\d{1,5}) (?=<\d{1,3}>)")
_OPENS = re.compile(rb"<\d{1,3}>")
_BEGUN = re.compile(rb"\d{1,5}(?: (?:<\d{0,3})?)?")


@dataclass
class SyslogDevice:
    sender: str
    collector: str
    names: Counter[str] = field(default_factory=Counter)  # that its messages give
    programs: Counter[str] = field(default_factory=Counter)
    levels: Counter[str] = field(default_factory=Counter)
    message_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SyslogMessage:
    ts: Optional[float]
    packet: int
    sender: str
    device: str
    program: str
    level: str
    facility: str
    logged: str  # the time by the device's clock
    text: str


@dataclass
class SyslogKind:
    """Messages that differ in their numbers only."""

    sender: str
    device: str
    program: str
    level: str
    example: str
    message_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SyslogLogon:
    sender: str
    device: str
    user: str
    source: str
    way: str
    result: str  # accepted, refused
    logon_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SyslogAct:
    """What somebody did on a device, by its own account."""

    ts: Optional[float]
    packet: int
    sender: str
    device: str
    user: str
    source: str
    what: str
    outcome: str = ""


@dataclass
class SyslogBlock:
    sender: str
    device: str
    source: str
    target: str
    service: str
    block_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SyslogSummary:
    path: Path
    total_packets: int = 0
    message_count: int = 0
    other_count: int = 0  # packets for a collector that hold no text
    levels: Counter[str] = field(default_factory=Counter)
    facilities: Counter[str] = field(default_factory=Counter)
    devices: list[SyslogDevice] = field(default_factory=list)
    kinds: dict[str, SyslogKind] = field(default_factory=dict)
    logons: list[SyslogLogon] = field(default_factory=list)
    acts: list[SyslogAct] = field(default_factory=list)
    blocks: list[SyslogBlock] = field(default_factory=list)
    messages: list[SyslogMessage] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def is_text(data: bytes) -> bool:
    """Whether a payload is a text: 85 of 100 characters printable, where only
    those of ASCII count unless the whole is UTF-8."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return sum(32 <= byte < 127 or byte in b"\t\r\n" for byte in data) >= 0.85 * len(data)
    return bool(text) and sum(char.isprintable() or char in "\t\r\n" for char in text) >= 0.85 * len(text)


def _seen(row: Any, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)


@dataclass
class _Origin:
    sender: str
    collector: str
    packet: int
    ts: Optional[float]


@dataclass
class _Tries:
    """The logons from one address at one device, in the order they came."""

    device: str
    refused: Counter[str] = field(default_factory=Counter)
    accepted: list[tuple[str, _Origin]] = field(default_factory=list)  # after a refusal
    first: Optional[_Origin] = None
    ways: Counter[str] = field(default_factory=Counter)


class _Reader:
    def __init__(self) -> None:
        self.devices: dict[tuple[str, str], SyslogDevice] = {}
        self.kinds: dict[str, SyslogKind] = {}
        self.logons: dict[tuple, SyslogLogon] = {}
        self.blocks: dict[tuple, SyslogBlock] = {}
        self.acts: list[SyslogAct] = []
        self.messages: list[SyslogMessage] = []
        self.levels: Counter[str] = Counter()
        self.facilities: Counter[str] = Counter()
        self.tries: dict[tuple[str, str, str], _Tries] = {}
        self.told: list[tuple[str, Saying, _Origin, str]] = []  # what is a finding by itself
        self.outside: dict[tuple[str, str], list] = {}
        self.count = self.others = 0
        self.full = False

    def _row(self, rows: dict, key: Any, kind: type, *start: Any) -> Any:
        row = rows.get(key)
        if row is None:
            row = kind(*start)
            if len(rows) < MAX_ROWS:
                rows[key] = row
            else:
                self.full = True
        return row

    def message(self, data: bytes, origin: _Origin, *, asked_for: bool) -> None:
        """``asked_for`` when it went to a collector's port, where a message needs no header."""
        data = data[:4 * _LONGEST].rstrip(b"\0\r\n ")
        if not is_text(data):
            self.others += asked_for
            return
        line = syslog_text.read(text_of(data))
        if not asked_for and (line.level is None or not line.formal):
            return
        self.count += 1
        level = LEVELS[line.level] if line.level is not None else "none given"
        self.levels[level] += 1
        if line.facility:
            self.facilities[line.facility] += 1
        device = self._row(self.devices, (origin.sender, origin.collector), SyslogDevice, origin.sender, origin.collector)
        device.message_count += 1
        device.levels[level] += 1
        if line.host:
            device.names[line.host[:80]] += 1
        if line.program:
            device.programs[line.program] += 1
        _seen(device, origin.ts)
        name = line.host[:80] or origin.sender
        kept = " ".join(line.text[:_LONGEST].split())
        shape = _NUMBERS.sub("#", kept[:200])
        alike = "|".join((origin.sender, name, line.program, level, shape))
        kind = self._row(self.kinds, alike, SyslogKind, origin.sender, name, line.program, level, kept)
        kind.message_count += 1
        _seen(kind, origin.ts)
        if len(self.messages) < MAX_MESSAGES:
            self.messages.append(SyslogMessage(origin.ts, origin.packet, origin.sender, name, line.program, level, line.facility, line.logged, kept))
        if is_outside(origin.collector, origin.sender):
            self.outside.setdefault((origin.sender, origin.collector), [0, origin])[0] += 1
        said = syslog_text.meaning(line._replace(text=line.text[:_LONGEST].strip()))
        if said is not None:
            self._proves(said, line, name, origin)

    def _proves(self, said: Saying, line: LogLine, device: str, origin: _Origin) -> None:
        if said.what in ("logon refused", "logon accepted"):
            self._logon(said, device, origin)
        elif said.what == "blocked":
            row = self._row(self.blocks, (origin.sender, device, said.source, said.target, said.way), SyslogBlock, origin.sender, device, said.source,
                            said.target, said.way)
            row.block_count += said.times
            _seen(row, origin.ts)
        else:
            what = {
                "command": said.detail, "configured": f"configured from {said.detail}", "account": f"account {said.user or said.detail} created",
                "service": f"service {said.detail} installed", "log cleared": f"{said.detail or 'event'} log cleared",
            }[said.what]
            if len(self.acts) < MAX_ROWS:
                user = "" if said.what == "account" else said.user
                self.acts.append(SyslogAct(origin.ts, origin.packet, origin.sender, device, user, said.source, what, said.outcome))
            else:
                self.full = True
            if said.what in ("account", "service", "log cleared"):
                self.told.append((what, said, origin, device))

    def _logon(self, said: Saying, device: str, origin: _Origin) -> None:
        result = said.what.rpartition(" ")[2]
        row = self._row(self.logons, (origin.sender, device, said.user, said.source, said.way, result), SyslogLogon, origin.sender, device, said.user,
                        said.source, said.way, result)
        row.logon_count += said.times
        _seen(row, origin.ts)
        key = (origin.sender, device, said.source)
        if result == "refused":
            tries = self._row(self.tries, key, _Tries, device)
            tries.first = tries.first or origin
            tries.refused[said.user] += said.times
            tries.ways[said.way] += said.times
        elif key in self.tries:
            self.tries[key].accepted.append((said.user, origin))

    # --- what of it is a finding

    def finish(self) -> Iterable[dict[str, object]]:
        for (sender, _device, source), tries in self.tries.items():
            yield self._refusals(sender, source, tries)
        for what, said, origin, device in self.told:
            title, severity, attack = {
                "account": ("Account created on a device", "warning", "T1136.001"),
                "service": ("Service installed on a device", "warning", "T1543.003"),
                "log cleared": ("Event log cleared on a device", "high", "T1685.005"),
            }[said.what]
            if said.what == "account" and said.detail == "0":  # another root
                severity, what = "high", f"{what} with the rights of root"
            yield _finding(severity, title, f"{device} logs: {what}" + (f" by {said.user}" if said.user and said.what != "account" else ""),
                           origin.sender, "", origin, attack)
        for (sender, collector), (count, origin) in self.outside.items():
            yield _finding("warning", "Syslog sent to the internet", f"{plural(count, 'log message')} of {sender} in clear text to {collector}",
                           sender, collector, origin)

    def _refusals(self, sender: str, source: str, tries: _Tries) -> dict[str, object]:
        count, users = sum(tries.refused.values()), [user or "(no name)" for user, _count in tries.refused.most_common()]
        most = max(tries.refused.values())
        won = [(user, origin) for user, origin in tries.accepted if user in tries.refused]
        first = tries.first or _Origin(sender, "", 0, None)
        ways = [way for way in tries.ways if way]
        text = f"{tries.device} refused {plural(count, 'logon')} for {some(users, 3)}" + (f" by {some(ways, 2)}" if ways else "")
        spray = len(users) >= _SPRAYED and most < _GUESSES
        src = source if is_valid_ip(source) else ""
        if not spray and most < _GUESSES:
            return _finding("low", "Logon refused, by a device's log", text, src, sender, first)
        if won:
            text += f", then took {won[0][0]}"
        title = f"Password {'spraying' if spray else 'guessing'}, by a device's log" + (", one accepted" if won else "")
        return _finding("critical" if won else "high", title, text, src, sender, first, "T1110.003" if spray else "T1110.001",
                        [f"{user}: refused {times:,} times" for user, times in tries.refused.most_common(20)])


def _finding(severity: str, title: str, details: str, src: str, dst: str, origin: _Origin, attack: str = "",
             evidence: Iterable[str] = ()) -> dict[str, object]:
    out: dict[str, object] = {"severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": origin.ts}
    if origin.packet:
        out["packet"] = origin.packet
    if attack:
        out["attack"] = attack
    if evidence:
        out["evidence"] = list(evidence)
    return out


def _size(data: bytes) -> Optional[int]:
    """How long the message is that a stream goes on with: led by its length or
    ended by a line feed (RFC 6587)."""
    blank = len(data) - len(data.lstrip(b"\r\n\0 "))
    if blank:
        return blank
    counted = _COUNTED.match(data)
    if counted:
        return counted.end() + int(counted[1])
    if data[:1] == b"<":
        end = data.find(b"\n")
        return end + 1 if end >= 0 else None if len(data) < 8 * _LONGEST else 0
    return None if _BEGUN.fullmatch(data) else 0


class _Stream(Messages):
    """The messages of one connection, the last one also without its line feed."""

    def flush(self) -> list:
        rest = [Piece(bytes(self.buffer), False, self.key, self.origin)] if self.buffer else []
        self.buffer.clear()
        return rest


@memoize_analysis
def analyze_syslog(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> SyslogSummary:
    """The log messages on the ports of collectors, and elsewhere those with a header of a known form."""
    read = _Reader()
    streams = Directions(lambda: _Stream(_size))
    begun: set[tuple[int, int]] = set()  # the ports of connections that messages were seen on
    total = 0
    errors: list[str] = []

    def told(pieces: Iterable[Piece]) -> None:
        for piece in pieces:
            if piece.data:
                read.message(_COUNTED.sub(b"", piece.data, count=1), piece.origin, asked_for=False)

    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None:
                    continue
                if l4 is not UNSUPPORTED and pkt.original[l4[7] : l4[7] + 1] != b"<" and (
                        l4[2] not in _STREAMS and (l4[1], l4[2]) not in begun if l4[0] else l4[2] not in _COLLECTORS):
                    continue
            found = transport_of(pkt)
            if found is None:
                continue
            is_tcp, src, dst, sport, dport, seq, flags, data, lost = found
            opens = _OPENS.match(data) is not None
            if not opens and (dport not in _STREAMS and (sport, dport) not in begun if is_tcp else dport not in _COLLECTORS):
                continue
            origin = _Origin(src, dst, frame_number(pkt, total), safe_float(getattr(pkt, "time", None)))
            if not is_tcp:
                if data:
                    read.message(data, origin, asked_for=dport in _COLLECTORS)
                continue
            key = (src, dst, sport, dport)
            if opens and dport not in _STREAMS:
                begun.add((sport, dport))
            if flags & 0x02 and streams.opens(key, seq):
                told(streams.restart(key))
                streams.begins(key, (seq + 1) % SEQ)
            if data:
                told(streams.feed(key, seq, data, lost, origin))
            if flags & 0x05:
                told(streams.restart(key))
        told(streams.finish())
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    detections = list(read.finish())
    if read.full:
        errors.append(f"More than {MAX_ROWS:,} devices, kinds of messages, logons or acts: only the first are listed (PCAPPER_MAX_SYSLOG_ROWS).")
    if read.count > len(read.messages):
        errors.append(f"Only the first {len(read.messages):,} of {plural(read.count, 'log message')} are kept whole (PCAPPER_MAX_SYSLOG_MESSAGES); "
                      "all are counted and judged.")
    times = [ts for row in read.devices.values() for ts in (row.first_seen, row.last_seen) if ts is not None]
    return SyslogSummary(
        path=path, total_packets=total, message_count=read.count, other_count=read.others, levels=read.levels, facilities=read.facilities,
        devices=sorted(read.devices.values(), key=lambda row: (-row.message_count, row.sender, row.collector)), kinds=read.kinds,
        logons=list(read.logons.values()), acts=read.acts, messages=read.messages,
        blocks=sorted(read.blocks.values(), key=lambda row: (-row.block_count, row.source, row.target)), detections=detections, errors=errors,
        first_seen=min(times, default=None), last_seen=max(times, default=None),
        duration_seconds=max(times) - min(times) if times else None,
    )
