"""Triconex safety controllers: what the engineering station did over
TriStation, what operator stations wrote over TSAA, and what the controllers
answered (:mod:`pcapper.triconex_wire` reads the messages).

A safety controller brings a plant to a safe stop when something goes wrong.
Its program is changed over the network only while the key switch at the
controller stands in PROGRAM, which is what TRITON made use of in 2017.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from . import triconex_wire as wire
from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, analyze_port_protocol
from .ot_acts import STARTED, STOPPED, Act, Exchanges, Identities, Talk, Tally
from .pcap_cache import PcapMeta
from .triconex_wire import TRISTATION_PORT, TSAA_PORT, Status, Write
from .utils import is_unicast_host_ip, memoize_analysis, plural, some

_MANY = 1_000  # programs on their way, and controllers' states, that are kept

_CLOCK = Act("LOW", "Clock set over TriStation", "Clock set")
_MODE = Act("HIGH", "Controller mode changed over TriStation", "Mode changed", "T0858")
_VALUES = Act("HIGH", "Values written over TriStation", "Values written", "T0836")
_SETTINGS = Act("MEDIUM", "Settings changed over TriStation", "Settings changed", "T0836")
_CHECKED = Act("", "", "Safety diagnostics enabled")
_UNCHECKED = Act("HIGH", "Safety diagnostics disabled over TriStation", "Safety diagnostics disabled", "T0880")
_VOTERS = "output voter diagnostics"

# What a TriStation command does to a controller, and to what.
_DOES: dict[int, tuple[Act, str]] = {
    0x02: (_SETTINGS, "configuration"), 0x04: (_SETTINGS, "I/O addresses"), 0x05: (_SETTINGS, "network"), 0x06: (_SETTINGS, "vector table"),
    0x07: (_CLOCK, ""), 0x09: (_SETTINGS, "scan time"), 0x0E: (_SETTINGS, "I/O address limits"), 0x0F: (_SETTINGS, "module"),
    0x10: (_VALUES, "points"), 0x11: (Act("MEDIUM", "Forced points released over TriStation", "Forced points released", "T0831"), "all points"),
    0x14: (STARTED, ""), 0x15: (STOPPED, ""), 0x16: (STOPPED, "paused"), 0x17: (_MODE, "single scan"), 0x1A: (_SETTINGS, "node number"),
    0x1B: (Act("HIGH", "Inputs or outputs written over TriStation", "I/O written", "T0835"), "I/O points"), 0x1E: (_VALUES, "retentive values"),
    0x1F: (_CLOCK, ""), 0x20: (Act("", "", "Module alarms cleared"), ""), 0x22: (_SETTINGS, "SOE block"),
    0x25: (_CHECKED, _VOTERS), 0x26: (_UNCHECKED, _VOTERS), 0x27: (_CHECKED, f"{_VOTERS} of all modules"),
    0x28: (_UNCHECKED, f"{_VOTERS} of all modules"), 0x2B: (_SETTINGS, "label"), 0x2C: (_SETTINGS, "system variables"),
    0x2D: (_SETTINGS, "module taken out"), 0x34: (_SETTINGS, "ICM status"), 0x39: (_VALUES, "retentive values cleared"),
    0x3A: (_VALUES, "initial values"), 0x50: (_MODE, "download mode"),
}
_WRITES = frozenset({0x10, 0x1B, 0x1E, 0x39, 0x3A})
_ATTACH = 0x0D

# A program goes into a controller in many requests, which are told as one act.
_BEGINS = {0x00: "all", 0x3B: "all", 0x01: "change"}
_ENDS = {0x0A: "accepted", 0x0B: "accepted", 0x0C: "cancelled"}
_PARTS = frozenset({0x30, 0x31, 0x32, 0x37, 0x38, 0x3C, 0x3E, 0x3F, 0x44, 0x46, 0x48})
_PARTS_TOO = frozenset({0x02, 0x04, 0x05, 0x06, 0x09, 0x0E, 0x0F, 0x1A, 0x22, 0x2B, 0x2C, 0x2D, 0x39, 0x3A})  # when one is on its way
_CODE = {0x37: "program", 0x38: "function", 0xA2: "program", 0xA3: "function"}  # these carry it: into the controller, out of it
_UPLOADS = frozenset({0x41, 0x42})

_OUTPUTS_WRITTEN = Act("HIGH", "Inputs or outputs written over TSAA", "I/O written", "T0835")
_POINTS_WRITTEN = Act("MEDIUM", "Values written over TSAA", "Values written", "T0836")
_TSAA_CLOCK = Act("LOW", "Clock set over TSAA", "Clock set")
_BINS, _WRITE, _SET, _ADJUST, _EVENTS, _STATUS = 2, 3, 7, 9, 13, 15  # requests of TSAA


@dataclass
class TriconexController:
    """The control program of a safety controller, as its status answers tell
    it: a row for each that it ran."""

    device: str
    project: str
    version: str = ""
    loaded: str = ""  # by the controller's own clock
    loaded_by: str = ""
    key_switch: Counter[str] = field(default_factory=Counter)  # how often it said so
    states: Counter[str] = field(default_factory=Counter)
    max_disabled: int = 0  # points that no longer follow the field
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TriconexAnalysis(IndustrialAnalysis):
    controllers: list[TriconexController] = field(default_factory=list)


def _kind(code: int) -> str:
    """As in :class:`.ot_acts.OtOperation`."""
    if code in _WRITES:
        return "write"
    if code in _DOES or code in _BEGINS or code in _ENDS or code in _PARTS:
        return "control"
    return "setup" if code == _ATTACH else "read" if wire.COMMANDS.get(code, "").startswith(("Get ", "Upload ")) else "other"


def _code_text(project: str, sizes: dict[tuple[str, int], int]) -> str:
    """ "NOZOMI": 2 programs and 5 functions, 1,234 bytes."""
    kinds = Counter(kind for kind, _ident in sizes)
    text = " and ".join(plural(kinds[kind], kind) for kind in ("program", "function") if kinds[kind])
    text = f"{text}, {plural(sum(sizes.values()), 'byte')}" if text else ""
    return ": ".join(part for part in (f'"{project}"' if project else "", text) if part)


class _Download:
    """A program on its way into a controller."""

    def __init__(self, talk: Talk, about: str, project: str) -> None:
        self.talk, self.about, self.project = talk, about, project  # "all", "change", "" when its beginning was not captured
        self.tally = Tally()
        self.sizes: dict[tuple[str, int], int] = {}
        self.end = ""

    def tell(self, acts: Any, project: str) -> None:
        detail = _code_text(self.project or project, self.sizes)
        if not self.sizes and not self.tally.failed:
            detail = ", ".join(filter(None, (detail, "no program captured")))
        if self.end == "cancelled":
            acts.tell(*self.talk.pair, self.tally, "MEDIUM", "Program download cancelled over TriStation", "Program download cancelled", detail, "",
                      outcome="cancelled")
            return
        if not self.end and not self.tally.failed:
            detail += ", not complete"
        title, action, attack = (("Program changed online over TriStation", "Program changed online", "T0843.002") if self.about == "change" else
                                 ("Program downloaded over TriStation", "Program downloaded", "T0843.001" if self.about else "T0843"))
        acts.tell(*self.talk.pair, self.tally, "HIGH", title, action, detail, attack,
                  outcome=self.end or ("accepted" if self.tally.accepted and not self.tally.refused else ""))


class _Upload:
    """The program that a client read out of a controller."""

    def __init__(self) -> None:
        self.tally = Tally()
        self.sizes: dict[tuple[str, int], int] = {}


class _Part(NamedTuple):
    """A request that belongs to a download; ``whole`` is the program or
    function that ends with it."""

    download: _Download
    code: int
    whole: Optional[tuple[str, int, bytes]]


class _Controllers(Identities):
    order = ("model", "project", "loaded")


class _Reader(Exchanges):
    size = staticmethod(wire.message_size)
    home = frozenset({TRISTATION_PORT, TSAA_PORT})
    protocol = "TriStation"
    unknown = frozenset({wire.REJECTS[0xC8], wire.REJECTS[0xF5], wire.REJECTS[0xF6]})

    def __init__(self) -> None:
        super().__init__()
        self.known = _Controllers()
        self.projects: dict[str, str] = {}
        self.controllers: dict[str, list[TriconexController]] = {}
        self.shown: dict[str, tuple[Counter[str], dict[str, tuple[str, Any]]]] = {}  # the key switch of each, and who heard of a position first
        self.downloads: list[_Download] = []
        self.running: dict[Talk, _Download] = {}
        self.uploads: dict[tuple[str, str], _Upload] = {}
        self.pieces: dict[tuple[Talk, int], tuple[int, bytearray]] = {}
        self.signed: dict[tuple[str, str, bool], dict[tuple[str, int, bytes], Tally]] = {}  # TRITON's code: written, or read out
        self.polls: dict[str, list[tuple[Talk, Any]]] = {}

    def role(self, payload: bytes) -> Optional[bool]:
        said = wire.read(payload)
        if said is not None:
            return not said.answer
        frame = wire.read_tsaa(payload)
        return None if frame is None else frame.kind in wire.TSAA_REQUESTS

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = wire.read(raw)
        if said is None:
            frame = wire.read_tsaa(raw)
            return [self._tsaa(frame, talk, origin) if frame is not None else "Damaged message"]
        if said.kind != wire.COMMAND:
            return [self._link(said.kind, talk, origin)]
        if not said.answer:
            return [self._ask(said, talk, origin)]
        refusal = wire.reason(said.data[0]) if said.code == wire.REJECTED and said.data else wire.reason(said.code) if said.code >= 0xC8 else ""
        request = self.answered(talk, said.number, refusal)
        self._learn(said, talk, origin)
        return [f"{request.name if request is not None else wire.ANSWERS.get(said.code, 'Answer').removesuffix(' response')} (answer)"]

    # ---- TriStation ----

    def _link(self, kind: int, talk: Talk, origin: Any) -> str:
        name = wire.LINKS[kind]
        if kind in (wire.CONNECT, wire.DISCONNECT):
            if kind == wire.CONNECT:
                self.begins(talk)
            self.running.pop(talk, None)
            self.asked(talk, "link", name, "setup", origin)
        elif kind == wire.PING:
            self.done(talk, name, "setup", origin)
        elif kind in (2, 3):
            self.answered(talk, "link")
        else:
            self.dropped(talk, wire.LINKS[kind].lower() if kind != 9 else wire.LINKS[kind])
        return name

    def _ask(self, said: wire.Message, talk: Talk, origin: Any) -> str:
        code, about = said.code, None
        name = wire.COMMANDS.get(code, f"Command 0x{code:02X}")
        act, detail = _DOES.get(code, (None, ""))
        running = self.running.get(talk)
        if code in _BEGINS or code in _ENDS or code in _PARTS or code in _PARTS_TOO and running is not None and not running.end:
            act, detail, about = None, "", _Part(self._download(talk, said), code, self._piece(talk, said))
            if about.whole is not None:
                kind, ident, body = about.whole
                about.download.sizes[kind, ident] = len(body)
        elif code in _UPLOADS:
            about = self.uploads.setdefault(talk.pair, _Upload())
        self.asked(talk, said.number, name, _kind(code), origin, act, detail, about)
        return name

    def _download(self, talk: Talk, said: wire.Message) -> _Download:
        """The download that a request belongs to."""
        running = self.running.get(talk)
        if running is None or said.code in _BEGINS or running.end:
            running = self.running[talk] = _Download(talk, _BEGINS.get(said.code, ""), wire.project(said.code, said.data))
            self.downloads.append(running)
        return running

    def _piece(self, talk: Talk, said: wire.Message) -> Optional[tuple[str, int, bytes]]:
        """The program or function that a message completes."""
        piece = wire.block(said.data) if said.code in _CODE else None
        if piece is None:
            return None
        key = (talk, said.code)
        if not piece.offset:
            self.pieces.pop(key, None)
            if len(self.pieces) >= _MANY:
                del self.pieces[next(iter(self.pieces))]
            self.pieces[key] = piece.ident, bytearray()
        ident, body = self.pieces.get(key, (-1, bytearray()))
        if ident != piece.ident or len(body) != 4 * piece.offset:
            return None  # one before it is missing
        body += piece.body
        if len(body) < 4 * piece.total:
            return None
        del self.pieces[key]
        return _CODE[said.code], ident, bytes(body)

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        about = request.about
        if isinstance(about, _Part):
            about.download.tally.add(request.origin, refusal)
            if about.code in _ENDS and refusal == "":
                about.download.end = _ENDS[about.code]
            if about.whole is not None:
                self._judge(talk, about.whole, request.origin, refusal, True)
        elif isinstance(about, _Upload):
            about.tally.add(request.origin, refusal)
        elif isinstance(about, Write) and not refusal:
            for index, value in enumerate(about.values):
                self.values.wrote((talk.server, f"alias {wire.alias(about.bin, about.offset + index)}"), value, talk.client, request.origin)

    def _judge(self, talk: Talk, whole: tuple[str, int, bytes], origin: Any, refusal: Optional[str], written: bool) -> None:
        if wire.is_triton(whole[2]):
            rows = self.signed.setdefault((*talk.pair, written), {})
            if whole in rows or len(rows) < _MANY:
                rows.setdefault(whole, Tally()).add(origin, refusal)

    def _learn(self, said: wire.Message, talk: Talk, origin: Any) -> None:
        """What an answer says about the controller or its program."""
        if said.code == 0x6C:
            self._stands(wire.status(said.data[2:]), talk, origin)
        elif said.code == 0x77:
            self._stands(wire.chassis(said.data), talk, origin)
        elif said.code == 0x6A:
            self.known.learn(talk.server, "model", wire.model(said.data), talk.client, origin)
        elif said.code in _CODE:
            whole = self._piece(talk, said)
            if whole is not None:
                self.uploads.setdefault(talk.pair, _Upload()).sizes[whole[:2]] = len(whole[2])
                self._judge(talk, whole, origin, "", False)

    def _stands(self, status: Optional[Status], talk: Talk, origin: Any) -> None:
        if status is None or not is_unicast_host_ip(talk.server):
            return
        if status.project:
            self.projects[talk.server] = status.project
            if status.version or f'"{status.project}"' not in self.known.facts.get(talk.server, {}).get("project", ""):
                self.known.learn(talk.server, "project", f'project "{status.project}" {status.version}'.rstrip(), talk.client, origin)
        if status.loaded:
            self.known.learn(talk.server, "loaded", f"loaded {status.loaded}" + (f' by "{status.loaded_by}"' if status.loaded_by else ""),
                             talk.client, origin)
        if status.key:
            positions, first = self.shown.setdefault(talk.server, (Counter(), {}))
            positions[status.key] += 1
            first.setdefault(status.key, (talk.client, origin))
        rows = self.controllers.setdefault(talk.server, [])
        for row in rows:
            if row.project == status.project and all(not old or not new or old == new for old, new in (
                    (row.version, status.version), (row.loaded, status.loaded), (row.loaded_by, status.loaded_by))):
                break
        else:
            row = TriconexController(talk.server, status.project, first_seen=origin[1])
            if len(rows) < _MANY:
                rows.append(row)
        row.version, row.loaded, row.loaded_by = row.version or status.version, row.loaded or status.loaded, row.loaded_by or status.loaded_by
        for counted, text in ((row.key_switch, status.key), (row.states, status.state)):
            if text:
                counted[text] += 1
        row.max_disabled, row.last_seen = max(row.max_disabled, status.disabled), origin[1]

    # ---- TSAA ----

    def _tsaa(self, frame: wire.Frame, talk: Talk, origin: Any) -> str:
        if frame.kind in wire.TSAA_REQUESTS:
            return self._tsaa_ask(frame, talk, origin)
        kind = wire.TSAA_ANSWERS.get(frame.kind)
        if kind is None:
            return "TSAA Events available"
        if kind == _BINS:
            for asked in self.polls.pop(talk.server, ()) if not is_unicast_host_ip(talk.client) else ():
                self.answered(*asked)  # one answer for everybody who asked
        refusal = "" if kind == _BINS else wire.response(frame.data[1:] if kind == _EVENTS else frame.data)
        self.answered_each(talk, ("TSAA", kind, frame.number), refusal, [])
        if kind == _STATUS and not refusal:
            self._stands(wire.status(frame.data[4:], whole=False), talk, origin)
        return f"{wire.TSAA_REQUESTS[kind][0]} (answer)"

    def _tsaa_ask(self, frame: wire.Frame, talk: Talk, origin: Any) -> str:
        name, number = wire.TSAA_REQUESTS[frame.kind][0], ("TSAA", frame.kind, frame.number)
        writes = wire.writes(frame.data) if frame.kind == _WRITE else []
        act = {_WRITE: None if writes else _POINTS_WRITTEN, _SET: _TSAA_CLOCK, _ADJUST: _TSAA_CLOCK}.get(frame.kind)
        detail = wire.clock(frame.data) if frame.kind == _SET else wire.shift(frame.data) if frame.kind == _ADJUST else ""
        self.asked(talk, number, name, "write" if frame.kind == _WRITE else "control" if act else "read", origin, act, detail)
        for index, write in enumerate(writes):
            self.asked(talk, (number, index), "", "write", origin, _OUTPUTS_WRITTEN if write.bin in wire.OUTPUTS else _POINTS_WRITTEN,
                       wire.write_text(write), write)
        if frame.kind == _BINS and len(self.polls.setdefault(talk.server, [])) < _MANY:
            self.polls[talk.server].append((talk, number))
        return name

    # ---- the end ----

    def tell(self) -> None:
        super().tell()
        self._signatures_told()
        for download in self.downloads:
            download.tell(self.acts, self.projects.get(download.talk.server, ""))
        for (client, device), upload in self.uploads.items():
            if upload.tally.asked:
                self.acts.tell(client, device, upload.tally, "MEDIUM", "Program uploaded over TriStation", "",
                               _code_text(self.projects.get(device, ""), upload.sizes), "T0845", outcome="accepted" if upload.tally.accepted else "")
        for device, (positions, first) in self.shown.items():
            self._key_told(device, positions, first)
        for device, rows in self.controllers.items():
            most = max(rows, key=lambda row: row.max_disabled, default=None)
            if most is not None and most.max_disabled:
                self.acts.anomalies.append(IndustrialAnomaly(
                    "MEDIUM", "Points forced in a safety controller", f"{plural(most.max_disabled, 'point')} disabled, which the field no longer changes",
                    "", device, most.first_seen or 0.0))
        self.known.tell(self)

    def _signatures_told(self) -> None:
        """Programs that carry TRITON's own signature. What was written and
        then read back is told once."""
        written = {(device, whole) for (_client, device, into), rows in self.signed.items() if into
                   for whole, tally in rows.items() if not tally.failed}
        for (client, device, into), rows in self.signed.items():
            total, texts = Tally(), []
            for whole, tally in rows.items():
                if into or (device, whole) not in written:
                    total.join(tally)
                    texts.append(f"{whole[0]} {whole[1]} ({len(whole[2]):,} bytes, packet {tally.packet:,})")
            if texts:
                title, attack, more = (("TRITON code written to a safety controller", "T0843.003", "") if into else
                                       ("TRITON code in a safety controller", "T0889", f", read out by {client}"))
                # Who reads it out has not put it there.
                self.acts.tell(client if into else "", device, total, "CRITICAL", title, "", f"the malware's signature in {some(texts)}{more}", attack,
                               outcome="" if into else "accepted")

    def _key_told(self, device: str, positions: Counter[str], first: dict[str, tuple[str, Any]]) -> None:
        opened = [position for position in ("PROGRAM", "REMOTE") if position in positions]
        if not opened:
            return
        said, total = sum(positions[position] for position in opened), sum(positions.values())
        often = "" if total == 1 else f"; in all {total:,} answers" if said == total else f"; in {said:,} of {total:,} answers"
        _client, origin = min((first[position] for position in opened), key=lambda heard: heard[1][0])
        self.acts.anomalies.append(IndustrialAnomaly(
            "MEDIUM", "Safety controller open to changes", f"key switch in {' and '.join(opened)}, which allows changes over the network{often}",
            "", device, origin[1] or 0.0, evidence=[f"packet {origin[0]}"]))


@memoize_analysis
def analyze_safety(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> TriconexAnalysis:
    reader = _Reader()
    seen = analyze_port_protocol(
        port_key="safety", path=path, protocol_name="Triconex", udp_ports={TRISTATION_PORT, TSAA_PORT}, reader=reader, show_status=show_status,
        packets=packets, meta=meta)
    return TriconexAnalysis(
        **{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
        controllers=[row for rows in reader.controllers.values() for row in rows])
