"""CODESYS controllers: who loads, starts, stops and resets their programs,
writes files to them or logs on, and what the runtime says of itself.

What an answer says of its request is public for the logon alone. Of the
others the report says that they were answered, not that they were accepted."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Optional

from . import codesys_wire as wire
from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import STARTED, STOPPED, Act, Exchanges, Identities, Lookers, Password, Tally, Talk
from .utils import memoize_analysis, plural

CODESYS_TCP_PORTS, CODESYS_UDP_PORTS = wire.TCP_PORTS | wire.V2_PORTS, wire.UDP_PORTS

_LOADED = Act("HIGH", "Program downloaded over CODESYS", "Program downloaded", "T0843")
_RESET = Act("HIGH", "Program reset over CODESYS", "Program reset", "T0816")
_FILE = Act("HIGH", "File written over CODESYS", "File written", "T0867")
_READ_FILE = Act("MEDIUM", "File read over CODESYS", "", "T0893")
_GONE = Act("HIGH", "File deleted over CODESYS", "File deleted", "T0809")
_RENAMED = Act("MEDIUM", "File renamed over CODESYS", "File renamed", "T0849")
_CERTIFICATE = Act("HIGH", "Certificates changed over CODESYS", "Certificates changed", "T0836")
_ACTS = {
    (wire.DEVICE, 4): Act("HIGH", "Device erased over CODESYS", "Device erased", "T0809"),
    (wire.DEVICE, 6): Act("HIGH", "Operating mode set over CODESYS", "Mode changed", "T0858"),
    (wire.DEVICE, 9): Act("MEDIUM", "Device renamed over CODESYS", "Device renamed", "T0836"),
    (wire.APP, 3): Act("", "", "Program created"), (wire.APP, 4): Act("HIGH", "Program deleted over CODESYS", "Program deleted", "T0809"),
    **{(wire.APP, number): _LOADED for number in (5, 7, 48, 52)},
    (wire.APP, 6): Act("HIGH", "Program changed online over CODESYS", "Program changed online", "T0843.002"),
    (wire.APP, 16): STARTED, (wire.APP, 17): STOPPED, (wire.APP, 18): _RESET, (wire.APP, 36): _RESET,
    (wire.APP, 19): Act("MEDIUM", "Breakpoints set over CODESYS", "Breakpoint set", "T0858"), (wire.APP, 21): Act("", "", "Breakpoint deleted"),
    (wire.APP, 25): Act("", "", "Next statement set"), (wire.APP, 32): Act("", "", "Forced values released"),
    (wire.APP, 34): Act("MEDIUM", "Program run step by step over CODESYS", "Single cycle run", "T0858"),
    (wire.APP, 35): Act("", "", "Boot project created"), (wire.APP, 38): Act("MEDIUM", "Boot project loaded over CODESYS", "Boot project loaded",
        "T0843"),
    (wire.APP, 39): Act("", "", "Boot project registered"), (wire.APP, 53): Act("MEDIUM", "Program uploaded over CODESYS", "", "T0845"),
    (wire.APP, 54): Act("", "", "Retained values saved"), (wire.APP, 55): Act("MEDIUM", "Retained values restored over CODESYS",
        "Retained values restored", "T0836"),
    (wire.FILES, 2): _FILE, (wire.FILES, 3): _FILE, (wire.FILES, 5): _READ_FILE, (wire.FILES, 6): _READ_FILE, (wire.FILES, 14): _GONE,
    (wire.FILES, 17): _GONE, (wire.FILES, 15): _RENAMED, (wire.FILES, 18): _RENAMED, (wire.FILES, 16): Act("", "", "Directory created"),
    (wire.SHELL, 1): Act("HIGH", "Shell command run over CODESYS", "Shell command run", "T1701"),
    (0x1B, 2): Act("MEDIUM", "Values written over CODESYS", "Values written", "T0836"),
    **{(0x22, number): _CERTIFICATE for number in (1, 3, 4, 7)},
}
_ARRANGES = frozenset({(wire.DEVICE, 2), (wire.DEVICE, 3), (wire.DEVICE, 8), (wire.DEVICE, 10), (wire.APP, 1), (wire.APP, 2), (wire.APP, 8),
                       (wire.APP, 50),
                       (wire.APP, 57), (wire.APP, 64), (wire.FILES, 8), (wire.FILES, 9)})
_CARRIES = {(wire.FILES, 4): _FILE, **{(wire.APP, number): _LOADED for number in (5, 7, 48, 52)},
            (wire.APP, 6): _ACTS[wire.APP, 6]}  # what is sent, by its size
_WRITES = frozenset({(wire.FILES, 4), (0x1B, 2), (wire.DEVICE, 9), (wire.APP, 55)})
_LOGONS = {(wire.DEVICE, 2): "device", (wire.DEVICE, 8): "device", (wire.APP, 1): "application"}
_USER, _PASSWORD, _STATUS, _SESSION = 0x10, 0x11, 0x20, 0x21  # tags of the logon
_OPEN_PARTS = 256  # requests whose last block has not come
_SHOWN = 60  # characters of a name, a path, a command


@dataclass
class CodesysLogon:
    """Logons of one client at one controller as one user."""

    client: str
    device: str
    user: str
    at: str  # "device", "application"
    attempt_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class CodesysAnalysis(IndustrialAnalysis):
    logons: list[CodesysLogon] = field(default_factory=list)


class _Reader(Exchanges):
    size = staticmethod(wire.size)
    home = wire.TCP_PORTS | wire.UDP_PORTS
    shared = wire.V2_PORTS
    protocol = "CODESYS"

    def __init__(self) -> None:
        super().__init__()
        self.acts.word = "answered"
        self.parts: dict[tuple[Talk, bool, int], tuple[Any, int, dict[int, bytes]]] = {}  # of a request: where it began, its size, its blocks
        self.everybody: dict[tuple[str, int], Talk] = {}  # questions to a whole network, by client and number
        self.known = Identities()
        self.looked = Lookers()
        self.logons: dict[tuple[str, str, str, str], Tally] = {}
        self.carried: Counter[tuple[str, str, Act]] = Counter()  # bytes
        self.sealed: Counter[tuple[str, str]] = Counter()
        self.version2: Counter[tuple[str, str]] = Counter()

    def role(self, payload: bytes) -> Optional[bool]:
        if payload[:2] == wire.V2_MAGIC:
            return True if wire.asks_v2(payload) else False if wire.device_v2(payload) else None
        said = wire.datagram(payload)
        if said is None:
            return None
        if said.service in (wire.ASK_NAME, wire.SAY_NAME):
            return said.service == wire.ASK_NAME
        part = wire.part(said.body) if said.service == wire.CHANNEL else None
        return part.asks if part is not None and part.kind in (wire.BLOCK, wire.OPEN, wire.OPENED) else None

    # ---- messages ----

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if raw[:2] == wire.V2_MAGIC:
            return [self._version2(raw, talk, origin)]
        said = wire.datagram(raw)
        if said is None:
            return ["Damaged message"]
        if said.service in (wire.NOTIFY, wire.NOTIFIED):
            return ["Address notification" + (" (answer)" if said.service == wire.NOTIFIED else "")]
        if said.service in (wire.ASK_NAME, wire.SAY_NAME):
            return [self._name(said, talk, origin)]
        part = wire.part(said.body) if said.service == wire.CHANNEL else None
        if part is None:
            return ["Damaged message" if said.service == wire.CHANNEL else f"Service {said.service}"]
        if part.kind == wire.OPEN:
            self.looked.busy.add(talk.client)
            self.asked(talk, ("open", part.number), "Open channel", "setup", origin)
            return ["Open channel"]
        if part.kind == wire.OPENED:
            self.answered(talk, ("open", part.number), f"reason 0x{part.error:X}" if part.error else "")
            return ["Open channel (answer)"]
        if part.kind == wire.FAILED:
            for number in self.open_numbers(talk):
                if number[0] == part.channel:
                    self.answered(talk, number, wire.CHANNEL_ERRORS.get(part.error, f"channel error 0x{part.error:X}"))
            return ["Channel error"]
        if part.kind != wire.BLOCK:
            return [{wire.RECEIVED: "Block received", wire.ALIVE: "Channel kept alive", wire.CLOSE: "Close channel"}.get(part.kind,
                "Get channel info")]
        return self._block(part, talk, asks, origin)

    def _version2(self, raw: bytes, talk: Talk, origin: Any) -> str:
        if wire.asks_v2(raw):
            self.asked(talk, "who", "Identify (version 2)", "read", origin)
            self.looked.ask(talk, origin)
            return "Identify (version 2)"
        said = wire.device_v2(raw)
        if said:
            self.answered(talk, "who")
            self.known.learn(talk.server, "device", ", ".join(said), talk.client, origin)
            return "Identify (version 2, answer)"
        self.version2[talk.pair] += 1
        return "Message of version 2"

    def _name(self, said: wire.Datagram, talk: Talk, origin: Any) -> str:
        """The name service. Who asks a whole network is answered by others
        than the address that was asked."""
        name = wire.name(said.body)
        if name is None:
            return "Damaged message"
        what = {wire.RESOLVE_ADDRESS: "Resolve address", wire.RESOLVE_NAME: "Resolve name", wire.DEVICE_INFO: "Device info"}.get(name.what,
            f"Name service 0x{name.what:X}")
        number = "name", name.number
        if said.service == wire.ASK_NAME:
            self.asked(talk, number, what, "read", origin)
            self.everybody[talk.client, name.number] = talk
            self.looked.ask(talk, origin)
            return what
        if self.answered(talk, number) is None:
            around = self.everybody.get((talk.client, name.number))
            if around is not None and self.waits(around, number) is not None:
                self.answered(around, number)
        self.known.learn(talk.server, "device", ", ".join(wire.device(name)), talk.client, origin)
        return f"{what} (answer)"

    def _block(self, part: wire.Part, talk: Talk, asks: bool, origin: Any) -> list[str]:
        key = talk, asks, part.channel
        if part.size is not None:
            if len(self.parts) >= _OPEN_PARTS:
                del self.parts[next(iter(self.parts))]
            self.parts[key] = origin, part.size, {}
        begun = self.parts.get(key)
        if begun is None:
            return ["Block without its beginning"]
        first, size, blocks = begun
        blocks[part.number] = part.data
        if sum(map(len, blocks.values())) < size:
            return ["Block"]
        del self.parts[key]
        said = wire.service(b"".join(data for _number, data in sorted(blocks.items())))
        if said is None:
            return ["Damaged message"]
        number = part.channel, said.group, said.command
        if said.answer:
            self._answer(said, talk, number)
            return [f"{said.name} (answer)"]
        self.looked.busy.add(talk.client)
        self._request(said, talk, number, first)
        return [said.name]

    def begins(self, talk: Talk) -> None:
        super().begins(talk)
        for key in [key for key in self.parts if key[0] == talk]:
            del self.parts[key]

    # ---- requests to the runtime ----

    def _request(self, said: wire.Service, talk: Talk, number: Any, origin: Any) -> None:
        what = said.group, said.command
        act, about = _ACTS.get(what), None
        kind = ("setup" if what in _ARRANGES else "write" if what in _WRITES else "control" if act is not None and act.action or act is _RESET else
                "read" if what in wire.COMMANDS else "other")
        words: list[str] = []
        if said.sealed:
            self.sealed[talk.pair] += 1
        elif what in _LOGONS:
            user = next((wire.text_of(data).strip("\0") for tag, data in wire.tags(said.content) if tag == _USER), "")
            about = Password.of(user, None) if user else None
            words = [user]
        elif act is not None and said.group != wire.USERS:
            words = [text if len(text) <= _SHOWN else text[:_SHOWN] + "…" for text in wire.texts(said.content)[:2]]
        most = max((len(data) for _tag, data in wire.tags(said.content)), default=0) if what in _CARRIES else 0
        if most > _SHOWN:  # else it is a name
            self.carried[(*talk.pair, _CARRIES[what])] += most
        detail = " -> ".join(words) if act is _RENAMED else ", ".join(words)
        self.asked(talk, number, said.name, kind, origin, act, "" if what in _LOGONS else detail, about)
        if what in _LOGONS:
            self.logons.setdefault((*talk.pair, words[0] if words else "not visible", _LOGONS[what]), Tally()).add(origin, None)

    def _answer(self, said: wire.Service, talk: Talk, number: Any) -> None:
        refusal = ""
        waiting = self.waits(talk, number)
        if (said.group, said.command) in _LOGONS and not said.sealed:
            facts = dict(wire.tags(said.content))
            status = facts.get(_STATUS, b"")
            refusal = f"status 0x{status[:4].hex()}" if any(status) and not any(facts.get(_SESSION, b"")) else ""
            if waiting is not None:
                self._logged(talk, waiting, _LOGONS[said.group, said.command], refusal)
        self.answered(talk, number, refusal)

    def _logged(self, talk: Talk, waiting: Any, where: str, refusal: str) -> None:
        user = waiting.about.user if waiting.about is not None else ""
        tally = self.logons.get((*talk.pair, user, where))
        if tally is not None:
            tally.asked -= 1
            tally.add(waiting.origin, refusal)
            self.wrong = self.wrong | ({refusal} if refusal and user else set())

    # ---- the end ----

    def tell(self) -> None:
        self._give_up()
        for (client, device, act), count in self.carried.items():
            if (client, device, act) in self._told:
                self._told[client, device, act][1][plural(count, "byte")] += 1
        super().tell()
        self.known.tell(self)
        self.looked.tell(self.acts, "CODESYS devices identified")

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        for rows, what, why in ((self.sealed, "request", "encrypted"), (self.version2, "message",
            "of CODESYS version 2 only the identification is public")):
            analysis.errors += [f"{plural(count, what)} between {client} and {device} not read: {why}." for (client, device), count in rows.items()]


@memoize_analysis
def analyze_codesys(path: Path, show_status: bool = True) -> CodesysAnalysis:
    reader = _Reader()
    seen = analyze_port_protocol(
        port_key="codesys", path=path, protocol_name="CODESYS", tcp_ports=set(CODESYS_TCP_PORTS), udp_ports=set(CODESYS_UDP_PORTS),
        reader=reader, show_status=show_status)
    return CodesysAnalysis(
        **{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
        logons=[CodesysLogon(*key, tally.asked, sum(tally.refused.values()), tally.unanswered, tally.first, tally.last)
                for key, tally in sorted(reader.logons.items(), key=lambda row: (row[1].packet, row[0]))])
