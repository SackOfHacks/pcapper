"""Niagara Fox, the protocol of Tridium's building stations: who asks which
station for what, what a station says about itself, and what was changed.

A message is text: ``fox TYPE NUMBER REPLY CHANNEL COMMAND``, then lines of
``key=type:value`` between ``{`` and ``};;``. The layout is that of
M. Tommasini's Wireshark dissector (github.com/MartinoTommasini/foxdissector).
Tridium has published no list of the commands, so the reports name them as they
stand in the messages, and what one does is told by its verb alone."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, analyze_port_protocol
from .ot_acts import Act, Exchanges, Identities, Talk, Tally
from .tcp_order import Directions, Messages
from .utils import format_duration, format_ts, is_valid_ip, memoize_analysis, plural, text_of

FOX_PORT, FOXS_PORT = 1911, 4911  # the second is Fox inside TLS
NIAGARA_PORTS = frozenset({FOX_PORT, FOXS_PORT})

# ---- messages ----

_FIRST_LINE = rb"fox ([a-z?]) (-?\d{1,10}) (-?\d{1,10}) ([!-~]{1,100}) ([ -~]{1,200})\n"
_HEADER, _HEADER_CUT = re.compile(_FIRST_LINE + rb"\{\n"), re.compile(_FIRST_LINE + rb"\{?")
_FIELD = re.compile(rb"([^\s=]{1,200})=([a-z]):")
_SIZED = re.compile(rb"(?:[!-~]{1,200} )?(\d{1,9})\[")  # bytes ("44[…]") and objects ("bog 61[…]") say how long they are
_END = b"};;\n"
_LONGEST_HEADER, _LONGEST_LINE, _LONGEST_PART = 400, 1 << 16, 1 << 24
_YEAR_MS = 365.25 * 86_400_000

REQUEST, NEWS, KEEP_ALIVE, REPLY, ERROR = "s", "a", "k", "r", "e"

# What Digital Bond's Redpoint script fox-info and zgrab2 say to every
# station, whoever runs them: the made-up host in it is nobody's.
_CANNED = "8b530bc8-76c5-4139-a2ea-0fabd394d305"


class Field(NamedTuple):
    key: str  # "facets.units" for one in a message inside the message
    kind: str  # b bytes, f and i numbers, o object, s text, t time, z yes or no
    value: bytes

    @property
    def text(self) -> str:
        """The value as a report shows it."""
        text = text_of(self.value)
        if self.kind == "b":
            return plural(len(self.value), "byte")
        if self.kind == "z":
            return {"t": "true", "f": "false"}.get(text, text)
        if self.kind == "o":
            values = [value for value in re.findall(r'\bv="([^"]{1,200})"', text) if value.strip()]
            return " ".join(values[:3]) or plural(len(self.value), "byte")
        if self.kind == "t" and re.fullmatch(r"[0-9a-fA-F]{1,13}", text):
            milliseconds = int(text, 16)
            return format_ts(milliseconds / 1000) if milliseconds >= _YEAR_MS else format_duration(milliseconds / 1000)
        return text


class Message(NamedTuple):
    kind: str
    number: int
    reply: int
    channel: str
    command: str
    fields: tuple[Field, ...]

    @property
    def name(self) -> str:
        """The messages of the session itself go by their command alone."""
        return self.command[:1].upper() + self.command[1:] if self.channel == "fox" else f"{self.channel} {self.command}"

    def get(self, key: str) -> str:
        return next((field.text.strip() for field in self.fields if field.key == key), "")


def walk(data: bytes, at: int = 0, found: Optional[list[Field]] = None) -> tuple[int, Optional[int]]:
    """Reads the message that ``data`` opens with, from ``at`` on: how far its
    parts are all there, to go on from when there is more; and how long it is,
    0 for no message, None when more bytes are needed to tell."""
    if at == 0:
        head = _HEADER.match(data)
        if head is None:
            begun = b"fox ".startswith(bytes(data[:4])) and data.find(b"\n") < 0 if len(data) < _LONGEST_HEADER else False
            return 0, None if begun or _HEADER_CUT.fullmatch(data) else 0
        at = head.end()
    inside: list[str] = []  # the messages inside this one that are still open
    while True:
        left = len(data) - at
        if data.startswith(b"}", at):
            if data.startswith(_END, at):
                return at, at + len(_END)
            if not data.startswith(b"}\n", at):
                return (at, None) if _END.startswith(bytes(data[at:at + 4])) else (0, 0)
            at += 2
            del inside[-1:]
            continue
        field = _FIELD.match(data, at)
        if field is None:
            return (at, None) if left < 200 and data.find(b"\n", at) < 0 else (0, 0)
        kind, start = field[2].decode(), field.end()
        key = ".".join([*inside, text_of(field[1])]) if found is not None else ""
        if kind in "bo":
            sized = _SIZED.match(data, start)
            if sized is None:
                return (at, None) if len(data) - start < 220 and data.find(b"\n", start) < 0 else (0, 0)
            start, end = sized.end(), sized.end() + int(sized[1])
            if int(sized[1]) > _LONGEST_PART or not b"]\n".startswith(bytes(data[end:end + 2])):
                return 0, 0
            if len(data) < end + 2:
                return at, None
            behind = end + 2
        elif kind == "m":
            if not b"{\n".startswith(bytes(data[start:start + 2])):
                return 0, 0
            if len(data) < start + 2:
                return at, None
            at = start + 2
            if found is not None:
                inside.append(text_of(field[1]))
            continue
        else:
            end = data.find(b"\n", start, start + _LONGEST_LINE)
            if end < 0:
                return (at, None) if len(data) - start < _LONGEST_LINE else (0, 0)
            behind = end + 1
        if found is not None:
            found.append(Field(key, kind, bytes(data[start:end])))
        at = behind


def opens(data: bytes) -> bool:
    """Whether a message begins here."""
    return _HEADER.match(data) is not None


def read(raw: bytes) -> Optional[Message]:
    head = _HEADER.match(raw)
    if head is None:
        return None
    fields: list[Field] = []
    walk(raw, head.end(), fields)
    kind, number, reply, channel, command = (part.decode() for part in head.groups())
    return Message(kind, int(number), int(reply), channel, command, tuple(fields))


def hello_host(payload: bytes) -> str:
    """The name that a machine gives for itself when it opens a session: ""
    for an address, and for the made-up one of the scan scripts."""
    message = read(payload)
    if message is None or message.name != "Hello" or message.get("vmUuid") == _CANNED:
        return ""
    name = message.get("hostName")
    return "" if is_valid_ip(name) else name


class _Stream(Messages):
    """One direction cut into messages. Only its end shows how long one is, so
    the reader remembers how far it has read the one that is not whole yet."""

    def __init__(self) -> None:
        super().__init__(self._size)
        self._at = 0

    def _size(self, data: bytes) -> Optional[int]:
        if data is not self.buffer:  # whether a segment opens a message
            at, size = walk(data)
            return len(data) + 1 if at and size is None else size
        self._at, size = walk(data, self._at)
        if size:
            self._at = 0  # what follows is another message
        return size

    def skip(self, missing: int, origin: Any) -> list:
        self._at = 0
        return super().skip(missing, origin)


# ---- what a command does ----

_WRITTEN = Act("MEDIUM", "Values written over Niagara Fox", "Values written", "T0836")
_CREATED = Act("MEDIUM", "Objects created over Niagara Fox", "Object created", "T0836")
_INVOKED = Act("MEDIUM", "Actions invoked over Niagara Fox", "Action invoked", "T0871")
_DELETED = Act("HIGH", "Objects deleted over Niagara Fox", "Object deleted", "T0809")

_READS = frozenset("find get list poll query read resolve sub subscribe unsub unsubscribe".split())
_CHANGES = {"set": _WRITTEN, "put": _WRITTEN, "write": _WRITTEN, "add": _CREATED, "create": _CREATED, "invoke": _INVOKED,
            "delete": _DELETED, "remove": _DELETED}
_VERB = re.compile(r"[a-z]+")
_PATH = re.compile(r"[a-z]\w{0,64}:|/|\|")


def _verb(command: str) -> str:
    """"get" of "keystore.getCertificates"."""
    word = _VERB.match(command.rpartition(".")[2])
    return word[0] if word else ""


def _change(message: Message) -> str:
    """"place: value". What the fields of a command are called is not
    published either: the place is the first text that reads like a path."""
    texts = [(field.kind, field.text.strip()) for field in message.fields if field.kind != "t"]
    place = next((text for kind, text in texts if kind == "s" and _PATH.search(text)), "")
    rest = [text for kind, text in texts if text and text != place]
    value = " ".join(rest[:3]) + (" …" if len(rest) > 3 else "")
    return f"{place or message.name}: {value}".removesuffix(": ")


class _Stations(Identities):
    order = ("software", "station", "system", "brand", "host ID", "own address", "logon")


class _Reader(Exchanges):
    size = staticmethod(lambda data: walk(data)[1])
    home = NIAGARA_PORTS
    tls = True  # on port 4911
    protocol = "Niagara Fox"

    def __init__(self) -> None:
        super().__init__()
        self._streams = Directions(_Stream)
        self.known = _Stations()
        self.greeted: dict[tuple[str, str], tuple[Tally, str]] = {}  # and whose words the hello had
        self.used: dict[tuple[str, str], Tally] = {}  # sessions in which more than a hello was said

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = read(raw)
        if said is None:
            return ["Damaged message"]
        if said.kind == KEEP_ALIVE:
            return ["Keep-alive"]
        ours, theirs = (talk, talk.turned()) if asks else (talk.turned(), talk)
        if said.kind in (REPLY, ERROR):
            why = next((field.text.strip() for field in said.fields if field.kind == "s" and field.text.strip()), "") if said.kind == ERROR else ""
            self.answered(theirs, said.reply, "" if said.kind == REPLY else why[:80] or "error")
            return [f"{said.name} (answer)"]
        if said.channel == "fox":
            return self._session(said, talk, asks, origin)
        if asks:
            self.used.setdefault(talk.pair, Tally()).add(origin, "")
        act = _CHANGES.get(_verb(said.command))
        kind = "read" if _verb(said.command) in _READS else "other" if act is None else "write" if act in (_WRITTEN, _CREATED) else "control"
        detail = _change(said) if act else ""
        if said.kind == REQUEST:
            self.asked(ours, said.number, said.name, kind, origin, act, detail)
        elif asks:
            self.done(ours, said.name, kind, origin, act, detail)
        else:
            return [f"{said.name} (from the station)"]
        return [said.name]

    # ---- the session ----

    def _session(self, said: Message, talk: Talk, asks: bool, origin: Any) -> list[str]:
        hello = said.name == "Hello"
        if hello:
            self._learn(said, talk, asks, origin)
        if not asks:
            if hello:
                self.answered(talk, "hello", said.get("fatal")[:80])
            elif said.get("method"):
                self.known.learn(talk.server, "logon", f"logon by {said.get('method')}", talk.client, origin)
            return [f"{said.name} (answer)" if hello else said.name]
        if hello:
            tool = "the hello of the scan scripts fox-info (Redpoint) and zgrab2" if said.get("vmUuid") == _CANNED else (
                "a hello without a name, as Nmap's fox-info sends it" if len(said.fields) <= 2 else "")
            self.greeted.setdefault(talk.pair, (Tally(), tool))[0].add(origin, "")
            self.asked(talk, "hello", said.name, "setup", origin)
            return [said.name]
        self.used.setdefault(talk.pair, Tally()).add(origin, "")
        user = next((field.text.strip() for field in said.fields if "user" in field.key.lower() and field.kind == "s"), "")
        if user:
            self.artifact("logon", f'user "{user}"', *talk.pair, origin)
        self.done(talk, said.name, "setup", origin)
        return [said.name]

    def _learn(self, said: Message, talk: Talk, asks: bool, origin: Any) -> None:
        """What the two ends of a session say about themselves."""
        if said.get("vmUuid") == _CANNED:
            return
        address, to = talk.pair if asks else talk.pair[::-1]
        product = " ".join(filter(None, (said.get("app.name"), said.get("app.version"))))
        host = said.get("hostName")
        for what, text in (
            ("software", f"Niagara {product}" if product else ""),
            ("station", f'station "{said.get("station.name")}"' if said.get("station.name") else ""),
            ("system", " ".join(filter(None, (said.get("os.name"), said.get("os.version")))) + (
                f' on "{host}"' if host and not is_valid_ip(host) and host != said.get("station.name") else "")),
            ("brand", said.get("brandId") and f"brand {said.get('brandId')}"),
            ("host ID", said.get("hostId") and f"host ID {said.get('hostId')}"),
            ("own address", f"own address {said.get('hostAddress')}" if said.get("hostAddress") not in ("", address) else ""),
        ):
            if text:
                self.known.learn(address, what, text, to, origin)

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        for (client, station), (tally, tool) in self.greeted.items():
            if (client, station) not in self.used:
                self.acts.note(client, station, tally, "MEDIUM", "Niagara stations identified",
                               "asked who it is and nothing else" + (f", with {tool}" if tool else ""), "T0888")
        for (client, station), tally in self.used.items():
            self.acts.anomalies.append(IndustrialAnomaly(
                "LOW", "Niagara Fox session without encryption", f"plain Fox; stations also speak it over TLS (port {FOXS_PORT})", client, station,
                tally.first or 0.0, evidence=[f"packet {tally.packet}"]))


@memoize_analysis
def analyze_niagara(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(port_key="niagara", path=path, protocol_name="Niagara Fox", tcp_ports=NIAGARA_PORTS, reader=_Reader(),
                                 show_status=show_status)
