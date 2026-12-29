"""Mitsubishi's MELSEC controllers: what they were asked for over SLMP (the MC
protocol) and over MELSOFT, the protocol of GX Works, and what they answered.
For the messages and where they are described see :mod:`.melsec_wire`."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from . import melsec_wire as wire
from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import SENT, STARTED, STOPPED, Act, Exchanges, Identities, Password, Talk, Tally
from .utils import memoize_analysis, plural, some

MELSEC_TCP_PORT, MELSEC_UDP_PORT = 5007, 5006
MELSOFT_TCP_PORT, MELSOFT_UDP_PORT = 5562, 5560
EVERYONE = "255.255.255.255"  # a controller on the station's own cable is spoken to, and answers, like this

COMMANDS = {
    0x0101: "Read Type Name", 0x0401: "Device Read", 0x0403: "Device Read Random", 0x0406: "Device Read Block", 0x041A: "Array Label Read",
    0x041C: "Label Read Random", 0x0601: "Extend Unit Read", 0x0613: "Memory Read", 0x0619: "Self Test", 0x0801: "Entry Monitor Device",
    0x0802: "Execute Monitor", 0x1001: "Remote Run", 0x1002: "Remote Stop", 0x1003: "Remote Pause", 0x1005: "Remote Latch Clear",
    0x1006: "Remote Reset", 0x1401: "Device Write", 0x1402: "Device Write Random", 0x1406: "Device Write Block", 0x141A: "Array Label Write",
    0x141B: "Label Write Random", 0x1601: "Extend Unit Write", 0x1613: "Memory Write", 0x1617: "Clear Error", 0x1630: "Remote Password Unlock",
    0x1631: "Remote Password Lock", 0x1810: "Read Directory/File", 0x1811: "Search Directory/File", 0x1820: "New File", 0x1822: "Delete File",
    0x1824: "Copy File", 0x1825: "Change File State", 0x1826: "Change File Date", 0x1827: "Open File", 0x1828: "Read File",
    0x1829: "Write File", 0x182A: "Close File", 0x2101: "Ondemand",
}
MELSOFT_COMMANDS = {
    0x0114: "MELSOFT authentication", 0x0121: "Read Type Name", 0x0410: "Device Read", 0x0411: "Device Read Random", 0x1410: "Device Write",
    0x1411: "Device Write Random", 0x182C: "Update File Size", 0x1836: "Write File to Storage", 0x1837: "Close File",
    0x1859: "Read Directory/File", 0x185F: "Search Directory/File", 0x1867: "Open File", 0x1868: "Read File", 0x1869: "Write File",
    0x186A: "Close File", 0x0B16: "Online change: write", 0x1730: "Online change: begin", 0x1731: "Online change: go on",
}
_SESSION = frozenset({"MELSOFT authentication", "MELSOFT challenge", "MELSOFT connection", "Self Test", "Entry Monitor Device", "Clear Error",
                      "Remote Password Unlock", "Remote Password Lock", "Open File", "Close File"})
_CONTROL = frozenset({"Remote Run", "Remote Stop", "Remote Pause", "Remote Latch Clear", "Remote Reset"})
_WRITTEN = Act("MEDIUM", "Values written over MELSEC", "Values written", "T0836")
_ACTS = {
    "Remote Run": STARTED, "Remote Stop": STOPPED, "Remote Pause": Act("HIGH", "Controller paused over MELSEC", "Controller paused", "T0858"),
    "Remote Latch Clear": Act("HIGH", "Latched values cleared over MELSEC", "Latched values cleared", "T0809"),
    "Remote Reset": Act("HIGH", "Controller restarted over MELSEC", "Controller restarted", "T0816"),
    "Device Write": _WRITTEN, "Device Write Random": _WRITTEN, "Device Write Block": _WRITTEN, "Array Label Write": _WRITTEN,
    "Label Write Random": _WRITTEN, "Memory Write": Act("MEDIUM", "Buffer memory written over MELSEC", "Buffer memory written", "T0836"),
    "Extend Unit Write": Act("MEDIUM", "Buffer memory written over MELSEC", "Buffer memory written", "T0836"),
    "New File": Act("", "", "File created"), "Delete File": Act("HIGH", "File deleted over MELSEC", "File deleted", "T0809"),
    "Copy File": Act("HIGH", "File written over MELSEC", "File written", "T0867"),
    "Change File State": Act("LOW", "File attributes changed over MELSEC", "File attributes changed"),
    "Change File Date": Act("", "", "File date changed"),
}
_PARTS = frozenset({"Write File", "Update File Size", "Write File to Storage", "Online change: begin", "Online change: write",
                    "Online change: go on"})
_WRONG, _WRONG_AGAIN = "wrong password", "wrong password, for the tenth time"
# End codes, after JY997D56001 and (0x4006) the talk named in melsec_wire.
ERRORS = {
    0x4006: "initial communication failed", 0xC035: "device not reachable", 0xC050: "not convertible from ASCII", 0xC051: "too many bits",
    0xC052: "too many words", 0xC053: "too many bits", 0xC054: "too many words", 0xC056: "address out of range", 0xC057: "wrong length",
    0xC058: "wrong length", 0xC059: "no such command", 0xC05B: "device not accessible", 0xC05C: "error in the request",
    0xC05F: "not possible for this CPU", 0xC060: "error in the request", 0xC061: "wrong length", 0xC0D8: "too many blocks", 0xC200: _WRONG,
    0xC201: "locked by a password", 0xC204: "unlocked by another station", 0xC810: _WRONG, 0xC815: _WRONG_AGAIN,
    0xC816: "locked after wrong passwords",
}
_PROGRAMS = frozenset({"PRG", "QPG", "PFB"})
_MOST = 2_000  # values kept of one message
_CLEARING = 64  # devices set to one value at once: memory cleared, not the process at work


class Span(NamedTuple):
    """Devices one after the other, with what was written to them."""

    device: str
    first: int
    count: int
    values: list[int]

    @property
    def uniform(self) -> bool:
        return self.count > 4 and len(set(self.values)) == 1

    def shown(self, octal: bool = False) -> str:
        """"D100: 0x0001", "M0, 16 items: on off …", "D0 to D468: all 0x0000"."""
        values = [("on" if value else "off") if self.device in wire.BITS else f"0x{value:04X}" for value in self.values]
        where = wire.place(self.device, self.first, octal)
        if self.uniform:
            return f"{where} to {wire.place(self.device, self.first + self.count - 1, octal)}: all {values[0]}"
        return where + (f", {self.count:,} items" if self.count != 1 else "") + (f": {' '.join(values[:4])}" if values else "") + (
            " …" if len(values) > 4 else "")


def _items(data: wire.Fields, count: int, bits: bool, device: str) -> list[int]:
    """The values of a stretch of devices: a point each, or words, which hold
    16 points of a device that has only bits."""
    if bits:
        if data.ascii_form:
            return [int(byte == 0x31) for byte in data.take(count)]
        return [byte >> shift & 1 for byte in data.take((count + 1) // 2) for shift in (4, 0)][:count]
    words = [data.number(2) for _ in range(count)]
    return [word >> bit & 1 for word in words for bit in range(16)] if device in wire.BITS else words


def _written(name: str, subcommand: int, data: wire.Fields) -> list[Span]:
    """What an SLMP write goes to. The extended subcommands, for devices of
    other modules, are not taken apart."""
    bits, wide = bool(subcommand & 1), bool(subcommand & 2)
    spans: list[Span] = []

    def add(device: str, first: int, values: list[int]) -> None:
        spans.append(Span(device, first, len(values), values))

    if subcommand & 0x80:
        return spans
    if name == "Device Write":
        device, first = data.device(wide)
        add(device, first, _items(data, data.number(2), bits, device))
    elif name == "Device Write Random" and bits:
        for _ in range(data.number(1)):
            add(*data.device(wide), [data.number(2 if wide else 1) & 1])
    elif name == "Device Write Random":
        words, doubles = data.number(1), data.number(1)
        for size in [1] * words + [2] * doubles:
            device, first = data.device(wide)
            add(device, first, _items(data, size, False, device))
    elif name == "Device Write Block":
        for _ in range(data.number(1) + data.number(1)):
            device, first = data.device(wide)
            add(device, first, _items(data, data.number(2), False, device))
    return spans


def _labels(data: wire.Fields) -> str:
    """The first of the labels that a write names, by their variables' names."""
    points, abbreviations = data.number(2), data.number(2)
    if abbreviations:
        return plural(points, "label")
    first = data.wide_text(data.number(2))
    return first + (f" and {points - 1} more" if points > 1 else "")


def _melsoft_span(data: wire.Fields, writes: bool) -> Span:
    """The stretch of memory in MELSOFT's own read or write."""
    data.take(10)
    area, first, _zero, count = data.number(2), data.number(4), data.number(4), data.number(2)
    device = wire.AREAS.get(area, f"area 0x{area:02X} ")
    values: list[int] = []
    if writes:
        values = _memory(device, data.rest, count)
    return Span(device, first, count, values)


def _memory(device: str, data: bytes, count: int) -> list[int]:
    """Words, or bits from the lowest one on."""
    if device in wire.BITS:
        return [data[at >> 3] >> (at & 7) & 1 for at in range(min(count, 8 * len(data)))]
    size = 4 if device in wire.LONG else 2
    return [int.from_bytes(data[at:at + size], "little") for at in range(0, size * min(count, len(data) // size), size)]


class _File:
    """A file on its way: many requests, one act."""

    def __init__(self, name: str = "", writes: bool = True) -> None:
        self.name, self.writes = name, writes
        self.pair = ("", "")
        self.tally, self.size = Tally(), 0

    @property
    def program(self) -> bool:
        return self.name.rpartition(".")[2].upper() in _PROGRAMS


class _Odd:
    """A request whose number doesn't follow the one before it."""

    def __init__(self, number: int, text: str, origin: Any) -> None:
        self.number, self.text, self.origin = number, text, origin
        self.refusal: Optional[str] = None
        self.proven = False


def _file_name(name: str, message: wire.Message) -> tuple[str, bool, str]:
    """The name in a request about a file, whether it is opened to be written,
    and the password shown for it."""
    data, writes = message.data, False
    if message.command >= 0x1850:  # of the iQ-F series
        data.take(4)
        if name == "Open File":
            writes = data.number(2) == 0x0100
            data.take(6)
        else:
            data.take(2)
        return data.wide_text(data.number(2) // 2), writes, ""
    wide, password = message.subcommand == 0x40, ""
    if name == "New File":
        data.take(8 if data.ascii_form else 4)
        data.number(2)
        data.number(4)
    else:
        password = data.text(data.number(2) if wide else 4)
        if name == "Open File":
            writes = data.number(2) == 0x0100
        data.number(2)
    count = data.number(2)
    return data.wide_text(count) if wide else data.text(count), writes, password.strip("0")


def _copied(message: wire.Message) -> str:
    """"MAIN.QPG to OLD.QPG"."""
    data, wide, names = message.data, message.subcommand == 0x40, []
    data.take(16 if data.ascii_form else 8)
    for _ in range(2):  # the destination comes first
        data.text(data.number(2) if wide else 4)
        data.number(2)
        count = data.number(2)
        names.append(data.wide_text(count) if wide else data.text(count))
    return f"{names[1]} to {names[0]}"


class _Reader(Exchanges):
    size = staticmethod(wire.size)
    by_port = True
    home = frozenset({MELSEC_TCP_PORT, MELSEC_UDP_PORT, MELSOFT_TCP_PORT, MELSOFT_UDP_PORT})
    protocol, unknown, wrong = "MELSEC", frozenset({ERRORS[0xC059]}), frozenset({_WRONG, _WRONG_AGAIN})

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.octal: set[str] = set()  # the controllers of the FX series
        self.files: dict[tuple[str, str, int], _File] = {}  # open ones, by the number that the controller gave them
        self.moved: list[_File] = []
        self.changed: dict[tuple[str, str], _File] = {}  # programs changed online
        self.spans: dict[str, Span] = {}  # long stretches of one value, by how they are told
        self.askers: dict[int, str] = {}  # who asked everyone, by its port
        self.behind: dict[Talk, str] = {}  # the controller that answered, there and (port 0) last
        self.numbers: dict[Talk, tuple[int, Optional[_Odd]]] = {}  # the last request's, and the one after it that had another
        self.odd: dict[tuple[str, str, int], _Odd] = {}  # such requests, by packet

    def role(self, payload: bytes) -> Optional[bool]:
        message = wire.read(payload) if (wire.size(payload) or 0) > 0 else None
        return message.asks if message is not None else None

    def feed(self, payload: bytes, talk: Talk, asks: bool, origin: Any, seq: Optional[int], lost: int) -> list[str]:
        if talk.server == EVERYONE:
            self.askers[talk.client_port] = talk.client
        elif talk.client == EVERYONE and talk.client_port in self.askers:
            device, talk = talk.server, Talk(self.askers[talk.client_port], talk.client_port, EVERYONE, talk.port)
            self.behind[talk] = self.behind[talk._replace(client_port=0)] = device
        return super().feed(payload, talk, asks, origin, seq, lost)

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = wire.read(raw)
        if said is None:
            return ["Damaged message"]
        if said.asks and not asks:
            return [f"{COMMANDS.get(said.command, 'Request')} (from the controller)"]
        if said.asks:
            return [self._ask(talk, said, origin)]
        request = self.answered(talk, said.number, ERRORS.get(said.end, f"end code 0x{said.end:04X}") if said.end else "")
        if request is None:
            return ["Answer"]
        if not said.end:
            self._learn(talk, request, said, origin)
        return [f"{request.name} (answer)"]

    def _ask(self, talk: Talk, said: wire.Message, origin: Any) -> str:
        if said.hello:
            name = "MELSOFT challenge" if said.number == wire.CHALLENGE else "MELSOFT connection"
        else:
            name = said.melsoft and MELSOFT_COMMANDS.get(said.command) or COMMANDS.get(said.command, f"Command 0x{said.command:04X}")
        act, detail, about = _ACTS.get(name), "", None
        try:
            detail, about = self._about(talk, name, said)
        except ValueError:
            pass  # a request without its data: the controller will say so
        kind = ("setup" if name in _SESSION else "control" if name in _CONTROL else "write" if act or name in _PARTS
                else "other" if name.startswith("Command 0x") else "read")
        self.asked(talk, said.number, name, kind, origin, act, detail, about)
        if said.melsoft and not said.hello and talk.server != EVERYONE:
            self._in_turn(talk, said.number[1], f"{name} ({detail})" if detail else name, origin)
        return name

    def _about(self, talk: Talk, name: str, said: wire.Message) -> tuple[str, Any]:
        """What a request goes to, in words and for the answer."""
        data, pair = said.data, talk.pair
        if said.command in (0x0410, 0x1410, 0x1411):
            span = _melsoft_span(data, said.command != 0x0410)
            return (self._shown(talk, [span]), [span]) if span.values else ("", span)
        if name in ("Device Write", "Device Write Random", "Device Write Block"):
            spans = _written(name, said.subcommand, data)
            return self._shown(talk, spans), spans
        if name == "Device Read" and not said.subcommand & 0x80:
            device, first = data.device(bool(said.subcommand & 2))
            return "", (Span(device, first, data.number(2), []), bool(said.subcommand & 1))
        if name in ("Array Label Write", "Label Write Random"):
            return _labels(data), None
        if name in ("Memory Write", "Extend Unit Write"):
            address, size = data.number(4), data.number(2)
            module = f"module 0x{data.number(2):X} " if name == "Extend Unit Write" else ""
            return f"{module}address 0x{address:X}, {plural(size, 'byte' if module else 'word')}", None
        if name == "Remote Run":
            forced, clear = data.number(2) == 3, data.number(1)
            return ", ".join(text for text in ("forced" if forced else "", ("", "devices cleared", "latched devices cleared too")[min(clear, 2)])
                             if text), None
        if name == "Remote Password Unlock":
            return "", Password.of("", data.text(data.number(2)))
        if name in ("Open File", "New File", "Delete File", "Change File State", "Change File Date"):
            file, writes, _password = _file_name(name, said)
            return ("", _File(file, writes)) if name == "Open File" else (file, None)
        if name in ("Read File", "Write File"):
            pointer, _offset, size = data.number(2), data.number(4), data.number(2)
            if (*pair, pointer) not in self.files:
                self.files[(*pair, pointer)] = self._moves(_File("", name == "Write File"))
            return "", (self.files[(*pair, pointer)], size)
        if name == "Close File":
            self.files.pop((*pair, data.number(2)), None)
        if name == "Copy File":
            return _copied(said), None
        if name.startswith("Online change"):
            change = self.changed.setdefault(pair, _File())
            if name.endswith("begin") and not change.name:
                change.name = next((text for text in data.rest.decode("utf-16-le", "ignore").split("\0") if text.upper().endswith(".PRG")), "")
            return "", (change, 2 * int.from_bytes(data.rest[6:8], "little") if name.endswith("write") else 0)
        return "", None

    def _shown(self, talk: Talk, spans: list[Span]) -> str:
        octal = self._device(talk) in self.octal
        for span in spans:
            if span.uniform:
                self.spans[span.shown(octal)] = span
        return some([span.shown(octal) for span in spans])

    def _device(self, talk: Talk) -> str:
        if talk.server != EVERYONE:
            return talk.server
        return self.behind.get(talk) or self.behind.get(talk._replace(client_port=0), EVERYONE)

    def _moves(self, file: _File) -> _File:
        self.moved.append(file)
        return file

    def _in_turn(self, talk: Talk, number: int, what: str, origin: Any) -> None:
        """The requests of a connection are numbered one by one. One that has
        another number, while the next goes on from the one before, came from
        somebody else."""
        last, odd = self.numbers.get(talk, (number - 1, None))
        if number == last + 1 & 0xFFFF:
            if odd is not None:
                odd.proven, odd.text = True, f"{odd.text}, numbered {odd.number:,} between {last:,} and {number:,}"
            self.numbers[talk] = number, None
        elif odd is None:
            self.odd[(*talk.pair, origin[0])] = odd = _Odd(number, what, origin)
            self.numbers[talk] = last, odd
        else:
            self.numbers[talk] = number, None

    def _learn(self, talk: Talk, request: Any, said: wire.Message, origin: Any) -> None:
        """What the answer to a request adds to it."""
        data, about = said.data, request.about
        if request.name == "Read Type Name":
            text, device = data.rest[:16].split(b"\0")[0].decode("latin-1").strip(), self._device(talk)
            if text.isprintable():
                self.known.learn(device, "model", text, talk.client, origin)
            if text.startswith("FX"):
                self.octal.add(device)
        elif isinstance(about, _File) and len(data.rest) >= 2:
            self.files[(*talk.pair, data.number(2))] = self._moves(about)
        elif isinstance(about, Span):  # a read of MELSOFT
            self._saw(talk, about, _memory(about.device, data.rest, about.count), request.origin)
        elif request.name == "Device Read" and about is not None:
            span, bits = about
            try:
                self._saw(talk, span, _items(data, min(span.count, _MOST), bits, span.device), request.origin)
            except ValueError:
                pass

    def _saw(self, talk: Talk, span: Span, values: list[int], origin: Any) -> None:
        if not span.device.endswith(" "):
            device = self._device(talk)
            for number, value in enumerate(values[:_MOST], span.first):
                self.values.saw((device, wire.place(span.device, number, device in self.octal)), value, origin[1])

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        if request.name == "Remote Reset" and refusal is None:
            refusal = SENT  # a controller that restarts gives no answer
        about, talk = request.about, talk._replace(server=self._device(talk))
        super()._settle(talk, request, refusal)
        if (*talk.pair, request.origin[0]) in self.odd:
            self.odd[(*talk.pair, request.origin[0])].refusal = refusal
        if isinstance(about, _File) and refusal and about.writes:
            about = self._moves(about), 0
        if isinstance(about, tuple) and isinstance(about[0], _File):
            file, size = about
            file.pair = talk.pair
            file.tally.add(request.origin, refusal)
            file.size += 0 if refusal else size
        elif isinstance(about, list) and not refusal:
            for span in about:
                for number, value in enumerate(span.values[:0 if span.uniform and span.count > _CLEARING else _MOST], span.first):
                    self.values.wrote((talk.server, wire.place(span.device, number, talk.server in self.octal)), value, talk.client, request.origin)

    def disown(self, analysis: IndustrialAnalysis) -> None:
        """An answer to everyone was meant for the one who asked."""
        super().disown(analysis)
        askers = {device: talk.client for talk, device in self.behind.items()}
        for flow in analysis.flows:
            if flow.client == EVERYONE:
                flow.client = askers.get(flow.server, EVERYONE)

    def tell(self) -> None:
        self._give_up()
        for key, (tally, details) in list(self._told.items()):
            client, device, act = key
            if act is _WRITTEN:
                self._told[key] = tally, self._joined(details, device in self.octal)
            odd = self.odd.get((client, device, tally.packet))
            if tally.asked == 1 and odd is not None and odd.proven:  # told as an injected request
                self._told[client, device, act._replace(severity="")] = self._told.pop(key)
        super().tell()
        for (client, device, _packet), odd in self.odd.items():
            if odd.proven:
                self.acts.tell(client, device, Tally().add(odd.origin, odd.refusal), "HIGH", "Request injected over MELSEC", "", odd.text,
                               "T1692.001")
        changes = {file.pair: file for file in self.changed.values() if file.size}
        files: dict[tuple[str, str], list[_File]] = {}
        for file in self.moved:
            if file.tally.asked:
                files.setdefault(file.pair, []).append(file)
        for pair in dict.fromkeys([*changes, *files]):
            self._tell_files(pair, changes.get(pair), files.get(pair, []))
        self.known.tell(self)

    def _joined(self, details: Counter[str], octal: bool) -> Counter[str]:
        """Stretches that follow each other and hold the same value, as one;
        they stand behind the single values, the longest first."""
        long = sorted((self.spans[text] for text in details if text in self.spans), key=lambda span: (span.device, span.values[0], span.first))
        joined: list[Span] = []
        for span in long:
            last = joined[-1] if joined else None
            if last and (last.device, last.values[0]) == (span.device, span.values[0]) and span.first <= last.first + last.count:
                joined[-1] = last._replace(count=max(last.count, span.first + span.count - last.first))
            else:
                joined.append(span)
        joined.sort(key=lambda span: -span.count)
        return Counter({**{text: count for text, count in details.items() if text not in self.spans}, **{span.shown(octal): 1 for span in joined}})

    def _tell_files(self, pair: tuple[str, str], change: Optional[_File], files: list[_File]) -> None:
        written = [file for file in files if file.writes]
        if change is not None:
            self.acts.tell(*pair, change.tally, "HIGH", "Program changed online over MELSEC", "Program changed online",
                           ": ".join(filter(None, (change.name, plural(change.size, "byte")))), "T0843.002", outcome=_outcome(change.tally))
        if written:
            total = Tally()
            for file in written:
                total.join(file.tally)
            names = Counter(file.name.rpartition("\\")[2] or "a file opened before the capture" for file in written)
            detail = f"{plural(len(names), 'file')}, {plural(sum(file.size for file in written), 'byte')}: {some(names)}"
            severity, title, action, attack = (
                ("HIGH", "Program downloaded over MELSEC", "Program downloaded", "T0843") if any(file.program for file in written)
                else ("", "", "File written", "") if change is not None
                else ("HIGH", "Settings written over MELSEC", "Settings written", "T0836")
                if any(file.name.upper().endswith(".PRM") for file in written)
                else ("HIGH", "File written over MELSEC", "File written", "T0867"))
            self.acts.tell(*pair, total, severity, title, action, detail, attack, outcome=_outcome(total))
        read = [file for file in files if not file.writes and file.program and file.size]
        if read:
            total = Tally()
            for file in read:
                total.join(file.tally)
            self.acts.tell(*pair, total, "MEDIUM", "Program uploaded over MELSEC", "",
                           f"{some(Counter(file.name for file in read))}, {plural(sum(file.size for file in read), 'byte')}", "T0845",
                           outcome=_outcome(total))


def _outcome(tally: Tally) -> str:
    return "accepted" if tally.accepted and not tally.refused else ""


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """For ``--creds``: the remote password and the passwords of files, which
    SLMP carries in clear."""
    said = wire.read(payload) if payload and wire.size(payload) == len(payload) else None
    name = COMMANDS.get(said.command, "") if said is not None and said.asks and not said.melsoft else ""
    try:
        if name == "Remote Password Unlock":
            password, kind = said.data.text(said.data.number(2)), "MELSEC Remote Password"  # type: ignore[union-attr]
        elif name in ("Open File", "Delete File", "Change File State"):
            password, kind = _file_name(name, said)[2], "MELSEC File Password"  # type: ignore[arg-type]
        else:
            return []
    except ValueError:
        return []
    return [(kind, None, password, f"SLMP {name} (0x{said.command:04X})")] if password and password.isprintable() else []  # type: ignore[union-attr]


@memoize_analysis
def analyze_melsec(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="melsec", path=path, protocol_name="MELSEC", tcp_ports={MELSEC_TCP_PORT, MELSOFT_TCP_PORT},
        udp_ports={MELSEC_UDP_PORT, MELSOFT_UDP_PORT}, reader=_Reader(), show_status=show_status)
