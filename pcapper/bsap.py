"""BSAP, how Bristol Babcock's and Emerson's RTUs (33xx, TeleFlow, ControlWave)
are read and set: signals by their names, with their values and what the RTU
says to a write, programs loaded, alarms inhibited.

It goes over UDP 1234 (Internet Bristol Protocol), or as the frames of a serial
line through a terminal server; their CRC proves those on any port. Messages
and codes are from Emerson's BSAP Communications Application Programmer's
Reference (D301401X012), the header over UDP is CISA's (icsnpp-bsap)."""

from __future__ import annotations

import struct
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import SENT, Act, Exchanges, Identities, Password, Talk
from .utils import memoize_analysis, some

PROTOCOL_NAME = "BSAP"
BSAP_PORT = 1234
_HEADER, _LONGEST = 14, 1 << 16
_REQUESTS, _ANSWERS = (0x06, 0x84, 0x86), (0x01, 0x05)  # what the header over UDP says of its messages
_COMMANDS, _DOWNLOAD, _DATABASE, _FLOW_COMPUTER, _ALARMS = 0x70, 0x78, 0xA0, 0xA1, 0xAA  # tasks of a node, to which messages go

_LINK = {0x81: "Dial-up acknowledge", 0x83: "Message discarded", 0x85: "Poll", 0x86: "Acknowledge", 0x87: "Nothing to send",
         0x8A: "Acknowledge and poll",
         0x8B: "Acknowledge", 0x95: "No room for a message"}
_TASKS = {
    0x48: ("Diagnostics", "other"), 0x68: ("Flash download", "control"), 0x6A: ("Flash configuration", "other"), _COMMANDS: ("Command", "other"),
    _DOWNLOAD: ("Download data", "control"), 0x88: ("Time and node table", "setup"), 0x89: ("Request time and node table", "read"),
    **dict.fromkeys(range(0x98, 0xA0), ("Pass through to a port", "other")), 0xA2: ("Report by exception", "setup"),
    0xA3: ("Report by exception", "setup"), 0xA8: ("Acknowledge alarms", "control"), 0xA9: ("Initialize alarms", "setup"),
    _ALARMS: ("Alarm report", ""), 0xB0: ("Peer to peer", "other"), 0xB1: ("Peer to peer", "other"),
    0xBF: ("Tunnel to the engineering tool", "other"), **dict.fromkeys(range(0xC1, 0xCC), ("Pass through to a port", "other")),
}
_PARTS = {0: "signals", 1: "arrays", 2: "inputs and outputs", 4: "memory", 5: "arrays", 6: "signals"}  # of the database, by bits 4 to 6 of a function
_EXTENDED = 0x70
_EXTENSIONS = {
    3: ("Read audit file", "read"), 5: ("Check security code", "setup"), 6: ("Set group number", "control"), 7: ("Read archive", "read"),
    8: ("Read statistics", "read"), 9: ("Read arrays", "read"), 10: ("Read information", "read"), 11: ("Write memory", "write"),
    (3, 7): ("Write into audit file", "control"), (3, 8): ("Set audit pointer", "control"), (5, 2): ("Request key", "setup"),
    (6, 3): ("Read group number", "read"), (11, 0): ("Read memory", "read"), **dict.fromkeys(((8, 1), (8, 3), (8, 5), (8, 0x1F)),
        ("Reset statistics", "control")),
}
_FLOW_COMMANDS = {0x0101: ("Reset system", "control"), 0x0102: ("Reset diagnostics", "control"), 0x0201: ("Read clock", "read"),
                  0x0202: ("Read clock", "read"),
                  0x0203: ("Read clock", "read"), 0x0281: ("Set clock", "control"), 0x0400: ("Change node address", "control")}  # of the GFC 3308

_FAILED = 0x80
_ERRORS = ((0x40, "no such function"), (0x20, "wrong version of the load"), (0x10, "no such signal"), (0x08, "wrong type of value"),
           (0x04, "no such signal"))
_ARRAY_ERRORS = ((0x40, "no such function"), (0x08, "read only"), (0x04, "no such array"), (0x02, "outside the array"))
_ELEMENT_ERRORS = {0x02: "read only", 0x04: "no such signal", 0x05: "security violation", 0x06: "manual inhibited", 0x07: "invalid write",
                   0x08: "data ends early",
                   0x09: "incomplete request", 0x10: "no such signal"}
_STATUS = {0x81: "no such function", 0x82: "no such function", 0xFB: "security code refused"}  # of the extended functions
_WRITES = {1: "alarm inhibited", 2: "alarm enabled", 3: "control inhibited", 4: "control enabled", 5: "manual inhibited", 6: "manual enabled",
           7: "marked questionable", 8: "no longer questionable", 9: "on", 10: "off"}
_ANALOG, _STRING, _READ_SECURITY, _WRITE_SECURITY = 11, 13, 14, 15

_WRITTEN = Act("MEDIUM", "Signals written over BSAP", "Signals written", "T0836")
_ALARM_OFF = Act("HIGH", "Alarms inhibited over BSAP", "Alarms inhibited", "T0878")
_SECURITY = Act("HIGH", "Signal security changed over BSAP", "Security changed", "T0892")
_MEMORY = Act("HIGH", "Memory written over BSAP", "Memory written", "T0836")
_LOADED = Act("HIGH", "Program downloaded over BSAP", "Program downloaded", "T0843")
_FIRMWARE = Act("HIGH", "Firmware downloaded over BSAP", "Firmware downloaded", "T1693.001")
_RESTARTED, _CLOCK = Act("HIGH", "Device restarted over BSAP", "Device restarted", "T0816"), Act("LOW", "Clock set over BSAP", "Clock set")
_ADDRESS = Act("MEDIUM", "Node address changed over BSAP", "Address changed", "T0836")
_FLOW_ACTS = {0x0101: _RESTARTED, 0x0281: _CLOCK, 0x0400: _ADDRESS}


def ccitt_checksum(data: bytes) -> int:
    """The CCITT's, reflected and from 0xFFFF on."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0x8408 if crc & 1 else 0)
    return crc


def _word(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 2], "little")


def _until_zero(data: bytes, at: int) -> tuple[str, int]:
    """A text, and where what follows it begins."""
    end = data.find(b"\0", at)
    end = len(data) if end < 0 else end
    return data[at:end].decode("latin-1"), end + 1


def _serial(data: bytes) -> Optional[tuple[int, bytes]]:
    """The size of the frame of a serial line that ``data`` opens with, and
    what is in it: DLE STX, or DLE SOH and the number of a group, then the
    message with each DLE doubled, DLE ETX and the CRC. (0, b"") for none, None
    for one whose end has not come."""
    if data[:1] != b"\x10" or data[1:2] not in (b"", b"\1", b"\2"):
        return 0, b""
    body, at = bytearray(), 2
    while True:
        end = data.find(b"\x10", at)
        if end < 0 or end + 1 >= len(data):
            return None if len(data) < 1_024 else (0, b"")
        body += data[at:end]
        if data[end + 1] == 0x10:
            body.append(0x10)
            at = end + 2
            continue
        if data[end + 1] != 3 or not body or len(data) >= end + 4 and ccitt_checksum(bytes(body) + b"\3") != _word(data, end + 2):
            return 0, b""
        return (end + 4, bytes(body[data[1] == 1 :])) if len(data) >= end + 4 else None


class _Message(NamedTuple):
    asks: bool
    task: int  # it goes to, or an answer comes from; 0 where nothing says which
    number: int
    node: str
    data: bytes  # behind the state of the node


def _from_line(body: bytes) -> _Message:
    """The message of a serial frame: the master of a line has the address 0."""
    down = bool(body[0] & 0x7F)
    if len(body) < 7 or body[2] in _LINK:
        return _Message(down, body[2] if len(body) > 2 else 0, -1, f"node {body[0] & 0x7F}" if down else "", b"")
    if body[0] & 0x80 and len(body) >= 12:  # for a node behind others
        node, body = f"node 0x{_word(body, 2 if down else 4):04X}", body[5:]
    else:
        node = f"node {body[0]}" if down else ""
    return _Message(down, body[2] if down or body[5] in (0, 3) else body[5], _word(body, 3), node, body[7:])


def _from_datagram(data: bytes) -> list[_Message]:
    """The messages behind the header over UDP. A request names its task and
    has the state of the node, an answer goes right on with its result."""
    asks, at, found = _word(data, 4) in _REQUESTS, _HEADER, []
    while at + 10 <= len(data):
        size, number = struct.unpack_from("<IxI", data, at)
        said = data[at : at + max(size, 10)]
        found.append(_Message(asks, said[9] if asks else 0, number, "", said[11 if asks else 9 :]))
        at += len(said)
    return found


def _size(data: bytes) -> Optional[int]:
    if data[:1] == b"\x10":
        serial = _serial(data)
        return serial[0] if serial is not None else None
    if len(data) < _HEADER:
        return 0
    count, kind = struct.unpack_from("<HH", data, 2)
    if _word(data, 0) != _HEADER or (kind not in _REQUESTS + _ANSWERS if count else kind or len(data) != _HEADER) or count > 255:
        return 0
    at = _HEADER
    for _ in range(count):
        size = int.from_bytes(data[at : at + 4], "little")
        if not 10 <= size <= _LONGEST or at + size > len(data):
            return 0
        at += size
    return at


def _messages(raw: bytes) -> list[_Message]:
    serial = _serial(raw) if raw[:1] == b"\x10" else None
    return [_from_line(serial[1])] if serial is not None else _from_datagram(raw)


def _signature(payload: bytes) -> bool:
    size = _size(payload)
    return bool(size and (payload[:1] == b"\x10" or size > _HEADER and payload[18] == 12 and len(payload) - size < 4))


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """For ``--creds``, which hands over every payload: the security codes that
    are asked for in clear."""
    if b"\x70\5\1" not in payload or not _size(payload):
        return []
    codes = [_until_zero(said.data, 3)[0] for said in _messages(payload) if said.asks and said.task == _DATABASE and said.data[:3] == b"\x70\5\1"]
    return [("BSAP Security Code", None, code, f"security code {code!r}") for code in codes]


class _Element(NamedTuple):
    """A signal of an answer."""

    refusal: str
    value: Optional[float] = None
    name: str = ""
    address: int = -1
    version: int = -1


def _element(data: bytes, at: int, fields: bytes, kind: int, failed: bool) -> tuple[_Element, int]:
    """The signal that stands at ``at``, and where the next one begins. Each bit
    of ``fields`` stands for a part of it; ``kind`` is that of all signals (0 on
    or off, 2 a number, 3 a text) where theirs isn't among those."""
    if failed:
        at += 1
        if data[at - 1]:
            return _Element(_ELEMENT_ERRORS.get(data[at - 1], f"error 0x{data[at - 1]:02X}")), at
    value, name, address, version, alarm = None, "", -1, -1, False
    one, two = fields[0], fields[1] if len(fields) > 1 else 0
    if one & 0x80:
        kind, alarm = data[at] & 3, bool(data[at] & 4)
        at += 1
    if one & 0x40:
        if kind == 3:
            _text, at = _until_zero(data, at)
        else:
            value = struct.unpack_from("<f", data, at)[0] if kind == 2 else float(data[at])
            at += 4 if kind == 2 else 1
    at += 6 if one & 0x20 and kind != 3 else 0  # units
    if one & 0x10:
        address = _word(data, at)
        at += 2
    if one & 0x08:
        name, at = _until_zero(data, at)
    at += (2 if kind == 2 else 1) if one & 0x04 and alarm else 0
    if one & 0x02:
        _text, at = _until_zero(data, at)
    at += 12 if one & 0x01 and kind == 0 else 0  # the words for on and off
    at += bool(two & 0x80) + bool(two & 0x40 and alarm)
    for bit in (0x20, 0x10, 0x08):
        if two & bit:
            _text, at = _until_zero(data, at)
    at += 2 * (bool(two & 4) + bool(two & 2)) if alarm and kind == 2 else 0
    if two & 0x01:
        version = _word(data, at)
        at += 2
    return _Element("", value, name, address, version), at


class _Read(NamedTuple):
    """What the answer to a request for signals is read with."""

    places: list[str]
    fields: bytes


class _Written(NamedTuple):
    place: str
    value: Optional[float]


class _Reader(Exchanges):
    shared = frozenset({BSAP_PORT})
    protocol = PROTOCOL_NAME
    unknown = frozenset({"no such function"})
    wrong = frozenset({"security code refused"})
    absent = frozenset({"no such signal", "no such array"})

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.names: dict[tuple[str, str, int], str] = {}  # of the signals, by device, node and address
        self.nodes: dict[tuple[str, str], dict[str, None]] = {}  # that answered from behind each device
        self.asked_of: dict[tuple[Talk, int], str] = {}  # the node that a request went to: an answer on its line doesn't say

    def size(self, data: bytes) -> Optional[int]:
        return _size(data)

    def role(self, payload: bytes) -> Optional[bool]:
        if payload[:1] != b"\x10":
            return {**dict.fromkeys(_REQUESTS, True), **dict.fromkeys(_ANSWERS, False)}.get(_word(payload, 4))
        serial = _serial(payload)
        return bool(serial[1][0] & 0x7F) if serial and serial[1] else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        names = []
        for said in _messages(raw):
            if said.number < 0:
                names.append(_LINK.get(said.task, "Damaged message"))
            elif said.task == _ALARMS:
                names.append("Alarm report")
            else:
                names.append(self._request(said, talk, origin) if asks else self._answer(said, talk, origin))
        return names or ["Acknowledge"]

    # -- requests --------------------------------------------------------------
    def _request(self, said: _Message, talk: Talk, origin: Any) -> str:
        data, act, detail, about = said.data, None, said.node, None
        name, kind = _TASKS.get(said.task, (f"Message to task 0x{said.task:02X}", "other"))
        if said.task == _DATABASE and data:
            if data[0] != _EXTENDED:
                return self._database(said, talk, origin)
            code, part = data[1:2] or b"\0", data[2:3] or b"\0"
            name, kind = _EXTENSIONS.get((code[0], part[0]), _EXTENSIONS.get(code[0], (f"Extended function {code[0]}/{part[0]}", "other")))
            act = _MEMORY if name == "Write memory" else None
            if name == "Check security code":
                about = Password.of("", _until_zero(data, 3)[0] if part == b"\1" else None)
        elif said.task == _FLOW_COMPUTER:
            code = _word(data, 0)
            name, kind = _FLOW_COMMANDS.get(code, (f"Function 0x{code:04X}", "other"))
            act = _FLOW_ACTS.get(code)
        elif said.task == _COMMANDS and data[:1] in (b"\x10", b"\x11"):
            name, kind, act = "Start download", "control", _LOADED
            detail = f"node {data[1]}" if len(data) > 1 and not detail else detail
        elif said.task == _COMMANDS and data[:1] == b"\xff":
            name, kind = _TASKS[_DOWNLOAD]
        elif said.task == 0x68:
            act = _FIRMWARE
        if name in ("Download data", "Time and node table"):  # only the line acknowledges them
            self.done(talk, name, kind, origin, None, "", SENT)
        else:
            self._waits_for(said, talk)
            self.asked(talk, said.number, name, kind, origin, act, detail, about)
        return name

    def _waits_for(self, said: _Message, talk: Talk) -> None:
        if said.node:
            if len(self.asked_of) >= self.WAITING:
                self.asked_of.clear()
            self.asked_of[talk, said.number] = said.node

    def _database(self, said: _Message, talk: Talk, origin: Any) -> str:
        function, part = said.data[0], _PARTS.get(said.data[0] >> 4 & 7, "")
        writes = bool(function & 0x80)
        self._waits_for(said, talk)
        name = f"{'Write' if writes else 'Read'} {part}" if part else f"Database function 0x{function:02X}"
        if writes:
            rows = self._written(said, talk) if part == "signals" else []
            act = _MEMORY if part == "memory" else _WRITTEN
            where = ""
            if part == "arrays" and len(said.data) > 3:
                where = f"{'logical' if said.data[1] == 1 else 'analog'} array {_word(said.data, 2) if function & 0x40 else said.data[2]}"
            self.asked(talk, said.number, name, "write" if part else "other", origin, None if rows else act,
                       " ".join(filter(None, (said.node, where))),
                       [_Written(place, value) for place, _text, value, _act in rows])
            for index, (place, text, _value, act) in enumerate(rows):
                self.asked(talk, (said.number, index), "", "write", origin, act, f"{place}: {text}")
            return name
        places, fields = self._chosen(said, talk) if part == "signals" else ([], b"")
        self.asked(talk, said.number, name, "read" if part else "other", origin, None, places[0] if len(places) == 1 else "", _Read(places, fields))
        return name

    def _place(self, said: _Message, talk: Talk, name: str = "", address: int = -1) -> str:
        """A signal in words; by its address where no answer told its name."""
        name = name.rstrip(".") or self.names.get((talk.server, said.node, address), f"signal 0x{address:04X}")
        return " ".join(filter(None, (said.node, name)))

    def _chosen(self, said: _Message, talk: Talk) -> tuple[list[str], bytes]:
        """Which signals a request asks for, and which fields of them."""
        data, function, at = said.data, said.data[0], 1
        fields = b""
        if not function & 2 and len(data) > 1:  # else only on or off, eight in a byte
            count = bin(data[1] & 0x0F).count("1")
            fields, at = data[2 : 2 + count], 2 + count
        if function in (0x04, 0x06):
            places, count = [], data[at + 1] if len(data) > at + 1 else 0
            at += 2
            while at < len(data) and len(places) < count:
                name, at = _until_zero(data, at)
                places.append(self._place(said, talk, name))
            return places, fields
        if function in (0x00, 0x02) and len(data) > at + 3:
            return [self._place(said, talk, address=_word(data, spot)) for spot in range(at + 4, len(data) - 1, 2)][: data[at + 3]], fields
        return [], fields

    def _written(self, said: _Message, talk: Talk) -> list[tuple[str, str, Optional[float], Act]]:
        """What is written: the place, its new state in words and as a number."""
        data, function = said.data, said.data[0]
        rows: list[tuple[str, str, Optional[float], Act]] = []
        listed = function & 0x0C == 0x0C
        at = 3 if function == 0x84 else 5  # behind the version, the security level and the count
        if listed:
            wide = 1 + (function >> 4 == 0xE)
            number, at = int.from_bytes(data[4 : 4 + wide], "little"), 4 + wide + 2 * (function & 1)
        while at < len(data) and len(rows) < 255:
            if listed:
                place = " ".join(filter(None, (said.node, f"list {number} entry {len(rows) + 1}")))
            elif function == 0x84:
                name, at = _until_zero(data, at)
                place = self._place(said, talk, name)
            else:
                place, at = self._place(said, talk, address=_word(data, at)), at + 2
            if at >= len(data):
                break
            what, value, act = data[at], None, _WRITTEN
            at += 1
            text = _WRITES.get(what, f"0x{what:02X}")
            if what in (9, 10):
                value = float(what == 9)
            elif what == 1:
                act = _ALARM_OFF
            elif what == _ANALOG and len(data) >= at + 4:
                value = struct.unpack_from("<f", data, at)[0]
                text, at = f"{value:g}", at + 4
            elif what == _STRING:
                text, at = _until_zero(data, at)
                text = f'"{text[:60]}"'
            elif what in (_READ_SECURITY, _WRITE_SECURITY) and at < len(data):
                text, at, act = f"{'read' if what == _READ_SECURITY else 'write'} security {data[at] & 15}", at + 1, _SECURITY
            rows.append((place, text, value, act))
            if what > 10 and text.startswith("0x"):  # nobody knows how long that one is
                break
        return rows

    # -- answers ---------------------------------------------------------------
    def _answer(self, said: _Message, talk: Talk, origin: Any) -> str:
        data = said.data
        request, node = self.waits(talk, said.number), said.node or self.asked_of.pop((talk, said.number), "")
        if request is None:
            return "Answer"
        nodes = self.nodes.setdefault(talk.pair, {})
        if node and len(nodes) < 1_000:
            nodes[node] = None
        about, status = request.about, data[0] if data else 0
        refusal, results, elements = "", [], []
        if isinstance(about, _Read) or isinstance(about, list):
            if status & _FAILED:
                refusal = next((text for bit, text in (_ARRAY_ERRORS if request.name.endswith("arrays") else _ERRORS) if status & bit), "")
            if isinstance(about, _Read) and not refusal:
                elements = self._elements(about, data, bool(status & _FAILED))
                if status & _FAILED and all(element.refusal for element in elements):
                    refusal = next((element.refusal for element in elements), "error")
            elif status & _FAILED and not refusal:
                results = [_ELEMENT_ERRORS.get(code, f"error 0x{code:02X}") if code else ""
                           for code in data[2 : 2 + data[1]]] if len(data) > 1 else []
                refusal = "" if any(results) else "error"
        elif status & _FAILED:
            refusal = _STATUS.get(status, f"error 0x{status:02X}")
        self.answered_each(talk, said.number, refusal, results)
        if isinstance(about, _Read):
            self._heard(about, elements, said._replace(node=node), talk, origin)
        elif isinstance(about, list) and not refusal:
            for index, row in enumerate(about):
                if row.value is not None and not (index < len(results) and results[index]):
                    self.values.wrote((talk.server, row.place), row.value, talk.client, request.origin)
        return f"{request.name} (answer)"

    @staticmethod
    def _elements(about: _Read, data: bytes, failed: bool) -> list[_Element]:
        """The signals in an answer, as far as they can be told apart."""
        if not about.fields or len(data) < 2 or any(about.fields[2:]):
            return []
        count, at, found = data[1], 2, []
        kind = {4 * count: 2, count: 0}.get(len(data) - at, 0)  # asked for nothing but values
        if not about.fields[0] & 0x80 and (about.fields != b"\x40" or len(data) - at not in (count, 4 * count)):
            return []
        try:
            for _ in range(count):
                element, at = _element(data, at, about.fields, kind, failed)
                found.append(element)
        except (IndexError, struct.error):  # cut short
            pass
        return found

    def _heard(self, about: _Read, elements: list[_Element], said: _Message, talk: Talk, origin: Any) -> None:
        for index, element in enumerate(elements):
            place = about.places[index] if index < len(about.places) else self._place(said, talk, element.name) if element.name else ""
            if element.refusal:
                if place and element.refusal in self.absent and len(elements) > 1:
                    self.nowhere(talk, place, element.refusal, origin)
                continue
            if element.address >= 0 and place and len(self.names) < 100_000 and not place.endswith(f"signal 0x{element.address:04X}"):
                self.names[talk.server, said.node, element.address] = place.removeprefix(said.node).lstrip()
            if element.value is not None and place:
                self.values.saw((talk.server, place), element.value, origin[1])
            if element.version >= 0:
                self.known.learn(talk.server, "load", f"load version 0x{element.version:04X}", talk.client, origin)

    def tell(self) -> None:
        super().tell()
        for (client, device), nodes in self.nodes.items():
            words = [node.partition(" ")[2] for node in nodes]
            self.known.learn(device, "nodes", f"{'nodes' if len(words) > 1 else 'node'} {some(words, 8)}" if words else "", client, (0, None))
        self.known.tell(self)


@memoize_analysis
def analyze_bsap(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="bsap", path=path, protocol_name=PROTOCOL_NAME, udp_ports={BSAP_PORT}, signature_matcher=_signature, reader=_Reader(),
        show_status=show_status)
