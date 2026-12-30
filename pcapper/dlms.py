"""DLMS/COSEM (IEC 62056), how utilities read and set smart meters: who opens
an association and how, which objects are read, written or acted on, and what
the meter answers.

The wrapper of TCP and UDP (IEC 62056-4-7) is read, not HDLC. Names of
classes, attributes, methods and results are those of tshark's dissector."""

from __future__ import annotations

import re
import struct
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .bsap import ccitt_checksum
from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, analyze_port_protocol
from .mms_wire import ASSOCIATION_REFUSALS, tlvs
from .ot_acts import SENT, Act, Exchanges, Identities, Password, Tally, Talk
from .utils import memoize_analysis, plural

PROTOCOL_NAME = "DLMS/COSEM"
DLMS_PORT = 4059
_LONGEST, _SHOWN = 1 << 16, 40

_OPEN, _OPENED, _CLOSE, _CLOSED, _NEWS, _EVENT, _EXCEPTION = 0x60, 0x61, 0x62, 0x63, 0x0F, 0xC2, 0xD8
_GET, _SET, _ACT = 0xC0, 0xC1, 0xC3
_REQUESTS = {_GET: "Get", _SET: "Set", _ACT: "Action", 0xD9: "Access"}
_ANSWERS = {0xC4: "Get", 0xC5: "Set", 0xC7: "Action", 0xDA: "Access"}
_SEALED = {  # a tag that tells the request, and whether it is one; None where it tells neither
    0xC8: ("Get", True), 0xC9: ("Set", True), 0xCB: ("Action", True), 0xD0: ("Get", True), 0xD1: ("Set", True), 0xD3: ("Action", True),
    0xCC: ("Get", False), 0xCD: ("Set", False), 0xCF: ("Action", False), 0xD4: ("Get", False), 0xD5: ("Set", False), 0xD7: ("Action", False),
    0xCA: ("Event", None), 0xD2: ("Event", None), 0xDB: ("Message", None), 0xDC: ("Message", None), 0xDD: ("Message", None),
}
_TAGS = frozenset({_OPEN, _OPENED, _CLOSE, _CLOSED, _NEWS, _EVENT, _EXCEPTION, 0x0E, *_REQUESTS, *_ANSWERS, *_SEALED})
_KINDS = {"Get": "read", "Set": "write", "Action": "other", "Access": "other"}
_RESULTS = {
    1: "hardware fault", 2: "temporary failure", 3: "read-write denied", 4: "object undefined", 9: "object class inconsistent",
    11: "object unavailable", 12: "type unmatched", 13: "scope of access violated", 14: "data block unavailable", 15: "long request aborted",
    16: "no long request in progress", 17: "long set aborted", 18: "no long set in progress", 19: "wrong data block number", 250: "other reason",
}
_SERVICE_ERRORS = {1: "operation not possible", 2: "service not supported", 3: "other reason"}
_MECHANISMS = {1: "a password", 2: "a challenge (HLS)", 3: "a challenge (MD5)", 4: "a challenge (SHA-1)", 5: "a challenge (GMAC)",
               6: "a challenge (SHA-256)",
               7: "a challenge (ECDSA)"}
_CLASSES = {  # name, methods, attributes from the second on
    1: ("data", "", "value"), 3: ("register", "reset", "value, scaler and unit"),
    4: ("extended register", "reset", "value, scaler and unit, status, capture time"), 5: ("demand register", "reset, next period", ""),
    7: ("profile", "reset, capture", "buffer, captured objects, capture period"),
    8: ("clock", "adjust to quarter, adjust to period, adjust to minute, adjust to preset time, preset adjusting time, shift time",
        "time, time zone, status"),
    9: ("script table", "execute", "scripts"), 10: ("schedule", "enable or disable, insert, delete", ""),
    11: ("special days", "insert, delete", "entries"), 15: ("association",
                                                            "reply to challenge, change secret, add object, remove object, add user, remove user",
         "objects, partners, context, xDLMS context, mechanism, secret, status, security setup, users"),
    17: ("SAP assignment", "", "assignments"), 18: ("image transfer", "initiate, block transfer, verify, activate",
                                                    "block size, blocks status, first missing block, enabled, status"),
    20: ("activity calendar", "activate passive calendar", ""), 22: ("single action schedule", "", "script, type, execution time"),
    64: ("security setup", "", ""), 70: ("disconnect control", "remote disconnect, remote reconnect", "output state, control state, control mode"),
    71: ("limiter", "", "monitored value, active threshold, normal threshold, emergency threshold"), 111: ("account", "activate, close, reset", ""),
    112: ("credit", "update amount, set amount, invoke credit", ""), 115: ("token gateway", "enter token", ""),
}
_OBJECTS = {"1.0.1.8.0.255": "active energy import", "1.0.2.8.0.255": "active energy export"}  # IEC 62056-6-1
_NAME_OBJECT = "0.0.42.0.0.255"  # COSEM logical device name

_OVER = "over DLMS/COSEM"
_WRITTEN = Act("MEDIUM", f"Attributes written {_OVER}", "Attributes written", "T0836")
_RUN = Act("MEDIUM", f"Methods called {_OVER}", "Method called", "T0871")
_SECURITY = Act("HIGH", f"Security settings changed {_OVER}", "Security settings changed", "T0892")
_FIRMWARE = Act("HIGH", f"Firmware written {_OVER}", "Firmware written", "T1693.001")
_CLOCK = Act("LOW", f"Clock set {_OVER}", "Clock set")
_ACTS = {  # by class and method
    (70, 1): Act("HIGH", f"Supply disconnected {_OVER}", "Supply disconnected", "T0831"), (70, 2): Act("MEDIUM", f"Supply reconnected {_OVER}",
        "Supply reconnected", "T0831"),
    (15, 1): None, (15, 2): _SECURITY, (15, 3): _SECURITY, (15, 4): _SECURITY, (15, 5): _SECURITY, (15, 6): _SECURITY,
    **{(18, method): _FIRMWARE for method in (1, 2, 4)}, (18, 3): None, **{(8, method): _CLOCK for method in range(1, 7)},
    **{(which, 1): Act("HIGH", f"Stored values cleared {_OVER}", "Stored values cleared", "T0809") for which in (3, 4, 5, 7)},
}


class Frame(NamedTuple):
    source: int
    destination: int
    apdu: bytes


class Target(NamedTuple):
    """An object's attribute, or method."""

    kind: int  # class
    code: str  # OBIS
    index: int

    def __str__(self) -> str:
        """ "clock 0.0.1.0.0.255 time"."""
        name, _methods, attributes = _CLASSES.get(self.kind, (f"class {self.kind}", "", ""))
        return f"{_OBJECTS.get(self.code, name)} {self.code} " + ("name" if self.index == 1 else _part(attributes, self.index - 2)
            or f"attribute {self.index}")

    def method(self) -> str:
        name, methods, _attributes = _CLASSES.get(self.kind, (f"class {self.kind}", "", ""))
        return f"{name} {self.code} " + (_part(methods, self.index - 1) or f"method {self.index}")


def _part(texts: str, index: int) -> str:
    parts = texts.split(", ") if texts else []
    return parts[index] if 0 <= index < len(parts) else ""


def parse_dlms(payload: bytes) -> Optional[Frame]:
    """One whole message behind its wrapper."""
    if len(payload) < 9 or payload[:2] != b"\0\1" or payload[2] or payload[4] or int.from_bytes(payload[6:8],
        "big") + 8 != len(payload) or payload[8] not in _TAGS:
        return None  # the numbers of both ends are small: 1 is a meter's management, 16 a client of the public
    return Frame(payload[3], payload[5], bytes(payload[8:]))


# ---- the serial framing, HDLC (IEC 62056-46), which gateways pass on over TCP ----

_FLAG, _TO_METER, _FROM_METER = 0x7E, b"\xe6\xe6\x00", b"\xe6\xe7\x00"
_CONNECTS, _DISCONNECTS, _CONFIRMS, _NOT_CONNECTED, _REJECTS = 0x83, 0x43, 0x63, 0x0F, 0x87  # without the bit that asks for an answer


class Hdlc(NamedTuple):
    destination: int  # the client's number, or the logical device of the meter
    source: int
    control: int
    content: bytes
    goes_on: bool  # in the next frame

    @property
    def is_data(self) -> bool:
        return not self.control & 1


def _address(data: bytes, at: int) -> tuple[int, int]:
    """(number, where it ends): one byte, or two or four of which the first
    half names the logical device."""
    value = size = 0
    while size < 4:
        byte = data[at + size]
        value, size = value << 7 | byte >> 1, size + 1
        if byte & 1:
            break
    return value >> {2: 7, 4: 14}.get(size, 0), at + size


def hdlc_size(data: bytes) -> Optional[int]:
    """Bytes of the frame that data begins with, 0 for none, None if more is needed to tell."""
    if data[:1] != b"\x7e":
        return 0
    if len(data) < 3:
        return None
    size = int.from_bytes(data[1:3], "big") & 0x7FF
    return size + 2 if data[1] >> 4 == 0xA and size >= 7 else 0


def read_hdlc(data: bytes) -> Optional[Hdlc]:
    """One whole frame whose checksum is right."""
    if not data or hdlc_size(data) != len(data) or data[-1] != _FLAG or ccitt_checksum(data[1:-3]) ^ 0xFFFF != int.from_bytes(data[-3:-1], "little"):
        return None
    try:
        destination, at = _address(data, 3)
        source, at = _address(data, at)
        return Hdlc(destination, source, data[at], bytes(data[at + 3 : -3]), bool(data[1] & 8))
    except IndexError:
        return None


def _behind_hdlc(frame: Optional[Hdlc], content: bytes = b"") -> Optional[Frame]:
    """The message in a frame, or in the ``content`` of several."""
    content = content or (frame.content if frame is not None else b"")
    if frame is None or content[:3] not in (_TO_METER, _FROM_METER) or content[3:4] == b"" or content[3] not in _TAGS:
        return None
    return Frame(frame.source, frame.destination, content[3:])


class Association(NamedTuple):
    mechanism: int  # 0 is none
    secret: str  # sent in the clear


def _association(apdu: bytes) -> Association:
    parts = dict(tlvs(next((content for _tag, content in tlvs(apdu)), b"")))
    secret = dict(tlvs(parts.get(0xAC, b""))).get(0x80, b"")
    mechanism = parts[0x8B][-1] if parts.get(0x8B) else 1 if secret else 0
    return Association(mechanism, secret.decode("latin-1") if mechanism == 1 else "")


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """For ``--creds``: the password of low-level security."""
    said = parse_dlms(payload) or _behind_hdlc(read_hdlc(payload))
    secret = _association(said.apdu).secret if said is not None and said.apdu[0] == _OPEN else ""
    return [("DLMS LLS Password", None, secret, f"LLS password {secret!r}")] if secret else []


_FORMS = {3: "?", 5: "i", 6: "I", 15: "b", 16: "h", 17: "B", 18: "H", 20: "q", 21: "Q", 22: "B", 23: "f", 24: "d"}  # of the data types


def _value(data: bytes) -> tuple[str, Optional[float]]:
    """A simple value as text and number; longer ones by their size."""
    kind = data[0] if data else 0
    if kind in _FORMS:
        size = struct.calcsize(">" + _FORMS[kind])
        if len(data) < 1 + size:
            return "", None
        number = struct.unpack(">" + _FORMS[kind], data[1 : 1 + size])[0]
        return ("true" if number else "false") if kind == 3 else f"{number:g}" if kind in (23, 24) else str(number), float(number)
    if kind in (9, 10, 12) and len(data) > 1 and data[1] < 0x80:
        text = data[2 : 2 + data[1]]
        if text and all(0x20 <= byte < 0x7F for byte in text):
            return f'"{text.decode("ascii")[:_SHOWN]}"' + ("…" if len(text) > _SHOWN else ""), None
        if kind == 9 and len(text) == 12 and text[0] in (7, 8):
            year, month, day, _weekday, hour, minute, second = struct.unpack(">HBBBBBB", text[:8])
            return f"{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}", None
        return f"{text[:8].hex()}{'…' if len(text) > 8 else ''}", None
    return ("null", None) if kind == 0 else (plural(len(data), "byte"), None)


class _Reader(Exchanges):
    shared = frozenset({DLMS_PORT})
    protocol = PROTOCOL_NAME
    unknown = frozenset({"service not supported"})
    wrong = frozenset({"authentication failure"})
    absent = frozenset({"object undefined"})

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.clear: dict[str, tuple[Tally, Counter[str]]] = {}
        self.sealed: Counter[tuple[str, str]] = Counter()
        self.pieces: dict[tuple[Talk, bool], bytes] = {}  # of a message in several frames, by who sends it

    def size(self, data: bytes) -> Optional[int]:
        if data[:1] == b"\x7e":
            return hdlc_size(data)
        if not b"\0\1".startswith(bytes(data[:2])):
            return 0
        if len(data) < 9:
            return None
        size = 8 + int.from_bytes(data[6:8], "big")
        return size if not data[2] and not data[4] and data[8] in _TAGS and 9 <= size <= _LONGEST else 0

    def role(self, payload: bytes) -> Optional[bool]:
        if payload[:1] == b"\x7e":
            frame = read_hdlc(payload[: hdlc_size(payload) or 0])
            if frame is None:
                return None
            if frame.is_data:
                return {_TO_METER: True, _FROM_METER: False}.get(frame.content[:3])
            kind = frame.control & 0xEF
            return True if kind in (_CONNECTS, _DISCONNECTS) else False if kind in (_CONFIRMS, _NOT_CONNECTED, _REJECTS) else None
        tag = payload[8] if self.size(payload) else 0
        if tag in _SEALED:
            return _SEALED[tag][1]
        return True if tag in (_OPEN, _CLOSE, *_REQUESTS) else False if tag in _TAGS else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if raw[:1] == b"\x7e":
            return self._framed(read_hdlc(raw), talk, asks, origin)
        said = parse_dlms(raw)
        return ["Damaged message"] if said is None else self._said(said, talk, asks, origin)

    def _framed(self, frame: Optional[Hdlc], talk: Talk, asks: bool, origin: Any) -> list[str]:
        """What a frame of HDLC carries: one message may take several."""
        if frame is None:
            return ["Damaged message"]
        if frame.is_data:
            content = self.pieces.pop((talk, asks), b"") + frame.content
            if frame.goes_on:
                if len(content) < _LONGEST and len(self.pieces) < 10_000:
                    self.pieces[talk, asks] = content
                return ["HDLC segment"]
            said = _behind_hdlc(frame, content)
            return ["Damaged message"] if said is None else self._said(said, talk, asks, origin)
        kind = frame.control & 0xEF
        if kind in (_CONNECTS, _DISCONNECTS):
            name = "Connect (HDLC)" if kind == _CONNECTS else "Disconnect (HDLC)"
            self.asked(talk, "link", name, "setup", origin)
            return [name]
        if kind in (_CONFIRMS, _NOT_CONNECTED, _REJECTS):
            self.answered(talk, "link", {_NOT_CONNECTED: "not connected", _REJECTS: "frame rejected"}.get(kind, ""))
            return ["Connect or disconnect (answer)"]
        return ["HDLC flow control"]

    def _said(self, said: Frame, talk: Talk, asks: bool, origin: Any) -> list[str]:
        tag, apdu = said.apdu[0], said.apdu
        ends = (said.source, said.destination) if asks else (said.destination, said.source)
        if tag == _OPEN:
            return [self._associate(_association(apdu), ends, talk, origin)]
        if tag == _OPENED:
            parts = dict(tlvs(next((content for _tag, content in tlvs(apdu)), b"")))
            result, why = (next((content[-1] for _tag, content in tlvs(parts.get(place, b"")) if content), 0) for place in (0xA2, 0xA3))
            self.answered(talk, (ends, "open"), ASSOCIATION_REFUSALS.get(why, "rejected") if result else "")
            return ["Associate (answer)"]
        if tag in (_CLOSE, _CLOSED):
            return [self._plain("Release", tag == _CLOSE, talk, (ends, "close"), "setup", origin)]
        if tag in (_NEWS, _EVENT, 0x0E):
            return [{_NEWS: "Data notification", _EVENT: "Event notification"}.get(tag, "Service error")]
        if tag == _EXCEPTION:
            for number in self.open_numbers(talk)[:1]:
                self.answered(talk, number, _SERVICE_ERRORS.get(apdu[2] if len(apdu) > 2 else 0, "service not allowed"))
            return ["Exception"]
        if tag in _SEALED:
            self.sealed[talk.pair] += 1
            name, request = _SEALED[tag]
            return [f"{name} (encrypted)" if request is None else self._plain(f"{name} (encrypted)", request, talk, (ends, "sealed", name),
                _KINDS[name], origin)]
        number = ends, apdu[2] & 0x0F if len(apdu) > 2 else 0
        if tag in _ANSWERS:
            return [self._answer(_ANSWERS[tag], apdu, talk, number, origin)]
        return [self._request(_REQUESTS[tag], apdu, talk, number, origin)]

    def _plain(self, name: str, request: bool, talk: Talk, number: Any, kind: str, origin: Any) -> str:
        if request:
            self.asked(talk, number, name, kind, origin)
            return name
        self.answered(talk, number)
        return f"{name} (answer)"

    def _associate(self, said: Association, ends: tuple[int, int], talk: Talk, origin: Any) -> str:
        how = _MECHANISMS.get(said.mechanism, f"mechanism {said.mechanism}") if said.mechanism else "no password"
        about = Password.of(f"client {ends[0]}", said.secret if said.mechanism == 1 else None) if said.mechanism else None
        if said.secret:
            self.artifact("logon", f"client {ends[0]} with a readable password", *talk.pair, origin)
        self.asked(talk, (ends, "open"), f"Associate with {how}", "setup", origin, about=about)
        return f"Associate with {how}"

    # ---- requests ----

    def _request(self, name: str, apdu: bytes, talk: Talk, number: Any, origin: Any) -> str:
        tally, meters = self.clear.setdefault(talk.client, (Tally(), Counter()))
        tally.add(origin, SENT)
        meters[talk.server] += 1
        kind, targets = _KINDS[name], _targets(name, apdu)
        for index, (target, value) in enumerate(targets):
            act, detail = self._order(name, target, value)
            if act is not None:
                self.asked(talk, (number, index), "", kind if name == "Set" else "control", origin, act, detail, (target, value))
        if name == "Action" and targets:
            kind = "setup" if targets[0][0].kind == 15 and targets[0][0].index == 1 else "control"
        self.asked(talk, number, name, kind, origin, detail=str(targets[0][0]) if name == "Get" and len(targets) == 1 else "",
                   about=targets[0][0] if name == "Get" and len(targets) == 1 else None)
        return name

    @staticmethod
    def _order(name: str, target: Target, value: bytes) -> tuple[Optional[Act], str]:
        if name == "Action":
            act = _ACTS.get((target.kind, target.index), _SECURITY if target.kind == 64 else _RUN)
            return act, target.method()
        if name != "Set":
            return None, ""
        if target.kind in (15, 64):
            return _SECURITY, str(target)  # its value may be the password
        text = _value(value)[0]
        return _CLOCK if target.kind == 8 and target.index == 2 else _WRITTEN, f"{target}: {text}" if text else str(target)

    def _answer(self, name: str, apdu: bytes, talk: Talk, number: Any, origin: Any) -> str:
        waiting, results = self.waits(talk, number), _results(name, apdu)
        self.answered_each(talk, number, "", [_RESULTS.get(code, f"result {code}") if code else "" for code in results])
        target = waiting.about if waiting is not None else None
        if name == "Get" and isinstance(target, Target) and apdu[1:2] == b"\1" and apdu[3:4] == b"\0":
            text, value = _value(apdu[4:])
            if target.code == _NAME_OBJECT:  # the maker's three letters, then what he likes
                said = re.match(rb"[A-Za-z]{3}[ -~]*", apdu[6:])
                self.known.learn(talk.server, "name", said.group().decode("ascii") if said else text.strip('"'), talk.client, origin)
            elif value is not None and target.kind in (3, 4) and target.index == 2:
                self.values.saw((talk.server, str(target)), value, origin[1])
        return f"{name} (answer)"

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        for client, (tally, meters) in self.clear.items():
            self.acts.anomalies.append(IndustrialAnomaly(
                "LOW", "DLMS/COSEM without encryption", f"{plural(tally.asked, 'request')}: anybody on the way can read and change them", client,
                "" if len(meters) > 1 else next(iter(meters)), tally.first or 0.0, evidence=[f"packet {tally.packet}"],
                top_destinations=meters.most_common() if len(meters) > 1 else []))

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.errors += [f"{plural(count, 'message')} between {client} and {meter} not read: encrypted." for (client, meter),
                            count in self.sealed.items()]


def _targets(name: str, apdu: bytes) -> list[tuple[Target, bytes]]:
    """What a request is about, each with the value that is written. Of a list
    the values stand behind it, so only the objects are named."""
    if name == "Access" or len(apdu) < 3 or (apdu[1] not in (1, 3) if name == "Get" else apdu[1] not in (1, 2, 3,
        4)) or name == "Set" and apdu[1] == 3:
        return []
    listed = apdu[1] == (3 if name != "Set" else 4)
    at, count = (4, apdu[3] if len(apdu) > 3 else 0) if listed else (3, 1)
    found = []
    for _ in range(count):
        if at + 9 > len(apdu):
            break
        target = Target(int.from_bytes(apdu[at : at + 2], "big"), ".".join(map(str, apdu[at + 2 : at + 8])), apdu[at + 8])
        at += 9
        plain = at >= len(apdu) or name == "Action" and not listed or apdu[at] == 0
        found.append((target, apdu[at + 1 :] if plain and not listed and apdu[1] == 1 else b""))
        if not plain:
            break  # a selection of unknown length follows
        at += name != "Action"
    return found


def _results(name: str, apdu: bytes) -> list[int]:
    """The codes in an answer, 0 for each part that was done."""
    kind = apdu[1] if len(apdu) > 1 else 0
    if name == "Get":
        return [apdu[4] if kind == 1 and apdu[3] else 0] if len(apdu) > 4 and kind != 3 else []
    if name in ("Set", "Action"):
        if kind == (5 if name == "Set" else 3) and len(apdu) > 3:
            return list(apdu[4 : 4 + apdu[3]]) if name == "Set" else []
        return [apdu[3]] if kind in ((1, 3) if name == "Set" else (1,)) and len(apdu) > 3 else []
    return []


@memoize_analysis
def analyze_dlms(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="dlms", path=path, protocol_name=PROTOCOL_NAME, tcp_ports={DLMS_PORT}, udp_ports={DLMS_PORT}, reader=_Reader(),
        show_status=show_status)
