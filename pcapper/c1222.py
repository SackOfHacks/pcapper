"""ANSI C12.22, how utilities read and set smart meters: who logs on, which
tables are read and written, which procedures run, and what the meter answers.

The message is an association PDU (ACSE, BER): titles and numbers of both
ends, then the services (EPSEM), in the clear, authenticated or ciphered.
Names of services and answers are Wireshark's, those of the C12.19 tables and
procedures Termineter's (https://github.com/rsmusllp/termineter)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, analyze_port_protocol
from .ot_acts import SENT, Act, Exchanges, Identities, Password, Tally, Talk
from .utils import memoize_analysis, plural

PROTOCOL_NAME = "C12.22"
C1222_PORT = 1153
_LONGEST = 1 << 16
_CIPHERED, _SILENT = 2, 2  # security mode; response control
_TITLES = 5  # of the meters behind an address that are listed

SERVICES = {
    0x20: "Identify", 0x21: "Terminate", 0x22: "Disconnect", 0x24: "Deregister", 0x25: "Resolve", 0x26: "Trace", 0x27: "Register", 0x30: "Read table",
    **dict.fromkeys(range(0x31, 0x3E), "Read part of table"), 0x3E: "Read default table", 0x3F: "Read part of table", 0x40: "Write table",
    **dict.fromkeys(range(0x41, 0x4E), "Write part of table"), 0x4E: "Write default table", 0x4F: "Write part of table", 0x50: "Logon",
    0x51: "Security", 0x52: "Logoff", 0x53: "Authenticate", **dict.fromkeys(range(0x60, 0x6C), "Negotiate"), 0x70: "Wait", 0x71: "Set timing",
}
RESPONSES = {
    0x00: "", 0x01: "error", 0x02: "service not supported", 0x03: "insufficient security clearance", 0x04: "operation not possible",
    0x05: "inappropriate action requested", 0x06: "device busy", 0x07: "data not ready", 0x08: "data locked", 0x09: "renegotiate request",
    0x0A: "invalid service sequence state", 0x0B: "security mechanism error", 0x0C: "unknown application title", 0x0D: "network timeout",
    0x0E: "network not reachable", 0x0F: "request too large", 0x10: "response too large", 0x11: "segmentation not possible",
    0x12: "segmentation error",
}
_TABLES = {
    0: "general configuration", 1: "manufacturer identification", 2: "nameplate", 3: "mode and status", 4: "pending status",
    5: "device identification", 6: "utility information", 7: "procedure", 8: "procedure response", 12: "units of measure", 13: "demand control",
    14: "data control", 15: "constants", 16: "sources", 22: "data selection", 23: "register data", 24: "previous season", 25: "previous demand reset",
    26: "self read", 27: "present register selection", 28: "present register data", 33: "primary display list", 34: "secondary display list",
    42: "security", 43: "default access control", 44: "access control", 45: "keys", 51: "time of use", 52: "clock", 53: "time offset", 54: "calendar",
    55: "clock state", 62: "load profile control", 63: "load profile status", 64: "load profile 1", 65: "load profile 2", 66: "load profile 3",
    67: "load profile 4", 72: "events", 73: "history log control", 74: "history log", 75: "event log control", 76: "event log",
    112: "load control status", 113: "load control configuration", 114: "load control schedule", 115: "load control conditions",
    116: "prepayment status", 117: "prepayment control", 118: "billing control",
}
_PROCEDURES = (
    "cold start", "warm start", "save configuration", "clear data", "reset list pointers", "update last read entry", "change mode",
    "clear standard status flags", "clear manufacturer flags", "remote reset", "set date and time", "run diagnostics", "activate all pending tables",
    "activate pending tables", "clear all pending tables", "clear pending tables", "start load profile", "stop load profile", "log in", "log out",
    "initiate a call", "direct load control", "modify credit", "", "", "", "", "clear pending call status", "start quality monitors",
    "stop quality monitors", "start secured registers", "stop secured registers", "set precise date and time")

_WRITTEN = Act("MEDIUM", "Meter tables written over C12.22", "Tables written", "T0836")
_SECURITY = Act("HIGH", "Security tables written over C12.22", "Security tables written", "T0892")
_SECRETS = Act("MEDIUM", "Security tables read over C12.22", "", "T0893")
_RUN = Act("MEDIUM", "Meter procedures run over C12.22", "Procedure run", "T1692.001")
_CLOCK, _RESTART, _FLAGS = Act("LOW", "Meter clock set over C12.22", "Clock set"), Act("HIGH", "Meter restarted over C12.22", "Meter restarted",
    "T0816"), Act(
    "MEDIUM", "Meter status flags cleared over C12.22", "Status flags cleared", "T0872")
_PROCEDURE_ACTS = {
    0: _RESTART, 1: _RESTART, 3: Act("HIGH", "Meter data cleared over C12.22", "Data cleared", "T0809"),
    6: Act("HIGH", "Meter mode changed over C12.22", "Mode changed", "T0858"), 7: _FLAGS, 8: _FLAGS, 10: _CLOCK, 32: _CLOCK,
    21: Act("HIGH", "Load switched over C12.22", "Load switched", "T0831"),
}


def _length(data: bytes, at: int) -> tuple[int, int]:
    """A BER length, and where what it measures begins."""
    first = data[at]
    if first < 0x80:
        return first, at + 1
    count = first & 0x7F
    if len(data) < at + 1 + count or count > 4:
        raise IndexError("cut short")
    return int.from_bytes(data[at + 1 : at + 1 + count], "big"), at + 1 + count


def _title(data: bytes) -> str:
    """An application title: an object identifier, whole (06) or relative (80)."""
    if len(data) > 64:  # refuse to build huge numbers
        return data[:16].hex() + "…"
    parts, value = [], 0
    for byte in data:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            parts.append(value)
            value = 0
    if not parts:
        return ""
    first = min(parts[0] // 40, 2)
    return ".".join(map(str, [first, parts[0] - 40 * first, *parts[1:]]))


@dataclass
class C1222Message:
    called: str = ""
    calling: str = ""
    number: Optional[bytes] = None  # that the sender gives the message
    answers: Optional[bytes] = None  # the number of the message that this one answers
    security_mode: int = 0
    silent: bool = False  # the sender wants no answer
    services: list[tuple[int, bytes]] = field(default_factory=list)


def parse_c1222(payload: bytes) -> Optional[C1222Message]:
    if len(payload) < 4 or payload[0] != 0x60:
        return None
    try:
        length, at = _length(payload, 1)
        if at + length != len(payload):
            return None
        message = C1222Message()
        while at < len(payload):
            tag = payload[at]
            size, start = _length(payload, at + 1)
            value = payload[start : start + size]
            at = start + size
            if tag in (0xA2, 0xA6) and len(value) >= 2:
                title = _title(value[2 : 2 + value[1]])
                message.called, message.calling = (title, message.calling) if tag == 0xA2 else (message.called, title)
            elif tag == 0xA4:
                message.answers = value[2:]
            elif tag == 0xA8:
                message.number = value[2:]
            elif tag == 0xBE and len(value) > 4:
                _read(value, message)
        return message
    except IndexError:
        return None


def _read(value: bytes, message: C1222Message) -> None:
    """The services, behind the headers of two envelopes and a control byte."""
    epsem = value[_length(value, _length(value, 1)[1] + 1)[1] :]
    control = epsem[0]
    message.security_mode, message.silent = control >> 2 & 3, control & 3 == _SILENT
    at = 5 if control & 0x10 else 1
    while message.security_mode != _CIPHERED and at < len(epsem):
        size, at = _length(epsem, at)
        if not size or at + size > len(epsem):
            break
        message.services.append((epsem[at], bytes(epsem[at + 1 : at + size])))
        at += size


def _text(data: bytes) -> str:
    return "".join(chr(byte) for byte in data if 32 <= byte < 127).strip()


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """For ``--creds``: the logons of a message that isn't ciphered."""
    message, found = parse_c1222(payload), []
    for code, data in message.services if message is not None else ():
        if code == 0x50 and len(data) >= 2:
            user = _text(data[2:12])
            found.append(("C12.22 Logon User", user, None, f"logon user ID {int.from_bytes(data[:2], 'big')} user {user!r}"))
        elif code == 0x51:
            password = _text(data[:20])
            found.append(("C12.22 Security Password", None, password, f"security password {password!r}"))
    return found


def _table(number: int) -> str:
    """ "table 52 (clock)", "manufacturer table 5"."""
    whose = ("", "manufacturer ", "pending ", "pending manufacturer ")[number >> 11 & 3]
    name = _TABLES.get(number & 0x7FF, "") if not number >> 11 & 1 else ""
    return f"{whose}table {number & 0x7FF}" + (f" ({name})" if name else "")


def _order(code: int, data: bytes) -> tuple[Optional[Act], str]:
    """What a service does to the meter, and to which part of it."""
    if not 0x30 <= code < 0x50 or len(data) < 2 or code in (0x3E, 0x4E):
        return (_WRITTEN if 0x40 <= code < 0x50 else None), "the default table" if code == 0x4E else ""
    number = int.from_bytes(data[:2], "big")
    if code < 0x40:
        return (_SECRETS if number in (42, 45) else None), _table(number)
    if number != 7 or code != 0x40 or len(data) < 6:
        return (_SECURITY if number in (42, 43, 44, 45) else _WRITTEN), _table(number)
    procedure = int.from_bytes(data[4:6], "little")
    own, number = bool(procedure >> 11 & 1), procedure & 0x7FF
    name = "" if own or number >= len(_PROCEDURES) else _PROCEDURES[number]
    return (_RUN if own else _PROCEDURE_ACTS.get(number, _RUN)), name or f"{'manufacturer ' if own else ''}procedure {number}"


class _Reader(Exchanges):
    shared = frozenset({C1222_PORT})  # old Windows hands it out to clients
    protocol = PROTOCOL_NAME
    unknown = frozenset({"service not supported"})
    wrong = frozenset({"insufficient security clearance", "security mechanism error"})

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.users: dict[Talk, str] = {}
        self.clear: dict[str, tuple[Tally, Counter[str]]] = {}
        self.sealed: Counter[tuple[str, str]] = Counter()

    def size(self, data: bytes) -> Optional[int]:
        if data[:1] != b"\x60":
            return 0
        try:
            length, start = _length(data[:6], 1)
        except IndexError:
            return None if len(data) < 6 else 0
        return start + length if 2 < start + length <= _LONGEST else 0

    def role(self, payload: bytes) -> Optional[bool]:
        said = parse_c1222(payload[: self.size(payload) or 0])
        return said.services[0][0] >= 0x20 if said is not None and said.services else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = parse_c1222(raw)
        if said is None:
            return ["Damaged message"]
        title, facts = said.called if asks else said.calling, self.known.facts.get(talk.server, {})
        if title and (title in facts or len(facts) < _TITLES):
            self.known.learn(talk.server, title, f"title {title}", talk.client, origin)
        if said.security_mode == _CIPHERED:
            self.sealed[talk.pair] += 1
            return ["Ciphered message"]
        tally, meters = self.clear.setdefault(talk.client, (Tally(), Counter()))
        tally.add(origin, SENT)
        meters[talk.server] += 1
        names = []
        for place, (code, data) in enumerate(said.services):
            if code < 0x20:
                refusal = RESPONSES.get(code, f"response 0x{code:02X}")
                # Some name the request in the place for their own number.
                asked = said.answers if said.number is None or self.waits(talk, (said.number, place)) is None else said.number
                request = self.answered(talk, (asked, place), refusal)
                names.append(f"{request.name} (answer)" if request is not None else f"Answer: {refusal or 'OK'}")
                continue
            names.append(self._request(code, data, talk, (said.number, place), said.silent, origin))
        return names

    def _request(self, code: int, data: bytes, talk: Talk, number: Any, silent: bool, origin: Any) -> str:
        name, about = SERVICES.get(code, f"Service 0x{code:02X}"), None
        kind = "write" if 0x40 <= code < 0x50 else "read" if 0x30 <= code < 0x40 or code in (0x20, 0x25,
            0x26) else "setup" if code in SERVICES else "other"
        act, detail = _order(code, data)
        if act is not None and act not in (_WRITTEN, _SECURITY, _SECRETS):
            name, kind = "Run procedure", "control"
        if code == 0x50 and len(data) >= 2:
            self.users[talk] = _text(data[2:12]) or f"user {int.from_bytes(data[:2], 'big')}"
        elif code == 0x51:
            about = Password.of(self.users.get(talk, ""), _text(data[:20]))
        if silent:
            self.done(talk, name, kind, origin, act, detail, about=about)
        else:
            self.asked(talk, number, name, kind, origin, act, detail, about)
        return name

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        for client, (tally, meters) in self.clear.items():
            self.acts.anomalies.append(IndustrialAnomaly(
                "LOW", "C12.22 messages without encryption", f"{plural(tally.asked, 'message')}: anybody on the way can read and change them", client,
                "" if len(meters) > 1 else next(iter(meters)), tally.first or 0.0, evidence=[f"packet {tally.packet}"],
                top_destinations=meters.most_common() if len(meters) > 1 else []))

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.errors += [f"{plural(count, 'C12.22 message')} between {client} and {meter} not read: encrypted." for (client, meter),
                            count in self.sealed.items()]


@memoize_analysis
def analyze_c1222(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="c1222", path=path, protocol_name=PROTOCOL_NAME, tcp_ports={C1222_PORT}, udp_ports={C1222_PORT}, reader=_Reader(),
        show_status=show_status)
