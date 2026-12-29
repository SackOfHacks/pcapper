"""Beckhoff ADS/AMS: what TwinCAT controllers and industrial PCs were asked
for, and what they answered.

* TCP 48898: two zero bytes and a length, then the AMS header: NetId and
  port of the target and of the source, command, state flags (1: an answer),
  length of the data, error, invoke ID.
* UDP 48899: the search for TwinCAT devices, and *AddRoute*, which carries a
  Windows logon of the target in clear. With a route in place a station needs
  no further logon to do anything over ADS.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import STARTED, STOPPED, Act, Exchanges, Talk
from .utils import is_unicast_host_ip, memoize_analysis, text_of

PROTOCOL_NAME = "ADS/AMS"
ADS_TCP_PORT = 48898
ADS_UDP_PORT = 48899
_MAGIC = b"\x03\x66\x14\x71"
_LONGEST = 16 << 20

COMMANDS = {
    0: "Invalid", 1: "ReadDeviceInfo", 2: "Read", 3: "Write", 4: "ReadState", 5: "WriteControl", 6: "AddDeviceNotification",
    7: "DeleteDeviceNotification", 8: "DeviceNotification", 9: "ReadWrite",
}
_INFO, _READ, _WRITE, _CONTROL, _NOTIFICATION, _READWRITE = 1, 2, 3, 5, 8, 9
ADS_STATES = {
    0: "INVALID", 1: "IDLE", 2: "RESET", 3: "INIT", 4: "START", 5: "RUN", 6: "STOP", 7: "SAVECFG", 8: "LOADCFG", 9: "POWERFAILURE",
    10: "POWERGOOD", 11: "ERROR", 12: "SHUTDOWN", 13: "SUSPEND", 14: "RESUME", 15: "CONFIG", 16: "RECONFIG", 17: "STOPPING",
    18: "INCOMPATIBLE", 19: "EXCEPTION",
}
# Index groups, after Beckhoff's AdsDef.h and the constants of TcSystem.lib.
_BY_NAME, _HANDLE, _RELEASE, _SUM_WRITE, _SUM_READWRITE = 0xF003, 0xF005, 0xF006, 0xF081, 0xF082
INDEX_GROUPS = {
    0x4020: "PLC memory (%M)", 0x4021: "PLC memory bits (%MX)", 0x4025: "size of the PLC memory", 0x4030: "retain memory",
    0x4035: "size of the retain memory", 0x4040: "PLC data", 0x4045: "size of the PLC data", 0xF000: "symbol table", 0xF001: "symbol name",
    0xF002: "symbol value", _BY_NAME: "symbol handle by name", 0xF004: "value by symbol name", _HANDLE: "value by symbol handle",
    _RELEASE: "release of a symbol handle", 0xF007: "symbol information", 0xF008: "symbol version", 0xF009: "symbol information",
    0xF00A: "symbol download", 0xF00B: "symbol upload", 0xF00C: "size of the symbol table", 0xF00D: "symbol download", 0xF00E: "data type upload",
    0xF00F: "size of the symbol table", 0xF010: "symbol notification", 0xF020: "inputs (%I)", 0xF021: "input bits (%IX)",
    0xF025: "size of the inputs", 0xF030: "outputs (%Q)", 0xF031: "output bits (%QX)", 0xF035: "size of the outputs", 0xF040: "all inputs to zero",
    0xF050: "all outputs to zero", 0xF060: "inputs and outputs", 0xF080: "several values", _SUM_WRITE: "several values",
    _SUM_READWRITE: "several values", 0xF083: "several values", 0xF084: "several values", 0xF085: "several notifications",
    0xF086: "several notifications", 0xF100: "device state",
}
# The same numbers mean something else to the system service.
_SYSTEM_SERVICE = 10000
_OPEN, _FREAD, _FWRITE, _FPUTS, _FDELETE, _FRENAME, _REGISTRY, _START, _DESCRIPTION = 120, 122, 123, 127, 131, 132, 200, 500, 700
_SERVICES = {
    100: "create a file", 101: "open a file to read", 102: "open a file to write", 110: "create a file", 111: "close a file", _OPEN: "open a file",
    121: "close a file", _FREAD: "read a file", _FWRITE: "write a file", 124: "seek in a file", 125: "place in a file", 126: "read a line",
    _FPUTS: "write a line", 128: "read a line", 129: "write a line", 130: "end of a file", _FDELETE: "delete a file", _FRENAME: "rename a file",
    133: "list files", _REGISTRY: "registry", 240: "service state", 300: "send an e-mail", 400: "time service", _START: "start a program",
    600: "change the NetId", _DESCRIPTION: "target description", 1200: "number of processors",
}
_INPUTS_OUTPUTS = frozenset({0xF020, 0xF021, 0xF030, 0xF031, 0xF040, 0xF050, 0xF060})
_AMS_PORTS = {
    100: "logger", 110: "event logger", 200: "real-time core", 300: "I/O server", 500: "NC", 501: "NC", 511: "NC", 600: "CNC", 800: "PLC server",
    **{801 + 10 * index: f"PLC runtime {index + 1}" for index in range(4)}, **{851 + index: f"PLC runtime {index + 1}" for index in range(4)},
    900: "cam server", _SYSTEM_SERVICE: "TwinCAT system", 27110: "scope server",
}
_WRITTEN = Act("MEDIUM", "Values written over ADS", "Values written", "T0836")
_IMAGE = Act("HIGH", "Inputs or outputs written over ADS", "I/O written", "T0835")
_MODE = Act("HIGH", "Controller mode changed over ADS", "Mode changed", "T0858")
_OFF = Act("HIGH", "Controller shut down over ADS", "Controller shut down", "T0816")
_ROUTE = Act("HIGH", "Route added to a TwinCAT device", "Route added", "T0859")
_STATE_ACTS = {4: STARTED, 5: STARTED, 6: STOPPED, 12: _OFF, 13: STOPPED, 14: STARTED}
_FILE = Act("HIGH", "File written over ADS", "File written", "T0867")
# What a write to the system service does.
_SERVICE_ACTS = {
    _FWRITE: _FILE, _FPUTS: _FILE, 129: _FILE, _FDELETE: Act("HIGH", "File deleted over ADS", "File deleted", "T0809"),
    _FRENAME: Act("MEDIUM", "File renamed over ADS", "File renamed", "T0849"), _START: Act("HIGH", "Program started over ADS", "Program started", "T0871"),
    _REGISTRY: Act("HIGH", "Registry written over ADS", "Registry written", "T1112"), 400: Act("LOW", "Clock set over ADS", "Clock set"),
    600: Act("HIGH", "NetId changed over ADS", "NetId changed", "T0836"),
}
_FILE_READ = Act("MEDIUM", "File read over ADS", "", "T0893")
# Errors, after pyads and Wireshark; the header's and the results' alike.
ADS_ERRORS = {
    0x1: "internal error", 0x3: "out of locked memory", 0x5: "wrong window message", 0x6: "no such AMS port", 0x7: "target not found, no route",
    0x8: "unknown command", 0x9: "wrong task ID", 0xA: "no I/O", 0xB: "unknown command", 0xC: "Win32 error", 0xD: "AMS port not connected",
    0xE: "invalid length", 0xF: "invalid NetId", 0x12: "AMS port disabled", 0x15: "timeout", 0x18: "invalid AMS port", 0x19: "out of memory",
    0x1A: "TCP send error", 0x1B: "host unreachable", 0x1D: "TLS send error", 0x1E: "access denied", 0x700: "device error",
    0x701: "service not supported", 0x702: "no such index group", 0x703: "no such index offset", 0x704: "reading or writing not permitted",
    0x705: "wrong length", 0x706: "invalid value", 0x707: "device not ready", 0x708: "device busy", 0x709: "wrong context", 0x70A: "out of memory",
    0x70B: "invalid value", 0x70C: "not found", 0x70D: "syntax error", 0x70E: "objects do not match", 0x70F: "exists already",
    0x710: "no such symbol", 0x711: "symbol version invalid", 0x712: "wrong state", 0x713: "transmission mode not supported",
    0x714: "invalid notification handle", 0x716: "no more notification handles", 0x717: "too large to watch", 0x718: "not initialized",
    0x719: "timeout", 0x71E: "pending", 0x71F: "aborted", 0x721: "invalid array index", 0x722: "symbol not active", 0x723: "access denied",
    0x724: "no license",
}
_WINDOWS_ERRORS = {2: "not found", 3: "path not found", 5: "access denied"}  # what the system service hands on
_UNKNOWN = frozenset({"unknown command", "service not supported", "no such index group", "no such index offset", "no such symbol", "no such AMS port"})
_REQUEST_TAGS = {2: "password", 5: "host/address", 7: "AMS NetId", 12: "route name", 13: "user name"}
_ANSWER_TAGS = {1: "result", 3: "TwinCAT version", 4: "OS info", 5: "host/address"}
UDP_SERVICES = {1: "Discovery", 6: "AddRoute"}
_WINDOWS_CE = 3
_XML = {name: re.compile(rb"<%s>([^<]{1,64})</%s>" % (name.encode(), name.encode())) for name in ("TargetType", "SerialNo")}


def _netid(data: bytes) -> str:
    return ".".join(map(str, data[:6]))


def _word(data: bytes, at: int, size: int = 4) -> int:
    return int.from_bytes(data[at:at + size], "little")


def _string(data: bytes) -> str:
    return text_of(data.split(b"\0", 1)[0])


def error_text(code: int) -> str:
    return ADS_ERRORS.get(code, f"error 0x{code:X}") if code else ""


def _system(data: bytes) -> str:
    """The Windows of a device, from its OSVERSIONINFO."""
    major, minor, build, platform = (_word(data, at) for at in (4, 8, 12, 16))
    return f"Windows {'CE ' if platform == _WINDOWS_CE else ''}{major}.{minor}" + (f" build {build}" if build else "")


def parse_udp(payload: bytes) -> Optional[tuple[str, bool, dict[str, str]]]:
    """(service, is an answer, tags) of a message on UDP 48899. The tags of an
    answer include the NetId of the device that sent it."""
    if len(payload) < 24 or payload[:4] != _MAGIC:
        return None
    service = _word(payload, 8)
    answers = bool(service & 0x80000000)
    tags = {"AMS NetId": _netid(payload[12:18])} if answers else {}
    at = 24
    for _ in range(min(_word(payload, 20), 32)):
        if at + 4 > len(payload):
            break
        tag, size = _word(payload, at, 2), _word(payload, at + 2, 2)
        value = payload[at + 4:at + 4 + size]
        at += 4 + size
        label = (_ANSWER_TAGS if answers else _REQUEST_TAGS).get(tag, f"tag {tag}")
        if label == "AMS NetId" and len(value) == 6:
            tags[label] = _netid(value)
        elif label in ("password", "host/address", "route name", "user name"):
            tags[label] = _string(value)
        elif label == "TwinCAT version" and len(value) == 4:
            tags[label] = f"{value[0]}.{value[1]}.{_word(value, 2, 2)}"
        elif label == "OS info" and len(value) >= 20:
            tags[label] = _system(value)
        else:
            tags[label] = value.hex()
    return UDP_SERVICES.get(service & 0x7FFFFFFF, f"Service {service & 0x7FFFFFFF}"), answers, tags


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """The Windows logon of an AddRoute request, for --creds: (kind, user,
    password, detail). The parse is the protocol's signature, so it matches on
    any port the analysis would."""
    told = parse_udp(payload)
    if told is None or told[0] != "AddRoute" or told[1] or not {"user name", "password"} & told[2].keys():
        return []
    user, password = told[2].get("user name"), told[2].get("password")
    return [("ADS AddRoute Credential", user, password, f"user {user or '?'!r} password {password or '?'!r}")]


class _Ams(NamedTuple):
    target: str  # NetId
    target_port: int
    source: str
    source_port: int
    command: int
    answers: bool
    error: int
    invoke: int
    data: bytes


def _size(data: bytes) -> Optional[int]:
    if data[:4] == _MAGIC:
        return len(data)  # a datagram, which holds one message
    if data[:2].strip(b"\0"):
        return 0
    if len(data) < 30:
        return None
    size = _word(data, 2)
    return 6 + size if 32 <= size <= _LONGEST and _word(data, 26) == size - 32 and _word(data, 22, 2) in COMMANDS else 0


def read_ams(raw: bytes) -> _Ams:
    return _Ams(_netid(raw[6:12]), _word(raw, 12, 2), _netid(raw[14:20]), _word(raw, 20, 2), _word(raw, 22, 2), bool(raw[24] & 1), _word(raw, 30),
                _word(raw, 34), raw[38:])


def value_text(data: bytes) -> str:
    """A value whose type the message doesn't tell."""
    if len(data) in (1, 2):
        return str(int.from_bytes(data, "little"))
    return ("0x" + data[::-1].hex().upper() if len(data) in (4, 8) else f"{len(data):,} bytes") if data else ""


class _Reader(Exchanges):
    size = staticmethod(_size)
    home = frozenset({ADS_TCP_PORT, ADS_UDP_PORT})
    by_port = True
    protocol, unknown = "ADS", _UNKNOWN

    def __init__(self) -> None:
        super().__init__()
        self.names: dict[tuple[str, int, int], str] = {}  # symbols and files by device, AMS port and handle
        self.sums: dict[tuple[Talk, Any], int] = {}  # how many writes a request holds
        self.devices: dict[str, dict[str, str]] = {}  # what each said about itself
        self.told: dict[str, tuple[str, Any]] = {}
        self.searches: list[tuple[Talk, Any]] = []
        self.found: set[tuple[str, str]] = set()

    def role(self, payload: bytes) -> Optional[bool]:
        if payload[:4] == _MAGIC and len(payload) >= 24:
            return not payload[11] & 0x80
        return not payload[24] & 1 if len(payload) >= 38 and _size(payload) else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if raw[:4] == _MAGIC:
            return self._datagram(raw, talk, origin)
        ams = read_ams(raw)
        if ams.answers == asks:  # both ends of a connection may ask; this is the server's request, or the answer to it
            talk = talk.turned()
        return [self._answer(ams, talk, origin) if ams.answers else self._request(ams, talk, origin)]

    # ---- UDP 48899 ----

    def _datagram(self, raw: bytes, talk: Talk, origin: Any) -> list[str]:
        told = parse_udp(raw)
        if told is None:
            return ["Damaged message"]
        service, answers, tags = told
        if answers and service == "Discovery":
            self.found.update({(talk.client, talk.server), (talk.client, "")})
            self._learn(talk, origin, name=tags.get("host/address", ""), version=tags.get("TwinCAT version", ""), system=tags.get("OS info", ""),
                        netid=tags["AMS NetId"])
        elif answers:
            code = _word(bytes.fromhex(tags.get("result", "") or "0"*8), 0)
            self.answered(talk, (service, raw[4:8]), "logon refused" if service == "AddRoute" and code == 0x704 else error_text(code))
        elif service == "Discovery":
            self.searches.append((talk, origin))
        else:
            logon = "user name" in tags or "password" in tags
            where = tags.get("host/address")
            detail = (tags.get("route name") or "a route") + (f" at {where}" if where else "") + (
                f", logon of {tags.get('user name') or '?'!r} in clear" if logon else "")
            route = service == "AddRoute"
            self.asked(talk, (service, raw[4:8]), service, "control" if route else "other", origin, _ROUTE if route else None, detail if route else "")
        return [service + (" (answer)" if answers else "")]

    # ---- TCP 48898 ----

    def _place(self, talk: Talk, ams: _Ams, group: int, offset: int) -> str:
        """What an address stands for: a symbol, a file, an area and offset."""
        named = self.names.get((talk.server, ams.target_port, offset))
        if named and (group == _HANDLE or ams.target_port == _SYSTEM_SERVICE):
            return named
        if group == 0x4020 or group == 0xF020 or group == 0xF030:
            return f"%{ {0x4020: 'M', 0xF020: 'I', 0xF030: 'Q'}[group]}B{offset}"
        if group in (0x4021, 0xF021, 0xF031):
            return f"%{ {0x4021: 'M', 0xF021: 'I', 0xF031: 'Q'}[group]}X{offset // 8}.{offset % 8}"
        if group == _HANDLE:
            return f"symbol handle 0x{offset:X}"
        return self._area(ams, group) + (f", offset {offset}" if group not in (0xF040, 0xF050) else "")

    @staticmethod
    def _area(ams: _Ams, group: int) -> str:
        return (_SERVICES if ams.target_port == _SYSTEM_SERVICE else INDEX_GROUPS).get(group) or INDEX_GROUPS.get(group) or f"index group 0x{group:X}"

    def _request(self, ams: _Ams, talk: Talk, origin: Any) -> str:
        name, data = COMMANDS[ams.command], ams.data
        if ams.command == _NOTIFICATION:  # sent by the device, answered by nobody
            return name
        number = (ams.invoke, ams.source, ams.source_port, ams.command)
        kind, act, detail = "read", None, ""
        if ams.command == _INFO:
            detail = str(ams.target_port)
        elif ams.command == _CONTROL and len(data) >= 2:
            state = _word(data, 0, 2)
            kind, act = "control", _STATE_ACTS.get(state, _MODE)
            detail = f"{_AMS_PORTS.get(ams.target_port, f'AMS port {ams.target_port}')}: {ADS_STATES.get(state, f'state {state}')}"
        elif ams.command in (_READ, _WRITE, _READWRITE, 6) and len(data) >= 12:
            group, offset = _word(data, 0), _word(data, 4)
            name += f", {self._area(ams, group)}"
            content = data[16:] if ams.command == _READWRITE else data[12:]
            if ams.target_port == _SYSTEM_SERVICE and group in _SERVICES:
                kind, act, detail = self._service(ams, talk, group, offset, content)
            elif group in (_SUM_WRITE, _SUM_READWRITE) and ams.command == _READWRITE:
                return self._several(ams, talk, number, group, offset, content, name, origin)
            elif ams.command == _WRITE:
                kind, act, detail = self._write(ams, talk, group, offset, content)
            elif group in (_BY_NAME, 0xF004):
                detail = _string(content)
                self.artifact("symbol", detail, talk.client, talk.server, origin)
            elif ams.command == _READWRITE and group not in INDEX_GROUPS:
                kind = "other"  # hands something over and gets something back
        self.asked(talk, number, name, kind, origin, act, detail)
        return name

    def _write(self, ams: _Ams, talk: Talk, group: int, offset: int, content: bytes) -> tuple[str, Optional[Act], str]:
        if group == _RELEASE:
            return "setup", None, ""
        value = value_text(content)
        place = _string(content) if group == 0xF004 else self._place(talk, ams, group, offset)
        return "write", _IMAGE if group in _INPUTS_OUTPUTS else _WRITTEN, place + (f": {value}" if value and group != 0xF004 else "")

    def _several(self, ams: _Ams, talk: Talk, number: Any, group: int, count: int, content: bytes, name: str, origin: Any) -> str:
        """Several writes in one request, each with a result of its own."""
        step = 12 if group == _SUM_WRITE else 16
        count = min(count, len(content) // step, 500)
        at = step * count
        for index in range(count):
            entry = content[step * index:step * index + step]
            size = _word(entry, step - 4)
            kind, act, detail = self._write(ams, talk, _word(entry, 0), _word(entry, 4), content[at:at + size])
            at += size
            self.asked(talk, (*number, index), name if size else "ReadWrite, several values", kind if size else "read", origin, act if size else None, detail)
        self.sums[talk, number] = count
        return name

    def _service(self, ams: _Ams, talk: Talk, group: int, offset: int, content: bytes) -> tuple[str, Optional[Act], str]:
        """What the system service is asked for: files, programs, the registry."""
        act = _SERVICE_ACTS.get(group) if ams.command != _READ else None
        if group == _OPEN:
            return "read", None, _string(content)
        if group == _FREAD:
            return "read", _FILE_READ, self._place(talk, ams, group, offset)
        if group == _REGISTRY:
            path = "\\".join(filter(None, (text_of(part) for part in content.split(b"\0")[:2])))
            return ("write", act, path) if ams.command == _WRITE else ("read", None, "")
        if act is None:
            return "read", None, ""
        if group in (_FDELETE, _FRENAME):
            return "write", act, " to ".join(filter(None, (text_of(part) for part in content.split(b"\0")[:2 if group == _FRENAME else 1])))
        if group == _START:  # three lengths, then program, folder and arguments
            size = _word(content, 0)
            return "control", act, _string(content[12:12 + size]) if len(content) >= 12 and size <= len(content) else ""
        return "write", act, self._place(talk, ams, group, offset) if act is _FILE else ""

    def _answer(self, ams: _Ams, talk: Talk, origin: Any) -> str:
        number, data = (ams.invoke, ams.target, ams.target_port, ams.command), ams.data
        result = _word(data, 0)
        refusal = error_text(ams.error or result)
        if ams.source_port == _SYSTEM_SERVICE and not ams.error:
            refusal = _WINDOWS_ERRORS.get(result, refusal)
        count = self.sums.pop((talk, number), None)
        for index in range(count or 0):
            self.answered(talk, (*number, index), refusal or error_text(_word(data, 8 + 4 * index)))
        request = self.answered(talk, number, refusal) if count is None else None
        if request is not None and not refusal:
            self._remember(ams, talk, request, origin)
        return f"{COMMANDS[ams.command]} (answer)"

    def _remember(self, ams: _Ams, talk: Talk, request: Any, origin: Any) -> None:
        """What later requests refer to by a number, and what the device says
        about itself."""
        data, named = ams.data, len(self.names) < 100_000
        if ams.command == _READWRITE and request.detail and len(data) >= 12 and named:
            if INDEX_GROUPS[_BY_NAME] in request.name or _SERVICES[_OPEN] in request.name:
                self.names[talk.server, ams.source_port, _word(data, 8)] = request.detail
        elif ams.command == _INFO and len(data) >= 24 and _string(data[8:24]):
            self.artifact("software", f"{_string(data[8:24])} {data[4]}.{data[5]}.{_word(data, 6, 2)}, AMS port {request.detail}", talk.server,
                          talk.client, origin)
        elif ams.command == _READ and _SERVICES[_DESCRIPTION] in request.name:
            told = {name: pattern.search(data) for name, pattern in _XML.items()}
            self._learn(talk, origin, netid=ams.source, **{name: text_of(match[1]).strip() for name, match in told.items() if match})

    def _learn(self, talk: Talk, origin: Any, **said: str) -> None:
        self.devices.setdefault(talk.server, {}).update({name: text for name, text in said.items() if text})
        self.told.setdefault(talk.server, (talk.client, origin))

    def tell(self) -> None:
        for talk, origin in self.searches:
            answered = (talk.client, talk.server if is_unicast_host_ip(talk.server) else "") in self.found
            self.done(talk, "Discovery", "read", origin, refusal="" if answered else None)
        super().tell()
        for server, said in self.devices.items():
            client, origin = self.told[server]
            text = ", ".join(filter(None, (said.get("TargetType"), f"TwinCAT {said['version']}" if "version" in said else "", said.get("system"),
                                           f"NetId {said['netid']}" if "netid" in said else "", f"serial number {said['SerialNo']}" if "SerialNo" in said else "")))
            self.artifact("device", ": ".join(filter(None, (said.get("name"), text))), server, client, origin)


@memoize_analysis
def analyze_ads(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="ads", path=path, protocol_name=PROTOCOL_NAME, tcp_ports={ADS_TCP_PORT}, udp_ports={ADS_UDP_PORT}, reader=_Reader(),
        show_status=show_status)
