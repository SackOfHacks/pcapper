"""BACnet, the protocol of building automation, over IP, right on Ethernet and
on the serial bus MS/TP: what controllers are asked, told and commanded to do,
and what they say to it."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from . import bacnet_wire as wire
from .bacnet_names import LINK_FUNCTIONS, vendor_name
from .bacnet_wire import Item, Message, find, nodes, number
from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, _Matched, analyze_protocols_together, port_protocol_spec
from .ot_acts import SENT, Act, Exchanges, Identities, Password, Talk, Tally
from .tcp_order import Piece
from .tunnels import innermost_frame
from .utils import format_duration, is_public_ip, memoize_analysis, plural, some, whole_number

BACNET_PORT = wire.PORT
PROTOCOL_NAME = "BACnet"

_WRITES = frozenset({
    "AtomicWriteFile", "AddListElement", "RemoveListElement", "CreateObject", "DeleteObject", "WriteProperty", "WritePropertyMultiple", "WriteGroup",
    "Write-Broadcast-Distribution-Table", "Delete-Foreign-Device-Table-Entry",
})
_COMMANDS = frozenset({
    "AcknowledgeAlarm", "DeviceCommunicationControl", "ReinitializeDevice", "LifeSafetyOperation", "TimeSynchronization", "UTC-TimeSynchronization",
    "You-Are",
})
_SETS_UP = frozenset({
    "SubscribeCOV", "SubscribeCOVProperty", "SubscribeCOVPropertyMultiple", "VT-Open", "VT-Close", "Authenticate", "RequestKey", "AuthRequest",
    "Register-Foreign-Device", "Establish-Connection-To-Network", "Disconnect-Connection-To-Network",
})
_READS = frozenset({
    "GetAlarmSummary", "GetEnrollmentSummary", "AtomicReadFile", "ReadProperty", "ReadPropertyConditional", "ReadPropertyMultiple", "ReadRange",
    "GetEventInformation", "AuditLogQuery", "Who-Has", "Who-Is", "Read-Broadcast-Distribution-Table", "Read-Foreign-Device-Table",
    "Who-Is-Router-To-Network", "What-Is-Network-Number",
})
_WRITTEN = Act("MEDIUM", "Values written over BACnet", "Values written", "T0836")
_NETWORK = Act("HIGH", "Network settings changed over BACnet", "Network settings changed", "T0836")
_ALARMS = Act("MEDIUM", "Alarm settings changed over BACnet", "Alarm settings changed", "T0838")
_LIFE_SAFETY = Act("HIGH", "Life safety settings written over BACnet", "Life safety settings written", "T0838")
_STOPPED = Act("HIGH", "Program stopped over BACnet", "Program stopped", "T0881")
_STARTED = Act("MEDIUM", "Program started over BACnet", "Program started", "T0858")
_OUT = Act("HIGH", "Points taken out of service over BACnet", "Taken out of service", "T0832")
_IN = Act("", "", "Put back in service")
_CREATED = Act("MEDIUM", "Objects created over BACnet", "Object created", "T0836")
_DELETED = Act("HIGH", "Objects deleted over BACnet", "Object deleted", "T0809")
_FILE_WRITTEN = Act("HIGH", "File written over BACnet", "File written", "T0867", "Files")
_FILE_READ = Act("MEDIUM", "File read over BACnet", "", "T0893", "Files")
_REGISTERED = Act("MEDIUM", "Foreign device registered over BACnet", "Foreign device registered", "T0884")
_CLOCK = Act("LOW", "Clock set over BACnet", "Clock set")
_ACKNOWLEDGED = Act("", "", "Alarm acknowledged")
_ALARM_SILENCED = Act("HIGH", "Life safety operation over BACnet", "Life safety operation", "T0878")
_ALARM_BACK = Act("", "", "Life safety operation")
_SILENCED = Act("HIGH", "Device silenced over BACnet", "Device silenced", "T0814")
_SPEAKS = Act("", "", "Device allowed to speak")
_RESTARTED = Act("HIGH", "Device restarted over BACnet", "Device restarted", "T0816")
_RESTORED = Act("HIGH", "Configuration restored over BACnet", "Configuration restored", "T0843")
_REINITIALIZED: dict[int, tuple[Optional[Act], str]] = {
    0: (_RESTARTED, "cold start"), 1: (_RESTARTED, "warm start"),
    2: (Act("MEDIUM", "Configuration backup over BACnet", "", "T0845"), ""), 3: (None, ""), 4: (_RESTORED, ""), 5: (None, ""), 6: (None, ""),
    7: (Act("MEDIUM", "Changed settings activated over BACnet", "Changed settings activated", "T0836"), ""),
}
_ALARM_PROPERTIES = frozenset({
    "alarm-value", "alarm-values", "event-enable", "high-limit", "low-limit", "limit-enable", "deadband", "time-delay", "notify-type",
    "recipient-list", "event-detection-enable", "event-algorithm-inhibit",
})
_LIFE_SAFETY_OPERATIONS = ("none", "silence", "silence audible", "silence visual", "reset", "reset alarm", "reset fault", "unsilence",
                           "unsilence audible", "unsilence visual")
_DEVICE, _LIFE_SAFETY_OBJECTS, _NETWORK_PORT = 8, (21, 22), 56
_ANY_DEVICE = 0x3FFFFF  # what a client writes for the number of a device that it does not know
_FACTS = {  # what a device's own object says of it
    "object-name": "name", "vendor-name": "vendor", "model-name": "model", "firmware-revision": "firmware", "application-software-version": "software",
    "location": "location", "description": "description",
}
_STATES = ("normal", "fault", "off normal", "high limit", "low limit", "life safety alarm")
_MOST = 6  # entries of a table in one detail
_REFUSES = {1: 1, 2: 2, 3: 5, 4: 6, 5: 8, 6: 9}  # the link function that a result code, by its first digit, refuses


class _Write(NamedTuple):
    """The value that a request gives to a point, for its history."""

    place: str
    level: float


def service_password(message: Message) -> str:
    """The password of a request to silence or restart a device."""
    where = {17: 2, 20: 1}.get(message.service) if message.kind == wire.REQUEST and message.layer == "application" else None
    node = None if where is None else find(nodes(message.body), where)
    return "" if node is None else wire.text(node.value)


def credentials(payload: bytes) -> list[tuple[str, str | None, str | None, str]]:
    """``--creds`` tuples for one UDP payload."""
    message = wire.read(payload)
    password = service_password(message) if message is not None else ""
    return [("BACnet Service Password", None, password, f"{message.name} request password {password!r}")] if message and password else []


def _written(item: Item) -> Act:
    """What a write to a property does."""
    name = item.property_name
    if name == "out-of-service":
        return _IN if item.value == "false" else _OUT
    if item.kind == _NETWORK_PORT:
        return _NETWORK
    if name == "program-change":
        return _STOPPED if item.value in ("halt", "unload") else _STARTED
    if name in _ALARM_PROPERTIES:
        return _ALARMS
    return _LIFE_SAFETY if item.kind in _LIFE_SAFETY_OBJECTS else _WRITTEN


def _hosts(table: bytes) -> str:
    """Of a broadcast distribution table: address, port and mask each."""
    return " ".join([".".join(map(str, table[at:at + 4])) for at in range(0, len(table) - 9, 10)][:_MOST]) or "emptied"


class _Known(Identities):
    order = ("device", "name", "vendor", "maker", "model", "firmware", "software", "location", "description")

    def says(self, address: str, fact: str, value: str, to: str, origin: Any, part: str) -> None:
        text = value.strip('"')
        if text:
            self.learn(address, fact, {"vendor": text, "model": text, "firmware": f"firmware {text}", "software": f"software {text}"}.get(
                fact, value if fact == "name" else f"{fact} {value}"), to, origin, part)


class _Reader(Exchanges):
    home = frozenset({BACNET_PORT})
    protocol, unknown, absent = PROTOCOL_NAME, frozenset({"unrecognized service"}), frozenset({"unknown object"})
    wrong = frozenset({"password failure"})

    def __init__(self) -> None:
        super().__init__()
        self.known = _Known()
        self.segments = wire.Segments()
        self.lengths: dict[tuple[str, str], Tally] = {}  # messages whose length field is wrong
        self.strangers: dict[str, tuple[Tally, Counter[str]]] = {}  # who asked for a device whose number they did not know
        self.acquainted: set[str] = set()  # who asked for anything else
        self.passed_on: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}  # from public addresses
        self._last: tuple[bytes, Optional[Message]] = b"", None

    def _message(self, raw: bytes) -> Optional[Message]:
        if raw != self._last[0]:
            self._last = raw, wire.read(raw)
        return self._last[1]

    def feed(self, payload: bytes, talk: Talk, asks: bool, origin: Any, seq: Optional[int], lost: int) -> list[str]:
        if lost and int.from_bytes(payload[2:4], "big") != len(payload):
            return []  # not all of the message was captured
        return self._read([Piece(payload, wire.opens(payload), (talk, asks), origin)], (talk, asks))

    def role(self, payload: bytes) -> Optional[bool]:
        message = self._message(payload)
        return None if message is None else message.asks

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        message = self._message(raw)
        if message is None:
            self.misread(raw, talk, asks, origin)
            return ["Malformed message"]
        if not wire.length_is_right(raw):
            self.lengths.setdefault(talk.pair, Tally()).add(origin, SENT)
        whole = self.segments.whole((talk, asks, message.to, message.sender), message, origin)
        if whole is None:
            return []
        message, origin = whole[0], whole[1][0]
        if message.origin and is_public_ip(message.origin.rpartition(":")[0]):
            by = talk.client if asks else talk.server
            tally, names = self.passed_on.setdefault((message.origin.rpartition(":")[0], by), (Tally(), Counter()))
            tally.add(origin, SENT)
            names[message.name] += 1
        if message.layer == "link":
            return self._link(message, talk, origin)
        if message.layer == "network":
            return self._network(message, talk, origin)
        if message.kind in (wire.REQUEST, wire.REPORT):
            return self._request(message, talk, origin) if message.asks else self._news(message, talk, origin)
        return self._answer(message, talk, origin)

    # -- the network itself -------------------------------------------------------
    def _link(self, message: Message, talk: Talk, origin: Any) -> list[str]:
        function, body = message.kind, message.body
        if function == 0:
            code = int.from_bytes(body[:2], "big")
            asked = [_REFUSES.get(code >> 4, 0)] if code else [one for one in (1, 5, 8) if self.waits(talk, ("link", one))][:1]
            for one in asked:
                self.answered(talk, ("link", one), "NAK" if code else "")
            return [f"{LINK_FUNCTIONS[asked[0]] if asked else message.name} (answer)"]
        if function in (3, 7):
            self.answered(talk, ("link", function - 1))
            return [f"{LINK_FUNCTIONS[function - 1]} (answer)"]
        act, detail = None, ""
        if function == 1:
            act, detail = _NETWORK, f"broadcast distribution table: {_hosts(body)}"
        elif function == 5:
            act, detail = _REGISTERED, f"for {format_duration(int.from_bytes(body[:2], 'big'))}"
        elif function == 8:
            act, detail = _NETWORK, "foreign device removed: " + ".".join(map(str, body[:4])) + f":{int.from_bytes(body[4:6], 'big')}"
        self.asked(talk, ("link", function), message.name, _kind(message.name), origin, act, detail)
        return [message.name]

    def _network(self, message: Message, talk: Talk, origin: Any) -> list[str]:
        name, body = message.name, message.body
        if message.kind == 6:  # reads the table when it brings no entries
            networks, at = [], 1
            while at + 4 <= len(body):
                networks.append(int.from_bytes(body[at:at + 2], "big"))
                at += 4 + body[at + 3]
            writes = bool(body[:1].strip(b"\0"))
            self.asked(talk, "routes", name, "write" if writes else "read", origin, _NETWORK if writes else None,
                       f"routing table: net {' '.join(map(str, networks[:_MOST]))}" if writes else "")
        elif message.kind == 7:
            self.answered(talk, "routes")
            return ["Initialize-Routing-Table (answer)"]
        elif message.asks:
            self.operation(name, _kind(name), talk, SENT, origin)
        return [name]

    # -- requests ----------------------------------------------------------------
    def _request(self, message: Message, talk: Talk, origin: Any) -> list[str]:
        name, said = message.name, nodes(message.body)
        kind, act, detail, about = _kind(name), None, "", None
        wanted = wire.items(message, said)
        stranger = any(item.kind == _DEVICE and item.instance == _ANY_DEVICE for item in wanted)
        if stranger:
            tally, devices = self.strangers.setdefault(talk.client, (Tally(), Counter()))
            tally.add(origin, None)
            devices[talk.server] += 1
        elif kind != "other" and name not in ("Who-Is", "Who-Has"):
            self.acquainted.add(talk.client)
        if name == "WritePropertyMultiple":
            about = wanted
        elif name in ("WriteProperty", "AddListElement", "RemoveListElement") and wanted:
            act, detail, about = self._write(message, wanted[0], name)
        elif name == "ReadProperty" and wanted:
            detail = _at(message, wanted[0].object_name)
        elif name in ("DeviceCommunicationControl", "ReinitializeDevice"):
            act, how = _silence(said) if name[0] == "D" else _REINITIALIZED.get(number(said, 0) or 0, (None, ""))
            detail = _detail(message, "", how)
            if service_password(message):
                about = Password(service_password(message))
                self.artifact("logon", "service password", *talk.pair, origin)
        elif name.endswith("PrivateTransfer"):
            name += f": {vendor_name(number(said, 0) or 0)} service {number(said, 1) or 0}"
        elif name.endswith("TextMessage"):
            text = find(said, 3)
            self.artifact("message", wire.text(text.value) if text is not None else "", *talk.pair, origin)
        else:
            act, *where = _command(name, said)
            detail = _detail(message, *where)
        if message.kind == wire.REPORT:
            self.done(talk, name, kind, origin, act, detail)
            return [message.name]
        key = message.to, message.number
        self.asked(talk, key, name, kind, origin, act, detail, about)
        for index, item in enumerate(about if isinstance(about, list) else ()):
            act, detail, one = self._write(message, item)
            self.asked(talk, (key, index), "", kind, origin, act, detail, one)
        return [message.name]

    def _write(self, message: Message, item: Item, name: str = "") -> tuple[Act, str, Optional[_Write]]:
        level, change = item.level, item.change
        if name in ("AddListElement", "RemoveListElement"):
            change = change.replace(": ", ": added " if name[0] == "A" else ": removed ", 1)
        return _written(item), _at(message, change), None if level is None else _Write(_at(message, item.object_name), level)

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        if isinstance(request.about, _Write) and not refusal:  # a write that the device did not refuse
            self.values.wrote((talk.server, request.about.place), request.about.level, talk.client, request.origin)

    # -- answers, and what devices say of themselves ------------------------------
    def _answer(self, message: Message, talk: Talk, origin: Any) -> list[str]:
        if message.asks:  # the client has heard a report
            return [f"{message.name} (answer)" if message.service >= 0 else "Segment-ACK"]
        if message.kind == wire.SEGMENT:
            return ["Segment-ACK"]
        refusal, failed = wire.refusal(message)
        key = message.sender, message.number
        request = self.answered(talk, key, refusal)
        if request is not None and isinstance(request.about, list):
            # The writes before the one that failed were carried out.
            last = next((index for index, item in enumerate(request.about) if failed is not None and item[:4] == failed[:4]), 0)
            for index in range(len(request.about)):
                self.answered(talk, (key, index), "" if not refusal or index < last else refusal if index == last else "not carried out")
        if message.kind == wire.RESULT:
            for item in wire.items(message, nodes(message.body)):
                if item.error in self.absent:
                    self.nowhere(talk, _at(message, item.object_name), item.error, origin)
                self._seen(message, item, talk, origin)
        name = message.name if message.service >= 0 else request.name.partition(":")[0] if request is not None else ""
        return [f"{name} (answer)" if name else "Reject" if message.kind == wire.REJECT else "Abort"]

    def _seen(self, message: Message, item: Item, talk: Talk, origin: Any) -> None:
        if item.level is not None:
            self.values.saw((talk.server, _at(message, item.object_name)), item.level, origin[1])
        if item.kind != _DEVICE:
            return
        about = talk.server, talk.client, origin, message.sender
        if item.instance != _ANY_DEVICE:
            self._numbered(item.instance, *about)
        name = item.property_name
        if name in _FACTS:
            self.known.says(about[0], _FACTS[name], item.value, *about[1:])
        elif name == "object-identifier" and item.values and len(item.values[0].value) == 4:
            self._numbered(wire.object_id(item.values[0].value)[1], *about)
        elif name == "vendor-identifier" and (maker := whole_number(item.value)) is not None:
            self.known.learn(about[0], "maker", vendor_name(maker), *about[1:])

    def _numbered(self, instance: int, address: str, to: str, origin: Any, part: str) -> None:
        self.known.learn(address, "device", f"device {instance}" if instance != _ANY_DEVICE else "device number not set", to, origin, part)

    def _news(self, message: Message, talk: Talk, origin: Any) -> list[str]:
        """What a device says without being asked, or to whoever asked."""
        said, name = nodes(message.body), message.name
        address = message.origin.rpartition(":")[0] or talk.server
        if name == "I-Am" and said and len(said[0].value) == 4:
            self._numbered(wire.object_id(said[0].value)[1], address, talk.client, origin, message.sender)
            if len(said) > 3:
                self.known.learn(address, "maker", vendor_name(wire.whole(said[3].value)), talk.client, origin, message.sender)
        elif name.endswith("EventNotification"):
            which, state = find(said, 2), number(said, 11)
            if which is not None and state:
                text = _STATES[state] if state < len(_STATES) else f"state {state}"
                self.artifact("alarm", _detail(message, wire.object_text(*wire.object_id(which.value)), text), talk.server, talk.client, origin)
        for item in wire.items(message, said):
            self._seen(message, item, talk, origin)
        return [name]

    # -- at the end ----------------------------------------------------------------
    def tell(self) -> None:
        super().tell()
        for facts in self.known.facts.values():
            if "vendor" in facts:  # its own words before the number's
                facts.pop("maker", None)
        self.known.tell(self)
        for pair, tally in self.lengths.items():
            self.acts.note(*pair, tally, "LOW", "Malformed BACnet messages", f"{plural(tally.asked, 'message')} whose length field is wrong")
        for client, (tally, devices) in self.strangers.items():
            only = client not in self.acquainted
            self.acts.anomalies.append(IndustrialAnomaly(
                "MEDIUM" if only else "LOW", "BACnet devices identified",
                f"{plural(tally.asked, 'request')} to devices whose number the client did not know" + ("; it asked for nothing else" if only else ""),
                client, "" if len(devices) > 1 else next(iter(devices)), tally.first or 0.0, attack="T0888" if only else "",
                evidence=[f"packet {tally.packet}"], top_destinations=devices.most_common() if len(devices) > 1 else []))
        for (public, by), (tally, names) in self.passed_on.items():
            self.acts.note(public, by, tally, "HIGH", "Broadcasts from the internet passed on", some([name for name, _n in names.most_common()]), "T0883")


def _kind(name: str) -> str:
    return ("write" if name in _WRITES else "control" if name in _COMMANDS else "setup" if name in _SETS_UP else "read" if name in _READS else "other")


def _at(message: Message, place: str) -> str:
    """A place of the device behind the router that a message goes to or
    comes from."""
    routed = message.to if message.asks else message.sender
    return " ".join(part for part in (routed, place) if part)


def _detail(message: Message, place: str, how: str = "") -> str:
    return ": ".join(part for part in (_at(message, place), how) if part)


def _silence(said: list[wire.Node]) -> tuple[Act, str]:
    state, minutes = number(said, 1) or 0, number(said, 0)
    if not state:
        return _SPEAKS, ""
    return _SILENCED, ("no messages at all" if state == 1 else "no messages of its own") + (
        f" for {format_duration(minutes * 60)}" if minutes else " until told otherwise")


def _command(name: str, said: list[wire.Node]) -> tuple[Optional[Act], str, str]:
    """The act of a service that is not about properties, the place that it
    goes to, and what it does there."""
    first = said[0] if said else wire.Node(0, False)
    if name in ("AtomicWriteFile", "AtomicReadFile") and len(first.value) == 4:
        return _FILE_WRITTEN if name == "AtomicWriteFile" else _FILE_READ, wire.object_text(*wire.object_id(first.value)), ""
    if name == "CreateObject":
        [kind, *_rest] = first.inside or [wire.Node(0, True)]
        if kind.tag == 1:
            return _CREATED, wire.object_text(*wire.object_id(kind.value)), ""
        return _CREATED, f"another {wire.object_text(int.from_bytes(kind.value, 'big'), 0).rpartition(' ')[0]}", ""
    if name == "DeleteObject" and len(first.value) == 4:
        return _DELETED, wire.object_text(*wire.object_id(first.value)), ""
    if name.endswith("TimeSynchronization") and len(said) > 1:
        return _CLOCK, "", " ".join(wire.value_text(node) for node in said[:2]) + (" UTC" if name.startswith("UTC") else "")
    if name == "WriteGroup":
        return _WRITTEN, f"group {number(said, 0) or 0}", ""
    if name == "You-Are":
        given = next((str(wire.object_id(node.value)[1]) for node in said if node.tag == 12 and len(node.value) == 4), "")
        return _NETWORK, "device number" if given else "device address", given
    if name in ("AcknowledgeAlarm", "LifeSafetyOperation"):
        alarm = name == "AcknowledgeAlarm"
        which, by = find(said, 1 if alarm else 3), find(said, 4 if alarm else 1)
        operation = number(said, 2) or 0
        how = "" if alarm else _LIFE_SAFETY_OPERATIONS[operation] if operation < len(_LIFE_SAFETY_OPERATIONS) else f"operation {operation}"
        who = f'by "{wire.text(by.value)}"' if by is not None and wire.text(by.value) else ""
        return (_ACKNOWLEDGED if alarm else _ALARM_SILENCED if 0 < operation < 7 else _ALARM_BACK,
                wire.object_text(*wire.object_id(which.value)) if which is not None and len(which.value) == 4 else "",
                " ".join(part for part in (how, who) if part))
    return None, "", ""


def _off_ip(pkt: object) -> Optional[_Matched]:
    """BACnet right on Ethernet or on the serial bus: the message is the one
    that a datagram has behind its link layer."""
    found = wire.unit_without_ip(*innermost_frame(pkt))
    if found is None:
        return None
    src, dst, unit = found
    return _Matched(src=src, dst=dst, sport=0, dport=0, payload=unit, is_request=False, is_response=False, session_key=f"{src} -> {dst}")


@memoize_analysis
def analyze_bacnet(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    spec = port_protocol_spec(path, PROTOCOL_NAME, udp_ports={BACNET_PORT}, reader=_Reader(), port_key="bacnet")
    if "unavailable" not in spec:
        by_port, may_be = spec["classify"], spec["prefilter"]
        spec["classify"] = lambda pkt: by_port(pkt) or _off_ip(pkt)
        spec["prefilter"] = lambda record: may_be(record) or wire.unit_without_ip(*innermost_frame(record)) is not None
    return analyze_protocols_together(path, [spec], show_status=show_status)[0]
