"""MMS (ISO 9506) on port 102, as IEC 61850 devices speak it, and the reader
that ICCP (TASE.2) shares: what was read, written, switched and loaded, and
what the device said to it."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from . import mms_wire
from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .mms_wire import Message, Name, data_text, inside, integer, number_of, tlvs
from .osi_wire import ISO_PORT, IsoExchanges
from .ot_acts import Act, Password, Place, PointOrders, Talk
from .utils import memoize_analysis, some, text_of

_READS = frozenset({
    "Status", "GetNameList", "Identify", "Read", "GetVariableAccessAttributes", "GetScatteredAccessAttributes", "GetNamedVariableListAttributes",
    "GetNamedTypeAttributes", "ReportSemaphoreStatus", "ReportPoolSemaphoreStatus", "ReportSemaphoreEntryStatus", "InitiateUploadSequence",
    "UploadSegment", "TerminateUploadSequence", "RequestDomainUpload", "GetDomainAttributes", "GetProgramInvocationAttributes",
    "GetEventConditionAttributes", "ReportEventConditionStatus", "GetEventActionAttributes", "ReportEventActionStatus",
    "ReportEventEnrollmentStatus", "GetEventEnrollmentAttributes", "GetAlarmSummary", "GetAlarmEnrollmentSummary", "ReadJournal",
    "ReportJournalStatus", "GetCapabilityList", "FileOpen", "FileRead", "FileClose", "FileDirectory",
})
_SETS_UP = frozenset({  # what a client arranges for its own reading, or takes part in
    "DefineNamedVariable", "DefineScatteredAccess", "DeleteVariableAccess", "DefineNamedVariableList", "DeleteNamedVariableList",
    "DefineNamedType", "DeleteNamedType", "Input", "TakeControl", "RelinquishControl", "DefineSemaphore", "DeleteSemaphore",
    "DownloadSegment", "TerminateDownloadSequence", "DefineEventEnrollment", "DeleteEventEnrollment", "AlterEventEnrollment",
    "AcknowledgeEventNotification",
})
_ALARMS = ("MEDIUM", "Alarm settings changed", "Alarm settings changed", "T0838")
_ACTS = {  # by service, or by what a write goes to: the grade, what was done, its name among the changes, the technique
    "Write": ("MEDIUM", "Values written", "Values written", "T0836"), "settings": ("MEDIUM", "Settings written", "Settings written", "T0836"),
    "mode": ("HIGH", "Device mode changed", "Mode changed", "T0858"),
    "substitution": ("HIGH", "Values substituted or blocked", "Values substituted or blocked", "T0832"),
    "GO": ("HIGH", "GOOSE messages stopped", "GOOSE messages stopped", "T0881"),
    "US": ("HIGH", "Sampled Values stopped", "Sampled Values stopped", "T0881"),
    "MS": ("HIGH", "Sampled Values stopped", "Sampled Values stopped", "T0881"),
    "LG": ("MEDIUM", "Event log stopped", "Event log stopped", "T0872"), "tag": ("LOW", "Points tagged", "Point tagged", ""),
    "Stop": ("HIGH", "Program stopped", "Program stopped", "T0881"), "Kill": ("HIGH", "Program stopped", "Program killed", "T0881"),
    "Start": ("MEDIUM", "Program started", "Program started", "T0858"), "Resume": ("MEDIUM", "Program started", "Program resumed", "T0858"),
    "Reset": ("MEDIUM", "Program reset", "Program reset", "T0858"),
    "CreateProgramInvocation": ("MEDIUM", "Program created", "Program created", "T0889"),
    "DeleteProgramInvocation": ("HIGH", "Program deleted", "Program deleted", "T0809"),
    "InitiateDownloadSequence": ("HIGH", "Program downloaded", "Domain downloaded", "T0843"),
    "LoadDomainContent": ("HIGH", "Program downloaded", "Domain loaded from a file", "T0843"),
    "DeleteDomain": ("HIGH", "Program deleted", "Domain deleted", "T0809"),
    "InitiateUploadSequence": ("MEDIUM", "Program uploaded", "", "T0845"),
    "StoreDomainContent": ("MEDIUM", "Program uploaded", "Domain stored to a file", "T0845"),
    "ObtainFile": ("HIGH", "File written", "File written", "T0867", "Files"), "FileDelete": ("HIGH", "File deleted", "File deleted", "T0809", "Files"),
    "FileRename": ("MEDIUM", "File renamed", "File renamed", "T0849", "Files"), "FileOpen": ("MEDIUM", "File read", "", "T0893", "Files"),
    "InitializeJournal": ("MEDIUM", "Journal cleared", "Journal cleared", "T0872"),
    "DeleteJournal": ("MEDIUM", "Journal deleted", "Journal deleted", "T0872"),
    "DefineEventCondition": _ALARMS, "DeleteEventCondition": _ALARMS, "AlterEventConditionMonitoring": _ALARMS, "DefineEventAction": _ALARMS,
    "DeleteEventAction": _ALARMS,
    **{service: ("", "", text) for service, text in {
        "Rename": "Object renamed", "Output": "Text sent to an operator station", "RequestDomainDownload": "Domain download requested",
        "TriggerEvent": "Event triggered", "WriteJournal": "Journal entry written", "CreateJournal": "Journal created",
    }.items()},
}
_CONTROL_BLOCKS = {"RP": "report", "BR": "report", "LG": "log", "GO": "GOOSE", "US": "Sampled Values", "MS": "Sampled Values"}
_MODES = {1: "on", 2: "blocked", 3: "test", 4: "test/blocked", 5: "off"}
_CAUSES = (  # AddCause of IEC 61850-7-2: why a device did not carry a command out
    "unknown", "not supported", "blocked by switching hierarchy", "select failed", "invalid position", "position reached",
    "parameter change in execution", "step limit", "blocked by mode", "blocked by process", "blocked by interlocking",
    "blocked by synchrocheck", "command already in execution", "blocked by health", "1 of n control", "abortion by cancel",
    "time limit over", "abortion by trip", "object not selected", "object already selected", "no access authority",
    "ended with overshoot", "abortion due to deviation", "abortion by communication loss", "abortion by command", "none",
    "inconsistent parameters", "locked by other client",
)
_SENDERS = {1: "bay control", 2: "station control", 3: "remote control", 4: "automatic bay control", 5: "automatic station control",
            6: "automatic remote control", 7: "maintenance", 8: "process"}  # orCat: who a client says gives the command
_IEC61850_REPORT = Name("", "RPT")
_UNCLEAR = "answer not understood"


class Order(NamedTuple):
    """A command to a point; ``about`` as for :class:`.ot_acts.PointOrders`."""

    about: str
    value: str
    place: Place
    select: bool = False


class MmsReader(IsoExchanges):
    """The messages of MMS connections; ``protocol`` tells which kind."""

    absent = frozenset({"object non-existent", "object undefined", "file non-existent"})
    unknown = frozenset({"unrecognized service"})
    wrong = frozenset({"authentication failure", "authentication required"})

    def __init__(self, protocol: str) -> None:
        super().__init__()
        self.protocol = protocol
        self.act = {what: Act(row[0], f"{row[1]} over {protocol}" if row[1] else "", *row[2:]) for what, row in _ACTS.items()}
        self.points = PointOrders(protocol, "")
        self.orders: list[list[Any]] = []  # client and device, order, origin, refusal: a device can still abort what it accepted
        self.running: dict[tuple[Talk, Place], list[Any]] = {}
        self.causes: dict[Talk, str] = {}  # why it did not carry out the latest command
        self.facts: dict[str, dict[str, str]] = {}  # what a device says about itself
        self.domains: dict[str, dict[str, None]] = {}
        self.heard: dict[str, tuple[str, Any]] = {}  # from whom that is known, and since when

    # ---- messages ----

    def unit(self, data: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        association, messages = mms_wire.unwrap(data)
        if association is not None:
            mine = talk if association.asks == asks else talk.turned()
            if association.asks:
                if association.password:
                    self.artifact("logon", "with a password (ACSE)", *mine.pair, origin)
                self.asked(mine, "association", "Initiate", "setup", origin, about=Password(association.password) if association.password else None)
            else:
                self.answered(mine, "association", association.refusal)
        names: list[str] = []
        for raw in messages:
            said = mms_wire.read(raw)
            names.append(self._message(said, talk, asks, origin, association is not None) if said is not None else "Damaged message")
        return names or ([] if association is None else ["Association"])

    def _message(self, said: Message, talk: Talk, asks: bool, origin: Any, opens: bool) -> str:
        if said.kind == "report":
            self._report(said, talk if not asks else talk.turned(), origin)
            return said.service
        if said.kind == "request":
            self._request(said, talk if asks else talk.turned(), origin)
            return said.service or "Damaged message"
        mine = talk if not asks else talk.turned()
        if said.kind == "answer":
            self._answer(said, mine, origin)
            return f"{said.service or 'Unknown'} (answer)"
        if said.kind == "refusal":
            self._settled(mine, said.number, said.refusal, [])
            return "Refusal"
        name, _space, answer = said.kind.partition(" ")
        if not opens or name != "Initiate":
            if answer:
                self.answered(mine, name, "refused" if "refused" in answer else "")
            else:
                self.asked(talk if asks else talk.turned(), name, name, "setup", origin)
        return said.kind

    # ---- requests ----

    def _request(self, said: Message, talk: Talk, origin: Any) -> None:
        service, body = said.service, said.body
        if service == "Write":
            self._write(said, talk, origin)
            return
        about: Any = None
        name, kind = service, "read" if service in _READS else "setup" if service in _SETS_UP else "control" if service in _ACTS else "other"
        detail = ""
        if service == "Read":
            inner = next((value for tag, value in tlvs(body) if tag == 0xA1), b"")
            about = [one for tag, value in list(tlvs(inner))[:1] for one in mms_wire.variables(tag, value)]
            order = self.selects(about[0]) if len(about) == 1 else None
            if order is not None:
                self.asked(talk, said.number, "Select", "setup", origin, about=order)
                return
        elif service == "GetNameList":
            about = inside(body, 0xA0, 0x80)
        elif service in ("GetVariableAccessAttributes", "GetNamedVariableListAttributes"):
            about = [_subject(said)]
        elif service.startswith("File") or service == "ObtainFile":
            detail = _files(said)
        elif service in _ACTS:
            detail = str(_subject(said))
            if service in ("LoadDomainContent", "StoreDomainContent"):
                loaded = mms_wire.file_name(inside(body, 0xA4 if service == "LoadDomainContent" else 0xA1))
                detail = ": ".join(filter(None, (detail, loaded)))
        self.asked(talk, said.number, name, kind, origin, self.act.get(service), detail, about)

    def _write(self, said: Message, talk: Talk, origin: Any) -> None:
        parts = list(tlvs(said.body))
        names = mms_wire.variables(*parts[0]) if parts else []
        values = list(tlvs(parts[1][1])) if len(parts) > 1 else []
        done: list[tuple[str, str]] = []
        if len(names) == 1 and len(values) > 1:  # a list that has a name of its own
            name, kind, act, detail, order = "Write", "write", self.act["Write"], f"{names[0]}: {some([data_text(*one) for one in values], 4)}", None
            self.asked(talk, (said.number, 0), "", kind, origin, act, detail, order)
            done.append((name, kind))
        else:
            for index, (one, value) in enumerate(zip(names, values)):
                name, kind, act, detail, order = self.written(one, *value)
                self.asked(talk, (said.number, index), "", kind, origin, act, detail, order)
                if kind == "control" and number_of(value[0]) == 2:
                    self._sender(value[1], talk, origin)
                done.append((name, kind))
        name, kind = min(done, key=lambda row: ("control", "write", "other", "setup").index(row[1]), default=("Write", "write"))
        self.asked(talk, said.number, name, kind, origin)

    def selects(self, name: Name) -> Optional[Order]:
        """The point that is armed by reading this variable."""
        path = name.path
        if len(path) > 3 and path[1] == "CO" and path[-1] == "SBO" and path[-2] != "Mod":
            return Order("switch", "", _place(name, path[2:-1]), True)
        return None

    def written(self, name: Name, tag: int, value: bytes) -> tuple[str, str, Optional[Act], str, Optional[Order]]:
        """What writing a variable does: the request's name, its kind, the act
        with what it goes to, or the command that it is."""
        path, text = name.path, data_text(tag, value)
        if not path:
            return "Write", "write", self.act["Write"], f"{name}: {text}", None
        what, last = path[1], path[-1]
        if what == "CO":
            return self._controlled(name, path, tag, value)
        if what in _CONTROL_BLOCKS:
            first = next(tlvs(value), None) if number_of(tag) == 2 else (tag, value)  # the block as a whole begins with it
            turns = last in ("GoEna", "SvEna", "LogEna") or number_of(tag) == 2 and what not in ("RP", "BR", "LG")
            off = turns and first is not None and number_of(first[0]) == 3 and not first[1].strip(b"\0")
            act = self.act.get(what) if off else None
            return "Write control block", "control" if act else "setup", act, f"{name.domain}/{'.'.join((path[0], *path[2:3]))}", None
        act = self.act["substitution"] if what in ("SV", "BL") else self.act["settings"]
        return "Write", "write", act, f"{name}: {text}", None

    def _controlled(self, name: Name, path: list[str], tag: int, value: bytes) -> tuple[str, str, Optional[Act], str, Optional[Order]]:
        """A write to the control part of a data object: "Oper" carries the
        command out, "SBOw" arms it."""
        verb = next((part for part in path[3:] if part in ("Oper", "SBOw", "Cancel")), "")
        if not verb:
            return "Write", "write", self.act["settings"], f"{name}: {data_text(tag, value)}", None
        point = _place(name, path[2:path.index(verb)])
        if verb == "Cancel":
            return "Cancel control", "setup", None, "", None
        if path[-1] not in (verb, "ctlVal"):  # another part of the command alone
            return "Write", "setup", None, "", None
        parts = list(tlvs(value)) if path[-1] == verb and number_of(tag) == 2 else [(tag, value)]
        kind, content = parts[0] if parts else (tag, value)
        text = data_text(kind, content)
        test = next((bool(flag.strip(b"\0")) for part, flag in reversed(parts[1:]) if number_of(part) == 3), False)
        if path[path.index(verb) - 1] == "Mod":
            if verb == "SBOw":
                return "Select with value", "setup", None, "", None
            return ("Operate", "control", self.act["mode"], f"{point.station}/{point.number}: {_MODES.get(integer(content) or 0, text)}"
                    + (" (test)" if test else ""), None)
        about = "switch" if number_of(kind) in (3, 4) else "setpoint"
        order = Order(about, text + (" (test)" if test else ""), point, verb == "SBOw")
        return ("Select with value", "setup", None, "", order) if order.select else ("Operate", "control", None, "", order)

    def _sender(self, value: bytes, talk: Talk, origin: Any) -> None:
        """Who a client says gives the command."""
        for tag, part in list(tlvs(value))[1:4]:
            who = list(tlvs(part))
            if number_of(tag) == 2 and len(who) == 2 and number_of(who[0][0]) == 5:
                text = text_of(who[1][1]).strip("\0 ")
                said = _SENDERS.get(integer(who[0][1]) or 0, "not said")
                self.artifact("commands given as", said + (f', "{text}"' if text and text.isprintable() else ""), *talk.pair, origin)
                return

    # ---- answers ----

    def _answer(self, said: Message, talk: Talk, origin: Any) -> None:
        parts = list(tlvs(said.body))
        waiting = self.waits(talk, said.number)
        about = waiting.about if waiting is not None else None
        got = next((list(tlvs(value)) for tag, value in parts if tag == 0xA1), []) if said.service == "Read" else parts
        results = mms_wire.results(got) if said.service in ("Read", "Write") else []
        if isinstance(about, Order):  # it was armed by reading: what was read says whether
            if not results[:1]:
                results = [_UNCLEAR]
            elif not results[0] and number_of(got[0][0]) in (10, 16) and not got[0][1]:
                results = ["not selected"]
        self._settled(talk, said.number, "", results)
        if said.service == "Identify":
            facts = [text_of(value).strip("\0 ") for tag, value in parts if tag in (0x80, 0x81, 0x82)]
            self.learn(talk, "identity", " ".join(text for text in facts if text.isprintable()), origin)
        elif waiting is None:
            return
        elif said.service == "Read" and isinstance(about, list):
            for name, no in zip(about, results):
                if no in self.absent:
                    self.nowhere(talk, str(name), no, waiting.origin)
                elif not no:
                    self._known(talk, name.domain, origin)
            self.got(talk, list(zip(about, got)) if len(about) == len(got) else [], origin)
        elif said.service == "GetNameList":
            names = [text_of(text) for tag, value in parts if tag == 0xA0 for _tag, text in tlvs(value)]
            for name in names if about == b"\x09" else ():  # domains
                self._known(talk, name, origin)
        elif said.service in ("GetVariableAccessAttributes", "GetNamedVariableListAttributes"):
            self._known(talk, about[0].domain, origin)

    def _settled(self, talk: Talk, number: Any, refusal: str, results: list[str]) -> Any:
        """The answer to a request, with that to each of its variables."""
        index = 0
        while True:
            no = refusal or (results[index] if index < len(results) else "")
            part = self.waits(talk, (number, index))
            if part is None:
                break
            if no and isinstance(part.about, Order):
                no = self.causes.pop(talk, no)
            self.answered(talk, (number, index), no)
            index += 1
        return self.answered(talk, number, refusal or next(filter(None, results), ""))

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        if isinstance(request.about, Order):
            order = [talk.pair, request.about, request.origin, refusal]
            self.orders.append(order)
            if not request.about.select and refusal == "":
                self.running[talk, request.about.place] = order

    def _report(self, said: Message, talk: Talk, origin: Any) -> None:
        """What a device sends without being asked: also why it did not carry
        out a command, and how one ended that it had accepted."""
        parts = list(tlvs(said.body))
        if said.service != "InformationReport" or len(parts) < 2:
            return
        names, values = mms_wire.variables(*parts[0]), list(tlvs(parts[1][1]))
        if names == [_IEC61850_REPORT] and values and number_of(values[0][0]) == 10:  # opens with its name: "LD0/LLN0$rcb01"
            device, slash, _block = text_of(values[0][1]).partition("/")
            self._known(talk, device if slash else "", origin)
        cause = ""
        for name, (tag, value) in zip(names, values):
            if name.item == "LastApplError" and number_of(tag) == 2:
                last = list(tlvs(value))[-1:]
                code = integer(last[0][1]) if last else None
                cause = _CAUSES[code] if code is not None and 0 < code < len(_CAUSES) else "cause not given"
                self.causes[talk] = cause
            elif name.path[1:2] == ["CO"] and name.path[-1] == "Oper":
                order = self.running.pop((talk, _place(name, name.path[2:-1])), None)
                if order is not None and cause:
                    order[3] = cause
                    self.causes.pop(talk, None)

    def got(self, talk: Talk, values: list[tuple[Name, tuple[int, bytes]]], origin: Any) -> None:
        """What a device gave for the variables that were read."""

    # ---- the devices ----

    def _known(self, talk: Talk, domain: str, origin: Any) -> None:
        if domain:
            known = self.domains.setdefault(talk.server, {})
            if len(known) < 1_000:
                known[domain] = None
            self.heard.setdefault(talk.server, (talk.client, origin))

    def learn(self, talk: Talk, what: str, text: str, origin: Any) -> None:
        """Something that a device says about itself."""
        if text:
            self.facts.setdefault(talk.server, {})[what] = text
            self.heard.setdefault(talk.server, (talk.client, origin))

    # ---- the end ----

    def tell(self) -> None:
        super().tell()
        for pair, order, origin, refusal in self.orders:
            self.points.settle(pair, order.about, order.value, [order.place], origin, refusal, order.select)
        self.points.tell(self)
        for device, (client, origin) in self.heard.items():
            facts, domains = self.facts.get(device, {}), list(self.domains.get(device, ()))
            texts = [*facts.values(), f"domain{'s' if len(domains) > 1 else ''} {some(domains)}" if domains else ""]
            self.artifact("device", ", ".join(filter(None, texts)), device, client, origin)


def _place(name: Name, points: Iterable[str]) -> Place:
    return Place(name.domain, "", ".".join((name.path[0], *points)))


def _subject(said: Message) -> Name:
    """The object that a request names first."""
    if said.plain:
        return Name("", text_of(said.body))
    content = said.body
    for _depth in range(4):
        tag, value, _end = mms_wire.read_tlv(content, 0)
        if tag is None:
            break
        if not mms_wire.is_constructed(tag):
            return Name("", text_of(value))
        texts = [text_of(text) for what, text in tlvs(value) if what in (0x1A, 0x0C)]
        if len(texts) == 2 and number_of(tag) == 1:
            return Name(*texts)
        content = value
    return Name("", "")


def _files(said: Message) -> str:
    """The file that a request is about, and where it goes."""
    names = {tag: mms_wire.file_name(value) for tag, value in tlvs(said.body)}
    if said.service == "FileDelete":
        return mms_wire.file_name(said.body)
    if said.service == "FileRename":
        return f"{names.get(0xA0, '')} -> {names.get(0xA1, '')}"
    if said.service == "ObtainFile":
        return names.get(0xA2) or names.get(0xA1, "")
    return names.get(0xA0, "")


# ACSE (ISO 8650) AARQ password authentication, used by MMS, ICCP/TASE.2 and
# IEC 61850 clients: mechanism-name [11] = 2.2.3.1 ("password"), then
# calling-authentication-value [12] EXPLICIT holding charstring [0] IMPLICIT
# GraphicString -- the password itself, in the clear.
_ACSE_PASSWORD_RE = re.compile(rb"\x8b\x03\x52\x03\x01(\xac.*)", re.DOTALL)


def acse_password(payload: bytes) -> Optional[str]:
    """The password of an ACSE AARQ that authenticates with one, or None."""
    found = _ACSE_PASSWORD_RE.search(payload)
    if found is None:
        return None
    _tag, value, _end = mms_wire.read_tlv(found[1], 0)
    text = inside(value, 0x80).decode("latin-1")
    return text if text and text.isprintable() else None


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """``--creds`` tuples for one TCP payload."""
    password = acse_password(payload) if payload else None
    if password is None:
        return []
    return [("ACSE Password Authentication", None, password, "AARQ calling-authentication-value (mechanism 2.2.3.1, password)")]


@memoize_analysis
def analyze_mms(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="mms", path=path, protocol_name="MMS", tcp_ports={ISO_PORT}, reader=MmsReader("MMS"), show_status=show_status,
        connection_carries="MMS")
