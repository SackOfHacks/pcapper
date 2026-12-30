"""The messages of MMS (ISO 9506-2), taken out of the OSI layers around them.
The devices of IEC 61850 substations speak MMS, and so do control centres that
exchange data over ICCP (TASE.2)."""

from __future__ import annotations

import struct
from typing import Iterable, Iterator, NamedTuple, Optional

from .utils import format_ts, text_of

SERVICES = (  # by their number
    "Status", "GetNameList", "Identify", "Rename", "Read", "Write", "GetVariableAccessAttributes", "DefineNamedVariable",
    "DefineScatteredAccess", "GetScatteredAccessAttributes", "DeleteVariableAccess", "DefineNamedVariableList",
    "GetNamedVariableListAttributes", "DeleteNamedVariableList", "DefineNamedType", "GetNamedTypeAttributes", "DeleteNamedType",
    "Input", "Output", "TakeControl", "RelinquishControl", "DefineSemaphore", "DeleteSemaphore", "ReportSemaphoreStatus",
    "ReportPoolSemaphoreStatus", "ReportSemaphoreEntryStatus", "InitiateDownloadSequence", "DownloadSegment",
    "TerminateDownloadSequence", "InitiateUploadSequence", "UploadSegment", "TerminateUploadSequence", "RequestDomainDownload",
    "RequestDomainUpload", "LoadDomainContent", "StoreDomainContent", "DeleteDomain", "GetDomainAttributes",
    "CreateProgramInvocation", "DeleteProgramInvocation", "Start", "Stop", "Resume", "Reset", "Kill",
    "GetProgramInvocationAttributes", "ObtainFile", "DefineEventCondition", "DeleteEventCondition", "GetEventConditionAttributes",
    "ReportEventConditionStatus", "AlterEventConditionMonitoring", "TriggerEvent", "DefineEventAction", "DeleteEventAction",
    "GetEventActionAttributes", "ReportEventActionStatus", "DefineEventEnrollment", "DeleteEventEnrollment",
    "AlterEventEnrollment", "ReportEventEnrollmentStatus", "GetEventEnrollmentAttributes", "AcknowledgeEventNotification",
    "GetAlarmSummary", "GetAlarmEnrollmentSummary", "ReadJournal", "WriteJournal", "InitializeJournal", "ReportJournalStatus",
    "CreateJournal", "DeleteJournal", "GetCapabilityList", "FileOpen", "FileRead", "FileClose", "FileRename", "FileDelete",
    "FileDirectory",
)
REPORTS = ("InformationReport", "UnsolicitedStatus", "EventNotification")  # nobody asked for them

ACCESS_ERRORS = (  # why a variable could not be read or written
    "object invalidated", "hardware fault", "temporarily unavailable", "object access denied", "object undefined", "invalid address",
    "type unsupported", "type inconsistent", "object attribute inconsistent", "object access unsupported", "object non-existent",
    "object value invalid",
)
SERVICE_ERRORS = {  # why a service was refused: its class, then the reason
    0: ("VMD state", ("other", "VMD state conflict", "VMD operational problem", "domain transfer problem", "state machine id invalid")),
    1: ("application reference", ("other", "application unreachable", "connection lost", "application reference invalid", "context unsupported")),
    2: ("definition", ("other", "object undefined", "invalid address", "type unsupported", "type inconsistent", "object exists",
                       "object attribute inconsistent")),
    3: ("resource", ("other", "memory unavailable", "processor resource unavailable", "mass storage unavailable", "capability unavailable",
                     "capability unknown")),
    4: ("service", ("other", "primitives out of sequence", "object state conflict", "PDU size", "continuation invalid",
                    "object constraint conflict")),
    5: ("service preempt", ("other", "timeout", "deadlock", "cancel")),
    6: ("time resolution", ("other", "unsupportable time resolution")),
    7: ("access", ("other", "object access unsupported", "object non-existent", "object access denied", "object invalidated")),
    8: ("initiate", ("other", "version incompatible", "max segment insufficient", "max services outstanding calling insufficient",
                     "max services outstanding called insufficient", "service CBB insufficient", "parameter CBB insufficient",
                     "nesting level insufficient")),
    9: ("conclude", ("other", "further communication required")),
    10: ("cancel", ("other", "invoke id unknown", "cancel not possible")),
    11: ("file", ("other", "filename ambiguous", "file busy", "filename syntax error", "content type invalid", "position invalid",
                  "file access denied", "file non-existent", "duplicate filename", "insufficient space in filestore")),
}
_REJECTED = (  # why a request was rejected, by what was wrong with it: only requests matter here
    "other", "unrecognized service", "unrecognized modifier", "invalid invoke id", "invalid argument", "invalid modifier",
    "max services outstanding exceeded", "", "max recursion exceeded", "value out of range",
)
ASSOCIATION_REFUSALS = {  # what the user of the association says; the sender's own software says less
    1: "no reason given", 2: "application context name not supported", 3: "calling AP title not recognized",
    4: "calling AP invocation identifier not recognized", 5: "calling AE qualifier not recognized",
    6: "calling AE invocation identifier not recognized", 7: "called AP title not recognized",
    8: "called AP invocation identifier not recognized", 9: "called AE qualifier not recognized",
    10: "called AE invocation identifier not recognized", 11: "authentication mechanism name not recognized",
    12: "authentication mechanism name required", 13: "authentication failure", 14: "authentication required",
}


# ---- BER ------------------------------------------------------------------------


def read_tlv(data: bytes, at: int) -> tuple[Optional[int], bytes, int]:
    """The element at ``at``: its tag as written, its content, and where the
    next one starts; no tag when it is cut short or malformed."""
    start = at
    if at >= len(data):
        return None, b"", at
    at += 1
    if data[start] & 0x1F == 0x1F:  # the number follows, seven bits in a byte
        if data[at:at + 1] == b"\x80":
            return None, b"", at
        while at < len(data) and data[at] & 0x80:
            at += 1
        at += 1
        if at > len(data) or at - start > 6 or at - start == 2 and data[start + 1] < 31:
            return None, b"", at
    if at >= len(data):
        return None, b"", at
    size, tag, at = data[at], int.from_bytes(data[start:at], "big"), at + 1
    if size & 0x80:
        more = size & 0x7F
        if not more or at + more > len(data):
            return None, b"", at
        size, at = int.from_bytes(data[at:at + more], "big"), at + more
    if at + size > len(data):
        return None, b"", at
    return tag, data[at:at + size], at + size


def tlvs(data: bytes) -> Iterator[tuple[int, bytes]]:
    """The elements one after another, up to a malformed one."""
    at = 0
    while at < len(data):
        tag, value, at = read_tlv(data, at)
        if tag is None:
            return
        yield tag, value


def is_constructed(tag: int) -> bool:
    """Whether an element holds others, not a value."""
    while tag > 0xFF:
        tag >>= 8
    return bool(tag & 0x20)


def number_of(tag: int) -> int:
    """The number in a tag."""
    if tag < 0x100:
        return tag & 0x1F
    found, shift, digits = 0, 0, tag
    while digits > 0xFF:  # all but the first byte
        found |= (digits & 0x7F) << shift
        digits, shift = digits >> 8, shift + 7
    return found


def integer(value: bytes, signed: bool = True) -> Optional[int]:
    return int.from_bytes(value, "big", signed=signed) if 0 < len(value) <= 8 else None


def inside(data: bytes, *path: int) -> bytes:
    """The content of an element within elements, "" where one is missing."""
    for tag in path:
        data = next((value for found, value in tlvs(data) if found == tag), b"")
    return data


# ---- the layers around a message --------------------------------------------------


class Association(NamedTuple):
    """What ACSE (ISO 8650) says about a connection that is opened."""

    asks: bool
    refusal: str = ""  # "" when it was accepted
    password: str = ""  # shown to be let in


_CONNECT, _ACCEPT = 0x0D, 0x0E
_USER_DATA = (0xC1, 0xC2)
_PDUS = {0x85: "Cancel", 0x86: "Cancel (answer)", 0x8B: "Conclude", 0x8C: "Conclude (answer)", 0xA7: "Cancel (refused)", 0xA8: "Initiate",
         0xA9: "Initiate (answer)", 0xAA: "Initiate (refused)", 0xAD: "Conclude (refused)"}
_ENVELOPES = frozenset({0xA0, 0xA1, 0xA2, 0xA3, 0xA4, *_PDUS})


def _session_user_data(unit: bytes) -> bytes:
    """What a session message (ISO 8327) with parameters carries for its user."""
    def size(at: int) -> tuple[int, int]:
        return (int.from_bytes(unit[at + 1:at + 3], "big"), at + 3) if unit[at:at + 1] == b"\xff" else (unit[at] if at < len(unit) else 0, at + 1)

    length, at = size(1)
    end = min(at + length, len(unit))
    while at + 2 <= end:
        kind = unit[at]
        length, at = size(at + 1)
        if kind in _USER_DATA:  # a length of 0 stands for one that the sender did not fill in
            return unit[at:at + length] or unit[at:end]
        at += length
    return b""


def unwrap(unit: bytes) -> tuple[Optional[Association], list[bytes]]:
    """The MMS messages in what a COTP data unit carries, and the association
    that is asked for or answered around the first ones."""
    if unit[:1] and unit[0] in _ENVELOPES:  # some programs leave the layers in between out
        return None, [unit]
    at = 0
    while unit[at:at + 1] == b"\x01" and at + 2 <= len(unit):  # GIVE TOKENS, DATA TRANSFER
        at += 2 + unit[at + 1]
    if at:
        carried = [inside(item, 0xA0) for tag, item in tlvs(inside(unit[at:], 0x61)) if tag == 0x30]
        return None, [item for item in carried if item]
    presentation = _session_user_data(unit) if unit[:1] else b""
    carried = inside(presentation, 0x31, 0xA2, 0x61, 0x30, 0xA0) or inside(presentation, 0x61, 0x30, 0xA0)
    tag, body, _end = read_tlv(carried, 0)
    if tag not in (0x60, 0x61) or unit[0] not in (_CONNECT, _ACCEPT, 0x0C):
        return None, [carried] if tag in _ENVELOPES else []
    messages = [item for item in (inside(body, 0xBE, 0x28, 0xA0),) if item]
    if tag == 0x60:
        # A key or a certificate stands in another form than a text (0x80).
        return Association(True, password=inside(body, 0xAC, 0x80).decode("latin-1") if inside(body, 0x8B) else ""), messages
    refused = inside(body, 0xA2, 0x02).strip(b"\0") != b""
    why = integer(inside(body, 0xA3, 0xA1, 0x02)) if refused else None
    return Association(False, ASSOCIATION_REFUSALS.get(why or 1, "no reason given") if refused else ""), messages


# ---- messages -----------------------------------------------------------------------


class Message(NamedTuple):
    """``kind`` is "request", "answer", "refusal", "report", or the name of a
    message that is part of the conversation itself. ``number`` belongs to a
    request and its answer; ``body`` holds what the service has to say."""

    kind: str
    number: Optional[int] = None
    service: str = ""
    body: bytes = b""
    refusal: str = ""
    plain: bool = False  # the body is a value itself, not elements that hold some


def read(message: bytes) -> Optional[Message]:
    tag, value, _end = read_tlv(message, 0)
    if tag not in _ENVELOPES:
        return None
    if tag in _PDUS:
        return Message(_PDUS[tag])
    parts = list(tlvs(value))
    if tag == 0xA3:
        if not parts:
            return None
        kind = number_of(parts[0][0])
        return Message("report", None, REPORTS[kind] if kind < len(REPORTS) else f"Report {kind}", parts[0][1])
    if tag in (0xA0, 0xA1):
        if not parts or parts[0][0] != 0x02:
            return None
        kind = "request" if tag == 0xA0 else "answer"
        for what, body in parts[1:]:
            if what & 0x80 if what < 0x100 else True:  # behind modifiers, if there are any
                service = number_of(what)
                name = SERVICES[service] if service < len(SERVICES) else f"Service {service}"
                return Message(kind, integer(parts[0][1]), name, body, plain=not is_constructed(what))
        return Message(kind, integer(parts[0][1]))
    fields = dict(parts)
    if tag == 0xA2:
        return Message("refusal", integer(fields.get(0x80, b"")), refusal=_error_text(fields.get(0xA2, b"")))
    why = next(((number_of(what), integer(body)) for what, body in parts if what != 0x80), (0, None))
    reason = _REJECTED[why[1]] if why[0] == 1 and why[1] is not None and 0 <= why[1] < len(_REJECTED) else ""
    return Message("refusal", integer(fields.get(0x80, b"")), refusal=reason or "rejected")


def _error_text(error: bytes) -> str:
    for tag, value in tlvs(inside(error, 0xA0)):
        name, reasons = SERVICE_ERRORS.get(number_of(tag), ("other", ()))
        code = integer(value) or 0
        reason = reasons[code] if 0 < code < len(reasons) else f"code {code}" if code else ""
        return reason if reason and not reason.startswith("code") else " ".join(filter(None, (f"{name} error", reason)))
    return "error"


# ---- variables and their values ------------------------------------------------------


class Name(NamedTuple):
    """Of an object: the domain it belongs to, "" for one of the device or
    of the connection."""

    domain: str
    item: str

    @property
    def path(self) -> list[str]:
        """The parts of a name after IEC 61850-8-1, "XCBR1$CO$Pos$Oper", or
        none."""
        parts = self.item.split("$")
        return parts if len(parts) > 1 and len(parts[1]) == 2 and parts[1].isupper() else []

    def __str__(self) -> str:
        path = self.path
        item = ".".join([path[0], *path[2:]]) if path else self.item
        return f"{self.domain}/{item}" if self.domain else item


def object_name(tag: int, value: bytes) -> Name:
    if number_of(tag) == 1:
        texts = [text_of(text) for what, text in tlvs(value) if what in (0x1A, 0x0C, 0x16, 0x19)]
        return Name(*texts[:2]) if len(texts) > 1 else Name("", "".join(texts))
    return Name("", text_of(value))


def variables(tag: int, value: bytes) -> list[Name]:
    """The variables that a specification names; a list of them that has a
    name of its own is one."""
    if number_of(tag) == 1:
        return [object_name(*one) for one in tlvs(value)][:1]
    names = []
    for _tag, one in tlvs(value):
        kind, spec, _end = read_tlv(one, 0)
        named = next(tlvs(spec), None) if kind == 0xA0 else None
        names.append(object_name(*named) if named else Name("", "an address" if kind == 0xA1 else "a variable"))
    return names


def data_text(tag: int, value: bytes, depth: int = 0) -> str:
    """A value in words."""
    kind = number_of(tag)
    if kind in (1, 2):
        texts = [data_text(*one, depth + 1) for one in list(tlvs(value))[:5]] if depth < 4 else ["…"]
        shown = " ".join(texts[:4]) + (" …" if len(texts) > 4 else "")
        return shown if len(texts) == 1 else f"({shown})"
    if kind == 3:
        return "on" if value.strip(b"\0") else "off"
    if kind == 4 and value and value[0] < 8:
        bits = "".join(f"{byte:08b}" for byte in value[1:5])
        return f"bits {bits[:len(bits) - value[0]] if len(value) <= 5 else bits + ' …'}"
    if kind in (5, 6) and 0 < len(value) <= 9:
        return str(int.from_bytes(value, "big", signed=kind == 5))
    if kind == 7 and (number := real(value)) is not None:
        return f"{number:g}"
    if kind in (10, 16):
        text = text_of(value)
        return f'"{text[:40]}"' if len(text) <= 40 else f'"{text[:40]}…"'
    if kind == 17 and len(value) == 8:
        return format_ts(int.from_bytes(value[:4], "big"))
    return "0x" + value[:8].hex().upper() + (" …" if len(value) > 8 else "") if value else "nothing"


def real(value: bytes) -> Optional[float]:
    """A floating-point value: how wide its exponent is, then an IEEE number."""
    if len(value) == 5 and value[0] == 8:
        return struct.unpack(">f", value[1:])[0]
    if len(value) == 9 and value[0] == 11:
        return struct.unpack(">d", value[1:])[0]
    return None


def file_name(value: bytes) -> str:
    """A name made of parts; most devices write the whole path into one."""
    return "/".join(text for text in (text_of(part) for tag, part in tlvs(value) if tag in (0x19, 0x1A, 0x16, 0x0C)) if text)


def access_error(value: bytes) -> str:
    code = integer(value)
    return ACCESS_ERRORS[code] if code is not None and 0 <= code < len(ACCESS_ERRORS) else f"error {code}"


def results(parts: Iterable[tuple[int, bytes]]) -> list[str]:
    """What became of each variable of a request: "" for a success."""
    return [access_error(value) if tag == 0x80 else "" for tag, value in parts]
