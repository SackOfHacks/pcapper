"""OPC Classic the way DCOM carries it: the interfaces of Data Access, Alarms &
Events and Historical Data Access with their methods (the OPC Foundation's
IDL files), and what stands in the calls that name, read and write items (NDR,
C706 chapter 14; MS-DCOM 2.2; MS-OAUT 2.2.29 for the values)."""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta
from typing import NamedTuple, Optional, TypeVar

from .ndr import Ndr
from .rpc_wire import RpcCall, interface_id

_T = TypeVar("_T")


class Interface(NamedTuple):
    name: str
    methods: tuple[str, ...]  # from operation 3 on: the first three are those of every COM object
    of_client: bool = False  # the server calls it at its client

    def method(self, number: int) -> str:
        return self.methods[number - 3] if 3 <= number < len(self.methods) + 3 else f"operation {number}"


_GROUP = "GetState SetState SetName CloneGroup"
_ASYNC = "Read Write Refresh2 Cancel2 SetEnable GetEnable"
_SERVERS = "EnumClassesOfCategories GetClassDetails CLSIDFromProgID"
_LISTS = "Next Skip Reset Clone"
_UPDATE = "QueryCapabilities Insert Replace InsertReplace DeleteRaw DeleteAtTime"
_EVENTS = (
    "GetStatus CreateEventSubscription QueryAvailableFilters QueryEventCategories QueryConditionNames QuerySubConditionNames QuerySourceConditions "
    "QueryEventAttributes TranslateToItemIDs GetConditionState EnableConditionByArea EnableConditionBySource DisableConditionByArea "
    "DisableConditionBySource AckCondition CreateAreaBrowser")
_FILTERS = "SetFilter GetFilter SelectReturnedAttributes GetReturnedAttributes Refresh CancelRefresh GetState SetState"
_ALIVE = " SetKeepAlive GetKeepAlive"
_TABLE = {
    "39c13a%s-011e-11d0-9675-0020afd8adb3": {
        "4d": ("IOPCServer", "AddGroup GetErrorString GetGroupByName GetStatus RemoveGroup CreateGroupEnumerator"),
        "4e": ("IOPCServerPublicGroups", "GetPublicGroupByName RemovePublicGroup"),
        "4f": ("IOPCBrowseServerAddressSpace", "QueryOrganization ChangeBrowsePosition BrowseOPCItemIDs GetItemID BrowseAccessPaths"),
        "50": ("IOPCGroupStateMgt", _GROUP), "51": ("IOPCPublicGroupStateMgt", "GetState MoveToPublic"), "52": ("IOPCSyncIO", "Read Write"),
        "53": ("IOPCAsyncIO", "Read Write Refresh Cancel"),
        "54": ("IOPCItemMgt", "AddItems ValidateItems RemoveItems SetActiveState SetClientHandles SetDatatypes CreateEnumerator"),
        "55": ("IEnumOPCItemAttributes", _LISTS), "70": ("IOPCDataCallback", "OnDataChange OnReadComplete OnWriteComplete OnCancelComplete"),
        "71": ("IOPCAsyncIO2", _ASYNC), "72": ("IOPCItemProperties", "QueryAvailableProperties GetItemProperties LookupItemIDs"),
    },
    "%s": {
        "39227004-a18f-4b57-8b0a-5235670f4468": ("IOPCBrowse", "GetProperties Browse"),
        "85c0b427-2893-4cbc-bd78-e5fc5146f08f": ("IOPCItemIO", "Read WriteVQT"),
        "730f5f0f-55b1-4c81-9e18-ff8a0904e1fa": ("IOPCSyncIO2", "Read Write ReadMaxAge WriteVQT"),
        "0967b97b-36ef-423e-b6f8-6bff1e40d39d": ("IOPCAsyncIO3", _ASYNC + " ReadMaxAge WriteVQT RefreshMaxAge"),
        "5946da93-8b39-4ec8-ab3d-aa73df5bc86f": ("IOPCItemDeadbandMgt", "SetItemDeadband GetItemDeadband ClearItemDeadband"),
        "3e22d313-f08b-41a5-86c8-95e95cb49ffc": (
            "IOPCItemSamplingMgt", "SetItemSamplingRate GetItemSamplingRate ClearItemSamplingRate SetItemBufferEnable GetItemBufferEnable"),
        "8e368666-d72e-4f78-87ed-647611c61c9f": ("IOPCGroupStateMgt2", _GROUP + _ALIVE),
        "f31dfde1-07b6-11d2-b2d8-0060083ba1fb": ("IOPCShutdown", "ShutdownRequest"),
        "f31dfde2-07b6-11d2-b2d8-0060083ba1fb": ("IOPCCommon", "SetLocaleID GetLocaleID QueryAvailableLocaleIDs GetErrorString SetClientName"),
        "13486d50-4821-11d2-a494-3cb306c10000": ("IOPCServerList", _SERVERS),
        "9dd0b56c-ad9e-43ee-8305-487f3188bf7a": ("IOPCServerList2", _SERVERS), "55c382c8-21c7-4e88-96c1-becfb1e3f483": ("IOPCEnumGUID", _LISTS),
        "71bbe88e-9564-4bcd-bcfc-71c558d94f2d": ("IOPCEventServer2", _EVENTS + (
            " EnableConditionByArea2 EnableConditionBySource2 DisableConditionByArea2 DisableConditionBySource2 GetEnableStateByArea "
            "GetEnableStateBySource")),
        "94c955dc-3684-4ccb-afab-f898ce19aac3": ("IOPCEventSubscriptionMgt2", _FILTERS + _ALIVE),
    },
    "651688%s-5783-11d1-84a0-00608cb8a7e9": {
        "51": ("IOPCEventServer", _EVENTS), "55": ("IOPCEventSubscriptionMgt", _FILTERS), "5f": ("IOPCEventSink", "OnEvent"),
        "57": ("IOPCEventAreaBrowser", "ChangeBrowsePosition BrowseOPCAreas GetQualifiedAreaName GetQualifiedSourceName"),
    },
    "1f1217b%s-dee0-11d2-a5e5-000086339399": {
        "0": ("IOPCHDA_Server", "GetItemAttributes GetAggregates GetHistorianStatus GetItemHandles ReleaseItemHandles ValidateItemIDs CreateBrowse"),
        "1": ("IOPCHDA_Browser", "GetEnum ChangeBrowsePosition GetItemID GetBranchPosition"),
        "2": ("IOPCHDA_SyncRead", "ReadRaw ReadProcessed ReadAtTime ReadModified ReadAttribute"), "3": ("IOPCHDA_SyncUpdate", _UPDATE),
        "4": ("IOPCHDA_SyncAnnotations", "QueryCapabilities Read Insert"),
        "5": ("IOPCHDA_AsyncRead", "ReadRaw AdviseRaw ReadProcessed AdviseProcessed ReadAtTime ReadModified ReadAttribute Cancel"),
        "6": ("IOPCHDA_AsyncUpdate", _UPDATE + " Cancel"), "7": ("IOPCHDA_AsyncAnnotations", "QueryCapabilities Read Insert Cancel"),
        "8": ("IOPCHDA_Playback", "ReadRawWithUpdate ReadProcessedWithUpdate Cancel"),
        "9": ("IOPCHDA_DataCallback",
              "OnDataChange OnReadComplete OnReadModifiedComplete OnReadAttributeComplete OnReadAnnotations OnInsertAnnotations "
                                      "OnPlayback OnUpdateComplete OnCancelComplete"),
    },
}
INTERFACES = {form % part: Interface(name, tuple(methods.split()), name.endswith(("Callback", "Sink", "Shutdown")))
              for form, rows in _TABLE.items() for part, (name, methods) in rows.items()}
# Not OPC's own, but used by it: a list of names, one after another, and the
# way from one interface of an object to the next (MS-DCOM 3.1.1.5.6).
NAMES = "00000101-0000-0000-c000-000000000046"
REFERENCES = frozenset({"00000131-0000-0000-c000-000000000046", "00000143-0000-0000-c000-000000000046"})

_REFUSED = {  # opcerror.h; MS-ERREF 2.1.1
    0xC0040001: "invalid handle", 0xC0040004: "cannot be converted to that type", 0xC0040005: "not allowed for a public group",
    0xC0040006: "access rights", 0xC0040007: "unknown item", 0xC0040008: "invalid item name", 0xC0040009: "invalid filter",
    0xC004000A: "unknown access path", 0xC004000B: "out of range", 0xC004000C: "duplicate name", 0xC0040010: "invalid configuration",
    0xC0040011: "not found", 0xC0040203: "unknown property", 0x80004001: "not implemented", 0x80004002: "no such interface", 0x80004005: "failed",
    0x8000FFFF: "failed unexpectedly", 0x80020005: "wrong type", 0x80040154: "class not registered", 0x80070005: "access denied",
    0x8007000E: "out of memory", 0x80070057: "bad parameters",
}
_ACCESS = {1: "read", 2: "write", 3: "read, write"}
_STATES = ("running", "failed", "no configuration", "suspended", "test", "communication fault")
_KINDS = {
    0: "empty", 1: "null", 2: "I2", 3: "I4", 4: "R4", 5: "R8", 6: "currency", 7: "date", 8: "text", 10: "error", 11: "BOOL", 12: "any", 14: "decimal",
    16: "I1", 17: "UI1", 18: "UI2", 19: "UI4", 20: "I8", 21: "UI8", 22: "INT", 23: "UINT",
}
_FORMS = {2: "h", 3: "i", 4: "f", 5: "d", 6: "q", 7: "d", 10: "I", 11: "h", 16: "b", 17: "B", 18: "H", 19: "I", 20: "q", 21: "Q", 22: "i", 23: "I"}
_SHOWN = 60  # characters of a text


def refusal(code: int) -> str:
    """The words for a result, "" for one that is no error."""
    return _REFUSED.get(code, f"error 0x{code:08X}") if code >= 0x80000000 else ""


def kind_name(kind: int) -> str:
    name = _KINDS.get(kind & 0x0FFF, f"type {kind & 0x0FFF}")
    return f"array of {name}" if kind & 0x2000 else name


class Value(NamedTuple):
    text: str
    number: Optional[float] = None


class Item(NamedTuple):
    """An item that a client adds to a group."""

    name: str
    handle: int  # what the client calls it


class Added(NamedTuple):
    """What the server says to it."""

    handle: int  # what the server calls it
    kind: str
    access: str
    refusal: str


class News(NamedTuple):
    """What a server tells its client: values, or what became of a write."""

    transaction: int
    group: int  # what the client calls it
    items: list[tuple[int, Optional[Value], str]]  # its handle, the value, why there is none


def as_far(parts: Iterable[_T]) -> list[_T]:
    """All that can be read: a call may be longer than what is kept of it."""
    found: list[_T] = []
    try:
        for part in parts:
            found.append(part)
    except IndexError:
        pass
    return found


def parameters(call: RpcCall, answer: bool = False) -> Ndr:
    """What a call hands over, behind the header that DCOM puts before it
    (MS-DCOM 2.2.13.3 and 2.2.13.4). Nothing where 64-bit NDR was agreed on,
    whose values nobody has shown here yet."""
    ndr = Ndr(b"" if call.ndr64 else call.response if answer else call.request, big_endian=call.big_endian)
    ndr.raw(4 if answer else 28)
    if ndr.size():  # an extension
        ndr.raw(8)
        if ndr.size():
            for there in [ndr.size() for _ in range(ndr.size())]:
                if there:
                    length = ndr.size()
                    ndr.raw(20 + length)
    return ndr


def result(call: RpcCall) -> str:
    """Why the method itself refused, "" where it did not."""
    code = call.response[-4:]
    whole = len(call.response) == call.response_size >= 4
    return refusal(int.from_bytes(code, "big" if call.big_endian else "little")) if whole else ""


def _numbers(ndr: Ndr, size: int = 4) -> list[int]:
    return [ndr.number(size) for _ in range(ndr.size())]


def _results(ndr: Ndr) -> list[str]:
    """What the server says to each of several items, behind a pointer."""
    return as_far(refusal(ndr.number()) for _ in range(ndr.size())) if ndr.size() else []


def _texts(ndr: Ndr) -> list[str]:
    return [ndr.text() if there else "" for there in _numbers(ndr)]


def _values(ndr: Ndr) -> Iterator[Value]:
    yield from (_value(ndr) if there else Value("empty") for there in _numbers(ndr))


def _value(ndr: Ndr) -> Value:
    """A VARIANT. How long it says it is, in units of eight bytes, matters
    only where its content is not read: what follows does so without a gap."""
    ndr.align(8)
    start, size = ndr.at, ndr.number()
    ndr.raw(4)
    kind = ndr.number(2)
    ndr.raw(6)
    if ndr.number() not in (kind, kind & 0x6000) or size < 3:
        raise IndexError("no value")
    found = _content(ndr, kind)
    if found is None:
        ndr.at = start + 8 * size
        return Value(f"a value of type {kind_name(kind)}")
    return found


def _content(ndr: Ndr, kind: int) -> Optional[Value]:
    base = kind & 0x0FFF
    if kind in (0, 1):
        return Value(_KINDS[base])
    if kind & 0x6000 or base not in _FORMS and base != 8:
        return None
    if base == 8:
        text = ""
        if ndr.size():
            count, length, _count = ndr.size(), ndr.number(), ndr.number()
            text = ndr.raw(min(2 * count, length if length < 0xFFFFFFFF else 0)).decode("utf-16le", errors="replace")
        return Value(shown(text))
    form = _FORMS[base]
    size = struct.calcsize("<" + form)
    ndr.align(size)
    number = struct.unpack((">" if ndr.order == "big" else "<") + form, ndr.raw(size))[0]
    if base == 7:
        return Value(_date(number))
    if base == 10:
        return Value(refusal(number) or f"0x{number:08X}")
    if base == 11:
        return Value("true" if number else "false", float(bool(number)))
    if base == 6:
        number /= 10_000
    return Value(f"{number:.6g}" if base == 4 else f"{number:.10g}" if base in (5, 6) else str(number), float(number))


def _date(days: float) -> str:
    try:
        return f"{datetime(1899, 12, 30) + timedelta(days=days):%Y-%m-%dT%H:%M:%S}"
    except (OverflowError, ValueError):
        return f"day {days:g}"


def shown(text: str) -> str:
    return f'"{text[:_SHOWN]}…"' if len(text) > _SHOWN else f'"{text}"'


# ---- Data Access ----


def group(call: RpcCall) -> tuple[str, int]:
    """AddGroup: its name, and what the client calls it."""
    ndr = parameters(call)
    name = ndr.text()
    ndr.number(), ndr.number()
    return name, ndr.number()


def regrouped(call: RpcCall) -> Optional[int]:
    """SetState: what the client calls its group from now on."""
    ndr = parameters(call)
    return [ndr.number() if ndr.size() else None for _ in range(6)][-1]


def text(call: RpcCall) -> str:
    """The text that a method takes first (a name, a reason)."""
    return parameters(call).text()


def items(call: RpcCall) -> list[Item]:
    """AddItems."""
    ndr = parameters(call)
    ndr.number()
    heads = [(ndr.size(), ndr.size(), ndr.number(), ndr.number(), ndr.number(), ndr.size(), ndr.number(2), ndr.number(2)) for _ in range(ndr.size())]

    def named() -> Iterator[Item]:
        for path, name, _active, handle, _length, blob, _kind, _reserved in heads:
            if path:
                ndr.text()
            shown_as = ndr.text() if name else ""
            if blob:
                ndr.raw(ndr.size())
            yield Item(shown_as, handle)

    return as_far(named())


def added(call: RpcCall) -> list[Added]:
    ndr = parameters(call, True)
    if not ndr.size():
        return []
    rows = [(ndr.number(), ndr.number(2), ndr.number(2), ndr.number(), ndr.number(), ndr.size()) for _ in range(ndr.size())]
    for row in rows:
        if row[5]:
            ndr.raw(ndr.size())
    said = _results(ndr)
    return [Added(handle, kind_name(kind), _ACCESS.get(rights & 3, ""), said[index] if index < len(said) else "")
            for index, (handle, kind, _reserved, rights, _length, _blob) in enumerate(rows)]


def renamed(call: RpcCall) -> list[tuple[int, int]]:
    """SetClientHandles: the server's handle, and the client's new one."""
    ndr = parameters(call)
    ndr.number()
    return list(zip(_numbers(ndr), _numbers(ndr)))


def asked_for(call: RpcCall, interface: str, method: str) -> list[int | str]:
    """The items that a Read is about: their handles, or names."""
    ndr = parameters(call)
    if method == "Read" and interface in ("IOPCSyncIO", "IOPCSyncIO2"):
        ndr.number(2)  # from the cache or the device
    ndr.number()
    return list(_texts(ndr) if interface == "IOPCItemIO" else _numbers(ndr))


def written(call: RpcCall, interface: str, method: str) -> tuple[list[int | str], list[Value], int]:
    """The items of a Write (their handles, or names) with the values, and the
    number by which the server tells later what became of it."""
    ndr = parameters(call)
    if interface == "IOPCAsyncIO":
        ndr.number()
    ndr.number()
    places: list[int | str] = list(_texts(ndr) if interface == "IOPCItemIO" else _numbers(ndr))
    if method == "WriteVQT":  # with quality and time
        there = [(ndr.size(), ndr.raw(24))[0] for _ in range(ndr.size())]
        values = as_far(_value(ndr) if pointer else Value("empty") for pointer in there)
    else:
        values = as_far(_values(ndr))
    if len(values) < len(places) or interface not in ("IOPCAsyncIO2", "IOPCAsyncIO3"):
        return places, values, 0
    return places, values, (as_far(ndr.number() for _ in range(1)) or [0])[0]


def results(call: RpcCall, interface: str, method: str) -> list[str]:
    """What the server says to each item of a Write, a Read or an update."""
    ndr = parameters(call, True)
    if method == "DeleteRaw":
        _skip_times(ndr)
    if "Async" in interface:
        ndr.number()  # its own number of the request
    return _results(ndr)


def got(call: RpcCall, interface: str, method: str) -> list[tuple[Optional[Value], str]]:
    """The values that a Read brought."""
    ndr = parameters(call, True)
    if not ndr.size():
        return []
    if interface == "IOPCItemIO" or method == "ReadMaxAge":
        values = as_far(_values(ndr))
        for size in (2, 8):  # qualities, times
            if ndr.size():
                ndr.raw(size * ndr.size())
        said = _results(ndr)
    else:
        there = [(ndr.number(), ndr.raw(12), ndr.size())[2] for _ in range(ndr.size())]
        values = as_far(_value(ndr) if pointer else Value("empty") for pointer in there)
        said = _results(ndr) if len(values) == len(there) else []
    return [(value, said[index] if index < len(said) else "") for index, value in enumerate(values)]


def news(call: RpcCall) -> News:
    """OnDataChange and OnReadComplete."""
    ndr = parameters(call)
    transaction, in_group, _quality, _error, _count = (ndr.number() for _ in range(5))
    handles = _numbers(ndr)
    values: list[Optional[Value]] = list(as_far(_values(ndr)))
    said: list[str] = []
    if len(values) == len(handles):
        try:
            ndr.raw(2 * ndr.size())  # qualities
            ndr.raw(8 * ndr.size())  # times
            said = as_far(refusal(ndr.number()) for _ in range(ndr.size()))
        except IndexError:
            pass
    return News(transaction, in_group, [(handle, value, said[index] if index < len(said) else "") for index,
                                        (handle, value) in enumerate(zip(handles, values))])


def completed(call: RpcCall) -> News:
    """OnWriteComplete."""
    ndr = parameters(call)
    transaction, in_group, error, _count = (ndr.number() for _ in range(4))
    handles, said = _numbers(ndr), as_far(refusal(ndr.number()) for _ in range(ndr.size()))
    return News(transaction, in_group, [(handle, None, (said[index] if index < len(said) else "") or refusal(error)) for index,
                                        handle in enumerate(handles)])


def status(call: RpcCall) -> str:
    """ "KEPServerEX V5 5.21.112, running"."""
    ndr = parameters(call, True)
    if not ndr.size():
        return ""
    ndr.raw(24)
    state = ndr.number(2)
    ndr.number(), ndr.number()
    version = ".".join(str(ndr.number(2)) for _ in range(3))
    ndr.number(2)
    vendor = ndr.optional().strip()
    return ", ".join(filter(None, (f"{vendor} {version}".strip(), _STATES[state - 1] if 1 <= state <= len(_STATES) else "")))


def offered(call: RpcCall) -> str:
    """GetClassDetails: "Matrikon.OPC.Simulation.1 (MatrikonOPC Server for Simulation)"."""
    ndr = parameters(call, True)
    name = ndr.optional()
    kind = ndr.optional()
    return f"{name} ({kind})" if name and kind and kind != name else name or kind


def listed(call: RpcCall, interface: str, method: str) -> int:
    """How many names a browsing call brought."""
    if interface == "IOPCBrowse" and method == "Browse":
        ndr = parameters(call, True)
        ndr.optional()
        ndr.number()
        return ndr.number()
    return int.from_bytes(call.response[-8:-4], "little") if method == "Next" and len(call.response) >= 16 else 0


# ---- Alarms & Events, Historical Data Access ----


def places(call: RpcCall) -> list[str]:
    """The areas or sources whose alarms are switched off or on."""
    ndr = parameters(call)
    ndr.number()
    return _texts(ndr)


def acknowledged(call: RpcCall) -> str:
    """ "Tank1.Level/HiHi by "operator""."""
    ndr = parameters(call)
    ndr.number()
    who = ndr.text()
    ndr.text()
    sources, conditions = _texts(ndr), _texts(ndr)
    rows = [f"{source}/{condition}" for source, condition in zip(sources, conditions)]
    return ", ".join(rows[:3]) + (f" +{len(rows) - 3}" if len(rows) > 3 else "") + (f" by {shown(who)}" if who else "")


def history_handles(call: RpcCall) -> list[int]:
    """GetItemHandles: what the server calls the items (:func:`places`)."""
    ndr = parameters(call, True)
    return _numbers(ndr) if ndr.size() else []


def updated(call: RpcCall, interface: str, method: str) -> list[int]:
    """The items whose stored values a call changes."""
    ndr = parameters(call)
    if "Async" in interface:
        ndr.number()
    if method == "DeleteRaw":
        _skip_times(ndr)
    ndr.number()
    return _numbers(ndr)


def _skip_times(ndr: Ndr) -> None:
    """From when to when: two times, each in words or as a number."""
    for _ in range(2):
        ndr.number()
        there = ndr.size()
        ndr.raw(8)
        if there:
            ndr.text()


class Event(NamedTuple):
    source: str
    text: str
    condition: str
    severity: int  # 1 to 1,000


def events(call: RpcCall) -> list[Event]:
    """OnEvent: what a server reports to those who subscribed to its events."""
    ndr = parameters(call)
    for _ in range(4):
        ndr.number()
    heads = []
    for _ in range(ndr.size()):
        ndr.number()
        source = ndr.size()
        ndr.raw(8)
        text_there = ndr.size()
        ndr.raw(8)
        severity, condition, part = ndr.number(), ndr.size(), ndr.size()
        ndr.raw(24)
        heads.append((source, text_there, condition, part, ndr.size(), ndr.size(), severity))

    def read() -> Iterator[Event]:
        for source, text_there, condition, part, attributes, actor, severity in heads:
            words = [ndr.text() if there else "" for there in (source, text_there, condition, part)]
            if attributes:
                list(_values(ndr))
            if actor:
                ndr.text()
            yield Event(words[0], words[1], "/".join(dict.fromkeys(filter(None, words[2:]))), severity)

    return as_far(read())


# ---- objects ----


def objects(call: RpcCall) -> list[tuple[str, int]]:
    """The interfaces that an answer hands out, each with the number of the
    object that it belongs to (MS-DCOM 2.2.18)."""
    data, found, at = call.response, [], 0
    while (at := data.find(b"MEOW", at)) >= 0:
        if data[at + 4 : at + 8] == b"\1\0\0\0" and len(data) >= at + 64:
            found.append((interface_id(data[at + 48 : at + 64]), int.from_bytes(data[at + 40 : at + 48], "little")))
        at += 4
    return found


def references(call: RpcCall) -> list[tuple[str, int]]:
    """RemQueryInterface: the same for further interfaces of an object."""
    ndr = parameters(call, True)
    found = []
    for _ in range(ndr.size() if ndr.size() else 0):
        ndr.align(8)
        row = ndr.raw(48)
        if not int.from_bytes(row[:4], ndr.order):  # type: ignore[arg-type]
            found.append((interface_id(row[32:48], ndr.order == "big"), int.from_bytes(row[24:32], ndr.order)))  # type: ignore[arg-type]
    return found

