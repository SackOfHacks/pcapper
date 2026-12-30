"""DCE/RPC, by which Windows hosts are run from afar: who called what on whom, and
what the calls did -- a service created and started (PsExec), a task scheduled,
the directory replicated (DCSync), accounts listed, a password set, a server
told to log on somewhere else (PrinterBug, PetitPotam).

A sealed call shows nothing but the number of its operation: it is counted, and
judged by that number alone. The calls of WMI are handed on to ``--wmi``."""

from __future__ import annotations

import html
import re
import struct
import uuid
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, NamedTuple, Optional

from .lite import UNSUPPORTED, LitePacket
from .ndr import Ndr, sids_in, texts_in, variants_in
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .rpc_names import WMI_INTERFACES, interface, operation
from .rpc_wire import ANSWERED, NO_ANSWER, SMB_PORTS, Event, RpcBind, RpcCall, RpcReader, interface_id
from .utils import (
    LATERAL_HOSTS,
    env_int,
    format_bytes_as_mb,
    format_duration,
    ip_object,
    is_outside,
    memoize_analysis,
    plural,
    some,
    tcp_ack_of,
    time_of,
    transport_of,
)

MAX_ACTS = env_int("PCAPPER_MAX_RPC_ACTS", 5000, minimum=1)
MAX_WMI_CALLS = env_int("PCAPPER_MAX_WMI_CALLS", 5000, minimum=1)
_MAX_TALKS = 20_000
_WMI_BYTES = 4096  # of the parameters of a WMI call, each way ...
# ... but all there is of those that write, run something or bring the rows of an answer, as long as there is room.
_WMI_WHOLE = frozenset({"PutClass", "PutClassAsync", "PutInstance", "PutInstanceAsync", "ExecMethod", "ExecMethodAsync", "Next", "Indicate",
                        "GetResultObject"})
_WMI_ROOM = 64 << 20  # bytes
_LONGEST = 1 << 17  # bytes of one call; the parameters of some methods bring a class of 65 KB with them
_WMI_CLASS = uuid.UUID("8bc3f05e-d86b-11d0-a075-00c04fb68820").bytes_le  # by which DCOM starts WMI
IWBEMSERVICES_UUID = "9556dc99-828c-11cf-a37e-00aa003240c7"
_COMMAND = 70  # characters of a command that are shown

DRSUAPI_UUID = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"
LSARPC_UUID = "12345778-1234-abcd-ef00-0123456789ab"
UNBOUND = "bind not captured"
OBJECT = "DCOM object"

_NTSTATUS = frozenset({"SAMR", "LSARPC", "NETLOGON", "EVENTLOG"})
_HRESULT = frozenset({"ITaskSchedulerService", OBJECT, "ISystemActivator", "IDispatch", "IRemUnknown", "IRemUnknown2", "IObjectExporter",
                      "NSPI", "EMSMDB", *WMI_INTERFACES.values()})
_CODES = {  # MS-ERREF: Win32 errors, NTSTATUS, HRESULT
    2: "not found", 3: "not found", 5: "access denied", 87: "invalid parameter", 1056: "runs already",
    1058: "disabled", 1060: "no such service", 1062: "not started", 1072: "marked for deletion", 1073: "exists already",
    1722: "server unavailable", 1801: "no such printer", 0x16C9A0D6: "not registered", 0xC0000002: "not implemented",
    0xC0000008: "unknown handle", 0xC000000D: "invalid parameter", 0xC0000022: "access denied", 0xC0000034: "not found",
    0xC0000063: "exists already", 0xC0000064: "no such user", 0xC0000066: "no such group", 0xC0000067: "a member already",
    0xC000006A: "wrong password", 0xC000006C: "password not allowed", 0xC0000073: "no such name", 0xC00000BB: "not supported",
    0xC0000388: "downgrade refused", 0x80070005: "access denied", 0x80070002: "not found", 0x800706BA: "server unavailable",
}
_LEFT_RUNNING = 1053  # the program was started, but it is no service and says nothing: what smbexec and its like get
_NO_INTERFACE = 0x80004002  # an object is asked which interfaces it has, and says no to most
_NO_REFUSAL = frozenset({0, 122, 234, 259, _LEFT_RUNNING, _NO_INTERFACE})  # 122, 234: the answer needs more room; 259: no more items

_RIDS = {500: "Administrator", 501: "Guest", 502: "krbtgt", 512: "Domain Admins", 513: "Domain Users", 514: "Domain Guests", 515: "Domain Computers",
         516: "Domain Controllers", 517: "Cert Publishers", 518: "Schema Admins", 519: "Enterprise Admins", 520: "Group Policy Creator Owners",
         544: "Administrators", 548: "Account Operators", 549: "Server Operators", 551: "Backup Operators", 555: "Remote Desktop Users"}
_TELLING_GROUPS = frozenset(name.lower() for number, name in _RIDS.items() if number >= 512 and number not in (513, 514)) | {"dnsadmins"}
_PASSWORD_LEVELS = frozenset({18, 23, 24, 25, 26, 31, 32})  # of USER_INFORMATION_CLASS (MS-SAMR 2.2.6.28)
_BOOT_KEY = frozenset({"jd", "skew1", "gbg", "data"})  # the four keys whose class names make it up
_BACKUP_KEY = "G$BCKUPKEY".encode("utf-16le")  # how the names of DPAPI's backup keys begin
_CLASSES = {  # COM classes whose methods run a program
    uuid.UUID("49b2791a-b1ae-4c90-9b8e-e860ba07f889").bytes_le: "MMC20.Application",
    uuid.UUID("9ba05972-f6a8-11cf-a442-00a0c90a8f39").bytes_le: "ShellWindows",
    uuid.UUID("c08afd90-f2a1-11d1-8455-00a0c91f3880").bytes_le: "ShellBrowserWindow",
}
_PROGRAM = re.compile(r"(?i)\.(?:exe|com|bat|cmd|ps1|vbs|js|hta|dll|scr)\b|\b(?:cmd|powershell|mshta|rundll32)\b")
_TASK = re.compile(r"(?s)<(Command|Arguments)>((?:(?!<\1>).)*?)</\1>")  # an element that never ends goes to the next one at most
_FLOOR = re.compile(rb"\x13\0\x0d(.{16})..\x02\0..", re.DOTALL)  # the interface that an endpoint is for (C706 appendix L)
_ENCODINGS = frozenset({"8a885d04-1ceb-11c9-9fe8-08002b104860", "71710533-beba-4937-8319-b5dbef9ccc36"})  # named the same way: NDR
_WHOLE_LIST = 10  # interfaces told: a client that looks for its own asks for one
_TCP_FLOOR = re.compile(rb"\x01\0\x07\x02\0(..)", re.DOTALL)
_MADE_UP = 8  # unknown interfaces in one bind; Windows asks for one or two that it knows
_RUN = 20  # consecutive account numbers
_ZERO_TRIES, _ZERO_WINDOW = 20, 30.0  # sealed logons of a computer at a controller, and the seconds they take

# What was done: (title of the finding, severity, technique). An act that was
# refused or that nobody answered is one grade lower.
_RULES = {
    "Service created": ("Service created over RPC", "high", "T1543.003"),
    "Service created and started": ("Service created and started over RPC", "high", "T1569.002"),
    "Service started": ("Service started over RPC", "warning", "T1569.002"),
    "Service stopped": ("Service stopped over RPC", "warning", "T1489"),
    "Service deleted": ("Service deleted over RPC", "warning", "T1489"),
    "Service command changed": ("Service command changed over RPC", "high", "T1543.003"),
    "Scheduled task created": ("Scheduled task created over RPC", "high", "T1053.005"),
    "Scheduled task created and run": ("Scheduled task created and run over RPC", "high", "T1053.005"),
    "Scheduled task run": ("Scheduled task run over RPC", "warning", "T1053.005"),
    "At job created": ("Scheduled task created over RPC", "high", "T1053.002"),
    "Registry changed": ("Registry changed over RPC", "warning", "T1112"),
    "Autorun entry written": ("Autorun entry written over RPC", "high", "T1547.001"),
    "Registry hive saved": ("Registry hive saved over RPC", "high", "T1003.002"),
    "Boot key read": ("Boot key read over RPC", "high", "T1003.002"),
    "Directory replicated": ("Directory replicated (DCSync)", "high", "T1003.006"),
    "Domain controller added": ("Rogue domain controller (DCShadow)", "high", "T1207"),
    "Password reset": ("Password reset over RPC", "high", "T1098"),
    "Account created": ("Account created over RPC", "high", "T1136.002"),
    "Computer account created": ("Computer account created over RPC", "low", ""),
    "Account deleted": ("Account deleted over RPC", "warning", "T1531"),
    "Group member added": ("Member added to a group over RPC", "high", "T1098.007"),
    "Accounts listed": ("Accounts listed over RPC", "warning", "T1087.002"),
    "Accounts tried by number": ("Accounts looked up by number over RPC", "warning", "T1087.002"),
    "Members of an important group listed": ("Members of an important group listed", "warning", "T1069.002"),
    "Members of a group listed": ("Members of a group listed", "low", ""),
    "Secret read": ("LSA secret read over RPC", "high", "T1003.004"),
    "Secret written": ("LSA secret written over RPC", "high", "T1098"),
    "Rights granted": ("User rights granted over RPC", "high", "T1098"),
    "Told to log on elsewhere": ("Server told to log on to another host", "high", "T1187"),
    "Event log cleared": ("Event log cleared over RPC", "high", "T1685.005"),
    "Event log service crashed": ("Event log service crashed over RPC", "high", "T1685.001"),
    "Shutdown ordered": ("Shutdown ordered over RPC", "high", "T1529"),
    "Program run": ("Program run through a DCOM object", "high", "T1021.003"),
    "Object that runs programs started": ("DCOM object that runs programs started", "warning", "T1021.003"),
    "Printer driver installed": ("Printer driver installed over RPC", "warning", ""),
    "Printer driver taken from another host": ("Printer driver taken from another host", "high", "T1210"),
    "Path that climbs above its root": ("Attack on the server service (MS08-067)", "high", "T1210"),
    "Machine code in a DCOM request": ("Attack on DCOM activation (MS03-026)", "high", "T1210"),
    "Users asked for": ("Logged-on users asked for over RPC", "low", ""),
    "Services listed": ("RPC services of a host listed", "low", ""),
    "Pop-up message": ("Pop-up message from the internet", "low", ""),
    "Share created": ("Share created over RPC", "warning", ""),
    "Interface hidden": ("RPC interface hidden among made-up ones", "warning", ""),
}
_LOWER = {"high": "warning", "warning": "low", "low": "low"}
_LEAVES_NO_ANSWER = frozenset({"Path that climbs above its root", "Machine code in a DCOM request", "Pop-up message"})


@dataclass
class RpcTalk:
    """What one client asked of one interface of one server."""

    client: str
    server: str
    interface: str  # its name, its UUID where it has none, or UNBOUND
    purpose: str = ""
    bind_count: int = 0
    call_count: int = 0
    sealed_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    operations: Counter[str] = field(default_factory=Counter)
    refusals: Counter[str] = field(default_factory=Counter)
    ways: Counter[str] = field(default_factory=Counter)  # "port 49668", "pipe samr"
    accounts: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class RpcAct:
    """One thing that a call did, tried to do, or found out."""

    ts: Optional[float]
    packet: int
    client: str
    server: str
    what: str
    detail: str
    outcome: str  # "accepted", "refused (why)", "answered (sealed)", "no answer captured"; and what followed: ", deleted"
    account: str = ""


@dataclass
class EndpointQuery:
    """A service that a client asked the endpoint mapper of a server for."""

    client: str
    server: str
    interface: str
    purpose: str = ""
    query_count: int = 0
    ports: Counter[str] = field(default_factory=Counter)  # that it was told; "not registered"
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class RpcSummary:
    path: Path
    total_packets: int = 0
    message_count: int = 0
    call_count: int = 0
    sealed_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    client_counts: Counter[str] = field(default_factory=Counter)  # calls
    server_counts: Counter[str] = field(default_factory=Counter)
    talks: list[RpcTalk] = field(default_factory=list)
    acts: list[RpcAct] = field(default_factory=list)
    endpoints: list[EndpointQuery] = field(default_factory=list)
    # One RpcCall (rpc_wire.py) for each call of a WMI interface (rpc_names.WMI_INTERFACES) and each time that DCOM refused to
    # start WMI, for --wmi, in the order of the capture; their parameters stay out of the JSON export.
    wmi_calls: list[RpcCall] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


class _Result(NamedTuple):
    code: int
    words: str


def _seen(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)  # type: ignore[attr-defined]


def _result(call: RpcCall, name: str) -> _Result:
    """What came of a call. Those of Windows' own interfaces end their answer
    with a status."""
    if call.outcome.startswith("fault: "):
        return _Result(-1, f"refused ({call.outcome[7:]})")
    if call.outcome != ANSWERED:
        return _Result(0, call.outcome)
    if call.sealed:
        return _Result(0, "answered (sealed)")
    if len(call.response) < 4 or (name != OBJECT and not interface(call.interface).operations):
        return _Result(0, "accepted")
    code = int.from_bytes(call.response[-4:], "little")
    if name in _NTSTATUS:
        refused = code >= 0xC0000000
    else:
        refused = code >= 0x80000000 and code != _NO_INTERFACE if name in _HRESULT else code not in _NO_REFUSAL
    return _Result(code, f"refused ({_CODES.get(code, f'error 0x{code:x}' if code > 0xFFFF else f'error {code}')})" if refused else "accepted")


def _is_wmi(call: RpcCall) -> bool:
    """A call of IWbemServices by what it carries: a query with the name of its
    language, or an object (MS-WMIO 2.2.1)."""
    if call.sealed:
        return False
    if call.opnum in (20, 21, 22, 23):
        return variants_in(call.request[:256])[:1] == ["WQL"]
    return call.opnum in (8, 9, 14, 15, 24, 25) and b"\x78\x56\x34\x12" in call.request


def _cut(text: str, most: int = _COMMAND) -> str:
    text = " ".join(text.split())
    return text if len(text) <= most else text[: most - 1] + "…"


def _host_in(path: str) -> str:
    """The host that a network path names: \\\\host\\share, \\\\host@80\\x, \\??\\UNC\\host."""
    found = re.match(r"(?i)(?:\\\\|\\\?\?\\UNC\\)([^\\@/]+)", path)
    return found.group(1).lower() if found else ""


def _climbs(path: str) -> bool:
    """Whether a path goes up more folders than it went down."""
    depth = 0
    for part in path.split("\\"):
        depth += (part != "") if part != ".." else -1
        if depth < 0:
            return True
    return False


class _Service:
    """A service that calls dealt with, and the act that made it, if one did."""

    def __init__(self, name: str = "", made: Optional[RpcAct] = None) -> None:
        self.name, self.made = name, made


def _went_on(act: RpcAct, step: str, result: _Result) -> None:
    """A thing that was just made is started, stopped or deleted: one story."""
    done = not result.words.startswith("refused")
    if done and step in ("started", "run"):
        act.what = act.what if act.what.endswith(step) else f"{act.what} and {step}"
    elif f", {step}" not in act.outcome:
        act.outcome += f", {step}" if done else f", {step}: {result.words}"


class _Reading:
    """What the calls of a capture did, call by call."""

    def __init__(self, reader: RpcReader) -> None:
        self.wire = reader
        self.talks: dict[tuple, RpcTalk] = {}
        self.acts: list[RpcAct] = []
        self.endpoints: dict[tuple, EndpointQuery] = {}
        self.told: dict[tuple, tuple[Optional[RpcAct], set[str]]] = {}  # (client, server): the services that the endpoint mapper listed
        self.wmi: list[RpcCall] = []
        self.room = _WMI_ROOM  # for the parameters of the calls of WMI
        self.unbound: dict[tuple, list[RpcCall]] = defaultdict(list)
        self.binds: dict[tuple, list[RpcBind]] = defaultdict(list)  # by packet
        self.things: dict[tuple, object] = {}  # (client, server, handle): the service, key, account ... that it stands for
        self.latest: dict[tuple, _Service] = {}  # connection: the service made last over it, for sealed calls
        self.tasks: dict[tuple, Optional[RpcAct]] = {}  # (client, server, path) of the tasks made
        self.accounts: dict[tuple[str, int], str] = {}  # (server, number): name
        self.domains: dict[str, str] = {}  # SID: name
        self.groups: list[tuple[RpcAct, str, list]] = []  # the members come as numbers, their names later
        self.numbers: dict[tuple, dict[int, RpcCall]] = defaultdict(dict)  # (client, server): account numbers looked up
        self.keys: dict[tuple, set[str]] = defaultdict(set)  # (client, server): parts of the boot key opened
        self.own_names: dict[str, set[str]] = defaultdict(set)  # what a client calls itself
        self.reached: dict[str, deque] = defaultdict(lambda: deque(maxlen=256))  # host: when it opened SMB connections, and where to
        self.zero: dict[tuple, dict] = {}  # Zerologon
        self.sealed_logons: dict[tuple, list[float]] = defaultdict(list)  # (client, server): when a computer proved who it is, sealed
        self.sealed_sets: dict[tuple, list[float]] = defaultdict(list)  # ... and when it set its password
        self.kerberos: set[str] = set()  # hosts that answer as a KDC
        self.directory: set[str] = set()  # hosts that domain members use as a controller
        self.listed: dict[str, dict[str, Counter[str]]] = {"users": defaultdict(Counter), "shares": defaultdict(Counter)}  # client: servers
        self.full: set[str] = set()

    # ---- bookkeeping ----------------------------------------------------------

    def event(self, event: Event) -> None:
        if isinstance(event, RpcBind):
            self.binds[(event.packet, event.client, event.server)].append(event)
            known = interface(event.interface)
            talk = self._talk(event.client, event.server, known.name, known.purpose, event)
            talk.bind_count += 1
            if event.refused:
                talk.refusals[event.refused] += 1
        elif event.interface:
            self.call(event)
        else:
            waiting = self.unbound[(event.client, event.server, event.client_port, event.server_port, event.pipe)]
            self._shorten(event, _is_wmi(event))
            if len(waiting) < 1000:
                waiting.append(event)
            else:
                self._count(event, UNBOUND, "", f"operation {event.opnum}", _result(event, ""))

    def _shorten(self, call: RpcCall, whole: bool = False) -> None:
        """Keep of a call what --wmi reads: the beginning of its parameters, and
        all of those that hold a command, an object or the rows of an answer."""
        most = _WMI_BYTES
        if whole or operation(call.interface, call.opnum) in _WMI_WHOLE:
            most = max(min(_LONGEST, self.room), _WMI_BYTES)
            if self.room < len(call.request) + len(call.response):
                self.full.add("answers")
        call.request, call.response = call.request[:most], call.response[:most]
        self.room -= len(call.request) + len(call.response)

    def _talk(self, client: str, server: str, name: str, purpose: str, seen: Event) -> RpcTalk:
        talk = self.talks.get((client, server, name))
        if talk is None:
            talk = RpcTalk(client, server, name, purpose)
            if len(self.talks) < _MAX_TALKS:
                self.talks[(client, server, name)] = talk
            else:
                self.full.add("talks")
        _seen(talk, seen.ts)
        return talk

    def _count(self, call: RpcCall, name: str, purpose: str, op: str, result: _Result) -> None:
        talk = self._talk(call.client, call.server, name, purpose, call)
        _seen(talk, call.answered_ts)
        talk.call_count += 1
        talk.sealed_count += call.sealed
        talk.operations[op] += 1
        talk.ways[f"pipe {call.pipe}" if call.pipe else "a pipe" if call.server_port in SMB_PORTS else f"port {call.server_port}"] += 1
        if call.account:
            talk.accounts[call.account] += 1
        if result.words.startswith("refused"):
            talk.refused_count += 1
            talk.refusals[result.words[9:-1]] += 1
        elif not call.outcome.startswith((ANSWERED, "sent")):
            talk.unanswered_count += 1

    def call(self, call: RpcCall, name: str = "", purpose: str = "") -> None:
        known = interface(call.interface)
        name, op = name or known.name, operation(call.interface, call.opnum)
        result = _result(call, name)
        if op == "Lookup" and result.words.endswith("(not registered)"):
            result = _Result(0, "accepted")  # the end of the list
        self._count(call, name, purpose or known.purpose, op, result)
        if call.interface in WMI_INTERFACES or (
                name in ("ISystemActivator", "IActivation") and result.words.startswith("refused") and _WMI_CLASS in call.request):
            self._shorten(call)
            self.wmi.append(call)
        read = _READERS.get(name)
        if read is not None:
            try:
                read(self, call, op, result)
            except (IndexError, struct.error):
                pass  # the parameters are cut short

    def act(self, call: RpcCall, what: str, detail: str, result: _Result) -> Optional[RpcAct]:
        act = RpcAct(call.ts, call.packet, call.client, call.server, what, detail, result.words, call.account)
        if len(self.acts) >= MAX_ACTS:
            self.full.add("acts")
            return None
        self.acts.append(act)
        return act

    @staticmethod
    def _ndr(call: RpcCall, answer: bool = False) -> Ndr:
        return Ndr(call.response if answer else call.request, call.ndr64, call.big_endian)

    def _thing(self, call: RpcCall) -> object:
        """What the handle stands for that a request opens with."""
        return self.things.get((call.client, call.server, call.request[:20])) if len(call.request) >= 20 else None

    def _opened(self, call: RpcCall, result: _Result, thing: object) -> None:
        """An answer that ends with a handle and the status."""
        if result.words == "accepted" and len(call.response) >= 24 and len(self.things) < 100_000:
            self.things[(call.client, call.server, call.response[-24:-4])] = thing

    # ---- programs: services, tasks, DCOM -----------------------------------------

    def _services(self, call: RpcCall, op: str, result: _Result) -> None:
        width = 1 if op.endswith("A") else 2
        op = op.rstrip("AW")
        link = (call.client, call.server, call.client_port, call.server_port)
        if op in ("CreateService", "CreateServiceWOW64", "CreateWowService"):
            name, detail = "", "its name and command are sealed"
            if not call.sealed:
                ndr = self._ndr(call)
                ndr.handle()
                name = ndr.text(width)
                ndr.optional(width)
                for _ in range(4):
                    ndr.number()
                detail = f'"{name}": {_cut(ndr.text(width))}'
            made = self.latest[link] = _Service(name, self.act(call, "Service created", detail, result))
            self._opened(call, result, made)
            return
        if op == "OpenService" and not call.sealed:
            ndr = self._ndr(call)
            ndr.handle()
            name = ndr.text(width)
            ours = self.latest.get(link)
            self._opened(call, result, ours if ours and ours.name == name else _Service(name))
            return
        service = (self.latest.get(link) if call.sealed else self._thing(call)) or _Service()
        if not isinstance(service, _Service):
            return
        named = f'"{service.name}"' if service.name else "its name is sealed" if call.sealed else "its name is not in the capture"
        step = {"StartService": "started", "DeleteService": "deleted"}.get(op, "")
        if op in ("ControlService", "ControlServiceEx") and call.request[20:24] == b"\x01\0\0\0":
            step = "stopped"
        if step and service.made:
            _went_on(service.made, step, result)
        elif step:
            self.act(call, f"Service {step}", named, result)
        elif op == "ChangeServiceConfig" and not call.sealed:
            ndr = self._ndr(call)
            ndr.handle()
            for _ in range(3):
                ndr.number()
            command = ndr.optional(width)
            if command:
                self.act(call, "Service command changed", f"{named}: {_cut(command)}", result)

    def _tasks(self, call: RpcCall, op: str, result: _Result) -> None:
        if op == "JobAdd":
            texts = texts_in(call.request)
            self.act(call, "At job created", "its command is sealed" if call.sealed else _cut(texts[-1]) if texts else "command not readable", result)
        elif op == "SchRpcRegisterTask":
            detail = "its name and command are sealed"
            if not call.sealed:
                ndr = self._ndr(call)
                path = ndr.optional()
                command = " ".join(html.unescape(text).strip() for _tag, text in _TASK.findall(ndr.text()))
                detail = f'"{path}": {_cut(command) or "no program"}'
            made = self.act(call, "Scheduled task created", detail, result)
            if not call.sealed:
                self.tasks[(call.client, call.server, path)] = made
        elif op in ("SchRpcRun", "SchRpcDelete"):
            path = "" if call.sealed else self._ndr(call).text()
            made, step = self.tasks.get((call.client, call.server, path)), "run" if op == "SchRpcRun" else "deleted"
            if made:
                _went_on(made, step, result)
            else:
                self.act(call, f"Scheduled task {step}", f'"{path}"' if path else "its name is sealed", result)

    def _objects(self, call: RpcCall, op: str, result: _Result) -> None:
        if b"\x90" * 16 in call.request and b"\\\0\\\0" in call.request:
            self.act(call, "Machine code in a DCOM request", f"{op} with machine code in the name of a file", result)
        for class_id, name in _CLASSES.items():
            if class_id in call.request:
                self.act(call, "Object that runs programs started", name, result)
        texts = variants_in(call.request)
        if any(_PROGRAM.search(text) for text in texts):  # the last argument comes first
            self.act(call, "Program run", _cut(" ".join(text for text in reversed(texts) if not text.isdigit())), result)

    # ---- the registry and the secrets of a host --------------------------------------

    def _registry(self, call: RpcCall, op: str, result: _Result) -> None:
        if op.startswith("Open") and op != "OpenKey":
            self._opened(call, result, op[4:])
            if op == "OpenHKU":
                self.act(call, "Users asked for", "the subkeys of HKEY_USERS are the users logged on", result)
            return
        key = self._thing(call)
        if op in ("OpenKey", "CreateKey") and not call.sealed:
            ndr = self._ndr(call)
            ndr.handle()
            path = f"{key or '…'}\\{ndr.unicode()}"
            self._opened(call, result, path)
            parent, _slash, leaf = path.lower().rpartition("\\")
            if parent.endswith("\\control\\lsa") and leaf in _BOOT_KEY:
                parts = self.keys[(call.client, call.server)]
                if not parts >= _BOOT_KEY:
                    parts.add(leaf)
                    if parts >= _BOOT_KEY:
                        self.act(call, "Boot key read", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa: JD, Skew1, GBG and Data, which unlock "
                                 "the password hashes", result)
        elif op in ("SaveKey", "SaveKeyEx"):
            target = "its name is sealed"
            if not call.sealed:
                ndr = self._ndr(call)
                ndr.handle()
                target = f"{key or 'a key'} to {ndr.unicode()}"
            secret = call.sealed or str(key).lower().rpartition("\\")[2] in ("sam", "security", "system")
            self.act(call, "Registry hive saved" if secret else "Registry changed", target if secret else f"saved: {target}", result)
        elif op in ("SetValue", "DeleteValue", "DeleteKey", "DeleteKeyEx", "RestoreKey", "ReplaceKey"):
            if call.sealed:
                self.act(call, "Registry changed", f"{op}: the key is sealed", result)
                return
            ndr = self._ndr(call)
            ndr.handle()
            name = ndr.unicode()
            if op == "SetValue" and re.search(r"(?i)\\CurrentVersion\\Run(Once)?$", str(key)):
                kind, size = ndr.number(), ndr.size()
                data = ndr.raw(size).decode("utf-16le", "replace").rstrip("\0") if kind in (1, 2) else ""
                self.act(call, "Autorun entry written", f"{key}: {name}" + (f" = {_cut(data)}" if data else ""), result)
            else:
                verb = "" if op == "SetValue" else " deleted" if op.startswith("Delete") else " restored"
                self.act(call, "Registry changed", f"{key or 'a key'}: {name}{verb}", result)
        elif op.startswith("InitiateSystemShutdown"):
            self._shutdown(call, op, result)

    def _shutdown(self, call: RpcCall, op: str, result: _Result) -> None:
        if op != "Abort":
            self.act(call, "Shutdown ordered", _cut(" ".join(texts_in(call.request)[-1:])) or "without a message", result)

    def _policy(self, call: RpcCall, op: str, result: _Result) -> None:
        if op.startswith("LookupSids") and not call.sealed:
            self._numbers(call, [int(sid.rpartition("-")[2]) for sid in sids_in(call.request) if sid.startswith("S-1-5-21-")])
            return
        if op in ("OpenSecret", "CreateSecret", "RetrievePrivateData", "StorePrivateData"):
            name = "its name is sealed"
            if not call.sealed:
                ndr = self._ndr(call)
                ndr.handle()
                name = ndr.unicode()
            if op.endswith("Secret"):
                self._opened(call, result, name)
            else:
                about = " (a backup key of DPAPI: it opens the secrets of every user of the domain)" if name.startswith("G$BCKUPKEY") else ""
                self.act(call, "Secret read" if op.startswith("R") else "Secret written", name + about, result)
        elif op in ("SetSecret", "QuerySecret"):
            name = str(self._thing(call) or ("its name is sealed" if call.sealed else "its name is not in the capture"))
            self.act(call, "Secret written" if op == "SetSecret" else "Secret read", name, result)
        elif op == "AddAccountRights":
            self.act(call, "Rights granted", "sealed" if call.sealed else f"{some(texts_in(call.request))} to {some(sids_in(call.request))}", result)

    # ---- accounts -----------------------------------------------------------------------

    def _names(self, call: RpcCall) -> list[str]:
        """The names in a request that opens with a handle and their number."""
        count = int.from_bytes(call.request[20:24], "little")
        return texts_in(call.request, start=24 + (24 + 16 * count if call.ndr64 else 12 + 8 * count))

    def _numbers(self, call: RpcCall, numbers: Iterable[int]) -> None:
        asked = self.numbers[(call.client, call.server)]
        if len(asked) < 100_000:
            asked.update(dict.fromkeys(numbers, call))

    def _account(self, server: str, number: int) -> str:
        return self.accounts.get((server, number)) or _RIDS.get(number) or f"account {number}"

    def _users(self, call: RpcCall, op: str, result: _Result) -> None:
        """SAMR (MS-SAMR)."""
        done, server = result.words == "accepted", call.server
        if call.sealed:
            if op in ("EnumDomainUsers", "QueryDisplayInfo", "QueryDisplayInfo2", "QueryDisplayInfo3"):
                self.act(call, "Accounts listed", f"{op}: the names are sealed", result)
            elif op in ("CreateUser", "CreateUser2", "DeleteUser", "AddGroupMember", "AddAliasMember"):
                self.act(call, {"C": "Account created", "D": "Account deleted"}.get(op[0], "Group member added"), "sealed", result)
            return
        ndr = self._ndr(call)
        if op == "LookupDomain" and done:
            self.domains.update((sid, self._ndr_name(call)) for sid in sids_in(call.response))
        elif op == "OpenDomain":
            self._opened(call, result, next((self.domains.get(sid, sid) for sid in sids_in(call.request)), ""))
        elif op == "LookupNames" and done:
            answer = self._ndr(call, answer=True)
            count = answer.number()
            if answer.size():
                answer.size()
                self.accounts.update(((server, answer.number()), name) for _n, name in zip(range(count), self._names(call)))
        elif op == "LookupRids":
            ndr.handle()
            count = ndr.number()
            ndr.size(), ndr.size(), ndr.size()
            numbers = [ndr.number() for _ in range(count)]
            self._numbers(call, numbers)
            names = texts_in(call.response)
            if done and len(names) == count:  # else some are unknown, and which is not worth the trouble
                self.accounts.update(((server, number), name) for number, name in zip(numbers, names))
        elif op in ("OpenUser", "OpenGroup", "OpenAlias"):
            self._opened(call, result, self._account(server, int.from_bytes(call.request[-4:], "little")))
        elif op == "EnumDomainUsers" and done:
            names = texts_in(call.response)
            if names:
                self.act(call, "Accounts listed", f"{plural(len(names), 'account')}: {some(names)}", result)
        elif op.startswith("QueryDisplayInfo") and done:
            answer = self._ndr(call, answer=True)
            answer.number(), answer.number()
            answer.align(answer.step)
            kind = answer.number()
            answer.align(answer.step)
            count = answer.number()
            if kind in (1, 4) and count:  # users, not machines or groups
                self.act(call, "Accounts listed", plural(count, "account"), result)
        elif op in ("QueryGroupMember", "GetMembersInAlias"):
            group = str(self._thing(call) or "a group")
            answer, members = self._ndr(call, answer=True), []
            if op == "GetMembersInAlias":
                members = sids_in(call.response)
            elif done and answer.size():
                count = answer.number()
                answer.size(), answer.size(), answer.size()
                members = [answer.number() for _ in range(count)]
            what = "Members of an important group listed" if group.lower() in _TELLING_GROUPS else "Members of a group listed"
            act = self.act(call, what, group, result)
            if act is not None:
                self.groups.append((act, group, members))
        elif op in ("CreateUser", "CreateUser2"):
            ndr.handle()
            name = ndr.unicode()
            machine = op == "CreateUser2" and ndr.number() & 0x980  # a workstation's, a controller's or another domain's
            self.act(call, "Computer account created" if machine else "Account created", name, result)
            self._opened(call, result, name)
        elif op in ("SetUserInfo", "SetUserInfo2"):
            if int.from_bytes(call.request[20:22], "little") in _PASSWORD_LEVELS:
                self.act(call, "Password reset", str(self._thing(call) or "an account whose name is not in the capture"), result)
        elif op == "DeleteUser":
            self.act(call, "Account deleted", str(self._thing(call) or "an account whose name is not in the capture"), result)
        elif op in ("AddGroupMember", "AddAliasMember", "AddMultipleMembersToAlias"):
            who = self._account(server, int.from_bytes(call.request[20:24], "little")) if op == "AddGroupMember" else some(sids_in(call.request))
            self.act(call, "Group member added", f"{who} to {self._thing(call) or 'a group'}", result)
        elif "ChangePasswordUser" in op:
            self.act(call, "Password changed by its owner", (texts_in(call.request) or ["an account"])[-1], result)

    def _ndr_name(self, call: RpcCall) -> str:
        ndr = self._ndr(call)
        ndr.handle()
        return ndr.unicode()

    def _logons(self, call: RpcCall, op: str, result: _Result) -> None:
        """NETLOGON. Zerologon (CVE-2020-1472): a credential of zeros is right
        once in 256 tries, whatever the password."""
        ends = (call.client, call.server)
        if result.words == "accepted" or call.sealed:
            self.directory.add(call.server)
        if call.sealed and call.ts is not None and op.startswith(("NetrServerAuthenticate", "NetrServerPasswordSet")):
            (self.sealed_logons if op.startswith("NetrServerAuthenticate") else self.sealed_sets)[ends].append(call.ts)
        elif op in ("NetrServerAuthenticate2", "NetrServerAuthenticate3") and len(call.request) >= 12 and call.request[-12:-4] == bytes(8):
            seen = self.zero.setdefault(ends, {"tries": 0, "ok": 0, "set": 0, "ts": call.ts})
            seen["tries"] += 1
            seen["ok"] += result.words == "accepted"
        elif op in ("NetrServerPasswordSet", "NetrServerPasswordSet2") and ends in self.zero:
            self.zero[ends]["set"] += 1

    def _directory(self, call: RpcCall, op: str, result: _Result) -> None:
        if op == "DsGetNCChanges":
            size = f"{op} answered with {format_bytes_as_mb(call.response_size)}" if call.outcome == ANSWERED else op
            self.act(call, "Directory replicated", size, result)
        elif op in ("DsAddEntry", "DsReplicaAdd"):
            self.act(call, "Domain controller added", op, result)
        elif call.outcome == ANSWERED:
            self.directory.add(call.server)

    # ---- a server made to do something -----------------------------------------------------

    def _printers(self, call: RpcCall, op: str, result: _Result) -> None:
        if call.sealed:
            return
        if op in ("OpenPrinter", "OpenPrinterEx"):
            texts = texts_in(call.request)
            self._opened(call, result, (op, texts[0] if texts else ""))
            self.own_names[call.client].update(_host_in(text) for text in texts[1:] if re.fullmatch(r"\\\\[^\\]+", text))
        elif op.startswith("RemoteFindFirstPrinterChange"):
            ndr = self._ndr(call)
            ndr.handle(), ndr.number(), ndr.number()
            path, opened = ndr.optional(), self._thing(call)
            # A Windows client gives its own name here, to be told of changes, and opens the printer with OpenPrinterEx.
            by_tool = isinstance(opened, tuple) and opened[0] == "OpenPrinter" and opened[1].count("\\") == 2
            if path and _host_in(path) not in self.own_names[call.client] and (by_tool or ip_object(_host_in(path)) is not None):
                self.act(call, "Told to log on elsewhere", f"{op} names {path}", result)
        elif op in ("AddPrinterDriver", "AddPrinterDriverEx"):
            texts = texts_in(call.request)
            away = [text for text in texts if _host_in(text) and text.count("\\") > 2 and not self._itself(call.server, _host_in(text))]
            what = "Printer driver taken from another host" if away else "Printer driver installed"
            self.act(call, what, _cut(", ".join(away or texts[1:3])), result)

    def _itself(self, server: str, host: str) -> bool:
        return host in ("", ".", "localhost", "127.0.0.1", server) or host in self.wire.names_of(server)

    def _paths(self, call: RpcCall, op: str, result: _Result) -> None:
        """EFSRPC (PetitPotam), FSRVP (ShadowCoerce), NETDFS (DFSCoerce): the
        server opens the path that it is given."""
        texts = [] if call.sealed else texts_in(call.request)
        host = _host_in(texts[0]) if texts else ""
        if call.sealed and interface(call.interface).name in ("EFSRPC", "FSRVP"):
            self.act(call, "Told to log on elsewhere", f"{op}: the path is sealed", result)
        elif host and not self._itself(call.server, host):
            self.act(call, "Told to log on elsewhere", f"{op} names {_cut(texts[0])}", result)
        elif op in ("AddStdRoot", "RemoveStdRoot") and texts and not self._itself(call.server, texts[0].lower()):
            self.act(call, "Told to log on elsewhere", f"{op} names {_cut(texts[0])}", result)

    def _events(self, call: RpcCall, op: str, result: _Result) -> None:
        if op.startswith("OpenEventLog"):
            self._opened(call, result, next(iter(texts_in(call.request, 1 if op.endswith("A") else 2)), ""))
        elif op.startswith("OpenBackupEventLog"):
            self._paths(call, op, result)
        elif op.startswith("Clear"):
            texts = texts_in(call.request)
            name = str(self._thing(call) or "") if op != "ClearLog" else texts[0] if texts else ""
            gone = "broke" in result.words
            self.act(call, "Event log service crashed" if gone else "Event log cleared",
                     (f'"{name}"' if name else "its name is sealed" if call.sealed else "its name is not in the capture")
                     + (": the service went away over the order to clear it" if gone else ""), result)

    # ---- what was found out ----------------------------------------------------------------------

    def _shares(self, call: RpcCall, op: str, result: _Result) -> None:
        if op in ("NetPathCanonicalize", "NetPathCompare") and not call.sealed:
            ndr = self._ndr(call)
            ndr.optional()
            path = ndr.text()
            if len(path) >= 60 and _climbs(path):
                self.act(call, "Path that climbs above its root", f"{op} with a path of {len(path):,} characters that climbs above its root", result)
        elif op in ("NetSessEnum", "NetWkstaEnumUsers"):
            told = sorted({text for text in texts_in(call.response) if not text.startswith("\\\\") and ip_object(text) is None})
            self.act(call, "Users asked for", f"{op}: " + ("sealed" if call.sealed else some(told) or "none told"), result)
            self.listed["users"][call.client][call.server] += 1
        elif op == "NetShareEnumAll":
            self.listed["shares"][call.client][call.server] += 1
        elif op == "NetShareAdd":
            self.act(call, "Share created", "sealed" if call.sealed else some(texts_in(call.request)[1:]), result)

    def _mapper(self, call: RpcCall, op: str, result: _Result) -> None:
        if op == "Lookup":
            ends = (call.client, call.server)
            if ends not in self.told:
                self.told[ends] = self.act(call, "Services asked for", "", result), set()
            self.told[ends][1].update({interface_id(raw) for raw in _FLOOR.findall(call.response)} - _ENCODINGS)
        elif op == "Map":
            asked = _FLOOR.search(call.request)
            if asked:
                known = interface(interface_id(asked.group(1)))
                ports = {f"port {int.from_bytes(port, 'big')}" for port in _TCP_FLOOR.findall(call.response)}
                ends = (call.client, call.server, known.name)
                row = self.endpoints.setdefault(ends, EndpointQuery(*ends, known.purpose))
                row.query_count += 1
                _seen(row, call.ts)
                row.ports.update(ports or {result.words[9:-1] if result.words.startswith("refused") else "no port of TCP"})

    def _message(self, call: RpcCall, _op: str, result: _Result) -> None:
        texts = texts_in(call.request, 1)
        sender, to, text = (texts + ["", "", ""])[:3]
        self.act(call, "Pop-up message", f'from "{_cut(sender, 30)}" to "{_cut(to, 30)}": {_cut(text)}', result)

    # ---- the end ---------------------------------------------------------------------------------

    def finish(self) -> list[dict[str, object]]:
        for calls in self.unbound.values():
            self._bind_later(calls)
        for act, group, members in self.groups:
            names = [self._account(act.server, member) if isinstance(member, int) else member for member in members]
            act.detail = f"{group}: {some(names, 4) if names else 'no members told'}"
        for (client, server), numbers in self.numbers.items():
            self._tried_by_number(client, server, numbers)
        for (packet, client, server), binds in self.binds.items():
            unknown = [bind for bind in binds if bind.refused and not interface(bind.interface).purpose]
            wanted = [interface(bind.interface).name for bind in binds if not bind.refused]
            if len(unknown) >= _MADE_UP and wanted:
                self.acts.append(RpcAct(binds[0].ts, packet, client, server, "Interface hidden",
                                        f"{some(wanted)} asked for among {plural(len(unknown), 'interface')} that no server has, as Metasploit does",
                                        "accepted"))
        for act, told in self.told.values():
            if act is not None:
                names = sorted({interface(one).name for one in told}, key=_unknown_last)
                act.detail = f"the endpoint mapper told of {plural(len(told), 'interface')}" + (f": {some(names)}" if told else "")
                act.what = "Services listed" if len(told) >= _WHOLE_LIST else act.what
        for act in self.acts:
            if act.what == "Told to log on elsewhere":
                self._followed(act)
        self.acts.sort(key=lambda act: (act.ts or 0.0, act.packet))
        return self._zerologon() + self._judge() + self._exposed() + self._many_hosts()

    def _bind_later(self, calls: list[RpcCall]) -> None:
        """Calls of a connection whose bind is not in the capture. What they
        carry can tell the interface all the same."""
        ops = [call.opnum for call in calls]
        uuid = name = purpose = ""
        if ops[0] == 0 and 3 in ops[1:] and {12, 16} & set(ops) and set(ops) <= {0, 1, 3, 12, 16} and all(call.sealed for call in calls):
            uuid = DRSUAPI_UUID  # bind, look a name up, replicate, unbind: the operations of a DCSync, and of nothing else
        elif any(call.opnum == 43 and _BACKUP_KEY in call.request for call in calls):
            uuid = LSARPC_UUID
            for call in calls:
                call.ndr64 = call.request.find(_BACKUP_KEY) >= 64  # where the name stands tells the form
        elif all(call.request.startswith(b"\x05\0\x07\0") and call.request[8:12] == bytes(4) for call in calls):  # ORPCTHIS (MS-DCOM 2.2.13.3)
            name, purpose = OBJECT, UNBOUND
        for call in calls:
            if name == OBJECT and _is_wmi(call):
                call.interface = IWBEMSERVICES_UUID
                self.call(call)
            elif uuid or name:
                call.interface = uuid
                self.call(call, name, purpose)
            else:
                self._count(call, UNBOUND, "", f"operation {call.opnum}", _result(call, ""))

    def _tried_by_number(self, client: str, server: str, numbers: dict[int, RpcCall]) -> None:
        best = start = last = -1
        length = 0
        for number in sorted(numbers):
            start = number if number != last + 1 else start
            last = number
            if number - start + 1 > length:
                best, length = start, number - start + 1
        if length >= _RUN:
            first = min((numbers[number] for number in range(best, best + length)), key=lambda call: call.packet)
            self.act(first, "Accounts tried by number", f"{length:,} numbers one after another, {best} to {best + length - 1}",
                     _result(first, "LSARPC"))

    def _followed(self, act: RpcAct) -> None:
        """Whether the server did as it was told."""
        named = _host_in(act.detail[act.detail.rfind(" names ") + 7 :]) if " names " in act.detail else ""
        for ts, target in self.reached.get(act.server, ()):
            if act.ts is None or not 0 <= ts - act.ts <= 30 or (ip_object(named) is not None and target != named):
                continue
            logon = next((one.account for one in self.wire.logons if one.client == act.server and one.server == target
                          and one.ts is not None and 0 <= one.ts - ts <= 5), "")
            act.detail += f", and {format_duration(ts - act.ts)} later the server connected to {target}"
            act.detail += f" and logged on as {logon}" if logon else ""
            act.outcome = "done" if act.outcome == "accepted" else act.outcome.replace("refused", "done", 1)
            return

    # ---- findings -----------------------------------------------------------------------------------

    def _controller(self, host: str) -> bool:
        return host in self.kerberos or host in self.directory

    def _judge(self) -> list[dict[str, object]]:
        groups: dict[tuple, list[RpcAct]] = {}
        for act in self.acts:
            what = act.what
            if what == "Directory replicated" and self._controller(act.client):
                continue
            if what == "Domain controller added" and act.client in self.kerberos:
                continue
            if what == "Pop-up message" and not is_outside(act.client, act.server):
                continue
            if what == "Object that runs programs started" and any(
                    other.what == "Program run" and (other.client, other.server) == (act.client, act.server) for other in self.acts):
                continue  # told with what it ran
            if what in _RULES:
                state = act.outcome if act.outcome.startswith("refused") else NO_ANSWER if act.outcome.startswith(NO_ANSWER) else ""
                groups.setdefault((what, state, act.client, act.server), []).append(act)
        return [self._finding(what, state, acts) for (what, state, _client, _server), acts in groups.items()]

    def _finding(self, what: str, state: str, acts: list[RpcAct]) -> dict[str, object]:
        title, severity, technique = _RULES[what]
        first = acts[0]
        text = first.detail
        if what == "Program run":
            held = next((act.detail for act in self.acts if act.what == "Object that runs programs started"
                         and (act.client, act.server) == (first.client, first.server)), "")
            text = f"{held}: {text}" if held else text
        elif what == "Directory replicated":
            text += f": password hashes for {first.client}, which nothing here shows to be a domain controller"
        elif what == "Domain controller added":
            text += f": {first.client} takes part in the replication though it answers no logons, and can so change the directory unseen"
            if (first.server, first.client, "DRSUAPI") in self.endpoints:
                text += f"; {first.server} then looked for its directory service"
        elif what == "Told to log on elsewhere" and " later the server connected to " not in text:
            severity = _LOWER[severity]
        distinct = len({act.detail for act in acts})
        if distinct > 1:
            text = f"{len(acts):,} in all, the first {text}"
        elif len(acts) > 1:
            text = f"{len(acts):,} times: {text}"
        if first.account:
            text += f" (as {first.account})"
        if state and not (state == NO_ANSWER and what in _LEAVES_NO_ANSWER):
            severity = _LOWER[severity]
            title += " refused" if state != NO_ANSWER else ""
            text += f": {state}"
        finding: dict[str, object] = {
            "severity": severity, "summary": title, "details": text, "src": first.client, "dst": first.server, "ts": first.ts}
        if technique:
            finding["attack"] = technique
        if first.packet:
            finding["packet"] = first.packet
        if len(acts) > 1:
            finding["evidence"] = [f"packet {act.packet:,}: {act.detail}: {act.outcome}" for act in acts[:20]]
        return finding

    def _zerologon(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for (client, server), seen in self.zero.items():
            # One credential of zeros is a chance of 1 in 2^64 already; a
            # scanner stops at the first success, an exploit goes on to set
            # the password.
            broken = seen["ok"] or seen["set"]
            out.append({
                "severity": "critical" if broken else "high",
                "summary": "Zerologon exploited (CVE-2020-1472)" if broken else "Zerologon attempt (CVE-2020-1472)",
                "details": f"{plural(seen['tries'], 'Netlogon authentication')} with a credential of zeros, "
                + (f"{seen['ok']:,} accepted" if seen["ok"] else "none seen accepted")
                + ("; the password of the machine account was then set: treat the domain as compromised" if seen["set"]
                   else ": the server is not patched" if seen["ok"] else ""),
                "src": client, "dst": server, "ts": seen["ts"], "attack": "T1210",
            })
        for (client, server), times in self.sealed_logons.items():
            # Sealed, the credentials don't show, but their number does: a
            # computer proves once who it is, Zerologon some 256 times.
            times.sort()
            most, begins = max((bisect_right(times, ts + _ZERO_WINDOW) - at, ts) for at, ts in enumerate(times))
            if most < _ZERO_TRIES or (client, server) in self.zero:
                continue
            tried = [ts for ts in times if begins <= ts <= begins + _ZERO_WINDOW]
            broken = any(ts >= begins for ts in self.sealed_sets.get((client, server), ()))
            out.append({
                "severity": "critical" if broken else "high",
                "summary": "Zerologon exploited (CVE-2020-1472)" if broken else "Zerologon attempt (CVE-2020-1472)",
                "details": f"{plural(most, 'sealed Netlogon authentication')} within {format_duration(tried[-1] - begins)}, where a computer needs one"
                + ("; the password of a machine account was then set: treat the domain as compromised" if broken else ""),
                "src": client, "dst": server, "ts": begins, "attack": "T1210",
            })
        return out

    def _exposed(self) -> list[dict[str, object]]:
        pairs: dict[tuple, list[RpcTalk]] = defaultdict(list)
        for talk in self.talks.values():
            taken = talk.call_count > talk.refused_count + talk.unanswered_count
            if taken and is_outside(talk.client, talk.server) and talk.interface != "MSGSVCSEND":
                pairs[(talk.client, talk.server)].append(talk)
        return [{
            "severity": "warning", "summary": "RPC answers the internet", "src": client, "dst": server,
            "ts": min((talk.first_seen or 0.0) for talk in talks),
            "details": f"{plural(sum(talk.call_count - talk.refused_count - talk.unanswered_count for talk in talks), 'call')} answered: "
            + some(f"{talk.interface} ({talk.call_count:,})" for talk in talks),
        } for (client, server), talks in pairs.items()]

    def _many_hosts(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for kind, title, technique in (
                ("users", "Logged-on users asked for on many hosts", "T1033"), ("shares", "Shares listed on many hosts", "T1135")):
            for client, servers in self.listed[kind].items():
                if len(servers) >= LATERAL_HOSTS:
                    out.append({"severity": "warning", "summary": title, "src": client, "top_destinations": servers.most_common(20),
                                "attack": technique,
                                "details": f"{plural(sum(servers.values()), 'question')} to {plural(len(servers), 'host')}"})
        return out


def _unknown_last(name: str) -> tuple[bool, str]:
    return name.count("-") == 4, name


_READERS: dict[str, Callable[[_Reading, RpcCall, str, _Result], None]] = {
    "SVCCTL": _Reading._services, "ITaskSchedulerService": _Reading._tasks, "ATSVC": _Reading._tasks, "WINREG": _Reading._registry,
    "SAMR": _Reading._users, "LSARPC": _Reading._policy, "NETLOGON": _Reading._logons, "DRSUAPI": _Reading._directory,
    "SRVSVC": _Reading._shares, "WKSSVC": _Reading._shares, "SPOOLSS": _Reading._printers, "EFSRPC": _Reading._paths,
    "NETDFS": _Reading._paths, "FSRVP": _Reading._paths, "EVENTLOG": _Reading._events, "IEventService": _Reading._events,
    "INITSHUTDOWN": _Reading._shutdown, "EPM": _Reading._mapper, "MSGSVCSEND": _Reading._message,
    "ISystemActivator": _Reading._objects, "IActivation": _Reading._objects, "IDispatch": _Reading._objects, OBJECT: _Reading._objects,
}


def _answers_kerberos(is_tcp: bool, data: bytes) -> bool:
    """An answer of a KDC: an AS-REP, a TGS-REP or an error (RFC 4120 5.10)."""
    return data[4:5] in (b"\x6b", b"\x6d", b"\x7e") if is_tcp else data[:1] in (b"\x6b", b"\x6d", b"\x7e")


@memoize_analysis
def analyze_rpc(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> RpcSummary:
    reader = RpcReader(_LONGEST)
    read = _Reading(reader)
    total = 0
    errors: list[str] = []
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None:
                    continue
                if l4 is not UNSUPPORTED and l4[1] != 88 and not (
                        reader.wants(l4[1], l4[2], pkt.original, l4[7]) if l4[0] else pkt.original[l4[7] : l4[7] + 1] == b"\x04"):
                    continue
            found = transport_of(pkt)
            if found is None:
                continue
            is_tcp, src, dst, sport, dport, seq, flags, data, lost = found
            ts = time_of(pkt)
            if sport == 88:
                if data and _answers_kerberos(is_tcp, data):
                    read.kerberos.add(src)
                continue
            if not is_tcp:
                events = reader.feed_datagram(src, dst, sport, dport, data, packet=frame_number(pkt, total), ts=ts)
            else:
                if flags & 0x12 == 0x02 and dport in SMB_PORTS and ts is not None:
                    read.reached[src].append((ts, dst))
                events = reader.feed(src, dst, sport, dport, seq, data, lost=lost, flags=flags, ack=tcp_ack_of(pkt),
                                     packet=frame_number(pkt, total), ts=ts)
            for event in events:
                read.event(event)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    for event in reader.finish():
        read.event(event)
    detections = read.finish()

    if reader.full:
        errors.append("More RPC connections at a time than are followed: some calls are missing (PCAPPER_MAX_RPC_CONNECTIONS).")
    if "talks" in read.full:
        errors.append(f"More than {_MAX_TALKS:,} pairs of hosts and interfaces: only the first are listed.")
    if "acts" in read.full:
        errors.append(f"More than {MAX_ACTS:,} acts: only the first are listed (PCAPPER_MAX_RPC_ACTS).")
    if "answers" in read.full:
        errors.append(f"WMI calls hold more than {_WMI_ROOM >> 20} MB: of the later ones only the beginning is read.")
    wmi = sorted(read.wmi, key=lambda call: call.packet)
    if len(wmi) > MAX_WMI_CALLS:
        errors.append(f"More than {MAX_WMI_CALLS:,} WMI calls: only the first are listed (PCAPPER_MAX_WMI_CALLS).")
        del wmi[MAX_WMI_CALLS:]
    talks = sorted(read.talks.values(), key=lambda talk: (-talk.call_count, talk.client, talk.server, talk.interface))
    clients: Counter[str] = Counter()
    servers: Counter[str] = Counter()
    for talk in talks:
        clients[talk.client] += talk.call_count
        servers[talk.server] += talk.call_count
    times = [ts for talk in talks for ts in (talk.first_seen, talk.last_seen) if ts is not None]
    return RpcSummary(
        path=path, total_packets=total, message_count=reader.messages, call_count=sum(talk.call_count for talk in talks),
        sealed_count=sum(talk.sealed_count for talk in talks), refused_count=sum(talk.refused_count for talk in talks),
        unanswered_count=sum(talk.unanswered_count for talk in talks), client_counts=clients, server_counts=servers, talks=talks, acts=read.acts,
        endpoints=sorted(read.endpoints.values(), key=lambda row: (-row.query_count, row.client, row.server, row.interface)),
        wmi_calls=wmi, detections=detections, errors=errors, first_seen=min(times, default=None), last_seen=max(times, default=None),
        duration_seconds=max(times) - min(times) if times else None,
    )
