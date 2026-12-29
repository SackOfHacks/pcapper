"""WMI: who had which computer do what through Windows Management
Instrumentation. The calls come over DCOM and are read by :mod:`pcapper.rpc`;
here is what they say: the namespace that a client opens, the methods it calls
with their parameters (:mod:`pcapper.wmi_objects`), what it writes, deletes
and asks for. Command lines of ``wmic`` that cross the wire some other way come
from :mod:`pcapper.command_lines`. (WMI over WinRM is in :mod:`pcapper.winrm`.)"""

from __future__ import annotations

import re
import struct
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional
from uuid import UUID

from .command_lines import CommandLine, analyze_command_lines, command_findings
from .ndr import texts_in, variants_in
from .pcap_cache import PcapMeta
from .progress import run_with_busy_status
from .rpc import analyze_rpc
from .rpc_names import WMI_INTERFACES, operation
from .rpc_wire import ANSWERED, RpcCall
from .utils import LATERAL_HOSTS, call_with_packet_view, fan_out, is_outside, is_private_ip, memoize_analysis, plural, some
from .winrm import shortened
from .wmi_objects import WmiObject, objects_in

_WMIC_RE = re.compile(r"\bwmic(?:\.exe)?[ \t]", re.IGNORECASE)
_CLASS_RE = re.compile(r"(?:[^:\"]*:)?([A-Za-z_]\w*)")  # of a path like \\HOST\root\cimv2:Win32_Process.Handle="7"
_REFUSED = frozenset({0x80041003, 0x80070005, 0x80041064})  # access denied, twice; local logons only
_RESULTS = {  # WBEMSTATUS (MS-WMI 2.2.11) and Windows
    0x80041001: "failed", 0x80041002: "not found", 0x80041003: "access denied", 0x80041005: "a parameter of the wrong kind",
    0x80041008: "wrong parameter",
    0x8004100C: "not supported", 0x8004100E: "no such namespace", 0x80041010: "no such class", 0x80041013: "its provider failed to load",
    0x80041017: "wrong query", 0x80041019: "it exists already", 0x80041032: "cancelled", 0x80041064: "local logons only",
    0x80070005: "access denied", 0x800706BA: "server not reachable",
}
_NOT_STARTED = {2: "access denied", 3: "a right is missing", 8: "unknown failure", 9: "no such path", 21: "wrong parameter"}  # Win32_Process.Create
_PROCESS = "Win32_Process.Create"
_PROCESS_ANSWER = 1160  # bytes: the size of its answer never changes
# Methods that change a computer, by class and the beginning of their name.
_METHODS: tuple[tuple[str, str, str, str, str], ...] = (
    ("win32_service", "create", "high", "Service made over WMI", "T1543.003"),
    ("win32_scheduledjob", "create", "high", "Scheduled job made over WMI", "T1053.002"),
    ("win32_product", "install", "warning", "Program installed over WMI", "T1218.007"),
    ("win32_shadowcopy", "create", "warning", "Shadow copy made over WMI", "T1003.003"),
    ("stdregprov", "set", "warning", "Registry written over WMI", "T1112"),
    ("stdregprov", "create", "warning", "Registry written over WMI", "T1112"),
    ("stdregprov", "delete", "warning", "Registry written over WMI", "T1112"),
    ("win32_operatingsystem", "reboot", "warning", "Computer shut down over WMI", "T1529"),
    ("win32_operatingsystem", "shutdown", "warning", "Computer shut down over WMI", "T1529"),
    ("win32_operatingsystem", "win32shutdown", "warning", "Computer shut down over WMI", "T1529"),
)
_SUBSCRIPTION = "WMI event subscription written"
_SUBSCRIBES = re.compile(r"__(?:EventFilter|FilterToConsumerBinding|\w*TimerInstruction)|\w*EventConsumer", re.IGNORECASE)
# The properties that say what an object of a subscription does.
_TELLING = ("CommandLineTemplate", "ExecutablePath", "ScriptFileName", "ScriptText", "Query", "Consumer", "CommandLine", "Name")
_LOWER = {"critical": "high", "high": "warning", "warning": "low", "low": "low"}


@dataclass
class WmiAct:
    """One call that does something, or asks for something."""

    client: str
    server: str
    account: str
    what: str  # "Win32_Process.Create", "query", "object written" ...
    text: str = ""  # the command, the query, or what the object holds
    outcome: str = ""
    namespace: str = ""
    sealed: bool = False
    asks: bool = False  # only that
    packet: int = 0
    ts: Optional[float] = None


@dataclass
class WmiSession:
    """What one account did at one computer."""

    client: str
    server: str
    account: str
    computer: str = ""  # the client's name for itself
    namespaces: list[str] = field(default_factory=list)
    call_count: int = 0
    sealed_count: int = 0
    refused_count: int = 0
    answered_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class WmicSummary:
    path: Path
    sessions: list[WmiSession] = field(default_factory=list)
    acts: list[WmiAct] = field(default_factory=list)
    commands: list[CommandLine] = field(default_factory=list)  # that name wmic
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _outcome(call: RpcCall) -> str:
    """What came of a call: "done", or why not."""
    if call.outcome != ANSWERED:
        return "refused (access denied)" if call.outcome == "fault: access denied" else call.outcome
    if call.sealed:
        return "answered, sealed"
    if len(call.response) < 4 or call.response_size > len(call.response):
        return "answered"
    code = int.from_bytes(call.response[-4:], "little")
    if code < 0x80000000:
        return "done"
    return f"{'refused' if code in _REFUSED else 'failed'} ({_RESULTS.get(code) or f'0x{code:08X}'})"


def _services_in(answer: bytes) -> str:
    """The object that an answer hands out: the namespace that was opened, as
    the calls after it name it (OBJREF, MS-DCOM 2.2.18)."""
    at = answer.find(b"MEOW")
    if at < 0 or len(answer) < at + 64 or answer[at + 4] not in (1, 8):
        return ""
    return str(UUID(bytes_le=answer[at + 48 : at + 64]))


class _Reader:
    def __init__(self) -> None:
        self.sessions: dict[tuple[str, str, str], WmiSession] = {}
        self.acts: list[WmiAct] = []
        self._spaces: dict[tuple[str, str], str] = {}  # (server, object) -> its namespace
        self._last: dict[tuple[str, str], str] = {}  # (client, server) -> the namespace opened last
        self._computers: dict[tuple[str, str], str] = {}

    def read(self, call: RpcCall) -> None:
        kind, name, ends = WMI_INTERFACES[call.interface], operation(call.interface, call.opnum), (call.client, call.server)
        outcome = _outcome(call)
        if kind == "IWbemLoginClientID" and (told := texts_in(call.request[32:])):
            self._computers[ends] = told[0]
        elif name == "NTLMLogin" and (told := texts_in(call.request[32:])):
            space = re.sub(r"^\\\\[^\\]+\\", "", told[0])
            self._last[ends] = space
            if made := _services_in(call.response):
                self._spaces[(call.server, made)] = space
        elif name == "OpenNamespace" and (words := variants_in(call.request[32:])) and (made := _services_in(call.response)):
            self._spaces[(call.server, made)] = f"{self._space(call)}\\{words[0]}".strip("\\")
        self._session(call, outcome)
        if kind == "IWbemServices" and name != "OpenNamespace":
            self._act(call, name.removesuffix("Async"), outcome)

    def _space(self, call: RpcCall) -> str:
        return self._spaces.get((call.server, call.object)) or self._last.get((call.client, call.server), "")

    def _session(self, call: RpcCall, outcome: str) -> None:
        row = self.sessions.setdefault((call.client, call.server, call.account), WmiSession(call.client, call.server, call.account))
        row.computer = row.computer or self._computers.get((call.client, call.server), "")
        row.call_count += 1
        row.sealed_count += call.sealed
        row.refused_count += outcome.startswith("refused")
        row.answered_count += call.answered_ts is not None and not outcome.startswith("refused")
        if (space := self._space(call)) and space not in row.namespaces:
            row.namespaces.append(space)
        for ts in (call.ts, call.answered_ts):
            if ts is not None:
                row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
                row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)

    def _act(self, call: RpcCall, name: str, outcome: str) -> None:
        act = WmiAct(call.client, call.server, call.account, "", outcome=outcome, namespace=self._space(call), sealed=call.sealed,
                     packet=call.packet, ts=call.ts)
        words = variants_in(call.request[32:])
        path = _CLASS_RE.match(words[0]) if words else None
        thing = path[1] if path else ""
        if name == "ExecMethod":
            act.what = f"{thing}.{words[1]}" if len(words) > 1 else "a method"
            self._parameters(call, act)
        elif name in ("PutInstance", "PutClass"):
            act.what = "class written" if name == "PutClass" else "object written"
            if written := next(iter(objects_in(call.request)), None):
                act.what, act.text = f"{written.name} {'class ' if name == 'PutClass' else ''}written", _says(written)
        elif name in ("DeleteInstance", "DeleteClass"):
            act.what, act.text = f"{thing or ('class' if name == 'DeleteClass' else 'object')} deleted", words[0] if words else ""
        elif name in ("ExecQuery", "ExecNotificationQuery"):
            act.what, act.asks = "events asked for" if name == "ExecNotificationQuery" else "query", True
            act.text = words[1] if len(words) > 1 else ""
        elif name in ("GetObject", "CreateClassEnum", "CreateInstanceEnum"):
            act.what, act.asks = {"GetObject": "read", "CreateClassEnum": "classes listed", "CreateInstanceEnum": "objects listed"}[name], True
            act.text = words[0] if words else ""
        else:
            return
        self.acts.append(act)

    @staticmethod
    def _parameters(call: RpcCall, act: WmiAct) -> None:
        given = next((item for item in objects_in(call.request) if not item.is_class), None)
        values = given.values if given else {}
        command = values.get("CommandLine")
        if isinstance(command, str):
            act.text = command
        else:
            act.text = ", ".join(f"{name} {value}" for name, value in values.items() if isinstance(value, (str, int)) and value != "")
        if not given and not call.sealed and call.request_size > len(call.request):
            act.text = "its parameters are cut"
        answer = next(iter(objects_in(call.response)), None)
        if act.what.lower() == _PROCESS.lower() and answer is not None:
            code, number = answer.values.get("ReturnValue"), answer.values.get("ProcessId")
            if code == 0:
                act.outcome = f"started as process {number}"
            elif isinstance(code, int):
                act.outcome = f"failed ({_NOT_STARTED.get(code, f'error {code}')})"


def _says(thing: WmiObject) -> str:
    """What an object of WMI holds, by the property that tells most."""
    return next((value for name in _TELLING if isinstance(value := thing.values.get(name), str) and value), "")


def _judged(act: WmiAct) -> Optional[tuple[str, str, str]]:
    """(severity, title, technique) of what a call did."""
    what = act.what.lower()
    if what == _PROCESS.lower():
        return "high", "Process started over WMI", "T1047"
    name, _, method = what.partition(".")
    for of, begins, severity, title, attack in _METHODS:
        if name == of and method.startswith(begins):
            return severity, title, attack
    if act.what.endswith("written") and (_SUBSCRIBES.match(act.what) or act.sealed and act.namespace.lower().endswith("\\subscription")):
        return "high", _SUBSCRIPTION, "T1546.003"
    if what.startswith("win32_shadowcopy") and what.endswith("deleted"):
        return "high", "Shadow copies deleted over WMI", "T1490"
    if what == "a method" and act.sealed:
        return "warning", "WMI method called, sealed", "T1047"
    return None


def _findings(sessions: list[WmiSession], acts: list[WmiAct], calls: list[RpcCall]) -> Iterator[dict[str, object]]:
    sizes = {call.packet: (call.request_size, call.response_size) for call in calls if call.sealed}
    groups: dict[tuple[str, str, str, str, str, str], list[WmiAct]] = {}
    for act in acts:
        if judged := _judged(act):
            severity, title, attack = judged
            way = act.outcome.split(" ")[0]
            if way in ("refused", "failed"):
                severity, title = _LOWER[severity], f"{title}, {way}"
            groups.setdefault((severity, title, attack, act.client, act.server, act.account), []).append(act)
    for (severity, title, attack, client, server, account), told in groups.items():
        first = told[0]
        more = f"; +{len(told) - 1:,} more" if len(told) > 1 else ""
        if first.sealed:
            sent, back = sizes.get(first.packet, (0, 0))
            shown = f"{sent:,} bytes in {first.namespace or 'an unnamed namespace'}, "
            shown += f"answered with {back:,} bytes, as Win32_Process.Create is{more}" if back == _PROCESS_ANSWER else f"{first.outcome}{more}"
        else:
            shown = (f'"{shortened(first.text)}"' if first.text else first.what) + f", {first.outcome}{more}"
        yield {
            "severity": severity, "summary": title, "src": client, "dst": server, "ts": first.ts, "packet": first.packet,
            **({"attack": attack} if severity != "low" else {}), "details": shown + (f"; as {account}" if account else ""),
            "evidence": [f"packet {act.packet:,}: {act.what}" + (f' "{shortened(act.text)}"' if act.text else "") + f", {act.outcome}"
                         for act in told[:100]]}
    for row in sessions:
        ends = {"src": row.client, "dst": row.server, "ts": row.first_seen}
        if row.answered_count and is_outside(row.client, row.server):
            yield {"severity": "high", "summary": "WMI calls from the internet", "attack": "T1133", **ends,
                   "details": f"{plural(row.answered_count, 'call')} answered" + (f", as {row.account}" if row.account else "")}
        elif row.refused_count and not row.answered_count:
            yield {"severity": "low", "summary": "WMI calls refused", **ends,
                   "details": f"{plural(row.refused_count, 'call')}, access denied" + (f", as {row.account}" if row.account else "")}
    reached: dict[str, dict[str, Optional[float]]] = {}
    for row in sessions:
        if row.answered_count and is_private_ip(row.server):
            reached.setdefault(row.client, {}).setdefault(row.server, row.first_seen)
    for client, servers in reached.items():
        if len(servers) >= LATERAL_HOSTS:
            yield {
                "severity": "warning", "summary": "WMI calls to many computers", "src": client, "dst": "", "attack": "T1047",
                "ts": min((ts for ts in servers.values() if ts is not None), default=None), "evidence": sorted(servers),
                "details": f"{plural(len(servers), 'computer')}: {some(sorted(servers), 4)}. A management server does this too."}


def _joined(rows: dict[tuple[str, str, str], WmiSession]) -> list[WmiSession]:
    """Without the rows of calls that came before their account was named."""
    named = Counter((client, server) for client, server, account in rows if account)
    out = []
    for (client, server, account), row in rows.items():
        if not account and named[(client, server)] == 1:
            into = next(other for (of, at, name), other in rows.items() if (of, at) == (client, server) and name)
            for name in ("call_count", "sealed_count", "refused_count", "answered_count"):
                setattr(into, name, getattr(into, name) + getattr(row, name))
            into.computer, into.namespaces = into.computer or row.computer, list(dict.fromkeys(row.namespaces + into.namespaces))
            for name, best in (("first_seen", min), ("last_seen", max)):
                setattr(into, name, best((ts for ts in (getattr(into, name), getattr(row, name)) if ts is not None), default=None))
            continue
        out.append(row)
    return sorted(out, key=lambda row: (row.first_seen or 0.0, row.client, row.server, row.account))


@fan_out
@memoize_analysis
def analyze_wmic(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> WmicSummary:
    if show_status:
        return run_with_busy_status(path, True, "WMI", analyze_wmic, path, show_status=False, packets=packets, meta=meta)

    calls, lines = (call_with_packet_view(analyze, path, packets=packets, meta=meta, show_status=False)
                    for analyze in (analyze_rpc, analyze_command_lines))
    read = _Reader()
    for call in calls.wmi_calls:
        try:
            read.read(call)
        except (struct.error, ValueError, IndexError):
            continue
    sessions = _joined(read.sessions)
    commands = [command for command in lines.commands if _WMIC_RE.search(command.text)]
    told = command_findings([replace(one, text=shortened(one.text), decoded=shortened(one.decoded)) for one in commands])
    times = [ts for ts in (*(row.first_seen for row in sessions), *(row.last_seen for row in sessions),
                           *(one.ts for one in commands)) if ts is not None]
    return WmicSummary(
        path=path, sessions=sessions, acts=read.acts, commands=commands,
        detections=[*_findings(sessions, read.acts, calls.wmi_calls), *({**item, "from": "Commands"} for item in told)],
        errors=list(dict.fromkeys(error for part in (calls, lines) for error in part.errors)),
        first_seen=min(times, default=None), last_seen=max(times, default=None),
    )
