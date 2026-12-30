"""WMI: who had which computer do what through Windows Management
Instrumentation, what came of it, and what the two did next.

The calls come over DCOM and are read by :mod:`pcapper.rpc`; here is what they
say: the namespace that a client opens, the methods it calls with their
parameters (:mod:`pcapper.wmi_objects`), what it writes and deletes, what it
asks for and how much it is told. Of a sealed call there remain which operation
it is, its size, and what follows: a client that reads a program's output over
SMB has started one, and so has one that lets the registry hand it over.
Requests over WinRM come from :mod:`pcapper.winrm`, command lines that use WMI,
and what a command does, from :mod:`pcapper.command_lines`."""

from __future__ import annotations

import base64
import binascii
import re
import struct
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional
from uuid import UUID

from .command_lines import CommandLine, analyze_command_lines, besides, command_findings, commands_in, decoded_command
from .ndr import texts_in, variants_in
from .pcap_cache import PcapMeta
from .progress import run_with_busy_status
from .rpc import analyze_rpc
from .rpc_names import WMI_INTERFACES, operation
from .rpc_wire import ANSWERED, RpcCall
from .smb import analyze_smb, is_disk_admin_share
from .tcp import analyze_tcp
from .transport import exchanges, searchers
from .utils import (
    LATERAL_HOSTS,
    call_with_packet_view,
    fan_out,
    format_bytes_as_mb,
    format_duration,
    ip_object,
    is_outside,
    is_private_ip,
    memoize_analysis,
    plural,
    safe_float,
    some,
    whole_number,
)
from .winrm import WinrmSummary, WmiRequest, analyze_winrm, shortened
from .wmi_objects import ClassPart, WmiObject, objects_in, packed_objects

_USES_WMI = re.compile(
    r"\bwmic(?:\.exe)?[ \t]|\b(?:Get|Invoke|Set|Remove|Register)-(?:Wmi|Cim)[A-Z][a-z]+|\bwinmgmts:|\[wmi(?:class|searcher)?\]", re.IGNORECASE)
_PATH = re.compile(r"(?:[^:\"]*:)?([A-Za-z_]\w*)(?:[.=](.*))?", re.DOTALL)  # \\HOST\root\cimv2:Win32_Service.Name="Spooler"
# The last form takes a text that never ends as a whole, instead of trying each quotation mark in it.
_KEY = re.compile(r'(?:\b(\w{1,128})=)?"((?:[^"\\]|\\.)*)"|\b(\w{1,128})=(\d+)|"(?:[^"\\]|\\.)*')
_ASKED_CLASS = re.compile(r"\bISA\s+[\"'](\w+)|\bfrom\s+(\w+)|\bOF\s*\{(?:[^}:\"']*:)?(\w+)", re.IGNORECASE)
_ONE_NAMED = re.compile(r"\bwhere\b.*\b(?:name|sid)\s*=", re.IGNORECASE | re.DOTALL)
_ASKING = re.compile(r"(?:Get|Enum|Check|Is|Find|Ping)[A-Z]|Interrogate")  # methods that change nothing
_REFUSED = frozenset({0x80041003, 0x80070005, 0x80041064})  # access denied, twice; local logons only
_RESULTS = {  # WBEMSTATUS (MS-WMI 2.2.11) and Windows
    0x80041001: "failed", 0x80041002: "not found", 0x80041003: "access denied", 0x80041005: "a parameter of the wrong kind",
    0x80041008: "wrong parameter",
    0x8004100C: "not supported", 0x8004100E: "no such namespace", 0x80041010: "no such class", 0x80041013: "its provider failed to load",
    0x80041017: "wrong query", 0x80041019: "it exists already", 0x80041032: "cancelled", 0x80041064: "local logons only",
    0x80070005: "access denied", 0x800706BA: "server not reachable",
}
# What the methods of a class return, by the class's own definition in Windows (the qualifiers ValueMap and Values).
_RETURNS = {
    "win32_process": {2: "access denied", 3: "a right is missing", 8: "unknown failure", 9: "no such path", 21: "wrong parameter"},
    "win32_service": {1: "not supported", 2: "access denied", 3: "other services depend on it", 5: "it takes no such order now", 6: "not active",
                      7: "no answer in time", 8: "unknown failure", 9: "no such path", 10: "it runs already", 14: "disabled", 15: "its logon failed",
                      16: "marked for deletion", 21: "wrong parameter", 22: "no such account", 23: "it exists already"},
    "win32_scheduledjob": {1: "not supported", 2: "access denied", 8: "unknown failure", 9: "no such path", 21: "wrong parameter",
                           22: "the service isn't started"},
    "win32_shadowcopy": {1: "access denied", 2: "wrong parameter", 3: "no such volume", 4: "volume not supported", 6: "no room for it",
                         7: "volume in use", 8: "too many already", 9: "another one is being made"},
    "win32_nteventlogfile": {8: "a right is missing", 21: "wrong parameter"},
    "stdregprov": {2: "not found", 5: "access denied", 87: "wrong parameter"},
}
_PROCESS_ANSWER = 1160  # bytes: the size of the answer to Win32_Process.Create never changes
_HIVES = {0x80000000: "HKCR", 0x80000001: "HKCU", 0x80000002: "HKLM", 0x80000003: "HKU", 0x80000005: "HKCC"}
_AUTORUN = re.compile(r"\\CurrentVersion\\Run(?:Once)?(?::|$)", re.IGNORECASE)

# What the objects of a class tell whoever asks for them.
_ABOUT = {name: about for about, names in (
    ("programs that run", "win32_process cim_process"),
    ("services", "win32_service win32_baseservice cim_service"),
    ("drivers", "win32_systemdriver win32_pnpsigneddriver"),
    ("the computer, its domain and user", "win32_computersystem cim_computersystem"),
    ("version of Windows", "win32_operatingsystem cim_operatingsystem"),
    ("hardware, real or virtual", "win32_computersystemproduct win32_bios win32_baseboard win32_systemenclosure win32_processor "
     "win32_physicalmemory win32_videocontroller win32_diskdrive msacpi_thermalzonetemperature"),
    ("accounts and groups", "win32_account win32_useraccount win32_systemaccount win32_group win32_groupuser"),
    ("who is logged on", "win32_loggedonuser win32_logonsession win32_sessionprocess"),
    ("who logged on before", "win32_networkloginprofile win32_userprofile"),
    ("network settings", "win32_networkadapterconfiguration win32_networkadapter msft_netipaddress msft_netadapter msft_dnsclientserveraddress"),
    ("routes", "win32_ip4routetable win32_ip4persistedroutetable msft_netroute"),
    ("open connections", "msft_nettcpconnection msft_netudpendpoint"),
    ("shares and who uses them", "win32_share win32_connectionshare win32_networkconnection win32_mappedlogicaldisk win32_serverconnection "
     "win32_serversession msft_smbshare msft_smbconnection msft_smbsession msft_smbmapping"),
    ("disks", "win32_logicaldisk win32_volume win32_diskpartition msft_disk msft_volume msft_partition"),
    ("updates installed", "win32_quickfixengineering"),
    ("programs installed", "win32_product win32_installedwin32program win32_installedstoreprogram"),
    ("security software", "antivirusproduct antispywareproduct firewallproduct"),
    ("Microsoft Defender", "msft_mppreference msft_mpcomputerstatus msft_mpthreat msft_mpthreatdetection"),
    ("firewall", "msft_netfirewallrule msft_netfirewallprofile"),
    ("programs that start by themselves", "win32_startupcommand"),
    ("scheduled tasks", "win32_scheduledjob msft_scheduledtask ps_scheduledtask"),
    ("event logs", "win32_ntlogevent win32_nteventlogfile"),
    ("shadow copies", "win32_shadowcopy win32_shadowstorage"),
    ("files", "cim_datafile win32_directory cim_directory cim_logicalfile"),
    ("registry", "stdregprov"),
    ("the domain and its controllers", "win32_ntdomain"),
    ("computers of the domain", "ds_computer"),
    ("accounts of the domain", "ds_user ds_group"),
    ("environment variables", "win32_environment"),
    ("BitLocker", "win32_encryptablevolume"),
    ("Remote Desktop", "win32_terminalservicesetting win32_tsgeneralsetting win32_terminalservice"),
    ("printers", "win32_printer win32_tcpipprinterport win32_printerdriver win32_printjob"),
    ("whether other hosts answer a ping", "win32_pingstatus"),
    ("event subscriptions", "__eventfilter __eventconsumer __filtertoconsumerbinding commandlineeventconsumer activescripteventconsumer "
     "logfileeventconsumer nteventlogeventconsumer smtpeventconsumer"),
    ("namespaces", "__namespace"),
    ("classes", "meta_class"),
) for name in names.split()}
_ABOUT_KINDS = (("win32_perf", "load and other counters"), ("msvm_", "virtual machines of Hyper-V"), ("sms_", "Configuration Manager"),
                ("ccm_", "Configuration Manager"), ("microsoftdns_", "zones and names of a DNS server"))
# Questions worth a look by themselves: what they are about, title, technique.
_TELLING_QUESTIONS = {
    "accounts and groups": ("Accounts listed over WMI", "T1087.001"),
    "accounts of the domain": ("Accounts listed over WMI", "T1087.002"),
    "security software": ("Security software asked for over WMI", "T1518.001"),
}

# Methods that change a computer: class, beginning of the name, grade, title, technique.
_METHODS: tuple[tuple[str, str, str, str, str], ...] = (
    ("win32_service", "create", "high", "Service created over WMI", "T1543.003"),
    ("win32_service", "startservice", "warning", "Service started over WMI", "T1569.002"),
    ("win32_service", "stopservice", "warning", "Service stopped over WMI", "T1489"),
    ("win32_service", "delete", "warning", "Service deleted over WMI", "T1489"),
    ("win32_service", "change", "warning", "Service changed over WMI", "T1543.003"),
    ("win32_scheduledjob", "create", "high", "Scheduled job created over WMI", "T1053.002"),
    ("ps_scheduledtask", "register", "high", "Scheduled task created over WMI", "T1053.005"),
    ("ps_scheduledtask", "startby", "warning", "Scheduled task run over WMI", "T1053.005"),
    ("win32_product", "install", "warning", "Program installed over WMI", "T1218.007"),
    ("win32_product", "uninstall", "warning", "Program removed over WMI", ""),
    ("win32_shadowcopy", "create", "warning", "Shadow copy created over WMI", "T1003.003"),
    ("stdregprov", "set", "warning", "Registry changed over WMI", "T1112"),
    ("stdregprov", "create", "warning", "Registry changed over WMI", "T1112"),
    ("stdregprov", "delete", "warning", "Registry changed over WMI", "T1112"),
    ("win32_operatingsystem", "reboot", "high", "Shutdown ordered over WMI", "T1529"),
    ("win32_operatingsystem", "shutdown", "high", "Shutdown ordered over WMI", "T1529"),
    ("win32_operatingsystem", "win32shutdown", "high", "Shutdown ordered over WMI", "T1529"),
    ("win32_nteventlogfile", "clear", "high", "Event log cleared over WMI", "T1685.005"),
    ("win32_share", "create", "warning", "Share created over WMI", ""),
    ("msft_smbshare", "createshare", "warning", "Share created over WMI", ""),
    ("msft_netfirewallrule", "disable", "warning", "Firewall changed over WMI", "T1686.003"),
    ("msft_netfirewallrule", "enable", "warning", "Firewall changed over WMI", "T1686.003"),
    ("win32_useraccount", "rename", "warning", "Account changed over WMI", "T1098"),
)
_LIKE_SERVICES = frozenset({"win32_baseservice", "win32_systemdriver", "win32_terminalservice"})  # with the same methods
_SUBSCRIPTION = "WMI event subscription written"
_SUBSCRIBES = re.compile(r"__(?:EventFilter|FilterToConsumerBinding|\w*TimerInstruction)|\w*EventConsumer", re.IGNORECASE)
# Other objects that somebody writes: grade, title, technique.
_WRITTEN = (
    (re.compile(r"__(?:Win32Provider|\w*ProviderRegistration)", re.IGNORECASE), "warning", "WMI provider registered", "T1546.003"),
    (re.compile(r"Win32_UserAccount", re.IGNORECASE), "warning", "Account changed over WMI", "T1098"),
    (re.compile(r"MSFT_Net(?:FirewallRule|FirewallProfile|\w+Filter)", re.IGNORECASE), "warning", "Firewall changed over WMI", "T1686.003"),
)
# The properties that say what an object of a subscription does.
_TELLING = ("CommandLineTemplate", "ExecutablePath", "ScriptFileName", "ScriptText", "Query", "Consumer", "CommandLine", "Name")
_ROW = ("displayName", "Name", "Caption", "Version", "ProcessId", "CommandLine", "PathName", "State", "UserName", "Domain", "Model", "HotFixID",
        "IPAddress", "Description", "SerialNumber", "DeviceID", "Message")  # the first of these stand for a row
_MOST_ROWS, _MOST_VALUES = 20, 4  # kept of each question
_LOWER = {"critical": "high", "high": "warning", "warning": "low", "low": "low"}

# What follows a call that runs something.
_SOON = 60.0  # seconds within which the client fetches what the program wrote ...
_AT_ONCE = 10.0  # ... and the computer calls another host
_OUTPUT = re.compile(r"\d?>>?\s*\"?([^\s\"&|<>]+)")  # where a command line sends what it writes
_WMIEXEC = re.compile(r"__\d{10}(?:\.\d{1,9})?")  # how wmiexec of Impacket names that file
_CODE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_BACK_TO_A_SHARE = re.compile(r">\s*\\\\127\.0\.0\.1\\", re.IGNORECASE)
# How tools wrap a command whose output they want: that says nothing of what it does.
_WRAPPED = re.compile(r"cmd(?:\.exe)?\s+/q\s+/c\s+(\S.*?)\s*\d?>>?\s*(?:\"[^\"<>|]+\"|[^\s\"&|<>]+)\s*(?:\d>&\d)?\s*", re.IGNORECASE | re.DOTALL)
_LONGEST_WRAPPED = 8192
# The way of NetExec and wmiexec-RegOut: files, a value of the registry, and what makes Base64 of the output.
_FILE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|&*?,;()]+")
_KEY_PATH = re.compile(r"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER):?\\+([^\s\"':]+)", re.IGNORECASE)
_TO_BASE64 = re.compile(r"\bcertutil(?:\.exe)?[\"']?\s[^\r\n]{0,40}[-/]encodehex\b|\bToBase64String\b", re.IGNORECASE)
_VALUE_READ = re.compile(r"Get\w+Value", re.IGNORECASE)
_WHILE, _MOST_HELPERS = 600.0, 200  # seconds and calls that such an exchange takes at most
# What commands_in() calls a command by the way it is started, which WMI is itself.
_JUST_STARTED = frozenset({
    "Impacket-style remote command", "WMI process creation command", "Windows shell command", "PowerShell command", "Encoded PowerShell command",
    "Invoke-Expression command", "Base64 decoding command", "Unix shell command", "Rundll32 command"})
_LOGON_PORTS = frozenset({53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269})  # at a domain controller, for the client's logon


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
    over: str = "DCOM"  # or WinRM
    decoded: str = ""  # what an encoded command says
    about: str = ""  # what the answer to a question tells
    row_count: Optional[int] = None  # of the answer; None: not known
    rows: list[str] = field(default_factory=list)  # the first of them
    starts: bool = False  # a program
    serves: int = 0  # the packet of another command, whose output this one only hands on or clears away
    followed: list[str] = field(default_factory=list)  # what the two hosts did next
    # The parameters, for the judgement: they may hold passwords.
    values: dict[str, Any] = field(default_factory=dict, repr=False, metadata={"export": False})
    results: dict[str, Any] = field(default_factory=dict, repr=False, metadata={"export": False})


@dataclass
class WmiSession:
    """What one account did at one computer."""

    client: str
    server: str
    account: str
    computer: str = ""  # the client's name for itself
    process: Optional[int] = None  # the number of the client's program, as it says
    process_started: Optional[float] = None
    server_name: str = ""  # what the server calls itself
    server_addresses: list[str] = field(default_factory=list)  # others that it has
    namespaces: list[str] = field(default_factory=list)
    call_count: int = 0
    sealed_count: int = 0
    refused_count: int = 0
    answered_count: int = 0
    over: str = "DCOM"
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class WmiSummary:
    path: Path
    sessions: list[WmiSession] = field(default_factory=list)
    acts: list[WmiAct] = field(default_factory=list)
    commands: list[CommandLine] = field(default_factory=list)  # that use WMI
    sealed_winrm_count: int = 0  # sessions of WinRM that nobody can tell the use of
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# ---- what the calls say -------------------------------------------------------------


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


def _fell_through(act: WmiAct) -> bool:
    return act.outcome.startswith(("refused", "failed"))


def _handed(answer: bytes) -> str:
    """The object that an answer hands out, as the calls to it name it
    (OBJREF, MS-DCOM 2.2.18)."""
    at = answer.find(b"MEOW")
    if at < 0 or len(answer) < at + 64 or answer[at + 4] not in (1, 2, 8):
        return ""
    return str(UUID(bytes_le=answer[at + 48 : at + 64]))


def _reached_at(answer: bytes) -> list[str]:
    """The names and addresses at which a server says that its object can be
    reached (DUALSTRINGARRAY, MS-DCOM 2.2.19)."""
    at = answer.find(b"MEOW")
    begin = {1: 64, 2: 80, 8: 68}.get(answer[at + 4]) if 0 <= at < len(answer) - 84 else None
    if begin is None:
        return []
    _count, security = struct.unpack_from("<HH", answer, at + begin)
    text = answer[at + begin + 4 : at + begin + 4 + 2 * security].decode("utf-16-le", errors="replace")
    return [entry[1:].partition("[")[0] for entry in text.split("\0") if entry[:1] == "\x07" and entry[1:].isprintable()]


def _object_named(path: str) -> tuple[str, str]:
    """(class, which one) of an object's path."""
    found = _PATH.match(path)
    if found is None:
        return "", ""
    keys = [key for key in _KEY.findall(found[2] or "") if any(key)]
    named = next((value for key, value, _key, _number in keys if key.lower() == "name" and value), "")
    return found[1], named or ", ".join(value or number for _name, value, _key, number in keys)


def _plain(value: object) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        if len(value) > 8 and all(isinstance(item, int) for item in value):
            return f"{len(value):,} numbers"
        return ", ".join(map(_plain, value[:8])) + (f" +{len(value) - 8:,}" if len(value) > 8 else "")
    return str(value)


def _listed(values: dict[str, Any], most: int = 12) -> str:
    """The properties that hold something, by name."""
    told = [f"{name} {_plain(value)}" for name, value in values.items() if isinstance(value, (str, int, float, list)) and value not in ("", [])]
    return ", ".join(told[:most])


def _registry(values: dict[str, Any]) -> str:
    """The key, its value and what is written there."""
    hive = whole_number(str(values.get("hDefKey")))
    text = f"{_HIVES.get(hive, 'a hive')}\\" if hive is not None else "HKLM\\"
    text += str(values.get("sSubKeyName") or "")
    if values.get("sValueName") is not None:
        text += f": {values['sValueName'] or '(default)'}"
    data = next((values[name] for name in ("sValue", "uValue") if values.get(name) is not None), None)
    return text if data is None else f"{text} = {_plain(data)}"


def _about(name: str) -> str:
    name = name.lower()
    return _ABOUT.get(name) or next((about for start, about in _ABOUT_KINDS if name.startswith(start)), "")


def _asked_class(act: WmiAct) -> str:
    """The class whose objects a question is about."""
    if act.what in ("query", "events asked for"):
        found = _ASKED_CLASS.search(act.text)
        return next((name for name in found.groups() if name), "") if found else ""
    return _object_named(act.text)[0]


def _row(one: WmiObject) -> str:
    """What a row says, by the properties that tell most."""
    given = {name: value for name, value in one.values.items() if value not in (None, "", [])}
    names = [name for name in _ROW if name in given] or list(given)
    if len(given) <= _MOST_VALUES:
        names = list(given)  # the query chose them
    return _listed({name: given[name] for name in names[:_MOST_VALUES]})


def _set_call(act: WmiAct, name: str, method: str, which: str, values: dict[str, Any]) -> None:
    """What a call of a method does."""
    act.what, act.values = f"{name}.{method}", values
    command = values.get("CommandLine")
    act.starts = method.lower() == "create" and (name.lower() == "win32_process" or isinstance(command, str))
    act.asks = bool(_ASKING.match(method))
    if isinstance(command, str):
        act.text, act.decoded = command, decoded_command(command)
    elif name.lower() == "stdregprov":
        act.text = _registry(values)
    else:
        given = _listed(values)
        act.text = f"{which}: {given}" if which and given else which or given
    act.about = _about(name) if act.asks else ""


def _set_result(act: WmiAct, values: dict[str, Any]) -> None:
    """What a method gave back."""
    act.results = values
    code, number = (whole_number(str(values.get(name))) for name in ("ReturnValue", "ProcessId"))
    if code == 0:
        act.outcome = f"started as process {number}" if act.starts else "done"
    elif code is not None:
        known = _RETURNS.get("win32_service" if _class_of(act) in _LIKE_SERVICES else _class_of(act), {})
        act.outcome = f"failed ({known.get(code, f'error {code}')})"
    if act.asks and (told := _listed({name: value for name, value in values.items() if name != "ReturnValue"})):
        act.rows = [told]


def _class_of(act: WmiAct) -> str:
    return act.what.partition(".")[0].lower()


def _holds(thing: WmiObject) -> str:
    """What an object of WMI holds, by the property that tells most."""
    return next((value for name in _TELLING if isinstance(value := thing.values.get(name), str) and value), "") or (
        "" if thing.is_class else _listed(thing.values, _MOST_VALUES))


class _Reader:
    def __init__(self) -> None:
        self.sessions: dict[tuple[str, str, str], WmiSession] = {}
        self.acts: list[WmiAct] = []
        self._spaces: dict[tuple[str, str], str] = {}  # (server, object) -> its namespace
        self._last: dict[tuple[str, str], str] = {}  # (client, server) -> the namespace opened last
        self._clients: dict[tuple[str, str], tuple[str, int, Optional[float]]] = {}
        self._servers: dict[str, list[str]] = {}
        self._waits: dict[tuple[str, str], WmiAct] = {}  # (server, object) -> the call whose answer that object hands out
        self._asked: dict[tuple[str, str], deque[WmiAct]] = defaultdict(lambda: deque(maxlen=16))
        self._classes: dict[tuple[str, str], dict[bytes, ClassPart]] = defaultdict(dict)

    def read(self, call: RpcCall) -> None:
        kind, name, ends = WMI_INTERFACES.get(call.interface, ""), operation(call.interface, call.opnum), (call.client, call.server)
        if kind == "IWbemObjectSink":  # the server calls back with the answer
            if name == "Indicate" and not call.sealed:
                self._rows((call.server, call.client), call.object, call.request, 32)
            return
        outcome = _outcome(call)
        if not call.sealed:
            if name.startswith("SetClientInfo"):
                self._introduced(call, name)
            elif name == "NTLMLogin" and (told := texts_in(call.request[32:])):
                space = re.sub(r"^(?:\\\\|//)[^\\/]+[\\/]", "", told[0]).replace("/", "\\")
                self._last[ends] = space
                if made := _handed(call.response):
                    self._spaces[(call.server, made)] = space
                    self._servers.setdefault(call.server, _reached_at(call.response))
            elif name == "OpenNamespace" and (words := variants_in(call.request[32:])) and (made := _handed(call.response)):
                self._spaces[(call.server, made)] = f"{self._space(call)}\\{words[0]}".strip("\\")
        self._session(call, outcome)
        if kind == "IWbemServices" and name != "OpenNamespace":
            self._act(call, name.removesuffix("Async"), outcome)
        elif name in ("GetSmartEnum", "Clone") and (made := _handed(call.response)) and (act := self._whose(ends, call.object, [])):
            self._waits[(call.server, made)] = act
        elif name == "Next" and not call.sealed:
            self._rows(ends, call.object, call.response, 16 if kind == "IEnumWbemClassObject" else 8)
        elif name == "GetResultObject" and (act := self._waits.get((call.server, call.object))) and (told_back := objects_in(call.response)):
            _set_result(act, told_back[0].values)

    def _space(self, call: RpcCall) -> str:
        return self._spaces.get((call.server, call.object)) or self._last.get((call.client, call.server), "")

    def _introduced(self, call: RpcCall, name: str) -> None:
        """The client's name for its computer, and its program: a number, and
        in the newer form when it was started (MS-WMI 3.1.4.8)."""
        told, extended = texts_in(call.request[32:]), name.endswith("Ex")
        if told and len(call.request) == call.request_size:
            number, = struct.unpack_from("<I", call.request, len(call.request) - (16 if extended else 8))
            started = int.from_bytes(call.request[-12:-4], "little") / 1e7 - 11_644_473_600 if extended else None
            self._clients[(call.client, call.server)] = (told[0], number, started)

    def _session(self, call: RpcCall, outcome: str) -> None:
        row = self.sessions.setdefault((call.client, call.server, call.account), WmiSession(call.client, call.server, call.account))
        if not row.computer and (known := self._clients.get((call.client, call.server))):
            row.computer, row.process, row.process_started = known
        if not row.server_name and (reached := self._servers.get(call.server)):
            row.server_name = next((one for one in reached if ip_object(one) is None), "")
            row.server_addresses = [one for one in reached if ip_object(one) is not None and one != call.server]
        row.call_count += 1
        row.sealed_count += call.sealed
        row.refused_count += outcome.startswith("refused")
        row.answered_count += call.answered_ts is not None and not outcome.startswith("refused")
        if (space := self._space(call)) and space not in row.namespaces and len(row.namespaces) < 100:
            row.namespaces.append(space)
        for ts in (call.ts, call.answered_ts):
            if ts is not None:
                row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
                row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)

    def _act(self, call: RpcCall, name: str, outcome: str) -> None:
        act = WmiAct(call.client, call.server, call.account, "", outcome=outcome, namespace=self._space(call), sealed=call.sealed,
                     packet=call.packet, ts=call.ts)
        words = [] if call.sealed else variants_in(call.request[32:])
        thing, which = _object_named(words[0]) if words else ("", "")
        if name == "ExecMethod":
            act.what = "a method"
            if len(words) > 1:
                given = next((item for item in objects_in(call.request) if not item.is_class), None)
                _set_call(act, thing, words[1], which, given.values if given else {})
                if not given and call.request_size > len(call.request):
                    act.text = "its parameters are cut"
                if answer := next(iter(objects_in(call.response)), None):
                    _set_result(act, answer.values)
        elif name in ("PutInstance", "PutClass"):
            act.what = "class written" if name == "PutClass" else "object written"
            if written := next(iter(objects_in(call.request)), None):
                act.what, act.text = f"{written.name} {'class ' if name == 'PutClass' else ''}written", _holds(written)
                act.values = written.values
                if name == "PutClass" and written.parents:
                    act.text = f"derived from {written.parents[0]}"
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
        if act.asks and not act.about:
            act.about = _about(_asked_class(act))
        if made := "" if call.sealed else _handed(call.response):
            self._waits[(call.server, made)] = act
        if act.asks and act.what != "read":
            self._asked[(call.client, call.server)].append(act)
        self.acts.append(act)

    def _whose(self, ends: tuple[str, str], handed: str, rows: list[WmiObject]) -> Optional[WmiAct]:
        """The question that rows answer: by the object that handed them out,
        else the last one about objects of their class."""
        if act := self._waits.get((ends[1], handed)):
            return act
        names = {name.lower() for one in rows for name in (one.name, *one.parents)}
        return next((act for act in reversed(self._asked[ends]) if not names or _asked_class(act).lower() in names), None)

    def _rows(self, ends: tuple[str, str], handed: str, data: bytes, count_at: int) -> None:
        """An answer with rows; ``count_at``: where their number stands."""
        rows = packed_objects(data, self._classes[ends]) or objects_in(data)
        act = self._whose(ends, handed, rows)
        if act is None or len(data) < count_at + 4:
            return
        count = int.from_bytes(data[count_at : count_at + 4], "little")
        act.row_count = (act.row_count or 0) + (count if len(rows) <= count <= 100_000 else len(rows))
        act.rows += [told for one in rows[: _MOST_ROWS - len(act.rows)] if (told := _row(one))]


# ---- over WinRM ---------------------------------------------------------------------


def _over_winrm(summary: WinrmSummary) -> tuple[list[WmiSession], list[WmiAct]]:
    """Its sessions for WMI, and what was asked of it in clear."""
    sessions = [WmiSession(
        row.client, row.server, row.account, call_count=row.request_count, sealed_count=0 if row.clear_count else row.request_count,
        refused_count=row.refused_count, answered_count=row.accepted_count, over="WinRM", first_seen=row.first_seen, last_seen=row.last_seen,
        namespaces=list(dict.fromkeys(
            one.namespace for one in summary.wmi if (one.client, one.server) == (row.client, row.server) and one.namespace)),
    ) for row in summary.sessions if row.use in ("WMI", "CIM")]
    return sessions, [_asked_over_winrm(one) for one in summary.wmi]


def _asked_over_winrm(one: WmiRequest) -> WmiAct:
    act = WmiAct(one.client, one.server, one.account, "", outcome=one.outcome, namespace=one.namespace, packet=one.packet, ts=one.ts, over="WinRM")
    if one.is_method:
        _set_call(act, one.name, one.action, one.text, dict(one.values))
        _set_result(act, one.results)
    elif one.action in ("Put", "Create"):
        act.what, act.text = f"{one.name} written", one.text
    elif one.action == "Delete":
        act.what, act.text = f"{one.name} deleted", one.text
    else:
        query = one.name == "*"
        act.asks, act.what = True, "query" if query else "read" if one.action == "Get" else "objects listed"
        act.text = one.text if query else one.name + (f" {one.text}" if one.text else "")
        act.about = _about(_asked_class(act) if query else one.name)
    return act


# ---- what the two hosts did next -----------------------------------------------------


def _runs(act: WmiAct) -> bool:
    """Whether a call starts a program, or may do so."""
    return (act.starts or act.sealed and act.what == "a method") and act.ts is not None and not _fell_through(act)


def _follow(acts: list[WmiAct], smb: Any, tcp: Any) -> None:
    """Tell with a call that ran something what came right after it: the client
    fetches the output or talks to the program through a pipe, the computer
    calls a host where it never was before."""
    files: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for item in smb.files:
        files[(str(item.client_ip), str(item.server_ip))].append(item)
    for items in files.values():
        items.sort(key=lambda item: item.ts)
    first: dict[tuple[str, str, int], tuple[float, str]] = {}
    at_controllers: set[str] = set()
    for talk in exchanges(tcp.conversations, searchers(tcp.detections)):
        if talk.first_seen is None:
            continue
        key = (talk.client, talk.server, talk.server_port)
        if key not in first or talk.first_seen < first[key][0]:
            first[key] = (talk.first_seen, talk.outcome)
        if talk.server_port in (88, 389):
            at_controllers.add(talk.server)
    calls: dict[str, list[tuple[float, str, int, str]]] = defaultdict(list)
    for (host, peer, port), (ts, outcome) in first.items():
        if outcome not in ("open before", "one side only"):
            calls[host].append((ts, peer, port, outcome))
    ends_at: dict[tuple[str, str], float] = {}  # by pair: when the next one runs
    for act in sorted((act for act in acts if _runs(act)), key=lambda act: -(act.ts or 0.0)):
        pair, begun = (act.client, act.server), act.ts or 0.0
        until = min(begun + _SOON, ends_at.get(pair, float("inf")))
        ends_at[pair] = begun
        items = files.get(pair, [])
        after = [item for item in items[bisect_right([item.ts for item in items], begun) :] if item.ts <= until]
        written = {item.filename.lower() for item in items if item.action == "Write"}
        act.followed += [*_output_read(act, after, written, smb.sessions), *_pipes_used(act, after)]
        for ts, peer, port, outcome in sorted(calls.get(act.server, ())):
            if begun < ts <= begun + _AT_ONCE and (peer == act.client or port not in _LOGON_PORTS and peer not in at_controllers):
                act.followed.append(f"{format_duration(ts - begun)} later {act.server} opened a connection to {peer}:{port}, the first one there"
                                    + (f", {outcome}" if outcome != "answered" else ""))


def _names_in(act: WmiAct) -> set[str]:
    """The files, but no programs, and the keys of the registry that a call names."""
    text = f"{act.text}\n{act.decoded}"
    if _class_of(act) == "stdregprov":
        return {str(act.values.get("sSubKeyName") or "").lower()} - {""}
    files = {name.lower().rstrip(".") for name in _FILE.findall(text)}
    return {name for name in files if not name.endswith((".exe", ".dll"))} | {key.lower().rstrip("\\") for key in _KEY_PATH.findall(text)}


def _read_text(value: str) -> str:
    """The first line of what Base64 holds, else the text as it is."""
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        data = b""
    text = data.decode("utf-16", errors="replace") if data[:2] == b"\xff\xfe" or data[1:8:2] == bytes(3) else data.decode("utf-8", errors="replace")
    if not text or sum(letter.isprintable() or letter in "\r\n\t" for letter in text) < 0.9 * len(text):
        text = value
    return shortened(next((line for line in text.splitlines() if line.strip()), ""))


def tells_of(acts: Iterable[WmiAct], row: dict[str, Any]) -> bool:
    """Whether a finding about a command line on the wire is about one that a
    call of WMI carries: that is told here, with its account and result."""
    return any(act.starts and act.ts is not None and (row.get("src"), row.get("dst")) == (act.client, act.server)
               and abs((safe_float(row.get("ts")) or 0.0) - act.ts) < 0.1 for act in acts)


def _through_the_registry(acts: list[WmiAct]) -> None:
    """NetExec opens no share to get at the output of a command: a second one
    makes Base64 of the file that it was written to, a third puts that into a
    value of the registry, which WMI hands over, and at last all of it is
    deleted. That is one command with its output, not five things done."""
    pairs: dict[tuple[str, str], list[WmiAct]] = defaultdict(list)
    for act in acts:
        pairs[(act.client, act.server)].append(act)
    for told in pairs.values():
        if not any(act.starts and _TO_BASE64.search(f"{act.text}\n{act.decoded}") for act in told):
            continue
        writes = [{name.lower() for name in _OUTPUT.findall(f"{act.text}\n{act.decoded}") if _FILE.fullmatch(name)} for act in told]
        named = [_names_in(act) for act in told]
        for at, act in enumerate(told):
            written = writes[at]
            if not act.starts or act.serves or not written or _fell_through(act):
                continue
            names, helpers = set(written), []
            for next_at in range(at + 1, min(len(told), at + 1 + _MOST_HELPERS)):
                other, own = told[next_at], named[next_at]
                if (other.ts or 0.0) - (act.ts or 0.0) > _WHILE:
                    break
                if own & names and not other.serves and (other.starts or _class_of(other) == "stdregprov"):
                    if written & writes[next_at]:
                        break  # another command that writes there
                    helpers.append(other)
                    names |= own if other.starts else set()
            made = next((one for one in helpers if one.starts and _TO_BASE64.search(f"{one.text}\n{one.decoded}")), None)
            if made is None:
                continue
            for one in helpers:
                one.serves = act.packet
            read = [one for one in helpers if _VALUE_READ.match(one.what.partition(".")[2])]
            output = "".join(str(one.results.get("sValue") or "") for one in read)
            if output:
                since = next(one.ts for one in read if one.results.get("sValue")) or 0.0
                act.followed.append(f'its output "{_read_text(output)}" was read from the registry {format_duration(since - (act.ts or 0.0))} later, '
                                    "as NetExec does")
            else:
                act.followed.append(f"its output was made into Base64 {format_duration((made.ts or 0.0) - (act.ts or 0.0))} later, as NetExec does")


def _output_read(act: WmiAct, after: list[Any], written: set[str], logons: list[Any]) -> Iterator[str]:
    """The file that a command wrote its output to and the client then read. Of
    a sealed call: one that the client reads from an administrative share
    without having put it there, if it deletes it as well or if its name is the
    one that Impacket's wmiexec gives it."""
    wanted = {name.replace("/", "\\").rpartition("\\")[2].lower() for name in _OUTPUT.findall(act.text)} - {"", "nul"}
    items: dict[str, list[Any]] = defaultdict(list)
    for item in after:
        if item.share and is_disk_admin_share(item.share):
            items[item.filename].append(item)
    for name, done in items.items():
        leaf, how = name.rpartition("\\")[2].lower(), {item.action for item in done}
        by_wmiexec = bool(_WMIEXEC.fullmatch(leaf))
        if "Read" not in how or not (leaf in wanted or act.sealed and name.lower() not in written and (by_wmiexec or "Delete" in how)):
            continue
        read = next(item for item in done if item.action == "Read")
        logon = next((one for one in reversed(logons) if (one.client_ip, one.server_ip) == (act.client, act.server) and one.username
                      and one.start_ts <= read.ts), None)
        who = f"{logon.domain}\\{logon.username}" if logon and logon.domain else logon.username if logon else ""
        size = format_bytes_as_mb(sum(item.size for item in done if item.action == "Read"))
        act.starts = True
        yield (f"{format_duration(read.ts - (act.ts or 0.0))} later the client read {'and deleted ' if 'Delete' in how else ''}its output over SMB"
               + (", as Impacket's wmiexec does" if by_wmiexec else "") + f": {read.share.rpartition(chr(92))[2]}\\{name}, {size}"
               + (f", as {who}" if who and who != act.account else ""))


def _pipes_used(act: WmiAct, after: list[Any]) -> Iterator[str]:
    """The pipes that the command names, once the client uses them."""
    text, pipes = f"{act.text}\n{act.decoded}".lower(), defaultdict(list)
    for item in after:
        name = item.filename.lower()
        if len(name) > 4 and item.share and item.share.upper().endswith("\\IPC$") and name in text:
            pipes[item.filename].append(item)
    for name, done in pipes.items():
        sent, got = (sum(item.size for item in done if item.action == action) for action in ("Write", "Read"))
        yield (f"{format_duration(done[0].ts - (act.ts or 0.0))} later the client opened the pipe {name} that the command names: "
               f"{format_bytes_as_mb(sent)} written, {format_bytes_as_mb(got)} read")


# ---- findings -----------------------------------------------------------------------


def _judged(act: WmiAct) -> Optional[tuple[str, str, str]]:
    """(severity, title, technique) of what a call did."""
    if act.starts:
        does = next((one for one in commands_in(f"{act.text}\n{act.decoded}") if one.what not in _JUST_STARTED), None)
        return ("high", f"{does.what} over WMI", does.attack) if does else ("high", "Process started over WMI", "T1047")
    if act.asks:
        return _judged_question(act)
    what = act.what.lower()
    name, _, method = what.partition(".")
    if method:
        return _judged_method("win32_service" if name in _LIKE_SERVICES else name, method, act)
    if what == "a method" and act.sealed:
        return "warning", "WMI method called, sealed", "T1047"
    if what.endswith("written"):
        if _SUBSCRIBES.match(act.what) or act.sealed and act.namespace.lower().endswith("\\subscription"):
            return "high", _SUBSCRIPTION, "T1546.003"
        if what.endswith("class written"):
            return "warning", "Class written over WMI", "T1027.011"
        return next(((severity, title, attack) for names, severity, title, attack in _WRITTEN if names.match(act.what)), None)
    if what.startswith("win32_shadowcopy") and what.endswith("deleted"):
        return "high", "Shadow copies deleted over WMI", "T1490"
    return None


def _judged_question(act: WmiAct) -> Optional[tuple[str, str, str]]:
    known = _TELLING_QUESTIONS.get(act.about)
    if known and act.what in ("query", "objects listed") and not _ONE_NAMED.search(act.text):
        return "warning", *known
    if _class_of(act) == "stdregprov" and re.search(r"(?i)passw|pwd", str(act.values.get("sValueName") or "")):
        return "warning", "Password read from the registry over WMI", "T1552.002"
    return None


def _judged_method(name: str, method: str, act: WmiAct) -> Optional[tuple[str, str, str]]:
    values = act.values
    if name == "msft_mppreference":
        weaker = any(key.startswith("Disable") and str(value).lower() == "true" or key.startswith("Exclusion") and value not in (None, "", [])
                     for key, value in values.items())
        return ("high", "Defender weakened over WMI", "T1685") if weaker and method in ("set", "add") else None
    if name == "win32_terminalservicesetting" and method == "setallowtsconnections":
        return ("warning", "Remote Desktop switched on over WMI", "T1021.001") if str(values.get("AllowTSConnections")) == "1" else None
    if method.startswith("win32shutdown") and str(values.get("Flags")) in ("0", "4", "16", "20"):
        return None  # that logs the user off
    for of, begins, severity, title, attack in _METHODS:
        if name == of and method.startswith(begins):
            if title.startswith("Service changed") and values.get("PathName"):
                return "high", "Service command changed over WMI", attack
            if title.startswith("Service changed") and str(values.get("StartMode")).lower() == "disabled":
                return severity, "Service disabled over WMI", "T1489"
            if of == "stdregprov" and begins == "set" and _AUTORUN.search(act.text):
                return "high", "Autorun entry written over WMI", "T1547.001"
            return severity, title, attack
    return None


def _readable(act: WmiAct) -> str:
    """The command, without what is wrapped around it to get at its output, and
    with what it decodes to in place of the code."""
    if not act.decoded:
        wrapped = _WRAPPED.fullmatch(act.text.strip()) if act.starts and len(act.text) < _LONGEST_WRAPPED else None
        bare = wrapped[1].strip() if wrapped else ""
        return shortened(bare[1:-1] if bare[:1] == "(" and bare[-1:] == ")" else bare or act.text)
    return f"{shortened(_CODE.sub('…', act.text))} that is: {shortened(act.decoded)}"


def _besides(act: WmiAct) -> tuple[str, list[tuple[str, str]]]:
    """What a command does besides what its finding is named after."""
    judged = _judged(act) if act.starts else None
    line = f"{act.text}\n{act.decoded}"
    return besides(line, judged[1].removesuffix(" over WMI"), judged[2]) if judged else ("", [])


def _shown(act: WmiAct, sizes: dict[int, tuple[int, int]]) -> str:
    """One call as a finding tells it."""
    if act.sealed:
        sent, back = sizes.get(act.packet, (0, 0))
        text = f"{sent:,} bytes in {act.namespace or 'an unnamed namespace'}, "
        text += f"answered with {back:,} bytes, as Win32_Process.Create is" if back == _PROCESS_ANSWER else act.outcome
        return text + (f"; {act.followed[0]}" if act.starts and act.followed else "")
    text = f"{act.outcome}" + (f", {plural(act.row_count, 'row')}" if act.asks and act.row_count else "")
    text += f'{_besides(act)[0]}: "{_readable(act)}"' if act.text else f": {act.what}"
    if act.followed:
        return f"{text}; {act.followed[0]}"
    return text + (", its output sent to a share, as Impacket's wmiexec does" if act.starts and _BACK_TO_A_SHARE.search(act.text) else "")


def _served(act: WmiAct, acts: list[WmiAct]) -> Iterator[str]:
    """The calls that only handed on the output of a command or cleared it away."""
    if act.followed and (packets := [f"{one.packet:,}" for one in acts if one.serves == act.packet and one.client == act.client]):
        yield f"for its output: packet{'s' if len(packets) > 1 else ''} {', '.join(packets)}"


def _subscription(told: list[WmiAct]) -> str:
    """What runs, and upon what."""
    runs = next((act for act in told if act.what.lower().endswith("eventconsumer written") and act.text), None)
    upon = next((act.text for act in told if act.what.lower().startswith("__eventfilter") and act.text), "")
    return f'{runs.outcome}: "{shortened(runs.text)}"' + (f' upon "{shortened(upon)}"' if upon else "") if runs else ""


def _findings(sessions: list[WmiSession], acts: list[WmiAct], calls: Iterable[RpcCall]) -> Iterator[dict[str, object]]:
    sizes = {call.packet: (call.request_size, call.response_size) for call in calls if call.sealed}
    groups: dict[tuple[str, ...], list[WmiAct]] = {}
    for act in acts:
        if not act.serves and (judged := _judged(act)):
            severity, title, attack = judged
            way = act.outcome.split(" ")[0]
            if way in ("refused", "failed"):
                severity, title = _LOWER[severity], f"{title}, {way}"
            also = [(severity, f"{what} over WMI" + (f", {way}" if way in ("refused", "failed") else ""), technique) for what, technique in _besides(act)[1]]
            for one in ((severity, title, attack), *also):
                groups.setdefault((*one, act.client, act.server, act.account, act.over), []).append(act)
    for (severity, title, attack, client, server, account, over), told in groups.items():
        first, shown = told[0], ""
        if title.startswith(_SUBSCRIPTION):
            shown = _subscription(told)
        shown = shown or _shown(first, sizes) + (f"; +{len(told) - 1:,} more" if len(told) > 1 else "")
        yield {
            "severity": severity, "summary": title, "src": client, "dst": server, "ts": first.ts, "packet": first.packet,
            **({"attack": attack} if severity != "low" and attack else {}), "details": shown + (f"; as {account}" if account else ""),
            **({"from": "WinRM"} if over == "WinRM" and first.starts else {}),
            "evidence": [line for act in told[:100] for line in (
                f"packet {act.packet:,}: {act.what}" + (f' "{shortened(act.text)}"' if act.text else "") + f", {act.outcome}", *act.followed,
                *_served(act, acts))]}
    direct = [row for row in sessions if row.over == "DCOM"]  # WinRM tells of its own
    for row in direct:
        ends = {"src": row.client, "dst": row.server, "ts": row.first_seen}
        if row.answered_count and is_outside(row.client, row.server):
            yield {"severity": "high", "summary": "WMI calls from the internet", "attack": "T1133", **ends,
                   "details": f"{plural(row.answered_count, 'call')} answered" + (f", as {row.account}" if row.account else "")}
        elif row.refused_count and not row.answered_count:
            yield {"severity": "low", "summary": "WMI calls refused", **ends,
                   "details": f"{plural(row.refused_count, 'call')}, access denied" + (f", as {row.account}" if row.account else "")}
    reached: dict[str, dict[str, Optional[float]]] = {}
    for row in direct:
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
            for name in ("computer", "process", "process_started", "server_name", "server_addresses"):
                setattr(into, name, getattr(into, name) or getattr(row, name))
            into.namespaces = list(dict.fromkeys(row.namespaces + into.namespaces))
            for name, best in (("first_seen", min), ("last_seen", max)):
                setattr(into, name, best((ts for ts in (getattr(into, name), getattr(row, name)) if ts is not None), default=None))
            continue
        out.append(row)
    return out


@fan_out
@memoize_analysis
def analyze_wmi(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> WmiSummary:
    if show_status:
        return run_with_busy_status(path, True, "WMI", analyze_wmi, path, show_status=False, packets=packets, meta=meta)

    view: dict[str, Any] = {"packets": packets, "meta": meta, "show_status": False}
    calls, lines, winrm = (call_with_packet_view(analyze, path, **view) for analyze in (analyze_rpc, analyze_command_lines, analyze_winrm))
    read = _Reader()
    for call in calls.wmi_calls:
        try:
            read.read(call)
        except (struct.error, ValueError, IndexError):
            continue
    sessions, acts = _over_winrm(winrm)
    sessions = sorted([*_joined(read.sessions), *sessions], key=lambda row: (row.first_seen or 0.0, row.client, row.server, row.account))
    acts = sorted([*read.acts, *acts], key=lambda act: act.packet)
    _through_the_registry(acts)
    if any(_runs(act) for act in acts):
        _follow(acts, *(call_with_packet_view(analyze, path, **view) for analyze in (analyze_smb, analyze_tcp)))
    commands = [command for command in lines.commands if _USES_WMI.search(f"{command.text}\n{command.decoded}")]
    told = command_findings([replace(one, text=shortened(one.text), decoded=shortened(one.decoded)) for one in commands])
    times = [ts for ts in (*(row.first_seen for row in sessions), *(row.last_seen for row in sessions),
                           *(one.ts for one in commands)) if ts is not None]
    return WmiSummary(
        path=path, sessions=sessions, acts=acts, commands=commands,
        sealed_winrm_count=sum(not row.use and bool(row.sealed) and row.accepted_count > 0 for row in winrm.sessions),
        detections=[*_findings(sessions, acts, calls.wmi_calls), *({**item, "from": "Commands"} for item in told)],
        errors=list(dict.fromkeys(error for part in (calls, lines, winrm) for error in part.errors)),
        first_seen=min(times, default=None), last_seen=max(times, default=None),
    )
