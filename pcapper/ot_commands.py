from __future__ import annotations

import json
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .ads import INDEX_GROUPS as ADS_INDEX_GROUPS
from .bacnet import BACNET_PORT, analyze_bacnet
from .bacnet import _parse_commands as _parse_bacnet_commands
from .cip import (
    CIP_SECURITY_PORT,
    CIP_TCP_PORT,
    CIP_UDP_PORT,
    _parse_cip_message,
    _parse_enip,
    analyze_cip,
)
from .coap import COAP_PORTS, analyze_coap
from .coap import _parse_commands as _parse_coap_commands
from .csp import analyze_csp
from .df1 import analyze_df1
from .dnp3 import (
    APP_CONTROL_FUNCTIONS,
    CONTROL_FUNCTIONS,
    DNP3_PORT,
    FILE_FUNCTIONS,
    FREEZE_FUNCTIONS,
    RESTART_FUNCTIONS,
    TIME_FUNCTIONS,
    analyze_dnp3,
)
from .dnp3 import (
    FUNC_CODES as DNP3_FUNC_CODES,
)
from .ethercat import WRITE_COMMANDS as ETHERCAT_WRITE_COMMANDS
from .ethercat import analyze_ethercat
from .fins import FINS_PORT, analyze_fins
from .fins import _parse_commands as _parse_fins_commands
from .iccp import analyze_iccp
from .iec101_103 import IEC_COMMAND_TYPES as IEC101_COMMAND_TYPES
from .iec101_103 import analyze_iec101_103
from .iec104 import ASDU_TYPES, IEC104_PORT, analyze_iec104
from .iec104 import _parse_commands as _parse_iec104_commands
from .industrial_helpers import _extract_transport
from .melsec import MELSEC_TCP_PORT, MELSEC_UDP_PORT, analyze_melsec
from .melsec import _parse_commands as _parse_melsec_commands
from .mms import MMS_PORT, analyze_mms
from .mms import _parse_mms_commands as _parse_mms_commands
from .modbus import FUNC_NAMES as MODBUS_FUNC_NAMES
from .modbus import MODBUS_TCP_PORT, analyze_modbus
from .modicon import analyze_modicon
from .mqtt import MQTT_PORTS, analyze_mqtt
from .mqtt import _parse_commands as _parse_mqtt_commands
from .niagara import analyze_niagara
from .codesys import analyze_codesys
from .opc import analyze_opc
from .pcap_cache import (
    PcapMeta,
    get_cached_packets,
    has_cached_packets,
    load_filtered_packets,
)
from .pccc import analyze_pccc
from .pcworx import analyze_pcworx
from .prconos import analyze_prconos
from .profinet import PROFINET_PORTS, analyze_profinet
from .profinet import _parse_commands as _parse_profinet_commands
from .s7 import S7_PORT, analyze_s7
from .s7 import _parse_commands as _parse_s7_commands
from .srtp import analyze_srtp
from .utils import call_with_packet_view, safe_float, fan_out
from .yokogawa import analyze_yokogawa
from .opc_classic import analyze_opc_classic
from .ot_extra import OT_EXTRA
from .safety import analyze_safety
from .goose import analyze_goose
from .hart import analyze_hart
from .sv import analyze_sv
from .synchrophasor import analyze_synchrophasor


@dataclass(frozen=True)
class OtCommandSummary:
    path: Path
    command_counts: Counter[str]
    sources: Counter[str]
    destinations: Counter[str]
    command_sessions: Counter[str]
    command_session_times: dict[str, tuple[float | None, float | None]]
    control_targets: dict[str, Counter[str]]
    control_rate_per_min: float | None
    control_burst_max: int
    control_burst_window: int
    fast_mode: bool
    fast_notes: list[str]
    detections: list[dict[str, object]]
    errors: list[str]
    # ALL observed OT commands (reads + writes) per protocol, not just the
    # control/write subset — so the view is useful on read-only/monitoring
    # captures instead of showing empty. Keyed "Protocol:Command".
    all_command_counts: Counter[str] = field(default_factory=Counter)
    # Publish/subscribe OT streams present but not command-normalized
    # (GOOSE, SV, C37.118): their protection/measurement logic lives in
    # --goose/--sv/--synchrophasor.
    unnormalized_streams: list[str] = field(default_factory=list)
    # Every command per direction of communication, reads included, keyed
    # (protocol, src, dst, command, is_write): what --baseline profiles, so a
    # pair that only ever read and now writes is a deviation.
    pair_commands: Counter[tuple[str, str, str, str, bool]] = field(default_factory=Counter)
    # (first, last) time each pair command was seen, same keys.
    pair_command_times: dict[tuple[str, str, str, str, bool], tuple[float, float]] = field(default_factory=dict)


@dataclass(frozen=True)
class OtControlConfig:
    write_markers: tuple[str, ...] = ()
    protocol_markers: dict[str, tuple[str, ...]] = field(default_factory=dict)
    dnp3_control_names: set[str] = field(default_factory=set)


WRITE_MARKERS = (
    "write",
    "operate",
    "select",
    "control",
    "set",
    "download",
    "upload",
    "stop",
    "start",
    "close",
    "open",
    "command",
    "run",
    "reinit",
    "delete",
    "define",
)
COAP_WRITE_MARKERS = ("put", "post")
ETHERCAT_WRITE_MARKERS = tuple(marker.lower() for marker in ETHERCAT_WRITE_COMMANDS)
DNP3_CONTROL_CODES = (
    CONTROL_FUNCTIONS
    | FREEZE_FUNCTIONS
    | RESTART_FUNCTIONS
    | APP_CONTROL_FUNCTIONS
    | FILE_FUNCTIONS
    | TIME_FUNCTIONS
)
DNP3_CONTROL_NAMES = {
    DNP3_FUNC_CODES.get(code) for code in DNP3_CONTROL_CODES if code in DNP3_FUNC_CODES
}


_EXTRA_MARKERS: dict[str, tuple[str, ...]] = {
    "knx": ("reset", "restart", "propwrite", "memorywrite", "keywrite"),
    "powerlink": ("nmtstop", "nmtreset", "nmtswreset", "nmtenter"),
    "lontalk": ("update", "set node mode", "write memory", "leave domain"),
    "dlms": ("set-request", "action-request"),
    "c1222": ("write",),
    "xgt": ("write",),
    "rocplus": ("write", "set "),
}
TRISTATION_MARKERS = ("halt", "allocate", "download", "run program", "disable", "clear", "pause")
HART_MARKERS = ("write", "reset", "lock")
# C37.118 command frames that change what a PMU sends (the rest ask for its
# header/configuration frames).
SYNCHROPHASOR_MARKERS = ("turn off data transmission", "turn on data transmission")
# Each protocol's own state-changing verbs, by the label both --ot-commands
# and --threats file the protocol under.
_PROTOCOL_MARKERS: dict[str, tuple[str, ...]] = {
    **{spec.label: _EXTRA_MARKERS.get(spec.step, ()) for spec in OT_EXTRA},
    "TriStation": TRISTATION_MARKERS,
    "HART-IP": HART_MARKERS,
    "CoAP": COAP_WRITE_MARKERS,
    "EtherCAT": ETHERCAT_WRITE_MARKERS,
    "C37.118": SYNCHROPHASOR_MARKERS,
}


def control_markers_for(label: str) -> tuple[str, ...]:
    """The built-in state-changing verbs of protocol ``label`` beyond
    WRITE_MARKERS (none for most)."""
    return _PROTOCOL_MARKERS.get(label, ())


# ADS/AMS commands are classified the way ads.py classifies them
# (_AdsState.feed): a Write, a ReadWrite through the sum-write or
# sum-read/write index group, a WriteControl (PLC state change) and an
# AddRoute registration -- the route a TwinCAT PLC then accepts unauthenticated
# ADS control over, sent with the target's Windows credentials. A ReadWrite
# through any other group is a symbol-handle lookup or a sum-up read, and
# (Add/Delete)DeviceNotification subscribes to values: the marker words
# ("write", "delete") counted both as process writes.
_ADS_WRITE_GROUPS = tuple(f"[{ADS_INDEX_GROUPS[group]}]" for group in (0xF081, 0xF082))


def _ads_command_is_control(command: str) -> bool:
    name = command.strip()
    if name.startswith(("Write [", "WriteControl")) or name == "Write":
        return True
    if name.startswith("ReadWrite"):
        return name.endswith(_ADS_WRITE_GROUPS)
    return name == "UDP AddRoute"


# ICCP/TASE.2 device control as iccp.py tells it: an MMS Write in the same
# message as a TASE.2 control object (Operate, SetTag). The MMS analyzer
# already counts every MMS write on port 102, ICCP's included; a control
# object named in a read is not an operation.
ICCP_DEVICE_CONTROL = "TASE.2 device control (Operate/SetTag)"


def _iccp_command_view(summary: object) -> object:
    """The ICCP summary with each device-control message added as one
    ICCP_DEVICE_CONTROL command (and command event)."""
    from types import SimpleNamespace

    from .industrial_helpers import IndustrialCommandEvent

    events = list(getattr(summary, "command_events", []) or [])
    by_message: dict[tuple[object, str, str], set[str]] = defaultdict(set)
    for event in events:
        by_message[(getattr(event, "ts", None), str(event.src), str(event.dst))].add(str(event.command))
    control = [
        IndustrialCommandEvent(ts=ts, src=src, dst=dst, command=ICCP_DEVICE_CONTROL)  # type: ignore[arg-type]
        for (ts, src, dst), names in by_message.items()
        if {"MMS Write", "TASE.2 Control Object"} <= names
    ]
    commands = Counter(getattr(summary, "commands", None) or Counter())
    if control:
        commands[ICCP_DEVICE_CONTROL] += len(control)
    return SimpleNamespace(
        commands=commands, command_events=events + control, errors=getattr(summary, "errors", []) or []
    )


# IEC 60870-5-101/103 control commands. iec101_103 keeps no per-command
# counter: its "Control Command (Activation)" finding lists the busiest
# (source, destination, command type) tuples as "src -> dst: C_SC_NA (Single
# Command) x3 (Activation)" and the total in its details. Only command types
# carrying an Activation/Deactivation cause are counted there, so the
# outstation's confirmations and terminations never are.
_IEC101_COMMAND_NAMES = frozenset(IEC101_COMMAND_TYPES.values())
IEC101_OTHER_COMMANDS = "Control command (other)"
_IEC101_EVIDENCE_RE = re.compile(r"^(\S+) -> (\S+): (.+) x(\d+) \(Activation\)$")
_IEC101_TOTAL_RE = re.compile(r"^(\d+) control-command activation")


def _iec101_103_command_view(summary: object) -> object:
    """The IEC 101/103 control commands as a command counter and per-pair
    service endpoints; what the finding lists beyond its busiest tuples is
    kept under IEC101_OTHER_COMMANDS so the volume stays whole."""
    from types import SimpleNamespace

    commands: Counter[str] = Counter()
    endpoints: dict[str, Counter[str]] = {}
    total = 0
    for detection in getattr(summary, "detections", []) or []:
        if not isinstance(detection, dict) or detection.get("summary") != "IEC 101/103 Control Command (Activation)":
            continue
        match = _IEC101_TOTAL_RE.match(str(detection.get("details", "")))
        total += int(match.group(1)) if match else 0
        for line in detection.get("evidence", []) or []:
            found = _IEC101_EVIDENCE_RE.match(str(line))
            if found is None or found.group(3) not in _IEC101_COMMAND_NAMES:
                continue
            src, dst, name, count = found.group(1), found.group(2), found.group(3), int(found.group(4))
            commands[name] += count
            endpoints.setdefault(name, Counter())[f"{src} -> {dst}"] += count
    rest = total - sum(commands.values())
    if rest > 0:
        commands[IEC101_OTHER_COMMANDS] += rest
    return SimpleNamespace(commands=commands, service_endpoints=endpoints, errors=getattr(summary, "errors", []) or [])


_DNP3_CONTROL_NAMES_LOWER = frozenset(str(name).lower() for name in DNP3_CONTROL_NAMES if name)


def _dnp3_command_is_control(command: str) -> bool:
    return command.lower() in _DNP3_CONTROL_NAMES_LOWER or _is_write_command(command)


# Protocols whose commands follow their analyzer's own rule rather than the
# marker words alone.
_COMMAND_RULES: dict[str, Callable[[str], bool]] = {
    "ADS/AMS": _ads_command_is_control,
    "DNP3": _dnp3_command_is_control,
    "ICCP": lambda command: command == ICCP_DEVICE_CONTROL,
    "IEC-101/103": lambda command: command in _IEC101_COMMAND_NAMES or command == IEC101_OTHER_COMMANDS,
}
# Summaries whose commands need the analyzer's own grouping first.
def _dnp3_command_view(summary: object) -> object:
    """The DNP3 summary with its routine Writes (g80 restart-bit clear, g50
    clock) taken out of the Write count: --dnp3 does not count them."""
    from types import SimpleNamespace

    commands = Counter(getattr(summary, "func_counts", None) or {})
    routine = int(getattr(summary, "routine_writes", 0) or 0)
    if routine and commands.get("Write"):
        commands["Write"] = max(0, commands["Write"] - routine)
        if not commands["Write"]:
            del commands["Write"]
    return SimpleNamespace(**{**vars(summary), "commands": commands}) if hasattr(summary, "__dict__") else summary


_COMMAND_VIEWS: dict[str, Callable[[object], object]] = {
    "DNP3": _dnp3_command_view,
    "ICCP": _iccp_command_view,
    "IEC-101/103": _iec101_103_command_view,
}


def command_view(label: str, summary: object) -> object:
    """``summary`` as --ot-commands reads protocol ``label``'s commands."""
    view = _COMMAND_VIEWS.get(label)
    return view(summary) if view is not None and summary is not None else summary


def control_command_counts(label: str, summary: object) -> Counter[str]:
    """The state-changing commands, per name, of one protocol analyzer's
    summary -- requests only, by command_is_control with the protocol's own
    verbs: what --ot-commands counts, so --threats grades the same set. Read
    from the analyzer's commands, else (Modbus, DNP3) its request function
    counts."""
    view = command_view(label, summary)
    commands = getattr(view, "commands", None)
    if not isinstance(commands, Counter) or not commands:
        commands = getattr(view, "request_func_counts", None) or getattr(view, "func_counts", None)
    markers = control_markers_for(label)
    return Counter(
        {
            str(name): int(count)
            for name, count in (commands or {}).items()
            if command_is_control(label, str(name), markers)
        }
    )


def command_is_control(
    label: str,
    command: str,
    extra_markers: tuple[str, ...] = (),
    base_markers: tuple[str, ...] = WRITE_MARKERS,
) -> bool:
    """Whether ``command`` of protocol ``label`` changes state -- a write,
    control, restart, program transfer or route registration: what
    --ot-commands counts and --threats grades, by one rule. A reply never
    does; nor does what the protocol's own analyzer does not treat as a
    write. Markers an operator configured (--ot-commands-config) still count."""
    if _is_reply(command):
        return False
    rule = _COMMAND_RULES.get(label)
    if rule is None:
        return _is_write_command(command, extra_markers, base_markers)
    if rule(command):
        return True
    configured = tuple(marker for marker in base_markers if marker not in WRITE_MARKERS) + tuple(extra_markers)
    lowered = command.lower()
    return any(marker in lowered for marker in configured)


# How --ot-commands and --threats grade the state-changing commands they
# count: by the most consequential kind seen, never by how many there were
# (an HMI writes setpoints all day; a single CPU stop is rare). The first
# token a command name contains decides its grade; one matching none is a
# warning. A STARTDT/TESTFR is link signalling, a program upload a read of
# the logic, a write the routine path; a stop, restart, reset, program
# download or delete changes what the controller runs or whether it runs.
COMMAND_SEVERITY_TOKENS: tuple[tuple[str, str], ...] = (
    ("plcstop", "critical"),
    ("plccoldstart", "high"),
    ("plchotstart", "high"),
    ("stopdt", "high"),
    ("startdt", "warning"),
    ("stop", "high"),
    ("start", "warning"),
    ("restart", "high"),
    ("reset", "high"),
    ("download", "high"),
    ("upload", "warning"),
    ("program", "high"),
    ("firmware", "critical"),
    ("write", "warning"),
    ("setpoint", "high"),
    ("override", "high"),
    ("control", "warning"),
    ("delete", "high"),
    ("erase", "critical"),
    # A PMU told to stop streaming: the denial of view --synchrophasor
    # itself rates high.
    ("turn off", "high"),
)
_SEVERITY_ORDER = {"critical": 3, "high": 2, "warning": 1, "info": 0}


def command_severity(command: str) -> str:
    """The grade of one state-changing command (COMMAND_SEVERITY_TOKENS)."""
    lowered = str(command).lower()
    for token, severity in COMMAND_SEVERITY_TOKENS:
        if token in lowered:
            return severity
    return "warning"


def worst_command_severity(commands: object) -> str:
    """The grade of a set of state-changing commands: the worst of theirs
    ("info" for none). Command names, or "Protocol:Command" keys."""
    worst = "info"
    for command in commands or ():  # type: ignore[union-attr]
        severity = command_severity(str(command))
        if _SEVERITY_ORDER[severity] > _SEVERITY_ORDER[worst]:
            worst = severity
    return worst


def _opc_classic_control_view(summary: object) -> object:
    """OPC Classic operations that change process values or historian/alarm
    state (not SetActiveState and other housekeeping that says 'set')."""
    from types import SimpleNamespace

    def is_control(name: str) -> bool:
        method = name.split("::", 1)[-1]
        return method.startswith("Write") or method in {
            "Insert", "Replace", "InsertReplace", "DeleteRaw", "DeleteAtTime",
            "DisableConditionByArea", "DisableConditionBySource", "AckCondition",
        }

    commands = Counter(
        {name: count for name, count in (getattr(summary, "commands", None) or Counter()).items() if is_control(name)}
    )
    events = [e for e in getattr(summary, "command_events", []) or [] if is_control(str(e.command))]
    return SimpleNamespace(commands=commands, command_events=events, errors=getattr(summary, "errors", []))


def _normalize_markers(values: object) -> list[str]:
    if not values:
        return []
    if isinstance(values, (str, bytes)):
        return [str(values).strip().lower()] if str(values).strip() else []
    items: list[str] = []
    if isinstance(values, (list, tuple, set)):
        for item in values:
            text = str(item).strip()
            if text:
                items.append(text.lower())
    return items


def load_ot_control_config(path: Path) -> OtControlConfig:
    raw_text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    data: dict[str, object]
    if suffix in {".yml", ".yaml"}:
        try:
            import yaml  # type: ignore
        except Exception as exc:
            raise ValueError("YAML config requires PyYAML to be installed.") from exc
        data = yaml.safe_load(raw_text) or {}
    else:
        data = json.loads(raw_text) if raw_text.strip() else {}

    if not isinstance(data, dict):
        raise ValueError("OT control config must be a JSON/YAML object.")

    write_markers = tuple(dict.fromkeys(_normalize_markers(data.get("write_markers"))))

    protocol_markers: dict[str, tuple[str, ...]] = {}
    raw_protocols = data.get("protocol_markers") or {}
    if isinstance(raw_protocols, dict):
        for proto, markers in raw_protocols.items():
            proto_key = str(proto).strip().upper()
            if not proto_key:
                continue
            marker_list = _normalize_markers(markers)
            if marker_list:
                protocol_markers[proto_key] = tuple(dict.fromkeys(marker_list))

    dnp3_control_names: set[str] = set()
    dnp3_cfg = data.get("dnp3") or {}
    if isinstance(dnp3_cfg, dict):
        for code in dnp3_cfg.get("functions", []) or []:
            try:
                code_int = int(code)
            except Exception:
                continue
            name = DNP3_FUNC_CODES.get(code_int, f"Func {code_int}")
            dnp3_control_names.add(name.lower())
        for name in dnp3_cfg.get("names", []) or []:
            text = str(name).strip()
            if text:
                dnp3_control_names.add(text.lower())

    iec_cfg = data.get("iec104") or {}
    if isinstance(iec_cfg, dict):
        names: list[str] = []
        for code in iec_cfg.get("asdu_types", []) or []:
            try:
                code_int = int(code)
            except Exception:
                continue
            names.append(ASDU_TYPES.get(code_int, f"ASDU {code_int}"))
        names.extend(
            str(item).strip()
            for item in (iec_cfg.get("names") or [])
            if str(item).strip()
        )
        if names:
            proto_key = "IEC-104"
            existing = list(protocol_markers.get(proto_key, ()))
            existing.extend(item.lower() for item in names if item)
            protocol_markers[proto_key] = tuple(dict.fromkeys(existing))

    mms_cfg = data.get("mms") or {}
    if isinstance(mms_cfg, dict):
        names = _normalize_markers(mms_cfg.get("services"))
        names.extend(_normalize_markers(mms_cfg.get("names")))
        if names:
            proto_key = "MMS"
            existing = list(protocol_markers.get(proto_key, ()))
            existing.extend(names)
            protocol_markers[proto_key] = tuple(dict.fromkeys(existing))

    return OtControlConfig(
        write_markers=write_markers,
        protocol_markers=protocol_markers,
        dnp3_control_names=dnp3_control_names,
    )


def _merge_markers(base: tuple[str, ...], extra: tuple[str, ...]) -> tuple[str, ...]:
    merged = list(base)
    merged.extend(extra)
    return tuple(dict.fromkeys(merged))


def _track_session(
    session_counts: Counter[str],
    session_times: dict[str, tuple[float | None, float | None]],
    proto: str,
    src: str,
    dst: str,
    ts: float | None,
    control_timestamps: list[float] | None = None,
) -> None:
    key = f"{proto} {src} -> {dst}"
    session_counts[key] += 1
    if ts is None:
        return
    first, last = session_times.get(key, (ts, ts))
    if first is None or ts < first:
        first = ts
    if last is None or ts > last:
        last = ts
    session_times[key] = (first, last)
    if control_timestamps is not None:
        control_timestamps.append(ts)


def _is_write_command(
    text: str,
    extra_markers: tuple[str, ...] = (),
    base_markers: tuple[str, ...] = WRITE_MARKERS,
) -> bool:
    lowered = text.lower()
    # A reply to a write is not a write: counting "Write response" made the
    # PLC look like a writer (XGT, ROC Plus, ADS ...).
    if "response" in lowered or "(reply)" in lowered:
        return False
    return any(marker in lowered for marker in base_markers) or any(
        marker in lowered for marker in extra_markers
    )


def _add_control_target(
    targets: dict[str, Counter[str]], proto: str, dst: str, detail: str
) -> None:
    clean_detail = detail.strip() if detail else ""
    if not clean_detail:
        clean_detail = "control"
    targets.setdefault(proto, Counter())[f"{dst} :: {clean_detail}"] += 1


def _is_reply(command: str) -> bool:
    """A device answering (Modbus/DNP3 responses, IEC-104 confirmations and
    terminations, ``STARTDT con``), not a command the sender issues."""
    lowered = command.lower().strip()
    return (
        "response" in lowered
        or "(reply)" in lowered
        or "confirmation" in lowered
        or "termination" in lowered
        or lowered.endswith(" con")
    )


def _note_pair_time(times: dict, key: tuple, ts: object) -> None:
    try:
        value = float(ts)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return
    if value <= 0:
        return
    seen = times.get(key)
    if seen is None:
        times[key] = (value, value)
    elif value < seen[0] or value > seen[1]:
        times[key] = (min(seen[0], value), max(seen[1], value))


def _collect_pair_commands(
    sources: list[tuple[str, object, tuple[str, ...]]],
    base_markers: tuple[str, ...],
    dnp3_control_names: set[str],
    times: dict | None = None,
) -> Counter[tuple[str, str, str, str, bool]]:
    """(protocol, src, dst, command, is_write) counts from the analyzers' own
    per-message records: Modbus/DNP3 messages and every other protocol's
    command events. Replies are left out: a device answering is not a command
    it issues. Each analyzer contributes from one record kind only -- the most
    detailed it has (messages, else command events, else its per-service
    endpoint counts) -- since the kinds describe the same packets."""
    out: Counter[tuple[str, str, str, str, bool]] = Counter()
    for label, summary, markers in sources:
        if summary is None:
            continue
        messages = getattr(summary, "messages", None) or []
        events = getattr(summary, "command_events", None) or []
        endpoints_by_service = getattr(summary, "service_endpoints", None) or {}
        if messages:
            events, endpoints_by_service = [], {}
        elif events:
            endpoints_by_service = {}
        for msg in messages:
            command = str(getattr(msg, "func_name", "") or "")
            if not command or getattr(msg, "direction", None) == "response" or _is_reply(command):
                continue
            src = str(getattr(msg, "src_ip", "") or "")
            dst = str(getattr(msg, "dst_ip", "") or "")
            if not src or not dst:
                continue
            is_write = command_is_control(label, command, markers, base_markers) or (
                label == "DNP3" and command.lower() in dnp3_control_names
            )
            key = (label, src, dst, command, is_write)
            out[key] += 1
            if times is not None:
                _note_pair_time(times, key, getattr(msg, "ts", None))
        for event in events:
            command = str(getattr(event, "command", "") or "")
            src = str(getattr(event, "src", "") or "")
            dst = str(getattr(event, "dst", "") or "")
            if not command or not src or not dst or _is_reply(command):
                continue
            key = (label, src, dst, command, command_is_control(label, command, markers, base_markers))
            out[key] += 1
            if times is not None:
                _note_pair_time(times, key, getattr(event, "ts", None))
        for service, endpoints in endpoints_by_service.items():
            if _is_reply(str(service)):
                continue
            is_write = command_is_control(label, str(service), markers, base_markers)
            for endpoint, count in (endpoints or {}).items():
                src, _, dst = str(endpoint).partition(" -> ")
                if src and dst:
                    out[(label, src, dst, str(service), is_write)] += int(count)
    return out


def _compute_control_intensity(
    timestamps: list[float], window_seconds: float = 60.0
) -> tuple[float | None, int]:
    if not timestamps:
        return None, 0
    times = sorted(timestamps)
    duration = times[-1] - times[0]
    if duration > 0:
        rate = len(times) / (duration / 60.0)
    else:
        rate = float(len(times))

    max_burst = 0
    start = 0
    for end, ts in enumerate(times):
        while ts - times[start] > window_seconds:
            start += 1
        max_burst = max(max_burst, end - start + 1)
    return rate, max_burst


def _count_from_counter(
    counter: Counter[str],
    label: str,
    out: Counter[str],
    extra_markers: tuple[str, ...] = (),
    base_markers: tuple[str, ...] = WRITE_MARKERS,
) -> None:
    for key, count in counter.items():
        if command_is_control(label, str(key), extra_markers, base_markers):
            out[f"{label}:{key}"] += count


def _count_from_artifacts(
    artifacts: list[object],
    label: str,
    out: Counter[str],
    sources: Counter[str],
    destinations: Counter[str],
    base_markers: tuple[str, ...] = WRITE_MARKERS,
) -> None:
    for item in artifacts or []:
        detail = str(getattr(item, "detail", "")).lower()
        if not detail:
            continue
        if command_is_control(label, detail, base_markers=base_markers):
            out[f"{label}:payload"] += 1
            sources[str(getattr(item, "src", "-"))] += 1
            destinations[str(getattr(item, "dst", "-"))] += 1


def _count_from_events(
    events: list[object],
    sources: Counter[str],
    destinations: Counter[str],
    session_counts: Counter[str],
    session_times: dict[str, tuple[float | None, float | None]],
    label: str,
    extra_markers: tuple[str, ...] = (),
    base_markers: tuple[str, ...] = WRITE_MARKERS,
    control_timestamps: list[float] | None = None,
    control_targets: dict[str, Counter[str]] | None = None,
    target_formatter: Callable[[str], str] | None = None,
) -> None:
    for item in events or []:
        command = str(getattr(item, "command", ""))
        if not command:
            continue
        if command_is_control(label, command, extra_markers, base_markers):
            src = str(getattr(item, "src", "-"))
            dst = str(getattr(item, "dst", "-"))
            sources[src] += 1
            destinations[dst] += 1
            _track_session(
                session_counts,
                session_times,
                label,
                src,
                dst,
                getattr(item, "ts", None),
                control_timestamps,
            )
            if control_targets is not None:
                detail = target_formatter(command) if target_formatter else command
                _add_control_target(control_targets, label, dst, detail)


def _count_from_service_endpoints(
    endpoints: dict[str, Counter[str]],
    sources: Counter[str],
    destinations: Counter[str],
    session_counts: Counter[str],
    session_times: dict[str, tuple[float | None, float | None]],
    label: str,
    base_markers: tuple[str, ...] = WRITE_MARKERS,
    extra_markers: tuple[str, ...] = (),
    control_targets: dict[str, Counter[str]] | None = None,
) -> None:
    for service, counter in endpoints.items():
        if not command_is_control(label, service, extra_markers, base_markers):
            continue
        for endpoint, count in counter.items():
            src, _, dst = str(endpoint).partition(" -> ")
            if src:
                sources[src] += count
            if dst:
                destinations[dst] += count
            if src and dst:
                key = f"{label} {src} -> {dst}"
                session_counts[key] += count
            if control_targets is not None and dst:
                control_targets.setdefault(label, Counter())[f"{dst} :: {service}"] += count


def _count_from_industrial(
    summary: object,
    label: str,
    command_counts: Counter[str],
    sources: Counter[str],
    destinations: Counter[str],
    session_counts: Counter[str],
    session_times: dict[str, tuple[float | None, float | None]],
    extra_markers: tuple[str, ...] = (),
    base_markers: tuple[str, ...] = WRITE_MARKERS,
    control_timestamps: list[float] | None = None,
    control_targets: dict[str, Counter[str]] | None = None,
    target_formatter: Callable[[str], str] | None = None,
) -> None:
    _count_from_counter(
        getattr(summary, "commands", Counter()),
        label,
        command_counts,
        extra_markers,
        base_markers,
    )
    _count_from_events(
        getattr(summary, "command_events", []) or [],
        sources,
        destinations,
        session_counts,
        session_times,
        label,
        extra_markers,
        base_markers,
        control_timestamps,
        control_targets,
        target_formatter,
    )


FAST_PORTS = sorted(
    {
        MODBUS_TCP_PORT,
        DNP3_PORT,
        IEC104_PORT,
        BACNET_PORT,
        FINS_PORT,
        MELSEC_TCP_PORT,
        MELSEC_UDP_PORT,
        MMS_PORT,
        S7_PORT,
        CIP_TCP_PORT,
        CIP_UDP_PORT,
        CIP_SECURITY_PORT,
        *COAP_PORTS,
        *MQTT_PORTS,
        *PROFINET_PORTS,
    }
)
FAST_PORT_SET = set(FAST_PORTS)


def _fast_modbus_command(payload: bytes) -> str | None:
    if len(payload) < 8:
        return None
    try:
        _trans_id, proto_id, _length, _unit_id = struct.unpack(">HHHB", payload[:7])
    except Exception:
        return None
    if proto_id != 0:
        return None
    func = payload[7]
    return MODBUS_FUNC_NAMES.get(func, f"Func {func}")


def _fast_dnp3_command(
    payload: bytes, control_names: set[str]
) -> tuple[str | None, bool]:
    idx = payload.find(b"\x05\x64")
    if idx < 0:
        return None, False
    func_offset = idx + 12
    if func_offset >= len(payload):
        return None, False
    func_code = payload[func_offset]
    name = DNP3_FUNC_CODES.get(func_code, f"Func {func_code}")
    return name, name.lower() in control_names


def _fast_cip_commands(payload: bytes) -> list[str]:
    commands: list[str] = []
    try:
        encap_command, encap_name, _status, cip_payload, _is_connected = _parse_enip(
            payload
        )
    except Exception:
        return commands
    if encap_name:
        commands.append(encap_name)
    if cip_payload:
        try:
            (
                _service,
                service_name,
                _is_request,
                _status,
                _status_text,
                _class_id,
                _instance_id,
                _attribute_id,
                _path,
                _payload,
            ) = _parse_cip_message(cip_payload)
        except Exception:
            service_name = None
        if service_name:
            commands.append(service_name)
    return commands


def _build_fast_bpf() -> str:
    port_expr = " or ".join(f"port {port}" for port in FAST_PORTS)
    return f"(tcp or udp) and ({port_expr})"


def _analyze_ot_commands_fast(
    path: Path,
    show_status: bool = True,
    config: OtControlConfig | None = None,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> OtCommandSummary:
    base_markers = (
        _merge_markers(WRITE_MARKERS, config.write_markers) if config else WRITE_MARKERS
    )
    protocol_markers = config.protocol_markers if config else {}
    dnp3_control_names = {str(name).lower() for name in DNP3_CONTROL_NAMES if name}
    if config and config.dnp3_control_names:
        dnp3_control_names.update(
            {str(name).lower() for name in config.dnp3_control_names if name}
        )

    command_counts: Counter[str] = Counter()
    all_command_counts: Counter[str] = Counter()
    pair_commands: Counter[tuple[str, str, str, str, bool]] = Counter()
    pair_command_times: dict[tuple[str, str, str, str, bool], tuple[float, float]] = {}
    sources: Counter[str] = Counter()
    destinations: Counter[str] = Counter()
    command_sessions: Counter[str] = Counter()
    command_session_times: dict[str, tuple[float | None, float | None]] = {}
    control_targets: dict[str, Counter[str]] = defaultdict(Counter)
    control_timestamps: list[float] = []
    fast_notes: list[str] = [
        "Fast mode scans TCP/UDP control ports only; L2 protocols (GOOSE/SV/EtherCAT) and non-standard ports may be missed."
    ]
    errors: list[str] = []

    try:
        bpf_status: dict[str, object] = {}
        scan_packets = packets
        if scan_packets is None:
            if has_cached_packets(path):
                scan_packets, _meta = get_cached_packets(path, show_status=show_status)
            else:
                scan_packets, _meta = load_filtered_packets(
                    path,
                    show_status=show_status,
                    bpf=_build_fast_bpf(),
                    bpf_status=bpf_status,
                )
        if bpf_status.get("error"):
            fast_notes.append(
                f"BPF filter unavailable: {bpf_status['error']}. Falling back to full scan."
            )
    except Exception as exc:
        return OtCommandSummary(
            path=path,
            command_counts=command_counts,
            sources=sources,
            destinations=destinations,
            command_sessions=command_sessions,
            command_session_times=command_session_times,
            control_targets=control_targets,
            control_rate_per_min=None,
            control_burst_max=0,
            control_burst_window=60,
            fast_mode=True,
            fast_notes=fast_notes,
            detections=[],
            errors=[f"Fast scan error: {exc}"],
        )

    signature_scan = bool(bpf_status.get("error"))
    if signature_scan:
        fast_notes.append("Signature scan enabled for DNP3/ENIP on non-standard ports.")

    for pkt in scan_packets:
        has_transport, src_ip, dst_ip, sport, dport, payload = _extract_transport(pkt)
        if not has_transport or not payload:
            continue
        port = (
            dport
            if dport in FAST_PORT_SET
            else sport
            if sport in FAST_PORT_SET
            else None
        )
        ts = safe_float(getattr(pkt, "time", None))

        proto = None
        commands: list[str] = []
        command_gate: Callable[[str], bool] | None = None
        proto_extra: tuple[str, ...] = ()

        if port == MODBUS_TCP_PORT:
            cmd = _fast_modbus_command(payload)
            if cmd:
                proto = "Modbus"
                commands = [cmd]
        elif port == DNP3_PORT:
            cmd, is_control = _fast_dnp3_command(payload, dnp3_control_names)
            if cmd:
                proto = "DNP3"
                commands = [cmd]
                dnp3_markers = protocol_markers.get("DNP3", ())

                # Deliberate conditional re-bind of the `command_gate = None`
                # declared above the branch: only a DNP3 match has a control
                # flag to close over.
                def command_gate(  # noqa: F811
                    name: str, flag: bool = is_control
                ) -> bool:
                    return flag or _is_write_command(name, dnp3_markers, base_markers)
        elif port == IEC104_PORT:
            proto = "IEC-104"
            commands = _parse_iec104_commands(payload)
        elif port == BACNET_PORT:
            proto = "BACnet"
            commands = _parse_bacnet_commands(payload)
        elif port == FINS_PORT:
            proto = "FINS"
            commands = _parse_fins_commands(payload)
        elif port in {MELSEC_TCP_PORT, MELSEC_UDP_PORT}:
            proto = "MELSEC"
            commands = _parse_melsec_commands(payload)
        elif port == MMS_PORT:
            mms_cmds = _parse_mms_commands(payload)
            if mms_cmds:
                proto = "MMS"
                commands = mms_cmds
            else:
                s7_cmds = _parse_s7_commands(payload)
                if s7_cmds:
                    proto = "S7"
                    commands = s7_cmds
        elif port in COAP_PORTS:
            proto = "CoAP"
            commands = _parse_coap_commands(payload)
        elif port in MQTT_PORTS:
            proto = "MQTT"
            commands = _parse_mqtt_commands(payload)
        elif port in PROFINET_PORTS:
            proto = "Profinet"
            commands = _parse_profinet_commands(payload)
        elif port in {CIP_TCP_PORT, CIP_UDP_PORT, CIP_SECURITY_PORT}:
            proto = "CIP"
            commands = _fast_cip_commands(payload)
        elif port is None and signature_scan:
            cmd, is_control = _fast_dnp3_command(payload, dnp3_control_names)
            if cmd:
                proto = "DNP3"
                commands = [cmd]
                dnp3_markers = protocol_markers.get("DNP3", ())

                # Deliberate conditional re-bind of the `command_gate = None`
                # declared above the branch: only a DNP3 match has a control
                # flag to close over.
                def command_gate(  # noqa: F811
                    name: str, flag: bool = is_control
                ) -> bool:
                    return flag or _is_write_command(name, dnp3_markers, base_markers)
            else:
                commands = _fast_cip_commands(payload)
                if commands:
                    proto = "CIP"

        if not proto or not commands:
            continue

        if proto == "CoAP":
            proto_extra = _merge_markers(
                protocol_markers.get(proto.upper(), ()), COAP_WRITE_MARKERS
            )
        else:
            proto_extra = protocol_markers.get(proto.upper(), ())

        for cmd in commands:
            all_command_counts[f"{proto}:{cmd}"] += 1
            is_control = (
                command_gate(cmd)
                if command_gate
                else _is_write_command(cmd, proto_extra, base_markers)
            )
            if not _is_reply(cmd):
                pair_key = (proto, src_ip, dst_ip, cmd, bool(is_control))
                pair_commands[pair_key] += 1
                _note_pair_time(pair_command_times, pair_key, ts)
            if not is_control:
                continue
            command_counts[f"{proto}:{cmd}"] += 1
            sources[src_ip] += 1
            destinations[dst_ip] += 1
            _track_session(
                command_sessions,
                command_session_times,
                proto,
                src_ip,
                dst_ip,
                ts,
                control_timestamps,
            )
            _add_control_target(control_targets, proto, dst_ip, cmd)

    detections: list[dict[str, object]] = []
    if command_counts:
        detections.append(
            {
                "severity": worst_command_severity(command_counts),
                "summary": "OT control/write command activity observed (fast scan)",
                "details": "; ".join(
                    f"{cmd} ({count})" for cmd, count in command_counts.most_common(8)
                ),
            }
        )

    rate, burst = _compute_control_intensity(control_timestamps)

    return OtCommandSummary(
        path=path,
        command_counts=command_counts,
        sources=sources,
        destinations=destinations,
        command_sessions=command_sessions,
        command_session_times=command_session_times,
        control_targets=control_targets,
        control_rate_per_min=rate,
        control_burst_max=burst,
        control_burst_window=60,
        fast_mode=True,
        fast_notes=fast_notes,
        detections=detections,
        errors=errors,
        all_command_counts=all_command_counts,
        pair_commands=pair_commands,
        pair_command_times=pair_command_times,
    )


@fan_out
def analyze_ot_commands(
    path: Path,
    show_status: bool = True,
    fast: bool = False,
    config: OtControlConfig | None = None,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> OtCommandSummary:
    if fast:
        return _analyze_ot_commands_fast(
            path, show_status=show_status, config=config, packets=packets, meta=meta
        )

    base_markers = (
        _merge_markers(WRITE_MARKERS, config.write_markers) if config else WRITE_MARKERS
    )
    protocol_markers = config.protocol_markers if config else {}
    dnp3_control_names = {str(name).lower() for name in DNP3_CONTROL_NAMES if name}
    if config and config.dnp3_control_names:
        dnp3_control_names.update(
            {str(name).lower() for name in config.dnp3_control_names if name}
        )

    command_counts: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    destinations: Counter[str] = Counter()
    command_sessions: Counter[str] = Counter()
    command_session_times: dict[str, tuple[float | None, float | None]] = {}
    control_targets: dict[str, Counter[str]] = defaultdict(Counter)
    control_timestamps: list[float] = []
    errors: list[str] = []

    def _analyze(func, *args, **kwargs):
        return call_with_packet_view(
            func, path, *args, packets=packets, meta=meta, **kwargs
        )

    def _protocol_extra(label: str, extra: tuple[str, ...] = ()) -> tuple[str, ...]:
        return _merge_markers(protocol_markers.get(label.upper(), ()), extra)

    def _iec104_target(command: str) -> str:
        if command.startswith("IOA "):
            return command
        if command.startswith("C_") or "Control ASDU" in command:
            return command
        return command

    modbus = _analyze(analyze_modbus, show_status=show_status)
    modbus_extra = _protocol_extra("Modbus")
    # Requests only: a Modbus write is echoed in its response.
    modbus_requests = getattr(modbus, "request_func_counts", None) or modbus.func_counts
    _count_from_counter(
        modbus_requests, "Modbus", command_counts, modbus_extra, base_markers
    )
    errors.extend(modbus.errors or [])
    for msg in getattr(modbus, "messages", []) or []:
        if getattr(msg, "direction", None) == "response":
            continue  # the device echoing the write, not a command
        if _is_write_command(
            str(getattr(msg, "func_name", "")), modbus_extra, base_markers
        ):
            src = str(getattr(msg, "src_ip", "-"))
            dst = str(getattr(msg, "dst_ip", "-"))
            sources[src] += 1
            destinations[dst] += 1
            detail = str(getattr(msg, "detail", "") or getattr(msg, "func_name", ""))
            _track_session(
                command_sessions,
                command_session_times,
                "Modbus",
                src,
                dst,
                getattr(msg, "ts", None),
                control_timestamps,
            )
            _add_control_target(control_targets, "Modbus", dst, detail)

    dnp3 = _analyze(analyze_dnp3, show_status=show_status)
    dnp3_extra = _protocol_extra("DNP3")
    for key, count in _dnp3_command_view(dnp3).commands.items():  # type: ignore[attr-defined]
        key_text = str(key)
        if key_text.lower() in dnp3_control_names or _is_write_command(
            key_text, dnp3_extra, base_markers
        ):
            command_counts[f"DNP3:{key}"] += count
    errors.extend(dnp3.errors or [])
    for msg in getattr(dnp3, "messages", []) or []:
        func_name = str(getattr(msg, "func_name", ""))
        if getattr(msg, "routine", False):
            continue  # a g80/g50 Write: --dnp3's routine housekeeping
        if func_name.lower() in dnp3_control_names or _is_write_command(
            func_name, dnp3_extra, base_markers
        ):
            src = str(getattr(msg, "src_ip", "-"))
            dst = str(getattr(msg, "dst_ip", "-"))
            sources[src] += 1
            destinations[dst] += 1
            detail = str(
                getattr(msg, "object_summary", "") or getattr(msg, "func_name", "")
            )
            _track_session(
                command_sessions,
                command_session_times,
                "DNP3",
                src,
                dst,
                getattr(msg, "ts", None),
                control_timestamps,
            )
            _add_control_target(control_targets, "DNP3", dst, detail)

    cip = _analyze(analyze_cip, show_status=show_status)
    cip_extra = _protocol_extra("CIP")
    enip_extra = _protocol_extra("ENIP")
    _count_from_counter(
        getattr(cip, "cip_services", Counter()),
        "CIP",
        command_counts,
        cip_extra,
        base_markers,
    )
    _count_from_counter(
        getattr(cip, "enip_commands", Counter()),
        "ENIP",
        command_counts,
        enip_extra,
        base_markers,
    )
    errors.extend(getattr(cip, "errors", []) or [])
    _count_from_service_endpoints(
        getattr(cip, "service_endpoints", {}) or {},
        sources,
        destinations,
        command_sessions,
        command_session_times,
        "CIP",
        base_markers,
    )
    for art in getattr(cip, "artifacts", []) or []:
        if getattr(art, "kind", "") == "tag_write":
            dst = str(getattr(art, "dst", "-"))
            detail = str(getattr(art, "detail", "") or "tag_write")
            _add_control_target(control_targets, "CIP", dst, detail)

    iec = _analyze(analyze_iec104, show_status=show_status)
    iec_extra = _protocol_extra("IEC-104")
    _count_from_industrial(
        iec,
        "IEC-104",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        iec_extra,
        base_markers,
        control_timestamps,
        control_targets,
        _iec104_target,
    )
    errors.extend(getattr(iec, "errors", []) or [])

    s7 = _analyze(analyze_s7, show_status=show_status)
    s7_extra = _protocol_extra("S7")
    _count_from_industrial(
        s7,
        "S7",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        s7_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(s7, "errors", []) or [])

    opc = _analyze(analyze_opc, show_status=show_status)
    opc_extra = _protocol_extra("OPC UA")
    _count_from_industrial(
        opc,
        "OPC UA",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        opc_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(opc, "errors", []) or [])

    codesys = _analyze(analyze_codesys, show_status=show_status)
    codesys_extra = _protocol_extra("CODESYS")
    _count_from_industrial(
        codesys,
        "CODESYS",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        codesys_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(codesys, "errors", []) or [])

    pccc = _analyze(analyze_pccc, show_status=show_status)
    pccc_extra = _protocol_extra("PCCC")
    _count_from_industrial(
        pccc,
        "PCCC",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        pccc_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(pccc, "errors", []) or [])

    niagara = _analyze(analyze_niagara, show_status=show_status)
    niagara_extra = _protocol_extra("Niagara")
    _count_from_industrial(
        niagara,
        "Niagara",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        niagara_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(niagara, "errors", []) or [])

    mqtt = _analyze(analyze_mqtt, show_status=show_status)
    mqtt_extra = _protocol_extra("MQTT")
    _count_from_industrial(
        mqtt,
        "MQTT",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        mqtt_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(mqtt, "errors", []) or [])

    bacnet = _analyze(analyze_bacnet, show_status=show_status)
    bacnet_extra = _protocol_extra("BACnet")
    _count_from_industrial(
        bacnet,
        "BACnet",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        bacnet_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(bacnet, "errors", []) or [])

    # Table-driven analyzers (KNXnet/IP, XGT, ROC Plus, ADS, DLMS, C12.22,
    # LonTalk, POWERLINK), TriStation, OPC Classic, CSP and ICCP: same
    # plumbing, with each protocol's own state-changing verbs added to the
    # write markers (ADS and ICCP follow their analyzer's own rule instead).
    extra_sources: list[tuple[str, object, tuple[str, ...]]] = [
        (spec.label, _analyze(spec.analyzer(), show_status=show_status), control_markers_for(spec.label))
        for spec in OT_EXTRA
    ]
    extra_sources.append(
        ("TriStation", _analyze(analyze_safety, show_status=show_status), TRISTATION_MARKERS)
    )
    extra_sources.append(
        ("HART-IP", _analyze(analyze_hart, show_status=show_status), HART_MARKERS)
    )
    extra_sources.append(("OPC Classic", _opc_classic_control_view(
        _analyze(analyze_opc_classic, show_status=show_status)), ()))
    extra_sources.append(("CSP", _analyze(analyze_csp, show_status=show_status), ()))
    extra_sources.append(
        ("ICCP", command_view("ICCP", _analyze(analyze_iccp, show_status=show_status)), ())
    )
    for label, summary, markers in extra_sources:
        _count_from_industrial(
            summary,
            label,
            command_counts,
            sources,
            destinations,
            command_sessions,
            command_session_times,
            _merge_markers(_protocol_extra(label), markers),
            base_markers,
            control_timestamps,
            control_targets,
        )
        errors.extend(getattr(summary, "errors", []) or [])

    # IEC 60870-5-101/103 control commands carrying an Activation cause.
    iec101 = command_view("IEC-101/103", _analyze(analyze_iec101_103, show_status=show_status))
    iec101_extra = _protocol_extra("IEC-101/103")
    _count_from_counter(
        getattr(iec101, "commands", Counter()), "IEC-101/103", command_counts, iec101_extra, base_markers
    )
    _count_from_service_endpoints(
        getattr(iec101, "service_endpoints", {}) or {},
        sources,
        destinations,
        command_sessions,
        command_session_times,
        "IEC-101/103",
        base_markers,
        iec101_extra,
        control_targets,
    )
    errors.extend(getattr(iec101, "errors", []) or [])

    # C37.118 command frames: turning a PMU's data stream off (or on).
    synchrophasor = _analyze(analyze_synchrophasor, show_status=show_status)
    synchrophasor_extra = _merge_markers(_protocol_extra("C37.118"), SYNCHROPHASOR_MARKERS)
    _count_from_counter(
        getattr(synchrophasor, "commands", None) or Counter(),
        "C37.118",
        command_counts,
        synchrophasor_extra,
        base_markers,
    )
    errors.extend(getattr(synchrophasor, "errors", []) or [])

    coap = _analyze(analyze_coap, show_status=show_status)
    coap_extra = _merge_markers(_protocol_extra("CoAP"), COAP_WRITE_MARKERS)
    _count_from_industrial(
        coap,
        "CoAP",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        coap_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(coap, "errors", []) or [])

    df1 = _analyze(analyze_df1, show_status=show_status)
    df1_extra = _protocol_extra("DF1")
    _count_from_industrial(
        df1,
        "DF1",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        df1_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(df1, "errors", []) or [])

    ethercat = _analyze(analyze_ethercat, show_status=show_status)
    ethercat_extra = _merge_markers(_protocol_extra("EtherCAT"), ETHERCAT_WRITE_MARKERS)
    _count_from_industrial(
        ethercat,
        "EtherCAT",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        ethercat_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(ethercat, "errors", []) or [])

    fins = _analyze(analyze_fins, show_status=show_status)
    fins_extra = _protocol_extra("FINS")
    _count_from_industrial(
        fins,
        "FINS",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        fins_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(fins, "errors", []) or [])

    melsec = _analyze(analyze_melsec, show_status=show_status)
    melsec_extra = _protocol_extra("MELSEC")
    _count_from_industrial(
        melsec,
        "MELSEC",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        melsec_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(melsec, "errors", []) or [])

    mms = _analyze(analyze_mms, show_status=show_status)
    mms_extra = _protocol_extra("MMS")
    _count_from_industrial(
        mms,
        "MMS",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        mms_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(mms, "errors", []) or [])

    modicon = _analyze(analyze_modicon, show_status=show_status)
    modicon_extra = _protocol_extra("Modicon")
    _count_from_industrial(
        modicon,
        "Modicon",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        modicon_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(modicon, "errors", []) or [])

    profinet = _analyze(analyze_profinet, show_status=show_status)
    profinet_extra = _protocol_extra("Profinet")
    _count_from_industrial(
        profinet,
        "Profinet",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        profinet_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(profinet, "errors", []) or [])

    srtp = _analyze(analyze_srtp, show_status=show_status)
    srtp_extra = _protocol_extra("SRTP")
    _count_from_industrial(
        srtp,
        "SRTP",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        srtp_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(srtp, "errors", []) or [])

    yokogawa = _analyze(analyze_yokogawa, show_status=show_status)
    yokogawa_extra = _protocol_extra("Yokogawa")
    _count_from_industrial(
        yokogawa,
        "Yokogawa",
        command_counts,
        sources,
        destinations,
        command_sessions,
        command_session_times,
        yokogawa_extra,
        base_markers,
        control_timestamps,
        control_targets,
    )
    errors.extend(getattr(yokogawa, "errors", []) or [])

    pcworx = _analyze(analyze_pcworx, show_status=show_status)
    pcworx_markers = _merge_markers(base_markers, _protocol_extra("PCWorx"))
    _count_from_artifacts(
        getattr(pcworx, "artifacts", []) or [],
        "PCWorx",
        command_counts,
        sources,
        destinations,
        pcworx_markers,
    )
    errors.extend(getattr(pcworx, "errors", []) or [])

    prconos = _analyze(analyze_prconos, show_status=show_status)
    prconos_markers = _merge_markers(base_markers, _protocol_extra("ProConOS"))
    _count_from_artifacts(
        getattr(prconos, "artifacts", []) or [],
        "ProConOS",
        command_counts,
        sources,
        destinations,
        prconos_markers,
    )
    errors.extend(getattr(prconos, "errors", []) or [])

    # Aggregate ALL observed commands (reads + writes) per protocol from the
    # analyzers already run above, so the view is useful on read-only captures.
    all_command_counts: Counter[str] = Counter()
    _all_sources: list[tuple[str, Counter]] = [
        ("Modbus", getattr(modbus, "request_func_counts", None) or getattr(modbus, "func_counts", Counter())),
        ("DNP3", getattr(dnp3, "func_counts", Counter())),
        ("CIP", getattr(cip, "cip_services", Counter())),
        ("ENIP", getattr(cip, "enip_commands", Counter())),
        ("IEC-104", getattr(iec, "commands", Counter())),
        ("S7", getattr(s7, "commands", Counter())),
        ("OPC-UA", getattr(opc, "commands", Counter())),
        ("CODESYS", getattr(codesys, "commands", Counter())),
        ("PCCC", getattr(pccc, "commands", Counter())),
        ("Niagara", getattr(niagara, "commands", Counter())),
        ("MQTT", getattr(mqtt, "commands", Counter())),
        ("BACnet", getattr(bacnet, "commands", Counter())),
        ("CoAP", getattr(coap, "commands", Counter())),
        ("DF1", getattr(df1, "commands", Counter())),
        ("EtherCAT", getattr(ethercat, "commands", Counter())),
        ("FINS", getattr(fins, "commands", Counter())),
        ("MELSEC", getattr(melsec, "commands", Counter())),
        ("MMS", getattr(mms, "commands", Counter())),
        ("Modicon", getattr(modicon, "commands", Counter())),
        ("PROFINET", getattr(profinet, "commands", Counter())),
        ("SRTP", getattr(srtp, "commands", Counter())),
        ("Yokogawa", getattr(yokogawa, "commands", Counter())),
        ("PCWorx", getattr(pcworx, "commands", Counter())),
        ("ProConOS", getattr(prconos, "commands", Counter())),
    ]
    _all_sources.extend(
        (label, getattr(summary, "commands", Counter())) for label, summary, _m in extra_sources
    )
    _all_sources.append(("IEC-101/103", getattr(iec101, "commands", Counter())))
    _all_sources.append(("C37.118", getattr(synchrophasor, "commands", None) or Counter()))
    # Publish/subscribe streams carry no commands; record that they were seen
    # so the report does not call an IEC 61850 capture "read-only". A C37.118
    # stream with command frames is counted above instead.
    unnormalized: list[str] = []
    for label, func in (("GOOSE", analyze_goose), ("SV", analyze_sv), ("C37.118", analyze_synchrophasor)):
        try:
            seen = _analyze(func, show_status=False)
        except Exception:  # noqa: BLE001
            continue
        count = int(getattr(seen, "goose_packets", 0) or getattr(seen, "sv_packets", 0)
                    or getattr(seen, "synchrophasor_packets", 0) or 0)
        if count and not (label == "C37.118" and getattr(seen, "commands", None)):
            unnormalized.append(label)
    for _label, _ctr in _all_sources:
        for _cmd, _cnt in (_ctr or Counter()).items():
            all_command_counts[f"{_label}:{_cmd}"] += _cnt

    # CoAP's PUT/POST are its writes; every other protocol's markers are the
    # configured ones its own counting above used.
    marker_overrides = {"CoAP": coap_extra}
    pair_sources: list[tuple[str, object, tuple[str, ...]]] = [
        (label, summary, marker_overrides.get(label) or _protocol_extra(label))
        for label, summary in (
            ("Modbus", modbus), ("DNP3", dnp3), ("CIP", cip), ("IEC-104", iec),
            ("S7", s7), ("OPC-UA", opc), ("CODESYS", codesys), ("PCCC", pccc),
            ("Niagara", niagara), ("MQTT", mqtt), ("BACnet", bacnet), ("CoAP", coap),
            ("DF1", df1), ("EtherCAT", ethercat), ("FINS", fins), ("MELSEC", melsec),
            ("MMS", mms), ("Modicon", modicon), ("PROFINET", profinet), ("SRTP", srtp),
            ("Yokogawa", yokogawa), ("PCWorx", pcworx), ("ProConOS", prconos),
        )
    ]
    pair_sources.extend(
        (label, summary, _merge_markers(_protocol_extra(label), markers))
        for label, summary, markers in extra_sources
    )
    pair_sources.append(("IEC-101/103", iec101, iec101_extra))
    pair_command_times: dict[tuple[str, str, str, str, bool], tuple[float, float]] = {}
    pair_commands = _collect_pair_commands(pair_sources, base_markers, dnp3_control_names, pair_command_times)

    detections: list[dict[str, object]] = []
    if command_counts:
        detections.append(
            {
                # Graded as --threats grades the same commands (by the most
                # consequential kind seen); always "warning" before, while
                # --threats called the same commands HIGH.
                "severity": worst_command_severity(command_counts),
                "summary": "OT control/write command activity observed",
                "details": "; ".join(
                    f"{cmd} ({count})" for cmd, count in command_counts.most_common(8)
                ),
            }
        )

    rate, burst = _compute_control_intensity(control_timestamps)

    return OtCommandSummary(
        path=path,
        command_counts=command_counts,
        sources=sources,
        destinations=destinations,
        command_sessions=command_sessions,
        command_session_times=command_session_times,
        control_targets=control_targets,
        control_rate_per_min=rate,
        control_burst_max=burst,
        control_burst_window=60,
        fast_mode=False,
        fast_notes=[],
        detections=detections,
        errors=errors,
        all_command_counts=all_command_counts,
        unnormalized_streams=unnormalized,
        pair_commands=pair_commands,
        pair_command_times=pair_command_times,
    )
