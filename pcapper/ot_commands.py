"""--ot-commands: what every OT protocol was used for. The analyzers of the
protocols say which requests change a device, who sent them and what the
device answered; this brings them together."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, Optional

from .dnp3_wire import FUNCTIONS as DNP3_FUNCTIONS
from .findings import read, told_elsewhere
from .coloring import severity_rank
from .iec_wire import type_name as iec_type_name
from .ot_acts import OtAction, OtOperation
from .pcap_cache import PcapMeta
from .utils import call_with_packet_view, fan_out, memoize_analysis

CHANGING = ("control", "write")
# What --ot-commands-fast reads: the protocols control systems use most.
_FAST = frozenset({
    "--modbus", "--dnp3", "--cip", "--iec104", "--s7", "--mms", "--bacnet", "--fins", "--melsec", "--coap", "--mqtt", "--profinet", "--modicon"})
# Findings about where a protocol was seen, not about what it was used for.
_ABOUT_THE_NETWORK = frozenset({"T0883", "T1571", "T0885"})


@dataclass
class OtCommand(OtOperation):
    """A request of one protocol, with who sent it and how it was answered."""

    protocol: str = ""

    @property
    def changes(self) -> bool:
        return self.kind in CHANGING


@dataclass
class OtCommandSummary:
    path: Path
    commands: list[OtCommand] = field(default_factory=list)  # those that change a device first
    actions: list[OtAction] = field(default_factory=list)  # in order of time
    detections: list[dict[str, object]] = field(default_factory=list)
    protocol_packets: Counter[str] = field(default_factory=Counter)
    published: list[str] = field(default_factory=list)  # protocols that send without being asked
    # What was written to or switched, by protocol: "10.0.0.5 unit 1 register 40".
    control_targets: dict[str, Counter[str]] = field(default_factory=dict)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    fast_mode: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def command_counts(self) -> Counter[str]:
        """The requests that change a device, as "protocol:request"."""
        return Counter({f"{row.protocol}:{row.name}": row.request_count for row in self.commands if row.changes})

    @property
    def pair_commands(self) -> Counter[tuple[str, str, str, str, bool]]:
        """Every request by (protocol, client, device, name, changes a device)."""
        return Counter({(row.protocol, *_ends(flow), row.name, row.changes): count for row in self.commands for flow, count in row.flows.items()})

    @property
    def pair_command_times(self) -> dict[tuple[str, str, str, str, bool], tuple[float, float]]:
        return {(row.protocol, *_ends(flow), row.name, row.changes): (window["first_seen"], window["last_seen"])
                for row in self.commands for flow, window in row.windows.items()}


def _ends(flow: str) -> tuple[str, str]:
    client, _, device = flow.partition(" -> ")
    return client, device


@dataclass(frozen=True)
class OtControlConfig:
    """Words of the user's own that make a request a change."""

    write_markers: tuple[str, ...] = ()
    protocol_markers: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def marks(self, protocol: str, name: str) -> bool:
        words = self.write_markers + tuple(word for key, markers in self.protocol_markers.items() if _names(key, protocol) for word in markers)
        return any(word in name.lower() for word in words)


def _plain(text: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", text.upper())


def _names(key: str, protocol: str) -> bool:
    """Whether the user means a protocol: by its name or a word of it."""
    key = "EtherNet/IP" if key.upper() == "ENIP" else key
    return _plain(key) in {_plain(protocol), *(_plain(word) for word in re.split(r"[\s/-]+", protocol))}


def _words(values: object) -> tuple[str, ...]:
    items = values if isinstance(values, (list, tuple, set)) else [values] if values else []
    return tuple(dict.fromkeys(text for text in (str(item).strip().lower() for item in items) if text))


def _numbered(section: object, key: str, name_of: object) -> tuple[str, ...]:
    """The names of the numbers under ``key``, and those given as names."""
    if not isinstance(section, dict):
        return ()
    names = []
    for number in section.get(key) or []:
        try:
            names.append(name_of(int(number)))  # type: ignore[operator]
        except (TypeError, ValueError):
            continue
    return _words(names) + _words(section.get("names"))


def load_ot_control_config(path: Path) -> OtControlConfig:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yml", ".yaml"}:
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise ValueError("YAML config requires PyYAML to be installed.") from exc
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text) if text.strip() else {}
    if not isinstance(data, dict):
        raise ValueError("OT control config must be a JSON/YAML object.")
    markers = data.get("protocol_markers")
    by_protocol = {str(key).strip().upper(): _words(value) for key, value in (markers.items() if isinstance(markers, dict) else ()) if str(key).strip()}
    mms = data.get("mms")
    for key, names in (
        ("DNP3", _numbered(data.get("dnp3"), "functions", lambda code: DNP3_FUNCTIONS.get(code, f"Function {code}"))),
        ("IEC-104", _numbered(data.get("iec104"), "asdu_types", iec_type_name)),
        ("MMS", _words(mms.get("services")) + _words(mms.get("names")) if isinstance(mms, dict) else ()),
    ):
        if names:
            by_protocol[key] = tuple(dict.fromkeys(by_protocol.get(key, ()) + names))
    return OtControlConfig(_words(data.get("write_markers")), {key: value for key, value in by_protocol.items() if value})


@fan_out
@memoize_analysis
def analyze_ot_commands(
    path: Path,
    show_status: bool = True,
    fast: bool = False,
    config: OtControlConfig | None = None,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> OtCommandSummary:
    from .threats import sources, told

    result = OtCommandSummary(path=path, fast_mode=fast)
    for source in sources():
        if not source.protocol or fast and source.flag not in _FAST:
            continue
        summary = call_with_packet_view(source.analyze, path, packets=packets, meta=meta, show_status=show_status)
        result.errors += [f"{source.name}: {error}" for error in getattr(summary, "errors", None) or []]
        packets_seen = getattr(summary, source.packets)
        if not packets_seen:
            continue
        result.protocol_packets[source.protocol] += packets_seen
        first, last = getattr(summary, "first_seen", None), getattr(summary, "last_seen", None)
        if first is not None and last is not None:
            result.first_seen = first if result.first_seen is None else min(result.first_seen, first)
            result.last_seen = last if result.last_seen is None else max(result.last_seen, last)
        operations = getattr(summary, "operations", None)
        if operations is None:
            result.published.append(source.protocol)
            continue
        for row in operations:
            if row.told_by:
                continue
            kind = "write" if row.kind not in CHANGING and config is not None and config.marks(source.protocol, row.name) else row.kind
            result.commands.append(OtCommand(**{**vars(row), "kind": kind}, protocol=source.protocol))
        result.actions += [replace(action, protocol=source.protocol) for action in getattr(summary, "actions", None) or [] if not action.told_by]
        targets = getattr(summary, "targets", None)
        if targets:
            result.control_targets.setdefault(source.protocol, Counter()).update(targets)
        for record in [*(getattr(summary, "anomalies", None) or []), *(getattr(summary, "detections", None) or [])]:
            found = read(record)
            if found.attack and severity_rank(found.severity) >= 2 and found.attack.split()[0] not in _ABOUT_THE_NETWORK and not told_elsewhere(record):
                result.detections.append(told(source.name, record))
    rank = {"control": 0, "write": 1}
    result.commands.sort(key=lambda row: (rank.get(row.kind, 2), -row.request_count, row.protocol, row.name))
    result.actions.sort(key=lambda act: (act.ts is None, act.ts or 0.0, act.packet))
    result.detections.sort(key=lambda row: -severity_rank(str(row["severity"])))
    return result


def who_changes_what(commands: Iterable[OtCommand]) -> list[tuple[str, str, str, Counter[str], Optional[float], Optional[float]]]:
    """(client, device, protocol, requests, first, last) of those who change
    a device, the busiest first."""
    rows: dict[tuple[str, str, str], tuple[Counter[str], list[float]]] = {}
    for row in commands:
        if row.changes:
            for flow, count in row.flows.items():
                names, times = rows.setdefault((*_ends(flow), row.protocol), (Counter(), []))
                names[row.name] += count
                times += (row.windows.get(flow) or {}).values()
    return [(*key, names, min(times, default=None), max(times, default=None))
            for key, (names, times) in sorted(rows.items(), key=lambda item: (-sum(item[1][0].values()), item[0]))]
