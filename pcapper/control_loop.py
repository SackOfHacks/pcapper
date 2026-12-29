"""--control-loop: how the values of the process moved, and who moved them.

The analyzers of the protocols follow each register, tag and point through
the capture; this brings them together. A write is a finding here only when
it takes a value far from everything it stood at before: that a value was
written at all is told by the protocol's own report.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional

from .bacnet import analyze_bacnet
from .bsap import analyze_bsap
from .cip import analyze_cip
from .dlms import analyze_dlms
from .dnp3 import analyze_dnp3
from .fins import analyze_fins
from .genisys import analyze_genisys
from .iec101_103 import analyze_iec101_103
from .iec104 import analyze_iec104
from .industrial_helpers import IndustrialAnomaly
from .knx import analyze_knx
from .melsec import analyze_melsec
from .modbus import analyze_modbus
from .opc import analyze_opc
from .opc_classic import analyze_opc_classic
from .pcap_cache import PcapMeta
from .process_values import ProcessValue, ValueWrite, in_order
from .s7 import analyze_s7
from .safety import analyze_safety
from .srtp import analyze_srtp
from .utils import call_with_packet_view, fan_out, memoize_analysis
from .xgt import analyze_xgt

# The protocols whose messages say what a value is a value of, with the count
# of their packets.
PROTOCOLS = {
    "Modbus": (analyze_modbus, "modbus_packets"), "DNP3": (analyze_dnp3, "protocol_packets"), "S7": (analyze_s7, "protocol_packets"),
    "CIP": (analyze_cip, "cip_packets"), "IEC-104": (analyze_iec104, "protocol_packets"),
    "IEC-101/103": (analyze_iec101_103, "protocol_packets"), "FINS": (analyze_fins, "protocol_packets"), "BACnet": (analyze_bacnet, "protocol_packets"),
    "OPC UA": (analyze_opc, "protocol_packets"), "Triconex": (analyze_safety, "protocol_packets"),
    "MELSEC": (analyze_melsec, "protocol_packets"), "GE SRTP": (analyze_srtp, "protocol_packets"), "OPC Classic": (analyze_opc_classic, "protocol_packets"),
    "XGT FEnet": (analyze_xgt, "protocol_packets"), "BSAP": (analyze_bsap, "protocol_packets"), "Genisys": (analyze_genisys, "protocol_packets"),
    "KNXnet/IP": (analyze_knx, "protocol_packets"), "DLMS/COSEM": (analyze_dlms, "protocol_packets"),
}
_ENOUGH = 10  # times a value must have been seen before one can say where it usually is


@dataclass
class ControlLoopSummary:
    path: Path
    values: list[ProcessValue] = field(default_factory=list)  # written or moved, those written first
    writes: list[ValueWrite] = field(default_factory=list)  # each one that moved a value
    protocol_packets: Counter[str] = field(default_factory=Counter)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    errors: list[str] = field(default_factory=list)


def number_text(value: Optional[float]) -> str:
    """ "1,250", "0.75", "off" is left to the reports of the protocols."""
    if value is None:
        return "-"
    return f"{int(value):,}" if float(value).is_integer() and abs(value) < 1e15 else f"{value:,.6g}"


def _far(write: ValueWrite) -> bool:
    """Whether a value was taken far from all that it stood at before: by
    more than three times its range, and more than its size. A switch or a
    number of a mode, which jump as a matter of course, stay within 100."""
    if write.min_value is None or write.max_value is None or write.seen_count < _ENOUGH:
        return False
    low, high = write.min_value, write.max_value
    margin = max(3 * (high - low), abs(low), abs(high), 100)
    return not low - margin <= write.new <= high + margin


def _findings(writes: list[ValueWrite]) -> list[IndustrialAnomaly]:
    worst: dict[tuple[str, str, str], ValueWrite] = {}
    for write in writes:
        if _far(write):
            worst.setdefault((write.client, write.device, write.place), write)  # what follows is measured against it
    found = []
    for (client, device, place), write in worst.items():
        usual = number_text(write.min_value) if write.min_value == write.max_value else (
            f"between {number_text(write.min_value)} and {number_text(write.max_value)}")
        found.append(IndustrialAnomaly(
            "MEDIUM", "Value written far outside its range",
            f"{place}: {number_text(write.old)} to {number_text(write.new)}, had been {usual} all {write.seen_count:,} times it was seen",
            client, device, write.ts or 0.0, attack="T0836", evidence=[f"packet {write.packet}"]))
    return found


def control_loop_of(path: Path, summaries: dict[str, Any]) -> ControlLoopSummary:
    """From the analyses of the protocols, by name."""
    result = ControlLoopSummary(path=path)
    for protocol, (_analyze, counter) in PROTOCOLS.items():
        summary = summaries.get(protocol)
        packets = getattr(summary, counter, 0)
        if summary is None or not packets:
            continue
        result.protocol_packets[protocol] += packets
        result.values += [replace(row, protocol=protocol) for row in summary.values]
        result.writes += [replace(row, protocol=protocol) for row in summary.value_writes]
        times = [ts for ts in (summary.first_seen, summary.last_seen, result.first_seen, result.last_seen) if ts is not None]
        result.first_seen, result.last_seen = min(times, default=None), max(times, default=None)
    result.values.sort(key=in_order)
    result.writes.sort(key=lambda row: (row.ts is None, row.ts or 0.0, row.packet))
    result.anomalies = _findings(result.writes)
    return result


@fan_out
@memoize_analysis
def analyze_control_loop(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ControlLoopSummary:
    summaries = {name: call_with_packet_view(analyze, path, packets=packets, meta=meta, show_status=show_status)
                 for name, (analyze, _counter) in PROTOCOLS.items()}
    result = control_loop_of(path, summaries)
    result.errors = [f"{name}: {error}" for name, summary in summaries.items() for error in summary.errors]
    return result


def merge_control_loop_summaries(summaries: list[ControlLoopSummary]) -> ControlLoopSummary:
    merged = ControlLoopSummary(path=Path(f"ALL_PCAPS_{len(summaries)}"))
    values: dict[tuple[str, str, str], ProcessValue] = {}
    for summary in summaries:
        merged.protocol_packets.update(summary.protocol_packets)
        merged.writes += summary.writes
        merged.errors += [error for error in summary.errors if error not in merged.errors]
        merged.anomalies += summary.anomalies
        times = [ts for one in (merged, summary) for ts in (one.first_seen, one.last_seen) if ts is not None]
        merged.first_seen, merged.last_seen = min(times, default=None), max(times, default=None)
        for row in summary.values:
            seen = values.get((row.protocol, row.device, row.place))
            if seen is None:
                values[(row.protocol, row.device, row.place)] = replace(row, writers=Counter(row.writers))
                continue
            later = (row.last_seen or 0.0) >= (seen.last_seen or 0.0)
            seen.min_value, seen.max_value = min(seen.min_value, row.min_value), max(seen.max_value, row.max_value)
            seen.last_value = row.last_value if later else seen.last_value
            seen.seen_count += row.seen_count
            seen.change_count += row.change_count
            seen.write_count += row.write_count
            seen.writers.update(row.writers)
            seen.first_seen = min((ts for ts in (seen.first_seen, row.first_seen) if ts is not None), default=None)
            seen.last_seen = max((ts for ts in (seen.last_seen, row.last_seen) if ts is not None), default=None)
    merged.values = sorted(values.values(), key=in_order)
    merged.writes.sort(key=lambda row: (row.ts is None, row.ts or 0.0, row.packet))
    return merged
