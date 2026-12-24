from __future__ import annotations

import math
import re
import struct
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .ot_ports import foreign_service_reply
from .utils import is_private_ip as _is_private_ip
from .utils import is_public_ip as _is_public_ip
from .utils import memoize_analysis, packet_length

try:
    from scapy.layers.inet import IP, TCP
    from scapy.packet import Padding, Raw
except ImportError:
    TCP = IP = Padding = Raw = None

from .device_detection import device_fingerprint_from_fields
from .equipment import equipment_artifacts
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PassStats, PcapMeta, iter_packets
from .utils import extract_packet_endpoints, safe_float

# --- Constants ---

MODBUS_TCP_PORT = 502
PROTOCOL_ID_MODBUS = 0

FUNC_NAMES = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    7: "Read Exception Status",
    8: "Diagnostics",
    11: "Get Comm Event Counter",
    12: "Get Comm Event Log",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    17: "Report Server ID",
    20: "Read File Record",
    21: "Write File Record",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
    24: "Read FIFO Queue",
    43: "Encapsulated Interface Transport (Read Device ID)",
}

WRITE_FUNCTIONS = {5, 6, 15, 16, 21, 22, 23}
DIAGNOSTIC_FUNCTIONS = {8, 43}

# FC8 (Diagnostics) sub-function codes that have operational/forensic impact.
DANGEROUS_DIAG_SUBFUNCS = {
    0x0001: "Restart Communications",
    0x0004: "Force Listen-Only Mode",
    0x000A: "Clear Counters & Diagnostic Register",
}
ENUMERATION_FUNCTIONS = {17, 43}

# Public function codes defined by the Modbus Application Protocol spec (v1.1b3).
# Anything outside this set that is not a known vendor range is treated as a
# protocol violation (fuzzing / exploitation / non-compliant client).
PUBLIC_FUNCTION_CODES = {1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43}
# Read function codes (used to build the read side of the register map + the
# read-then-write recon->manipulate correlation).
READ_FUNCTIONS = {1, 2, 3, 4}

WRITE_BASELINE_MIN = 10
MAX_MODBUS_STREAMS = 4096
MAX_MODBUS_ADU_SIZE = 260

# Pairing / orphan / phantom thresholds — kept conservative so pre-established
# sessions and capture cut-off (requests/responses whose counterpart falls
# outside the capture window) don't produce spurious DoS/injection findings.
PAIRING_MIN_COUNT = 20
PAIRING_MIN_RATIO = 0.2
STATIC_TRANSID_MIN_REQ = 20
STATIC_TRANSID_MAX_DISTINCT = 2

EXCEPTION_CODES = {
    1: "Illegal Function",
    2: "Illegal Data Address",
    3: "Illegal Data Value",
    4: "Server Device Failure",
    5: "Acknowledge",
    6: "Server Device Busy",
    8: "Memory Parity Error",
    10: "Gateway Path Unavailable",
    11: "Gateway Target Device Failed to Respond",
}

PACKET_BUCKETS = [
    (64, "<=64"),
    (128, "65-128"),
    (256, "129-256"),
    (512, "257-512"),
    (1024, "513-1024"),
    (1500, "1025-1500"),
    (9000, "1501-9000"),
]

FLOW_BUCKETS = [
    (0.0, 1.0, "<=1s"),
    (1.0, 10.0, "1-10s"),
    (10.0, 60.0, "10-60s"),
    (60.0, 300.0, "1-5m"),
    (300.0, 1800.0, "5-30m"),
    (1800.0, float("inf"), ">30m"),
]

# --- Dataclasses ---


@dataclass
class ModbusMessage:
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    trans_id: int
    unit_id: int
    func_code: int
    func_name: str
    is_exception: bool = False
    exception_code: Optional[int] = None
    exception_desc: Optional[str] = None
    payload_len: int = 0
    detail: Optional[str] = None
    direction: Optional[str] = None


@dataclass
class ModbusAnomaly:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    description: str
    src: str
    dst: str
    ts: float


@dataclass
class ModbusArtifact:
    kind: str
    detail: str
    src: str
    dst: str
    ts: float


@dataclass
class ModbusAnalysis:
    path: Path
    duration: float = 0.0
    # When the traffic starts and ends: -summarize spans them (a duration
    # alone could only be added up, as if the captures never overlapped).
    start_ts: float | None = None
    end_ts: float | None = None
    total_packets: int = 0
    modbus_packets: int = 0
    total_bytes: int = 0
    modbus_bytes: int = 0
    modbus_payload_bytes: int = 0

    # Statistics
    func_counts: Counter[str] = field(default_factory=Counter)  # every frame, both directions
    # Requests only (a write is echoed in its response, so func_counts counts
    # each command twice): what a client asked a device to do.
    request_func_counts: Counter[str] = field(default_factory=Counter)
    unit_ids: Counter[int] = field(default_factory=Counter)
    src_ips: Counter[str] = field(default_factory=Counter)  # Client IPs usually
    dst_ips: Counter[str] = field(default_factory=Counter)  # Server/PLC IPs
    client_bytes: Counter[str] = field(default_factory=Counter)
    server_bytes: Counter[str] = field(default_factory=Counter)
    endpoint_packets: Counter[str] = field(default_factory=Counter)
    endpoint_bytes: Counter[str] = field(default_factory=Counter)
    service_endpoints: Dict[str, Counter[str]] = field(default_factory=dict)
    packet_size_hist: Counter[str] = field(default_factory=Counter)
    payload_size_hist: Counter[str] = field(default_factory=Counter)
    packet_size_stats: Dict[str, float] = field(default_factory=dict)
    payload_size_stats: Dict[str, float] = field(default_factory=dict)
    flow_duration_buckets: Dict[str, Counter[str]] = field(default_factory=dict)

    # Baseline / inventory (forensics + threat-hunting framing)
    first_seen: Dict[str, float] = field(default_factory=dict)
    register_map: Dict[str, Dict[str, object]] = field(default_factory=dict)
    session_cadence: List[dict[str, object]] = field(default_factory=list)
    rtt_by_server: Dict[str, Dict[str, float]] = field(default_factory=dict)
    pairing: Dict[str, int] = field(default_factory=dict)

    # Activity
    messages: List[ModbusMessage] = field(default_factory=list)
    artifacts: List[ModbusArtifact] = field(default_factory=list)
    anomalies: List[ModbusAnomaly] = field(default_factory=list)
    value_changes: List[dict[str, object]] = field(default_factory=list)
    # Observed value range per register: (server, unit, register type,
    # address) -> [min, max, samples, first time of min, first time of max],
    # from read responses paired with their request and from decoded write
    # values. What --baseline profiles.
    register_ranges: Dict[Tuple[str, int, str, int], List[int]] = field(default_factory=dict)
    # One record per (function, unit, master, server) write stream: count,
    # first/last time and the last request detail (target + values).
    write_targets: List[dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def masters(self) -> List[str]:
        """Source IPs that issued Modbus requests (the polling masters)."""
        return list(self.src_ips.keys())

    @property
    def write_count(self) -> int:
        total = 0
        for name, cnt in self.func_counts.items():
            if "write" in name.lower():
                total += cnt
        return total

    @property
    def exception_count(self) -> int:
        return sum(1 for m in self.messages if m.is_exception)

    @property
    def unique_clients(self) -> int:
        return len(self.src_ips)

    @property
    def unique_servers(self) -> int:
        return len(self.dst_ips)

    @property
    def error_rate(self) -> float:
        if not self.messages:
            return 0.0
        errs = sum(1 for m in self.messages if m.is_exception)
        return (errs / len(self.messages)) * 100


def _bucketize(size: int) -> str:
    for ceiling, label in PACKET_BUCKETS:
        if size <= ceiling:
            return label
    return ">9000"


def _append_sample(samples: List[int], value: int, max_len: int = 50000) -> None:
    samples.append(value)
    if len(samples) > max_len:
        del samples[::2]


def _percentile(sorted_vals: List[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return float(sorted_vals[idx])


def _stats_from_samples(samples: List[int]) -> Dict[str, float]:
    if not samples:
        return {"min": 0.0, "max": 0.0, "avg": 0.0, "p50": 0.0, "p95": 0.0}
    sorted_vals = sorted(samples)
    total = sum(sorted_vals)
    return {
        "min": float(sorted_vals[0]),
        "max": float(sorted_vals[-1]),
        "avg": total / max(len(sorted_vals), 1),
        "p50": _percentile(sorted_vals, 50.0),
        "p95": _percentile(sorted_vals, 95.0),
    }


def _bucketize_duration(duration: float) -> str:
    for low, high, label in FLOW_BUCKETS:
        if low <= duration <= high:
            return label
    return ">30m"


# Registers whose value range is kept (a large plant reads tens of thousands).
MAX_REGISTER_RANGES = 50_000


def _modbus_reg_type(func_code: int) -> Optional[str]:
    if func_code in {1, 5, 15}:
        return "coil"
    if func_code == 2:
        return "discrete_input"
    if func_code in {3, 6, 16, 22, 23}:
        return "holding_register"
    if func_code == 4:
        return "input_register"
    return None


def _format_register_range(
    reg_type: Optional[str], addr: Optional[int], qty: Optional[int]
) -> str:
    if addr is None:
        return ""
    if qty is None or qty <= 1:
        return f"{reg_type or 'register'}[{addr}]"
    return f"{reg_type or 'register'}[{addr}-{addr + max(qty - 1, 0)}]"


def _parse_modbus_request_info(
    func_code: int, pdu: bytes
) -> tuple[Optional[str], Optional[str], Optional[int], Optional[int]]:
    if not pdu:
        return None, None, None, None
    try:
        reg_type = _modbus_reg_type(func_code)
        if func_code in {1, 2, 3, 4} and len(pdu) >= 5:
            addr = int.from_bytes(pdu[1:3], "big")
            qty = int.from_bytes(pdu[3:5], "big")
            detail = f"{_format_register_range(reg_type, addr, qty)} qty={qty}"
            return detail, reg_type, addr, qty
        if func_code in {5, 6} and len(pdu) >= 5:
            addr = int.from_bytes(pdu[1:3], "big")
            value = int.from_bytes(pdu[3:5], "big")
            detail = f"{_format_register_range(reg_type, addr, 1)} value=0x{value:04x}"
            return detail, reg_type, addr, 1
        if func_code in {15, 16} and len(pdu) >= 6:
            addr = int.from_bytes(pdu[1:3], "big")
            qty = int.from_bytes(pdu[3:5], "big")
            byte_count = pdu[5]
            detail = f"{_format_register_range(reg_type, addr, qty)} qty={qty} bytes={byte_count}"
            data = pdu[6 : 6 + byte_count] if len(pdu) >= 6 + byte_count else pdu[6:]
            if func_code == 15 and data:
                set_bits = sum(bin(b).count("1") for b in data)
                detail = f"{detail} set={set_bits}/{qty}"
            if func_code == 16 and data:
                values = []
                for idx in range(0, min(len(data), 12), 2):
                    if idx + 2 <= len(data):
                        values.append(int.from_bytes(data[idx : idx + 2], "big"))
                if values:
                    preview = ", ".join(str(v) for v in values[:6])
                    detail = f"{detail} values=[{preview}]"
            return detail, reg_type, addr, qty
        if func_code == 22 and len(pdu) >= 7:
            addr = int.from_bytes(pdu[1:3], "big")
            and_mask = int.from_bytes(pdu[3:5], "big")
            or_mask = int.from_bytes(pdu[5:7], "big")
            detail = f"{_format_register_range(reg_type, addr, 1)} and=0x{and_mask:04x} or=0x{or_mask:04x}"
            return detail, reg_type, addr, 1
        if func_code == 23 and len(pdu) >= 10:
            read_addr = int.from_bytes(pdu[1:3], "big")
            read_qty = int.from_bytes(pdu[3:5], "big")
            write_addr = int.from_bytes(pdu[5:7], "big")
            write_qty = int.from_bytes(pdu[7:9], "big")
            byte_count = pdu[9]
            detail = (
                f"read={_format_register_range('holding_register', read_addr, read_qty)} "
                f"write={_format_register_range('holding_register', write_addr, write_qty)} bytes={byte_count}"
            )
            return detail, "holding_register", write_addr, write_qty
        if func_code == 8 and len(pdu) >= 5:
            subfunc = int.from_bytes(pdu[1:3], "big")
            data = int.from_bytes(pdu[3:5], "big")
            detail = f"diag subfunc=0x{subfunc:04x} data=0x{data:04x}"
            return detail, None, None, None
        if func_code == 17:
            return "report_server_id", None, None, None
        if func_code == 43 and len(pdu) >= 3:
            mei_type = pdu[1]
            detail = f"mei=0x{mei_type:02x}"
            return detail, None, None, None
    except Exception:
        return None, None, None, None
    return None, None, None, None


def _parse_modbus_response_detail(func_code: int, pdu: bytes) -> Optional[str]:
    if not pdu or len(pdu) < 2:
        return None
    try:
        reg_type = _modbus_reg_type(func_code)
        if func_code in {1, 2} and len(pdu) >= 2:
            byte_count = pdu[1]
            data = pdu[2 : 2 + byte_count]
            set_bits = sum(bin(b).count("1") for b in data)
            total_bits = byte_count * 8
            return (
                f"{reg_type or 'bits'} bytes={byte_count} set={set_bits}/{total_bits}"
            )
        if func_code in {3, 4} and len(pdu) >= 2:
            byte_count = pdu[1]
            data = pdu[2 : 2 + byte_count]
            regs = []
            for idx in range(0, min(len(data), 16), 2):
                if idx + 2 <= len(data):
                    regs.append(int.from_bytes(data[idx : idx + 2], "big"))
            preview = ", ".join(str(r) for r in regs[:6])
            return (
                f"{reg_type or 'registers'} count={byte_count // 2} values=[{preview}]"
            )
        if func_code in {5, 6} and len(pdu) >= 5:
            addr = int.from_bytes(pdu[1:3], "big")
            value = int.from_bytes(pdu[3:5], "big")
            return f"write_ack {reg_type or 'register'}[{addr}] value=0x{value:04x}"
        if func_code in {15, 16} and len(pdu) >= 5:
            addr = int.from_bytes(pdu[1:3], "big")
            qty = int.from_bytes(pdu[3:5], "big")
            return f"write_ack {_format_register_range(reg_type, addr, qty)} qty={qty}"
        if func_code == 22 and len(pdu) >= 7:
            addr = int.from_bytes(pdu[1:3], "big")
            and_mask = int.from_bytes(pdu[3:5], "big")
            or_mask = int.from_bytes(pdu[5:7], "big")
            return f"mask_write_ack {_format_register_range(reg_type, addr, 1)} and=0x{and_mask:04x} or=0x{or_mask:04x}"
        if func_code == 23 and len(pdu) >= 2:
            byte_count = pdu[1]
            return f"readwrite_response bytes={byte_count}"
        if func_code == 17 and len(pdu) >= 2:
            byte_count = pdu[1]
            text = pdu[2 : 2 + byte_count].decode("ascii", errors="ignore").strip()
            return f"server_id={text}" if text else "server_id"
        if func_code == 43 and len(pdu) >= 3:
            mei_type = pdu[1]
            return f"device_id_response mei=0x{mei_type:02x}"
    except Exception:
        return None
    return None


def _parse_device_id_response(pdu: bytes) -> dict[str, str]:
    if len(pdu) < 7 or pdu[0] != 43 or pdu[1] != 0x0E:
        return {}
    idx = 7
    fields: dict[str, str] = {}
    object_count = pdu[6]
    object_map = {
        0x00: "vendor",
        0x01: "product_code",
        0x02: "revision",
        0x03: "vendor_url",
        0x04: "product",
        0x05: "model",
        0x06: "user_app",
    }
    for _ in range(object_count):
        if idx + 2 > len(pdu):
            return {}
        obj_id = pdu[idx]
        length = pdu[idx + 1]
        idx += 2
        if idx + length > len(pdu):
            return {}
        raw = pdu[idx : idx + length]
        idx += length
        value = raw.decode("latin-1", errors="ignore").strip()
        if not value:
            continue
        key = object_map.get(obj_id)
        if key and key not in fields:
            fields[key] = value
    return fields


def _register_text(regs: Dict[int, int], minimum: int = 6) -> str:
    """Longest printable run across consecutive register addresses.

    Tries one character per register (value < 0x80) and two per register
    (big-endian bytes): CTF captures hide flags both ways.
    """
    best = ""
    for mode in ("char", "pair"):
        run = ""
        previous = None
        for address in sorted(regs):
            value = regs[address]
            if mode == "char":
                piece = chr(value) if 32 <= value < 127 else ""
            else:
                hi, lo = value >> 8, value & 0xFF
                piece = "".join(chr(b) for b in (hi, lo) if 32 <= b < 127) if all(
                    b == 0 or 32 <= b < 127 for b in (hi, lo)
                ) and (hi or lo) else ""
            if piece and previous is not None and address == previous + 1 and run:
                run += piece
            elif piece:
                run = piece
            else:
                run = ""
            previous = address
            if len(run) > len(best):
                best = run
    return best if len(best) >= minimum else ""


_NO_TCP = object()


def _ipv4_frame(data: bytes, protos: tuple[int, ...]) -> bool:
    """The byte test of the raw-bytes fallback below (untagged Ethernet +
    IPv4 + one of ``protos``): only such frames can get ports from it."""
    return len(data) >= 34 and data[12:14] == b"\x08\x00" and data[23] in protos


def _lite_fields(pkt: object, protos: tuple[int, ...], strip_raw_padding: bool):  # type: ignore[no-untyped-def]
    """Transport fields of a lite record exactly as the scapy code below
    derives them: ``(is_tcp, sport, dport, seq, flags, payload)``, _NO_TCP
    when neither scapy nor the raw fallback finds a transport, or None when
    only the dissected packet can answer."""
    if type(pkt) is not LitePacket:
        return None
    l4 = pkt.lite_ports()
    if l4 is UNSUPPORTED:
        return None
    if l4 is None or (not l4[0] and 17 not in protos):
        return None if _ipv4_frame(pkt.original, protos) else _NO_TCP
    if l4[5] < 0:  # payload dissected into a non-Raw layer by scapy
        return None
    data = pkt.original
    payload = data[l4[5] : l4[6]]
    if payload:
        # scapy: Raw.load, then (Modbus) cut a trailing copy of the padding
        padding = data[l4[6] :]
        if strip_raw_padding and padding and payload.endswith(padding):
            payload = payload[: -len(padding)]
    else:
        payload = b""  # no Raw layer: the padding-only payload strips to nothing
    return (l4[0], l4[1], l4[2], l4[3], l4[4], payload)


def _modbus_prefilter(ports: frozenset[int]):  # type: ignore[no-untyped-def]
    """Records the loop below can count as Modbus; the rest only add to the
    capture totals (kept in PassStats)."""

    def keep(record: object) -> bool:
        l4 = record.lite_ports()  # type: ignore[attr-defined]
        if l4 is UNSUPPORTED:
            return True
        if l4 is None or not l4[0]:
            return _ipv4_frame(record.original, (6,))  # type: ignore[attr-defined]
        return l4[2] in ports or (l4[1] in ports and l4[2] >= 1024)

    return keep


@memoize_analysis
def analyze_modbus(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ModbusAnalysis:
    from .port_overrides import extra_ports

    modbus_ports = frozenset({MODBUS_TCP_PORT}) | extra_ports("modbus", "tcp", path)
    if TCP is None:
        return ModbusAnalysis(
            path=path,
            errors=["Scapy unavailable (TCP missing)"],
        )

    total_packets = 0
    modbus_packets = 0
    total_bytes = 0
    modbus_bytes = 0
    modbus_payload_bytes = 0

    func_counts = Counter()
    request_func_counts: Counter[str] = Counter()
    unit_ids = Counter()
    src_ips = Counter()
    dst_ips = Counter()
    client_bytes = Counter()
    server_bytes = Counter()
    endpoint_packets = Counter()
    endpoint_bytes = Counter()
    service_endpoints: Dict[str, Counter[str]] = defaultdict(Counter)
    packet_size_hist = Counter()
    payload_size_hist = Counter()
    packet_size_samples: List[int] = []
    payload_size_samples: List[int] = []

    messages: List[ModbusMessage] = []
    artifacts: List[ModbusArtifact] = []
    anomalies: List[ModbusAnomaly] = []
    errors: List[str] = []

    start_time: Optional[float] = None
    last_time: Optional[float] = None

    flow_map: Dict[Tuple[str, str, int, int], Dict[str, Optional[float]]] = defaultdict(
        lambda: {
            "first": None,
            "last": None,
        }
    )
    session_last_ts: Dict[str, float] = {}
    session_intervals: Dict[str, List[float]] = defaultdict(list)
    src_dst_counts: Dict[str, Counter[str]] = defaultdict(Counter)
    src_requests: Counter[str] = Counter()
    src_responses: Counter[str] = Counter()
    src_unit_ids: Dict[str, Set[int]] = defaultdict(set)
    src_dst_payload_bytes: Dict[str, Counter[str]] = defaultdict(Counter)

    # Aggregate noisy anomalies
    write_events = Counter()
    write_event_first_seen: Dict[Tuple[str, int, str, str], float] = {}
    write_event_last_seen: Dict[Tuple[str, int, str, str], float] = {}
    exception_events = Counter()
    diagnostic_events = Counter()
    dangerous_diag_events: Counter = Counter()
    enumeration_events = Counter()
    reserved_events = Counter()
    write_details: Dict[Tuple[str, int, str, str], str] = {}
    src_write_requests: Counter[str] = Counter()
    nonstandard_port_counts: Counter[str] = Counter()
    seen_artifacts: Set[str] = set()
    max_anomalies = 200
    asset_write_targets: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
    asset_write_counts: Counter[Tuple[str, int]] = Counter()
    write_target_anoms_seen: Set[str] = set()
    # Cap distinct "new write target" anomalies per asset — a controller that
    # legitimately writes hundreds of registers would otherwise emit one finding
    # per range and flood the cap. After the cap we still count (see summary).
    asset_write_anom_emitted: Counter[Tuple[str, int]] = Counter()
    WRITE_TARGET_ANOM_CAP = 8
    last_values: Dict[Tuple[str, int, str, int], int] = {}
    value_changes: List[dict[str, object]] = []

    # --- Baseline / inventory / pairing state (features 2-8) ---
    first_seen: Dict[str, float] = {}
    # register_map[(dst_ip, unit_id)] -> read/write address activity
    register_map: Dict[Tuple[str, int], Dict[str, object]] = defaultdict(
        lambda: {
            "read_addrs": Counter(),
            "write_addrs": Counter(),
            "read_min": None,
            "read_max": None,
            "write_min": None,
            "write_max": None,
            "read_count": 0,
            "write_count": 0,
        }
    )
    # Registers that have been READ on a target — used for the FrostyGoop-style
    # read-then-write (recon -> manipulate) correlation.
    read_registers_seen: Set[Tuple[str, int, str, int]] = set()
    read_then_write_events: Counter[Tuple[str, str, int]] = Counter()
    # Writes awaiting their reply, and what each write stream's replies said:
    # "ok" (the echo: written) or the exception that refused it.
    pending_writes: Dict[Tuple[str, int, str, int, int], Tuple[str, int, str, str]] = {}
    write_outcomes: Dict[Tuple[str, int, str, str], Counter[str]] = defaultdict(Counter)
    # Request/response pairing keyed by TCP connection + transaction id + unit.
    pending_tx: Dict[Tuple[str, int, str, int, int], float] = {}
    # Read requests awaiting their response: (func, start address, quantity),
    # so response register values land on real addresses (register map).
    pending_reads: Dict[Tuple[str, int, str, int, int], Tuple[int, int, int]] = {}
    read_register_values: Dict[Tuple[str, int, int], Dict[int, int]] = defaultdict(dict)
    register_ranges: Dict[Tuple[str, int, str, int], List[int]] = {}

    def _note_value(key: Tuple[str, int, str, int], value: int, when: Optional[float] = None) -> None:
        stamp = float(when) if when else 0.0
        entry = register_ranges.get(key)
        if entry is None:
            if len(register_ranges) >= MAX_REGISTER_RANGES:
                return
            register_ranges[key] = [value, value, 1, stamp, stamp]
            return
        if value < entry[0]:
            entry[0], entry[3] = value, stamp
        elif value > entry[1]:
            entry[1], entry[4] = value, stamp
        entry[2] += 1
    rtt_samples: Dict[str, List[int]] = defaultdict(list)
    matched_tx = 0
    phantom_responses: Counter[str] = Counter()
    # trans-id monotonicity per connection (static id = replay/injection tell)
    conn_transids: Dict[Tuple[str, int, str], Set[int]] = defaultdict(set)
    conn_req_count: Counter[Tuple[str, int, str]] = Counter()
    # protocol violations
    malformed_mbap: Counter[str] = Counter()
    reserved_fc_events: Counter[Tuple[int, str, str]] = Counter()
    stream_states: OrderedDict[
        Tuple[str, str, int, int], Tuple[Optional[int], bytes]
    ] = OrderedDict()
    stream_gap_reported = False
    stats = PassStats()

    try:
        for pkt in iter_packets(
            path,
            packets=packets,
            meta=meta,
            show_status=show_status,
            lite=True,
            prefilter=_modbus_prefilter(modbus_ports),
            stats=stats,
        ):
            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len
            ts = safe_float(getattr(pkt, "time", 0))
            if ts is not None:
                start_time = ts if start_time is None else min(start_time, ts)
                last_time = ts if last_time is None else max(last_time, ts)

            has_tcp = False
            sport = 0
            dport = 0
            tcp_seq: Optional[int] = None
            tcp_flags = 0
            payload = b""

            fast = _lite_fields(pkt, (6,), strip_raw_padding=True)
            if fast is _NO_TCP:
                pass
            elif fast is not None:
                has_tcp, sport, dport, tcp_seq, tcp_flags, payload = fast
            else:
                if type(pkt) is LitePacket:
                    pkt = pkt.materialize()
                if pkt.haslayer(TCP):
                    has_tcp = True
                    tcp_layer = pkt[TCP]
                    sport = int(tcp_layer.sport)
                    dport = int(tcp_layer.dport)
                    tcp_seq = int(tcp_layer.seq)
                    tcp_flags = int(tcp_layer.flags)

                    # Scapy exposes Ethernet padding beneath TCP on some captures;
                    # Raw.load contains the actual captured application segment.
                    payload_obj = tcp_layer.payload
                    if Raw is not None and pkt.haslayer(Raw):
                        payload = bytes(pkt[Raw].load)
                    else:
                        payload = bytes(payload_obj) if payload_obj else b""
                    if Padding is not None and pkt.haslayer(Padding):
                        padding = bytes(pkt[Padding])
                        if padding and payload.endswith(padding):
                            payload = payload[: -len(padding)]
                else:
                    # Fallback: parse TCP from raw bytes if scapy didn't dissect layers
                    try:
                        raw = bytes(pkt)
                        if (
                            len(raw) >= 34 and raw[12:14] == b"\x08\x00"
                        ):  # Ethernet + IPv4
                            ihl = (raw[14] & 0x0F) * 4
                            proto = raw[23]
                            if proto == 6:  # TCP
                                ip_start = 14
                                total_len = int.from_bytes(raw[16:18], "big")
                                tcp_start = ip_start + ihl
                                if len(raw) >= tcp_start + 20:
                                    data_offset = (raw[tcp_start + 12] >> 4) * 4
                                    sport = int.from_bytes(
                                        raw[tcp_start : tcp_start + 2], "big"
                                    )
                                    dport = int.from_bytes(
                                        raw[tcp_start + 2 : tcp_start + 4], "big"
                                    )
                                    tcp_seq = int.from_bytes(
                                        raw[tcp_start + 4 : tcp_start + 8], "big"
                                    )
                                    tcp_flags = raw[tcp_start + 13]
                                    payload_start = tcp_start + data_offset
                                    ip_end = ip_start + total_len
                                    payload = (
                                        raw[payload_start:ip_end]
                                        if ip_end <= len(raw)
                                        else raw[payload_start:]
                                    )
                                    has_tcp = True
                    except Exception:
                        pass

            if not has_tcp:
                continue

            # Header Check (MBAP)
            is_modbus = False

            # Port-based check. 502 on the source side only identifies a
            # server when the destination is ephemeral; a flow from ephemeral
            # 502 to 80 is not Modbus. Ports beyond 502 come from --decode-as
            # or from payload-structure auto-detection, which requires most of
            # a port's packets to frame as MBAP (see pcapper.port_heuristics).
            # A per-packet "protocol id is 0" guess used to stand in for that
            # and counted fragments of SSH/OPC UA/MELSOFT traffic as Modbus.
            if (dport in modbus_ports and not foreign_service_reply(sport, modbus_ports)) or (
                sport in modbus_ports and dport >= 1024
            ):
                is_modbus = True

            if not is_modbus:
                continue
            if (sport != MODBUS_TCP_PORT and dport != MODBUS_TCP_PORT) and payload:
                nonstandard_port_counts[f"{sport}->{dport}"] += 1

            modbus_packets += 1
            modbus_bytes += pkt_len

            # Protocol-violation DPI: on the well-known port the MBAP
            # protocol id MUST be 0. A non-zero value = malformed frame,
            # non-Modbus tunnelled over 502, or a fuzzing/exploit attempt.
            if (
                (sport in modbus_ports or dport in modbus_ports)
                and payload
                and len(payload) >= 4
            ):
                try:
                    if int.from_bytes(payload[2:4], "big") != PROTOCOL_ID_MODBUS:
                        s_raw, d_raw = extract_packet_endpoints(pkt)
                        malformed_mbap[f"{s_raw or '?'} -> {d_raw or '?'}"] += 1
                except Exception:
                    pass

            stream_key: Optional[Tuple[str, str, int, int]] = None
            stream_next_seq: Optional[int] = None
            if (
                payload
                and (sport in modbus_ports or dport in modbus_ports)
                and tcp_seq is not None
            ):
                src_raw, dst_raw = extract_packet_endpoints(pkt)
                stream_key = (
                    src_raw or "?",
                    dst_raw or "?",
                    sport,
                    dport,
                )
                previous = stream_states.get(stream_key)
                stream_tail = b""
                if previous is not None:
                    stream_states.move_to_end(stream_key)
                    expected_seq, stream_tail = previous
                    stream_next_seq = expected_seq
                    if expected_seq is not None:
                        delta = (tcp_seq - expected_seq) & 0xFFFFFFFF
                        if delta < 0x80000000 and delta != 0:
                            stream_tail = b""
                            if not stream_gap_reported:
                                errors.append(
                                    "Modbus TCP stream sequence gap observed; "
                                    "affected incomplete messages were discarded."
                                )
                                stream_gap_reported = True
                        elif delta >= 0x80000000:
                            overlap = (expected_seq - tcp_seq) & 0xFFFFFFFF
                            if overlap >= len(payload):
                                payload = b""
                            else:
                                payload = payload[overlap:]
                                tcp_seq = expected_seq
                if payload:
                    if previous is None and len(stream_states) >= MAX_MODBUS_STREAMS:
                        stream_states.popitem(last=False)
                        if not stream_gap_reported:
                            errors.append(
                                "Modbus TCP stream state limit reached; oldest "
                                "incomplete stream state was discarded."
                            )
                            stream_gap_reported = True
                    stream_next_seq = (
                        (tcp_seq + len(payload)) & 0xFFFFFFFF
                    )
                    payload = stream_tail + payload

            if not payload or len(payload) < 8:
                if stream_key is not None and not (tcp_flags & 0x05):
                    if len(payload) <= MAX_MODBUS_ADU_SIZE:
                        stream_states[stream_key] = (stream_next_seq, payload)
                        stream_states.move_to_end(stream_key)
                continue

            try:
                offset = 0
                parsed_any = False
                while offset + 7 <= len(payload):
                    try:
                        trans_id, proto_id, length, unit_id = struct.unpack(
                            ">HHHB", payload[offset : offset + 7]
                        )
                    except struct.error:
                        break

                    if proto_id != PROTOCOL_ID_MODBUS:
                        offset += 1
                        continue

                    if length < 2:
                        offset += 1
                        continue

                    frame_len = 6 + length
                    if frame_len > MAX_MODBUS_ADU_SIZE:
                        offset += 1
                        continue
                    if offset + frame_len > len(payload):
                        break

                    pdu_start = offset + 7
                    pdu_len = length - 1
                    pdu = payload[pdu_start : pdu_start + pdu_len]
                    offset += frame_len

                    if not pdu:
                        continue

                    parsed_any = True
                    func_code = pdu[0]

                    # Exception Check (MSB set)
                    is_exception = False
                    exception_code = None
                    exception_desc = None

                    original_func = func_code
                    if func_code & 0x80:
                        is_exception = True
                        original_func = func_code & 0x7F
                        if len(pdu) > 1:
                            exception_code = pdu[1]
                            exception_desc = EXCEPTION_CODES.get(
                                exception_code, "Unknown Exception"
                            )

                    func_name = FUNC_NAMES.get(original_func)
                    if not func_name:
                        func_name = f"Reserved/Proprietary ({original_func})"
                    func_counts[func_name] += 1
                    unit_ids[unit_id] += 1

                    is_server_response = sport in modbus_ports
                    if not is_server_response:
                        request_func_counts[func_name] += 1

                    src_raw, dst_raw = extract_packet_endpoints(pkt)
                    if src_raw and dst_raw:
                        src_ip = src_raw
                        dst_ip = dst_raw
                    else:
                        src_ip = (
                            pkt[0].src if hasattr(pkt[0], "src") else "0.0.0.0"
                        )
                        dst_ip = (
                            pkt[0].dst if hasattr(pkt[0], "dst") else "0.0.0.0"
                        )

                    # First-seen ledger (baseline / new-asset framing).
                    if ts is not None:
                        first_seen.setdefault(src_ip, ts)
                        first_seen.setdefault(dst_ip, ts)

                    # Protocol violation: function code that is neither a
                    # public Modbus code nor a documented vendor/user-defined
                    # code (65-72, 100-110). These strictly-reserved codes
                    # signal fuzzing / a non-compliant or malicious client.
                    # Vendor codes are still surfaced (LOW) via reserved_events.
                    if (
                        not is_exception
                        and original_func not in PUBLIC_FUNCTION_CODES
                        and not (65 <= original_func <= 72)
                        and not (100 <= original_func <= 110)
                    ):
                        reserved_fc_events[(original_func, src_ip, dst_ip)] += 1

                    request_detail = None
                    if not is_server_response:
                        src_ips[src_ip] += 1
                        client_bytes[src_ip] += pkt_len

                        src_requests[src_ip] += 1
                        src_dst_counts[src_ip][dst_ip] += 1
                        src_unit_ids[src_ip].add(unit_id)

                        if pdu:
                            src_dst_payload_bytes[src_ip][dst_ip] += len(pdu)

                        # --- Request/response pairing + trans-id sanity ---
                        conn_key = (src_ip, sport, dst_ip)
                        conn_transids[conn_key].add(trans_id)
                        conn_req_count[conn_key] += 1
                        tx_key = (src_ip, sport, dst_ip, trans_id, unit_id)
                        if ts is not None and len(pending_tx) < 200000:
                            pending_tx[tx_key] = ts

                        request_detail, reg_type, addr, qty = (
                            _parse_modbus_request_info(original_func, pdu)
                        )
                        if original_func in (3, 4) and addr is not None and qty and len(pending_reads) < 200000:
                            pending_reads[tx_key] = (original_func, int(addr), int(qty))

                        # --- Register/coil map: read side (process fingerprint) ---
                        if (
                            original_func in READ_FUNCTIONS
                            and reg_type
                            and addr is not None
                        ):
                            rmap = register_map[(dst_ip, unit_id)]
                            span = int(qty or 1)
                            rmap["read_count"] = int(rmap["read_count"]) + 1  # type: ignore[arg-type]
                            ra = rmap["read_addrs"]
                            if isinstance(ra, Counter) and len(ra) < 4096:
                                ra[addr] += 1
                            lo, hi = addr, addr + max(span - 1, 0)
                            rmap["read_min"] = (
                                lo if rmap["read_min"] is None
                                else min(int(rmap["read_min"]), lo)  # type: ignore[arg-type]
                            )
                            rmap["read_max"] = (
                                hi if rmap["read_max"] is None
                                else max(int(rmap["read_max"]), hi)  # type: ignore[arg-type]
                            )
                            for a_off in range(min(span, 256)):
                                read_registers_seen.add(
                                    (dst_ip, unit_id, reg_type, addr + a_off)
                                )

                        # Check for Write Operations (Risk)
                        if original_func in WRITE_FUNCTIONS:
                            write_key = (func_name, unit_id, src_ip, dst_ip)
                            write_events[write_key] += 1
                            if len(pending_writes) < 200000:
                                pending_writes[tx_key] = write_key
                            if ts is not None:
                                write_event_first_seen.setdefault(write_key, ts)
                                write_event_last_seen[write_key] = ts
                            src_write_requests[src_ip] += 1
                            if request_detail:
                                write_details[
                                    (func_name, unit_id, src_ip, dst_ip)
                                ] = request_detail
                                artifact_key = f"write:{func_name}:{request_detail}:{src_ip}:{dst_ip}"
                                if (
                                    artifact_key not in seen_artifacts
                                    and len(artifacts) < 200
                                ):
                                    seen_artifacts.add(artifact_key)
                                    artifacts.append(
                                        ModbusArtifact(
                                            kind="write",
                                            detail=f"{func_name} {request_detail}",
                                            src=src_ip,
                                            dst=dst_ip,
                                            ts=ts or 0.0,
                                        )
                                    )
                            asset_key = (dst_ip, unit_id)
                            asset_write_counts[asset_key] += 1

                            # --- Register/coil map: write side + FrostyGoop
                            # read-then-write (recon -> manipulate) correlation ---
                            if reg_type and addr is not None:
                                wmap = register_map[(dst_ip, unit_id)]
                                span = int(qty or 1)
                                wmap["write_count"] = int(wmap["write_count"]) + 1  # type: ignore[arg-type]
                                wa = wmap["write_addrs"]
                                if isinstance(wa, Counter) and len(wa) < 4096:
                                    wa[addr] += 1
                                lo, hi = addr, addr + max(span - 1, 0)
                                wmap["write_min"] = (
                                    lo if wmap["write_min"] is None
                                    else min(int(wmap["write_min"]), lo)  # type: ignore[arg-type]
                                )
                                wmap["write_max"] = (
                                    hi if wmap["write_max"] is None
                                    else max(int(wmap["write_max"]), hi)  # type: ignore[arg-type]
                                )
                                for a_off in range(min(span, 256)):
                                    if (
                                        dst_ip,
                                        unit_id,
                                        reg_type,
                                        addr + a_off,
                                    ) in read_registers_seen:
                                        read_then_write_events[
                                            (src_ip, dst_ip, unit_id)
                                        ] += 1
                                        break

                            target = _format_register_range(reg_type, addr, qty)
                            if target:
                                if target not in asset_write_targets[asset_key]:
                                    asset_write_targets[asset_key].add(target)
                                    if (
                                        asset_write_counts[asset_key]
                                        >= WRITE_BASELINE_MIN
                                    ):
                                        anomaly_key = f"{asset_key}:{target}"
                                        if (
                                            anomaly_key
                                            not in write_target_anoms_seen
                                            and asset_write_anom_emitted[asset_key]
                                            < WRITE_TARGET_ANOM_CAP
                                            and len(anomalies) < max_anomalies
                                        ):
                                            write_target_anoms_seen.add(anomaly_key)
                                            asset_write_anom_emitted[asset_key] += 1
                                            anomalies.append(
                                                ModbusAnomaly(
                                                    severity="MEDIUM",
                                                    title="Modbus Unexpected Write Target",
                                                    description=f"New write target for asset {dst_ip} Unit {unit_id}: {target}",
                                                    src=src_ip,
                                                    dst=dst_ip,
                                                    ts=ts or 0.0,
                                                )
                                            )
                            if reg_type and addr is not None:
                                max_values = 8
                                if original_func in {5, 6} and len(pdu) >= 5:
                                    value = int.from_bytes(pdu[3:5], "big")
                                    key = (dst_ip, unit_id, reg_type, addr)
                                    _note_value(key, value, ts)
                                    prev = last_values.get(key)
                                    if (
                                        prev is not None
                                        and prev != value
                                        and len(value_changes) < 200
                                    ):
                                        value_changes.append(
                                            {
                                                "target": f"{dst_ip} Unit {unit_id} {reg_type}[{addr}]",
                                                "old": prev,
                                                "new": value,
                                                "src": src_ip,
                                                "dst": dst_ip,
                                                "ts": ts,
                                                "func": func_name,
                                            }
                                        )
                                    last_values[key] = value
                                elif original_func in {15, 16} and len(pdu) >= 6:
                                    byte_count = pdu[5]
                                    data = pdu[6 : 6 + byte_count]
                                    if reg_type == "coil":
                                        total = int(qty or 0)
                                        for bit_index in range(
                                            min(total, max_values)
                                        ):
                                            byte_idx = bit_index // 8
                                            bit_off = bit_index % 8
                                            if byte_idx >= len(data):
                                                break
                                            value = (
                                                1
                                                if (data[byte_idx] >> bit_off) & 1
                                                else 0
                                            )
                                            target_idx = addr + bit_index
                                            key = (
                                                dst_ip,
                                                unit_id,
                                                reg_type,
                                                target_idx,
                                            )
                                            _note_value(key, value, ts)
                                            prev = last_values.get(key)
                                            if (
                                                prev is not None
                                                and prev != value
                                                and len(value_changes) < 200
                                            ):
                                                value_changes.append(
                                                    {
                                                        "target": f"{dst_ip} Unit {unit_id} {reg_type}[{target_idx}]",
                                                        "old": prev,
                                                        "new": value,
                                                        "src": src_ip,
                                                        "dst": dst_ip,
                                                        "ts": ts,
                                                        "func": func_name,
                                                    }
                                                )
                                            last_values[key] = value
                                elif original_func == 23 and len(pdu) >= 10:
                                    byte_count = pdu[9]
                                    data = pdu[10 : 10 + byte_count]
                                    for idx in range(
                                        min(int(qty or 0), max_values)
                                    ):
                                        start = idx * 2
                                        if start + 2 > len(data):
                                            break
                                        value = int.from_bytes(
                                            data[start : start + 2], "big"
                                        )
                                        target_idx = addr + idx
                                        key = (
                                            dst_ip,
                                            unit_id,
                                            reg_type,
                                            target_idx,
                                        )
                                        _note_value(key, value, ts)
                                        prev = last_values.get(key)
                                        if (
                                            prev is not None
                                            and prev != value
                                            and len(value_changes) < 200
                                        ):
                                            value_changes.append(
                                                {
                                                    "target": f"{dst_ip} Unit {unit_id} {reg_type}[{target_idx}]",
                                                    "old": prev,
                                                    "new": value,
                                                    "src": src_ip,
                                                    "dst": dst_ip,
                                                    "ts": ts,
                                                    "func": func_name,
                                                }
                                            )
                                        last_values[key] = value

                        # Diagnostic functions can be risky
                        if original_func in DIAGNOSTIC_FUNCTIONS:
                            diagnostic_events[(func_name, src_ip, dst_ip)] += 1
                            # FC8 sub-functions that disrupt the slave or
                            # erase forensic counters are high-signal
                            # (Restart=ATT&CK T0816, Force Listen-Only=
                            # denial of comms, Clear Counters=anti-forensics).
                            if original_func == 8 and request_detail:
                                m = re.search(r"subfunc=0x([0-9a-fA-F]+)", request_detail)
                                if m:
                                    sub = int(m.group(1), 16)
                                    sub_label = DANGEROUS_DIAG_SUBFUNCS.get(sub)
                                    if sub_label:
                                        dangerous_diag_events[
                                            (sub_label, src_ip, dst_ip)
                                        ] += 1

                        if (
                            original_func == 43
                            and request_detail
                            and request_detail.startswith("mei=0x0e")
                        ):
                            enumeration_events[(func_name, src_ip, dst_ip)] += 1
                        elif original_func in ENUMERATION_FUNCTIONS:
                            enumeration_events[(func_name, src_ip, dst_ip)] += 1

                        if func_name.startswith("Reserved/Proprietary"):
                            reserved_events[(original_func, src_ip, dst_ip)] += 1

                    else:
                        dst_ips[src_ip] += 1  # Server is source
                        server_bytes[src_ip] += pkt_len
                        src_responses[src_ip] += 1

                        # --- Pairing: match this response to a pending
                        # request on the same connection + trans-id + unit.
                        # RTT per server; unmatched = phantom (injection). ---
                        resp_key = (dst_ip, dport, src_ip, trans_id, unit_id)
                        answered = pending_writes.pop(resp_key, None)
                        if answered is not None:
                            write_outcomes[answered][
                                f"refused ({exception_desc or 'exception'})" if is_exception else "ok"
                            ] += 1
                        read_req = pending_reads.pop(resp_key, None)
                        if (
                            read_req is not None
                            and original_func == read_req[0]
                            and len(pdu) >= 2
                        ):
                            byte_count = pdu[1]
                            values = pdu[2:2 + byte_count]
                            regs = read_register_values[(src_ip, unit_id, read_req[0])]
                            read_type = _modbus_reg_type(read_req[0]) or "register"
                            for index in range(min(read_req[2], len(values) // 2, 2000)):
                                read_value = int.from_bytes(values[2 * index:2 * index + 2], "big")
                                if len(regs) < 65536:
                                    regs[read_req[1] + index] = read_value
                                _note_value((src_ip, unit_id, read_type, read_req[1] + index), read_value, ts)
                        req_ts = pending_tx.pop(resp_key, None)
                        if req_ts is not None:
                            matched_tx += 1
                            if ts is not None:
                                rtt_ms = int(max(0.0, (ts - req_ts)) * 1000)
                                _append_sample(rtt_samples[src_ip], rtt_ms)
                        else:
                            phantom_responses[src_ip] += 1

                    endpoint_packets[src_ip] += 1
                    endpoint_packets[dst_ip] += 1
                    endpoint_bytes[src_ip] += pkt_len
                    endpoint_bytes[dst_ip] += pkt_len

                    packet_size_hist[_bucketize(pkt_len)] += 1
                    payload_len = len(pdu)
                    payload_size_hist[_bucketize(payload_len)] += 1
                    modbus_payload_bytes += payload_len
                    _append_sample(packet_size_samples, pkt_len)
                    _append_sample(payload_size_samples, payload_len)

                    # Attribute the service to the request (client -> server)
                    # direction only. Counting the response direction too
                    # listed both "A -> B" and "B -> A" for the same logical
                    # exchange; the client->server view with request counts is
                    # the meaningful one for triage.
                    if pdu and not is_server_response:
                        endpoints = service_endpoints.setdefault(
                            func_name, Counter()
                        )
                        endpoints[f"{src_ip} -> {dst_ip}"] += 1

                    for kind, detail in equipment_artifacts(payload):
                        key = f"{kind}:{detail}"
                        if key in seen_artifacts:
                            continue
                        seen_artifacts.add(key)
                        if len(artifacts) < 200:
                            artifacts.append(
                                ModbusArtifact(
                                    kind=kind,
                                    detail=detail,
                                    src=src_ip,
                                    dst=dst_ip,
                                    ts=ts or 0.0,
                                )
                            )

                    if is_server_response and original_func == 43 and pdu:
                        device_fields = _parse_device_id_response(pdu)
                        if device_fields:
                            detail = device_fingerprint_from_fields(
                                {
                                    "vendor": device_fields.get("vendor"),
                                    "model": device_fields.get("model"),
                                    "product": device_fields.get("product")
                                    or device_fields.get("product_code"),
                                    "firmware": device_fields.get("revision"),
                                    "software": device_fields.get("user_app"),
                                },
                                source="Modbus Read Device ID",
                            )
                            if detail:
                                key = f"device:{detail}"
                                if (
                                    key not in seen_artifacts
                                    and len(artifacts) < 200
                                ):
                                    seen_artifacts.add(key)
                                    artifacts.append(
                                        ModbusArtifact(
                                            kind="device",
                                            detail=detail,
                                            src=src_ip,
                                            dst=dst_ip,
                                            ts=ts or 0.0,
                                        )
                                    )

                    flow_key = (src_ip, dst_ip, sport, dport)
                    flow = flow_map[flow_key]
                    if ts is not None:
                        if flow["first"] is None or ts < float(flow["first"] or ts):
                            flow["first"] = ts
                        if flow["last"] is None or ts > float(flow["last"] or ts):
                            flow["last"] = ts

                        session_key = f"{src_ip}:{sport} -> {dst_ip}:{dport}"
                        last_ts = session_last_ts.get(session_key)
                        if last_ts is not None:
                            interval = ts - last_ts
                            if interval >= 0:
                                session_intervals[session_key].append(interval)
                        session_last_ts[session_key] = ts

                    if is_exception:
                        exception_events[
                            (
                                exception_code,
                                exception_desc,
                                original_func,
                                src_ip,
                                dst_ip,
                            )
                        ] += 1

                    # Store message (limit to reasonable number if memory constraint, but user wants details)
                    response_detail = None
                    if is_server_response and not is_exception:
                        response_detail = _parse_modbus_response_detail(
                            original_func, pdu
                        )

                    messages.append(
                        ModbusMessage(
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=sport,
                            dst_port=dport,
                            trans_id=trans_id,
                            unit_id=unit_id,
                            func_code=func_code,
                            func_name=func_name,
                            is_exception=is_exception,
                            exception_code=exception_code,
                            exception_desc=exception_desc,
                            payload_len=len(pdu),
                            detail=request_detail
                            if not is_server_response
                            else response_detail,
                            direction="response"
                            if is_server_response
                            else "request",
                            ts=ts if ts is not None else 0.0,
                        )
                    )

                if (
                    not parsed_any
                    and sport not in modbus_ports
                    and dport not in modbus_ports
                ):
                    modbus_packets -= 1

                if stream_key is not None and not (tcp_flags & 0x05):
                    remaining = payload[offset:]
                    if len(remaining) <= MAX_MODBUS_ADU_SIZE:
                        stream_states[stream_key] = (
                            stream_next_seq,
                            remaining,
                        )
                        stream_states.move_to_end(stream_key)
                    else:
                        stream_states.pop(stream_key, None)
                        if not stream_gap_reported:
                            errors.append(
                                "Modbus TCP buffered data exceeded the maximum "
                                "ADU size and was discarded."
                            )
                            stream_gap_reported = True
                elif stream_key is not None:
                    stream_states.pop(stream_key, None)

            except struct.error:
                pass
            except Exception:
                pass

    except Exception as e:
        errors.append(f"{type(e).__name__}: {e}")

    if stats.active:  # read from disk: totals cover the records the prefilter dropped
        total_packets = stats.packets
        total_bytes = stats.bytes
        if stats.earliest is not None:
            start_time = safe_float(getattr(stats.earliest, "time", 0))
            last_time = safe_float(getattr(stats.latest, "time", 0))

    duration = (
        max(0.0, last_time - start_time)
        if start_time is not None and last_time is not None
        else 0.0
    )

    packet_size_stats = _stats_from_samples(packet_size_samples)
    payload_size_stats = _stats_from_samples(payload_size_samples)

    flow_duration_buckets: Dict[str, Counter[str]] = {
        "all": Counter(),
        "requests": Counter(),
        "responses": Counter(),
    }
    for (src_ip, dst_ip, sport, dport), info in flow_map.items():
        start = info.get("first")
        end = info.get("last")
        if start is None or end is None:
            continue
        duration_val = max(0.0, float(end) - float(start))
        bucket = _bucketize_duration(duration_val)
        flow_duration_buckets["all"][bucket] += 1
        if dport in modbus_ports:
            flow_duration_buckets["requests"][bucket] += 1
        if sport in modbus_ports:
            flow_duration_buckets["responses"][bucket] += 1

    for (func_name, unit_id, src_ip, dst_ip), count in write_events.items():
        if len(anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        detail = write_details.get((func_name, unit_id, src_ip, dst_ip))
        detail_text = f" [{detail}]" if detail else ""
        # Severity follows the outcome: a write the device refused with an
        # exception changed nothing. One with no reply seen may have landed.
        outcome = write_outcomes.get((func_name, unit_id, src_ip, dst_ip)) or Counter()
        accepted = int(outcome.get("ok", 0))
        refusals = Counter({k: n for k, n in outcome.items() if k != "ok"})
        unanswered = max(0, count - accepted - sum(refusals.values()))
        result_text = ", ".join(t for t in (
            f"{accepted:,} accepted" if accepted else "",
            ", ".join(f"{n:,} {k}" for k, n in refusals.most_common(2)),
            f"{unanswered:,} with no reply seen" if unanswered and (accepted or refusals) else "",
        ) if t)
        refused_only = bool(refusals) and not accepted and not unanswered
        # A coil write (FC 5/15) forces a digital OUTPUT on/off — direct
        # manipulation of a physical actuator (valve/relay/motor), i.e. ATT&CK
        # for ICS T0831 Manipulation of Control. Register writes (FC 6/16/22/23)
        # change setpoints/parameters = T0836 Modify Parameter. The title drives
        # the ATT&CK mapping (the shared keyword map routes "force" -> T0831), so
        # name coil writes distinctly.
        is_coil = "coil" in func_name.lower()
        write_title = (
            "Modbus Coil Force (output manipulation)"
            if is_coil
            else "Modbus Write Operation"
        )
        if refused_only:
            write_title = "Modbus Coil Force refused" if is_coil else "Modbus Write refused"
        anomalies.append(
            ModbusAnomaly(
                severity="MEDIUM" if refused_only else "HIGH",
                title=write_title,
                # The title says it is a write: the function, unit and result
                # come first, before the target a narrow line may cut.
                description=(f"{func_name} to unit {unit_id}{suffix}"
                             + (f": {result_text}" if result_text else "") + detail_text),
                src=src_ip,
                dst=dst_ip,
                ts=write_event_first_seen.get(
                    (func_name, unit_id, src_ip, dst_ip), 0.0
                ),
            )
        )
        if unit_id == 0:
            if len(anomalies) < max_anomalies:
                anomalies.append(
                    ModbusAnomaly(
                        severity="CRITICAL",
                        title="Modbus Broadcast Write",
                        description=f"Broadcast write using {func_name} to Unit ID 0{suffix}{detail_text}",
                        src=src_ip,
                        dst=dst_ip,
                        ts=write_event_first_seen.get(
                            (func_name, unit_id, src_ip, dst_ip), 0.0
                        ),
                    )
                )

    for (sub_label, src_ip, dst_ip), count in dangerous_diag_events.items():
        if len(anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        anomalies.append(
            ModbusAnomaly(
                severity="HIGH",
                title="Modbus Diagnostic Control",
                description=(
                    f"FC8 diagnostic sub-function '{sub_label}'{suffix} — disrupts "
                    "the slave or clears diagnostic counters (T0816/anti-forensics)."
                ),
                src=src_ip,
                dst=dst_ip,
                ts=0.0,
            )
        )

    for (func_name, src_ip, dst_ip), count in diagnostic_events.items():
        suffix = f" (x{count})" if count > 1 else ""
        if len(anomalies) < max_anomalies:
            anomalies.append(
                ModbusAnomaly(
                    severity="LOW",
                    title="Modbus Diagnostic/Info",
                    description=f"Diagnostic or identity request ({func_name}){suffix}",
                    src=src_ip,
                    dst=dst_ip,
                    ts=0.0,
                )
            )

    # The dominant master (top request source) enumerating its own devices is
    # routine HMI/SCADA identity polling; the same recon from any *other* source
    # is active discovery worth elevating (T0888 Remote System Information
    # Discovery) — the shape of a foothold host mapping the OT segment.
    top_master = src_ips.most_common(1)[0][0] if src_ips else None
    for (func_name, src_ip, dst_ip), count in enumeration_events.items():
        if len(anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        off_baseline = top_master is not None and src_ip != top_master
        anomalies.append(
            ModbusAnomaly(
                severity="MEDIUM" if off_baseline else "LOW",
                title="Modbus Enumeration",
                description=(
                    f"Device identity discovery ({func_name}){suffix}"
                    + (
                        " from a non-primary source — active OT discovery (T0888)."
                        if off_baseline
                        else ""
                    )
                ),
                src=src_ip,
                dst=dst_ip,
                ts=0.0,
            )
        )

    for (func_code, src_ip, dst_ip), count in reserved_events.items():
        if len(anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        anomalies.append(
            ModbusAnomaly(
                severity="LOW",
                title="Modbus Proprietary Function",
                description=f"Reserved/proprietary function {func_code}{suffix}",
                src=src_ip,
                dst=dst_ip,
                ts=0.0,
            )
        )

    # Re-bucket exceptions by (exc_desc, src, dst). The raw key also carries the
    # requesting function code, so a capture that exercises many functions
    # against one endpoint produces dozens of near-identical findings that bury
    # the real signal. For triage the relevant fact is "endpoint X returned N
    # <type> exceptions (probe/fuzz/misconfig)"; the per-function breakdown is
    # detail folded into the description and total count.
    exc_rollup: dict[tuple[str, str, str], dict[str, object]] = {}
    for (
        exc_code,
        exc_desc,
        original_func,
        src_ip,
        dst_ip,
    ), count in exception_events.items():
        key = (str(exc_desc), str(src_ip), str(dst_ip))
        entry = exc_rollup.setdefault(
            key, {"count": 0, "funcs": set(), "code": exc_code}
        )
        entry["count"] = int(entry["count"]) + int(count)
        funcs = entry["funcs"]
        if isinstance(funcs, set):
            funcs.add(original_func)
    for (exc_desc, src_ip, dst_ip), entry in sorted(
        exc_rollup.items(), key=lambda kv: -int(kv[1]["count"])
    ):
        if len(anomalies) >= max_anomalies:
            break
        total = int(entry["count"])
        funcs = entry["funcs"] if isinstance(entry["funcs"], set) else set()
        func_note = (
            f" across {len(funcs)} function code(s)"
            if len(funcs) > 1
            else (f" for Function {next(iter(funcs))}" if funcs else "")
        )
        count_note = f" (x{total})" if total > 1 else ""
        desc_text = (
            f"Exception {entry['code']} ({exc_desc}){func_note}{count_note}"
        )
        # Probing is what makes these HIGH: unsupported functions tried
        # across several codes (a function scan), or addresses swept until
        # they run out. One Illegal Data Address is an HMI polling a
        # register that is not there.
        probing = ((exc_desc == "Illegal Function" and len(funcs) >= 3)
                   or (exc_desc == "Illegal Data Address" and total >= 10))
        severity = "HIGH" if probing else "MEDIUM"
        anomalies.append(
            ModbusAnomaly(
                severity=severity,
                title="Modbus Exception",
                description=desc_text,
                src=src_ip,
                dst=dst_ip,
                ts=0.0,
            )
        )

    for src_ip, dsts in src_dst_counts.items():
        unique_dsts = len(dsts)
        req_count = src_requests.get(src_ip, 0)
        resp_count = src_responses.get(src_ip, 0)
        if unique_dsts >= 20 and req_count > resp_count * 2:
            if len(anomalies) < max_anomalies:
                anomalies.append(
                    ModbusAnomaly(
                        severity="MEDIUM",
                        title="Modbus Scanning/Probing",
                        description=f"Source contacted {unique_dsts} endpoints with low response rate.",
                        src=src_ip,
                        dst="*",
                        ts=0.0,
                    )
                )

        unit_count = len(src_unit_ids.get(src_ip, set()))
        if unit_count >= 20:
            if len(anomalies) < max_anomalies:
                anomalies.append(
                    ModbusAnomaly(
                        severity="MEDIUM",
                        title="Modbus Unit ID Scan",
                        description=f"Source probed {unit_count} Unit IDs.",
                        src=src_ip,
                        dst="*",
                        ts=0.0,
                    )
                )

    for src_ip, dsts in src_dst_payload_bytes.items():
        for dst_ip, byte_count in dsts.items():
            if (
                byte_count >= 1_000_000
                and _is_public_ip(dst_ip)
                and _is_private_ip(src_ip)
            ):
                if len(anomalies) < max_anomalies:
                    anomalies.append(
                        ModbusAnomaly(
                            severity="HIGH",
                            title="Possible Modbus Data Exfiltration",
                            description=f"{byte_count} bytes sent to public IP.",
                            src=src_ip,
                            dst=dst_ip,
                            ts=0.0,
                        )
                    )

    for session_key, intervals in session_intervals.items():
        if len(intervals) < 6:
            continue
        avg = sum(intervals) / len(intervals)
        if avg <= 0:
            continue
        variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
        cv = math.sqrt(variance) / avg
        if cv <= 0.2 and 0.5 <= avg <= 60.0:
            src_part, dst_part = session_key.split(" -> ", 1)
            src_ip = src_part.split(":", 1)[0]
            dst_ip = dst_part.split(":", 1)[0]
            if len(anomalies) < max_anomalies:
                anomalies.append(
                    ModbusAnomaly(
                        severity="LOW",
                        title="Possible Modbus Beaconing",
                        description=f"Regular interval traffic (~{avg:.2f}s) observed.",
                        src=src_ip,
                        dst=dst_ip,
                        ts=0.0,
                    )
                )

    for src_ip, count in src_write_requests.items():
        req_count = src_requests.get(src_ip, 0)
        ratio = (count / req_count) if req_count else 0.0
        if count >= 20 and ratio >= 0.3 and len(anomalies) < max_anomalies:
            anomalies.append(
                ModbusAnomaly(
                    severity="HIGH",
                    title="Modbus Write Burst",
                    description=f"{count} write requests ({ratio:.0%} of client traffic).",
                    src=src_ip,
                    dst="*",
                    ts=0.0,
                )
            )

    if nonstandard_port_counts:
        for session, count in nonstandard_port_counts.most_common(6):
            if len(anomalies) >= max_anomalies:
                break
            anomalies.append(
                ModbusAnomaly(
                    severity="MEDIUM",
                    title="Modbus on Non-Standard Port",
                    description=f"Modbus signature observed on {session} ({count} packets).",
                    src="*",
                    dst="*",
                    ts=0.0,
                )
            )

    for (server, unit, func), regs in read_register_values.items():
        text = _register_text(regs)
        if text and len(anomalies) < max_anomalies:
            kind = "holding" if func == 3 else "input"
            anomalies.append(
                ModbusAnomaly(
                    severity="MEDIUM",
                    title=f"Modbus registers decode as text: {text[:64]!r}",
                    description=(
                        f"{server} unit {unit} {kind} registers, read in address order, "
                        f"spell {text!r} (data hidden in process values)."
                    ),
                    src="*",
                    dst=server,
                    ts=0.0,
                )
            )

    from .industrial_helpers import public_exposure

    exposure = public_exposure("Modbus", set(src_ips) | set(dst_ips))
    if exposure is not None and len(anomalies) < max_anomalies:
        anomalies.append(
            ModbusAnomaly(severity=exposure[0], title=exposure[1], description=exposure[2], src="*", dst="*", ts=0.0)
        )

    # --- FrostyGoop-style read-then-write (recon -> manipulate) ---
    # A write to a register the same actor was previously reading is the exact
    # shape of FrostyGoop (FC3 read + FC6/16 write of ENCO controller registers)
    # and of a manual operator hijack: learn the current value, then overwrite.
    for (src_ip, dst_ip, unit_id), count in read_then_write_events.items():
        if len(anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        anomalies.append(
            ModbusAnomaly(
                severity="HIGH",
                title="Modbus Read-then-Write (recon+manipulate)",
                description=(
                    f"{src_ip} wrote to a register on {dst_ip} Unit {unit_id} that it "
                    f"had previously read{suffix} — read-current-then-overwrite pattern "
                    "(FrostyGoop FC3+FC6/16 signature / operator hijack). Confirm the "
                    "source is an authorized master acting in a change window."
                ),
                src=src_ip,
                dst=dst_ip,
                ts=0.0,
            )
        )

    # --- Malformed MBAP (protocol violation / fuzzing) ---
    for session, count in malformed_mbap.most_common(6):
        if len(anomalies) >= max_anomalies:
            break
        anomalies.append(
            ModbusAnomaly(
                severity="MEDIUM",
                title="Modbus Malformed Frame",
                description=(
                    f"{count} frame(s) on port 502 with a non-zero MBAP protocol id "
                    f"({session}) — malformed/non-compliant Modbus, tunnelled traffic, "
                    "or a fuzzing/exploitation attempt."
                ),
                src="*",
                dst="*",
                ts=0.0,
            )
        )

    # --- Strictly-reserved function codes (protocol violation) ---
    for (fc, src_ip, dst_ip), count in reserved_fc_events.items():
        if len(anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        anomalies.append(
            ModbusAnomaly(
                severity="MEDIUM",
                title="Modbus Protocol Violation",
                description=(
                    f"Reserved/undefined function code {fc}{suffix} — outside the public "
                    "spec and known vendor ranges (fuzzing / non-compliant client)."
                ),
                src=src_ip,
                dst=dst_ip,
                ts=0.0,
            )
        )

    # --- Pairing-derived findings: orphan requests + phantom responses ---
    orphan_by_server: Counter[str] = Counter()
    for (c_ip, c_port, s_ip, t_id, u_id) in pending_tx:
        orphan_by_server[s_ip] += 1
    for s_ip, orphan_ct in orphan_by_server.items():
        total_req = sum(v for k, v in conn_req_count.items() if k[2] == s_ip)
        ratio = (orphan_ct / total_req) if total_req else 0.0
        if (
            orphan_ct >= PAIRING_MIN_COUNT
            and ratio >= PAIRING_MIN_RATIO
            and len(anomalies) < max_anomalies
        ):
            anomalies.append(
                ModbusAnomaly(
                    severity="MEDIUM",
                    title="Modbus Unanswered Requests",
                    description=(
                        f"{orphan_ct} request(s) to {s_ip} ({ratio:.0%} of its traffic) "
                        "received no response — possible PLC outage, comms disruption, "
                        "or denial of service (T0814). Rule out capture cut-off first."
                    ),
                    src="*",
                    dst=s_ip,
                    ts=0.0,
                )
            )
    for s_ip, ph_ct in phantom_responses.items():
        total_resp = src_responses.get(s_ip, 0)
        ratio = (ph_ct / total_resp) if total_resp else 0.0
        if (
            ph_ct >= PAIRING_MIN_COUNT
            and ratio >= PAIRING_MIN_RATIO
            and len(anomalies) < max_anomalies
        ):
            anomalies.append(
                ModbusAnomaly(
                    severity="MEDIUM",
                    title="Modbus Unsolicited Responses",
                    description=(
                        f"{ph_ct} response(s) from {s_ip} ({ratio:.0%}) had no matching "
                        "request in-capture — possible response injection/spoofing "
                        "(T0856 Spoof Reporting Message). Rule out capture start first."
                    ),
                    src=s_ip,
                    dst="*",
                    ts=0.0,
                )
            )

    # --- Static transaction id per connection (replay / injection tell) ---
    for conn_key, tids in conn_transids.items():
        req_ct = conn_req_count.get(conn_key, 0)
        if (
            req_ct >= STATIC_TRANSID_MIN_REQ
            and len(tids) <= STATIC_TRANSID_MAX_DISTINCT
            and len(anomalies) < max_anomalies
        ):
            c_ip, c_port, s_ip = conn_key
            anomalies.append(
                ModbusAnomaly(
                    severity="MEDIUM",
                    title="Modbus Static Transaction ID",
                    description=(
                        f"{c_ip}:{c_port} -> {s_ip} issued {req_ct} requests using only "
                        f"{len(tids)} distinct transaction id(s) — a compliant master "
                        "increments per request; static ids suggest replayed or "
                        "injected frames from a crafted client."
                    ),
                    src=c_ip,
                    dst=s_ip,
                    ts=0.0,
                )
            )

    # --- Multiple masters (new/rogue-master hunt hypothesis) ---
    request_masters = [ip for ip, ct in src_ips.items() if ct > 0]
    if len(request_masters) > 1 and len(anomalies) < max_anomalies:
        ranked_masters = sorted(request_masters, key=lambda ip: -src_ips.get(ip, 0))
        anomalies.append(
            ModbusAnomaly(
                severity="MEDIUM",
                title="Multiple Modbus Masters",
                description=(
                    f"{len(request_masters)} source IPs issued Modbus requests "
                    f"({', '.join(ranked_masters[:5])}). The set of masters is normally "
                    "small and stable — validate any master that is not a known SCADA/HMI "
                    "or engineering station (new-master hunt hypothesis)."
                ),
                src="*",
                dst="*",
                ts=0.0,
            )
        )

    # --- Derive baseline outputs (cadence / RTT / pairing / register map) ---
    session_cadence: List[dict[str, object]] = []
    for session_key, intervals in session_intervals.items():
        if len(intervals) < 3:
            continue
        ordered = sorted(intervals)
        avg = sum(ordered) / len(ordered)
        median = ordered[len(ordered) // 2]
        variance = sum((x - avg) ** 2 for x in ordered) / len(ordered)
        cv = (math.sqrt(variance) / avg) if avg > 0 else 0.0
        session_cadence.append(
            {
                "session": session_key,
                "count": len(intervals) + 1,
                "avg": avg,
                "median": median,
                "cv": cv,
                "regular": cv <= 0.2,
            }
        )
    session_cadence.sort(key=lambda d: -int(d.get("count", 0)))

    rtt_by_server: Dict[str, Dict[str, float]] = {}
    for s_ip, samples in rtt_samples.items():
        if samples:
            rtt_by_server[s_ip] = _stats_from_samples(samples)

    pairing = {
        "matched": matched_tx,
        "orphan_requests": len(pending_tx),
        "phantom_responses": int(sum(phantom_responses.values())),
        "static_transid_conns": sum(
            1
            for k, tids in conn_transids.items()
            if conn_req_count.get(k, 0) >= STATIC_TRANSID_MIN_REQ
            and len(tids) <= STATIC_TRANSID_MAX_DISTINCT
        ),
    }

    register_map_out: Dict[str, Dict[str, object]] = {}
    for (dst_ip, unit_id), rec in register_map.items():
        read_addrs = rec["read_addrs"] if isinstance(rec["read_addrs"], Counter) else Counter()
        write_addrs = rec["write_addrs"] if isinstance(rec["write_addrs"], Counter) else Counter()
        register_map_out[f"{dst_ip}|{unit_id}"] = {
            "dst": dst_ip,
            "unit": unit_id,
            "read_count": int(rec["read_count"]),  # type: ignore[arg-type]
            "write_count": int(rec["write_count"]),  # type: ignore[arg-type]
            "read_min": rec["read_min"],
            "read_max": rec["read_max"],
            "write_min": rec["write_min"],
            "write_max": rec["write_max"],
            "read_hot": read_addrs.most_common(5),
            "write_hot": write_addrs.most_common(5),
            "distinct_read_addrs": len(read_addrs),
            "distinct_write_addrs": len(write_addrs),
        }

    write_targets = [
        {
            "func": func_name,
            "unit": unit_id,
            "src": src_ip,
            "dst": dst_ip,
            "count": count,
            "first": write_event_first_seen.get((func_name, unit_id, src_ip, dst_ip)),
            "last": write_event_last_seen.get((func_name, unit_id, src_ip, dst_ip)),
            "detail": write_details.get((func_name, unit_id, src_ip, dst_ip), ""),
            "accepted": int((write_outcomes.get((func_name, unit_id, src_ip, dst_ip)) or {}).get("ok", 0)),
            "refused": dict(Counter({k: n for k, n in (write_outcomes.get((func_name, unit_id, src_ip, dst_ip)) or {}).items()
                                     if k != "ok"})),
        }
        for (func_name, unit_id, src_ip, dst_ip), count in sorted(
            write_events.items(), key=lambda kv: (-kv[1], str(kv[0]))
        )
    ]

    return ModbusAnalysis(
        path=path,
        duration=duration,
        start_ts=start_time,
        end_ts=last_time,
        total_packets=total_packets,
        modbus_packets=modbus_packets,
        total_bytes=total_bytes,
        modbus_bytes=modbus_bytes,
        modbus_payload_bytes=modbus_payload_bytes,
        func_counts=func_counts,
        request_func_counts=request_func_counts,
        unit_ids=unit_ids,
        src_ips=src_ips,
        dst_ips=dst_ips,
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        endpoint_packets=endpoint_packets,
        endpoint_bytes=endpoint_bytes,
        service_endpoints=dict(service_endpoints),
        packet_size_hist=packet_size_hist,
        payload_size_hist=payload_size_hist,
        packet_size_stats=packet_size_stats,
        payload_size_stats=payload_size_stats,
        flow_duration_buckets=flow_duration_buckets,
        first_seen=first_seen,
        register_map=register_map_out,
        session_cadence=session_cadence,
        rtt_by_server=rtt_by_server,
        pairing=pairing,
        messages=messages,
        artifacts=artifacts,
        anomalies=anomalies,
        value_changes=value_changes,
        register_ranges=register_ranges,
        write_targets=write_targets,
        errors=errors,
    )
