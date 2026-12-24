from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .ot_ports import foreign_service_reply
from .utils import is_public_ip as _is_public_ip
from .utils import memoize_analysis, packet_length

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Raw
except ImportError:  # pragma: no cover - scapy optional at runtime
    TCP = UDP = IP = Raw = None

from .equipment import equipment_artifacts
from .industrial_helpers import (
    IndustrialAnomaly,
    IndustrialArtifact,
    _extract_transport,
    merge_size_buckets,
)
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PassStats, PcapMeta, iter_packets
from .utils import safe_float

CIP_TCP_PORT = 44818
CIP_UDP_PORT = 2222
CIP_SECURITY_PORT = 2221
# Hoisted out of the per-packet loop (was rebuilt for every packet).
_CIP_PORTS = frozenset({CIP_TCP_PORT, CIP_UDP_PORT, CIP_SECURITY_PORT})

_ENIP_ENCAP_STATUSES = {
    0x00000000,
    0x00000001,
    0x00000002,
    0x00000003,
    0x00000064,
    0x00000065,
    0x00000069,
}

ENIP_COMMANDS = {
    0x0001: "NOP",
    0x0004: "ListServices",
    0x0063: "ListIdentity",
    0x0064: "ListInterfaces",
    0x0065: "RegisterSession",
    0x0066: "UnregisterSession",
    0x0067: "SendRRData",
    0x0068: "SendUnitData",
    0x0069: "IndicateStatus",
    0x006A: "Cancel",
    0x006B: "FindNextObjectInstance",
    0x006C: "ReadObjectInstanceAttributes",
    0x006D: "WriteObjectInstanceAttributes",
    0x006F: "SendRRData",
    0x0070: "SendUnitData",
}

ENIP_STATUS_CODES = {
    0x00000000: "Success",
    0x00000001: "Invalid/Unsupported Command",
    0x00000002: "Insufficient Memory Resources",
    0x00000003: "Incorrect Data",
    0x00000064: "Invalid Session Handle",
    0x00000065: "Invalid Length",
    0x00000069: "Unsupported Protocol Revision",
}

ENIP_ENUMERATION_COMMANDS = {
    "ListServices",
    "ListIdentity",
    "ListInterfaces",
}

ENIP_CIP_COMMANDS = {0x0067, 0x0068, 0x006F, 0x0070}

CPF_ITEM_TYPES = {
    0x0000: "Null Address",
    0x00A1: "Connected Address",
    0x00B1: "Connected Data",
    0x00B2: "Unconnected Data",
    0x00B4: "Unconnected Data (Legacy)",
    0x8000: "Socket Address O->T",
    0x8001: "Socket Address T->O",
    0x8002: "Sequenced Address",
}

# Authoritative CIP service codes (CIP Vol 1 + Wireshark CIP dissector). The
# previous table was hand-entered from a bad reference and was wrong from 0x0F
# onward — most critically it had 0x4C=WriteTag / 0x4D=ReadTagFragmented, but the
# real codes are 0x4C=Read_Tag / 0x4D=Write_Tag. That inverted read/write
# classification: the write/high-risk/suspicious sets keyed on 0x4C (actually a
# read), so the analyzers flagged benign reads as suspicious writes and missed
# real Write_Tag (0x4D) operations — the primary OT threat. Validated against
# tshark on real EtherNet/IP captures. NB: 0x4E/0x52 are object-class-dependent
# (Read_Modify_Write/Read_Tag_Fragmented under the Symbol object; Forward_Close/
# Unconnected_Send under the Connection Manager) — the tag-access (Symbol)
# meaning is used here as that dominates Logix traffic. 0x73-0x75/0x91 are the
# codebase's vendor program-transfer convention and are left unchanged.
CIP_SERVICE_NAMES = {
    0x01: "Get_Attributes_All",
    0x02: "Set_Attributes_All",
    0x03: "Get_Attribute_List",
    0x04: "Set_Attribute_List",
    0x05: "Reset",
    0x06: "Start",
    0x07: "Stop",
    0x08: "Create",
    0x09: "Delete",
    0x0A: "Multiple_Service_Packet",
    0x0D: "Apply_Attributes",
    0x0E: "Get_Attribute_Single",
    0x10: "Set_Attribute_Single",
    0x11: "Find_Next_Object_Instance",
    0x14: "Restore",
    0x15: "Save",
    0x16: "No_Operation",
    0x17: "Get_Member",
    0x18: "Set_Member",
    0x4B: "Execute_PCCC",
    0x4C: "Read_Tag",
    0x4D: "Write_Tag",
    0x4E: "Read_Modify_Write_Tag",
    0x52: "Read_Tag_Fragmented",
    0x53: "Write_Tag_Fragmented",
    0x54: "Forward_Open",
    0x55: "Get_Instance_Attribute_List",
    0x5B: "Large_Forward_Open",
    0x73: "ProgramUpload",
    0x74: "ProgramDownload",
    0x75: "ProgramCommand",
    0x91: "GetConnectionOwner",
}

CIP_GENERAL_STATUS = {
    0x00: "Success",
    0x01: "Connection failure",
    0x02: "Resource unavailable",
    0x03: "Invalid parameter",
    0x04: "Path segment error",
    0x05: "Path destination unknown",
    0x06: "Partial transfer",
    0x07: "Connection lost",
    0x08: "Service not supported",
    0x09: "Invalid Attribute",
    0x0B: "Device state conflict",
    0x0C: "Reply data too large",
    0x0E: "Not enough data",
    0x13: "Vendor specific error",
}

# CIP object classes as Wireshark's cip dissector names them (tshark 4.6
# -G values), plus the Rockwell objects pycomm3 names (0x6B, 0x6C, 0x8B).
CIP_CLASS_NAMES = {
    0x01: "Identity", 0x02: "Message Router", 0x03: "DeviceNet", 0x04: "Assembly",
    0x05: "Connection", 0x06: "Connection Manager", 0x07: "Register", 0x08: "Discrete Input Point",
    0x09: "Discrete Output Point", 0x0A: "Analog Input Point", 0x0B: "Analog Output Point",
    0x0E: "Presence Sensing", 0x0F: "Parameter", 0x10: "Parameter Group", 0x12: "Group",
    0x1D: "Discrete Input Group", 0x1E: "Discrete Output Group", 0x1F: "Discrete Group",
    0x20: "Analog Input Group", 0x21: "Analog Output Group", 0x22: "Analog Group",
    0x23: "Position Sensor", 0x24: "Position Controller Supervisor", 0x25: "Position Controller",
    0x26: "Block Sequencer", 0x27: "Command Block", 0x28: "Motor Data", 0x29: "Control Supervisor",
    0x2A: "AC/DC Drive", 0x2B: "Acknowledge Handler", 0x2C: "Overload", 0x2D: "Softstart",
    0x2E: "Selection", 0x30: "S-Device Supervisor", 0x31: "S-Analog Sensor", 0x32: "S-Analog Actuator",
    0x33: "S-Single Stage Controller", 0x34: "S-Gas Calibration", 0x35: "Trip Point", 0x37: "File",
    0x38: "S-Partial Pressure", 0x39: "Safety Supervisor", 0x3A: "Safety Validator",
    0x3B: "Safety Discrete Output Point", 0x3C: "Safety Discrete Output Group",
    0x3D: "Safety Discrete Input Point", 0x3E: "Safety Discrete Input Group",
    0x3F: "Safety Dual Channel Output", 0x40: "S-Sensor Calibration", 0x41: "Event Log",
    0x42: "Motion Device Axis", 0x43: "Time Sync", 0x44: "Modbus", 0x45: "Originator Connection List",
    0x46: "Modbus Serial Link", 0x47: "Device Level Ring (DLR)", 0x48: "QoS",
    0x49: "Safety Analog Input Point", 0x4A: "Safety Analog Input Group",
    0x4B: "Safety Dual Channel Analog Input", 0x4C: "SERCOS III Link", 0x4D: "Target Connection List",
    0x4E: "Base Energy", 0x4F: "Electrical Energy", 0x50: "Non-Electrical Energy", 0x51: "Base Switch",
    0x52: "SNMP", 0x53: "Power Management", 0x54: "RSTP Bridge", 0x55: "RSTP Port",
    0x56: "PRP/HSR Protocol", 0x57: "PRP/HSR Nodes Table", 0x58: "Safety Feedback",
    0x59: "Safety Dual Channel Feedback", 0x5A: "Safety Stop Functions", 0x5B: "Safety Limit Functions",
    0x5C: "Power Curtailment", 0x5D: "CIP Security", 0x5E: "EtherNet/IP Security",
    0x5F: "Certificate Management", 0x60: "Authority", 0x61: "Password Authenticator",
    0x62: "Certificate Authenticator", 0x63: "Ingress Egress", 0x67: "PCCC",
    0x6B: "Symbol (Rockwell)", 0x6C: "Template (Rockwell)", 0x8B: "Wall Clock Time (Rockwell)",
    0xF0: "ControlNet", 0xF1: "ControlNet Keeper", 0xF2: "ControlNet Scheduling",
    0xF3: "Connection Configuration", 0xF4: "Port", 0xF5: "TCP/IP Interface", 0xF6: "Ethernet Link",
    0xF7: "CompoNet", 0xF8: "CompoNet Repeater", 0xF9: "HART Master Port", 0xFA: "I/O Aggregation",
}

CIP_ATTRIBUTE_NAMES = {
    0x01: {
        1: "Vendor ID",
        2: "Device Type",
        3: "Product Code",
        4: "Revision",
        5: "Status",
        6: "Serial Number",
        7: "Product Name",
    },
    0x04: {
        3: "Data",
    },
    0x05: {
        1: "State",
        2: "Instance Type",
    },
    0x06: {
        1: "Open Connections",
        2: "Max Connections",
    },
    0x0E: {
        1: "Status",
        2: "Mode",
    },
}

CIP_DATA_TYPES = {
    0xC1: "BOOL",
    0xC2: "SINT",
    0xC3: "INT",
    0xC4: "DINT",
    0xC5: "LINT",
    0xC6: "USINT",
    0xC7: "UINT",
    0xC8: "UDINT",
    0xC9: "ULINT",
    0xCA: "REAL",
    0xCB: "LREAL",
}

# CIP Safety objects (Wireshark's class names: Safety Supervisor/Validator,
# the safety I/O points and groups, feedback, stop and limit functions).
CIP_SAFETY_CLASS_IDS = {0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x49, 0x4A, 0x4B, 0x58, 0x59, 0x5A, 0x5B}
# CIP Security, EtherNet/IP Security, Certificate Management, Authority and
# the authenticators, Ingress Egress.
CIP_SECURITY_CLASS_IDS = {0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x63}
# CIP File Object (class 0x37) transfers files including device firmware and
# program content — a write/create here is a program/firmware download.
CIP_FILE_CLASS_IDS = {0x37}

HIGH_RISK_SERVICE_CODES = {
    0x05,  # Reset
    0x06,  # Start
    0x07,  # Stop
    0x08,  # Create
    0x09,  # Delete
    0x4D,  # Write_Tag
    0x4E,  # Read_Modify_Write_Tag
    0x53,  # Write_Tag_Fragmented
    0x74,  # ProgramDownload
    0x75,  # ProgramCommand
}

CONTROL_SERVICE_CODES = {
    0x05,  # Reset
    0x06,  # Start
    0x07,  # Stop
}

PROGRAM_SERVICE_CODES = {
    0x73,
    0x74,
    0x75,
}

# CIP service code -> ATT&CK for ICS technique. Used to give the generic
# "Suspicious CIP Service" anomaly an accurate technique id instead of relying
# on imprecise title-keyword inference downstream.
CIP_SERVICE_ATTACK = {
    0x02: "T0836 Modify Parameter",  # Set_Attributes_All
    0x04: "T0836 Modify Parameter",  # Set_Attribute_List
    0x10: "T0836 Modify Parameter",  # Set_Attribute_Single
    0x4D: "T0836 Modify Parameter",  # Write_Tag
    0x4E: "T0836 Modify Parameter",  # Read_Modify_Write_Tag
    0x53: "T0836 Modify Parameter",  # Write_Tag_Fragmented
    0x05: "T0816 Device Restart/Shutdown",  # Reset
    0x06: "T0858 Change Operating Mode",  # Start
    0x07: "T0858 Change Operating Mode",  # Stop
    0x08: "T0855 Unauthorized Command Message",  # Create
    0x09: "T0855 Unauthorized Command Message",  # Delete
    0x73: "T0845 Program Upload",  # ProgramUpload
    0x74: "T0843 Program Download",  # ProgramDownload
    0x75: "T0858 Change Operating Mode",  # ProgramCommand
}

# More descriptive titles per service so triage reads the intent at a glance.
CIP_SERVICE_TITLE = {
    0x02: "CIP Set Attributes (Write)",
    0x04: "CIP Set Attribute List (Write)",
    0x10: "CIP Set Attribute (Write)",
    0x4D: "CIP Write Tag",
    0x4E: "CIP Read-Modify-Write Tag",
    0x53: "CIP Write Tag (Fragmented)",
    0x05: "CIP Device Reset",
    0x06: "CIP Run Command (Start)",
    0x07: "CIP Stop Command",
    0x08: "CIP Object Create",
    0x09: "CIP Object Delete",
    0x54: "CIP Forward Open (Connection Setup)",
    0x73: "CIP Program Upload",
    0x74: "CIP Program Download",
    0x75: "CIP Program Command",
}

WRITE_SERVICE_CODES = {
    0x02,  # Set_Attributes_All
    0x04,  # Set_Attribute_List
    0x10,  # Set_Attribute_Single
    0x4D,  # Write_Tag
    0x4E,  # Read_Modify_Write_Tag
    0x53,  # Write_Tag_Fragmented
}

ENUMERATION_SERVICE_CODES = {
    0x01,  # Get_Attributes_All
    0x03,  # Get_Attribute_List
    0x0E,  # Get_Attribute_Single
    0x11,  # Find_Next_Object_Instance
    0x4C,  # Read_Tag
    0x52,  # Read_Tag_Fragmented
    0x55,  # Get_Instance_Attribute_List
}

# Risk tiers (see enip.py — shared taxonomy). Tag reads are NORMAL polling, not
# "suspicious"; discovery reads are informational; only config-writes/connection/
# lifecycle are "suspicious"; writes/control/program are HIGH_RISK.
READ_TAG_SERVICE_CODES = frozenset({0x4C, 0x52})
DISCOVERY_SERVICE_CODES = frozenset({0x01, 0x03, 0x0E, 0x11, 0x55})
# Config writes and program upload. (Defined once: a second definition used
# to replace a documented first one.) Forward_Open (0x54) is ubiquitous
# connection setup, not suspicious; the Set services' finding comes from
# CipSetLedger, graded by the reply.
SUSPICIOUS_SERVICE_CODES = frozenset({0x02, 0x04, 0x10, 0x73})
SET_ATTRIBUTE_SERVICE_CODES = frozenset({0x02, 0x04, 0x10})
FORWARD_OPEN_SERVICE_CODES = frozenset({0x54, 0x5B})
# PCCC (legacy Allen-Bradley PLC-5/SLC/MicroLogix) tunnelled in CIP via the
# Execute_PCCC service (0x4B). PCCC carries its own command set for legacy
# controllers — worth decoding since DFRWS PCCC-forensics shows it exposes
# logic/config read+write on legacy PLCs.
PCCC_EXECUTE_SERVICE_CODE = 0x4B
# (CMD, FNC) -> name. Verified against the Wireshark PCCC dissector.
PCCC_COMMANDS = {
    (0x0F, 0x00): "Word Range Write",
    (0x0F, 0x01): "Word Range Read",
    (0x0F, 0x02): "Bit Write",
    (0x0F, 0x26): "Read-Modify-Write",
    (0x0F, 0x67): "Typed Write",
    (0x0F, 0x68): "Typed Read",
    (0x0F, 0xA1): "Protected Typed Logical Read (2 addr)",
    (0x0F, 0xA2): "Protected Typed Logical Read (3 addr)",
    (0x0F, 0xA9): "Protected Typed Logical Write w/ mask (2 addr)",
    (0x0F, 0xAA): "Protected Typed Logical Write (2 addr)",
    (0x0F, 0xAB): "Protected Typed Logical Write (3 addr)",
    (0x0F, 0x11): "Get Edit Resource (program access)",
    (0x0F, 0x12): "Return Edit Resource",
    (0x0F, 0x8F): "Apply Port Configuration",
    (0x0F, 0x80): "Download Complete (logic)",
    (0x0F, 0x81): "Download Request (logic)",
    (0x06, 0x00): "Set/Reset CPU Mode",
    (0x06, 0x03): "Diagnostic Status",
}
# PCCC commands that change controller state / logic (write / mode / program).
PCCC_WRITE_CMDS = frozenset({
    (0x0F, 0x00), (0x0F, 0x02), (0x0F, 0x26), (0x0F, 0x67), (0x0F, 0xA9),
    (0x0F, 0xAA), (0x0F, 0xAB), (0x0F, 0x11), (0x0F, 0x8F), (0x0F, 0x80),
    (0x0F, 0x81), (0x06, 0x00),
})


def _parse_pccc_command(data: bytes) -> tuple[str, bool] | None:
    if not data:
        return None
    id_len = data[0]
    idx = id_len if 5 <= id_len <= 15 else 7
    fnc_idx = idx + 4
    if fnc_idx >= len(data):
        return None
    command = (data[idx], data[fnc_idx])
    name = PCCC_COMMANDS.get(
        command, f"PCCC CMD 0x{command[0]:02x} FNC 0x{command[1]:02x}"
    )
    return name, command in PCCC_WRITE_CMDS


CIP_RECON_STATUS_CODES = {
    0x04,  # Path segment error
    0x05,  # Path destination unknown
    0x08,  # Service not supported
    0x09,  # Invalid attribute
}

CIP_SENSITIVE_TAG_TOKENS = (
    "safety",
    "sif",
    "estop",
    "trip",
    "shutdown",
    "interlock",
    "bypass",
    "override",
    "firmware",
    "program",
    "recipe",
    "mode",
)

SIZE_BUCKETS = [
    (0, 19, "0-19"),
    (20, 39, "20-39"),
    (40, 79, "40-79"),
    (80, 159, "80-159"),
    (160, 319, "160-319"),
    (320, 639, "320-639"),
    (640, 1279, "640-1279"),
    (1280, 2559, "1280-2559"),
    (2560, 5119, "2560-5119"),
    (5120, 65535, "5120+"),
]

WRITE_BASELINE_MIN = 10


@dataclass(frozen=True)
class SizeBucket:
    label: str
    count: int
    avg: float
    min: int
    max: int
    pct: float


@dataclass
class CIPAnalysis:
    path: Path
    duration: float = 0.0
    # When the traffic starts and ends: -summarize spans them (a duration
    # alone could only be added up, as if the captures never overlapped).
    start_ts: float | None = None
    end_ts: float | None = None
    total_packets: int = 0
    cip_packets: int = 0
    total_bytes: int = 0
    cip_bytes: int = 0
    requests: int = 0
    responses: int = 0
    connected_packets: int = 0
    unconnected_packets: int = 0
    io_packets: int = 0
    src_ips: Counter[str] = field(default_factory=Counter)
    dst_ips: Counter[str] = field(default_factory=Counter)
    client_ips: Counter[str] = field(default_factory=Counter)
    server_ips: Counter[str] = field(default_factory=Counter)
    sessions: Counter[str] = field(default_factory=Counter)
    enip_commands: Counter[str] = field(default_factory=Counter)
    cip_services: Counter[str] = field(default_factory=Counter)
    high_risk_services: Counter[str] = field(default_factory=Counter)
    suspicious_services: Counter[str] = field(default_factory=Counter)
    source_risky_commands: Counter[str] = field(default_factory=Counter)
    source_enum_commands: Counter[str] = field(default_factory=Counter)
    source_enip_enum_commands: Counter[str] = field(default_factory=Counter)
    source_recon_commands: Counter[str] = field(default_factory=Counter)
    server_error_responses: Counter[str] = field(default_factory=Counter)
    service_error_counts: Counter[str] = field(default_factory=Counter)
    service_endpoints: dict[str, Counter[str]] = field(default_factory=dict)
    class_ids: Counter[int] = field(default_factory=Counter)
    instance_ids: Counter[int] = field(default_factory=Counter)
    attribute_ids: Counter[int] = field(default_factory=Counter)
    status_codes: Counter[str] = field(default_factory=Counter)
    packet_size_buckets: list[SizeBucket] = field(default_factory=list)
    payload_size_buckets: list[SizeBucket] = field(default_factory=list)
    artifacts: list[IndustrialArtifact] = field(default_factory=list)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # Forensic baseline / inventory (mirrors the --enip upgrade)
    request_sources: Counter[str] = field(default_factory=Counter)
    enumeration_services: Counter[str] = field(default_factory=Counter)
    tag_reads: Counter[str] = field(default_factory=Counter)
    tag_writes: Counter[str] = field(default_factory=Counter)
    tag_endpoints: dict[str, Counter[str]] = field(default_factory=dict)
    first_seen: dict[str, float] = field(default_factory=dict)
    cip_success: int = 0
    cip_errors: int = 0
    error_status_counts: Counter[str] = field(default_factory=Counter)
    pccc_commands: Counter[str] = field(default_factory=Counter)
    pccc_endpoints: dict[str, Counter[str]] = field(default_factory=dict)

    @property
    def masters(self) -> list[str]:
        """Operational masters — sources that sent to a CIP/ENIP port (true
        TCP-level client direction), avoiding the CIP-direction mis-classification
        that counts a PLC as a master."""
        src = self.request_sources or self.client_ips
        return [ip for ip, cnt in src.items() if cnt > 0]

    @property
    def write_service_count(self) -> int:
        total = 0
        for name, cnt in self.cip_services.items():
            low = name.lower()
            if "write" in low or "set_attribute" in low:
                total += cnt
        return total


def merge_cip_summaries(summaries: list[CIPAnalysis]) -> CIPAnalysis:
    if not summaries:
        return CIPAnalysis(path=Path("ALL_PCAPS_0"))

    merged = CIPAnalysis(path=Path(f"ALL_PCAPS_{len(summaries)}"))
    error_seen: set[str] = set()
    packet_bucket_lists: list[list[SizeBucket]] = []
    payload_bucket_lists: list[list[SizeBucket]] = []

    for summary in summaries:
        merged.duration += summary.duration
        packet_bucket_lists.append(summary.packet_size_buckets)
        payload_bucket_lists.append(summary.payload_size_buckets)
        merged.total_packets += summary.total_packets
        merged.cip_packets += summary.cip_packets
        merged.total_bytes += summary.total_bytes
        merged.cip_bytes += summary.cip_bytes
        merged.requests += summary.requests
        merged.responses += summary.responses
        merged.connected_packets += summary.connected_packets
        merged.unconnected_packets += summary.unconnected_packets
        merged.io_packets += summary.io_packets

        merged.src_ips.update(summary.src_ips)
        merged.dst_ips.update(summary.dst_ips)
        merged.client_ips.update(summary.client_ips)
        merged.server_ips.update(summary.server_ips)
        merged.sessions.update(summary.sessions)
        merged.enip_commands.update(summary.enip_commands)
        merged.cip_services.update(summary.cip_services)
        merged.high_risk_services.update(summary.high_risk_services)
        merged.suspicious_services.update(summary.suspicious_services)
        merged.source_risky_commands.update(summary.source_risky_commands)
        merged.source_enum_commands.update(summary.source_enum_commands)
        merged.source_enip_enum_commands.update(summary.source_enip_enum_commands)
        merged.source_recon_commands.update(summary.source_recon_commands)
        merged.server_error_responses.update(summary.server_error_responses)
        merged.service_error_counts.update(summary.service_error_counts)
        merged.class_ids.update(summary.class_ids)
        merged.instance_ids.update(summary.instance_ids)
        merged.attribute_ids.update(summary.attribute_ids)
        merged.status_codes.update(summary.status_codes)

        for service, counter in summary.service_endpoints.items():
            merged.service_endpoints.setdefault(service, Counter()).update(counter)

        merged.request_sources.update(summary.request_sources)
        merged.enumeration_services.update(summary.enumeration_services)
        merged.tag_reads.update(summary.tag_reads)
        merged.tag_writes.update(summary.tag_writes)
        merged.error_status_counts.update(summary.error_status_counts)
        merged.pccc_commands.update(summary.pccc_commands)
        merged.cip_success += summary.cip_success
        merged.cip_errors += summary.cip_errors
        for tag, counter in summary.tag_endpoints.items():
            merged.tag_endpoints.setdefault(tag, Counter()).update(counter)
        for svc, counter in summary.pccc_endpoints.items():
            merged.pccc_endpoints.setdefault(svc, Counter()).update(counter)

        merged.artifacts.extend(summary.artifacts)
        merged.anomalies.extend(summary.anomalies)

        for err in summary.errors:
            if err in error_seen:
                continue
            error_seen.add(err)
            merged.errors.append(err)

    merged.packet_size_buckets = merge_size_buckets(packet_bucket_lists)
    merged.payload_size_buckets = merge_size_buckets(payload_bucket_lists)
    from .rollup import earliest_per_key

    merged.first_seen = earliest_per_key(s.first_seen for s in summaries)
    from .rollup import merge_window

    merge_window(merged, summaries)
    return merged


def _format_ascii(payload: bytes, limit: int = 200) -> str:
    if not payload:
        return ""
    text = payload[:limit].decode("utf-8", errors="ignore")
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(cleaned.split())


def _parse_cpf_with_meta(data: bytes) -> tuple[Optional[bytes], bool, list[int], bool]:
    if len(data) < 6:
        return None, False, [], bool(data)
    ptr = 0
    ptr += 4
    ptr += 2
    if ptr + 2 > len(data):
        return None, False, [], True
    item_count = int.from_bytes(data[ptr : ptr + 2], "little")
    ptr += 2
    cip_payload: Optional[bytes] = None
    is_connected = False
    item_types: list[int] = []
    malformed = False
    for _ in range(item_count):
        if ptr + 4 > len(data):
            malformed = True
            break
        item_type = int.from_bytes(data[ptr : ptr + 2], "little")
        item_length = int.from_bytes(data[ptr + 2 : ptr + 4], "little")
        ptr += 4
        item_types.append(item_type)
        if ptr + item_length > len(data):
            malformed = True
            item_data = data[ptr:]
            ptr = len(data)
        else:
            item_data = data[ptr : ptr + item_length]
            ptr += item_length
        if item_type in {0x00B1, 0x00B2, 0x00B4}:
            if cip_payload is None or len(item_data) > len(cip_payload):
                cip_payload = item_data
            if item_type == 0x00B1:
                is_connected = True
    return cip_payload, is_connected, item_types, malformed


def _parse_enip_details(payload: bytes) -> dict[str, object]:
    info: dict[str, object] = {
        "command": None,
        "command_name": None,
        "status": None,
        "status_text": None,
        "session_handle": None,
        "declared_length": None,
        "actual_length": 0,
        "length_mismatch": False,
        "encap_data": b"",
        "is_cip_carrier": False,
        "cip_payload": payload,
        "is_connected": False,
        "cpf_item_types": [],
        "cpf_malformed": False,
    }
    if len(payload) < 24:
        return info
    command = int.from_bytes(payload[0:2], "little")
    length = int.from_bytes(payload[2:4], "little")
    session_handle = int.from_bytes(payload[4:8], "little")
    status = int.from_bytes(payload[8:12], "little")
    actual_length = max(0, len(payload) - 24)
    read_length = min(length, actual_length)
    encap_data = payload[24 : 24 + read_length]
    is_cip_carrier = command in ENIP_CIP_COMMANDS

    info["command"] = command
    info["command_name"] = ENIP_COMMANDS.get(command)
    info["status"] = status
    info["status_text"] = ENIP_STATUS_CODES.get(status, f"0x{status:08x}")
    info["session_handle"] = session_handle
    info["declared_length"] = length
    info["actual_length"] = actual_length
    # Only a declared length *larger* than the data present is suspect
    # (truncation/overflow). EtherNet/IP routinely pipelines several ENIP PDUs
    # into one TCP segment, so `declared < actual` is normal — flagging
    # `declared != actual` raised hundreds of false "Malformed ENIP Length"
    # findings on valid captures.
    info["length_mismatch"] = length > actual_length
    info["encap_data"] = encap_data
    info["is_cip_carrier"] = is_cip_carrier
    info["cip_payload"] = None if not is_cip_carrier else encap_data
    info["is_connected"] = False
    info["cpf_item_types"] = []
    info["cpf_malformed"] = False

    if is_cip_carrier:
        cip_payload, is_connected, item_types, cpf_malformed = _parse_cpf_with_meta(
            encap_data
        )
        info["cip_payload"] = cip_payload
        info["is_connected"] = is_connected
        info["cpf_item_types"] = item_types
        info["cpf_malformed"] = cpf_malformed
    return info


def _parse_enip(
    payload: bytes,
) -> tuple[Optional[int], Optional[str], Optional[int], Optional[bytes], bool]:
    info = _parse_enip_details(payload)
    return (
        info.get("command"),  # type: ignore[return-value]
        info.get("command_name"),  # type: ignore[return-value]
        info.get("status"),  # type: ignore[return-value]
        info.get("cip_payload"),  # type: ignore[return-value]
        bool(info.get("is_connected", False)),
    )


def _decode_cip_path(
    path_bytes: bytes,
) -> tuple[str, Optional[int], Optional[int], Optional[int]]:
    segments = []
    idx = 0
    class_id: Optional[int] = None
    instance_id: Optional[int] = None
    attribute_id: Optional[int] = None
    while idx < len(path_bytes):
        seg_type = path_bytes[idx]
        if seg_type == 0x00 and idx == len(path_bytes) - 1:
            break
        if seg_type in {0x20, 0x21, 0x22, 0x24, 0x25, 0x26, 0x28, 0x29, 0x2A,
                        0x2C, 0x2D, 0x2E, 0x30, 0x31, 0x32}:
            base_type = seg_type & 0xFC
            width_code = seg_type & 0x03
            value_size = 1 << width_code
            idx += 1
            if idx + value_size > len(path_bytes):
                break
            value = int.from_bytes(path_bytes[idx : idx + value_size], "little")
            idx += value_size
            if base_type == 0x20:
                class_id = value
                name = CIP_CLASS_NAMES.get(value)
                segments.append(f"Class:{value}" + (f"({name})" if name else ""))
            elif base_type == 0x24:
                instance_id = value
                segments.append(f"Instance:{value}")
            elif base_type == 0x28:
                segments.append(f"Member:{value}")
            elif base_type == 0x2C:
                segments.append(f"ConnectionPoint:{value}")
            elif base_type == 0x30:
                attribute_id = value
                name = CIP_ATTRIBUTE_NAMES.get(class_id or -1, {}).get(value)
                segments.append(
                    f"Attribute:{value}" + (f"({name})" if name else "")
                )
            continue
        if seg_type == 0x91:
            if idx + 1 >= len(path_bytes):
                break
            symbol_len = path_bytes[idx + 1]
            start = idx + 2
            end = start + symbol_len
            if end > len(path_bytes):
                break
            symbol = path_bytes[start:end].decode("ascii", errors="ignore")
            segments.append(f"Symbol:{symbol}")
            idx = end + (symbol_len % 2)
            continue
        if seg_type == 0x92:
            if idx + 2 >= len(path_bytes):
                break
            symbol_len = int.from_bytes(path_bytes[idx + 1 : idx + 3], "little")
            start = idx + 3
            end = start + symbol_len
            if end > len(path_bytes):
                break
            symbol = path_bytes[start:end].decode("utf-8", errors="ignore")
            segments.append(f"Symbol:{symbol}")
            idx = end + (symbol_len % 2)
            continue
        if seg_type == 0x34:
            segments.append("ElectronicKey")
            idx += 1
            if idx < len(path_bytes):
                key_format = path_bytes[idx]
                key_len = {4: 9}.get(key_format, 0)
                idx += 1 + key_len
            continue
        if idx + 1 >= len(path_bytes):
            break
        seg_format = path_bytes[idx + 1]
        segments.append(f"0x{seg_type:02X}:{seg_format}")
        idx += 2
    return "/".join(segments), class_id, instance_id, attribute_id


def _bytes_to_path_string(path_bytes: bytes) -> str:
    return _decode_cip_path(path_bytes)[0]


def _decode_cip_data_type(code: Optional[int]) -> Optional[str]:
    if code is None:
        return None
    return CIP_DATA_TYPES.get(code, f"0x{code:04x}")


def _extract_symbol(path_str: str) -> Optional[str]:
    if not path_str:
        return None
    for segment in path_str.split("/"):
        if segment.startswith("Symbol:"):
            return segment.split(":", 1)[-1]
    return None


def _parse_tag_payload(
    service_code: Optional[int],
    is_request: bool,
    payload: bytes,
) -> tuple[Optional[int], Optional[int], Optional[int]]:
    if service_code is None:
        return None, None, None
    if service_code == 0x4B:
        if is_request and len(payload) >= 2:
            elements = int.from_bytes(payload[0:2], "little")
            return None, elements, None
        if not is_request and len(payload) >= 2:
            data_type = int.from_bytes(payload[0:2], "little")
            return data_type, None, None
    if service_code == 0x4C and is_request and len(payload) >= 4:
        data_type = int.from_bytes(payload[0:2], "little")
        elements = int.from_bytes(payload[2:4], "little")
        return data_type, elements, None
    if service_code == 0x4D and is_request and len(payload) >= 6:
        elements = int.from_bytes(payload[0:2], "little")
        offset = int.from_bytes(payload[2:6], "little")
        return None, elements, offset
    if service_code == 0x4E and is_request and len(payload) >= 8:
        data_type = int.from_bytes(payload[0:2], "little")
        elements = int.from_bytes(payload[2:4], "little")
        offset = int.from_bytes(payload[4:8], "little")
        return data_type, elements, offset
    if service_code == 0x4F and is_request and len(payload) >= 2:
        data_type = int.from_bytes(payload[0:2], "little")
        return data_type, None, None
    return None, None, None


def _parse_multiple_service_packet(payload: bytes, limit: int = 16) -> list[int]:
    if len(payload) < 4:
        return []
    count = int.from_bytes(payload[0:2], "little")
    if count <= 0 or count > 64:
        return []
    table_len = 2 + (count * 2)
    if len(payload) < table_len:
        return []
    offsets: list[int] = []
    for idx in range(count):
        offset = int.from_bytes(payload[2 + (idx * 2) : 4 + (idx * 2)], "little")
        offsets.append(offset)
    service_codes: list[int] = []
    for offset in offsets[: max(1, limit)]:
        # Per CIP Vol 1, the Multiple_Service_Packet offsets are measured from
        # the start of the "Number of Services" field (payload[0]) and already
        # point past the offset table — so the service byte is at payload[offset]
        # directly. (Adding table_len double-counts and reads garbage bytes,
        # which mis-mapped benign Read_Tag bundles to bogus high-risk services.)
        service_idx = offset
        if service_idx >= len(payload):
            continue
        service_codes.append(payload[service_idx] & 0x7F)
    return service_codes


def parse_multiple_service_subrequests(
    payload: bytes, limit: int = 32
) -> list[tuple[Optional[int], Optional[str], Optional[int], Optional[int], Optional[int]]]:
    """Expand a Multiple_Service_Packet into its sub-requests, returning
    ``(service_code, tag_name, class_id, instance_id, attribute_id)`` per sub.

    ``_parse_multiple_service_packet`` returns only the service codes; the Tag
    Access Map needs each sub-request's symbolic tag, which lives in the
    sub-request's CIP path. Each offset points at a complete CIP message, so we
    slice offset->next_offset and re-run the standard CIP parser on it.
    """
    if len(payload) < 4:
        return []
    count = int.from_bytes(payload[0:2], "little")
    if count <= 0 or count > 64:
        return []
    table_len = 2 + (count * 2)
    if len(payload) < table_len:
        return []
    offsets = [
        int.from_bytes(payload[2 + (i * 2) : 4 + (i * 2)], "little")
        for i in range(count)
    ]
    out: list[tuple[Optional[int], Optional[str], Optional[int], Optional[int], Optional[int]]] = []
    for i, off in enumerate(offsets[: max(1, limit)]):
        if off >= len(payload):
            continue
        end = offsets[i + 1] if (i + 1) < len(offsets) else len(payload)
        if end <= off or end > len(payload):
            end = len(payload)
        sub = payload[off:end]
        try:
            svc, _sname, _isreq, _gstat, _stext, cls, inst, attr, pstr, _cpay = (
                _parse_cip_message(sub)
            )
        except Exception:
            continue
        code = (svc & 0x7F) if svc is not None else None
        tag = _extract_symbol(pstr)
        out.append((code, tag, cls, inst, attr))
    return out


def _match_sensitive_tag(tag_name: Optional[str]) -> Optional[str]:
    if not tag_name:
        return None
    lowered = tag_name.lower()
    for token in CIP_SENSITIVE_TAG_TOKENS:
        if token in lowered:
            return token
    return None


class CipSetLedger:
    """Set_Attribute requests and the replies that answered them. Explicit
    messaging answers in turn, so a reply settles the oldest open request of
    its service between the same two hosts. One finding per target object:
    what was written, how many the device accepted or refused."""

    __slots__ = ("pending", "records")

    def __init__(self) -> None:
        self.pending: dict[tuple[str, str, int], list[tuple]] = {}
        self.records: dict[tuple, dict] = {}

    def observe(self, service: object, is_request: bool, class_id: object, instance_id: object,
                attribute_id: object, general_status: object, status_text: object,
                src: str, dst: str, ts: object) -> None:
        if not isinstance(service, int) or (service & 0x7F) not in SET_ATTRIBUTE_SERVICE_CODES:
            return
        code = service & 0x7F
        if is_request:
            key = (code, class_id, instance_id, attribute_id, src, dst)
            record = self.records.get(key)
            if record is None:
                if len(self.records) >= 2000:
                    return
                record = self.records[key] = {"count": 0, "accepted": 0, "refused": Counter(), "first": ts, "last": ts}
            record["count"] += 1
            record["last"] = ts if ts is not None else record["last"]
            queue = self.pending.setdefault((src, dst, code), [])
            if len(queue) < 256:
                queue.append(key)
        elif isinstance(general_status, int):
            queue = self.pending.get((dst, src, code))
            if not queue:
                return
            record = self.records.get(queue.pop(0))
            if record is None:
                return
            if general_status == 0:
                record["accepted"] += 1
            else:
                record["refused"][str(status_text or CIP_GENERAL_STATUS.get(general_status)
                                      or f"0x{general_status:02x}")] += 1

    @staticmethod
    def _kind(class_id: object) -> str:
        if class_id in (0xF5, 0xF6):
            return "network"
        return "clock" if class_id == 0x8B else "other"

    @staticmethod
    def _object(class_id: object) -> str:
        if not isinstance(class_id, int):
            return "an unresolved path"
        name = CIP_CLASS_NAMES.get(class_id, "")
        if name.endswith(" (Rockwell)"):
            return f"{name[:-11]} (Rockwell class 0x{class_id:02X})"
        return f"{name} (class 0x{class_id:02X})" if name else f"class 0x{class_id:02X}"

    def anomalies(self) -> list[IndustrialAnomaly]:
        grouped: dict[tuple, list[tuple[tuple, dict]]] = {}
        for key, record in self.records.items():
            code, class_id, _inst, _attr, src, dst = key
            grouped.setdefault((code, self._kind(class_id), src, dst), []).append((key, record))
        out: list[IndustrialAnomaly] = []
        for (code, kind, src, dst), items in grouped.items():
            total = sum(int(r["count"]) for _, r in items)
            accepted = sum(int(r["accepted"]) for _, r in items)
            refused: Counter[str] = Counter()
            for _, r in items:
                refused.update(r["refused"])
            unanswered = max(0, total - accepted - sum(refused.values()))
            refused_only = bool(refused) and not accepted and not unanswered
            targets = []
            for key, _ in sorted(items, key=lambda kr: -int(kr[1]["count"])):
                _code, class_id, inst, attr, _src, _dst = key
                label = self._object(class_id) + (f" instance {inst}" if inst is not None else "") + (
                    f" attribute {attr}" if attr is not None else "")
                if label not in targets:
                    targets.append(label)
            where = ", ".join(targets[:2]) + (f" +{len(targets) - 2} more" if len(targets) > 2 else "")
            outcome = ", ".join(t for t in (
                f"{accepted} accepted" if accepted else "",
                ", ".join(f"{n} refused ({k})" for k, n in refused.most_common(2)),
                f"{unanswered} with no reply seen" if unanswered else "",
            ) if t)
            if kind == "network":
                base, title = "HIGH", "CIP network interface reconfigured"
                why = "changes the controller's address, link or port: it can drop off the network"
            elif kind == "clock":
                base, title = "MEDIUM", "CIP controller clock set"
                why = "moves the PLC's clock: event timestamps and time-based logic follow it"
            else:
                base, title = "MEDIUM", CIP_SERVICE_TITLE.get(code, "CIP attribute write")
                why = "changes object attributes"
            severity = {"HIGH": "MEDIUM", "MEDIUM": "LOW"}[base] if refused_only else base
            out.append(IndustrialAnomaly(
                severity=severity,
                title=title + (" refused" if refused_only else ""),
                description=f"{CIP_SERVICE_NAMES.get(code, f'0x{code:02x}')} to {where}: {outcome}. It {why}.",
                src=src,
                dst=dst,
                ts=float(min((r["first"] for _, r in items if r["first"] is not None), default=0.0) or 0.0),
                attack="" if refused_only else CIP_SERVICE_ATTACK.get(code, "T0836 Modify Parameter"),
                evidence=[f"{src} -> {dst} {t}" for t in targets[:8]],
            ))
        return out


def _parse_cip_message(
    payload: bytes,
) -> tuple[
    Optional[int],
    Optional[str],
    bool,
    Optional[int],
    Optional[str],
    Optional[int],
    Optional[int],
    Optional[int],
    str,
    bytes,
]:
    service = None
    service_name = None
    is_request = True
    general_status = None
    general_status_text = None
    class_id = None
    instance_id = None
    attribute_id = None
    path_str = ""

    if not payload:
        return (
            service,
            service_name,
            is_request,
            general_status,
            general_status_text,
            class_id,
            instance_id,
            attribute_id,
            path_str,
            payload,
        )

    service = payload[0]
    service_name = CIP_SERVICE_NAMES.get(service & 0x7F)
    is_request = (service & 0x80) == 0

    if is_request:
        if len(payload) >= 2:
            path_size_words = payload[1]
            path_byte_len = path_size_words * 2
            if len(payload) >= 2 + path_byte_len:
                path_bytes = payload[2 : 2 + path_byte_len]
                path_str, class_id, instance_id, attribute_id = _decode_cip_path(
                    path_bytes
                )
                payload = (
                    payload[2 + path_byte_len :]
                    if 2 + path_byte_len < len(payload)
                    else b""
                )
            else:
                payload = payload[2:] if len(payload) > 2 else b""
    else:
        if len(payload) >= 4:
            general_status = payload[2]
            general_status_text = CIP_GENERAL_STATUS.get(general_status)
            additional_size = payload[3]
            offset = 4 + (additional_size * 2)
            payload = payload[offset:] if offset < len(payload) else b""
        else:
            payload = b""

    return (
        service,
        service_name,
        is_request,
        general_status,
        general_status_text,
        class_id,
        instance_id,
        attribute_id,
        path_str,
        payload,
    )


def _bucketize(values: list[int]) -> list[SizeBucket]:
    buckets: list[SizeBucket] = []
    total = len(values)
    for low, high, label in SIZE_BUCKETS:
        entries = [val for val in values if low <= val <= high]
        count = len(entries)
        avg = sum(entries) / count if count else 0.0
        min_val = min(entries) if entries else 0
        max_val = max(entries) if entries else 0
        pct = (count / total) * 100 if total else 0.0
        buckets.append(
            SizeBucket(
                label=label, count=count, avg=avg, min=min_val, max=max_val, pct=pct
            )
        )
    return buckets


def _enip_signature(payload: bytes) -> bool:
    """A full 24-byte ENIP encapsulation header that accounts for the whole
    payload, so arbitrary binary/HTTP content isn't misread as ENIP/CIP on a
    non-standard port (see _ENIP_ENCAP_STATUSES note)."""
    if not payload or len(payload) < 24:
        return False
    cmd_guess = int.from_bytes(payload[0:2], "little")
    declared_len = int.from_bytes(payload[2:4], "little")
    enc_status = int.from_bytes(payload[8:12], "little")
    return (
        cmd_guess in ENIP_COMMANDS
        and 24 + declared_len == len(payload)
        and enc_status in _ENIP_ENCAP_STATUSES
    )


def _enip_prefilter(ports: frozenset[int], signature=_enip_signature):  # type: ignore[no-untyped-def]
    """Records the CIP/ENIP loops can count (one of ``ports`` on the server
    side, or an encapsulation header ``signature`` accepts on any port),
    decided from the lite headers; the rest count toward the capture totals
    alone. The loops read the transport through ``_extract_transport``, which
    answers from the same headers."""

    def keep(record: LitePacket) -> bool:
        l4 = record.lite_ports()
        if l4 is UNSUPPORTED:
            return True
        if l4 is None:
            return False
        sport, dport = l4[1], l4[2]
        if dport in ports or (sport in ports and dport >= 32768):
            return True
        if l4[5] < 0:
            return True  # a payload only scapy can produce
        return signature(record.original[l4[5] : l4[6]])

    return keep


@memoize_analysis
def analyze_cip(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> CIPAnalysis:
    from .port_overrides import extra_ports

    cip_ports = (
        _CIP_PORTS | extra_ports("cip", "tcp", path) | extra_ports("cip", "udp", path)
    )
    if TCP is None and UDP is None:
        return CIPAnalysis(path=path, errors=["Scapy unavailable (TCP/UDP missing)"])

    analysis = CIPAnalysis(path=path)
    start_time = None
    last_time = None
    seen_artifacts: set[str] = set()
    seen_cip_error_status: set[str] = set()
    enip_layer_anom_seen: set[str] = set()
    seen_suspicious_cip_svc: set[str] = set()
    max_anomalies = 200
    payload_sizes: list[int] = []
    packet_sizes: list[int] = []
    session_last_ts: dict[str, float] = {}
    session_intervals: dict[str, list[float]] = defaultdict(list)
    src_dst_counts: dict[str, Counter[str]] = defaultdict(Counter)
    src_requests: Counter[str] = Counter()
    src_responses: Counter[str] = Counter()
    src_commands: dict[str, Counter[str]] = defaultdict(Counter)
    src_enip_commands: dict[str, Counter[str]] = defaultdict(Counter)
    failed_pairs: Counter[str] = Counter()
    nonstandard_sessions: Counter[str] = Counter()
    src_control_commands: Counter[str] = Counter()
    src_program_commands: Counter[str] = Counter()
    src_write_commands: Counter[str] = Counter()
    src_register_commands: Counter[str] = Counter()
    src_unregister_commands: Counter[str] = Counter()
    src_recon_errors: Counter[str] = Counter()
    asset_write_targets: dict[str, set[str]] = defaultdict(set)
    asset_write_counts: Counter[str] = Counter()
    write_target_anoms_seen: set[str] = set()
    security_sessions_seen: set[str] = set()
    sensitive_write_seen: set[str] = set()
    msp_bundle_seen: set[str] = set()
    set_ledger = CipSetLedger()
    # Forensic-baseline state (ported from the --enip upgrade).
    src_enum_commands: Counter[str] = Counter()
    src_high_risk_commands: Counter[str] = Counter()
    src_tag_reads: Counter[str] = Counter()
    control_events: Counter[tuple[str, str, str]] = Counter()
    program_events: Counter[tuple[str, str, str]] = Counter()
    malformed_len_pairs: Counter[str] = Counter()
    malformed_cpf_pairs: Counter[str] = Counter()
    cip_pkts_per_pair: Counter[str] = Counter()

    def _classify_service(
        code: int, name: str, s_ip: str, d_ip: str, tag: str | None
    ) -> bool:
        """Risk-tier + tag-map classification for one CIP service invocation.
        Tag reads = NORMAL; discovery reads = enumeration bucket; config-write/
        connection/lifecycle = suspicious; write/control/program = high-risk."""
        is_write = code in WRITE_SERVICE_CODES or code in HIGH_RISK_SERVICE_CODES
        if code in HIGH_RISK_SERVICE_CODES:
            analysis.high_risk_services[name] += 1
            analysis.source_risky_commands[s_ip] += 1
            src_high_risk_commands[s_ip] += 1
        if code in SUSPICIOUS_SERVICE_CODES:
            analysis.suspicious_services[name] += 1
        if code in DISCOVERY_SERVICE_CODES:
            analysis.enumeration_services[name] += 1
            analysis.source_enum_commands[s_ip] += 1
            src_enum_commands[s_ip] += 1
        if code in CONTROL_SERVICE_CODES:
            src_control_commands[s_ip] += 1
            control_events[(s_ip, d_ip, name)] += 1
        if code in PROGRAM_SERVICE_CODES:
            src_program_commands[s_ip] += 1
            program_events[(s_ip, d_ip, name)] += 1
        if is_write:
            src_write_commands[s_ip] += 1
        if code in READ_TAG_SERVICE_CODES:
            src_tag_reads[s_ip] += 1
        if tag:
            if is_write:
                analysis.tag_writes[tag] += 1
            else:
                analysis.tag_reads[tag] += 1
            analysis.tag_endpoints.setdefault(tag, Counter())[f"{s_ip} -> {d_ip}"] += 1
        return is_write

    def _record_pccc(data: bytes, s_ip: str, d_ip: str) -> None:
        """Decode the PCCC command tunnelled in an Execute_PCCC (0x4B) request.
        PCCC request header: requestor-id-len(1) + requestor id + CMD(1) + STS(1)
        + TNS(2) + FNC(1). We locate CMD/FNC and map to a command name; state-
        changing PCCC (write/mode/program) raises a control finding."""
        parsed = _parse_pccc_command(data)
        if parsed is None:
            return
        name, is_write = parsed
        analysis.pccc_commands[name] += 1
        analysis.pccc_endpoints.setdefault(name, Counter())[f"{s_ip} -> {d_ip}"] += 1
        if is_write:
            control_events[(s_ip, d_ip, f"PCCC {name}")] += 1

    # Read from disk, only CIP candidates are handed over (the totals and the
    # time span come from the pass), as lite records parsed from their bytes.
    stats = PassStats()
    try:
        for pkt in iter_packets(
            path,
            packets=packets,
            meta=meta,
            show_status=show_status,
            lite=True,
            prefilter=_enip_prefilter(frozenset(cip_ports)),
            stats=stats,
        ):
            analysis.total_packets += 1
            pkt_len = packet_length(pkt)
            analysis.total_bytes += pkt_len
            ts = safe_float(getattr(pkt, "time", 0))
            if start_time is None:
                start_time = ts
            last_time = ts

            has_transport, src_ip, dst_ip, sport, dport, payload = (
                _extract_transport(pkt)
            )
            if not has_transport:
                continue
            if not payload:
                continue

            # OT port counts only as the SERVER side (destination, or source
            # with an ephemeral destination). CIP/ENIP 44818 is in the
            # ephemeral range, so a bare port match misclassifies unrelated
            # flows whose ephemeral source port equals 44818; real CIP on a
            # nonstandard port is still caught by the signature path below.
            matches_port = (dport in cip_ports and not foreign_service_reply(sport, cip_ports)) or (
                sport in cip_ports and dport >= 32768
            )
            # Validate the full 24-byte encapsulation header for a
            # non-standard-port match, not just the 2-byte command.
            matches_signature = _enip_signature(payload)

            if not matches_port and not matches_signature:
                continue
            # Non-standard port = NEITHER endpoint uses a CIP port. A server
            # response from :44818 to a low client ephemeral port is standard
            # CIP, not a non-standard-port flow.
            both_ports_nonstandard = (
                sport not in cip_ports and dport not in cip_ports
            )
            if matches_signature and both_ports_nonstandard:
                nonstandard_sessions[f"{src_ip}:{sport} -> {dst_ip}:{dport}"] += 1

            analysis.cip_packets += 1
            analysis.cip_bytes += pkt_len
            payload_sizes.append(len(payload))
            packet_sizes.append(pkt_len)

            analysis.src_ips[src_ip] += 1
            analysis.dst_ips[dst_ip] += 1
            analysis.sessions[f"{src_ip}:{sport} -> {dst_ip}:{dport}"] += 1
            src_dst_counts[src_ip][dst_ip] += 1
            if ts is not None:
                analysis.first_seen.setdefault(src_ip, ts)
                analysis.first_seen.setdefault(dst_ip, ts)

            if sport == CIP_SECURITY_PORT or dport == CIP_SECURITY_PORT:
                sec_key = f"cip_security_port:{src_ip}->{dst_ip}"
                if sec_key not in seen_artifacts and len(analysis.artifacts) < 200:
                    seen_artifacts.add(sec_key)
                    analysis.artifacts.append(
                        IndustrialArtifact(
                            kind="cip_security",
                            detail="CIP Security port 2221 traffic observed",
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )
                if (
                    sec_key not in security_sessions_seen
                    and len(analysis.anomalies) < max_anomalies
                ):
                    security_sessions_seen.add(sec_key)
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity="LOW",
                            title="CIP Security Session",
                            description="Traffic observed on CIP Security port 2221.",
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )

            if dport == CIP_UDP_PORT or sport == CIP_UDP_PORT:
                analysis.io_packets += 1

            session_key = f"{src_ip}:{sport} -> {dst_ip}:{dport}"
            if session_key in session_last_ts and ts is not None:
                interval = ts - session_last_ts[session_key]
                if interval >= 0:
                    session_intervals[session_key].append(interval)
            if ts is not None:
                session_last_ts[session_key] = ts

            request_like = (
                dport in cip_ports
            ) and (sport not in cip_ports)
            response_like = (
                sport in cip_ports
            ) and (dport not in cip_ports)
            if request_like:
                analysis.request_sources[src_ip] += 1

            enip = _parse_enip_details(payload)
            encap_command = enip.get("command")
            encap_name = enip.get("command_name")
            encap_status = enip.get("status")
            cip_payload = enip.get("cip_payload")
            is_connected = bool(enip.get("is_connected", False))
            encap_data = enip.get("encap_data")
            session_handle = enip.get("session_handle")
            is_cip_carrier = bool(enip.get("is_cip_carrier", False))
            cpf_item_types = enip.get("cpf_item_types")
            cpf_malformed = bool(enip.get("cpf_malformed", False))
            length_mismatch = bool(enip.get("length_mismatch", False))

            if encap_command is not None:
                cmd_label = str(encap_name or f"Encap 0x{int(encap_command):04x}")
                actor_ip = (
                    src_ip if request_like else dst_ip if response_like else src_ip
                )
                analysis.enip_commands[cmd_label] += 1
                src_enip_commands[actor_ip][cmd_label] += 1
                src_commands[actor_ip][cmd_label] += 1
                if cmd_label in ENIP_ENUMERATION_COMMANDS:
                    analysis.source_enip_enum_commands[actor_ip] += 1
                    analysis.source_enum_commands[actor_ip] += 1
                if cmd_label == "RegisterSession":
                    src_register_commands[actor_ip] += 1
                elif cmd_label == "UnregisterSession":
                    src_unregister_commands[actor_ip] += 1

                if session_handle and len(analysis.artifacts) < 200:
                    session_key = (
                        f"enip_session:{actor_ip}:{session_handle}:{cmd_label}"
                    )
                    if session_key not in seen_artifacts:
                        seen_artifacts.add(session_key)
                        analysis.artifacts.append(
                            IndustrialArtifact(
                                kind="enip_session",
                                detail=f"{cmd_label} session=0x{int(session_handle):08x}",
                                src=src_ip,
                                dst=dst_ip,
                                ts=ts or 0.0,
                            )
                        )

            if encap_status is not None:
                status_text = str(
                    enip.get("status_text") or f"0x{int(encap_status):08x}"
                )
                analysis.status_codes[f"ENIP:{status_text}"] += 1
                _es_key = f"ENIP Error Status|{src_ip}|{dst_ip}|{status_text}"
                if (
                    int(encap_status) != 0
                    and _es_key not in enip_layer_anom_seen
                    and len(analysis.anomalies) < max_anomalies
                ):
                    enip_layer_anom_seen.add(_es_key)
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity="LOW",
                            title="ENIP Error Status",
                            description=f"Encapsulation status {status_text}.",
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )

            # length_mismatch = (declared > observed) is the TCP-segmentation
            # direction, not malformation (tshark full-reassembly sees 0). Count
            # per pair and only flag a sustained corruption flood post-loop.
            pair_key = f"{src_ip} -> {dst_ip}"
            cip_pkts_per_pair[pair_key] += 1
            if length_mismatch:
                malformed_len_pairs[pair_key] += 1
            if is_cip_carrier and cpf_malformed:
                malformed_cpf_pairs[pair_key] += 1

            if (
                is_cip_carrier
                and isinstance(cpf_item_types, list)
                and cpf_item_types
                and len(analysis.artifacts) < 200
            ):
                item_names = [
                    CPF_ITEM_TYPES.get(int(code), f"0x{int(code):04x}")
                    for code in cpf_item_types[:4]
                ]
                cpf_key = f"cpf_items:{','.join(str(int(code)) for code in cpf_item_types[:6])}"
                if cpf_key not in seen_artifacts:
                    seen_artifacts.add(cpf_key)
                    analysis.artifacts.append(
                        IndustrialArtifact(
                            kind="enip_cpf",
                            detail=", ".join(item_names),
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )

            if is_cip_carrier:
                if is_connected:
                    analysis.connected_packets += 1
                else:
                    analysis.unconnected_packets += 1

            parse_payload = b""
            if is_cip_carrier and isinstance(cip_payload, (bytes, bytearray)):
                parse_payload = bytes(cip_payload)
            elif encap_command is None and isinstance(
                cip_payload, (bytes, bytearray)
            ):
                # Non-encapsulated/raw fallback for captures on unusual ports.
                parse_payload = bytes(cip_payload)

            # Connected (Class 1) CIP messages carry a 2-byte CIP sequence
            # count on the 0x00B1 connected-data item *before* the CIP
            # service byte. Without stripping it the service code is read
            # from the sequence count, so every connected message (the
            # dominant form in Logix/EtherNet/IP) was misidentified — e.g. a
            # Start (0x06) request read as a bogus response. Strip it here.
            if is_connected and len(parse_payload) >= 2:
                parse_payload = parse_payload[2:]

            (
                service,
                service_name,
                cip_is_request,
                general_status,
                general_status_text,
                class_id,
                instance_id,
                attribute_id,
                path_str,
                cip_payload,
            ) = _parse_cip_message(parse_payload)
            set_ledger.observe(service, bool(cip_is_request) if service is not None else False, class_id,
                               instance_id, attribute_id, general_status, general_status_text, src_ip, dst_ip, ts)

            if service is not None and not service_name:
                service_name = f"Service 0x{service & 0x7F:02x}"

            service_code = (service & 0x7F) if service is not None else None
            tag_name = _extract_symbol(path_str)
            is_request = (
                bool(cip_is_request)
                if service is not None
                else (request_like or not response_like)
            )
            data_type_code, element_count, tag_offset = _parse_tag_payload(
                service_code, is_request, cip_payload
            )
            data_type_name = _decode_cip_data_type(data_type_code)

            if is_request:
                analysis.requests += 1
                analysis.client_ips[src_ip] += 1
                analysis.server_ips[dst_ip] += 1
                src_requests[src_ip] += 1
            else:
                analysis.responses += 1
                analysis.client_ips[dst_ip] += 1
                analysis.server_ips[src_ip] += 1
                src_responses[src_ip] += 1

            if service_name:
                analysis.cip_services[service_name] += 1
                actor_ip = src_ip if is_request else dst_ip
                src_commands[actor_ip][service_name] += 1
                # Attribute to the request (client -> server) direction only,
                # so a service isn't listed as both "A -> B" and "B -> A".
                if is_request:
                    endpoints = analysis.service_endpoints.setdefault(
                        service_name, Counter()
                    )
                    endpoints[f"{src_ip} -> {dst_ip}"] += 1

                if is_request and service_code is not None:
                    is_write_service = _classify_service(
                        service_code, service_name, src_ip, dst_ip, tag_name
                    )

                    # Decode PCCC (legacy AB) carried in Execute_PCCC (0x4B).
                    if service_code == PCCC_EXECUTE_SERVICE_CODE:
                        _record_pccc(cip_payload, src_ip, dst_ip)

                    if service_code == 0x0A:
                        sub_codes = _parse_multiple_service_packet(cip_payload)
                        if sub_codes:
                            sub_names = [
                                CIP_SERVICE_NAMES.get(code, f"Service 0x{code:02x}")
                                for code in sub_codes
                            ]
                            msp_detail = ", ".join(sub_names[:6])
                            if len(sub_names) > 6:
                                msp_detail = f"{msp_detail} (+{len(sub_names) - 6})"
                            msp_key = f"msp:{src_ip}:{dst_ip}:{msp_detail}"
                            if (
                                msp_key not in seen_artifacts
                                and len(analysis.artifacts) < 200
                            ):
                                seen_artifacts.add(msp_key)
                                analysis.artifacts.append(
                                    IndustrialArtifact(
                                        kind="cip_multi_service",
                                        detail=msp_detail,
                                        src=src_ip,
                                        dst=dst_ip,
                                        ts=ts or 0.0,
                                    )
                                )
                            # Expand sub-requests to recover each one's tag
                            # (the Tag Access Map lives here — Logix tag reads
                            # are MSP sub-requests).
                            sub_details = parse_multiple_service_subrequests(
                                cip_payload, limit=max(16, len(sub_codes))
                            )
                            for si, sub_code in enumerate(sub_codes):
                                sub_name = sub_names[si]
                                msp_service_name = f"MSP/{sub_name}"
                                analysis.cip_services[msp_service_name] += 1
                                msp_eps = analysis.service_endpoints.setdefault(
                                    msp_service_name, Counter()
                                )
                                msp_eps[f"{src_ip} -> {dst_ip}"] += 1
                                sub_tag = (
                                    sub_details[si][1]
                                    if si < len(sub_details)
                                    and sub_details[si][0] == sub_code
                                    else None
                                )
                                _classify_service(
                                    sub_code, msp_service_name, src_ip, dst_ip, sub_tag
                                )

                            high_risk_subs = sorted(
                                {
                                    CIP_SERVICE_NAMES.get(code, f"0x{code:02x}")
                                    for code in sub_codes
                                    if code in HIGH_RISK_SERVICE_CODES
                                }
                            )
                            # Aggregate per (src, dst, high-risk service set):
                            # a Logix MSP carries the same bundle thousands of
                            # times, which floods the 200-cap and buries other
                            # findings. One finding per distinct bundle/pair.
                            msp_bundle_key = (
                                f"{src_ip}->{dst_ip}:{','.join(high_risk_subs)}"
                            )
                            if (
                                high_risk_subs
                                and msp_bundle_key not in msp_bundle_seen
                                and len(analysis.anomalies) < max_anomalies
                            ):
                                msp_bundle_seen.add(msp_bundle_key)
                                analysis.anomalies.append(
                                    IndustrialAnomaly(
                                        severity="HIGH",
                                        title="CIP Multi-Service High-Risk Bundle",
                                        description=(
                                            "Multiple_Service_Packet includes "
                                            f"high-risk operation(s): {', '.join(high_risk_subs)}"
                                        ),
                                        src=src_ip,
                                        dst=dst_ip,
                                        ts=ts or 0.0,
                                    )
                                )

                    if is_write_service:
                        asset_key = dst_ip
                        asset_write_counts[asset_key] += 1
                        target_parts = []
                        if tag_name:
                            target_parts.append(f"tag:{tag_name}")
                        elif class_id is not None:
                            target_parts.append(f"class:{class_id}")
                            if instance_id is not None:
                                target_parts.append(f"instance:{instance_id}")
                            if attribute_id is not None:
                                target_parts.append(f"attribute:{attribute_id}")
                        if path_str and not target_parts:
                            target_parts.append(path_str)
                        if target_parts:
                            target_key = "|".join(target_parts)
                            if target_key not in asset_write_targets[asset_key]:
                                asset_write_targets[asset_key].add(target_key)
                                if (
                                    asset_write_counts[asset_key]
                                    >= WRITE_BASELINE_MIN
                                ):
                                    anomaly_key = f"{asset_key}:{target_key}"
                                    if (
                                        anomaly_key not in write_target_anoms_seen
                                        and len(analysis.anomalies) < max_anomalies
                                    ):
                                        write_target_anoms_seen.add(anomaly_key)
                                        analysis.anomalies.append(
                                            IndustrialAnomaly(
                                                severity="MEDIUM",
                                                title="CIP Unexpected Write Target",
                                                description=f"New write target for asset {asset_key}: {target_key}",
                                                src=src_ip,
                                                dst=dst_ip,
                                                ts=ts or 0.0,
                                            )
                                        )

                    sensitive_token = _match_sensitive_tag(
                        tag_name if is_write_service else None
                    )
                    if sensitive_token:
                        sensitive_key = f"{src_ip}:{dst_ip}:{tag_name}:{service_name}:{sensitive_token}"
                        if (
                            sensitive_key not in sensitive_write_seen
                            and len(analysis.anomalies) < max_anomalies
                        ):
                            sensitive_write_seen.add(sensitive_key)
                            severity = (
                                "HIGH"
                                if sensitive_token
                                in {"safety", "sif", "estop", "trip", "interlock"}
                                else "MEDIUM"
                            )
                            analysis.anomalies.append(
                                IndustrialAnomaly(
                                    severity=severity,
                                    title="CIP Sensitive Tag Write",
                                    description=f"Write-like operation to sensitive tag '{tag_name}' (keyword: {sensitive_token}).",
                                    src=src_ip,
                                    dst=dst_ip,
                                    ts=ts or 0.0,
                                )
                            )
                        artifact_key = f"sensitive_tag_write:{tag_name}:{sensitive_token}:{service_name}"
                        if (
                            artifact_key not in seen_artifacts
                            and len(analysis.artifacts) < 200
                        ):
                            seen_artifacts.add(artifact_key)
                            analysis.artifacts.append(
                                IndustrialArtifact(
                                    kind="tag_sensitive_write",
                                    detail=f"tag={tag_name} service={service_name} keyword={sensitive_token}",
                                    src=src_ip,
                                    dst=dst_ip,
                                    ts=ts or 0.0,
                                )
                            )

            if class_id is not None:
                analysis.class_ids[class_id] += 1
                class_name = CIP_CLASS_NAMES.get(class_id)
                detail = f"Class {class_id}"
                if class_name:
                    detail = f"{detail} ({class_name})"
                if instance_id is not None:
                    detail = f"{detail} Instance {instance_id}"
                if attribute_id is not None:
                    attr_name = CIP_ATTRIBUTE_NAMES.get(class_id, {}).get(
                        attribute_id
                    )
                    if attr_name:
                        detail = f"{detail} Attribute {attribute_id} ({attr_name})"
                    else:
                        detail = f"{detail} Attribute {attribute_id}"
                key = f"cip_object:{detail}"
                if key not in seen_artifacts and len(analysis.artifacts) < 200:
                    seen_artifacts.add(key)
                    analysis.artifacts.append(
                        IndustrialArtifact(
                            kind="cip_object",
                            detail=detail,
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )
                if class_id in CIP_SAFETY_CLASS_IDS:
                    safety_key = f"cip_safety:{class_id}"
                    if (
                        safety_key not in seen_artifacts
                        and len(analysis.artifacts) < 200
                    ):
                        seen_artifacts.add(safety_key)
                        analysis.artifacts.append(
                            IndustrialArtifact(
                                kind="cip_safety",
                                detail=f"CIP Safety object class {class_id}",
                                src=src_ip,
                                dst=dst_ip,
                                ts=ts or 0.0,
                            )
                        )
                    if (
                        is_request
                        and service_code
                        in WRITE_SERVICE_CODES
                        | CONTROL_SERVICE_CODES
                        | HIGH_RISK_SERVICE_CODES
                    ):
                        if len(analysis.anomalies) < max_anomalies:
                            analysis.anomalies.append(
                                IndustrialAnomaly(
                                    severity="HIGH",
                                    title="CIP Safety Object Control/Write",
                                    description=f"Write/control service {service_name or service_code} targeted safety class {class_id}.",
                                    src=src_ip,
                                    dst=dst_ip,
                                    ts=ts or 0.0,
                                )
                            )
                if class_id in CIP_SECURITY_CLASS_IDS:
                    security_key = f"cip_security:{class_id}"
                    if (
                        security_key not in seen_artifacts
                        and len(analysis.artifacts) < 200
                    ):
                        seen_artifacts.add(security_key)
                        analysis.artifacts.append(
                            IndustrialArtifact(
                                kind="cip_security",
                                detail=f"CIP Security object class {class_id}",
                                src=src_ip,
                                dst=dst_ip,
                                ts=ts or 0.0,
                            )
                        )
                    if (
                        is_request
                        and service_code
                        in WRITE_SERVICE_CODES
                        | CONTROL_SERVICE_CODES
                        | HIGH_RISK_SERVICE_CODES
                    ):
                        if len(analysis.anomalies) < max_anomalies:
                            analysis.anomalies.append(
                                IndustrialAnomaly(
                                    severity="HIGH",
                                    title="CIP Security Object Modification",
                                    description=f"Write/control service {service_name or service_code} targeted CIP Security class {class_id}.",
                                    src=src_ip,
                                    dst=dst_ip,
                                    ts=ts or 0.0,
                                )
                            )
                if class_id in CIP_FILE_CLASS_IDS and is_request:
                    if (
                        service_code
                        in WRITE_SERVICE_CODES
                        | CONTROL_SERVICE_CODES
                        | HIGH_RISK_SERVICE_CODES
                        and len(analysis.anomalies) < max_anomalies
                    ):
                        analysis.anomalies.append(
                            IndustrialAnomaly(
                                severity="HIGH",
                                title="CIP File/Program Download",
                                description=(
                                    f"Write/control service {service_name or service_code} "
                                    "targeted the CIP File Object (class 0x37) — "
                                    "program/firmware download (ATT&CK T0843/T0857)."
                                ),
                                src=src_ip,
                                dst=dst_ip,
                                ts=ts or 0.0,
                            )
                        )
            if instance_id is not None:
                analysis.instance_ids[instance_id] += 1
            if attribute_id is not None:
                analysis.attribute_ids[attribute_id] += 1

            if general_status is not None:
                status_text = general_status_text or f"0x{general_status:02x}"
                analysis.status_codes[f"CIP:{status_text}"] += 1
                if general_status == 0x00:
                    analysis.cip_success += 1
                else:
                    analysis.cip_errors += 1
                    analysis.error_status_counts[status_text] += 1

                if general_status != 0x00:
                    if service_name:
                        analysis.service_error_counts[service_name] += 1
                    if not is_request:
                        analysis.server_error_responses[src_ip] += 1
                        failed_pairs[f"{dst_ip} -> {src_ip}"] += 1
                        if general_status in CIP_RECON_STATUS_CODES:
                            src_recon_errors[dst_ip] += 1
                            analysis.source_recon_commands[dst_ip] += 1

            if tag_name:
                key = f"tag:{tag_name}"
                if key not in seen_artifacts and len(analysis.artifacts) < 200:
                    seen_artifacts.add(key)
                    analysis.artifacts.append(
                        IndustrialArtifact(
                            kind="tag",
                            detail=tag_name,
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )
                if (
                    service_code in {0x4B, 0x4C, 0x4D, 0x4E, 0x4F}
                    and len(analysis.artifacts) < 200
                ):
                    op_parts = [f"tag={tag_name}"]
                    if data_type_name:
                        op_parts.append(f"type={data_type_name}")
                    if element_count is not None:
                        op_parts.append(f"elements={element_count}")
                    if tag_offset is not None:
                        op_parts.append(f"offset={tag_offset}")
                    if is_request:
                        # 0x4C=Read_Tag (read!), 0x4D=Write_Tag,
                        # 0x4E=Read_Modify_Write, 0x53=Write_Tag_Fragmented.
                        # Previous {0x4C,0x4E,0x4F} inverted read/write.
                        op_kind = (
                            "tag_write"
                            if service_code in {0x4D, 0x4E, 0x53}
                            else "tag_read"
                        )
                    else:
                        op_kind = "tag_response"
                    detail = " ".join(op_parts)
                    op_key = f"{op_kind}:{detail}"
                    if op_key not in seen_artifacts:
                        seen_artifacts.add(op_key)
                        analysis.artifacts.append(
                            IndustrialArtifact(
                                kind=op_kind,
                                detail=detail,
                                src=src_ip,
                                dst=dst_ip,
                                ts=ts or 0.0,
                            )
                        )

            if encap_command in {0x0004, 0x0063}:
                identity_payload = (
                    encap_data
                    if isinstance(encap_data, (bytes, bytearray))
                    else cip_payload
                )
                ascii_text = (
                    _format_ascii(bytes(identity_payload), limit=180)
                    if identity_payload
                    else ""
                )
                if ascii_text:
                    key = f"identity:{ascii_text}"
                    if key not in seen_artifacts and len(analysis.artifacts) < 200:
                        seen_artifacts.add(key)
                        analysis.artifacts.append(
                            IndustrialArtifact(
                                kind="identity",
                                detail=ascii_text,
                                src=src_ip,
                                dst=dst_ip,
                                ts=ts or 0.0,
                            )
                        )

            equipment_payload = cip_payload or payload
            for kind, detail in equipment_artifacts(equipment_payload):
                key = f"{kind}:{detail}"
                if key not in seen_artifacts and len(analysis.artifacts) < 200:
                    seen_artifacts.add(key)
                    analysis.artifacts.append(
                        IndustrialArtifact(
                            kind=kind,
                            detail=detail,
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )

            if (
                service is not None
                and is_request
                and (service & 0x7F) in SUSPICIOUS_SERVICE_CODES
                and (service & 0x7F) not in SET_ATTRIBUTE_SERVICE_CODES
            ):
                svc = service & 0x7F
                # HIGH = device-state / program control: ProgramDownload(0x74),
                # ProgramCommand(0x75), Reset(0x05), Start(0x06), Stop(0x07).
                # Halting/restarting/mode-changing a PLC is a denial-of-control
                # attack — consistent with S7 PLCStop and DNP3 restart = HIGH.
                # Plain tag/attribute writes stay MEDIUM (routine on a live cell).
                severity = "HIGH" if svc in {0x74, 0x75, 0x05, 0x06, 0x07} else "MEDIUM"
                title = CIP_SERVICE_TITLE.get(svc, "Suspicious CIP Service")
                svc_label = service_name or f"Service 0x{service:02x}"
                description = f"{svc_label} observed"
                evidence = [f"service=0x{svc:02x} ({svc_label})"]
                if tag_name:
                    description = f"{description} tag={tag_name}"
                    evidence.append(f"tag={tag_name}")
                elif path_str:
                    description = f"{description} path={path_str[:80]}"
                    evidence.append(f"path={path_str[:80]}")
                evidence.append(f"{src_ip} -> {dst_ip}")
                # Aggregate per (service, src, dst): a control/write service
                # used repeatedly is one finding, not one per packet (~197
                # "Suspicious CIP Service" on a normal capture hit the cap).
                svc_key = f"{svc:#x}|{src_ip}|{dst_ip}"
                if (
                    svc_key not in seen_suspicious_cip_svc
                    and len(analysis.anomalies) < max_anomalies
                ):
                    seen_suspicious_cip_svc.add(svc_key)
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity=severity,
                            title=title,
                            description=description,
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                            attack=CIP_SERVICE_ATTACK.get(svc, ""),
                            evidence=evidence,
                        )
                    )

            if general_status is not None and general_status != 0x00:
                # Emit the LOW anomaly once per distinct status; one per error
                # packet flooded the list (~170 LOW on a normal capture). Full
                # counts remain in analysis.status_codes.
                status_label = general_status_text or f"0x{general_status:02x}"
                if (
                    status_label not in seen_cip_error_status
                    and len(analysis.anomalies) < max_anomalies
                ):
                    seen_cip_error_status.add(status_label)
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity="LOW",
                            title="CIP Error Response",
                            description=(
                                f"General status {status_label} "
                                "(see CIP status code distribution for full counts)."
                            ),
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts or 0.0,
                        )
                    )

    except Exception as exc:
        analysis.errors.append(f"{type(exc).__name__}: {exc}")
    for anomaly in set_ledger.anomalies():
        if len(analysis.anomalies) < max_anomalies:
            analysis.anomalies.append(anomaly)
    if stats.active:
        analysis.total_packets = stats.packets
        analysis.total_bytes = stats.bytes
        if stats.packets:
            start_time = safe_float(getattr(stats.first, "time", 0))
            last_time = safe_float(getattr(stats.last, "time", 0))

    if start_time is not None and last_time is not None:
        analysis.duration = last_time - start_time
        analysis.start_ts, analysis.end_ts = start_time, last_time

    analysis.packet_size_buckets = _bucketize(packet_sizes)
    analysis.payload_size_buckets = _bucketize(payload_sizes)

    if nonstandard_sessions:
        for session, count in nonstandard_sessions.most_common(6):
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="MEDIUM",
                        title="CIP on Non-Standard Port",
                        description=f"{session} ({count} packets)",
                        src="*",
                        dst="*",
                        ts=0.0,
                    )
                )

    total_conn = analysis.connected_packets + analysis.unconnected_packets
    if total_conn and analysis.requests >= 50:
        unconnected_ratio = analysis.unconnected_packets / total_conn
        if unconnected_ratio >= 0.8 and len(analysis.anomalies) < max_anomalies:
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="MEDIUM",
                    title="High Unconnected CIP Ratio",
                    description=f"Unconnected explicit messaging dominates ({unconnected_ratio:.0%} of CIP traffic).",
                    src="*",
                    dst="*",
                    ts=0.0,
                )
            )

    for src, dsts in src_dst_counts.items():
        unique_dsts = len(dsts)
        req_count = src_requests.get(src, 0)
        resp_count = src_responses.get(src, 0)
        if unique_dsts >= 20 and req_count > resp_count * 2:
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="MEDIUM",
                        title="CIP Scanning/Probing",
                        description=f"Source contacted {unique_dsts} CIP endpoints with low response rate.",
                        src=src,
                        dst="*",
                        ts=0.0,
                    )
                )

        if req_count >= 50 and any(
            cmd in {"RegisterSession", "ListIdentity", "ListServices", "ListInterfaces"}
            for cmd in src_enip_commands.get(src, {})
        ):
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="MEDIUM",
                        title="CIP Enumeration Burst",
                        description=f"High volume of session/identity requests ({req_count}) from source.",
                        src=src,
                        dst="*",
                        ts=0.0,
                    )
                )

    for src, enum_count in analysis.source_enip_enum_commands.items():
        unique_dsts = len(src_dst_counts.get(src, {}))
        if (
            enum_count >= 20
            and unique_dsts >= 4
            and len(analysis.anomalies) < max_anomalies
        ):
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="MEDIUM",
                    title="ENIP Discovery Sweep",
                    description=f"{enum_count} ENIP discovery/session enumeration commands across {unique_dsts} endpoints.",
                    src=src,
                    dst="*",
                    ts=0.0,
                )
            )

    for src, risky_count in analysis.source_risky_commands.items():
        req_count = src_requests.get(src, 0)
        risky_ratio = (risky_count / req_count) if req_count else 0.0
        if risky_count >= 20 and risky_ratio >= 0.25:
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="HIGH",
                        title="CIP Control Command Burst",
                        description=f"{risky_count} high-risk write/control commands from source ({risky_ratio:.0%} of requests).",
                        src=src,
                        dst="*",
                        ts=0.0,
                    )
                )

    # Scanner shape = discovery across many targets with (near-)zero operational
    # tag I/O. An HMI also issues identity/attribute reads but is dominated by
    # real tag reads — gate on the ABSENCE of tag I/O, not enumeration volume.
    for src, enum_count in src_enum_commands.items():
        unique_dsts = len(src_dst_counts.get(src, {}))
        tag_reads = src_tag_reads.get(src, 0)
        if (
            enum_count >= 30
            and unique_dsts >= 8
            and tag_reads < 10
            and len(analysis.anomalies) < max_anomalies
        ):
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="MEDIUM",
                    title="CIP Enumeration Campaign",
                    description=(
                        f"Discovery-only CIP from {src} — {enum_count} identity/"
                        f"attribute reads across {unique_dsts} endpoints with no "
                        "operational tag I/O. Scanner shape, active OT discovery (T0846)."
                    ),
                    src=src,
                    dst="*",
                    ts=0.0,
                )
            )

    # Control (Reset/Start/Stop) and program transfer are catastrophic even once.
    for (s_ip, d_ip, name), count in control_events.items():
        if len(analysis.anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        analysis.anomalies.append(
            IndustrialAnomaly(
                severity="HIGH",
                title="CIP Control Command",
                description=(
                    f"{name} issued to {d_ip}{suffix} — changes controller run "
                    "state / logic (T0816/T0858/T0831). Confirm an authorized "
                    "engineering source within a change window."
                ),
                src=s_ip,
                dst=d_ip,
                ts=0.0,
            )
        )
    for (s_ip, d_ip, name), count in program_events.items():
        if len(analysis.anomalies) >= max_anomalies:
            break
        suffix = f" (x{count})" if count > 1 else ""
        analysis.anomalies.append(
            IndustrialAnomaly(
                severity="HIGH",
                title="CIP Program Transfer",
                description=(
                    f"{name} to/from {d_ip}{suffix} — control-logic upload/download "
                    "(T0843/T0845), the Stuxnet-class injection vector."
                ),
                src=s_ip,
                dst=d_ip,
                ts=0.0,
            )
        )

    # Malformed-frame flood (segmentation-safe): only above a sustained ratio.
    for pair, mcount in list(malformed_len_pairs.items()) + list(malformed_cpf_pairs.items()):
        total = cip_pkts_per_pair.get(pair, 0)
        ratio = (mcount / total) if total else 0.0
        if mcount >= 50 and ratio >= 0.5 and len(analysis.anomalies) < max_anomalies:
            s_ip, _, d_ip = pair.partition(" -> ")
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="MEDIUM",
                    title="Malformed ENIP Frames",
                    description=(
                        f"{mcount} malformed frames ({ratio:.0%} of the flow) — "
                        "sustained corruption/fuzzing, not TCP segmentation."
                    ),
                    src=s_ip,
                    dst=d_ip or "*",
                    ts=0.0,
                )
            )
            break

    for src, register_count in src_register_commands.items():
        unregister_count = src_unregister_commands.get(src, 0)
        if register_count >= 20 and unregister_count <= max(1, register_count // 10):
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="MEDIUM",
                        title="CIP Session Churn",
                        description=f"{register_count} RegisterSession vs {unregister_count} UnregisterSession commands.",
                        src=src,
                        dst="*",
                        ts=0.0,
                    )
                )

    for src, recon_count in src_recon_errors.items():
        unique_dsts = len(src_dst_counts.get(src, {}))
        if (
            recon_count >= 10
            and unique_dsts >= 3
            and len(analysis.anomalies) < max_anomalies
        ):
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="MEDIUM",
                    title="CIP Reconnaissance Error Pattern",
                    description=f"{recon_count} path/service/attribute errors returned from {unique_dsts} endpoints.",
                    src=src,
                    dst="*",
                    ts=0.0,
                )
            )

    for server, error_count in analysis.server_error_responses.items():
        resp_count = src_responses.get(server, 0)
        error_ratio = (error_count / resp_count) if resp_count else 0.0
        if error_count >= 20 and error_ratio >= 0.4:
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="MEDIUM",
                        title="CIP Server Error Flood",
                        description=f"Server produced {error_count} failed responses ({error_ratio:.0%} failure rate).",
                        src=server,
                        dst="*",
                        ts=0.0,
                    )
                )

    for pair, error_count in failed_pairs.items():
        if error_count >= 10:
            client, server = pair.split(" -> ", 1)
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="HIGH",
                        title="Repeated Failed CIP Operations",
                        description=f"{error_count} failed responses for client/server pair (possible brute-force or unsupported command abuse).",
                        src=client,
                        dst=server,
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
        cv = (variance**0.5) / avg
        if cv <= 0.2 and 1.0 <= avg <= 300.0:
            src_part, dst_part = session_key.split(" -> ", 1)
            src_ip = src_part.split(":", 1)[0]
            dst_ip = dst_part.split(":", 1)[0]
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="LOW",
                        title="Possible CIP Beaconing",
                        description=f"Regular interval traffic (~{avg:.2f}s) observed for session.",
                        src=src_ip,
                        dst=dst_ip,
                        ts=0.0,
                    )
                )

    for ip_value, count in analysis.dst_ips.items():
        if _is_public_ip(ip_value) and analysis.cip_bytes > 1_000_000 and count > 10:
            if len(analysis.anomalies) < max_anomalies:
                analysis.anomalies.append(
                    IndustrialAnomaly(
                        severity="LOW",
                        title="Possible CIP Exfiltration",
                        description="CIP traffic observed toward public IP with high byte volume.",
                        src="*",
                        dst=ip_value,
                        ts=0.0,
                    )
                )

    for service_name, endpoints in analysis.service_endpoints.items():
        if service_name not in analysis.high_risk_services:
            continue
        for endpoint, count in endpoints.items():
            if count < 10:
                continue
            try:
                _src, dst = endpoint.split(" -> ", 1)
            except ValueError:
                continue
            if _is_public_ip(dst):
                if len(analysis.anomalies) < max_anomalies:
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity="HIGH",
                            title="High-Risk CIP Command to Public Endpoint",
                            description=f"{service_name} invoked {count} times toward public destination.",
                            src="*",
                            dst=dst,
                            ts=0.0,
                        )
                    )

    for src, control_count in src_control_commands.items():
        req_count = src_requests.get(src, 0)
        ratio = (control_count / req_count) if req_count else 0.0
        if (
            control_count >= 5
            and ratio >= 0.1
            and len(analysis.anomalies) < max_anomalies
        ):
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="HIGH",
                    title="CIP Control Commands",
                    description=f"{control_count} control commands observed ({ratio:.0%} of requests).",
                    src=src,
                    dst="*",
                    ts=0.0,
                )
            )

    for src, program_count in src_program_commands.items():
        if program_count and len(analysis.anomalies) < max_anomalies:
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="HIGH",
                    title="CIP Program Transfer",
                    description=f"{program_count} program upload/download commands observed.",
                    src=src,
                    dst="*",
                    ts=0.0,
                )
            )

    for src, write_count in src_write_commands.items():
        req_count = src_requests.get(src, 0)
        ratio = (write_count / req_count) if req_count else 0.0
        if (
            write_count >= 20
            and ratio >= 0.3
            and len(analysis.anomalies) < max_anomalies
        ):
            analysis.anomalies.append(
                IndustrialAnomaly(
                    severity="HIGH",
                    title="CIP Write Burst",
                    description=f"{write_count} write/configuration commands ({ratio:.0%} of requests).",
                    src=src,
                    dst="*",
                    ts=0.0,
                )
            )

    return analysis
