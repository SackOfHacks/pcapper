"""What CIP's numbers mean: object classes, services, status codes, data types,
device types and vendors, and what a service does to the object it is asked of.

Names follow Wireshark's dissector (``tshark -G values``, ``cip.*`` and
``enip.*``); those of Symbol, Template and Wall Clock Time follow pycomm3.
Classes 0x64 to 0xC7 are the vendor's own. What Rockwell's do is taken from
captures named for what the engineering software did in them (a download, an
upload, a firmware change, a change of mode, a lock), so the names apply to
Rockwell's devices only (``rockwell``).
"""

from __future__ import annotations

import re
import struct
from typing import Optional

from .utils import display_safe, plural, some

# Classes that the analysis asks for by name.
IDENTITY, CONNECTION_MANAGER, FILE, MODBUS, TIME_SYNC, PCCC, TCP_IP, ETHERNET_LINK = 0x01, 0x06, 0x37, 0x44, 0x43, 0x67, 0xF5, 0xF6
PROJECT, PROGRAM, MODULE, DATA, SYMBOL, TEMPLATE, ROUTINE, TASK, LOCK, CLOCK, MODE, FIRMWARE = (
    0x64, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x70, 0x74, 0x8B, 0x8E, 0xA1)
MULTIPLE = 0x0A  # the Multiple_Service_Packet

CLASSES = {
    0x01: "Identity", 0x02: "Message Router", 0x03: "DeviceNet", 0x04: "Assembly", 0x05: "Connection", 0x06: "Connection Manager",
    0x07: "Register", 0x08: "Discrete Input Point", 0x09: "Discrete Output Point", 0x0A: "Analog Input Point",
    0x0B: "Analog Output Point", 0x0E: "Presence Sensing", 0x0F: "Parameter", 0x10: "Parameter Group", 0x12: "Group",
    0x1D: "Discrete Input Group", 0x1E: "Discrete Output Group", 0x1F: "Discrete Group", 0x20: "Analog Input Group",
    0x21: "Analog Output Group", 0x22: "Analog Group", 0x23: "Position Sensor", 0x24: "Position Controller Supervisor",
    0x25: "Position Controller", 0x26: "Block Sequencer", 0x27: "Command Block", 0x28: "Motor Data", 0x29: "Control Supervisor",
    0x2A: "AC/DC Drive", 0x2B: "Acknowledge Handler", 0x2C: "Overload", 0x2D: "Softstart", 0x2E: "Selection",
    0x30: "S-Device Supervisor", 0x31: "S-Analog Sensor", 0x32: "S-Analog Actuator", 0x33: "S-Single Stage Controller",
    0x34: "S-Gas Calibration", 0x35: "Trip Point", 0x37: "File", 0x38: "S-Partial Pressure", 0x39: "Safety Supervisor",
    0x3A: "Safety Validator", 0x3B: "Safety Discrete Output Point", 0x3C: "Safety Discrete Output Group",
    0x3D: "Safety Discrete Input Point", 0x3E: "Safety Discrete Input Group", 0x3F: "Safety Dual Channel Output",
    0x40: "S-Sensor Calibration", 0x41: "Event Log", 0x42: "Motion Device Axis", 0x43: "Time Sync", 0x44: "Modbus",
    0x45: "Originator Connection List", 0x46: "Modbus Serial Link", 0x47: "Device Level Ring", 0x48: "QoS",
    0x49: "Safety Analog Input Point", 0x4A: "Safety Analog Input Group", 0x4B: "Safety Dual Channel Analog Input",
    0x4C: "SERCOS III Link", 0x4D: "Target Connection List", 0x4E: "Base Energy", 0x4F: "Electrical Energy",
    0x50: "Non-Electrical Energy", 0x51: "Base Switch", 0x52: "SNMP", 0x53: "Power Management", 0x54: "RSTP Bridge",
    0x55: "RSTP Port", 0x56: "PRP/HSR Protocol", 0x57: "PRP/HSR Nodes Table", 0x58: "Safety Feedback",
    0x59: "Safety Dual Channel Feedback", 0x5A: "Safety Stop Functions", 0x5B: "Safety Limit Functions", 0x5C: "Power Curtailment",
    0x5D: "CIP Security", 0x5E: "EtherNet/IP Security", 0x5F: "Certificate Management", 0x60: "Authority",
    0x61: "Password Authenticator", 0x62: "Certificate Authenticator", 0x63: "Ingress Egress", 0x67: "PCCC",
    0xF0: "ControlNet", 0xF1: "ControlNet Keeper", 0xF2: "ControlNet Scheduling", 0xF3: "Connection Configuration", 0xF4: "Port",
    0xF5: "TCP/IP Interface", 0xF6: "Ethernet Link", 0xF7: "CompoNet", 0xF8: "CompoNet Repeater", 0xF9: "HART Master Port",
    0xFA: "I/O Aggregation", 0x100: "Protection Trip", 0x101: "Protection Alarm", 0x102: "Circuit Breaker Supervisor",
    0x103: "Circuit Breaker Statistics", 0x104: "Electrical Demand", 0x105: "Electrical Statistics", 0x106: "Machine Base Data",
    0x107: "HART Process Device", 0x108: "Process Device Diagnostics", 0x109: "LLDP Management", 0x10A: "LLDP Data Table",
    0x10B: "IO-Link Service Parameter", 0x10C: "IO-Link Master PHY", 0x10D: "IO-Link Device PHY", 0x10E: "Pilot Light Supervisor",
    0x10F: "Select Line Link", 0x110: "In-Cabinet Actual Topology", 0x111: "In-Cabinet Commissioning",
    0x112: "Process Measurement Value", 0x113: "Process Totalized Value",
}
ROCKWELL_CLASSES = {
    0x64: "Project", 0x68: "Program", 0x69: "Module", 0x6A: "Data", 0x6B: "Symbol", 0x6C: "Template", 0x6D: "Routine",
    0x70: "Task", 0x72: "Data Monitor", 0x74: "Edit Lock", 0x7E: "Module Connection", 0x8B: "Wall Clock Time",
    0x8E: "Controller Mode", 0xA1: "Firmware Update",
}
PROJECT_CLASSES = frozenset({0x64, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6F, 0x70, 0x7E, 0xA2, 0xA3})
SESSION_CLASSES = frozenset({0x72, 0x73, 0xAC, 0xB2})  # an online session's own housekeeping
SAFETY_CLASSES = frozenset({0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x49, 0x4A, 0x4B, 0x58, 0x59, 0x5A, 0x5B})
SECURITY_CLASSES = frozenset({0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x63})
NETWORK_CLASSES = frozenset({0x47, 0x48, 0x54, 0x55, 0xF5, 0xF6})

SERVICES = {
    0x01: "Get_Attributes_All", 0x02: "Set_Attributes_All", 0x03: "Get_Attribute_List", 0x04: "Set_Attribute_List", 0x05: "Reset",
    0x06: "Start", 0x07: "Stop", 0x08: "Create", 0x09: "Delete", 0x0A: "Multiple_Service_Packet", 0x0D: "Apply_Attributes",
    0x0E: "Get_Attribute_Single", 0x10: "Set_Attribute_Single", 0x11: "Find_Next_Object_Instance", 0x15: "Restore", 0x16: "Save",
    0x17: "Nop", 0x18: "Get_Member", 0x19: "Set_Member", 0x1A: "Insert_Member", 0x1B: "Remove_Member", 0x1C: "Group_Sync",
}
# Services 0x4B to 0x63 mean what the object says they mean.
TAG_SERVICES = {
    0x4C: "Read_Tag", 0x4D: "Write_Tag", 0x4E: "Read_Modify_Write_Tag", 0x52: "Read_Tag_Fragmented", 0x53: "Write_Tag_Fragmented",
    0x55: "Get_Instance_Attribute_List",
}
_OBJECT_SERVICES = {
    CONNECTION_MANAGER: {
        0x4E: "Forward_Close", 0x52: "Unconnected_Send", 0x54: "Forward_Open", 0x56: "Get_Connection_Data",
        0x57: "Search_Connection_Data", 0x5A: "Get_Connection_Owner", 0x5B: "Large_Forward_Open"},
    FILE: {
        0x4B: "Initiate_Upload", 0x4C: "Initiate_Download", 0x4D: "Initiate_Partial_Read", 0x4E: "Initiate_Partial_Write",
        0x4F: "Upload_Transfer", 0x50: "Download_Transfer", 0x51: "Clear_File"},
    MODBUS: {
        0x4B: "Read_Discrete", 0x4C: "Read_Coils", 0x4D: "Read_Input_Registers", 0x4E: "Read_Holding_Registers",
        0x4F: "Write_Coils", 0x50: "Write_Holding_Registers", 0x51: "Modbus_Passthrough"},
    PCCC: {0x4B: "Execute_PCCC"},
}
_ROCKWELL_SERVICES = {
    DATA: {0x4F: "Read_Data", 0x50: "Write_Data", 0x51: "Read_Modify_Write_Data"}, SYMBOL: TAG_SERVICES,
    TEMPLATE: {0x4C: "Read_Template", 0x4D: "Write_Template"}, ROUTINE: {0x4C: "Read_Routine"},
    0x72: {0x4C: "Read_Monitored_Data"}, LOCK: {0x4B: "Lock", 0x4C: "Unlock"}, FIRMWARE: {0x4B: "Start_Update", 0x4D: "Write_Block"},
}
_GETS = frozenset({0x01, 0x03, 0x0E, 0x11, 0x18})
SETS = frozenset({0x02, 0x04, 0x10, 0x15, 0x16, 0x19, 0x1A, 0x1B})
_CHANGES = SETS | {0x08, 0x09, 0x0D}
COMMANDS = frozenset({0x05, 0x06, 0x07})
TAG_WRITES = frozenset({0x4D, 0x4E, 0x53})
TAG_READS = frozenset({0x4C, 0x52})
_OBJECT_WRITES = {FILE: frozenset({0x4C, 0x4E, 0x50, 0x51}), MODBUS: frozenset({0x4F, 0x50, 0x51})}
_ROCKWELL_CONTROLS = {DATA: frozenset({0x50, 0x51}), TEMPLATE: frozenset({0x4D}), FIRMWARE: frozenset({0x4B, 0x4D})}

_STATUSES = {
    0x01: "Connection failure", 0x02: "Resource unavailable", 0x03: "Invalid parameter value", 0x04: "Path segment error",
    0x05: "Path destination unknown", 0x06: "Partial transfer", 0x07: "Connection lost", 0x08: "Service not supported",
    0x09: "Invalid attribute value", 0x0A: "Attribute list error", 0x0B: "Already in requested mode/state",
    0x0C: "Object state conflict", 0x0D: "Object already exists", 0x0E: "Attribute not settable", 0x0F: "Privilege violation",
    0x10: "Device state conflict", 0x11: "Reply data too large", 0x12: "Fragmentation of a primitive value",
    0x13: "Not enough data", 0x14: "Attribute not supported", 0x15: "Too much data", 0x16: "Object does not exist",
    0x17: "Service fragmentation sequence not in progress", 0x18: "No stored attribute data", 0x19: "Store operation failure",
    0x1A: "Request too large to route", 0x1B: "Response too large to route", 0x1C: "Missing attribute list entry data",
    0x1D: "Invalid attribute value list", 0x1E: "Embedded service error", 0x1F: "Vendor specific error", 0x20: "Invalid parameter",
    0x21: "Write-once value already written", 0x22: "Invalid reply received", 0x23: "Buffer overflow",
    0x24: "Invalid message format", 0x25: "Key failure in path", 0x26: "Path size invalid", 0x27: "Unexpected attribute in list",
    0x28: "Invalid member ID", 0x29: "Member not settable", 0x2C: "Attribute not gettable",
}
_CONNECTION_STATUSES = {  # what the Connection Manager adds to a "Connection failure"
    0x0100: "Connection already in use", 0x0103: "Transport class not supported", 0x0106: "Ownership conflict",
    0x0107: "Connection not found", 0x0108: "Invalid connection parameter", 0x0109: "Invalid connection size",
    0x0111: "RPI not supported", 0x0112: "RPI not acceptable", 0x0113: "Out of connections", 0x0114: "Vendor or product code mismatch",
    0x0115: "Device type mismatch", 0x0116: "Revision mismatch", 0x0117: "Invalid application path", 0x0203: "Connection timed out",
    0x0204: "Request timed out", 0x0205: "Parameter error in the request", 0x0311: "Port not available",
    0x0312: "Link address not valid", 0x0315: "Invalid segment in the path", 0x0317: "Scheduling not specified",
    0x031A: "Rack connection already established", 0x031B: "Module connection already established", 0x0918: "No matching ingress rule",
    0x0919: "Denied by an ingress rule", 0x091A: "Denied by an ingress rule: not secure",
}

DEVICE_TYPES = {
    0x00: "Generic Device", 0x02: "AC Drive", 0x03: "Motor Overload", 0x04: "Limit Switch", 0x05: "Inductive Proximity Switch", 0x06: "Photoelectric Sensor",
    0x07: "General Purpose Discrete I/O", 0x09: "Resolver", 0x0C: "Communications Adapter", 0x0E: "Programmable Logic Controller",
    0x10: "Position Controller", 0x13: "DC Drive", 0x15: "Contactor", 0x16: "Motor Starter", 0x17: "Soft Start",
    0x18: "Human-Machine Interface", 0x1A: "Mass Flow Controller", 0x1B: "Pneumatic Valve", 0x1C: "Vacuum Pressure Gauge",
    0x1D: "Process Control Valve", 0x1E: "Residual Gas Analyzer", 0x1F: "DC Power Generator", 0x20: "RF Power Generator",
    0x21: "Turbomolecular Vacuum Pump", 0x22: "Encoder", 0x23: "Safety Discrete I/O", 0x24: "Fluid Flow Controller",
    0x25: "CIP Motion Drive", 0x26: "CompoNet Repeater", 0x27: "Mass Flow Controller, Enhanced", 0x28: "CIP Modbus Device",
    0x29: "CIP Modbus Translator", 0x2A: "Safety Analog I/O", 0x2B: "Generic Device", 0x2C: "Managed Ethernet Switch",
    0x2D: "CIP Motion Safety Drive", 0x2E: "Safety Drive", 0x2F: "CIP Motion Encoder", 0x30: "CIP Motion Converter",
    0x31: "CIP Motion I/O", 0x32: "ControlNet Physical Layer Component", 0x33: "Circuit Breaker", 0x34: "HART Device",
    0x35: "CIP-HART Translator", 0x36: "IO-Link Master", 0x37: "Operator Interface Component", 0x38: "Standard Pressure Device",
    0x39: "Scaled Pressure Device", 0x3A: "Coriolis Flow Device", 0x3B: "Electromagnetic Flow Device", 0x3C: "Vortex Flow Device",
    0x3D: "Temperature Device", 0x3E: "Level Device", 0xC8: "Embedded Component",
}
VENDORS = {  # those met most in plants, of about 1,850 that ODVA has numbered
    1: "Rockwell Automation", 3: "Honeywell", 4: "Parker Hannifin", 5: "Rockwell Automation/Reliance", 7: "SMC", 8: "Molex",
    12: "Banner Engineering", 26: "Festo", 40: "WAGO", 43: "Balluff", 44: "Yaskawa America", 45: "Eurotherm (Schneider Electric)",
    46: "ABB", 47: "Omron", 48: "Turck", 50: "Real Time Automation", 52: "ASCO Numatics", 56: "Softing", 57: "Pepperl+Fuchs",
    58: "Spectrum Controls", 68: "Eaton Electrical", 71: "Toshiba", 74: "Hitachi", 75: "ABB Robotics", 77: "Rockwell Software",
    82: "Mitsubishi Electric Automation", 83: "Opto 22", 90: "HMS Networks", 97: "Danfoss Drives", 108: "Beckhoff Automation",
    109: "National Instruments", 121: "KUKA", 143: "GE Industrial Systems", 145: "Siemens Energy & Automation",
    161: "Mitsubishi Electric", 176: "Red Lion", 181: "Pilz", 243: "Schneider Electric", 250: "Yokogawa Electric",
    255: "Bosch Rexroth", 258: "Hardy Process Solutions", 283: "Hilscher", 287: "Bosch Rexroth", 309: "ProSoft Technology",
    322: "ifm electronic", 345: "Endress+Hauser", 356: "FANUC Robotics America", 367: "Keyence", 445: "Lenze Drive Systems",
    452: "Kollmorgen", 562: "Phoenix Contact", 587: "Lenze", 591: "FANUC", 634: "Hirschmann", 640: "Murrelektronik",
    678: "Cognex", 796: "Siemens Industry", 799: "Delta Electronics", 808: "SICK", 939: "Cisco Systems", 991: "Moxa",
    1015: "Weidmüller", 1251: "Siemens", 1289: "HMS/Ewon", 1307: "Kepware Technologies", 1418: "Emerson Automation Solutions",
}


def _own_services(class_id: Optional[int], rockwell: bool) -> dict[int, str]:
    if class_id is None:
        return TAG_SERVICES
    return _OBJECT_SERVICES.get(class_id) or (_ROCKWELL_SERVICES.get(class_id) if rockwell else None) or {}


def service_name(service: int, class_id: Optional[int], rockwell: bool = True) -> str:
    """A service by the object it is asked of: 0x4E is Read_Modify_Write_Tag
    on a tag (no class) and Forward_Close on the Connection Manager."""
    return SERVICES.get(service) or _own_services(class_id, rockwell).get(service) or f"Service 0x{service:02X}"


def class_name(class_id: Optional[int], rockwell: bool = True) -> str:
    if class_id is None:
        return ""
    return CLASSES.get(class_id) or (ROCKWELL_CLASSES.get(class_id) if rockwell else None) or f"class 0x{class_id:02X}"


def service_kind(service: int, class_id: Optional[int], rockwell: bool = True) -> str:
    """``control`` changes what a controller runs, ``write`` its settings or
    values, ``setup`` only the conversation with it, ``other`` is a service
    that nobody has named; the rest is ``read``."""
    if service in _GETS:
        return "read"
    if class_id == CONNECTION_MANAGER or service == MULTIPLE:
        return "setup"
    if rockwell and class_id == LOCK:
        return "setup"
    if rockwell and class_id in SESSION_CLASSES:
        return "read" if service == 0x4C else "setup"
    if service in COMMANDS:
        return "control"
    if class_id is None or class_id == SYMBOL and service in TAG_SERVICES:
        return "write" if service in TAG_WRITES or service in _CHANGES else "read"
    if rockwell and (service in _CHANGES and class_id in PROJECT_CLASSES or service in _ROCKWELL_CONTROLS.get(class_id, ())):
        return "control"
    if service in _CHANGES or service in _OBJECT_WRITES.get(class_id, ()):
        return "write"
    return "other" if service_name(service, class_id, rockwell).startswith("Service 0x") else "read"


def service_label(service: int, class_id: Optional[int], rockwell: bool = True) -> str:
    """ "Set_Attribute_Single on TCP/IP Interface"; "Write_Tag"."""
    name = service_name(service, class_id, rockwell)
    if class_id is None or class_id == SYMBOL and service in TAG_SERVICES:
        return name
    return f"{name} on {class_name(class_id, rockwell)}"


def refusal(status: int, extended: int = 0) -> str:
    """Why a request was refused; empty when it was not."""
    if status in (0x00, 0x06):  # 6: the answer goes on in the next one
        return ""
    if status == 0x01 and extended in _CONNECTION_STATUSES:
        return _CONNECTION_STATUSES[extended]
    return _STATUSES.get(status) or f"status 0x{status:02X}"


# -- values that are written -------------------------------------------------
_NUMBERS = {  # BOOL, SINT, INT, DINT, LINT, USINT, UINT, UDINT, ULINT, REAL, LREAL, BYTE, WORD, DWORD, LWORD
    0xC1: "<B", 0xC2: "<b", 0xC3: "<h", 0xC4: "<i", 0xC5: "<q", 0xC6: "<B", 0xC7: "<H", 0xC8: "<I", 0xC9: "<Q", 0xCA: "<f", 0xCB: "<d",
    0xD1: "<B", 0xD2: "<H", 0xD3: "<I", 0xD4: "<Q",
}
_STRUCTURE, _STRING = 0x02A0, 0x0FCE  # a structure's type code, and the number of the built-in STRING


def _bits(mask: bytes) -> list[int]:
    number = int.from_bytes(mask, "little")
    return [bit for bit in range(8 * len(mask)) if number >> bit & 1]


def written_value(service: int, data: bytes) -> str:
    """What a tag write puts there: "1500.5", "'START'", "bit 3 = 1"."""
    if service == 0x4E:  # two masks: the bits to set, and those to keep
        size = int.from_bytes(data[:2], "little")
        on, keep = data[2:2 + size], data[2 + size:2 + 2 * size]
        if not 0 < size <= 16 or len(keep) != size:
            return ""
        sets = _bits(on)
        clears = [bit for bit in _bits(bytes(~byte & 0xFF for byte in keep)) if bit not in sets]
        return ", ".join(f"bit{'s' if len(bits) > 1 else ''} {some(bits)} = {value}" for bits, value in ((sets, 1), (clears, 0)) if bits)
    if len(data) < 4:
        return ""
    kind, at = int.from_bytes(data[:2], "little"), 2
    handle = 0
    if kind == _STRUCTURE:
        handle, at = int.from_bytes(data[2:4], "little"), 4
    count = int.from_bytes(data[at:at + 2], "little")
    at += 2 + (4 if service == 0x53 else 0)  # a fragment says where it belongs
    if kind == _STRUCTURE:
        if handle != _STRING:
            return f"structure of {plural(len(data) - at, 'byte')}"
        size = int.from_bytes(data[at:at + 4], "little")
        return f"'{display_safe(data[at + 4:at + 4 + min(size, 48)].decode('latin-1'))}'"
    form = _NUMBERS.get(kind)
    if form is None:
        return ""
    size = struct.calcsize(form)
    values = [struct.unpack(form, data[start:start + size])[0] for start in range(at, min(len(data) - size + 1, at + 3 * size), size)]
    return " ".join(f"{value:g}" if isinstance(value, float) else str(value) for value in values) + (" …" if count > 3 else "")


def amount(service: int, data: bytes, answer: bytes) -> Optional[float]:
    """The number of a tag that is read or written alone; None for arrays,
    structures and texts."""
    if service in TAG_READS:
        kind, count, value = answer[:2], data[:2], answer[2:]
    elif service in (0x4D, 0x53):
        kind, count, value = data[:2], data[2:4], data[8 if service == 0x53 else 4:]
    else:
        return None
    form = _NUMBERS.get(int.from_bytes(kind, "little")) if int.from_bytes(count, "little") == 1 else None
    return struct.unpack_from(form, value)[0] if form and len(value) >= struct.calcsize(form) else None


_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_SAFETY_WORDS = frozenset({"safety", "sif", "sis", "estop", "esd", "interlock", "interlocks", "bypass", "trip"})


def is_safety_tag(name: str) -> bool:
    """Whether a tag is named for a safety function: a whole word of the name,
    so that "PumpTripped" is and "Strip_Length" is not."""
    words = [word.lower() for word in _WORD_RE.findall(name)]
    joined = "".join(words)
    return any(word in _SAFETY_WORDS for word in words) or "estop" in joined or "emergencystop" in joined
