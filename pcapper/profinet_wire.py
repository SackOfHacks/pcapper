"""PROFINET taken apart: the frames of its EtherType (cyclic data, DCP,
alarms, clock) and the RPC calls by which a controller connects to a device.
Layouts and names are those of Wireshark's pn_rt, pn_dcp and pn_io."""

from __future__ import annotations

from typing import Iterator, NamedTuple, Optional

ETHERTYPE = 0x8892
RPC_PORT = 34964


def _number(data: bytes, at: int, size: int = 2) -> int:
    return int.from_bytes(data[at:at + size], "big")


def mac(data: bytes) -> str:
    return data[:6].hex(":")


def words(data: bytes) -> str:
    text = data.decode("utf-8", "replace").strip("\0 ")
    return text if text.isprintable() else ""


def frame_kind(frame_id: int) -> str:
    """What a frame with this ID carries."""
    if 0x0100 <= frame_id <= 0x0FFF or 0x8000 <= frame_id <= 0xFBFF:
        return "Cyclic data"
    if 0xFEFC <= frame_id <= 0xFEFF:
        return "DCP"
    if frame_id in (0xFC01, 0xFE01):
        return "Alarm"
    if frame_id < 0x0100 or 0xFF00 <= frame_id <= 0xFF5F:
        return "Clock"
    if frame_id in (0xFC41, 0xFE41, 0xFE42):
        return "Protected message"
    return "Fragment" if 0xFF80 <= frame_id <= 0xFF8F else "Reserved frame"


# ---- DCP: names and addresses of the devices ----

GET, SET, IDENTIFY, HELLO = 3, 4, 5, 6
DCP_SERVICES = {GET: "Get", SET: "Set", IDENTIFY: "Identify", HELLO: "Hello"}
IP, IP_SUITE, TYPE, NAME, DEVICE_ID, ROLE, ALIAS = (1, 2), (1, 3), (2, 1), (2, 2), (2, 3), (2, 4), (2, 6)
START, END, SIGNAL, RESPONSE, FACTORY, RESET, EVERYTHING = (5, 1), (5, 2), (5, 3), (5, 4), (5, 5), (5, 6), (255, 255)
DCP_OPTIONS = {
    (1, 1): "MAC address", IP: "IP address", IP_SUITE: "IP address and name servers", TYPE: "type of station", NAME: "name",
    DEVICE_ID: "device ID", ROLE: "device role", (2, 5): "device options", ALIAS: "alias name", (2, 7): "device instance",
    (2, 8): "OEM device ID", (2, 10): "RSI properties", (2, 11): "protocol properties", (3, 12): "DHCP host name", (3, 43): "DHCP vendor data",
    (3, 54): "DHCP server", (3, 55): "DHCP parameter list", (3, 60): "DHCP class", (3, 61): "DHCP client ID", (3, 81): "DHCP domain name",
    (3, 97): "DHCP UUID", (3, 255): "use of DHCP", START: "start of transaction", END: "end of transaction", SIGNAL: "signal",
    RESPONSE: "response", FACTORY: "factory settings", RESET: "reset", (6, 1): "device initiative", EVERYTHING: "everything",
}
DCP_ERRORS = ("", "option not supported", "suboption not supported or no data", "suboption not set", "resource error",
              "not possible by local reasons", "not possible in operation", "not possible by security reasons")
RESETS = {1: "application data", 2: "communication parameters", 3: "engineering parameters", 4: "all data except the security configuration",
          8: "factory values", 9: "restored data"}
ROLES = ("IO device", "IO controller", "IO multidevice", "supervisor")


class Block(NamedTuple):
    """One option of a DCP message; ``info`` is what stands before its value:
    in a Set whether to keep it, in an answer what state it is in."""

    option: tuple[int, int]
    info: Optional[int]
    value: bytes


class Dcp(NamedTuple):
    service: int
    answer: bool
    refused: bool
    number: bytes
    blocks: list[Block]
    whole: bool

    @property
    def name(self) -> str:
        return DCP_SERVICES.get(self.service, f"DCP service {self.service}") + (" (answer)" if self.answer else "")


def read_dcp(frame: bytes) -> Optional[Dcp]:
    """The DCP message of a frame, None when there is none in it."""
    if len(frame) < 12 or frame_kind(_number(frame, 0)) != "DCP":
        return None
    service, kind = frame[2], frame[3]
    answer = bool(kind & 1)
    length = _number(frame, 10)
    data = frame[12:12 + length]
    found: list[Block] = []
    at = 0
    if service == GET and not answer:  # only the options that are asked for
        found = [Block((data[place], data[place + 1]), None, b"") for place in range(0, len(data) - 1, 2)]
        at = len(data)
    informed = service in (GET, IDENTIFY) and answer or service in (SET, HELLO) and not answer
    while at + 4 <= len(data):
        option, size = (data[at], data[at + 1]), _number(data, at + 2)
        value = data[at + 4:at + 4 + size]
        if len(value) < size:
            break
        info = _number(value, 0) if informed and size >= 2 else None
        found.append(Block(option, info, value if info is None else value[2:]))
        at += 4 + size + size % 2
    return Dcp(service, answer, bool(kind & 4), frame[4:8], found, len(data) == length and at >= len(data))


def address_text(value: bytes) -> str:
    """The value of an IP block: "192.168.0.10/24, gateway 192.168.0.1"."""
    if len(value) < 12:
        return ""
    address, mask, gateway = (".".join(str(byte) for byte in value[at:at + 4]) for at in (0, 4, 8))
    bits = bin(int.from_bytes(value[4:8], "big"))[2:]
    prefix = str(bits.count("1")) if "01" not in bits.zfill(32) else mask
    return f"{address}/{prefix}" + (f", gateway {gateway}" if gateway not in ("0.0.0.0", address) else "")


# ---- cyclic data and alarms ----

ALARMS = {
    1: "Diagnosis", 2: "Process", 3: "Pull", 4: "Plug", 5: "Status", 6: "Update", 7: "Redundancy", 8: "Controlled by supervisor", 9: "Released",
    10: "Plug wrong submodule", 11: "Return of submodule", 12: "Diagnosis disappears", 13: "Multicast communication mismatch",
    14: "Port data change", 15: "Sync data changed", 16: "Isochronous mode problem", 17: "Network component problem", 18: "Time data changed",
    19: "Dynamic Frame Packing problem", 30: "Upload and retrieval", 31: "Pull module",
}


class Cyclic(NamedTuple):
    """The state that a sender of cyclic data gives with each frame."""

    running: bool
    healthy: bool
    valid: bool


def read_cyclic(frame: bytes) -> Optional[Cyclic]:
    if len(frame) < 42 or frame[-1] or frame[-2] & 0x48:  # transfer status and the reserved bits are 0
        return None
    return Cyclic(bool(frame[-2] & 0x10), bool(frame[-2] & 0x20), bool(frame[-2] & 0x04))


class Alarm(NamedTuple):
    kind: str  # "alarm", "end" of the connection, "" for an acknowledgement
    text: str
    place: str = ""
    ordinary: bool = True  # an end that one side wanted


def read_alarm(frame: bytes) -> Alarm:
    kind, body = frame[6] & 0x0F if len(frame) > 6 else 0, frame[14:14 + _number(frame, 12)]
    if kind == 1 and len(body) >= 16 and _number(body, 0) in (1, 2):
        what = _number(body, 6)
        return Alarm("alarm", ALARMS.get(what, f"type {what}"), place(_number(body, 12), _number(body, 14)))
    if kind == 4 and len(body) >= 4:
        return Alarm("end", status_text(body), "", body[2] == _ABORTED and body[3] in _WANTED)
    return Alarm("", "")


def place(slot: int, subslot: int) -> str:
    """Where in a device: "slot 1/1"."""
    return f"slot {slot}/{subslot}" if subslot < 0x8000 else f"slot {slot}/0x{subslot:04X}"


# ---- status codes ----

_ABORTED = 253
_WANTED = frozenset({2, 13, 14, 15, 16, 17})
_ABORTS = (
    "", "error within the coordination of sequence numbers", "instance closed", "AR out of memory", "AR add provider or consumer failed",
    "AR consumer DHT/WDT expired", "AR cmi timeout", "AR alarm-open failed", "AR alarm-send.cnf(-)", "AR alarm-ack-send.cnf(-)",
    "AR alarm data too long", "AR alarm.ind(err)", "AR rpc-client call.cnf(-)", "AR abort.req", "AR re-run aborts existing",
    "AR release.ind received", "AR device deactivated", "AR removed", "AR protocol violation", "AR name resolution error", "AR RPC-Bind error",
    "AR RPC-Connect error", "AR RPC-Read error", "AR RPC-Write error", "AR RPC-Control error",
    "AR forbidden pull or plug after check.rsp and before in-data.ind", "AR AP removed", "AR link down",
    "AR could not register multicast-mac address", "not synchronized (cannot start companion-ar)", "wrong topology (cannot start companion-ar)",
    "dcp, station-name changed", "dcp, reset to factory-settings", "cannot start companion-AR because of a 0x8ipp submodule in the first AR",
    "no irdata record yet", "PDEV", "PDEV, no port offers required speed/duplexity", "IP address of the controller changed",
    "IOCARSR, RDHT expired", "IOCARSR, Pdev, parameterization impossible", "remote application ready timeout expired",
    "IOCARSR, redundant interface lost or access to the peripherals impossible", "IOCARSR, MTOT expired", "IOCARSR, AR protocol violation",
    "PDEV, plug port without CombinedObjectContainer",
)
_CONNECTING = {  # of the connection manager in the device
    0: "ArgsLength invalid", 1: "unknown blocks", 2: "IOCR missing", 3: "wrong AlarmCRBlock count", 4: "out of AR resources", 5: "AR UUID unknown",
    6: "state conflict", 7: "out of provider, consumer or alarm resources", 8: "out of memory", 9: "Pdev already owned",
    10: "ARset state conflict during connection establishment", 11: "ARset parameter conflict during connection establishment",
    12: "Pdev, port(s) without interface", 13: "discrepancy between Pdev and ARType", 14: "Pdev discrepancy between Pdev ownership and ARProperties",
}
_FAULTY = {
    1: "ARBlockReq", 2: "IOCRBlockReq", 3: "ExpectedSubmoduleBlockReq", 4: "AlarmCRBlockReq", 5: "PrmServerBlockReq", 6: "MCRBlockReq",
    7: "ARRPCBlockReq", 8: "record", 9: "IRInfoBlock", 10: "SRInfoBlock", 11: "ARFSUBlock", 12: "ARVendorBlockReq", 13: "RSInfoBlock",
    14: "ARSXPBlockReq", 20: "ControlBlockConnect", 21: "ControlBlockPlug", 40: "ReleaseBlock",
}
NO_INDEX, NO_SLOT = "invalid index", "invalid slot/subslot"
_RECORDS = {
    160: "read error", 161: "write error", 162: "module failure", 167: "busy", 168: "version conflict", 169: "feature not supported",
    176: NO_INDEX, 177: "write length error", 178: NO_SLOT, 179: "type conflict", 180: "invalid area", 181: "state conflict", 182: "access denied",
    183: "invalid range", 184: "invalid parameter", 185: "invalid type", 186: "backup", 191: "unauthorized access denied",
    192: "read constraint conflict", 193: "write constraint conflict", 194: "resource busy", 195: "resource unavailable",
}


def status_text(status: bytes) -> str:
    """Why a request was refused ("" when it was not): ErrorCode, ErrorDecode,
    ErrorCode1 and ErrorCode2."""
    if len(status) < 4 or not any(status[:4]):
        return ""
    _code, area, first, second = status[:4]
    text = ""
    if area == 0x80:
        text = _RECORDS.get(first, "")
    elif area == 0x81 and first == _ABORTED:
        text = _ABORTS[second] if second < len(_ABORTS) else ""
    elif area == 0x81 and first == 64:
        text = _CONNECTING.get(second, "")
    elif area == 0x81 and first in _FAULTY:
        text = f"faulty {_FAULTY[first]}"
    return text or f"error 0x{status[:4].hex().upper()}"


# ---- the calls of the connection management ----

CONNECT, RELEASE, READ, WRITE, CONTROL, READ_IMPLICIT = range(6)
OPERATIONS = ("Connect", "Release", "Read", "Write", "Control", "Read implicit")
REQUEST, ANSWER, FAULT, REJECT = 0, 2, 3, 6
_CALLS = {REQUEST: "", ANSWER: " (answer)", 1: "Ping", FAULT: " (fault)", 4: "Working", 5: "No call", REJECT: " (rejected)", 7: "Acknowledgement",
          8: "Cancel", 9: "Fragment acknowledgement", 10: "Cancel acknowledgement"}
_INTERFACE = bytes.fromhex("6c9711d1827100a02442df7d")  # what follows dea00001 (a device) to dea00004
MULTIPLE = 0xE040
PRM_END, READY = 0x0110, 0x0112


class Call(NamedTuple):
    """An RPC message. ``number`` belongs to a request and its answer: the
    activity and which of its calls this is."""

    kind: int
    operation: int
    number: tuple[bytes, int]
    to_device: bool  # the request goes to a device; its answer comes from there
    target: tuple[int, int]  # vendor and device ID of the one that is asked
    part: Optional[int]  # of a message in fragments
    last: bool
    little: bool
    body: bytes

    @property
    def name(self) -> str:
        text = _CALLS.get(self.kind, f"RPC type {self.kind}")
        return text if text[:1] not in ("", " ") else (
            OPERATIONS[self.operation] if self.operation < len(OPERATIONS) else f"Operation {self.operation}") + text


def is_call(payload: bytes) -> bool:
    """A message of PROFINET's RPC interfaces, whatever port it uses."""
    if len(payload) < 80 or payload[0] != 4 or payload[1] > 10:
        return False
    little = payload[4] & 0x10
    interface = payload[24:40]
    if little:
        return interface[1:8] == b"\0\xa0\xde\x97\x6c\xd1\x11" and interface[8:] == _INTERFACE[4:] and 1 <= interface[0] <= 4
    return interface[:3] == b"\xde\xa0\0" and interface[4:] == _INTERFACE and 1 <= interface[3] <= 4


def call_size(payload: bytes) -> int:
    """How long the message is that a datagram on PROFINET's port holds."""
    return len(payload) if len(payload) >= 80 and payload[0] == 4 and payload[1] <= 10 else 0


def read_call(payload: bytes) -> Optional[Call]:
    if not is_call(payload):
        return None
    little = bool(payload[4] & 0x10)
    order = "little" if little else "big"

    def number(at: int, size: int = 2) -> int:
        return int.from_bytes(payload[at:at + size], order)

    length = number(74)
    target = payload[18:24]  # of the object: instance, device, vendor
    interface = payload[24] if little else payload[27]
    activity = payload[40:56]
    if little:  # each side writes the first three parts of it in its own order
        activity = activity[3::-1] + activity[5:3:-1] + activity[7:5:-1] + activity[8:]
    return Call(payload[1], number(68), (activity, number(64, 4)), interface != 2, (_number(target, 4), _number(target, 2)),
                number(76) if payload[2] & 4 else None, bool(payload[2] & 2), little, payload[80:80 + length])


def arguments(call: Call, body: bytes) -> tuple[str, bytes]:
    """Why it was refused, for an answer, and the blocks that it carries."""
    if len(body) < 20:
        return "", b""
    order = "little" if call.little else "big"
    status = body[3::-1] if call.little else body[:4]
    return (status_text(status) if call.kind == ANSWER else ""), body[20:20 + int.from_bytes(body[16:20], order)]


def blocks(data: bytes) -> Iterator[tuple[int, bytes]]:
    """The blocks one behind the other: type, and what follows the version."""
    at = 0
    while at + 6 <= len(data):
        size = _number(data, at + 2)
        if size < 2 or at + 4 + size > len(data):
            return
        yield _number(data, at), data[at + 6:at + 4 + size]
        at += 4 + size


class Record(NamedTuple):
    """One record that is read or written, or the answer to that."""

    connection: bytes
    place: str
    index: int
    length: int
    refusal: str
    data: bytes


def records(data: bytes) -> list[Record]:
    """The records of a request or an answer; the ones of a MultipleWrite
    stand behind it, each on a multiple of four bytes."""
    found: list[Record] = []
    at = 0
    while at + 64 <= len(data) and len(found) < 5_000:
        kind, index, length = _number(data, at), _number(data, at + 34), _number(data, at + 36, 4)
        if kind not in (0x0008, 0x0009, 0x8008, 0x8009) or _number(data, at + 2) != 60:
            break
        carried = length if kind in (0x0008, 0x8009) and index != MULTIPLE else 0
        found.append(Record(data[at + 8:at + 24], place(_number(data, at + 28), _number(data, at + 30)), index, length,
                            status_text(data[at + 44:at + 48]) if kind == 0x8008 else "", data[at + 64:at + 64 + carried]))
        at += 64 + carried + -carried % 4
    return found


_INDEXES = {
    0x801E: "SubstituteValues", 0x802B: "PDPortDataCheck", 0x802C: "PDIRData", 0x802D: "PDSyncData", 0x802F: "PDPortDataAdjust",
    0x8030: "IsochronousModeData", 0x8051: "PDInterfaceMrpDataCheck", 0x8052: "PDInterfaceMrpDataAdjust", 0x8053: "PDPortMrpDataAdjust",
    0x8055: "PDPortMrpIcDataAdjust", 0x8056: "PDPortMrpIcDataCheck", 0x8061: "PDPortFODataCheck", 0x8062: "PDPortFODataAdjust",
    0x8070: "PDNCDataCheck", 0x8071: "PDInterfaceAdjust", 0x8090: "PDInterfaceFSUDataAdjust", 0x80A0: "PROFIenergy", 0x80B0: "CombinedObjectContainer",
    0x80CF: "RS_AdjustObserver", 0x8200: "CIMSNMPAdjust", 0x8202: "CIMCLRPCAdjust", 0x8204: "CIMDCPAdjust", 0x8206: "CIMLockdownAdjust",
    0x8208: "CIMPortSAPAdjust", 0x8210: "CIMCallingHomeAdjust", 0xB02E: "PROFIdrive parameters",
    0xB02F: "PROFIdrive parameters", MULTIPLE: "MultipleWrite", 0xE050: "ARFSUDataAdjust",
    0xE070: "ARRecordAccessPolicyAdjust",
}


def index_text(index: int) -> str:
    """"index 0x802F (PDPortDataAdjust)", "index 0x01F4", "I&M1"."""
    if 0xAFF0 <= index <= 0xAFFF:
        return f"I&M{index - 0xAFF0}"
    name = _INDEXES.get(index)
    return f"index 0x{index:04X}" + (f" ({name})" if name else "")


class Relation(NamedTuple):
    """What a Connect request says about the connection and its controller."""

    kind: str
    connection: bytes
    mac: str
    name: str


_RELATIONS = {1: "IO controller", 6: "supervisor", 0x10: "IO controller (isochronous)", 0x20: "IO controller (redundant)"}


def relation(body: bytes) -> Optional[Relation]:
    """From an ARBlockReq."""
    if len(body) < 54:
        return None
    kind, length = _number(body, 0), _number(body, 50)
    return Relation(_RELATIONS.get(kind, f"type {kind}"), body[2:18], mac(body[20:26]), words(body[52:52 + length]))


def identification(data: bytes) -> str:
    """What an I&M0 record says: order number, serial number, versions."""
    for kind, body in blocks(data):
        if kind == 0x0020 and len(body) >= 44:
            order, serial = words(body[2:22]), words(body[22:38])
            prefix = chr(body[40]) if 0x20 < body[40] < 0x7F else ""
            return ", ".join(filter(None, (order, f"serial {serial}" if serial else "", f"hardware {_number(body, 38)}",
                                           f"software {prefix}{body[41]}.{body[42]}.{body[43]}")))
    return ""


def interface_facts(data: bytes, depth: int = 0) -> tuple[str, str]:
    """The station's name and MAC address, from a PDInterfaceDataReal block
    (which stands in a MultipleBlockHeader)."""
    for kind, body in blocks(data):
        if kind == 0x0400 and len(body) > 10 and depth < 4:  # behind API, slot and subslot
            found = interface_facts(body[10:], depth + 1)
            if any(found):
                return found
        elif kind == 0x0240 and body:
            length = body[0]
            behind = 1 + length + -(7 + length) % 4  # filled up to a multiple of four, counted from the block's beginning
            return words(body[1:1 + length]), mac(body[behind:behind + 6]) if len(body) >= behind + 6 else ""
    return "", ""
