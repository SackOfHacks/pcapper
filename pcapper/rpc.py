from __future__ import annotations

import ipaddress
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import (
    extract_ascii_strings,
    extract_packet_endpoints,
    memoize_analysis,
    packet_length,
    safe_float,
)
from .utils import is_public_ip as _is_public_ip
from .utils import extract_utf16le_strings
from .utils import beacon_score, domain_user_pairs

try:
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    IPv6 = None  # type: ignore
    Ether = None  # type: ignore


RPC_PORTS = {135, 445, 593}

RESPONSE_PDU_TYPES = {"response", "bind_ack", "bind_nak", "alter_context_resp"}

PDU_TYPE_MAP = {
    0x00: "request",
    0x02: "response",
    0x0B: "bind",
    0x0C: "bind_ack",
    0x0D: "bind_nak",
    0x0E: "alter_context",
    0x0F: "alter_context_resp",
    0x10: "auth3",
    0x11: "shutdown",
    0x12: "co_cancel",
    0x13: "orphaned",
}

RPC_INTERFACES = {
    "e1af8308-5d1f-11c9-91a4-08002b14a0fa": "EPM (Endpoint Mapper)",
    "4b324fc8-1670-01d3-1278-5a47bf6ee188": "SRVSVC (Server Service)",
    "12345778-1234-abcd-ef00-0123456789ab": "LSARPC (LSA)",
    "12345778-1234-abcd-ef00-0123456789ac": "SAMR (SAM)",
    "367abb81-9844-35f1-ad32-98f038001003": "SVCCTL (Service Control)",
    "6bffd098-a112-3610-9833-46c3f87e345a": "WKSSVC (Workstation)",
    "12345678-1234-abcd-ef00-01234567cffb": "NETLOGON",
    "1ff70682-0a51-30e8-076d-740be8cee98b": "ATSVC (AT Scheduler)",
    "338cd001-2244-31f1-aaaa-900038001003": "WINREG (Remote Registry)",
    "86d35949-83c9-4044-b424-db363231fd0c": "TSCH (Task Scheduler)",
    "e3514235-4b06-11d1-ab04-00c04fc2dcd2": "DRSUAPI (Directory Replication)",
    "3919286a-b10c-11d0-9ba8-00c04fd92ef5": "DSSETUP (LSA DS)",
    "894de0c0-0d55-461c-bb6c-5f3c6f4b4e30": "NTSVCS (PNP / RemoteRegistry)",
    "f6beaff7-1e19-4fbb-9f8f-b89e2018337c": "EVENTLOG (Event Log Remoting)",
    "afa8bd80-7d8a-11c9-bef4-08002b102989": "MGMT (RPC Management)",
    "76f03f96-cdfd-44fc-a22c-64950a001209": "ITaskSchedulerService (TSCH)",
    # Coerced-authentication (NTLM relay) vectors.
    "c681d488-d850-11d0-8c52-00c04fd90f7e": "MS-EFSR (EFSRPC)",
    "df1941c5-fe89-4e79-bf10-463657acf44d": "MS-EFSR (EFSRPC / lsarpc)",
    "12345678-1234-abcd-ef00-0123456789ab": "MS-RPRN (Print Spooler)",
}

# DCE/RPC interfaces abused for remote code execution, persistence, credential
# theft and lateral movement (the named pipes PsExec/Impacket/wmiexec/secretsdump
# bind to). DRSUAPI especially = DCSync (ATT&CK T1003.006); SVCCTL = remote
# service create (T1021.003); ATSVC/TSCH = scheduled task (T1053); WINREG/NTSVCS
# = remote registry (T1112); EVENTLOG = log manipulation (T1070.001).
_RPC_HIGH_RISK_INTERFACES = {
    "367abb81-9844-35f1-ad32-98f038001003": ("SVCCTL (remote service control)", "T1021.003"),
    "1ff70682-0a51-30e8-076d-740be8cee98b": ("ATSVC (scheduled task)", "T1053.002"),
    "86d35949-83c9-4044-b424-db363231fd0c": ("TSCH (scheduled task)", "T1053.005"),
    "76f03f96-cdfd-44fc-a22c-64950a001209": ("TSCH (scheduled task)", "T1053.005"),
    "338cd001-2244-31f1-aaaa-900038001003": ("WINREG (remote registry)", "T1112"),
    "894de0c0-0d55-461c-bb6c-5f3c6f4b4e30": ("NTSVCS (remote registry/PnP)", "T1112"),
    "e3514235-4b06-11d1-ab04-00c04fc2dcd2": ("DRSUAPI (DCSync credential theft)", "T1003.006"),
    "f6beaff7-1e19-4fbb-9f8f-b89e2018337c": ("EVENTLOG (log manipulation)", "T1070.001"),
    # EFSRPC = PetitPotam coerced authentication (NTLM relay). The interface is
    # rarely seen benignly on the wire, so a bind is a strong signal. Both UUIDs
    # are abused (the second is reachable over the lsarpc pipe). T1187.
    "c681d488-d850-11d0-8c52-00c04fd90f7e": ("EFSRPC (PetitPotam coercion)", "T1187"),
    "df1941c5-fe89-4e79-bf10-463657acf44d": ("EFSRPC (PetitPotam coercion)", "T1187"),
}

# The operations that do what a high-risk interface is feared for (from the
# verified opnum map below); the others query or control. An interface
# without a verified map is graded on its bind alone (None).
_RPC_ACTING_OPS: dict[str, tuple[set[str], str]] = {
    "SVCCTL (remote service control)": ({"RCreateServiceW", "RCreateServiceA", "RStartServiceW", "RStartServiceA"},
                                        "T1569.002 Service Execution"),
    "ATSVC (scheduled task)": ({"NetrJobAdd"}, "T1053.002 At"),
    "TSCH (scheduled task)": ({"SchRpcRegisterTask", "SchRpcRun"}, "T1053.005 Scheduled Task"),
    "DRSUAPI (DCSync credential theft)": ({"IDL_DRSGetNCChanges"}, "T1003.006 DCSync"),
    "EFSRPC (PetitPotam coercion)": ({"EfsRpcOpenFileRaw", "EfsRpcEncryptFileSrv", "EfsRpcDecryptFileSrv",
                                      "EfsRpcQueryUsersOnFile"}, "T1187 Forced Authentication"),
}

SAMR_UUID = "12345778-1234-abcd-ef00-0123456789ac"
# MS-SAMR: SamrQueryInformationUser (opnum 36), SamrQueryInformationUser2 (opnum 47)
SAMR_QUERY_USER_OPNUMS = {36, 47}

RPC_OPNUM_MAP: dict[str, dict[int, str]] = {
    # Operation names for the abused interfaces, so the analyst sees the actual
    # tradecraft ("SVCCTL::RCreateServiceW") instead of a bare "opnum 12". Only
    # opnums verified against the MS-protocol specs are mapped — a wrong mapping
    # would be false evidence, worse than showing the raw opnum. UUIDs are
    # lower-case, without version suffix.
    # EPM (MS-RPCE)
    "e1af8308-5d1f-11c9-91a4-08002b14a0fa": {
        3: "ept_map",
        5: "ept_map_auth",
    },
    # SVCCTL / MS-SCMR — remote service control (PsExec). T1543.003 / T1021.003.
    "367abb81-9844-35f1-ad32-98f038001003": {
        12: "RCreateServiceW",
        19: "RStartServiceW",
        24: "RCreateServiceA",
        31: "RStartServiceA",
        2: "RDeleteService",
        1: "RControlService",
    },
    # TSCH / MS-TSCH ITaskSchedulerService — scheduled tasks. T1053.005.
    "86d35949-83c9-4044-b424-db363231fd0c": {
        1: "SchRpcRegisterTask",
        12: "SchRpcRun",
    },
    # ATSVC / MS-TSCH legacy AT interface. T1053.002.
    "1ff70682-0a51-30e8-076d-740be8cee98b": {
        0: "NetrJobAdd",
        1: "NetrJobDel",
        2: "NetrJobEnum",
    },
    # DRSUAPI / MS-DRSR — replication; opnum 3 is the DCSync vector. T1003.006.
    "e3514235-4b06-11d1-ab04-00c04fc2dcd2": {
        0: "DRSBind",
        1: "DRSUnbind",
        2: "IDL_DRSReplicaSync",
        3: "IDL_DRSGetNCChanges",
        4: "IDL_DRSUpdateRefs",
        5: "IDL_DRSReplicaAdd",
        6: "IDL_DRSReplicaDel",
        7: "IDL_DRSReplicaModify",
        8: "IDL_DRSVerifyNames",
        9: "IDL_DRSGetMemberships",
        10: "IDL_DRSInterDomainMove",
        11: "IDL_DRSGetNT4ChangeLog",
        12: "IDL_DRSCrackNames",
        13: "IDL_DRSWriteSPN",
        14: "IDL_DRSRemoveDsServer",
        15: "IDL_DRSRemoveDsDomain",
        16: "IDL_DRSDomainControllerInfo",
        17: "IDL_DRSAddEntry",
        18: "IDL_DRSExecuteKCC",
        19: "IDL_DRSGetReplInfo",
        20: "IDL_DRSAddSidHistory",
        21: "IDL_DRSGetMemberships2",
        22: "IDL_DRSReplicaVerifyObjects",
        23: "IDL_DRSGetObjectExistence",
        24: "IDL_DRSQuerySitesByCost",
        25: "IDL_DRSInitDemotion",
        26: "IDL_DRSReplicaDemotion",
        27: "IDL_DRSFinishDemotion",
        28: "IDL_DRSAddCloneDC",
        29: "IDL_DRSWriteNgcKey",
        30: "IDL_DRSReadNgcKey",
    },
    # SAMR / MS-SAMR — account/group enumeration (T1087.002) + creation.
    "12345778-1234-abcd-ef00-0123456789ac": {
        6: "SamrEnumerateDomainsInSamServer",
        12: "SamrCreateUserInDomain",
        13: "SamrEnumerateUsersInDomain",
        15: "SamrEnumerateAliasesInDomain",
        17: "SamrLookupNamesInDomain",
        36: "SamrQueryInformationUser",
        47: "SamrQueryInformationUser2",
        50: "SamrCreateUser2InDomain",
    },
    # MS-EFSR — PetitPotam coercion; EfsRpcOpenFileRaw (opnum 0) is the classic
    # trigger, the others are equivalent coercion primitives. T1187.
    "c681d488-d850-11d0-8c52-00c04fd90f7e": {
        0: "EfsRpcOpenFileRaw",
        4: "EfsRpcEncryptFileSrv",
        5: "EfsRpcDecryptFileSrv",
        6: "EfsRpcQueryUsersOnFile",
    },
    "df1941c5-fe89-4e79-bf10-463657acf44d": {
        0: "EfsRpcOpenFileRaw",
    },
    # MS-RPRN — PrinterBug coercion opnums (RpcRemoteFindFirstPrinterChange*).
    # Bind alone is NOT flagged high-risk (printing is benign), but naming the
    # opnum surfaces the coercion primitive when it appears. T1187.
    "12345678-1234-abcd-ef00-0123456789ab": {
        62: "RpcRemoteFindFirstPrinterChangeNotification",
        65: "RpcRemoteFindFirstPrinterChangeNotificationEx",
    },
}

HOST_RE = re.compile(r"\b([A-Za-z0-9_.-]{2,64})\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\b")
MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b")
# UNC / named-pipe paths on the wire use a 2-backslash prefix and single-
# backslash separators (\\HOST\share, \\HOST\pipe\svcctl, \\.\pipe\atsvc).
# The separators were previously double-escaped (\\\\ = two literal backslashes
# in regex), so these never matched and admin-share / PsExec pipe attribution
# was dead.
UNC_SHARE_RE = re.compile(r"\\\\([A-Za-z0-9_.-]{1,64})\\([A-Za-z0-9.$_-]{1,64})")
PIPE_REMOTE_RE = re.compile(
    r"\\\\([A-Za-z0-9_.-]{1,64})\\pipe\\([A-Za-z0-9._$-]{1,64})", re.IGNORECASE
)
PIPE_LOCAL_RE = re.compile(r"\\\\\.\\pipe\\([A-Za-z0-9._$-]{1,64})", re.IGNORECASE)
PIPE_GENERIC_RE = re.compile(r"\\pipe\\([A-Za-z0-9._$-]{1,64})", re.IGNORECASE)

SAMR_FULLNAME_STOPWORDS = {
    "administrator",
    "administrators",
    "admin",
    "domain admins",
    "domain users",
    "enterprise admins",
    "authenticated users",
    "anonymous",
    "guest",
    "guests",
    "default",
    "unknown",
}
SAMR_NAME_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z.'-]{0,40}$")

SUSPICIOUS_STRINGS = [
    (
        re.compile(r"powershell|cmd\.exe|wmic|winrs", re.IGNORECASE),
        "Command execution tooling",
    ),
    (
        re.compile(r"mimikatz|cobalt|beacon|meterpreter", re.IGNORECASE),
        "Malware tooling",
    ),
    (
        # `at\s+` matched the English word "at "; restrict to `at \\host`.
        re.compile(r"rundll32|regsvr32|schtasks|\bat\s+\\\\", re.IGNORECASE),
        "Execution/persistence tooling",
    ),
    (re.compile(r"nmap|masscan|sqlmap", re.IGNORECASE), "Recon tooling"),
]


@dataclass(frozen=True)
class RpcConversation:
    client_ip: str
    server_ip: str
    protocol: str
    server_port: int
    packets: int
    bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]


@dataclass(frozen=True)
class RpcArtifact:
    kind: str
    detail: str
    src: str
    dst: str


@dataclass(frozen=True)
class RpcSummary:
    path: Path
    total_packets: int
    rpc_packets: int
    total_bytes: int
    total_messages: int
    unique_clients: int
    unique_servers: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    server_ports: Counter[int]
    protocol_counts: Counter[str]
    pdu_counts: Counter[str]
    interface_counts: Counter[str]
    command_counts: Counter[str]
    share_counts: Counter[str]
    pipe_counts: Counter[str]
    hostname_counts: Counter[str]
    domain_user_counts: Counter[str]
    ip_strings: Counter[str]
    mac_strings: Counter[str]
    plaintext_strings: Counter[str]
    samr_fullnames: list[dict[str, object]]
    conversations: list[RpcConversation]
    detections: list[dict[str, object]]
    anomalies: list[dict[str, object]]
    artifacts: list[RpcArtifact]
    errors: list[str]
    deterministic_checks: dict[str, list[str]]
    threat_hypotheses: list[dict[str, object]]
    benign_context: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    # DRSUAPI sessions (bound, or inferred from the opnum sequence): client,
    # server, operations, whether DRSGetNCChanges was called.
    dcsync_sessions: list[dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "dcsync_sessions": list(self.dcsync_sessions),
            "total_packets": self.total_packets,
            "rpc_packets": self.rpc_packets,
            "total_bytes": self.total_bytes,
            "total_messages": self.total_messages,
            "unique_clients": self.unique_clients,
            "unique_servers": self.unique_servers,
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "server_ports": dict(self.server_ports),
            "protocol_counts": dict(self.protocol_counts),
            "pdu_counts": dict(self.pdu_counts),
            "interface_counts": dict(self.interface_counts),
            "command_counts": dict(self.command_counts),
            "share_counts": dict(self.share_counts),
            "pipe_counts": dict(self.pipe_counts),
            "hostname_counts": dict(self.hostname_counts),
            "domain_user_counts": dict(self.domain_user_counts),
            "ip_strings": dict(self.ip_strings),
            "mac_strings": dict(self.mac_strings),
            "plaintext_strings": dict(self.plaintext_strings),
            "samr_fullnames": list(self.samr_fullnames),
            "conversations": [
                {
                    "client_ip": conv.client_ip,
                    "server_ip": conv.server_ip,
                    "protocol": conv.protocol,
                    "server_port": conv.server_port,
                    "packets": conv.packets,
                    "bytes": conv.bytes,
                    "first_seen": conv.first_seen,
                    "last_seen": conv.last_seen,
                }
                for conv in self.conversations
            ],
            "detections": list(self.detections),
            "anomalies": list(self.anomalies),
            "artifacts": [
                {
                    "kind": item.kind,
                    "detail": item.detail,
                    "src": item.src,
                    "dst": item.dst,
                }
                for item in self.artifacts
            ],
            "errors": list(self.errors),
            "deterministic_checks": {
                key: list(value) for key, value in self.deterministic_checks.items()
            },
            "threat_hypotheses": list(self.threat_hypotheses),
            "benign_context": list(self.benign_context),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
        }


DRSUAPI_UUID = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"
# What secretsdump and mimikatz call on a DCSync: DRSBind, DRSUnbind,
# DRSGetNCChanges, DRSCrackNames, DRSDomainControllerInfo.
_DCSYNC_OPNUMS = frozenset({0, 1, 3, 12, 16})


def _dcsync_opnum_shape(ops: list[int]) -> bool:
    """A DRSUAPI DCSync seen without its bind: DRSBind first, DRSGetNCChanges
    after it, nothing outside the DCSync working set, and a name lookup
    (DRSCrackNames / DRSDomainControllerInfo) among the calls."""
    if len(ops) < 3 or ops[0] != 0 or 3 not in ops[1:]:
        return False
    return set(ops) <= _DCSYNC_OPNUMS and bool({12, 16} & set(ops))


def _rpc_pdu_type(payload: bytes | None) -> Optional[str]:
    if not payload or len(payload) < 16:
        return None
    if payload[0] != 0x05:
        return None
    ptype = payload[2]
    return PDU_TYPE_MAP.get(ptype, f"0x{ptype:02x}")


def _find_rpc_pdu(payload: bytes | None) -> tuple[Optional[str], int]:
    if not payload or len(payload) < 16:
        return None, 0
    direct = _rpc_pdu_type(payload)
    if direct:
        return direct, 0

    idx = payload.find(b"\x05")
    while idx != -1 and idx + 16 <= len(payload):
        minor = payload[idx + 1]
        if minor in (0x00, 0x01):
            ptype = payload[idx + 2]
            if ptype in PDU_TYPE_MAP:
                data_rep = payload[idx + 4 : idx + 8]
                if data_rep in {b"\x10\x00\x00\x00", b"\x00\x00\x00\x10"}:
                    return PDU_TYPE_MAP.get(ptype, f"0x{ptype:02x}"), idx
        idx = payload.find(b"\x05", idx + 1)
    return None, 0


def _lite_not_rpc(record: LitePacket) -> bool:
    """True when the scapy path certainly drops the record, read from its
    bytes: no TCP/UDP layer, or a payload that is empty or holds no DCE/RPC
    PDU. The payload is ``bytes(transport.payload)``: everything from the
    payload's start, Ethernet padding included."""
    l4 = record.lite_l4()
    if l4 is None:
        return True
    if l4 is UNSUPPORTED or l4[5] < 0:
        return False  # only scapy can tell (or build the payload)
    return not _find_rpc_pdu(record.original[l4[7] :])[0]


def _decode_uuid_le(data: bytes) -> Optional[str]:
    if len(data) < 16:
        return None
    try:
        d1, d2, d3 = struct.unpack("<IHH", data[:8])
        d4 = data[8:10]
        d5 = data[10:16]
        return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4.hex()}-{d5.hex()}"
    except Exception:
        return None


def _parse_bind_contexts(payload: bytes | None) -> list[tuple[int, str]]:
    if not payload or len(payload) < 32:
        return []
    if payload[0] != 0x05 or payload[2] not in (0x0B, 0x0E):  # bind, alter_context
        return []
    contexts: list[tuple[int, str]] = []
    try:
        idx = 16
        if idx + 10 > len(payload):
            return []
        idx += 2  # max_xmit
        idx += 2  # max_recv
        idx += 4  # assoc_group
        num_ctx = payload[idx]
        idx += 4  # num_ctx + reserved
        for _ in range(num_ctx):
            if idx + 4 > len(payload):
                break
            context_id = struct.unpack_from("<H", payload, idx)[0]
            idx += 2  # context_id
            num_trans = payload[idx]
            idx += 2  # num_trans + reserved
            if idx + 20 > len(payload):
                break
            uuid = _decode_uuid_le(payload[idx : idx + 16])
            idx += 16
            vers = struct.unpack("<HH", payload[idx : idx + 4])
            idx += 4
            if uuid:
                iface = f"{uuid} v{vers[0]}.{vers[1]}"
                contexts.append((context_id, iface))
            for _t in range(num_trans):
                if idx + 20 > len(payload):
                    break
                idx += 16 + 4
    except Exception:
        return contexts
    return contexts


def _extract_utf16le_strings(payload: bytes, limit: int = 200) -> list[str]:
    # Steps one byte after a pair that is not text: finds strings at odd offsets.
    return extract_utf16le_strings(payload, 4, limit, aligned=False)


def _rpc_strings(payload: bytes, limit: int = 200) -> list[str]:
    """ASCII and UTF-16LE strings of a PDU, de-duplicated, in wire order."""
    if not payload:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for value in extract_ascii_strings(payload, min_len=4, max_len=limit):
        if value not in seen:
            out.append(value)
            seen.add(value)
    for value in _extract_utf16le_strings(payload, limit=limit):
        if value not in seen:
            out.append(value)
            seen.add(value)
    return out


def _rpc_is_little_endian(rpc_payload: bytes) -> bool:
    if len(rpc_payload) < 8:
        return True
    data_rep = rpc_payload[4:8]
    if data_rep == b"\x10\x00\x00\x00":
        return True
    if data_rep == b"\x00\x00\x00\x10":
        return False
    return True


def _rpc_read_u16(payload: bytes, offset: int, le: bool) -> Optional[int]:
    if offset + 2 > len(payload):
        return None
    return struct.unpack_from("<H" if le else ">H", payload, offset)[0]


def _rpc_read_u32(payload: bytes, offset: int, le: bool) -> Optional[int]:
    if offset + 4 > len(payload):
        return None
    return struct.unpack_from("<I" if le else ">I", payload, offset)[0]


def _rpc_stub_data(rpc_payload: bytes, le: bool) -> bytes:
    if len(rpc_payload) < 24:
        return b""
    frag_len = _rpc_read_u16(rpc_payload, 8, le)
    if frag_len is None or frag_len < 24 or frag_len > len(rpc_payload):
        return b""
    auth_len = _rpc_read_u16(rpc_payload, 10, le) or 0
    stub_end = frag_len
    if auth_len:
        auth_trailer_len = 8 + auth_len
        if stub_end < 24 + auth_trailer_len:
            return b""
        stub_end -= auth_trailer_len
    return rpc_payload[24:stub_end]


def _looks_like_samr_fullname(value: str) -> bool:
    cleaned = " ".join(value.strip().split())
    if len(cleaned) < 3 or len(cleaned) > 80:
        return False
    lowered = cleaned.lower()
    if lowered in SAMR_FULLNAME_STOPWORDS:
        return False
    if "\\" in cleaned or "@" in cleaned:
        return False
    if "," in cleaned:
        parts = [part.strip() for part in cleaned.split(",") if part.strip()]
        if len(parts) >= 2 and all(
            SAMR_NAME_TOKEN_RE.match(part) for part in parts[:2]
        ):
            return True
    parts = [part for part in cleaned.split() if part]
    if len(parts) < 2:
        return False
    if not all(SAMR_NAME_TOKEN_RE.match(part) for part in parts[:2]):
        return False
    return True


def _extract_samr_fullnames(payload: bytes) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for value in _extract_utf16le_strings(payload, limit=120):
        cleaned = " ".join(value.strip().split())
        if not cleaned or cleaned in seen:
            continue
        if _looks_like_samr_fullname(cleaned):
            names.append(cleaned)
            seen.add(cleaned)
    return names


def _rpc_beacon(times: list[float]):
    """``utils.beacon_score`` with the RPC view's tighter jitter tolerance."""
    return beacon_score(
        times, min_interval=1.0, max_interval=3600.0, rel_jitter=0.15, abs_jitter_floor=0.0
    )


@memoize_analysis
def analyze_rpc(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> RpcSummary:
    errors: list[str] = []
    if TCP is None and UDP is None:
        errors.append("Scapy IP layers unavailable; install scapy for RPC analysis.")
        return RpcSummary(
            path=path,
            total_packets=0,
            rpc_packets=0,
            total_bytes=0,
            total_messages=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            server_ports=Counter(),
            protocol_counts=Counter(),
            pdu_counts=Counter(),
            interface_counts=Counter(),
            command_counts=Counter(),
            share_counts=Counter(),
            pipe_counts=Counter(),
            hostname_counts=Counter(),
            domain_user_counts=Counter(),
            ip_strings=Counter(),
            mac_strings=Counter(),
            plaintext_strings=Counter(),
            samr_fullnames=[],
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=errors,
            deterministic_checks={},
            threat_hypotheses=[],
            benign_context=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )


    total_packets = 0
    rpc_packets = 0
    total_bytes = 0
    total_messages = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_ports: Counter[int] = Counter()
    protocol_counts: Counter[str] = Counter()
    pdu_counts: Counter[str] = Counter()
    interface_counts: Counter[str] = Counter()
    command_counts: Counter[str] = Counter()
    share_counts: Counter[str] = Counter()
    pipe_counts: Counter[str] = Counter()
    hostname_counts: Counter[str] = Counter()
    domain_user_counts: Counter[str] = Counter()
    ip_strings: Counter[str] = Counter()
    mac_strings: Counter[str] = Counter()
    plaintext_strings: Counter[str] = Counter()
    samr_fullnames: list[dict[str, object]] = []
    samr_seen: set[tuple[str, str, str, int, str]] = set()

    conv_map: dict[tuple[str, str, str, int], dict[str, object]] = {}
    flow_contexts: dict[tuple[str, str, str, int], dict[int, str]] = {}
    artifacts: list[RpcArtifact] = []
    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []
    high_risk_iface_use: dict[tuple[str, str], set[str]] = defaultdict(set)
    # (interface, technique) -> "client -> server" -> operations called
    risky_ops: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    pending_calls: dict[tuple[str, str, str, int, int], dict[str, object]] = {}
    drs_ops: dict[tuple[str, str, str, int], list[int]] = defaultdict(list)
    unbound_ops: dict[tuple[str, str, str, int], list[int]] = defaultdict(list)

    dst_by_src: dict[str, set[str]] = defaultdict(set)
    request_times: dict[tuple[str, str], list[float]] = defaultdict(list)
    response_bytes: Counter[tuple[str, str]] = Counter()
    request_bytes: Counter[tuple[str, str]] = Counter()
    bind_failures: Counter[str] = Counter()

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len
            ts = safe_float(getattr(pkt, "time", None))
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts

            src_ip, dst_ip = extract_packet_endpoints(pkt)

            if not src_ip or not dst_ip:
                continue

            if type(pkt) is LitePacket:
                if _lite_not_rpc(pkt):
                    continue
                pkt = pkt.materialize()

            proto = None
            sport = None
            dport = None
            payload = None

            if TCP is not None and pkt.haslayer(TCP):  # type: ignore[truthy-bool]
                tcp_layer = pkt[TCP]  # type: ignore[index]
                proto = "TCP"
                sport = int(getattr(tcp_layer, "sport", 0) or 0)
                dport = int(getattr(tcp_layer, "dport", 0) or 0)
                try:
                    payload = bytes(tcp_layer.payload)
                except Exception:
                    payload = None
            elif UDP is not None and pkt.haslayer(UDP):  # type: ignore[truthy-bool]
                udp_layer = pkt[UDP]  # type: ignore[index]
                proto = "UDP"
                sport = int(getattr(udp_layer, "sport", 0) or 0)
                dport = int(getattr(udp_layer, "dport", 0) or 0)
                try:
                    payload = bytes(udp_layer.payload)
                except Exception:
                    payload = None

            if not proto or not payload:
                continue

            pdu_type, pdu_offset = _find_rpc_pdu(payload)
            if not pdu_type and sport not in RPC_PORTS and dport not in RPC_PORTS:
                continue
            if not pdu_type:
                continue

            rpc_payload = payload[pdu_offset:] if pdu_offset < len(payload) else payload
            rpc_packets += 1
            total_messages += 1
            protocol_counts[proto] += 1
            pdu_counts[pdu_type] += 1
            le = _rpc_is_little_endian(rpc_payload)
            call_id = (
                _rpc_read_u32(rpc_payload, 12, le) if len(rpc_payload) >= 16 else None
            )
            is_response = pdu_type in RESPONSE_PDU_TYPES
            if is_response:
                client_ip = dst_ip
                server_ip = src_ip
                server_port = sport
            else:
                client_ip = src_ip
                server_ip = dst_ip
                server_port = dport
            server_port = int(server_port or 0)

            server_ports[server_port] += 1
            client_counts[client_ip] += 1
            server_counts[server_ip] += 1
            if not is_response:
                dst_by_src[client_ip].add(server_ip)
                if ts is not None:
                    request_times[(client_ip, server_ip)].append(ts)

            flow_key = (client_ip, server_ip)
            if is_response:
                response_bytes[flow_key] += pkt_len
            else:
                request_bytes[flow_key] += pkt_len
            if pdu_type == "bind_nak":
                bind_failures[client_ip] += 1

            conv_key = (client_ip, server_ip, proto, int(server_port))
            conv = conv_map.get(conv_key)
            if conv is None:
                conv = {"packets": 0, "bytes": 0, "first_seen": ts, "last_seen": ts}
                conv_map[conv_key] = conv
            conv["packets"] = int(conv["packets"]) + 1
            conv["bytes"] = int(conv["bytes"]) + pkt_len
            if ts is not None:
                if conv["first_seen"] is None or ts < conv["first_seen"]:
                    conv["first_seen"] = ts
                if conv["last_seen"] is None or ts > conv["last_seen"]:
                    conv["last_seen"] = ts

            if pdu_type in ("bind", "alter_context"):
                contexts = _parse_bind_contexts(rpc_payload)
                if contexts:
                    context_map = flow_contexts.setdefault(conv_key, {})
                    for context_id, iface in contexts:
                        context_map[context_id] = iface
                        uuid = iface.split(" ", 1)[0]
                        label = RPC_INTERFACES.get(uuid)
                        display = f"{label} ({iface})" if label else iface
                        interface_counts[display] += 1
                        if label:
                            artifacts.append(
                                RpcArtifact(
                                    kind="interface",
                                    detail=f"{label} ({iface})",
                                    src=client_ip,
                                    dst=server_ip,
                                )
                            )
                        risk = _RPC_HIGH_RISK_INTERFACES.get(uuid.lower())
                        if risk:
                            high_risk_iface_use[(risk[0], risk[1])].add(
                                f"{client_ip} -> {server_ip}"
                            )

            if pdu_type == "request" and len(rpc_payload) >= 24:
                context_id = _rpc_read_u16(rpc_payload, 20, le) or 0
                opnum = _rpc_read_u16(rpc_payload, 22, le) or 0
                iface = flow_contexts.get(conv_key, {}).get(context_id)
                iface_uuid = iface.split(" ", 1)[0] if iface else None
                if iface_uuid == DRSUAPI_UUID:
                    drs_ops[conv_key].append(opnum)
                elif iface is None:
                    unbound_ops[conv_key].append(opnum)
                label = RPC_INTERFACES.get(iface_uuid or "", None)
                op_map = RPC_OPNUM_MAP.get(iface_uuid or "", {})
                op_name = op_map.get(opnum)
                risk = _RPC_HIGH_RISK_INTERFACES.get((iface_uuid or "").lower())
                if risk:
                    risky_ops[(risk[0], risk[1])][f"{client_ip} -> {server_ip}"].add(op_name or f"opnum {opnum}")
                if op_name:
                    command = f"{label or iface_uuid or 'RPC'}::{op_name}"
                elif iface:
                    command = f"{label or iface} opnum {opnum}"
                else:
                    command = f"opnum {opnum}"
                command_counts[command] += 1
                if (
                    call_id is not None
                    and iface_uuid == SAMR_UUID
                    and opnum in SAMR_QUERY_USER_OPNUMS
                ):
                    key = (client_ip, server_ip, proto, int(server_port), call_id)
                    pending_calls[key] = {"opnum": opnum}
                    if len(pending_calls) > 2048:
                        pending_calls.clear()

            if pdu_type == "response" and call_id is not None:
                key = (client_ip, server_ip, proto, int(server_port), call_id)
                pending = pending_calls.pop(key, None)
                if pending and int(pending.get("opnum", -1)) in SAMR_QUERY_USER_OPNUMS:
                    stub_data = _rpc_stub_data(rpc_payload, le)
                    for full_name in _extract_samr_fullnames(stub_data):
                        samr_key = (
                            full_name.lower(),
                            server_ip,
                            client_ip,
                            int(server_port),
                            proto,
                        )
                        if samr_key in samr_seen:
                            continue
                        samr_seen.add(samr_key)
                        samr_fullnames.append(
                            {
                                "full_name": full_name,
                                "src_ip": server_ip,
                                "dst_ip": client_ip,
                                "protocol": proto,
                                "server_port": int(server_port),
                                "opnum": int(pending.get("opnum", -1)),
                            }
                        )

            if pdu_offset > 0 and (sport == 445 or dport == 445):
                artifacts.append(
                    RpcArtifact(
                        kind="rpc_over_smb",
                        detail=f"DCE/RPC header at offset {pdu_offset} ({pdu_type})",
                        src=client_ip,
                        dst=server_ip,
                    )
                )

            for item in _rpc_strings(payload, limit=200):
                plaintext_strings[item] += 1
                if HOST_RE.fullmatch(item) and len(item) <= 64:
                    hostname_counts[item] += 1
                for match in domain_user_pairs(item):
                    domain_user_counts[f"{match[0]}\\{match[1]}"] += 1
                for match in IP_RE.findall(item):
                    ip_strings[match] += 1
                for match in IPV6_RE.findall(item):
                    try:
                        ipaddress.ip_address(match)
                    except Exception:
                        continue
                    ip_strings[match] += 1
                for match in MAC_RE.findall(item):
                    mac_strings[match] += 1
                pipe_names: set[str] = set()
                pipe_paths: set[str] = set()
                for match in UNC_SHARE_RE.finditer(item):
                    server = match.group(1)
                    share = match.group(2)
                    if share.lower() == "pipe":
                        continue
                    share_path = f"\\\\{server}\\{share}"
                    share_counts[share_path] += 1
                    artifacts.append(
                        RpcArtifact(
                            kind="share", detail=share_path, src=src_ip, dst=dst_ip
                        )
                    )
                for match in PIPE_REMOTE_RE.finditer(item):
                    pipe_path = f"\\\\{match.group(1)}\\pipe\\{match.group(2)}"
                    if pipe_path not in pipe_paths:
                        pipe_counts[pipe_path] += 1
                        artifacts.append(
                            RpcArtifact(
                                kind="pipe", detail=pipe_path, src=src_ip, dst=dst_ip
                            )
                        )
                        pipe_paths.add(pipe_path)
                        pipe_names.add(match.group(2).lower())
                for match in PIPE_LOCAL_RE.finditer(item):
                    pipe_path = f"\\\\.\\pipe\\{match.group(1)}"
                    if pipe_path not in pipe_paths:
                        pipe_counts[pipe_path] += 1
                        artifacts.append(
                            RpcArtifact(
                                kind="pipe", detail=pipe_path, src=src_ip, dst=dst_ip
                            )
                        )
                        pipe_paths.add(pipe_path)
                        pipe_names.add(match.group(1).lower())
                for match in PIPE_GENERIC_RE.finditer(item):
                    if match.group(1).lower() in pipe_names:
                        continue
                    pipe_path = f"\\pipe\\{match.group(1)}"
                    if pipe_path not in pipe_paths:
                        pipe_counts[pipe_path] += 1
                        artifacts.append(
                            RpcArtifact(
                                kind="pipe", detail=pipe_path, src=src_ip, dst=dst_ip
                            )
                        )
                        pipe_paths.add(pipe_path)
                for pattern, reason in SUSPICIOUS_STRINGS:
                    if pattern.search(item):
                        detections.append(
                            {
                                "severity": "warning",
                                "summary": f"Suspicious RPC content: {reason}",
                                "details": f"{src_ip}->{dst_ip} {item[:120]}",
                                "source": "RPC",
                            }
                        )
    except Exception as exc:
        errors.append(str(exc))

    # Requests whose bind is not in the capture (it started mid-session) carry
    # no interface; a DRSUAPI DCSync is still recognisable by its opnums,
    # which travel in clear text even when the stubs are sealed.
    drs_label = RPC_INTERFACES[DRSUAPI_UUID]
    drs_names = RPC_OPNUM_MAP[DRSUAPI_UUID]
    inferred_drs: set[tuple[str, str, str, int]] = set()
    for conv_key, ops in unbound_ops.items():
        if not _dcsync_opnum_shape(ops):
            continue
        inferred_drs.add(conv_key)
        drs_ops[conv_key].extend(ops)
        for op in ops:
            generic = f"opnum {op}"
            command_counts[generic] -= 1
            if command_counts[generic] <= 0:
                del command_counts[generic]
            command_counts[f"{drs_label}::{drs_names[op]}"] += 1
        interface_counts[f"{drs_label} (inferred from opnums; bind not captured)"] += 1
        risk = _RPC_HIGH_RISK_INTERFACES[DRSUAPI_UUID]
        high_risk_iface_use[(risk[0], risk[1])].add(f"{conv_key[0]} -> {conv_key[1]}")

    dcsync_sessions: list[dict[str, object]] = []
    for conv_key, ops in sorted(drs_ops.items()):
        client, server, proto_name, port = conv_key
        conv = conv_map.get(conv_key, {})
        dcsync_sessions.append({
            "client": client, "server": server, "protocol": proto_name, "server_port": port,
            "operations": [drs_names.get(op, f"opnum {op}") for op in ops],
            "replication": 3 in ops,
            "inferred": conv_key in inferred_drs,
            "first_seen": conv.get("first_seen"), "last_seen": conv.get("last_seen"),
            "packets": int(conv.get("packets", 0) or 0), "bytes": int(conv.get("bytes", 0) or 0),
        })
    replicated = [d for d in dcsync_sessions if d["replication"]]
    if replicated:
        flows = ", ".join(f"{d['client']} -> {d['server']}:{d['server_port']}" for d in replicated[:5])
        inferred_count = sum(1 for d in replicated if d["inferred"])
        detections.append({
            "severity": "high",
            "summary": "DCSync: directory replication (DRSGetNCChanges) requested",
            "details": (
                f"{len(replicated)} DRSUAPI session(s) pulled replication data: {flows}"
                + (f"; {inferred_count} identified from the DRSUAPI opnum sequence (bind not in the capture, stubs sealed)"
                   if inferred_count else "")
                + ". Unless the client is a domain controller this is credential theft (secretsdump / mimikatz lsadump::dcsync)."
            ),
            "source": "RPC",
            "mitre": "T1003.006",
            "src": replicated[0]["client"],
            "dst": replicated[0]["server"],
            "ts": replicated[0]["first_seen"],
        })

    for (iface_label, attack_id), pairs in high_risk_iface_use.items():
        if attack_id == "T1003.006" and replicated:
            continue  # the replication finding above says more
        ops_by_flow = risky_ops.get((iface_label, attack_id)) or {}
        acting, technique = _RPC_ACTING_OPS.get(iface_label, (None, ""))
        acted = {flow: sorted(ops & acting) for flow, ops in ops_by_flow.items() if acting and ops & acting}
        seen_ops = sorted({op for ops in ops_by_flow.values() for op in ops})
        if acted:
            flow, ops = sorted(acted.items())[0]
            detections.append(
                {
                    "severity": "high",
                    "summary": f"{iface_label.split(' (')[0]} {', '.join(ops)} called",
                    "details": (
                        f"{', '.join(ops)} over {iface_label} on {len(acted)} flow(s): "
                        f"{', '.join(sorted(acted)[:5])}. This is what PsExec / Impacket / secretsdump-style "
                        "tooling does -- confirm it is authorized administration."
                    ),
                    "source": "RPC",
                    "mitre": technique or attack_id,
                    "src": flow.split(" -> ")[0],
                    "dst": flow.split(" -> ")[1],
                }
            )
            continue
        sample = ", ".join(sorted(pairs)[:5])
        if acting is not None and seen_ops:
            # A mapped interface whose calls were all queries or controls:
            # bound for what domain members and admin tools do every day.
            detections.append(
                {
                    "severity": "info",
                    "summary": f"{iface_label.split(' (')[0]} bound: queries only",
                    "details": f"{', '.join(seen_ops[:6])} over {len(pairs)} flow(s): {sample}; none of "
                               f"{', '.join(sorted(acting))} was called.",
                    "source": "RPC",
                }
            )
            continue
        severity = "warning"
        detections.append(
            {
                "severity": severity,
                "summary": f"High-risk DCE/RPC interface: {iface_label}",
                "details": (
                    f"Bind to {iface_label} ({attack_id}) over {len(pairs)} "
                    f"flow(s): {sample}; {'no operation on it was captured' if not seen_ops else 'operations: ' + ', '.join(seen_ops[:6])}. "
                    "This interface is used by remote-exec / lateral-movement / credential-theft tooling "
                    "(PsExec, Impacket, secretsdump) — confirm it is authorized admin activity."
                ),
                "source": "RPC",
            }
        )

    for src, dsts in dst_by_src.items():
        if len(dsts) >= 20:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "RPC scanning/probing detected",
                    "details": f"{src} contacted {len(dsts)} RPC endpoints.",
                    "source": "RPC",
                }
            )

    for src, count in bind_failures.items():
        if count >= 10:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "RPC bind failures spike",
                    "details": f"{src} saw {count} bind_nak responses.",
                    "source": "RPC",
                }
            )

    for flow, times in request_times.items():
        score = _rpc_beacon(times)
        if score:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "RPC beaconing suspected",
                    "details": f"{flow[0]}->{flow[1]} avg {score['avg']:.1f}s interval.",
                    "source": "RPC",
                }
            )

    for flow, resp_bytes in response_bytes.items():
        req_bytes = request_bytes.get(flow, 1)
        if resp_bytes > 50_000 and resp_bytes > req_bytes * 5:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "RPC data exfiltration suspected",
                    "details": f"{flow[0]}->{flow[1]} response bytes {resp_bytes}.",
                    "source": "RPC",
                }
            )

    deterministic_checks: dict[str, list[str]] = {
        "rpc_scanning_fanout": [],
        "rpc_bind_failure_burst": [],
        "rpc_public_exposure": [],
        "rpc_lateral_tooling": [],
        "rpc_samr_enum_activity": [],
        "rpc_admin_share_or_pipe_access": [],
        "rpc_beaconing_pattern": [],
        "rpc_data_asymmetry_exfil": [],
    }
    threat_hypotheses: list[dict[str, object]] = []
    benign_context: list[str] = []

    for src, dsts in dst_by_src.items():
        if len(dsts) >= 10:
            deterministic_checks["rpc_scanning_fanout"].append(
                f"{src} contacted {len(dsts)} unique RPC endpoints"
            )

    for src, count in bind_failures.items():
        if count >= 5:
            deterministic_checks["rpc_bind_failure_burst"].append(
                f"{src} received {count} bind_nak responses"
            )

    for server_ip, count in server_counts.items():
        if _is_public_ip(server_ip):
            deterministic_checks["rpc_public_exposure"].append(
                f"Public RPC server endpoint {server_ip} traffic_count={int(count)}"
            )
    for client_ip, count in client_counts.items():
        if _is_public_ip(client_ip):
            deterministic_checks["rpc_public_exposure"].append(
                f"Public RPC client endpoint {client_ip} traffic_count={int(count)}"
            )

    for cmd, count in command_counts.items():
        lower = str(cmd).lower()
        if (
            any(
                token in lower for token in ("svcctl", "atsvc", "opnum", "ept_map_auth")
            )
            and int(count) > 0
        ):
            deterministic_checks["rpc_lateral_tooling"].append(
                f"RPC command/tooling indicator {cmd} count={int(count)}"
            )
    if samr_fullnames:
        deterministic_checks["rpc_samr_enum_activity"].append(
            f"SAMR fullname extraction results={len(samr_fullnames)}"
        )

    for share, count in share_counts.most_common(20):
        if str(share).split("\\")[-1].endswith("$"):
            deterministic_checks["rpc_admin_share_or_pipe_access"].append(
                f"Administrative share access {share} count={int(count)}"
            )
    for pipe, count in pipe_counts.most_common(25):
        if any(
            token in str(pipe).lower()
            for token in ("svcctl", "samr", "lsarpc", "winreg", "atsvc")
        ):
            deterministic_checks["rpc_admin_share_or_pipe_access"].append(
                f"Administrative named pipe {pipe} count={int(count)}"
            )

    for flow, times in request_times.items():
        score = _rpc_beacon(times)
        if score:
            deterministic_checks["rpc_beaconing_pattern"].append(
                f"{flow[0]}->{flow[1]} periodic RPC avg={score['avg']:.1f}s stddev={score['stddev']:.1f}s"
            )

    for flow, resp_bytes in response_bytes.items():
        req_bytes = request_bytes.get(flow, 1)
        if resp_bytes > 100_000 and resp_bytes > req_bytes * 5:
            deterministic_checks["rpc_data_asymmetry_exfil"].append(
                f"{flow[0]}->{flow[1]} rpc response_bytes={int(resp_bytes)} request_bytes={int(req_bytes)}"
            )

    if (
        deterministic_checks["rpc_scanning_fanout"]
        and deterministic_checks["rpc_bind_failure_burst"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "RPC reconnaissance or endpoint mapper spray with failed bind negotiation",
                "confidence": "high",
                "evidence": len(deterministic_checks["rpc_scanning_fanout"])
                + len(deterministic_checks["rpc_bind_failure_burst"]),
            }
        )
    if (
        deterministic_checks["rpc_admin_share_or_pipe_access"]
        and deterministic_checks["rpc_lateral_tooling"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Lateral movement using administrative RPC shares/pipes and service-control interfaces",
                "confidence": "high",
                "evidence": len(deterministic_checks["rpc_admin_share_or_pipe_access"])
                + len(deterministic_checks["rpc_lateral_tooling"]),
            }
        )
    if deterministic_checks["rpc_samr_enum_activity"]:
        threat_hypotheses.append(
            {
                "hypothesis": "Identity discovery via SAMR user-information enumeration",
                "confidence": "medium",
                "evidence": len(deterministic_checks["rpc_samr_enum_activity"]),
            }
        )
    if deterministic_checks["rpc_public_exposure"]:
        threat_hypotheses.append(
            {
                "hypothesis": "RPC control surface exposed to public network paths",
                "confidence": "medium",
                "evidence": len(deterministic_checks["rpc_public_exposure"]),
            }
        )

    if not deterministic_checks["rpc_scanning_fanout"]:
        benign_context.append("No large RPC endpoint fan-out scan pattern observed")
    if not deterministic_checks["rpc_bind_failure_burst"]:
        benign_context.append("No substantial RPC bind_nak failure burst observed")
    if not deterministic_checks["rpc_data_asymmetry_exfil"]:
        benign_context.append(
            "No strong response-heavy RPC byte asymmetry chain observed"
        )

    conversations: list[RpcConversation] = []
    for (src, dst, proto, port), data in conv_map.items():
        conversations.append(
            RpcConversation(
                client_ip=src,
                server_ip=dst,
                protocol=proto,
                server_port=port,
                packets=int(data["packets"]),
                bytes=int(data["bytes"]),
                first_seen=data.get("first_seen"),
                last_seen=data.get("last_seen"),
            )
        )
    conversations.sort(
        key=lambda c: (-c.packets, c.client_ip, c.server_ip, c.server_port, c.protocol)
    )

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    return RpcSummary(
        path=path,
        total_packets=total_packets,
        rpc_packets=rpc_packets,
        total_bytes=total_bytes,
        total_messages=total_messages,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        server_ports=server_ports,
        protocol_counts=protocol_counts,
        pdu_counts=pdu_counts,
        interface_counts=interface_counts,
        command_counts=command_counts,
        share_counts=share_counts,
        pipe_counts=pipe_counts,
        hostname_counts=hostname_counts,
        domain_user_counts=domain_user_counts,
        ip_strings=ip_strings,
        mac_strings=mac_strings,
        plaintext_strings=plaintext_strings,
        samr_fullnames=samr_fullnames,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        deterministic_checks={k: v[:80] for k, v in deterministic_checks.items()},
        threat_hypotheses=threat_hypotheses[:24],
        benign_context=benign_context[:24],
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        dcsync_sessions=dcsync_sessions,
    )


def merge_rpc_summaries(summaries: Iterable[RpcSummary]) -> RpcSummary:
    summary_list = list(summaries)
    if not summary_list:
        return RpcSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            rpc_packets=0,
            total_bytes=0,
            total_messages=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            server_ports=Counter(),
            protocol_counts=Counter(),
            pdu_counts=Counter(),
            interface_counts=Counter(),
            command_counts=Counter(),
            share_counts=Counter(),
            pipe_counts=Counter(),
            hostname_counts=Counter(),
            domain_user_counts=Counter(),
            ip_strings=Counter(),
            mac_strings=Counter(),
            plaintext_strings=Counter(),
            samr_fullnames=[],
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=[],
            deterministic_checks={},
            threat_hypotheses=[],
            benign_context=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=0.0,
        )

    total_packets = 0
    rpc_packets = 0
    total_bytes = 0
    total_messages = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds = 0.0

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_ports: Counter[int] = Counter()
    protocol_counts: Counter[str] = Counter()
    pdu_counts: Counter[str] = Counter()
    interface_counts: Counter[str] = Counter()
    command_counts: Counter[str] = Counter()
    share_counts: Counter[str] = Counter()
    pipe_counts: Counter[str] = Counter()
    hostname_counts: Counter[str] = Counter()
    domain_user_counts: Counter[str] = Counter()
    ip_strings: Counter[str] = Counter()
    mac_strings: Counter[str] = Counter()
    plaintext_strings: Counter[str] = Counter()
    samr_fullnames: list[dict[str, object]] = []
    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []
    artifacts: list[RpcArtifact] = []
    errors: list[str] = []
    deterministic_checks: dict[str, list[str]] = defaultdict(list)
    threat_hypotheses: list[dict[str, object]] = []
    benign_context: list[str] = []

    conv_map: dict[tuple[str, str, str, int], dict[str, object]] = {}
    det_seen: set[tuple[str, str, str]] = set()
    err_seen: set[str] = set()

    for summary in summary_list:
        total_packets += summary.total_packets
        rpc_packets += summary.rpc_packets
        total_bytes += summary.total_bytes
        total_messages += summary.total_messages
        if summary.first_seen is not None:
            if first_seen is None or summary.first_seen < first_seen:
                first_seen = summary.first_seen
        if summary.last_seen is not None:
            if last_seen is None or summary.last_seen > last_seen:
                last_seen = summary.last_seen
        if summary.duration_seconds is not None:
            duration_seconds += summary.duration_seconds

        client_counts.update(summary.client_counts)
        server_counts.update(summary.server_counts)
        server_ports.update(summary.server_ports)
        protocol_counts.update(summary.protocol_counts)
        pdu_counts.update(summary.pdu_counts)
        interface_counts.update(summary.interface_counts)
        command_counts.update(summary.command_counts)
        share_counts.update(summary.share_counts)
        pipe_counts.update(summary.pipe_counts)
        hostname_counts.update(summary.hostname_counts)
        domain_user_counts.update(summary.domain_user_counts)
        ip_strings.update(summary.ip_strings)
        mac_strings.update(summary.mac_strings)
        plaintext_strings.update(summary.plaintext_strings)
        samr_fullnames.extend(getattr(summary, "samr_fullnames", []) or [])

        for item in summary.detections:
            key = (
                str(item.get("severity", "")),
                str(item.get("summary", "")),
                str(item.get("details", "")),
            )
            if key in det_seen:
                continue
            det_seen.add(key)
            detections.append(item)
        anomalies.extend(summary.anomalies)
        artifacts.extend(summary.artifacts)
        checks = getattr(summary, "deterministic_checks", {}) or {}
        if isinstance(checks, dict):
            for key, values in checks.items():
                for value in list(values or []):
                    text = str(value).strip()
                    if text and text not in deterministic_checks[key]:
                        deterministic_checks[key].append(text)
        for item in list(getattr(summary, "threat_hypotheses", []) or []):
            if item not in threat_hypotheses:
                threat_hypotheses.append(item)
        for item in list(getattr(summary, "benign_context", []) or []):
            text = str(item).strip()
            if text and text not in benign_context:
                benign_context.append(text)
        for err in summary.errors:
            if err in err_seen:
                continue
            err_seen.add(err)
            errors.append(err)

        for conv in summary.conversations:
            key = (conv.client_ip, conv.server_ip, conv.protocol, conv.server_port)
            current = conv_map.get(key)
            if current is None:
                conv_map[key] = {
                    "packets": conv.packets,
                    "bytes": conv.bytes,
                    "first_seen": conv.first_seen,
                    "last_seen": conv.last_seen,
                }
                continue
            current["packets"] = int(current["packets"]) + conv.packets
            current["bytes"] = int(current["bytes"]) + conv.bytes
            if conv.first_seen is not None and (
                current["first_seen"] is None or conv.first_seen < current["first_seen"]
            ):
                current["first_seen"] = conv.first_seen
            if conv.last_seen is not None and (
                current["last_seen"] is None or conv.last_seen > current["last_seen"]
            ):
                current["last_seen"] = conv.last_seen

    conversations = [
        RpcConversation(
            client_ip=key[0],
            server_ip=key[1],
            protocol=key[2],
            server_port=key[3],
            packets=int(val["packets"]),
            bytes=int(val["bytes"]),
            first_seen=val.get("first_seen"),
            last_seen=val.get("last_seen"),
        )
        for key, val in conv_map.items()
    ]
    conversations.sort(
        key=lambda c: (-c.packets, c.client_ip, c.server_ip, c.server_port, c.protocol)
    )

    # The rolled-up duration is the window the merged report spans (min
    # first_seen to max last_seen), as the base summary does; summing the
    # per-capture durations made one report show two different durations for
    # the same inputs, and undercounted every rate derived from it.
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, float(last_seen) - float(first_seen))
    return RpcSummary(
        path=Path(f"ALL_PCAPS_{len(summary_list)}"),
        total_packets=total_packets,
        rpc_packets=rpc_packets,
        total_bytes=total_bytes,
        total_messages=total_messages,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        server_ports=server_ports,
        protocol_counts=protocol_counts,
        pdu_counts=pdu_counts,
        interface_counts=interface_counts,
        command_counts=command_counts,
        share_counts=share_counts,
        pipe_counts=pipe_counts,
        hostname_counts=hostname_counts,
        domain_user_counts=domain_user_counts,
        ip_strings=ip_strings,
        mac_strings=mac_strings,
        plaintext_strings=plaintext_strings,
        samr_fullnames=samr_fullnames,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        deterministic_checks={
            key: values[:80] for key, values in deterministic_checks.items()
        },
        threat_hypotheses=threat_hypotheses[:24],
        benign_context=benign_context[:24],
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        dcsync_sessions=[d for summary in summary_list for d in (getattr(summary, "dcsync_sessions", None) or [])],
    )
