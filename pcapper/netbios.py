from __future__ import annotations


import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

try:
    from scapy.layers.inet import TCP, UDP
    from scapy.layers.l2 import Ether
    from scapy.layers.netbios import (
        NBNSNodeStatusResponse,
        NBNSQueryRequest,
        NBNSQueryResponse,
    )
    from scapy.packet import Raw
except ImportError:
    # Use raw parsing if imports fail or layers missing
    TCP = UDP = Raw = None
    NBNSQueryRequest = NBNSQueryResponse = NBNSNodeStatusResponse = None

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .textscan import SuffixedRun
from .utils import extract_packet_endpoints, memoize_analysis, safe_float, packet_length
from .utils import is_public_ip as _is_public_ip

# NetBIOS Suffix Types commonly seen
SUFFIX_MAP = {
    0x00: "Workstation/Service",
    0x03: "Messenger Service",
    0x06: "RAS Server Service",
    0x1B: "Domain Master Browser",
    0x1C: "Domain Controllers",
    0x1D: "Master Browser",
    0x1E: "Browser Service Elections",
    0x1F: "NetDDE Service",
    0x20: "File Server Service",
    0x21: "RAS Client Service",
    0xDC: "Domain Controller",
    0xE0: "Master Browser",
}

NBNS_RCODE_MAP = {
    0: "NoError",
    1: "FormErr",
    2: "ServFail",
    3: "NXDomain",
    4: "NotImp",
    5: "Refused",
}

SMB2_CMD_MAP = {
    0x00: "Negotiate",
    0x01: "Session Setup",
    0x02: "Logoff",
    0x03: "Tree Connect",
    0x04: "Tree Disconnect",
    0x05: "Create",
    0x06: "Close",
    0x07: "Flush",
    0x08: "Read",
    0x09: "Write",
    0x0A: "Lock",
    0x0B: "Ioctl",
    0x0C: "Cancel",
    0x0D: "Echo",
    0x0E: "Query Dir",
    0x0F: "Change Notify",
    0x10: "Query Info",
    0x11: "Set Info",
    0x12: "Oplock Break",
}

SMB1_CMD_MAP = {
    0x72: "Negotiate",
    0x73: "Session Setup",
    0x75: "Tree Connect",
    0xA2: "NT Create",
    0x2D: "Open",
    0x2E: "Read",
    0x2F: "Write",
}

SUSPICIOUS_SMB_TOKENS = {
    "Write",
    "Set Info",
    "Ioctl",
    "Create",
    "Tree Connect",
    "Session Setup",
}

HIGH_RISK_NBNS_CODES = {"Refused", "ServFail", "FormErr"}

# Well-known NetBIOS group / browser names that many hosts legitimately answer,
# so multiple responders is normal (not NBNS poisoning).
_NBNS_GROUP_NAMES = {
    "WORKGROUP",
    "MSHOME",
    "MSBROWSE",
    "__MSBROWSE__",
    "\x01\x02__MSBROWSE__\x02",
}

# --- Browser (MS-BRWS) protocol: Mailslot \MAILSLOT\BROWSE command opcodes. ---
BROWSER_CMD_MAP = {
    0x01: "Host Announcement",
    0x02: "Announcement Request",
    0x08: "Request Election",
    0x09: "Get Backup List Request",
    0x0A: "Get Backup List Response",
    0x0B: "Become Backup Browser",
    0x0C: "Domain/Workgroup Announcement",
    0x0D: "Master Announcement",
    0x0E: "Reset Browser State",
    0x0F: "Local Master Announcement",
}
# SV_TYPE_* server-type bitfield (MS-BRWS / lmserver.h). Little-endian 4 bytes.
# (bit value, short label, is a "role" worth surfacing in triage).
SV_TYPE_FLAGS = [
    (0x00000001, "Workstation"),
    (0x00000002, "Server"),
    (0x00000004, "SQL Server"),
    (0x00000008, "Domain Controller (PDC)"),
    (0x00000010, "Backup Domain Controller"),
    (0x00000020, "Time Source"),
    (0x00000040, "Apple/AFP Server"),
    (0x00000080, "Novell Server"),
    (0x00000100, "Domain Member Server"),
    (0x00000200, "Print Queue Server"),
    (0x00000400, "Dial-in Server"),
    (0x00000800, "Xenix/Unix Server"),
    (0x00001000, "NT Workstation"),
    (0x00002000, "Windows for Workgroups"),
    (0x00004000, "MFPN Server"),
    (0x00008000, "NT Server"),
    (0x00010000, "Potential Browser"),
    (0x00020000, "Backup Browser"),
    (0x00040000, "Master Browser"),
    (0x00080000, "Domain Master Browser"),
    (0x00100000, "OSF/1 Server"),
    (0x00200000, "VMS Server"),
    (0x00400000, "Windows 9x"),
    (0x00800000, "DFS Root"),
    (0x01000000, "NT Cluster"),
    (0x02000000, "Terminal Server"),
    (0x04000000, "NT Cluster VS"),
    (0x10000000, "DCE/DSS Directory"),
    (0x20000000, "Alternate Transport"),
    (0x40000000, "Local List Only"),
    (0x80000000, "Domain Enum"),
]
# Roles that identify high-value / directory infrastructure (triage priority).
_HIGH_VALUE_SV_TYPE = {
    0x00000008: "Domain Controller (PDC)",
    0x00000010: "Backup Domain Controller",
    0x00000004: "SQL Server",
    0x00040000: "Master Browser",
    0x00080000: "Domain Master Browser",
}
_MASTER_BROWSER_BITS = 0x00040000 | 0x00080000
_DC_BITS = 0x00000008 | 0x00000010

# Windows OS version (major.minor from browser announcement) -> product name.
OS_VERSION_MAP = {
    (3, 51): "Windows NT 3.51",
    (4, 0): "Windows NT 4.0 / 9x",
    (5, 0): "Windows 2000",
    (5, 1): "Windows XP",
    (5, 2): "Windows Server 2003 / XP x64",
    (6, 0): "Windows Vista / Server 2008",
    (6, 1): "Windows 7 / Server 2008 R2",
    (6, 2): "Windows 8 / Server 2012",
    (6, 3): "Windows 8.1 / Server 2012 R2",
    (10, 0): "Windows 10/11 / Server 2016+",
}


def decode_sv_type(server_type: int) -> list[str]:
    """Decode the SV_TYPE server-type bitfield into human-readable roles."""
    if not server_type:
        return []
    return [label for bit, label in SV_TYPE_FLAGS if server_type & bit]


def os_version_label(major: int, minor: int) -> str:
    name = OS_VERSION_MAP.get((int(major), int(minor)))
    if name:
        return f"{name} ({major}.{minor})"
    if major or minor:
        return f"{major}.{minor}"
    return "-"


def _parse_ntlm_type3(
    payload: bytes,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    signature = b"NTLMSSP\x00"
    idx = payload.find(signature)
    if idx == -1 or len(payload) < idx + 64:
        return None, None, None
    try:
        msg_type = int.from_bytes(payload[idx + 8 : idx + 12], "little")
        if msg_type != 3:
            return None, None, None

        def _read_field(offset: int) -> Tuple[int, int]:
            length = int.from_bytes(payload[offset : offset + 2], "little")
            field_offset = int.from_bytes(payload[offset + 4 : offset + 8], "little")
            return length, field_offset

        domain_len, domain_off = _read_field(idx + 28)
        user_len, user_off = _read_field(idx + 36)
        workstation_len, workstation_off = _read_field(idx + 44)
        domain = (
            payload[idx + domain_off : idx + domain_off + domain_len].decode(
                "utf-16le", errors="ignore"
            )
            if domain_len
            else None
        )
        user = (
            payload[idx + user_off : idx + user_off + user_len].decode(
                "utf-16le", errors="ignore"
            )
            if user_len
            else None
        )
        workstation = (
            payload[
                idx + workstation_off : idx + workstation_off + workstation_len
            ].decode("utf-16le", errors="ignore")
            if workstation_len
            else None
        )
        return user or None, domain or None, workstation or None
    except Exception:
        return None, None, None


def _parse_smb_command(payload: bytes) -> Optional[str]:
    if payload.startswith(b"\xfeSMB") and len(payload) >= 16:
        cmd = int.from_bytes(payload[12:14], "little")
        return f"SMB2:{SMB2_CMD_MAP.get(cmd, f'0x{cmd:02X}')}"
    if payload.startswith(b"\xffSMB") and len(payload) >= 5:
        cmd = payload[4]
        return f"SMB1:{SMB1_CMD_MAP.get(cmd, f'0x{cmd:02X}')}"
    return None


@dataclass
class NetbiosName:
    name: str
    suffix: int
    type_str: str
    scope: str = "UNKNOWN"  # UNIQUE/GROUP/UNKNOWN
    status: str = "Registered"
    source: str = "NBNS"


@dataclass
class NetbiosHost:
    ip: str
    names: List[NetbiosName] = field(default_factory=list)
    mac: Optional[str] = None
    is_master_browser: bool = False
    is_domain_controller: bool = False
    group_name: Optional[str] = None


@dataclass
class BrowserHost:
    """A host as advertised via the Browser (MS-BRWS) Mailslot protocol."""

    ip: str
    name: str = ""
    os_major: int = 0
    os_minor: int = 0
    server_type: int = 0  # SV_TYPE_* bitfield
    roles: List[str] = field(default_factory=list)
    comment: str = ""
    domain: str = ""  # workgroup/domain the announcement targeted
    periodicity_s: float = 0.0
    announcement_types: Counter[str] = field(default_factory=Counter)
    announcements: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def is_master_browser(self) -> bool:
        return bool(self.server_type & _MASTER_BROWSER_BITS)

    @property
    def is_domain_controller(self) -> bool:
        return bool(self.server_type & _DC_BITS)

    @property
    def os_label(self) -> str:
        return os_version_label(self.os_major, self.os_minor)


_VOWELS = set("AEIOU")


def chromium_probe_names(names) -> List[str]:
    """The random names Chromium's intranet-redirect detector looks up --
    three of 7 to 15 letters at each start, to learn whether the network
    answers for names that do not exist: letters only, few vowels. Fewer
    than three such names are left alone (a real name can look random)."""
    found = []
    for name in names:
        base = str(name).split("<", 1)[0].strip().upper()
        if 7 <= len(base) <= 15 and base.isalpha() and sum(c in _VOWELS for c in base) / len(base) <= 0.3:
            found.append(str(name))
    return found if len(found) >= 3 else []


def _is_broadcast(ip: str) -> bool:
    return ip == "255.255.255.255" or ip.endswith(".255")


@dataclass
class NetbiosAnomaly:
    timestamp: float
    src_ip: str
    dst_ip: str
    type: str  # Conflict, Spoof, Malformed, BroadcastStorm
    details: str
    severity: str = "LOW"


@dataclass
class NetbiosConversation:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    requests: int = 0
    responses: int = 0
    response_codes: Counter[str] = field(default_factory=Counter)


@dataclass
class NetbiosSession:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NetbiosAnalysis:
    path: Path
    duration: float = 0.0
    # When the traffic starts and ends: -summarize spans them (a duration
    # alone could only be added up, as if the captures never overlapped).
    first_seen: float | None = None
    last_seen: float | None = None
    total_bytes: int = 0
    total_packets: int = 0
    hosts: Dict[str, NetbiosHost] = field(default_factory=dict)  # Keyed by IP
    conversations: List[NetbiosConversation] = field(default_factory=list)
    sessions: List[NetbiosSession] = field(default_factory=list)
    endpoint_bytes_sent: Counter[str] = field(default_factory=Counter)
    endpoint_bytes_recv: Counter[str] = field(default_factory=Counter)
    protocol_packets: Counter[str] = field(default_factory=Counter)
    src_counts: Counter[str] = field(default_factory=Counter)
    dst_counts: Counter[str] = field(default_factory=Counter)
    request_counts: Counter[str] = field(default_factory=Counter)
    response_counts: Counter[str] = field(default_factory=Counter)
    response_codes: Counter[str] = field(default_factory=Counter)
    service_counts: Counter[str] = field(default_factory=Counter)
    service_endpoints: Dict[str, Counter[str]] = field(default_factory=dict)
    nbss_message_types: Counter[str] = field(default_factory=Counter)
    smb_versions: Counter[str] = field(default_factory=Counter)
    smb_commands: Counter[str] = field(default_factory=Counter)
    suspicious_smb_commands: Counter[str] = field(default_factory=Counter)
    smb_users: Counter[str] = field(default_factory=Counter)
    smb_domains: Counter[str] = field(default_factory=Counter)
    smb_sources: Counter[str] = field(default_factory=Counter)
    smb_destinations: Counter[str] = field(default_factory=Counter)
    smb_clients: Counter[str] = field(default_factory=Counter)
    smb_servers: Counter[str] = field(default_factory=Counter)
    exfil_candidates: Counter[str] = field(default_factory=Counter)
    beacon_candidates: Counter[str] = field(default_factory=Counter)
    scanning_sources: Counter[str] = field(default_factory=Counter)
    brute_force_sources: Counter[str] = field(default_factory=Counter)
    probe_sources: Counter[str] = field(default_factory=Counter)
    threat_summary: Counter[str] = field(default_factory=Counter)
    plaintext_observed: Counter[str] = field(default_factory=Counter)
    artifacts: List[str] = field(default_factory=list)
    files_discovered: List[str] = field(default_factory=list)
    observed_users: Counter[str] = field(default_factory=Counter)
    user_evidence: List[Dict[str, object]] = field(default_factory=list)
    anomalies: List[NetbiosAnomaly] = field(default_factory=list)
    name_conflicts: int = 0
    browser_elections: int = 0
    # Browser (MS-BRWS) protocol intelligence.
    browser_hosts: Dict[str, BrowserHost] = field(default_factory=dict)  # by IP
    browser_command_counts: Counter[str] = field(default_factory=Counter)
    browser_domains: Counter[str] = field(default_factory=Counter)
    master_browsers: Set[str] = field(default_factory=set)  # IPs claiming master
    announced_dcs: Set[str] = field(default_factory=set)  # IPs claiming DC role
    election_events: List[Dict[str, object]] = field(default_factory=list)
    logon_requests: List[Dict[str, object]] = field(default_factory=list)
    unique_names: Set[str] = field(default_factory=set)
    # Names asked for (NBNS name queries), who asked, and who answered: a
    # name a host looks up is not a name it has.
    queried_names: Counter[str] = field(default_factory=Counter)
    name_askers: Dict[str, List[str]] = field(default_factory=dict)
    name_responders: Dict[str, List[str]] = field(default_factory=dict)
    deterministic_checks: Dict[str, List[str]] = field(default_factory=dict)
    threat_hypotheses: List[Dict[str, object]] = field(default_factory=list)
    benign_context: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def collect_netbios_host_intel(analysis: "NetbiosAnalysis") -> Dict[str, Dict[str, object]]:
    """Merge Browser (MS-BRWS) announcements and NBNS names into a per-IP host
    fact sheet for cross-analyzer consumers (--hostdetails, --domain, hostname
    resolution). Browser announcements are the richer source (hostname + OS +
    server roles + domain + comment); NBNS fills gaps and role suffixes.

    Returns IP -> {hostname, os, roles, domain, comment, is_dc,
    is_master_browser, source}."""
    intel: Dict[str, Dict[str, object]] = {}

    def _entry(ip: str) -> Dict[str, object]:
        return intel.setdefault(
            ip,
            {
                "hostname": "",
                "os": "",
                "roles": [],
                "domain": "",
                "comment": "",
                "is_dc": False,
                "is_master_browser": False,
                "source": "",
            },
        )

    for ip, bh in getattr(analysis, "browser_hosts", {}).items():
        e = _entry(ip)
        if bh.name:
            e["hostname"] = bh.name
        if bh.os_major or bh.os_minor:
            e["os"] = bh.os_label
        if bh.roles:
            e["roles"] = list(bh.roles)
        if bh.domain:
            e["domain"] = bh.domain
        if bh.comment:
            e["comment"] = bh.comment
        e["is_dc"] = e["is_dc"] or bh.is_domain_controller
        e["is_master_browser"] = e["is_master_browser"] or bh.is_master_browser
        e["source"] = "Browser announcement"

    for ip, host in getattr(analysis, "hosts", {}).items():
        e = _entry(ip)
        if not e["hostname"]:
            for nm in getattr(host, "names", []) or []:
                if int(getattr(nm, "suffix", -1)) in (0x00, 0x20) and str(
                    getattr(nm, "scope", "")
                ).upper() != "GROUP":
                    e["hostname"] = str(getattr(nm, "name", "")).strip()
                    break
        if getattr(host, "is_domain_controller", False):
            e["is_dc"] = True
        if getattr(host, "is_master_browser", False):
            e["is_master_browser"] = True
        if not e["source"]:
            e["source"] = "NBNS"
        if not e["domain"] and getattr(host, "group_name", None):
            e["domain"] = str(host.group_name)

    return {ip: e for ip, e in intel.items() if e["hostname"] or e["roles"] or e["is_dc"]}


def decode_netbios_name(encoded_name: bytes) -> str:
    """
    Decodes a standard 32-byte Level 1 encoded NetBIOS name.
    """
    if len(encoded_name) < 32:
        return "<BAD_ENCODING>"

    try:
        raw = encoded_name[:32]
        out = bytearray()
        for idx in range(0, 32, 2):
            c1 = raw[idx]
            c2 = raw[idx + 1]
            if not (65 <= c1 <= 80 and 65 <= c2 <= 80):  # "A".."P"
                return encoded_name.decode("utf-8", errors="replace").strip()
            high = c1 - 65
            low = c2 - 65
            out.append((high << 4) | low)
        return out.decode("latin-1", errors="ignore").strip()
    except Exception:
        return encoded_name.decode("utf-8", errors="replace").strip()


def get_netbios_suffix_desc(suffix: int) -> str:
    return SUFFIX_MAP.get(suffix, f"Unknown (0x{suffix:02X})")


def _scope_from_suffix(suffix: int) -> str:
    if suffix in {0x1C, 0x1D, 0x1E}:
        return "GROUP"
    return "UNIQUE"


def _parse_name_text(raw_name: object) -> Tuple[str, Optional[int]]:
    if raw_name is None:
        return "", None
    if isinstance(raw_name, bytes):
        text = raw_name.decode("latin-1", errors="ignore").strip()
    else:
        text = str(raw_name).strip()
    if not text:
        return "", None

    candidate = "".join(
        ch for ch in text.rstrip(".") if ch.isprintable() or ch in {"\x01", "\x02"}
    )
    if "__MSBROWSE__" in candidate.upper():
        return "__MSBROWSE__", 0x01
    match = re.match(r"^(.*)<([0-9A-Fa-f]{2})>$", candidate)
    if match:
        name = match.group(1).strip()
        suffix = int(match.group(2), 16)
        return name[:15], suffix

    if len(candidate) >= 32 and all(("A" <= ch <= "P") for ch in candidate[:32]):
        decoded = decode_netbios_name(candidate[:32].encode("latin-1", errors="ignore"))
        if decoded and decoded != "<BAD_ENCODING>":
            if len(decoded) >= 16:
                return decoded[:15].strip(), ord(decoded[15])
            return decoded[:15].strip(), None

    return candidate[:15].strip(), None


def _infer_suffix_from_name(name: str) -> Optional[int]:
    upper = str(name or "").upper().strip()
    if not upper:
        return None
    if upper == "__MSBROWSE__":
        return 0x01
    if upper in {"WORKGROUP", "MSHOME", "DOMAIN"}:
        return 0x00
    return None


def _nb_name_status(flags: int) -> str:
    if flags & 0x2000:
        return "Conflict"
    if flags & 0x4000:
        return "Deregistered"
    if flags & 0x1000:
        return "Registered"
    if flags & 0x0800:
        return "Permanent"
    return "Registered"


def _extract_node_status_entries(layer_obj: object) -> List[Tuple[str, int, str, str]]:
    entries: List[Tuple[str, int, str, str]] = []
    blob = getattr(layer_obj, "NODE_NAME", b"")
    if not isinstance(blob, (bytes, bytearray)):
        return entries
    data = bytes(blob)
    for idx in range(0, len(data), 18):
        chunk = data[idx : idx + 18]
        if len(chunk) < 18:
            break
        name = chunk[:15].decode("latin-1", errors="ignore").strip()
        suffix = int(chunk[15])
        flags = int.from_bytes(chunk[16:18], "big")
        scope = "GROUP" if (flags & 0x8000) else "UNIQUE"
        status = _nb_name_status(flags)
        if name:
            entries.append((name[:15], suffix, scope, status))
    return entries


_PAYLOAD_FILENAME_RE = SuffixedRun(
    r"[\w\-.()\[\] ]+",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|txt|bat|ps1|mkv|mp4|avi|mov|wmv|flv|webm|jpg|jpeg|png|gif|bmp|tiff|iso|img|tar|gz|7z|rar)",
    re.IGNORECASE,
)


def _scan_filenames(data: bytes) -> List[str]:
    found = set()
    try:
        text = data.decode("utf-16-le", errors="ignore")
        found.update(_PAYLOAD_FILENAME_RE.findall(text))
    except Exception:
        pass
    try:
        text = data.decode("latin-1", errors="ignore")
        found.update(_PAYLOAD_FILENAME_RE.findall(text))
    except Exception:
        pass
    return list(found)


def _extract_plaintext(data: bytes, max_items: int = 8) -> List[str]:
    if not data:
        return []
    tokens = []
    for match in re.findall(r"[ -~]{8,}", data.decode("latin-1", errors="ignore")):
        cleaned = " ".join(match.split())
        if cleaned:
            tokens.append(cleaned[:96])
        if len(tokens) >= max_items:
            break
    return tokens


_MAILSLOT_BROWSE = b"\\MAILSLOT\\BROWSE\x00"
_MAILSLOT_NETLOGON = b"\\MAILSLOT\\NET\\NETLOGON\x00"
_MAILSLOT_NTLOGON = b"\\MAILSLOT\\NET\\NTLOGON\x00"


def _oem_str(raw: bytes) -> str:
    """Decode a null-padded OEM/ASCII field to a clean string."""
    return raw.split(b"\x00", 1)[0].decode("latin-1", errors="ignore").strip()


def _parse_browser_datagram(payload: bytes) -> Optional[Dict[str, object]]:
    """Parse a Browser (MS-BRWS) Mailslot \\MAILSLOT\\BROWSE datagram carried in
    a UDP/138 NBT datagram. Returns a dict describing the browser frame (command
    plus, for announcements/elections, the decoded host/roles/OS/comment), or
    None if this is not a parseable browser frame.

    The browser data follows the null-terminated mailslot name in the SMB Trans
    request; a couple of alignment-padding bytes may precede the opcode."""
    idx = payload.find(_MAILSLOT_BROWSE)
    if idx < 0:
        return None
    data = payload[idx + len(_MAILSLOT_BROWSE):]
    # Tolerate a small amount of Trans alignment padding before the opcode.
    skip = 0
    while skip < 4 and skip < len(data) and data[skip] not in BROWSER_CMD_MAP:
        skip += 1
    data = data[skip:]
    if not data:
        return None
    cmd = data[0]
    cmd_name = BROWSER_CMD_MAP.get(cmd)
    if cmd_name is None:
        return None
    body = data[1:]
    result: Dict[str, object] = {"command": cmd, "command_name": cmd_name}

    if cmd in (0x01, 0x0F) and len(body) >= 27:  # Host / Local Master Announcement
        try:
            periodicity_ms = int.from_bytes(body[1:5], "little")
            server_name = _oem_str(body[5:21])
            os_major = body[21]
            os_minor = body[22]
            server_type = int.from_bytes(body[23:27], "little")
            comment = _oem_str(body[31:]) if len(body) > 31 else ""
            result.update(
                {
                    "server_name": server_name,
                    "os_major": os_major,
                    "os_minor": os_minor,
                    "server_type": server_type,
                    "roles": decode_sv_type(server_type),
                    "comment": comment,
                    "periodicity_s": periodicity_ms / 1000.0,
                }
            )
        except Exception:
            pass
    elif cmd == 0x0C and len(body) >= 27:  # Domain/Workgroup Announcement
        # Different body: the 16-byte name is the MachineGroup (domain), no OS
        # version pair, and the trailing string is the announcing Local Master
        # Browser's computer name.
        try:
            machine_group = _oem_str(body[5:21])
            server_type = int.from_bytes(body[23:27], "little")
            lmb_name = _oem_str(body[31:]) if len(body) > 31 else ""
            result.update(
                {
                    "domain": machine_group,
                    "server_type": server_type,
                    "roles": decode_sv_type(server_type),
                    "lmb_name": lmb_name,
                }
            )
        except Exception:
            pass
    elif cmd == 0x08 and len(body) >= 9:  # Request Election
        try:
            version = body[0]
            criteria = int.from_bytes(body[1:5], "little")
            uptime_s = int.from_bytes(body[5:9], "little")  # MS-BRWS: seconds
            server_name = _oem_str(body[13:]) if len(body) > 13 else ""
            result.update(
                {
                    "election_version": version,
                    "election_criteria": criteria,
                    "election_os_summary": criteria & 0xFF000000,
                    "election_desire": criteria & 0xFF,
                    "uptime_s": float(uptime_s),
                    "server_name": server_name,
                }
            )
        except Exception:
            pass
    elif cmd in (0x0D, 0x0B) and body:  # Master Announcement / Become Backup
        result["server_name"] = _oem_str(body)
    elif cmd == 0x02 and body:  # Announcement Request
        result["server_name"] = _oem_str(body[1:]) if len(body) > 1 else ""
    elif cmd == 0x0E and body:  # Reset Browser State
        result["reset_flags"] = body[0]
    return result


def _browser_dest_domain(pkt) -> str:
    """The destination NetBIOS name of a UDP/138 NBT datagram is the target
    workgroup/domain the browser announcement was addressed to (e.g. a
    HostAnnouncement to WORKGROUP<1D>). scapy exposes it as the NBTDatagram
    layer's DestinationName; the payload Raw load begins at the SMB header and
    no longer contains the datagram header, so read it from the parsed layer."""
    try:
        layer = None
        if pkt.haslayer("NBTDatagram"):
            layer = pkt["NBTDatagram"]
        elif pkt.haslayer("NBT Datagram Packet"):
            layer = pkt["NBT Datagram Packet"]
        if layer is None:
            return ""
        dn = getattr(layer, "DestinationName", b"")
        if isinstance(dn, bytes):
            dn = dn.decode("latin-1", errors="ignore")
        return str(dn).strip()[:15]
    except Exception:
        return ""


# NETLOGON / NTLOGON mailslot opcodes (uint16 LE, first field of the body).
NETLOGON_OPCODES = {
    0x00: "LOGON_REQUEST",
    0x01: "LOGON_RESPONSE",
    0x07: "LOGON_PRIMARY_QUERY",
    0x08: "LOGON_START_PRIMARY",
    0x0C: "LOGON_PRIMARY_RESPONSE",
    0x12: "SAM_LOGON_REQUEST",
    0x13: "SAM_LOGON_RESPONSE",
    0x15: "SAM_USER_UNKNOWN",
    0x17: "SAM_LOGON_RESPONSE_EX",
    0x19: "SAM_USER_UNKNOWN_EX",
}
# Opcodes carrying a queried account (user-enumeration relevant).
_NETLOGON_QUERY_OPCODES = {0x12, 0x15, 0x00, 0x07}


def _read_utf16z(body: bytes, off: int) -> Tuple[str, int]:
    """Read a UTF-16LE NUL-terminated string starting at off; return (text,
    next_offset past the 2-byte terminator)."""
    end = off
    n = len(body)
    while end + 1 < n and not (body[end] == 0 and body[end + 1] == 0):
        end += 2
    text = body[off:end].decode("utf-16-le", errors="ignore").strip()
    return text, end + 2


def _parse_logon_mailslot(payload: bytes) -> Optional[Dict[str, object]]:
    """Parse a NETLOGON / NTLOGON logon datagram (UDP/138). The SAMLOGON request
    (opcode 0x12) embeds the querying host's UnicodeComputerName and the target
    UnicodeUserName (UTF-16LE) — passive logon activity, abused for DC discovery
    and user enumeration (Responder/coercion pre-cursors)."""
    if _MAILSLOT_NETLOGON in payload:
        slot = "NETLOGON"
        idx = payload.find(_MAILSLOT_NETLOGON) + len(_MAILSLOT_NETLOGON)
    elif _MAILSLOT_NTLOGON in payload:
        slot = "NTLOGON"
        idx = payload.find(_MAILSLOT_NTLOGON) + len(_MAILSLOT_NTLOGON)
    else:
        return None
    body = payload[idx:]
    if len(body) < 2:
        return {"mailslot": slot, "opcode": -1, "op_name": "-", "computer": "", "user": "", "names": []}
    opcode = int.from_bytes(body[:2], "little")
    op_name = NETLOGON_OPCODES.get(opcode, f"OP_0x{opcode:04X}")
    result: Dict[str, object] = {
        "mailslot": slot,
        "opcode": opcode,
        "op_name": op_name,
        "computer": "",
        "user": "",
        "names": [],
    }
    names: List[str] = []
    if opcode == 0x12:  # SAM_LOGON_REQUEST: RequestCount(2) + UnicodeComputer + UnicodeUser
        try:
            computer, p = _read_utf16z(body, 4)
            user, _p = _read_utf16z(body, p)
            result["computer"] = computer
            result["user"] = user
            for nm in (user, computer):
                if nm and nm not in names:
                    names.append(nm)
        except Exception:
            pass
    if not names:
        # Legacy/response variants: pull ASCII + UTF-16LE tokens best-effort.
        ascii_tokens = re.findall(rb"[\x20-\x7e]{2,63}", body[2:])
        utf16_tokens = re.findall(rb"(?:[\x20-\x7e]\x00){2,63}", body[2:])
        for tok in ascii_tokens + [t.replace(b"\x00", b"") for t in utf16_tokens]:
            text = tok.decode("latin-1", errors="ignore").strip()
            if text and text not in names and not text.startswith("\\MAILSLOT"):
                names.append(text)
    result["names"] = names[:6]
    return result


@memoize_analysis
def analyze_netbios(
    pcap_path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> NetbiosAnalysis:
    analysis = NetbiosAnalysis(path=pcap_path)

    if packets is None and not pcap_path.exists():
        return analysis

    start_time: Optional[float] = None
    last_time: Optional[float] = None

    conversations: Dict[Tuple[str, str, str, int, int], NetbiosConversation] = {}
    sessions: Dict[Tuple[str, str, int, int], NetbiosSession] = {}
    service_endpoints: Dict[str, Counter[str]] = defaultdict(Counter)
    artifacts: Set[str] = set()
    file_set: Set[str] = set()

    packet_rate_tracker: Dict[int, Counter[str]] = defaultdict(Counter)
    storm_flagged: Set[str] = set()

    name_registry: Dict[str, Set[str]] = defaultdict(set)
    response_name_registry: Dict[str, Set[str]] = defaultdict(set)
    responder_names: Dict[str, Set[str]] = defaultdict(set)  # responder -> unique names answered
    broadcast_queried: Set[str] = set()  # names some host asked the segment for
    src_nbns_names: Dict[str, Set[str]] = defaultdict(set)
    src_nbns_targets: Dict[str, Set[str]] = defaultdict(set)

    smb_write_bytes: Counter[str] = Counter()
    smb_write_commands: Counter[str] = Counter()
    smb_session_setup_attempts: Counter[str] = Counter()
    smb_negative_sessions: Counter[str] = Counter()
    src_distinct_destinations: Dict[str, Set[str]] = defaultdict(set)
    user_evidence_seen: Set[Tuple[str, str, str, str, int, int]] = set()

    keepalive_last_ts: Dict[str, float] = {}
    keepalive_intervals: Dict[str, List[float]] = defaultdict(list)
    host_name_seen: Dict[str, Set[Tuple[str, int, str, str]]] = defaultdict(set)

    max_anomalies = 250

    def _update_time(obj, ts_val: float) -> None:
        if obj.first_seen is None or ts_val < obj.first_seen:
            obj.first_seen = ts_val
        if obj.last_seen is None or ts_val > obj.last_seen:
            obj.last_seen = ts_val

    def _append_anomaly(
        severity: str, kind: str, details: str, src: str, dst: str, ts: float
    ) -> None:
        if len(analysis.anomalies) >= max_anomalies:
            return
        analysis.anomalies.append(
            NetbiosAnomaly(
                timestamp=ts,
                src_ip=src,
                dst_ip=dst,
                type=kind,
                details=details,
                severity=severity,
            )
        )

    def _add_host_name(
        host_ip: str, name: str, suffix: int, scope: str, status: str, source: str
    ) -> None:
        if not name:
            return
        if host_ip not in analysis.hosts:
            analysis.hosts[host_ip] = NetbiosHost(ip=host_ip)
        norm_name = name[:15].strip()
        norm_scope = scope.upper() if scope else _scope_from_suffix(suffix)
        norm_status = status or "Registered"
        key = (norm_name.lower(), int(suffix), norm_scope, norm_status)
        if key in host_name_seen[host_ip]:
            return
        host_name_seen[host_ip].add(key)
        analysis.hosts[host_ip].names.append(
            NetbiosName(
                name=norm_name,
                suffix=int(suffix),
                type_str=get_netbios_suffix_desc(int(suffix)),
                scope=norm_scope,
                status=norm_status,
                source=source,
            )
        )
        if int(suffix) in {0x1B, 0x1C, 0xDC}:
            analysis.hosts[host_ip].is_domain_controller = True
        if int(suffix) in {0x1D, 0x1E, 0xE0}:
            analysis.hosts[host_ip].is_master_browser = True
        if norm_scope == "GROUP" and analysis.hosts[host_ip].group_name is None:
            analysis.hosts[host_ip].group_name = norm_name


    try:
        for pkt in iter_packets(
            pcap_path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            if not pkt:
                continue

            ts = safe_float(getattr(pkt, "time", None))
            if ts is None:
                ts = 0.0

            pkt_len = packet_length(pkt)

            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if not src_ip or not dst_ip:
                src_ip = "0.0.0.0"
                dst_ip = "0.0.0.0"

            if type(pkt) is LitePacket:
                # Only the NetBIOS ports (udp/137-138, tcp/139) go further: the
                # ports come from the record's only TCP/UDP header.
                l4 = pkt.lite_l4()
                if l4 is None:
                    continue
                if l4 is not UNSUPPORTED and not (
                    (l4[1] == 139 or l4[2] == 139)
                    if l4[0]
                    else (l4[1] in (137, 138) or l4[2] in (137, 138))
                ):
                    continue
                pkt = pkt.materialize()

            sport = 0
            dport = 0
            proto_label = "OTHER"
            is_nb = False
            if UDP is not None and pkt.haslayer(UDP):
                sport = int(pkt[UDP].sport)
                dport = int(pkt[UDP].dport)
                proto_label = "UDP"
                if sport in (137, 138) or dport in (137, 138):
                    is_nb = True
            elif TCP is not None and pkt.haslayer(TCP):
                sport = int(pkt[TCP].sport)
                dport = int(pkt[TCP].dport)
                proto_label = "TCP"
                if sport == 139 or dport == 139:
                    is_nb = True

            if not is_nb:
                continue

            analysis.total_packets += 1
            analysis.total_bytes += pkt_len
            # The report window spans NetBIOS traffic, not every packet.
            if start_time is None or ts < start_time:
                start_time = ts
            if last_time is None or ts > last_time:
                last_time = ts
            analysis.protocol_packets[proto_label] += 1
            analysis.src_counts[src_ip] += 1
            analysis.dst_counts[dst_ip] += 1
            analysis.endpoint_bytes_sent[src_ip] += pkt_len
            analysis.endpoint_bytes_recv[dst_ip] += pkt_len
            src_distinct_destinations[src_ip].add(dst_ip)

            if src_ip not in analysis.hosts:
                analysis.hosts[src_ip] = NetbiosHost(ip=src_ip)
            if (
                Ether is not None
                and pkt.haslayer(Ether)
                and analysis.hosts[src_ip].mac is None
            ):
                try:
                    analysis.hosts[src_ip].mac = str(pkt[Ether].src)
                except Exception:
                    pass

            convo_key = (src_ip, dst_ip, proto_label, sport, dport)
            convo = conversations.get(convo_key)
            if convo is None:
                convo = NetbiosConversation(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=proto_label,
                    src_port=sport,
                    dst_port=dport,
                )
                conversations[convo_key] = convo
            convo.packets += 1
            _update_time(convo, ts)

            if sport == 137 or dport == 137:
                analysis.service_counts["NBNS (Name Service)"] += 1
                service_endpoints["NBNS (Name Service)"][f"{src_ip}->{dst_ip}"] += 1
            if sport == 138 or dport == 138:
                analysis.service_counts["Datagram Service"] += 1
                service_endpoints["Datagram Service"][f"{src_ip}->{dst_ip}"] += 1
            if proto_label == "TCP" and (sport == 139 or dport == 139):
                analysis.service_counts["Session Service"] += 1
                service_endpoints["Session Service"][f"{src_ip}->{dst_ip}"] += 1

            payload = b""
            if Raw is not None and pkt.haslayer(Raw):
                try:
                    payload = bytes(pkt[Raw].load)
                except Exception:
                    payload = b""

            if payload:
                for token in _extract_plaintext(payload):
                    analysis.plaintext_observed[token] += 1
                    artifacts.add(token)
                for name in _scan_filenames(payload):
                    file_set.add(name)

            # NBNS: request handling
            if pkt.haslayer("NBNSQueryRequest"):
                analysis.request_counts["NBNS Query"] += 1
                convo.requests += 1
                try:
                    qlayer = pkt["NBNSQueryRequest"]
                    qname = getattr(qlayer, "QUESTION_NAME", None)
                    if qname is None:
                        qname = getattr(qlayer, "qname", None)
                    if isinstance(qname, bytes):
                        qname_str = qname.decode("latin-1", errors="ignore").strip()
                    else:
                        qname_str = str(qname).strip() if qname is not None else ""
                    if qname_str:
                        parsed_name, parsed_suffix = _parse_name_text(qname_str)
                        display_name = qname_str
                        if parsed_name:
                            display_name = (
                                f"{parsed_name}<{parsed_suffix:02X}>"
                                if parsed_suffix is not None
                                else parsed_name
                            )
                        src_nbns_names[src_ip].add(display_name)
                        src_nbns_targets[src_ip].add(dst_ip)
                        analysis.queried_names[display_name] += 1
                        _askers = analysis.name_askers.setdefault(display_name, [])
                        if src_ip not in _askers and len(_askers) < 8:
                            _askers.append(src_ip)
                        if _is_broadcast(dst_ip):
                            broadcast_queried.add(display_name)
                        artifacts.add(display_name)
                        # NOTE: do NOT flag "multiple hosts queried the same
                        # name" as a conflict. Many hosts legitimately query
                        # the same name (WORKGROUP for browser elections,
                        # WPAD, a shared server). A real NBNS name conflict /
                        # spoof is when multiple hosts RESPOND as the OWNER of
                        # a unique name — handled in the response branch below.
                        name_registry[display_name].add(src_ip)
                except Exception as exc:
                    analysis.errors.append(f"NBNS query parse: {exc}")

            # NBNS: response handling
            if pkt.haslayer("NBNSQueryResponse"):
                analysis.response_counts["NBNS Response"] += 1
                convo.responses += 1
                try:
                    nbns = pkt["NBNSQueryResponse"]
                    rcode = getattr(nbns, "RCODE", None)
                    if rcode is None:
                        rcode = getattr(nbns, "rcode", None)
                    if rcode is None and hasattr(nbns, "FLAGS"):
                        try:
                            rcode = int(nbns.FLAGS) & 0x000F
                        except Exception:
                            rcode = None
                    if rcode is not None:
                        code_name = NBNS_RCODE_MAP.get(int(rcode), f"RCODE_{rcode}")
                        analysis.response_codes[code_name] += 1
                        convo.response_codes[code_name] += 1
                        if code_name in HIGH_RISK_NBNS_CODES:
                            _append_anomaly(
                                "MEDIUM",
                                "NBNS Failure",
                                f"NBNS response code {code_name} observed.",
                                src_ip,
                                dst_ip,
                                ts,
                            )

                    rr_name = getattr(nbns, "RR_NAME", None)
                    parsed_name, parsed_suffix = _parse_name_text(rr_name)
                    if parsed_name and parsed_suffix is None:
                        parsed_suffix = _infer_suffix_from_name(parsed_name)
                    rr_name_text = (
                        f"{parsed_name}<{parsed_suffix:02X}>"
                        if (parsed_name and parsed_suffix is not None)
                        else parsed_name
                    )
                    # Read the NBNS group bit from the response address entry:
                    # G=Group registrations (workgroup/domain) are answered by
                    # many hosts by design and must not be flagged.
                    entry_is_group = False
                    try:
                        for _entry in getattr(nbns, "ADDR_ENTRY", []) or []:
                            g_val = getattr(_entry, "G", None)
                            if (isinstance(g_val, int) and g_val == 1) or (
                                isinstance(g_val, str) and "group" in g_val.lower()
                            ):
                                entry_is_group = True
                                break
                    except Exception:
                        entry_is_group = False
                    if rr_name_text:
                        response_name_registry[rr_name_text].add(src_ip)
                        # Names legitimately answered by MANY hosts and never a
                        # poisoning signal: <1C> domain controllers, <1D> master
                        # browser, <1E> browser elections, the group bit, and the
                        # well-known workgroup/browser group names.
                        base_name = (parsed_name or "").upper()
                        is_group_name = (
                            parsed_suffix in (0x1C, 0x1D, 0x1E)
                            or entry_is_group
                            or base_name in _NBNS_GROUP_NAMES
                        )
                        if not is_group_name:
                            responder_names[src_ip].add(rr_name_text)
                        _responders = analysis.name_responders.setdefault(rr_name_text, [])
                        if src_ip not in _responders and len(_responders) < 8:
                            _responders.append(src_ip)
                        if (
                            len(response_name_registry[rr_name_text]) > 1
                            and not is_group_name
                        ):
                            analysis.threat_summary["NBNS Response Spoofing"] += 1
                            analysis.name_conflicts += 1
                            _append_anomaly(
                                "HIGH",
                                "NBNS Spoofing / Name Conflict",
                                f"Unique NetBIOS name {rr_name_text} answered by multiple hosts (possible NBNS poisoning): {', '.join(sorted(response_name_registry[rr_name_text]))}",
                                src_ip,
                                dst_ip,
                                ts,
                            )
                    if parsed_name:
                        addr_entries = getattr(nbns, "ADDR_ENTRY", []) or []
                        entry_scope = _scope_from_suffix(
                            parsed_suffix if parsed_suffix is not None else 0x00
                        )
                        if isinstance(addr_entries, list) and addr_entries:
                            try:
                                g_raw = getattr(addr_entries[0], "G", None)
                                if isinstance(g_raw, int):
                                    if int(g_raw) == 1:
                                        entry_scope = "GROUP"
                                    elif int(g_raw) == 0:
                                        entry_scope = "UNIQUE"
                                else:
                                    g_value = str(g_raw or "").lower()
                                    if "group" in g_value:
                                        entry_scope = "GROUP"
                                    elif "unique" in g_value:
                                        entry_scope = "UNIQUE"
                            except Exception:
                                pass
                        if parsed_name.upper() == "__MSBROWSE__":
                            entry_scope = "GROUP"
                        _add_host_name(
                            src_ip,
                            parsed_name,
                            int(
                                parsed_suffix if parsed_suffix is not None else 0x00
                            ),
                            entry_scope,
                            "Registered",
                            "NBNS Response",
                        )
                except Exception as exc:
                    analysis.errors.append(f"NBNS response parse: {exc}")

            if NBNSNodeStatusResponse is not None and pkt.haslayer(
                NBNSNodeStatusResponse
            ):
                try:
                    node_status = pkt[NBNSNodeStatusResponse]
                    entries = _extract_node_status_entries(node_status)
                    for name, suffix, scope, status in entries:
                        _add_host_name(
                            src_ip, name, suffix, scope, status, "NBSTAT"
                        )
                        analysis.unique_names.add(f"{name}<{suffix:02X}>")
                except Exception as exc:
                    analysis.errors.append(f"NBNS node status parse: {exc}")

            # Browser (MS-BRWS) datagram dissection (UDP/138). Parse the
            # Mailslot \MAILSLOT\BROWSE command and, for announcements,
            # decode the announced host name, OS, server-type ROLES, and
            # comment — the passive-inventory / role-identification goldmine.
            if proto_label == "UDP" and (sport == 138 or dport == 138):
                # Read the full UDP payload independently of how scapy
                # dissected the datagram (under the forced-packet-view cache
                # the NBT/SMB layers may be parsed, leaving pkt[Raw] empty),
                # so the Mailslot search always sees the browser bytes.
                dgm_payload = payload
                try:
                    if UDP is not None and pkt.haslayer(UDP):
                        full = bytes(pkt[UDP].payload)
                        if len(full) > len(dgm_payload):
                            dgm_payload = full
                except Exception:
                    pass
                browser = _parse_browser_datagram(dgm_payload) if dgm_payload else None
                if browser is not None:
                    cmd = int(browser.get("command", 0))
                    cmd_name = str(browser.get("command_name", ""))
                    analysis.browser_command_counts[cmd_name] += 1
                    analysis.request_counts[f"Browser: {cmd_name}"] += 1
                    # Announcement dest name is the target workgroup/domain.
                    dgm_domain = _browser_dest_domain(pkt)
                    if dgm_domain:
                        analysis.browser_domains[dgm_domain] += 1

                    if cmd == 0x0C:  # Domain/Workgroup Announcement
                        dom = str(browser.get("domain", "") or "")
                        if dom:
                            analysis.browser_domains[dom] += 1
                        # The sender is the domain's Local Master Browser.
                        analysis.master_browsers.add(src_ip)

                    if cmd in (0x01, 0x0F) and browser.get("server_name"):
                        bhost = analysis.browser_hosts.get(src_ip)
                        if bhost is None:
                            bhost = BrowserHost(ip=src_ip)
                            analysis.browser_hosts[src_ip] = bhost
                        bhost.name = str(browser.get("server_name") or bhost.name)
                        bhost.os_major = int(browser.get("os_major", bhost.os_major) or 0)
                        bhost.os_minor = int(browser.get("os_minor", bhost.os_minor) or 0)
                        bhost.server_type = int(
                            browser.get("server_type", bhost.server_type) or 0
                        )
                        bhost.roles = list(browser.get("roles", bhost.roles) or [])
                        if browser.get("comment"):
                            bhost.comment = str(browser.get("comment"))
                        if dgm_domain:
                            bhost.domain = dgm_domain
                        bhost.periodicity_s = float(
                            browser.get("periodicity_s", bhost.periodicity_s) or 0.0
                        )
                        bhost.announcement_types[cmd_name] += 1
                        bhost.announcements += 1
                        if bhost.first_seen is None or ts < bhost.first_seen:
                            bhost.first_seen = ts
                        if bhost.last_seen is None or ts > bhost.last_seen:
                            bhost.last_seen = ts
                        if bhost.server_type & _MASTER_BROWSER_BITS:
                            analysis.master_browsers.add(src_ip)
                        if bhost.server_type & _DC_BITS:
                            analysis.announced_dcs.add(src_ip)

                    if cmd == 0x08:  # Request Election
                        analysis.browser_elections += 1
                        analysis.election_events.append(
                            {
                                "src_ip": src_ip,
                                "criteria": int(browser.get("election_criteria", 0)),
                                "os_summary": int(browser.get("election_os_summary", 0)),
                                "desire": int(browser.get("election_desire", 0)),
                                "uptime_s": float(browser.get("uptime_s", 0.0)),
                                "server_name": str(browser.get("server_name", "")),
                                "ts": ts,
                            }
                        )

                logon = _parse_logon_mailslot(dgm_payload) if dgm_payload else None
                if logon is not None:
                    analysis.request_counts[
                        f"Logon: {logon['mailslot']}/{logon.get('op_name', '-')}"
                    ] += 1
                    analysis.logon_requests.append(
                        {"src_ip": src_ip, "dst_ip": dst_ip, **logon, "ts": ts}
                    )
                    # Surface the queried account + querying computer as
                    # observed identities for cross-analyzer consumers.
                    u = str(logon.get("user", "") or "")
                    if u:
                        analysis.observed_users[u] += 1
                    c = str(logon.get("computer", "") or "")
                    if c:
                        analysis.unique_names.add(c)

            # Session/SMB tracking (TCP/139)
            if proto_label == "TCP" and (sport == 139 or dport == 139):
                sess_key = (src_ip, dst_ip, sport, dport)
                sess = sessions.get(sess_key)
                if sess is None:
                    sess = NetbiosSession(
                        src_ip=src_ip, dst_ip=dst_ip, src_port=sport, dst_port=dport
                    )
                    sessions[sess_key] = sess
                sess.packets += 1
                _update_time(sess, ts)

                is_client_to_server = dport == 139
                if is_client_to_server:
                    analysis.smb_clients[src_ip] += 1
                    analysis.smb_servers[dst_ip] += 1

                if payload and len(payload) >= 4:
                    msg_type = payload[0]
                    nbss_type_map = {
                        0x00: "Session Message",
                        0x81: "Session Request",
                        0x82: "Positive Session Response",
                        0x83: "Negative Session Response",
                        0x84: "Retarget Session Response",
                        0x85: "Session Keepalive",
                    }
                    msg_name = nbss_type_map.get(msg_type, f"Type 0x{msg_type:02X}")
                    analysis.nbss_message_types[msg_name] += 1

                    flow_key = f"{src_ip}:{sport}->{dst_ip}:{dport}"
                    if msg_type == 0x85:
                        previous = keepalive_last_ts.get(flow_key)
                        if previous is not None and ts > previous:
                            keepalive_intervals[flow_key].append(ts - previous)
                        keepalive_last_ts[flow_key] = ts

                    if msg_type == 0x83:
                        smb_negative_sessions[src_ip] += 1

                    if msg_type == 0x00 and len(payload) > 4:
                        nbss_payload = payload[4:]
                        if nbss_payload.startswith(b"\xffSMB"):
                            analysis.smb_versions["SMB1"] += 1
                        if nbss_payload.startswith(b"\xfeSMB"):
                            analysis.smb_versions["SMB2/3"] += 1

                        cmd_name = _parse_smb_command(nbss_payload)
                        if cmd_name:
                            analysis.smb_commands[cmd_name] += 1
                            if any(
                                token in cmd_name for token in SUSPICIOUS_SMB_TOKENS
                            ):
                                analysis.suspicious_smb_commands[cmd_name] += 1
                            if "Session Setup" in cmd_name and is_client_to_server:
                                smb_session_setup_attempts[src_ip] += 1
                            if "Write" in cmd_name and is_client_to_server:
                                smb_write_commands[src_ip] += 1
                                smb_write_bytes[src_ip] += len(nbss_payload)

                        user, domain, workstation = _parse_ntlm_type3(nbss_payload)
                        if user:
                            analysis.smb_users[user] += 1
                            analysis.smb_sources[src_ip] += 1
                            analysis.smb_destinations[dst_ip] += 1
                            key = (src_ip, dst_ip, user, domain or "", sport, dport)
                            if key not in user_evidence_seen:
                                user_evidence_seen.add(key)
                                analysis.user_evidence.append(
                                    {
                                        "src_ip": src_ip,
                                        "dst_ip": dst_ip,
                                        "src_port": sport,
                                        "dst_port": dport,
                                        "username": user,
                                        "domain": domain,
                                        "workstation": workstation,
                                        "method": "NetBIOS SMB Session Setup",
                                        "details": cmd_name or "SMB over NetBIOS",
                                    }
                                )
                        if domain:
                            analysis.smb_domains[domain] += 1
                        if workstation:
                            analysis.observed_users[workstation] += 1

                        for name in _scan_filenames(nbss_payload):
                            file_set.add(name)

            # Broadcast storm heuristic
            ts_sec = int(ts)
            packet_rate_tracker[ts_sec][src_ip] += 1
            if (
                packet_rate_tracker[ts_sec][src_ip] > 200
                and src_ip not in storm_flagged
            ):
                storm_flagged.add(src_ip)
                analysis.threat_summary["Broadcast/Name Storm"] += 1
                _append_anomaly(
                    "MEDIUM",
                    "BroadcastStorm",
                    f"High NetBIOS packet rate from {src_ip} in one second.",
                    src_ip,
                    dst_ip,
                    ts,
                )

    except Exception as exc:
        analysis.errors.append(f"{type(exc).__name__}: {exc}")

    if start_time is not None and last_time is not None:
        analysis.duration = max(0.0, last_time - start_time)
        analysis.first_seen, analysis.last_seen = start_time, last_time

    # Post detections
    # Poisoning (Responder, Inveigh): one host answering broadcast queries
    # for names it was merely asked about -- two or more, or WPAD. A host
    # answers for its own name, and a WINS server answers unicast queries.
    for responder, answered in sorted(responder_names.items()):
        asked = sorted(n for n in answered if n in broadcast_queried)
        bases = {n.split("<", 1)[0].strip().upper() for n in asked}
        if len(bases) >= 2 or "WPAD" in bases:
            analysis.threat_summary["NBNS Poisoning"] += 1
            _append_anomaly(
                "HIGH",
                "NBNS poisoning",
                f"{responder} answered broadcast queries for {len(bases)} name(s): {', '.join(asked[:6])}"
                + (" -- WPAD among them (proxy hijack)" if "WPAD" in bases else "")
                + ". Responder-style name poisoning (T1557.001): the hosts that asked then send it their NTLM logons.",
                responder,
                "-",
                0.0,
            )
    probes = chromium_probe_names(n for n in analysis.queried_names if n not in analysis.name_responders)
    if probes:
        analysis.benign_context.append(
            f"{', '.join(probes[:6])}: random names, Chromium's intranet-redirect probe (three at each browser start)"
        )
    for src_ip, names in src_nbns_names.items():
        if len(names) >= 30:
            analysis.scanning_sources[src_ip] += len(names)
            analysis.threat_summary["NBNS Name Scanning"] += 1
            _append_anomaly(
                "MEDIUM",
                "NBNS Scan",
                f"{src_ip} queried {len(names)} unique NetBIOS names.",
                src_ip,
                "-",
                0.0,
            )

    for src_ip, targets in src_distinct_destinations.items():
        if len(targets) >= 25:
            analysis.probe_sources[src_ip] += len(targets)
            analysis.threat_summary["Host Probing"] += 1
            _append_anomaly(
                "MEDIUM",
                "NetBIOS Probe Sweep",
                f"{src_ip} contacted {len(targets)} distinct NetBIOS peers.",
                src_ip,
                "-",
                0.0,
            )

    for src_ip, attempts in smb_session_setup_attempts.items():
        negatives = smb_negative_sessions.get(src_ip, 0)
        if attempts >= 20 and negatives >= 5:
            analysis.brute_force_sources[src_ip] += attempts
            analysis.threat_summary["SMB Brute-Force Indicators"] += 1
            _append_anomaly(
                "HIGH",
                "SMB Brute Force",
                f"{src_ip} had {attempts} Session Setup attempts and {negatives} negative responses.",
                src_ip,
                "-",
                0.0,
            )

    for src_ip, total_bytes in smb_write_bytes.items():
        if total_bytes >= 5_000_000 or smb_write_commands.get(src_ip, 0) >= 150:
            analysis.exfil_candidates[src_ip] += total_bytes
            analysis.threat_summary["Potential Exfiltration"] += 1
            _append_anomaly(
                "HIGH",
                "SMB Write Burst",
                f"{src_ip} transmitted {total_bytes / (1024 * 1024):.2f} MB via SMB write-like commands.",
                src_ip,
                "-",
                0.0,
            )

    for flow_key, intervals in keepalive_intervals.items():
        if len(intervals) < 8:
            continue
        avg = sum(intervals) / len(intervals)
        if avg <= 0:
            continue
        variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
        cv = (variance**0.5) / avg
        if cv <= 0.20 and 1.0 <= avg <= 120.0:
            analysis.beacon_candidates[flow_key] += len(intervals)
            analysis.threat_summary["Beaconing Pattern"] += 1
            _append_anomaly(
                "MEDIUM",
                "Session Keepalive Beacon",
                f"Regular keepalive cadence on {flow_key} (avg {avg:.2f}s, cv {cv:.2f}).",
                flow_key,
                "-",
                0.0,
            )

    # --- Browser (MS-BRWS) protocol threat detections ---
    # Election storm: many RequestElection frames (each triggers responses from
    # every browser, so bursts self-amplify) — instability or an active
    # master-browser takeover attempt (MITRE T1557).
    election_count = len(analysis.election_events)
    if election_count >= 8:
        election_srcs = Counter(str(e.get("src_ip", "-")) for e in analysis.election_events)
        top = ", ".join(f"{ip}({c})" for ip, c in election_srcs.most_common(5))
        analysis.threat_summary["Browser Election Storm"] += 1
        _append_anomaly(
            "MEDIUM",
            "Browser Election Storm",
            f"{election_count} browser elections observed (possible rogue-master-browser "
            f"takeover or browser instability): {top}",
            election_srcs.most_common(1)[0][0] if election_srcs else "-",
            "-",
            0.0,
        )

    # Crafted election criteria: a host forcing an election with server-class OS
    # + PDC/preferred-master desire bits but implausibly low uptime is muscling
    # in to win the browser election and serve a poisoned browse list.
    _rogue_election_srcs: Set[str] = set()
    for e in analysis.election_events:
        os_sum = int(e.get("os_summary", 0) or 0)
        desire = int(e.get("desire", 0) or 0)
        uptime = float(e.get("uptime_s", 0.0) or 0.0)
        crit = int(e.get("criteria", 0) or 0)
        src_e = str(e.get("src_ip", "-"))
        if (
            (os_sum & 0x20000000)
            and (desire & (0x80 | 0x08))
            and uptime < 60.0
            and src_e not in _rogue_election_srcs
        ):
            _rogue_election_srcs.add(src_e)
            analysis.threat_summary["Rogue Master Browser Bid"] += 1
            _append_anomaly(
                "HIGH",
                "Rogue Master Browser",
                f"{e.get('src_ip', '-')} forced a browser election with maximal criteria "
                f"(0x{crit:08x}) but only {uptime:.0f}s uptime — probable master-browser "
                "takeover to MITM host discovery (T1557).",
                str(e.get("src_ip", "-")),
                "-",
                float(e.get("ts", 0.0) or 0.0),
            )

    # Primary Domain Controller role conflict: exactly one PDC exists per domain,
    # so two hosts announcing the PDC bit for the same domain = rogue-DC
    # announcement / role spoofing.
    pdc_by_domain: Dict[str, Set[str]] = defaultdict(set)
    for ip_value, bhost in analysis.browser_hosts.items():
        if bhost.server_type & 0x00000008:  # SV_TYPE_DOMAIN_CTRL (PDC)
            pdc_by_domain[bhost.domain or "-"].add(ip_value)
    for dom, ips in pdc_by_domain.items():
        if len(ips) > 1:
            analysis.threat_summary["PDC Role Conflict"] += 1
            _append_anomaly(
                "HIGH",
                "PDC/DC Role Conflict",
                f"Multiple hosts announced Primary Domain Controller for domain "
                f"'{dom}': {', '.join(sorted(ips))} (rogue DC announcement / spoofing).",
                sorted(ips)[0],
                "-",
                0.0,
            )

    # Role spoofing indicator: a genuine DC/Master-Browser also advertises
    # server-class flags. A host claiming DC/Master-Browser with ONLY
    # workstation bits set is an inconsistent, likely crafted, announcement.
    for ip_value, bhost in analysis.browser_hosts.items():
        st = bhost.server_type
        if (st & (_DC_BITS | _MASTER_BROWSER_BITS)) and not (
            st & (0x00000002 | 0x00008000)
        ):
            analysis.threat_summary["Announced Role Inconsistency"] += 1
            _append_anomaly(
                "MEDIUM",
                "Role Spoofing Indicator",
                f"{ip_value} ({bhost.name}) announced DC/Master-Browser role without "
                "server-class flags — possible crafted browser announcement.",
                ip_value,
                "-",
                0.0,
            )

    # Reset Browser State frames can disqualify legitimate browsers (clearing the
    # way for a rogue master) — rare in normal traffic.
    reset_count = int(analysis.browser_command_counts.get("Reset Browser State", 0) or 0)
    if reset_count:
        analysis.threat_summary["Browser Reset Request"] += 1
        _append_anomaly(
            "MEDIUM",
            "Browser Reset State",
            f"{reset_count} Reset Browser State request(s) observed — can force "
            "legitimate browsers offline (browser-service disruption).",
            "-",
            "-",
            0.0,
        )

    # NETLOGON / NTLOGON logon-ping enumeration: legacy DC discovery is normal in
    # small volume, but a burst enumerating many accounts is recon.
    if len(analysis.logon_requests) >= 25:
        logon_names: Set[str] = set()
        for lr in analysis.logon_requests:
            for nm in lr.get("names", []) or []:
                logon_names.add(str(nm))
        analysis.threat_summary["Logon Mailslot Enumeration"] += 1
        _append_anomaly(
            "MEDIUM",
            "NETLOGON Enumeration",
            f"{len(analysis.logon_requests)} NETLOGON/NTLOGON logon pings observed "
            f"(DC discovery / possible user enumeration; {len(logon_names)} distinct names).",
            "-",
            "-",
            0.0,
        )

    analysis.conversations = sorted(
        conversations.values(), key=lambda item: item.packets, reverse=True
    )
    analysis.sessions = sorted(
        sessions.values(), key=lambda item: item.packets, reverse=True
    )
    analysis.service_endpoints = dict(service_endpoints)
    analysis.files_discovered = sorted(file_set)[:200]
    analysis.artifacts = sorted(artifacts)[:300]

    deterministic_checks: Dict[str, List[str]] = {
        "nbns_spoofing_or_conflict": [],
        "nbns_scan_or_probe_fanout": [],
        "nbns_broadcast_storm": [],
        "smb_auth_abuse_over_netbios": [],
        "smb_write_exfil_over_netbios": [],
        "netbios_beaconing_pattern": [],
        "role_claim_anomaly": [],
        "browser_election_or_takeover": [],
        "browser_role_spoofing_or_conflict": [],
        "logon_mailslot_enumeration": [],
        "public_netbios_exposure": [],
    }
    threat_hypotheses: List[Dict[str, object]] = []
    benign_context: List[str] = []

    spoof_hits = int(analysis.threat_summary.get("NBNS Response Spoofing", 0) or 0)
    if spoof_hits > 0:
        deterministic_checks["nbns_spoofing_or_conflict"].append(
            f"NBNS response spoofing indicators count={spoof_hits}"
        )
    if int(analysis.name_conflicts or 0) > 0:
        deterministic_checks["nbns_spoofing_or_conflict"].append(
            f"NetBIOS name conflicts observed count={int(analysis.name_conflicts or 0)}"
        )

    for src_ip, count in analysis.scanning_sources.most_common(15):
        deterministic_checks["nbns_scan_or_probe_fanout"].append(
            f"NBNS scan-like source {src_ip} queried names={int(count)}"
        )
    for src_ip, count in analysis.probe_sources.most_common(15):
        deterministic_checks["nbns_scan_or_probe_fanout"].append(
            f"NetBIOS probe sweep source {src_ip} target_count={int(count)}"
        )

    storm_hits = int(analysis.threat_summary.get("Broadcast/Name Storm", 0) or 0)
    if storm_hits > 0:
        deterministic_checks["nbns_broadcast_storm"].append(
            f"Broadcast/name storm indicators count={storm_hits}"
        )

    for src_ip, count in analysis.brute_force_sources.most_common(15):
        deterministic_checks["smb_auth_abuse_over_netbios"].append(
            f"SMB SessionSetup brute-force indicator source {src_ip} attempts={int(count)}"
        )

    for src_ip, total_bytes in analysis.exfil_candidates.most_common(15):
        deterministic_checks["smb_write_exfil_over_netbios"].append(
            f"SMB write-heavy flow source {src_ip} bytes={int(total_bytes)}"
        )

    for flow_key, count in analysis.beacon_candidates.most_common(15):
        deterministic_checks["netbios_beaconing_pattern"].append(
            f"Periodic keepalive cadence flow={flow_key} intervals={int(count)}"
        )

    dc_hosts = [
        ip
        for ip, host in analysis.hosts.items()
        if getattr(host, "is_domain_controller", False)
    ]
    browser_hosts = [
        ip
        for ip, host in analysis.hosts.items()
        if getattr(host, "is_master_browser", False)
    ]
    if dc_hosts:
        deterministic_checks["role_claim_anomaly"].append(
            f"Domain-controller role suffixes observed on hosts={', '.join(sorted(dc_hosts)[:8])}"
        )
    if browser_hosts:
        deterministic_checks["role_claim_anomaly"].append(
            f"Master-browser role suffixes observed on hosts={', '.join(sorted(browser_hosts)[:8])}"
        )

    # Browser (MS-BRWS) protocol deterministic checks.
    for label in ("Browser Election Storm", "Rogue Master Browser Bid"):
        hits = int(analysis.threat_summary.get(label, 0) or 0)
        if hits:
            deterministic_checks["browser_election_or_takeover"].append(
                f"{label} indicators count={hits} (elections={len(analysis.election_events)})"
            )
    for label in (
        "PDC Role Conflict",
        "Announced Role Inconsistency",
        "Browser Reset Request",
    ):
        hits = int(analysis.threat_summary.get(label, 0) or 0)
        if hits:
            deterministic_checks["browser_role_spoofing_or_conflict"].append(
                f"{label} indicators count={hits}"
            )
    if int(analysis.threat_summary.get("Logon Mailslot Enumeration", 0) or 0):
        deterministic_checks["logon_mailslot_enumeration"].append(
            f"NETLOGON/NTLOGON logon pings count={len(analysis.logon_requests)}"
        )

    for ip_value, count in analysis.src_counts.items():
        if _is_public_ip(ip_value):
            deterministic_checks["public_netbios_exposure"].append(
                f"NetBIOS source on public IP {ip_value} packets={int(count)}"
            )
    for ip_value, count in analysis.dst_counts.items():
        if _is_public_ip(ip_value):
            deterministic_checks["public_netbios_exposure"].append(
                f"NetBIOS destination on public IP {ip_value} packets={int(count)}"
            )

    if (
        deterministic_checks["nbns_spoofing_or_conflict"]
        and deterministic_checks["nbns_scan_or_probe_fanout"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Possible NBNS poisoning campaign coupled with active name reconnaissance",
                "confidence": "high",
                "evidence": len(deterministic_checks["nbns_spoofing_or_conflict"])
                + len(deterministic_checks["nbns_scan_or_probe_fanout"]),
            }
        )
    if (
        deterministic_checks["smb_auth_abuse_over_netbios"]
        and deterministic_checks["smb_write_exfil_over_netbios"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Credential abuse followed by SMB write-heavy activity over NetBIOS",
                "confidence": "high",
                "evidence": len(deterministic_checks["smb_auth_abuse_over_netbios"])
                + len(deterministic_checks["smb_write_exfil_over_netbios"]),
            }
        )
    if deterministic_checks["public_netbios_exposure"]:
        threat_hypotheses.append(
            {
                "hypothesis": "Legacy NetBIOS service surface exposed on public network path",
                "confidence": "high",
                "evidence": len(deterministic_checks["public_netbios_exposure"]),
            }
        )
    if (
        deterministic_checks["browser_election_or_takeover"]
        or deterministic_checks["browser_role_spoofing_or_conflict"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Browser-service hijack / master-browser takeover to MITM "
                "host discovery (T1557)",
                "confidence": "high"
                if deterministic_checks["browser_role_spoofing_or_conflict"]
                else "medium",
                "evidence": len(deterministic_checks["browser_election_or_takeover"])
                + len(deterministic_checks["browser_role_spoofing_or_conflict"]),
            }
        )

    if not deterministic_checks["nbns_spoofing_or_conflict"]:
        benign_context.append("No strong NBNS spoofing/name-conflict cluster observed")
    if not deterministic_checks["smb_auth_abuse_over_netbios"]:
        benign_context.append("No substantial SMB auth abuse over NetBIOS observed")
    if not deterministic_checks["public_netbios_exposure"]:
        benign_context.append("No public Internet NetBIOS endpoint exposure observed")
    if analysis.browser_hosts and not (
        deterministic_checks["browser_election_or_takeover"]
        or deterministic_checks["browser_role_spoofing_or_conflict"]
    ):
        benign_context.append(
            f"Browser announcements from {len(analysis.browser_hosts)} host(s) are "
            "consistent (baseline browsing / passive asset inventory, no takeover)"
        )
    # Asset context (OT-aware): surface discovered directory infrastructure —
    # expected on an enterprise segment, but high-value to inventory on any
    # OT/DCS network where a DC is a crown-jewel asset.
    if analysis.announced_dcs:
        dc_desc = []
        for ip_value in sorted(analysis.announced_dcs):
            bh = analysis.browser_hosts.get(ip_value)
            nm = bh.name if bh else ""
            dc_desc.append(f"{ip_value}{f' ({nm})' if nm else ''}")
        benign_context.append(
            "Directory infrastructure identified via browser announcements "
            f"(domain controllers: {', '.join(dc_desc[:6])}) — asset context"
        )

    analysis.deterministic_checks = {k: v[:80] for k, v in deterministic_checks.items()}
    analysis.threat_hypotheses = threat_hypotheses[:24]
    analysis.benign_context = benign_context[:24]

    return analysis
