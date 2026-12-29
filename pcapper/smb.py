"""SMB in every version: who logged on to which server and how, the shares
opened, what was done with files and pipes and what the server answered, and
what attacks of it look like."""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple

try:
    from scapy.layers.inet import TCP
    from scapy.packet import Packet, Raw
except ImportError:
    TCP = Raw = None
    Packet = object

from .lite import UNSUPPORTED, LitePacket
from .logon_tries import Try, guessing_findings
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .smb_wire import (
    MAGICS,
    SMB1_MAGIC,
    SMB2_MAGIC,
    SMB3_ENCRYPTED,
    SmbMessage,
    SmbReader,
    smb1_blocks,
    smb1_logon,
    smb1_text,
    u16,
    u32,
    u64,
    utf16,
)
from .utils import (
    limit_note,
    LATERAL_HOSTS,
    plural,
    counter_inc,
    decode_payload,
    env_int,
    extract_packet_endpoints,
    format_duration,
    memoize_analysis,
    ntlm_names,
    safe_float,
    set_add_cap,
    some,
)

MAX_SMB_UNIQUE = env_int("PCAPPER_MAX_SMB_UNIQUE", 50000, minimum=1)
MAX_SMB_CONVERSATIONS = env_int("PCAPPER_MAX_SMB_CONVERSATIONS", 50000, minimum=1)
MAX_SMB_SESSIONS = env_int("PCAPPER_MAX_SMB_SESSIONS", 20000, minimum=1)
MAX_SMB_SHARES = env_int("PCAPPER_MAX_SMB_SHARES", 20000, minimum=1)
MAX_SMB_FILES = env_int("PCAPPER_MAX_SMB_FILES", 50000, minimum=1)
MAX_SMB_ANOMALIES = env_int("PCAPPER_MAX_SMB_ANOMALIES", 2000, minimum=1)
MAX_SMB_PENDING = env_int("PCAPPER_MAX_SMB_PENDING", 50000, minimum=1)
MAX_SMB_TREE_MAP = env_int("PCAPPER_MAX_SMB_TREES", 50000, minimum=1)
MAX_SMB_FILE_IDS = env_int("PCAPPER_MAX_SMB_FILE_IDS", 100000, minimum=1)

# What somebody puts on an administrative share to run it there, or to carry it off.
PROGRAM_EXTS = (".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk")
ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".cab", ".tar", ".gz")
# Pipes of the services by which a tool runs commands on another Windows host ...
_COMMAND_SERVICES = {"psexesvc": "PsExec", "paexec": "PAExec", "remcom_communicat": "RemCom", "csexecsvc": "CSExec", "winexesvc": "winexe"}
# ... and names that an implant gives its own pipes unless its owner changes them.
_IMPLANT_PIPES = (("msagent_", "Cobalt Strike"), ("postex_", "Cobalt Strike"), ("msse-", "Cobalt Strike"), ("gruntsvc", "Covenant"))
_REWRITTEN, _KINDS = 5, 3  # files, and how many kinds of them, that got one new extension

# --- Dataclasses ---


@dataclass
class SmbShare:
    name: str  # e.g. \\192.168.1.5\IPC$
    server_ip: str
    connect_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    is_admin: bool = False
    refused: int = 0


@dataclass
class SmbSession:
    client_ip: str
    server_ip: str
    session_id: Optional[int] = None
    username: Optional[str] = None
    domain: Optional[str] = None
    workstation: Optional[str] = None
    auth_type: Optional[str] = None
    is_guest: bool = False
    smb_version: str = "Unknown"  # SMBv1, SMBv2, SMBv3
    signing_required: bool = False
    encryption_required: Optional[bool] = None
    encrypted: bool = False
    signed_packets: int = 0
    unsigned_packets: int = 0
    start_ts: float = 0.0
    last_seen: float = 0.0
    packets: int = 0
    bytes: int = 0
    active: bool = False


@dataclass
class SmbConversation:
    client_ip: str
    server_ip: str
    packets: int = 0
    bytes: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    requests: int = 0
    responses: int = 0
    commands: Counter[str] = field(default_factory=Counter)
    statuses: Counter[str] = field(default_factory=Counter)


@dataclass
class SmbServer:
    ip: str
    dialects: Set[str] = field(default_factory=set)
    signing_required: Optional[bool] = None
    capabilities: Set[str] = field(default_factory=set)
    server_guid: Optional[str] = None
    shares: Set[str] = field(default_factory=set)
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SmbClient:
    ip: str
    dialects: Set[str] = field(default_factory=set)
    client_guid: Optional[str] = None
    usernames: Set[str] = field(default_factory=set)
    domains: Set[str] = field(default_factory=set)
    workstations: Set[str] = field(default_factory=set)
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SmbFileOp:
    filename: str
    action: str  # Read, Write, Delete, Create
    path: str
    size: int = 0
    ts: float = 0.0
    client_ip: Optional[str] = None
    server_ip: Optional[str] = None
    share: Optional[str] = None
    file_id: Optional[str] = None
    packet: int = 0


@dataclass
class SmbAnomaly:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    description: str
    packet_index: int
    src: str  # the client
    dst: str  # the server
    ts: Optional[float] = None
    attack: str = ""


class _Where(NamedTuple):
    """Where in the capture something was seen."""

    packet: int
    ts: Optional[float]


@dataclass
class SmbSummary:
    path: Path
    total_packets: int = 0
    smb_packets: int = 0
    smb_ports: Counter[int] = field(default_factory=Counter)
    versions: Counter[str] = field(default_factory=Counter)
    commands: Counter[str] = field(default_factory=Counter)
    requests: Counter[str] = field(default_factory=Counter)
    responses: Counter[str] = field(default_factory=Counter)
    error_codes: Counter[str] = field(default_factory=Counter)  # NT Status codes
    signed_packets: int = 0
    unsigned_packets: int = 0
    encrypted_packets: int = 0
    sessions: List[SmbSession] = field(default_factory=list)
    conversations: List[SmbConversation] = field(default_factory=list)
    servers: List[SmbServer] = field(default_factory=list)
    clients: List[SmbClient] = field(default_factory=list)
    shares: List[SmbShare] = field(default_factory=list)
    files: List[SmbFileOp] = field(default_factory=list)
    observed_users: Counter[str] = field(default_factory=Counter)  # of the logons
    observed_domains: Counter[str] = field(default_factory=Counter)
    anomalies: List[SmbAnomaly] = field(default_factory=list)
    top_clients: Counter[str] = field(default_factory=Counter)
    top_servers: Counter[str] = field(default_factory=Counter)
    errors: List[str] = field(default_factory=list)


# --- Constants ---


def smb1_offer_only(record: bytes) -> bool:
    """An SMB1 NEGOTIATE request: the opening offer every Windows client sends
    (dialects up to "SMB 2.???"), which a modern server answers in SMB2. It
    says what a client can speak, not that SMBv1 is in use; any SMB1 reply,
    or any other SMB1 command, is."""
    return len(record) >= 10 and record[:4] == SMB1_MAGIC and record[4] == 0x72 and not record[9] & 0x80


# SMB2 Commands
SMB2_COM_NEGOTIATE = 0x00
SMB2_COM_SESSION_SETUP = 0x01
SMB2_COM_TREE_CONNECT = 0x03
SMB2_COM_CREATE = 0x05
SMB2_COM_READ = 0x08
SMB2_COM_WRITE = 0x09
SMB2_COM_SET_INFO = 0x11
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

# SMB1 Commands (Selected)
SMB1_COM_NEGOTIATE = 0x72
SMB1_COM_SESSION_SETUP_ANDX = 0x73
SMB1_COM_TREE_CONNECT_ANDX = 0x75
SMB1_COM_NT_CREATE_ANDX = 0xA2
SMB1_COM_OPEN_ANDX = 0x2D
SMB1_COM_READ_ANDX = 0x2E
SMB1_COM_WRITE_ANDX = 0x2F
SMB1_COM_DELETE = 0x06
SMB1_COM_RENAME = 0x07
SMB1_COM_TRANSACTION = 0x25
SMB1_COM_TRANSACTION2 = 0x32

# Full SMB1/CIFS command-code table so commands render with names instead of
# raw hex. The Transaction (0x25), Transaction2 (0x32) and NT_Transact (0xA0)
# families in particular are the SMB1 exploit vectors (EternalBlue/WannaCry),
# so naming them makes exploitation visible in the command breakdown.
SMB1_COMMAND_NAMES = {
    0x00: "Create Directory", 0x01: "Delete Directory", 0x02: "Open",
    0x03: "Create", 0x04: "Close", 0x05: "Flush", 0x06: "Delete",
    0x07: "Rename", 0x08: "Query Information", 0x09: "Set Information",
    0x0A: "Read", 0x0B: "Write", 0x0C: "Lock Byte Range",
    0x0D: "Unlock Byte Range", 0x10: "Check Directory", 0x11: "Process Exit",
    0x12: "Seek", 0x24: "Locking AndX", 0x25: "Transaction",
    0x26: "Transaction Secondary", 0x27: "Ioctl", 0x29: "Copy", 0x2A: "Move",
    0x2B: "Echo", 0x2C: "Write And Close", 0x2D: "Open AndX",
    0x2E: "Read AndX", 0x2F: "Write AndX", 0x32: "Transaction2",
    0x33: "Transaction2 Secondary", 0x34: "Find Close2", 0x70: "Tree Connect",
    0x71: "Tree Disconnect", 0x72: "Negotiate", 0x73: "Session Setup AndX",
    0x74: "Logoff AndX", 0x75: "Tree Connect AndX", 0x80: "Query Info Disk",
    0x81: "Search", 0x82: "Find", 0xA0: "NT Transact",
    0xA1: "NT Transact Secondary", 0xA2: "NT Create AndX", 0xA4: "NT Cancel",
    0xA5: "NT Rename", 0xD0: "Send Single Block",
}

# Critical NT Status codes
STATUS_SUCCESS = 0x00000000
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_PENDING = 0x00000103
STATUS_BUFFER_OVERFLOW = 0x80000005  # more data than the caller had room for
STATUS_SHARING_VIOLATION = 0xC0000043
STATUS_INSUFF_SERVER_RESOURCES = 0xC0000205
# Answers to a session setup that refuse the logon.
LOGON_REFUSED = {
    0xC000006D: "logon failure", 0xC000006A: "wrong password", 0xC0000064: "no such user",
    0xC0000234: "account locked", 0xC0000072: "account disabled", 0xC0000071: "password expired",
    0xC0000193: "account expired", 0xC000006E: "account restriction", 0xC0000022: "access denied",
}
# SMB1 errors in their DOS form (class, code): the NT status they stand for.
_DOS_ERRORS = {
    (1, 2): 0xC0000034, (1, 3): 0xC000003A, (1, 5): 0xC0000022, (1, 18): 0x80000006, (1, 32): 0xC0000043,
    (2, 2): 0xC000006D, (2, 5): 0xC0000022, (2, 6): 0xC00000CC,
}
# What the server did with an open: MS-SMB2 2.2.14 CreateAction (the same
# codes answer SMB1's NT Create), and SMB1 Open AndX's OpenResults.
_SMB2_CREATE_ACTIONS = {0: "Supersede", 1: "Open", 2: "Create", 3: "Overwrite"}
_SMB1_OPEN_RESULTS = {1: "Open", 2: "Create", 3: "Overwrite"}
_FILE_MADE = frozenset({"Supersede", "Create", "Overwrite"})
_OPEN_REFUSED = {
    0xC0000034: "Not found", 0xC000003A: "Not found", 0xC000000F: "Not found", 0xC0000022: "Access denied",
    0xC0000043: "In use", 0xC0000035: "Exists already", 0xC00000BA: "Is a directory",
}

NT_STATUS_MAP = {  # MS-ERREF 2.3.1
    0xC0000022: "Access Denied",
    0xC000006D: "Logon Failure",
    0xC0000234: "Account Locked",
    0xC0000071: "Password Expired",
    0xC00000CC: "Bad Network Name",
    0xC0000034: "Object Not Found",
    0x00000000: "Success",
    0x00000103: "Pending",
    0x80000005: "Buffer Overflow",
    0x80000006: "No More Files",
    0xC0000016: "More Processing Required",
    0xC000000D: "Invalid Parameter",
    0xC000000F: "No Such File",
    0xC0000035: "Object Name Collision",
    0xC000003A: "Object Path Not Found",
    0xC0000043: "Sharing Violation",
    0xC0000064: "No Such User",
    0xC000006A: "Wrong Password",
    0xC000006E: "Account Restriction",
    0xC0000072: "Account Disabled",
    0xC00000BB: "Not Supported",
    0xC0000120: "Cancelled",
    0xC0000128: "File Closed",
    0xC0000193: "Account Expired",
    0xC0000203: "User Session Deleted",
    # The reply MS17-010 scanners read as "vulnerable" to their PeekNamedPipe probe.
    0xC0000205: "Insufficient Server Resources",
    0xC0000225: "Not Found",
    0xC0000011: "End Of File",
    0xC00000BA: "File Is A Directory",
    0xC00000C9: "Network Name Deleted",
    0xC0000010: "Invalid Device Request",
    0xC0000008: "Invalid Handle",
    0xC00000AC: "Pipe Not Available",
    0xC00000B0: "Pipe Disconnected",
    0xC000014B: "Pipe Broken",
    0xC0000101: "Directory Not Empty",
    0xC0000056: "Delete Pending",
    0x0000010B: "Notify Cleanup",
    0x0000010C: "Notify Enum Dir",
    0xC000019C: "FS Driver Required",
    0xC0000257: "Path Not Covered",
}


def _status_name(status: Optional[int]) -> str:
    return NT_STATUS_MAP.get(int(status or 0), f"0x{int(status or 0):08X}")


SMB2_DIALECT_MAP = {
    0x0202: "SMB2.0.2",
    0x0210: "SMB2.1",
    0x0300: "SMB3.0",
    0x0302: "SMB3.0.2",
    0x0311: "SMB3.1.1",
}

SMB2_SIGNING_REQUIRED = 0x0002
SMB2_FLAGS_SIGNED = 0x00000008
# MS-SMB2 SESSION_SETUP Response SessionFlags (the 0x0001 value was wrongly
# mapped to ENCRYPT_DATA, so guest logons were tagged "encrypted" and real
# encryption/guest/null sessions were never recognised).
SMB2_SESSION_FLAG_IS_GUEST = 0x0001
SMB2_SESSION_FLAG_IS_NULL = 0x0002
SMB2_SESSION_FLAG_ENCRYPT_DATA = 0x0004
SMB1_FLAGS_RESPONSE = 0x80
SMB1_FLAGS2_SIGNED = 0x0004

SMB2_CAPABILITIES = {
    0x00000001: "DFS",
    0x00000002: "Leasing",
    0x00000004: "LargeMTU",
    0x00000008: "MultiChannel",
    0x00000010: "PersistentHandles",
    0x00000020: "DirectoryLeasing",
    0x00000040: "Encryption",
}

# --- Analysis Functions ---


def is_disk_admin_share(share_path: str) -> bool:
    """True for disk administrative shares (ADMIN$, C$, D$, ...), NOT IPC$.

    IPC$ is the named-pipe share negotiated in nearly every benign SMB session
    (RPC, share enumeration, browsing), so treating IPC$ access as an
    "Administrative Share Access" finding fires on normal traffic. Only disk
    admin shares (ADMIN$ and drive-letter shares) indicate lateral movement.
    """
    leaf = share_path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].upper()
    if leaf == "ADMIN$":
        return True
    return len(leaf) == 2 and leaf[1] == "$" and leaf[0].isalpha()


def _is_pipe_share(share_path: str) -> bool:
    return share_path.rstrip("\\").upper().endswith("\\IPC$")


def _says_reply(message: bytes) -> Optional[bool]:
    """Whether a message answers a request; None for the sealed SMB3 forms,
    which do not say."""
    if message[:4] == SMB2_MAGIC and len(message) >= 20:
        return bool(u32(message, 16) & 1)
    if message[:4] == SMB1_MAGIC and len(message) >= 10:
        return bool(message[9] & SMB1_FLAGS_RESPONSE)
    return None


def _by_port(src: str, dst: str, src_port: int, dst_port: int) -> Tuple[str, str]:
    """(client, server) of a connection whose messages do not say."""
    if src_port in (445, 139) and dst_port not in (445, 139):
        return dst, src
    return src, dst


def _segment(tcp_layer: Any) -> Tuple[bytes, int]:
    """A TCP segment's bytes as captured, and how many more it had on the wire
    (a snaplen cut them off). scapy dissects 445/139 into
    NBTSession/SMB2_Header/... and leaves in Raw only the part it could not
    account for, so ``getlayer(Raw)`` was the SMB2 body without its headers.
    The IP header says where the segment ends: Ethernet padding is not data."""
    inner = tcp_layer.payload
    payload = bytes(getattr(inner, "original", None) or b"") or bytes(inner)
    ip = tcp_layer.underlayer
    try:
        if getattr(ip, "len", None) and getattr(ip, "ihl", None):
            size = int(ip.len) - 4 * int(ip.ihl) - 4 * int(tcp_layer.dataofs)
        elif getattr(ip, "plen", None):
            size = int(ip.plen) - 4 * int(tcp_layer.dataofs)
        else:
            return payload, 0  # segmentation offload, or a packet not built yet
    except (TypeError, ValueError):
        return payload, 0
    size = max(size, 0)
    return payload[:size], max(0, size - len(payload))


def _smb1_path_list(message: bytes, data: bytes, start: int) -> List[str]:
    """The one or two paths of an SMB1 delete or rename, each behind a format
    byte of 4."""
    names: List[str] = []
    wide = 2 if u16(message, 10) & 0x8000 else 1
    at = 0
    while at < len(data) and data[at] == 4 and len(names) < 2:
        names.append(smb1_text(message, data, start, at + 1))
        at += 1
        at += (start + at) % 2 if wide == 2 else 0
        at += (len(names[-1]) + 1) * wide
    return names


def _judge_logons(tries: List[Tuple[Try, str]], report: Callable[..., None]) -> None:
    """Guessed passwords, and what was refused to everybody else."""
    found = guessing_findings("SMB", [one for one, _why in tries])
    for item in found:
        report(str(item["severity"]).upper(), item["summary"], item["details"], _Where(item["packet"], item["ts"]), item["src"], item["dst"], item["attack"])
    refused: Dict[str, List[Tuple[Try, str]]] = defaultdict(list)
    for one, why in tries:
        if one.accepted is False and one.client not in {item["src"] for item in found}:
            refused[one.client].append((one, why))
    for client, vain in refused.items():
        names, reasons = Counter(one.account or "an unnamed account" for one, _why in vain), Counter(why for _one, why in vain)
        servers = Counter(one.server for one, _why in vain)
        report("LOW", "SMB logons refused", f"{plural(len(vain), 'refused logon')} as {some(names, 5)} on {plural(len(servers), 'server')}: "
               + ", ".join(f"{why} ({count})" for why, count in reasons.most_common(4)),
               _Where(vain[0][0].packet, vain[0][0].ts), client, servers.most_common(1)[0][0])


def _judge_copies(made: List[Tuple[str, str, str, str, bool, _Where]], report: Callable[..., None]) -> None:
    """Programs and archives written to an administrative share. On other
    shares they are the file report's."""
    copied: Dict[Tuple[str, str, str, bool], List[Tuple[str, bool, _Where]]] = defaultdict(list)
    for name, share, client, server, said, where in made:
        program = name.lower().endswith(PROGRAM_EXTS)
        if is_disk_admin_share(share) and (program or name.lower().endswith(ARCHIVE_EXTS)):
            copied[client, server, share, program].append((name, said, where))
    for (client, server, share, program), items in copied.items():
        names = list(dict.fromkeys(name for name, _said, _where in items))
        report("HIGH" if program else "MEDIUM", f"{'Program' if program else 'Archive'} copied to an administrative share",
               f"{some(names)} on {share}" + ("" if any(said for _name, said, _where in items) else "; no answer captured"), items[0][2], client, server, "T1570")


def _judge_pipes(files: List[SmbFileOp], report: Callable[..., None]) -> None:
    """Pipes that say which tool is at work on the other end."""
    told: Set[Tuple[str, str, str]] = set()
    for item in files:
        name = item.filename.rpartition("\\")[2].lower()
        if not item.share or not _is_pipe_share(item.share) or item.action in _OPEN_REFUSED.values():
            continue
        service = next((tool for start, tool in _COMMAND_SERVICES.items() if name.startswith(start)), "")
        implant = next((tool for start, tool in _IMPLANT_PIPES if name.startswith(start)), "")
        client, server = item.client_ip or "", item.server_ip or ""
        if not (service or implant) or (client, server, service or implant) in told:
            continue
        told.add((client, server, service or implant))
        where = _Where(item.packet, item.ts or None)
        if service:
            report("HIGH", "Commands run on another host", f"through the service of {service} (pipe {item.filename})", where, client, server, "T1569.002")
        else:
            report("HIGH", "Pipe of an implant opened", f"{item.filename}, a name that {implant} gives its pipes", where, client, server, "T1021.002")


def _judge_rewrites(files: List[SmbFileOp], report: Callable[..., None]) -> None:
    """What ransomware does to a share: files of several kinds are read, and
    written back or renamed with one new extension."""
    read: Dict[Tuple[str, str, str], Dict[str, str]] = defaultdict(dict)  # name without its extension: the extension
    written: Dict[Tuple[str, str, str], Dict[str, SmbFileOp]] = defaultdict(dict)
    gone: Dict[Tuple[str, str, str], Set[str]] = defaultdict(set)
    for item in files:
        place, name = (item.client_ip or "", item.server_ip or "", item.share or ""), item.filename.lower()
        if item.action == "Read":
            stem, _dot, kind = name.rpartition(".")
            read[place].setdefault(stem, kind)
        elif item.action == "Write" or item.action in _FILE_MADE:
            written[place].setdefault(name, item)
        elif item.action.startswith("Rename to "):
            stem, _dot, kind = name.rpartition(".")
            read[place].setdefault(stem, kind)
            written[place].setdefault(item.action[len("Rename to "):].rpartition("\\")[2].lower() if "\\" not in name else item.action[len("Rename to "):].lower(), item)
        elif item.action.startswith("Delete"):
            gone[place].add(name)
    for place, names in written.items():
        pairs: Dict[str, List[Tuple[str, SmbFileOp]]] = defaultdict(list)
        for name, item in names.items():
            stem, _dot, kind = name.rpartition(".")
            whole, _dot, own = stem.rpartition(".")  # report.docx.locked: the old name stands in the new one
            was = f"{stem}.{read[place][stem]}" if stem in read[place] else stem if read[place].get(whole) == own and own else ""
            if was and was != name and "." in was:
                pairs[kind].append((was, item))
        for kind, found in pairs.items():
            kinds = {was.rpartition(".")[2] for was, _item in found} - {kind}
            if len(found) < _REWRITTEN or len(kinds) < _KINDS:
                continue
            times = [item.ts for _was, item in found if item.ts]
            lost = sum(was in gone[place] for was, _item in found)
            first = min((item for _was, item in found), key=lambda item: item.packet)
            report("HIGH", "Files rewritten under a new extension",
                   f"{plural(len(found), 'file')} of {plural(len(kinds), 'kind')} on {place[2] or 'a share'} read and written back as .{kind}"
                   + (f" within {format_duration(max(times) - min(times))}" if len(times) > 1 and max(times) > min(times) else "")
                   + f", as ransomware does: {some([was.rpartition(chr(92))[2] for was, _item in found])}" + (f"; {lost:,} of the originals deleted" if lost else ""),
                   _Where(first.packet, first.ts or None), place[0], place[1], "T1486")


@memoize_analysis
def analyze_smb(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> SmbSummary:
    if TCP is None:
        return SmbSummary(path, errors=["Scapy not available"])

    total_packets = 0
    smb_packets = 0
    smb_ports: Counter[int] = Counter()
    versions = Counter()
    commands = Counter()
    requests = Counter()
    responses = Counter()
    error_codes = Counter()
    signed_packets = 0
    unsigned_packets = 0
    encrypted_packets = 0

    # Trackers
    shares: Dict[str, SmbShare] = {}
    sessions: Dict[
        Tuple[str, str, int], SmbSession
    ] = {}  # Key: ClientIP, ServerIP, SessionID (if determinable)
    conversations: Dict[Tuple[str, str], SmbConversation] = {}
    servers: Dict[str, SmbServer] = {}
    clients: Dict[str, SmbClient] = {}
    anomalies: List[SmbAnomaly] = []
    files: List[SmbFileOp] = []
    observed_users: Counter[str] = Counter()
    observed_domains: Counter[str] = Counter()

    # State tracking
    top_clients = Counter()
    top_servers = Counter()
    errors: List[str] = []
    # What waits for the server's answer, under the request's ids: (client,
    # server, session, message) in SMB2, (client, port, server, port,
    # process, message) in SMB1, where ids belong to one connection.
    pending_opens: Dict[Tuple, Tuple[int, str, Optional[str], _Where]] = {}
    asked_to_make: Dict[Tuple, bool] = {}
    pending_io: Dict[Tuple, int] = {}
    pending_auth: Dict[Tuple, Dict[str, object]] = {}
    pending_trees: Dict[Tuple, Tuple[str, _Where]] = {}
    # What the answers assigned.
    trees: Dict[Tuple, str] = {}
    file_ids: Dict[Tuple, Tuple[str, Optional[str]]] = {}
    roles: Dict[Tuple[str, int, str, int], Tuple[str, str]] = {}  # flow: client, server
    logon_tries: List[Tuple[Try, str]] = []  # with the reason of a refusal
    written: Dict[str, str] = {}  # account in small letters -> as it was written first
    denied: Dict[Tuple[str, str], List[Tuple[str, _Where]]] = defaultdict(list)
    open_logons: Set[Tuple[str, str]] = set()  # (client, server) with a guest or null session
    made_files: List[Tuple[str, str, str, str, bool, _Where]] = []  # name, share, client, server, whether the server said so
    refused_null: Dict[Tuple[str, str], List[_Where]] = defaultdict(list)
    first_contact: Dict[str, _Where] = {}  # client: its first request
    smb1_use: Dict[str, Counter[str]] = defaultdict(Counter)  # server: messages per client
    smb1_first: Dict[str, _Where] = {}
    smb1_offers: Dict[Tuple, List[str]] = {}
    ms17_calls: Dict[Tuple, str] = {}
    skipped_messages = 0
    first_skip_error: Optional[str] = None

    cap_warnings: Set[str] = set()

    def _cap_warn(key: str, message: str) -> None:
        if key in cap_warnings:
            return
        cap_warnings.add(key)
        errors.append(message)

    def _store_capped(
        store: Dict[Any, Any], key: Any, value: Any, limit: int, name: str
    ) -> bool:
        if key in store or len(store) < limit:
            store[key] = value
            return True
        what, variable = {
            "tree_map": ("mounted shares", "PCAPPER_MAX_SMB_TREES"), "file_ids": ("open files", "PCAPPER_MAX_SMB_FILE_IDS"),
        }.get(name, ("SMB requests that wait for an answer", "PCAPPER_MAX_SMB_PENDING"))
        _cap_warn(variable, limit_note(limit, what, variable, "what belongs to later ones may be missing"))
        return False

    def _append_capped(
        items: List[Any], item: Any, limit: int, key: str, message: str
    ) -> None:
        if len(items) >= limit:
            _cap_warn(key, message)
            return
        items.append(item)

    def _get_ip_pair(pkt: Packet) -> Tuple[str, str]:
        src_ip, dst_ip = extract_packet_endpoints(pkt)
        return src_ip or "0.0.0.0", dst_ip or "0.0.0.0"

    def _update_window(obj: Any, ts: Optional[float]) -> None:
        if ts is None:
            return
        if obj.first_seen is None or ts < obj.first_seen:
            obj.first_seen = ts
        if obj.last_seen is None or ts > obj.last_seen:
            obj.last_seen = ts

    def _track_segment(client: str, server: str, length: int, ts: Optional[float], from_client: bool) -> None:
        convo = _conversation(client, server)
        if convo is not None:
            convo.packets += 1
            convo.bytes += length
            if from_client:
                convo.client_bytes += length
            else:
                convo.server_bytes += length
            _update_window(convo, ts)

    def _conversation(client: str, server: str) -> Optional[SmbConversation]:
        convo = conversations.get((client, server))
        if convo is None:
            if len(conversations) >= MAX_SMB_CONVERSATIONS:
                _cap_warn(
                    "conversations",
                    limit_note(MAX_SMB_CONVERSATIONS, "SMB conversations", "PCAPPER_MAX_SMB_CONVERSATIONS"),
                )
                return None
            convo = conversations[(client, server)] = SmbConversation(client_ip=client, server_ip=server)
        return convo

    def _count_message(
        client: str, server: str, server_port: int, name: str, status_text: Optional[str], where: _Where
    ) -> None:
        """One message: a request, or with ``status_text`` its reply."""
        counter_inc(smb_ports, server_port)
        counter_inc(commands, name)
        convo = _conversation(client, server)
        if status_text is None:
            first_contact.setdefault(client, where)
            counter_inc(requests, name)
        else:
            counter_inc(responses, name)
            counter_inc(error_codes, status_text)
        if convo is None:
            return
        counter_inc(convo.commands, name)
        if status_text is None:
            convo.requests += 1
        else:
            convo.responses += 1
            counter_inc(convo.statuses, status_text)

    def _get_server(ip: str) -> SmbServer:
        srv = servers.get(ip)
        if srv is None:
            if len(servers) >= MAX_SMB_UNIQUE:
                _cap_warn("servers", limit_note(MAX_SMB_UNIQUE, "SMB servers", "PCAPPER_MAX_SMB_UNIQUE"))
                return SmbServer(ip=ip)
            srv = SmbServer(ip=ip)
            servers[ip] = srv
        return srv

    def _get_client(ip: str) -> SmbClient:
        cli = clients.get(ip)
        if cli is None:
            if len(clients) >= MAX_SMB_UNIQUE:
                _cap_warn("clients", limit_note(MAX_SMB_UNIQUE, "SMB clients", "PCAPPER_MAX_SMB_UNIQUE"))
                return SmbClient(ip=ip)
            cli = SmbClient(ip=ip)
            clients[ip] = cli
        return cli

    def _hex_guid(value: bytes) -> str:
        try:
            return str(uuid.UUID(bytes_le=value))
        except Exception:
            return value.hex()

    def _dialect_name(code: int) -> str:
        return SMB2_DIALECT_MAP.get(code, f"0x{code:04x}")

    def _dialect_family(name: str) -> str:
        if name.startswith("SMB3"):
            return "SMB3"
        if name.startswith("SMB2"):
            return "SMB2"
        return "SMB2/3"

    KRB5_OID_DER = b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"

    def _detect_auth_mechs(payload: bytes) -> Set[str]:
        mechs: Set[str] = set()
        if b"NTLMSSP" in payload:
            mechs.add("NTLM")
        if KRB5_OID_DER in payload or b"Kerberos" in payload or b"kerberos" in payload:
            mechs.add("Kerberos")
        return mechs

    def _set_auth_type(sess: SmbSession, auth: str) -> None:
        if not auth:
            return
        known = [token for token in (sess.auth_type or "").split("/") if token]
        if auth not in known:
            sess.auth_type = "/".join(known + [auth])

    def _split_unc_share(path: str) -> tuple[Optional[str], Optional[str]]:
        if not path:
            return None, None
        normalized = path.replace("/", "\\")
        if not normalized.startswith("\\\\"):
            return None, None
        trimmed = normalized.lstrip("\\")
        parts = [part for part in trimmed.split("\\") if part]
        if len(parts) < 2:
            return None, None
        share = f"\\\\{parts[0]}\\{parts[1]}"
        remainder = "\\".join(parts[2:]) if len(parts) > 2 else ""
        return share, remainder or None

    def _apply_auth_details(sess: SmbSession, details: Dict[str, object]) -> None:
        for mech in (
            details.get("mechs", []) if isinstance(details.get("mechs"), list) else []
        ):
            _set_auth_type(sess, str(mech))
        user = details.get("user")
        domain = details.get("domain")
        workstation = details.get("workstation")
        if user:
            sess.username = str(user)
        if domain:
            sess.domain = str(domain)
        if workstation:
            sess.workstation = str(workstation)

    def _anomaly(
        severity: str, title: str, description: str, where: _Where, client: str, server: str, attack: str = ""
    ) -> None:
        _append_capped(
            anomalies,
            SmbAnomaly(severity, title, description, where.packet, client, server, where.ts, attack),
            MAX_SMB_ANOMALIES,
            "anomalies",
            limit_note(MAX_SMB_ANOMALIES, "findings", "PCAPPER_MAX_SMB_ANOMALIES"),
        )

    def _session(client: str, server: str, session_id: int) -> Optional[SmbSession]:
        key = (client, server, session_id)
        sess = sessions.get(key)
        if sess is None:
            if len(sessions) >= MAX_SMB_SESSIONS:
                _cap_warn("sessions", limit_note(MAX_SMB_SESSIONS, "SMB sessions", "PCAPPER_MAX_SMB_SESSIONS"))
                return None
            sess = sessions[key] = SmbSession(client_ip=client, server_ip=server, session_id=session_id)
        return sess

    def _count_in_session(sess: SmbSession, size: int, ts: Optional[float], signed: Optional[bool]) -> None:
        sess.packets += 1
        sess.bytes += size
        sess.active = True
        if ts is not None:
            sess.start_ts = min(sess.start_ts or ts, ts)
            sess.last_seen = max(sess.last_seen, ts)
        if signed is not None:
            sess.signed_packets += int(signed)
            sess.unsigned_packets += int(not signed)

    # --- Logons ---

    def _logon_asked(key: Tuple, client: str, message: bytes, account: Tuple[str, str] = ("", "")) -> None:
        """A session setup request: who logs on, kept until the reply."""
        mechs = _detect_auth_mechs(message)
        names = ntlm_names(message)
        user, domain, workstation = names or ("", "", "")
        user, domain = user or account[0], domain or account[1]
        anonymous = names is not None and not user
        if user:
            counter_inc(observed_users, user)
            set_add_cap(_get_client(client).usernames, user, max_size=MAX_SMB_UNIQUE)
        if domain:
            counter_inc(observed_domains, domain)
            set_add_cap(_get_client(client).domains, domain, max_size=MAX_SMB_UNIQUE)
        if workstation:
            set_add_cap(_get_client(client).workstations, workstation, max_size=MAX_SMB_UNIQUE)
        if user or domain:
            mechs.add("NTLM")
        if user or domain or mechs:
            details = {"user": user, "domain": domain, "workstation": workstation, "mechs": sorted(mechs), "anonymous": anonymous}
            _store_capped(pending_auth, key, details, MAX_SMB_PENDING, "pending_auth")

    def _logon_answered(
        key: Tuple, client: str, server: str, session_id: int, status: int, guest: bool, null: bool, where: _Where
    ) -> None:
        asked = pending_auth.pop(key, None) or {}
        null = null or bool(asked.get("anonymous"))
        if status in LOGON_REFUSED:
            if null:
                refused_null[(client, server)].append(where)
                return
            who = str(asked.get("user") or "")
            logon_tries.append((Try(client, server, False, written.setdefault(who.lower(), who) or None, None, *where), LOGON_REFUSED[status]))
            return
        sess = _session(client, server, session_id) if session_id and status == STATUS_SUCCESS else None
        if sess is None:
            return
        if where.ts and not sess.start_ts:
            sess.start_ts = sess.last_seen = where.ts
        _apply_auth_details(sess, asked)
        name = str(sess.username or "").lower()
        null = null or name in {"anonymous", "anonymous logon"}
        if name and not null and not guest:
            logon_tries.append((Try(client, server, True, written.setdefault(name, str(sess.username)), None, *where), ""))
        sess.is_guest = sess.is_guest or guest or name == "guest"
        if guest:
            _set_auth_type(sess, "Guest")
        if null:
            _set_auth_type(sess, "Anonymous")
        if (sess.is_guest or null) and (client, server) not in open_logons:
            open_logons.add((client, server))
            if null:
                _anomaly("LOW", "Anonymous session accepted", "a logon without a name or password, by which old servers list their shares and accounts",
                         where, client, server)
            else:
                _anomaly("MEDIUM", "Guest logon accepted", f"{sess.username or 'an unknown account'} was let in as a guest: no password is checked",
                         where, client, server)

    # --- Shares ---

    def _tree_connected(client: str, server: str, share_path: str, status: Optional[int], where: _Where) -> None:
        """A share the client asked for. ``status``: the server's answer,
        None when the capture does not hold it."""
        share = shares.get(f"{server}|{share_path}")
        if share is None:
            if len(shares) >= MAX_SMB_SHARES:
                _cap_warn("shares", limit_note(MAX_SMB_SHARES, "SMB shares", "PCAPPER_MAX_SMB_SHARES"))
                return
            share = shares[f"{server}|{share_path}"] = SmbShare(
                share_path, server, is_admin=is_disk_admin_share(share_path)
            )
            set_add_cap(_get_server(server).shares, share_path, max_size=MAX_SMB_UNIQUE)
        if where.ts:
            share.first_seen = min(share.first_seen or where.ts, where.ts)
            share.last_seen = max(share.last_seen, where.ts)
        refused = status not in (None, STATUS_SUCCESS)
        if refused:
            share.refused += 1
        else:
            share.connect_count += 1
        if not share.is_admin:
            return
        if refused:
            _anomaly("LOW", "Administrative share refused", f"{share_path}: {_status_name(status)}", where, client, server)
        else:
            _anomaly("MEDIUM", "Administrative share opened", share_path + ("" if status is not None else "; no answer captured"),
                     where, client, server, "T1021.002")

    # --- Files ---

    def _file_op(
        action: str, name: str, share: Optional[str], client: str, server: str, where: _Where,
        size: int = 0, file_id: Optional[str] = None,
    ) -> int:
        """Index of the recorded operation, -1 when the list is full."""
        if len(files) >= MAX_SMB_FILES:
            _cap_warn("files", limit_note(MAX_SMB_FILES, "file operations", "PCAPPER_MAX_SMB_FILES"))
            return -1
        name = name or "(unknown)"
        files.append(SmbFileOp(filename=name, action=action, path=name, size=size, ts=where.ts or 0.0,
                               client_ip=client, server_ip=server, share=share, file_id=file_id, packet=where.packet))
        return len(files) - 1

    def _opened(
        key: Tuple, client: str, server: str, status: Optional[int], action: str, file_id: Tuple = ()
    ) -> None:
        """The server's answer to an open: what it did, and the file id that
        the reads and writes use from here on."""
        asked = pending_opens.pop(key, None)
        if asked is None:
            return
        op, name, share, where = asked
        if status == STATUS_SUCCESS:
            if file_id:
                _store_capped(file_ids, file_id, (name, share), MAX_SMB_FILE_IDS, "file_ids")
        elif status is not None:
            action = _OPEN_REFUSED.get(status, "Refused")
        if op >= 0 and action:
            files[op].action = action
        made = action in _FILE_MADE if status is not None else asked_to_make.pop(key, False)
        if made and share and not _is_pipe_share(share):
            _append_capped(made_files, (name, share, client, server, status is not None, where), MAX_SMB_FILES, "files", limit_note(MAX_SMB_FILES, "file operations", "PCAPPER_MAX_SMB_FILES"))

    def _io_answered(key: Tuple, status: int, size: Optional[int]) -> None:
        """The reply to a read, write, delete or rename. ``size``: the bytes a
        read returned."""
        op = pending_io.pop(key, -1)
        if not 0 <= op < len(files):
            return
        if size is not None:
            files[op].size = size
        if status in _OPEN_REFUSED or status == STATUS_SHARING_VIOLATION:
            files[op].action += " refused"
            files[op].size = 0

    def _parse_smb2(message: bytes, size: int, client: str, server: str, server_port: int, where: _Where) -> None:
        nonlocal signed_packets, unsigned_packets
        if len(message) < 64:
            return
        # MS-SMB2 2.2.1.2: ProtocolId(4) StructureSize(2) CreditCharge(2)
        # Status(4) Command(2) Credits(2) Flags(4) NextCommand(4) MessageId(8)
        # Reserved(4) TreeId(4) SessionId(8) Signature(16)
        status, cmd, flags = u32(message, 8), u16(message, 12), u32(message, 16)
        msg_id, tree_id, session_id = u64(message, 24), u32(message, 36), u64(message, 40)
        is_response = bool(flags & 1)
        # Negotiation, the logon and "still working" replies are never signed.
        signed = None if cmd in (SMB2_COM_NEGOTIATE, SMB2_COM_SESSION_SETUP) or (is_response and status == STATUS_PENDING) \
            else bool(flags & SMB2_FLAGS_SIGNED)
        signed_packets += int(signed is True)
        unsigned_packets += int(signed is False)
        name = f"SMB2:{SMB2_CMD_MAP.get(cmd, f'Unknown(0x{cmd:02X})')}"
        _count_message(client, server, server_port, name, _status_name(status) if is_response else None, where)
        if is_response and status == STATUS_ACCESS_DENIED and cmd != SMB2_COM_SESSION_SETUP:
            denied[(client, server)].append((name, where))

        # A session exists once its logon is answered with success.
        sess = _session(client, server, session_id) if session_id and cmd != SMB2_COM_SESSION_SETUP else None
        if sess is not None:
            facts = servers.get(server)
            if facts is not None and facts.signing_required is not None:
                sess.signing_required = facts.signing_required
            if sess.smb_version in ("Unknown", "SMB2/3"):
                dialects = facts.dialects if facts is not None else set()
                sess.smb_version = next((d[:4] for d in sorted(dialects, reverse=True) if d.startswith("SMB")), "SMB2/3")
            _count_in_session(sess, size, where.ts, signed)
        if is_response and status == STATUS_PENDING:
            return  # an interim reply: the real one follows

        data = message[64:]
        call = (client, server, session_id, msg_id)

        if cmd == SMB2_COM_NEGOTIATE:
            if not is_response and len(data) >= 36:
                cli = _get_client(client)
                if data[12:28].strip(b"\x00"):
                    cli.client_guid = _hex_guid(data[12:28])
                for i in range(36, 36 + u16(data, 2) * 2, 2):
                    if i + 2 <= len(data):
                        set_add_cap(cli.dialects, _dialect_name(u16(data, i)), max_size=MAX_SMB_UNIQUE)
            elif is_response and len(data) >= 64:
                # MS-SMB2 2.2.4: StructureSize(2) SecurityMode(2)
                # DialectRevision(2) NegotiateContextCount(2) ServerGuid(16)
                # Capabilities(4) ... — the GUID and capabilities used to be
                # read from the wrong offsets (mid-GUID), so both were junk.
                srv = _get_server(server)
                if data[8:24].strip(b"\x00"):
                    srv.server_guid = _hex_guid(data[8:24])
                if u16(data, 4) != 0x02FF:  # "SMB 2.???": the dialect comes with the next reply
                    set_add_cap(srv.dialects, _dialect_name(u16(data, 4)), max_size=MAX_SMB_UNIQUE)
                capabilities = u32(data, 24)
                for cap_bit, cap_name in SMB2_CAPABILITIES.items():
                    if capabilities & cap_bit:
                        set_add_cap(srv.capabilities, cap_name, max_size=MAX_SMB_UNIQUE)
                _signing_policy(client, server, bool(u16(data, 2) & SMB2_SIGNING_REQUIRED), where)

        elif cmd == SMB2_COM_SESSION_SETUP:
            if not is_response:
                _logon_asked(call[:2] + (msg_id,), client, message)
            else:
                session_flags = u16(data, 2) if status == STATUS_SUCCESS and len(data) >= 8 else 0
                _logon_answered(
                    call[:2] + (msg_id,), client, server, session_id, status,
                    bool(session_flags & SMB2_SESSION_FLAG_IS_GUEST), bool(session_flags & SMB2_SESSION_FLAG_IS_NULL), where,
                )
                sess = sessions.get((client, server, session_id))
                if sess is not None and session_flags & SMB2_SESSION_FLAG_ENCRYPT_DATA:
                    sess.encryption_required = True

        elif cmd == SMB2_COM_TREE_CONNECT:
            if not is_response:
                # The request carries TreeId 0; the reply assigns the id.
                start, length = u16(data, 4) - 64, u16(data, 6)
                if 0 <= start and length and start + length <= len(data):
                    path_text = decode_payload(data[start : start + length], encoding="utf-16le")
                    _store_capped(pending_trees, call, (path_text, where), MAX_SMB_PENDING, "pending_tree_connects")
            else:
                path_text, asked_at = pending_trees.pop(call, ("", where))
                if path_text:
                    _tree_connected(client, server, path_text, status, asked_at)
                    if status == STATUS_SUCCESS:
                        _store_capped(trees, (client, server, session_id, tree_id), path_text, MAX_SMB_TREE_MAP, "tree_map")

        elif cmd == SMB2_COM_CREATE:
            if not is_response and len(data) >= 56:
                # MS-SMB2 2.2.13: CreateDisposition 36, CreateOptions 40,
                # NameOffset 44, NameLength 46.
                start, length = u16(data, 44) - 64, u16(data, 46)
                if 0 <= start and length and start + length <= len(data):
                    filename = decode_payload(data[start : start + length], encoding="utf-16le")
                    share = trees.get((client, server, session_id, tree_id))
                    op = _file_op("Open", filename, share, client, server, where)
                    if _store_capped(pending_opens, call, (op, filename, share, where), MAX_SMB_PENDING, "pending_creates"):
                        asked_to_make[call] = u32(data, 36) in (0, 2, 4, 5)
                    if u32(data, 40) & 0x1000 and not (share and _is_pipe_share(share)):
                        _file_op("Delete on close", filename, share, client, server, where)
            elif is_response:
                asked_to_make.pop(call, None)
                made = _SMB2_CREATE_ACTIONS.get(u32(data, 4), "Open") if len(data) >= 80 else "Open"
                # MS-SMB2 2.2.14: the FileId is at 64, behind six 8-byte
                # times and sizes and two 4-byte fields; read from 56, no
                # read or write was ever matched to its file's name.
                _opened(call, client, server, status, made, (client, server, session_id, data[64:80]) if len(data) >= 80 else ())

        elif cmd in (SMB2_COM_READ, SMB2_COM_WRITE, SMB2_COM_SET_INFO):
            io = call + (cmd,)
            if is_response:
                _io_answered(io, status, (u32(data, 4) if status in (STATUS_SUCCESS, STATUS_BUFFER_OVERFLOW) else 0)
                             if cmd == SMB2_COM_READ else None)
            elif len(data) >= 32:
                filename, share = file_ids.get((client, server, session_id, data[16:32]), ("", None))
                share = share or trees.get((client, server, session_id, tree_id))
                action = {SMB2_COM_READ: "Read", SMB2_COM_WRITE: "Write"}.get(cmd, "")
                if cmd == SMB2_COM_SET_INFO:
                    body = data[u16(data, 8) - 64 :] if u16(data, 8) >= 64 else b""
                    if data[2] == 1 and data[3] in (0x0D, 0x40) and body[:1] and body[0] & 1:
                        action = "Delete"
                    elif data[2] == 1 and data[3] in (0x0A, 0x41):
                        action = f"Rename to {utf16(body[20 : 20 + u32(body, 16)])}"
                if action:
                    op = _file_op(action, filename, share, client, server, where,
                                  u32(data, 4) if cmd == SMB2_COM_WRITE else 0, data[16:32].hex())
                    if op >= 0:
                        _store_capped(pending_io, io, op, MAX_SMB_PENDING, "pending_io")

    def _signing_policy(client: str, server: str, required: bool, where: _Where) -> None:
        srv = _get_server(server)
        if srv.signing_required is None:
            srv.signing_required = required
            if not required:
                _anomaly("LOW", "SMB signing not required", f"{server} takes unsigned sessions, so a logon to it can be relayed", where, client, server)

    def _parse_smb1(
        message: bytes, size: int, client: str, server: str, client_port: int, server_port: int, where: _Where
    ) -> None:
        nonlocal signed_packets, unsigned_packets
        if len(message) < 32:
            return
        # MS-CIFS 2.2.3.1: Protocol(4) Command(1) Status(4) Flags(1) Flags2(2)
        # PIDHigh(2) SecurityFeatures(8) Reserved(2) TID(2) PIDLow(2) UID(2) MID(2)
        cmd, status, flags2 = message[4], u32(message, 5), u16(message, 10)
        tid, pid, uid, mid = (u16(message, at) for at in (24, 26, 28, 30))
        is_response = bool(message[9] & SMB1_FLAGS_RESPONSE)
        signed = None if cmd in (SMB1_COM_NEGOTIATE, SMB1_COM_SESSION_SETUP_ANDX) else bool(flags2 & SMB1_FLAGS2_SIGNED)
        signed_packets += int(signed is True)
        unsigned_packets += int(signed is False)
        if status and not flags2 & 0x4000:  # a DOS error: class, reserved, code
            status = _DOS_ERRORS.get((message[5], u16(message, 7)), status)
        status_text = _status_name(status) if status in NT_STATUS_MAP or flags2 & 0x4000 else (
            f"DOS error {message[5]}/{u16(message, 7)}")
        name = f"SMB1:{SMB1_COMMAND_NAMES.get(cmd, f'0x{cmd:02X}')}"
        _count_message(client, server, server_port, name, status_text if is_response else None, where)
        if is_response and status == STATUS_ACCESS_DENIED and cmd != SMB1_COM_SESSION_SETUP_ANDX:
            denied[(client, server)].append((name, where))
        if not smb1_offer_only(message):
            smb1_use[server][client] += 1
            smb1_first.setdefault(server, where)

        # Tree, user and file ids belong to one connection here, and a
        # request's id returns in its reply.
        conn = (client, client_port, server, server_port)
        call = conn + (pid, mid)
        sess = sessions.get((client, server, uid)) if uid else None
        if sess is not None:
            _count_in_session(sess, size, where.ts, signed)
        blocks = smb1_blocks(message)

        if cmd == SMB1_COM_NEGOTIATE:
            words, offer, _start = blocks.get(cmd, (b"", b"", 0))
            if not is_response:
                offered = [part[1:].decode("latin-1") for part in offer.split(b"\x00") if part[:1] == b"\x02" and part[1:]]
                for dialect in offered:
                    set_add_cap(_get_client(client).dialects, dialect, max_size=MAX_SMB_UNIQUE)
                _store_capped(smb1_offers, conn, offered, MAX_SMB_PENDING, "pending_negotiates")
            else:
                offered = smb1_offers.pop(conn, [])
                if len(words) >= 2 and u16(words, 0) < len(offered):
                    set_add_cap(_get_server(server).dialects, offered[u16(words, 0)], max_size=MAX_SMB_UNIQUE)
                if len(words) == 34:  # NT LM 0.12: SecurityMode follows the index
                    _signing_policy(client, server, bool(words[2] & 0x08), where)
            return

        if cmd in (SMB1_COM_TRANSACTION, SMB1_COM_TRANSACTION2):
            _check_ms17_010(cmd, message, blocks, is_response, status, mid, conn, client, server, where)
            return

        if not is_response:
            opened_as: Optional[Tuple[str, Optional[str]]] = None
            for part, (words, body, start) in blocks.items():
                if part == SMB1_COM_SESSION_SETUP_ANDX:
                    _logon_asked(call, client, message, smb1_logon(message))
                elif part == SMB1_COM_TREE_CONNECT_ANDX and len(words) >= 8:
                    path_text = smb1_text(message, body, start, u16(words, 6))
                    if path_text:
                        _store_capped(pending_trees, call, (path_text, where), MAX_SMB_PENDING, "pending_tree_connects")
                elif part in (SMB1_COM_NT_CREATE_ANDX, SMB1_COM_OPEN_ANDX):
                    filename = smb1_text(message, body, start, size=u16(words, 5) if part == SMB1_COM_NT_CREATE_ANDX else None)
                    share = trees.get(conn + (tid,))
                    opened_as = (filename, share)
                    op = _file_op("Open", filename, share, client, server, where)
                    if _store_capped(pending_opens, call, (op, filename, share, where), MAX_SMB_PENDING, "pending_creates"):
                        asked_to_make[call] = part == SMB1_COM_NT_CREATE_ANDX and u32(words, 35) in (0, 2, 4, 5)
                elif part in (SMB1_COM_READ_ANDX, SMB1_COM_WRITE_ANDX) and len(words) >= 10:
                    filename, share = file_ids.get(conn + (u16(words, 4),), opened_as or ("", None))
                    writing = part == SMB1_COM_WRITE_ANDX
                    length = (u16(words, 18) << 16 | u16(words, 20)) if writing and len(words) >= 24 else 0
                    op = _file_op("Write" if writing else "Read", filename, share or trees.get(conn + (tid,)),
                                  client, server, where, length)
                    if op >= 0:
                        _store_capped(pending_io, call + (part,), op, MAX_SMB_PENDING, "pending_io")
                elif part in (SMB1_COM_DELETE, SMB1_COM_RENAME):
                    names = _smb1_path_list(message, body, start)
                    if names:
                        action = "Delete" if part == SMB1_COM_DELETE else f"Rename to {names[1]}" if len(names) > 1 else "Rename"
                        op = _file_op(action, names[0], trees.get(conn + (tid,)), client, server, where)
                        if op >= 0:
                            _store_capped(pending_io, call + (part,), op, MAX_SMB_PENDING, "pending_io")
            return

        if cmd == SMB1_COM_SESSION_SETUP_ANDX:
            words = blocks.get(cmd, (b"", b"", 0))[0]
            _logon_answered(call, client, server, uid, status, len(words) >= 6 and bool(u16(words, 4) & 1), False, where)
            sess = sessions.get((client, server, uid)) if uid else None
            if sess is not None:
                sess.smb_version = "SMB1"
                facts = servers.get(server)
                sess.signing_required = bool(facts and facts.signing_required)
                if not sess.packets:
                    _count_in_session(sess, size, where.ts, signed)
        if call in pending_trees and (cmd == SMB1_COM_TREE_CONNECT_ANDX or SMB1_COM_TREE_CONNECT_ANDX in blocks or status):
            path_text, asked_at = pending_trees.pop(call)
            if cmd == SMB1_COM_TREE_CONNECT_ANDX or status not in LOGON_REFUSED:
                _tree_connected(client, server, path_text, status, asked_at)
                if status == STATUS_SUCCESS:
                    _store_capped(trees, conn + (tid,), path_text, MAX_SMB_TREE_MAP, "tree_map")
        for part, id_at, made_at in ((SMB1_COM_NT_CREATE_ANDX, 5, 7), (SMB1_COM_OPEN_ANDX, 4, 22)):
            if cmd != part and part not in blocks:
                continue
            words = blocks.get(part, (b"", b"", 0))[0]
            asked_to_make.pop(call, None)
            made = (_SMB2_CREATE_ACTIONS if part == SMB1_COM_NT_CREATE_ANDX else _SMB1_OPEN_RESULTS).get(
                u16(words, made_at) & 3, "Open")
            _opened(call, client, server, status, made, conn + (u16(words, id_at),) if len(words) >= id_at + 2 else ())
        for part, (words, _body, _start) in list(blocks.items()) or [(cmd, (b"", b"", 0))]:
            returned = (u16(words, 14) << 16 | u16(words, 10)) if part == SMB1_COM_READ_ANDX and len(words) >= 16 else 0
            _io_answered(call + (part,), status, returned if part == SMB1_COM_READ_ANDX else None)

    def _check_ms17_010(
        cmd: int, message: bytes, blocks: Dict[int, Tuple[bytes, bytes, int]], is_response: bool, status: int,
        mid: int, conn: Tuple, client: str, server: str, where: _Where,
    ) -> None:
        """What MS17-010 (EternalBlue) scanners and the DoublePulsar implant
        do that nothing else does."""
        words = blocks.get(cmd, (b"", b"", 0))[0]
        if not is_response:
            setup = u16(words, 28) if len(words) >= 30 else -1
            if cmd == SMB1_COM_TRANSACTION2 and setup == 0x000E:
                # TRANS2_SESSION_SETUP is reserved: no client sends it.
                ms17_calls[conn] = "implant"
                _anomaly("HIGH", "DoublePulsar implant command",
                         "Trans2 SESSION_SETUP, a reserved call used only to talk to the DoublePulsar SMB implant",
                         where, client, server, "T1210")
            elif cmd == SMB1_COM_TRANSACTION and setup == 0x0023 and len(words) >= 32 and u16(words, 30) == 0:
                ms17_calls[conn] = "probe"
        elif ms17_calls.get(conn) == "implant" and cmd == SMB1_COM_TRANSACTION2 and mid == 0x51:
            ms17_calls.pop(conn, None)
            _anomaly("CRITICAL", "DoublePulsar implant answered",
                     f"{server} replied with multiplex id 0x51: the implant is installed and running",
                     where, client, server, "T1210")
        elif ms17_calls.get(conn) == "probe" and cmd == SMB1_COM_TRANSACTION:
            ms17_calls.pop(conn, None)
            unpatched = status == STATUS_INSUFF_SERVER_RESOURCES
            _anomaly("HIGH" if unpatched else "MEDIUM", "MS17-010 vulnerability probe",
                     f"PeekNamedPipe on file id 0, answered {_status_name(status)}: "
                     + (f"{server} is open to EternalBlue" if unpatched else "a patched server's answer"),
                     where, client, server, "T1210")

    def _handle(messages: List[SmbMessage]) -> None:
        nonlocal encrypted_packets, skipped_messages, first_skip_error
        for origin, message, size in messages:
            src, dst, src_port, dst_port, where = origin
            try:
                is_reply = _says_reply(message)
                if is_reply is None:
                    client, server = roles.get((src, src_port, dst, dst_port)) or _by_port(src, dst, src_port, dst_port)
                    is_reply = client != src
                else:
                    client, server = (dst, src) if is_reply else (src, dst)
                    for key in ((src, src_port, dst, dst_port), (dst, dst_port, src, src_port)):
                        roles[key] = (client, server)
                client_port, server_port = (dst_port, src_port) if is_reply else (src_port, dst_port)
                magic = message[:4]
                if magic == SMB2_MAGIC:
                    counter_inc(versions, "SMB2/3")
                    _parse_smb2(message, size, client, server, server_port, where)
                elif magic == SMB1_MAGIC:
                    if not smb1_offer_only(message):
                        counter_inc(versions, "SMB1")
                    _parse_smb1(message, size, client, server, client_port, server_port, where)
                else:
                    _parse_transform(message, size, client, server, server_port, is_reply, where)
                    continue
            except Exception as exc:  # noqa: BLE001 — one malformed message must not end the pass
                skipped_messages += 1
                if first_skip_error is None:
                    first_skip_error = f"{type(exc).__name__}: {exc}"

    def _parse_transform(
        message: bytes, size: int, client: str, server: str, server_port: int, is_reply: bool, where: _Where
    ) -> None:
        """SMB3 messages whose content is sealed (encrypted) or compressed."""
        nonlocal encrypted_packets
        encrypted = message[:4] == SMB3_ENCRYPTED
        counter_inc(versions, "SMB3 encrypted" if encrypted else "SMB3 compressed")
        name = "SMB3:Encrypted" if encrypted else "SMB3:Compressed"
        counter_inc(smb_ports, server_port)
        counter_inc(commands, name)
        counter_inc(responses if is_reply else requests, name)
        convo = _conversation(client, server)
        if convo is not None:
            counter_inc(convo.commands, name)
            convo.requests += int(not is_reply)
            convo.responses += int(is_reply)
        if encrypted:
            encrypted_packets += 1
            sess = _session(client, server, u64(message, 44)) if len(message) >= 52 and u64(message, 44) else None
            if sess is not None:
                sess.encrypted = True
                sess.smb_version = "SMB3"
                _count_in_session(sess, size, where.ts, None)
        elif len(message) >= 16 and not u16(message, 10) & 1 and u32(message, 4) + u32(message, 12) > 0xFFFFFFFF:
            # MS-SMB2 2.2.42.1: OriginalCompressedSegmentSize + Offset wraps
            # around 32 bits, which is the bug and never a real size.
            _anomaly("HIGH", "SMBGhost exploit attempt (CVE-2020-0796)",
                     f"Compression header whose size (0x{u32(message, 4):08x}) and offset (0x{u32(message, 12):x}) overflow",
                     where, client, server, "T1210")

    def _looks_like_smb(payload: bytes) -> bool:
        return any(payload.find(magic, 0, 12) != -1 for magic in MAGICS)

    def _update_host_stats(
        client: str, server: str, length: int, ts: Optional[float]
    ) -> None:
        counter_inc(top_clients, client)
        counter_inc(top_servers, server)
        cli = _get_client(client)
        srv = _get_server(server)
        cli.packets += 1
        cli.bytes += length
        srv.packets += 1
        srv.bytes += length
        _update_window(cli, ts)
        _update_window(srv, ts)

    # SMB found on other ports: later segments there are read too.
    other_ports: Set[Tuple[int, int]] = set()
    reader = SmbReader()

    for pkt in iter_packets(
        path, packets=packets, meta=meta, show_status=show_status, lite=True
    ):
        total_packets += 1
        number = frame_number(pkt, total_packets)
        if type(pkt) is LitePacket:
            # Only TCP segments on the SMB ports, or whose payload looks like
            # SMB, go further: decided from the record's bytes.
            l4 = pkt.lite_l4()
            if l4 is None:
                continue  # no TCP layer
            if l4 is not UNSUPPORTED:
                if not l4[0]:
                    continue  # UDP: getlayer(TCP) finds nothing
                if (
                    l4[1] not in (445, 139)
                    and l4[2] not in (445, 139)
                    and (l4[1], l4[2]) not in other_ports
                    and not _looks_like_smb(pkt.wire_payload()[0])
                ):
                    continue
            pkt = pkt.materialize()
        tcp_layer = pkt.getlayer(TCP)
        if tcp_layer is None:
            continue
        try:
            payload, lost = _segment(tcp_layer)
            src_port, dst_port = int(tcp_layer.sport), int(tcp_layer.dport)
            standard_port = src_port in (445, 139) or dst_port in (445, 139)
            if not standard_port:
                if (src_port, dst_port) not in other_ports:
                    if not _looks_like_smb(payload):
                        continue
                    other_ports.update(((src_port, dst_port), (dst_port, src_port)))
            opening = bool(int(tcp_layer.flags or 0) & 0x02)
            if not payload and not lost and not opening:
                continue
            src, dst = _get_ip_pair(pkt)
            flow = (src, src_port, dst, dst_port)
            if opening and reader.opens(flow, int(tcp_layer.seq or 0)):
                _handle(reader.restart(flow))
            if not payload and not lost:
                continue
            smb_packets += 1
            ts = safe_float(getattr(pkt, "time", None))
            where = _Where(number, ts)
            _handle(reader.feed(
                flow, (int(tcp_layer.seq or 0) + int(opening)) % (1 << 32), payload, lost,
                (src, dst, src_port, dst_port, where),
            ))
            client, server = roles.get(flow) or _by_port(src, dst, src_port, dst_port)
            from_client = src == client and (src != dst or src_port not in (445, 139))
            _track_segment(client, server, len(payload) + lost, ts, from_client)
            _update_host_stats(client, server, len(payload) + lost, ts)
        except Exception as exc:  # noqa: BLE001 — one malformed record must not end the pass
            skipped_messages += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"
    _handle(reader.finish())

    def _ends(key: Tuple) -> Tuple[str, str]:
        return (key[0], key[1]) if len(key) == 4 else (key[0], key[2])  # SMB2, SMB1

    for key, (path_text, where) in list(pending_trees.items()):
        _tree_connected(*_ends(key), path_text, None, where)
    for key in list(pending_opens):
        _opened(key, *_ends(key), None, "")

    if skipped_messages:
        errors.append(
            f"{plural(skipped_messages, 'SMB message')} skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )

    for server, users in smb1_use.items():
        _anomaly(
            "LOW", "SMBv1 in use",
            f"{plural(sum(users.values()), 'message')} between {server} and {plural(len(users), 'client')}: WannaCry spread through this version "
            "(MS17-010), and it encrypts nothing",
            smb1_first[server], users.most_common(1)[0][0], server,
        )
    _judge_logons(logon_tries, _anomaly)
    for (client, server), tries in refused_null.items():
        _anomaly("INFO", "Anonymous session refused", plural(len(tries), "try", "tries"), tries[0], client, server)
    for (client, server), refusals in denied.items():
        calls = Counter(name for name, _where in refusals)
        # Denied opens and mounts are someone trying doors; Explorer is denied
        # attribute queries all day.
        doors = sum(n for name, n in calls.items() if name.endswith(("Create", "Create AndX", "Tree Connect", "Tree Connect AndX")))
        if doors:
            _anomaly(
                "MEDIUM" if doors >= 10 else "LOW", "Shares or files refused", f"{plural(doors, 'time')}: "
                + ", ".join(f"{name.partition(':')[2]} ({n})" for name, n in calls.most_common(4)),
                refusals[0][1], client, server, "T1135" if doors >= 10 else "",
            )
    _judge_copies(made_files, _anomaly)
    _judge_pipes(files, _anomaly)
    _judge_rewrites(files, _anomaly)

    servers_reached = Counter(client for client, _server in conversations)
    for client, reached in servers_reached.items():
        if reached >= LATERAL_HOSTS:
            _anomaly("MEDIUM", "Many SMB servers contacted",
                     f"{plural(reached, 'server')}, as spreading malware does, and an administrator, a backup or a scanner",
                     first_contact.get(client, _Where(0, None)), client, "", "T1021.002")

    return SmbSummary(
        path=path,
        total_packets=total_packets,
        smb_packets=smb_packets,
        smb_ports=smb_ports,
        versions=versions,
        commands=commands,
        requests=requests,
        responses=responses,
        error_codes=error_codes,
        signed_packets=signed_packets,
        unsigned_packets=unsigned_packets,
        encrypted_packets=encrypted_packets,
        sessions=list(sessions.values()),
        conversations=list(conversations.values()),
        servers=list(servers.values()),
        clients=list(clients.values()),
        shares=list(shares.values()),
        files=files,
        observed_users=observed_users,
        observed_domains=observed_domains,
        anomalies=anomalies,
        top_clients=top_clients,
        top_servers=top_servers,
        errors=errors,
    )
