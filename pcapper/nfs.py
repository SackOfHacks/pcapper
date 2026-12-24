"""NFS (ONC RPC program 100003) on TCP or UDP 2049.

What an investigation needs from NFS: which client, as which user, did what
to which file, and whether the server let it. The user is the AUTH_SYS uid;
the string beside it is the client's *machine name* (RFC 5531), its
hostname, not an account. NFSv3 calls (RFC 1813) are decoded argument by
argument and matched to their replies by XID. A file's name comes from the
LOOKUP or CREATE that produced its file handle, as Wireshark's file-name
snooping does, not from strings in the payload. READ and WRITE fold into one
row per file with the bytes moved. NFSv4 COMPOUND calls are counted, not
decoded.

Findings key on outcomes: a setuid file left owned by root (the
no_root_squash privilege escalation), an export that keeps client root as
root, refused calls, and mass reads or changes. A uid 0 in a call is not one:
Linux clients send it for every mount-time FSINFO/GETATTR, and a server
that squashes root maps it to nobody.
"""

from __future__ import annotations

import struct
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Packet, Raw
except Exception:  # pragma: no cover
    IP = TCP = UDP = Raw = None  # type: ignore

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import (
    counter_inc,
    decode_payload,
    extract_packet_endpoints,
    memoize_analysis,
    safe_float,
    set_add_cap,
)

RPC_CALL = 0
RPC_REPLY = 1
RPC_MSG_ACCEPTED = 0
RPC_MSG_DENIED = 1
RPC_SUCCESS = 0
RPC_ACCEPT_STATUS = {
    0: "SUCCESS",
    1: "PROG_UNAVAIL",
    2: "PROG_MISMATCH",
    3: "PROC_UNAVAIL",
    4: "GARBAGE_ARGS",
    5: "SYSTEM_ERR",
}

NFS_PROGRAM = 100003
NFS_PORT = 2049

NFS_V3_PROC = {
    0: "NULL",
    1: "GETATTR",
    2: "SETATTR",
    3: "LOOKUP",
    4: "ACCESS",
    5: "READLINK",
    6: "READ",
    7: "WRITE",
    8: "CREATE",
    9: "MKDIR",
    10: "SYMLINK",
    11: "MKNOD",
    12: "REMOVE",
    13: "RMDIR",
    14: "RENAME",
    15: "LINK",
    16: "READDIR",
    17: "READDIRPLUS",
    18: "FSSTAT",
    19: "FSINFO",
    20: "PATHCONF",
    21: "COMMIT",
}

NFS_V4_PROC = {
    0: "NULL",
    1: "COMPOUND",
}

NFS_STATUS = {
    0: "OK",
    1: "PERM",
    2: "NOENT",
    5: "IO",
    6: "NXIO",
    13: "ACCES",
    17: "EXIST",
    18: "XDEV",
    19: "NODEV",
    20: "NOTDIR",
    21: "ISDIR",
    22: "INVAL",
    27: "FBIG",
    28: "NOSPC",
    30: "ROFS",
    31: "MLINK",
    63: "NAMETOOLONG",
    66: "NOTEMPTY",
    69: "DQUOT",
    70: "STALE",
    10001: "BADHANDLE",
    10003: "BAD_COOKIE",
    10004: "NOTSUPP",
    10005: "TOOSMALL",
    10006: "SERVERFAULT",
}

AUTH_NULL = 0
AUTH_UNIX = 1

# The operations a file timeline lists. LOOKUP, GETATTR, ACCESS, READDIR ...
# only count (Procedures, -v): they ask, they change nothing.
_TIMELINE_OPS = {"CREATE", "MKDIR", "SYMLINK", "MKNOD", "REMOVE", "RMDIR", "RENAME", "LINK", "SETATTR", "READ", "WRITE"}
_NAMING_OPS = {"LOOKUP", "CREATE", "MKDIR", "SYMLINK", "MKNOD"}
_DENIALS = {"ACCES", "PERM", "RPC_AUTH_ERROR"}
_FH_MAX = 64  # NFS3_FHSIZE
_NAME_MAX = 4096
_MAX_RECORD = 1 << 24
_MAX_PENDING = 65536
_MAX_HANDLES = 200_000
_MAX_FILE_OPS = 50_000
_MAX_DISTINCT = 10_000
# Refusals that read as someone trying files or UIDs, not one permission check.
_DENIAL_PROBE = 10
_BULK_FILES = 100


@dataclass
class NfsConversation:
    client_ip: str
    server_ip: str
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    requests: int = 0
    responses: int = 0
    procedures: Counter[str] = field(default_factory=Counter)
    statuses: Counter[str] = field(default_factory=Counter)


@dataclass
class NfsServer:
    ip: str
    versions: Set[str] = field(default_factory=set)
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NfsClient:
    ip: str
    versions: Set[str] = field(default_factory=set)
    uids: Set[int] = field(default_factory=set)
    gids: Set[int] = field(default_factory=set)
    # AUTH_SYS machine names: the client's hostname as it reports it.
    usernames: Set[str] = field(default_factory=set)
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NfsSession:
    client_ip: str
    server_ip: str
    xid: int
    start_ts: Optional[float]
    end_ts: Optional[float]
    procedure: Optional[str]
    status: Optional[str]


@dataclass
class NfsFileOp:
    action: str
    name: str
    client_ip: str
    server_ip: str
    ts: Optional[float]
    uid: Optional[int] = None
    target: str = ""  # RENAME/LINK: the new name; SYMLINK: what it points to
    detail: str = ""  # SETATTR/CREATE/MKDIR: the mode, owner or size set
    mode: Optional[int] = None  # the mode the call set
    result: str = ""  # OK, NOENT, ACCES ...; "" when no reply was seen
    owner_uid: Optional[int] = None  # the file's owner after the call (reply attributes)
    bytes: int = 0  # READ/WRITE: bytes moved
    calls: int = 1  # READ/WRITE: calls folded into this row
    last_ts: Optional[float] = None


@dataclass
class NfsAnomaly:
    severity: str
    title: str
    description: str
    packet_index: int
    src: str
    dst: str
    mitre: str = ""


@dataclass
class NfsSummary:
    path: Path
    total_packets: int
    nfs_packets: int
    versions: Counter[str]
    procedures: Counter[str]
    requests: Counter[str]
    responses: Counter[str]
    status_codes: Counter[str]
    conversations: List[NfsConversation]
    servers: List[NfsServer]
    clients: List[NfsClient]
    sessions: List[NfsSession]
    files: List[NfsFileOp]
    artifacts: List[str]
    observed_users: Counter[str]
    anomalies: List[NfsAnomaly]
    top_clients: Counter[str]
    top_servers: Counter[str]
    errors: List[str]


def _update_time(obj, ts: Optional[float]) -> None:
    if ts is None:
        return
    if obj.first_seen is None or ts < obj.first_seen:
        obj.first_seen = ts
    if obj.last_seen is None or ts > obj.last_seen:
        obj.last_seen = ts


def _get_ip_pair(pkt: Packet) -> Tuple[str, str]:
    src_ip, dst_ip = extract_packet_endpoints(pkt)
    return src_ip or "0.0.0.0", dst_ip or "0.0.0.0"


def _rpc_records(payload: bytes) -> list[bytes]:
    """The RPC messages in a TCP segment (RFC 5531 record marking): each
    behind a 4-byte marker (last-fragment bit, length). A record longer than
    the segment yields its start, which holds the header and arguments. A
    segment continuing an earlier record has no marker; an implausible
    length ends the walk, and the reply/program checks reject the rest."""
    records: list[bytes] = []
    pos = 0
    while pos + 4 <= len(payload) and len(records) < 64:
        length = int.from_bytes(payload[pos : pos + 4], "big") & 0x7FFFFFFF
        if length < 8 or length > _MAX_RECORD:
            break
        records.append(payload[pos + 4 : pos + 4 + length])
        pos += 4 + length
    return records


def _rpc_align(length: int) -> int:
    return (length + 3) & ~3


def _parse_auth_unix(blob: bytes) -> Tuple[Optional[str], Optional[int], Optional[int]]:
    """(machine name, uid, gid) of an AUTH_SYS credential."""
    if len(blob) < 8:
        return None, None, None
    try:
        name_len = struct.unpack(">I", blob[4:8])[0]
        offset = 8
        name = None
        if name_len > 0 and offset + name_len <= len(blob):
            name = decode_payload(blob[offset : offset + name_len], encoding="latin-1")
        offset = _rpc_align(offset + name_len)
        if offset + 8 <= len(blob):
            uid = struct.unpack(">I", blob[offset : offset + 4])[0]
            gid = struct.unpack(">I", blob[offset + 4 : offset + 8])[0]
            return name, uid, gid
    except Exception:
        pass
    return None, None, None


class _Xdr:
    """XDR (RFC 4506) from a buffer: big-endian words, and opaques and
    strings padded to four bytes. Reading past the end raises IndexError."""

    __slots__ = ("buf", "pos")

    def __init__(self, buf: bytes, pos: int = 0) -> None:
        self.buf, self.pos = buf, pos

    def u32(self) -> int:
        end = self.pos + 4
        if end > len(self.buf):
            raise IndexError("XDR word past the end")
        value = int.from_bytes(self.buf[self.pos : end], "big")
        self.pos = end
        return value

    def u64(self) -> int:
        return (self.u32() << 32) | self.u32()

    def opaque(self, limit: int) -> bytes:
        size = self.u32()
        if size > limit:
            raise ValueError("XDR opaque longer than its type allows")
        end = self.pos + size
        if end > len(self.buf):
            raise IndexError("XDR opaque past the end")
        data = bytes(self.buf[self.pos : end])
        self.pos += _rpc_align(size)
        return data

    def string(self) -> str:
        return self.opaque(_NAME_MAX).decode("utf-8", errors="replace")

    def skip(self, size: int) -> None:
        if self.pos + size > len(self.buf):
            raise IndexError("XDR skip past the end")
        self.pos += size


def _sattr3(x: _Xdr) -> dict:
    """The attributes a SETATTR, CREATE or MKDIR sets (sattr3)."""
    out: dict = {}
    if x.u32():
        out["mode"] = x.u32()
    if x.u32():
        out["uid"] = x.u32()
    if x.u32():
        out["gid"] = x.u32()
    if x.u32():
        out["size"] = x.u64()
    for _ in ("atime", "mtime"):
        if x.u32() == 2:  # SET_TO_CLIENT_TIME: an nfstime3 follows
            x.skip(8)
    return out


def _fattr3(x: _Xdr) -> dict:
    ftype, mode, _nlink, uid, gid = (x.u32() for _ in range(5))
    size = x.u64()
    x.skip(8 + 8 + 8 + 8 + 24)  # used, rdev, fsid, fileid, atime/mtime/ctime
    return {"type": ftype, "mode": mode, "uid": uid, "gid": gid, "size": size}


def _post_op_attr(x: _Xdr) -> Optional[dict]:
    return _fattr3(x) if x.u32() else None


def _wcc_data(x: _Xdr) -> Optional[dict]:
    """The attributes after a change (wcc_data: pre_op_attr, post_op_attr)."""
    if x.u32():
        x.skip(24)  # wcc_attr: size, mtime, ctime
    return _post_op_attr(x)


def _nfs3_args(proc: str, x: _Xdr) -> dict:
    """The arguments of an NFSv3 call that name or change a file."""
    args: dict = {}
    try:
        if proc in ("LOOKUP", "REMOVE", "RMDIR", "CREATE", "MKDIR", "SYMLINK", "MKNOD", "RENAME"):
            args["dir"], args["name"] = x.opaque(_FH_MAX), x.string()
            if proc == "CREATE":
                if x.u32() in (0, 1):  # UNCHECKED/GUARDED carry sattr3, EXCLUSIVE a verifier
                    args["sattr"] = _sattr3(x)
            elif proc in ("MKDIR", "SYMLINK"):
                args["sattr"] = _sattr3(x)
                if proc == "SYMLINK":
                    args["target"] = x.string()
            elif proc == "RENAME":
                args["to_dir"], args["to_name"] = x.opaque(_FH_MAX), x.string()
        elif proc == "LINK":
            args["fh"] = x.opaque(_FH_MAX)
            args["to_dir"], args["to_name"] = x.opaque(_FH_MAX), x.string()
        elif proc == "SETATTR":
            args["fh"] = x.opaque(_FH_MAX)
            args["sattr"] = _sattr3(x)
        elif proc in ("READ", "WRITE"):
            args["fh"] = x.opaque(_FH_MAX)
            args["offset"], args["count"] = x.u64(), x.u32()
        elif proc != "NULL":
            args["fh"] = x.opaque(_FH_MAX)
    except (IndexError, ValueError):
        args["truncated"] = True
    return args


def _nfs3_result(proc: str, x: _Xdr) -> dict:
    """What an NFS3_OK reply says: the new object's handle and attributes,
    the attributes after a change, the bytes a READ or WRITE moved."""
    result: dict = {}
    try:
        if proc == "LOOKUP":
            result["obj"] = x.opaque(_FH_MAX)
            result["attrs"] = _post_op_attr(x)
        elif proc in ("CREATE", "MKDIR", "SYMLINK", "MKNOD"):
            result["obj"] = x.opaque(_FH_MAX) if x.u32() else None
            result["attrs"] = _post_op_attr(x)
        elif proc == "SETATTR":
            result["attrs"] = _wcc_data(x)
        elif proc == "READ":
            result["attrs"] = _post_op_attr(x)
            result["count"] = x.u32()
        elif proc == "WRITE":
            result["attrs"] = _wcc_data(x)
            result["count"] = x.u32()
    except (IndexError, ValueError):
        pass
    return result


def _fh_label(fh: bytes) -> str:
    """A handle with no name seen, as Wireshark hashes it (nfs.fh.hash)."""
    return f"fh 0x{zlib.crc32(fh):08x}"


def _sattr_text(sattr: dict) -> str:
    parts = []
    if "mode" in sattr:
        parts.append(f"mode {sattr['mode'] & 0o7777:04o}")
    if "uid" in sattr or "gid" in sattr:
        parts.append(f"owner {sattr.get('uid', '-')}:{sattr.get('gid', '-')}")
    if "size" in sattr:
        parts.append(f"size {sattr['size']}")
    return ", ".join(parts)


@memoize_analysis
def analyze_nfs(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> NfsSummary:
    if TCP is None:
        return NfsSummary(
            path, 0, 0, Counter(), Counter(), Counter(), Counter(), Counter(),
            [], [], [], [], [], [], Counter(), [], Counter(), Counter(), ["Scapy not available"],
        )

    total_packets = 0
    nfs_packets = 0

    versions = Counter()
    procedures = Counter()
    requests = Counter()
    responses = Counter()
    status_codes = Counter()

    conversations: Dict[Tuple[str, str], NfsConversation] = {}
    servers: Dict[str, NfsServer] = {}
    clients: Dict[str, NfsClient] = {}
    sessions: Dict[Tuple[str, str, int], NfsSession] = {}
    files: List[NfsFileOp] = []
    artifacts: Set[str] = set()
    observed_users: Counter[str] = Counter()
    anomalies: List[NfsAnomaly] = []
    top_clients = Counter()
    top_servers = Counter()
    errors: List[str] = []

    # Calls awaiting their reply: (proc, args, uid, file-op row, version).
    pending: Dict[Tuple[str, str, int], tuple] = {}
    # (server, handle) -> path, and back: names learned from LOOKUP/CREATE.
    fh_names: Dict[Tuple[str, bytes], str] = {}
    name_fhs: Dict[Tuple[str, str], bytes] = {}
    rw_rows: Dict[tuple, NfsFileOp] = {}
    denied: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    readonly: Counter[Tuple[str, str]] = Counter()
    anon_calls: Counter[str] = Counter()
    files_read: Dict[str, set] = defaultdict(set)
    files_changed: Dict[Tuple[str, str], set] = defaultdict(set)  # (client, action)

    def _get_convo(client: str, server: str) -> NfsConversation:
        key = (client, server)
        convo = conversations.get(key)
        if convo is None:
            convo = NfsConversation(client_ip=client, server_ip=server)
            conversations[key] = convo
        return convo

    def _get_server(ip: str) -> NfsServer:
        srv = servers.get(ip)
        if srv is None:
            srv = NfsServer(ip=ip)
            servers[ip] = srv
        return srv

    def _get_client(ip: str) -> NfsClient:
        cli = clients.get(ip)
        if cli is None:
            cli = NfsClient(ip=ip)
            clients[ip] = cli
        return cli

    def _path(server: str, dir_fh: Optional[bytes], name: Optional[str]) -> str:
        base = fh_names.get((server, dir_fh)) if dir_fh else None
        return f"{base}/{name}" if base and name else (name or "")

    def _fh_name(server: str, fh: Optional[bytes]) -> str:
        if not fh:
            return ""
        return fh_names.get((server, fh)) or _fh_label(fh)

    def _learn(server: str, fh: Optional[bytes], name: str) -> None:
        if fh and name and len(fh_names) < _MAX_HANDLES:
            fh_names[(server, fh)] = name
            name_fhs[(server, name)] = fh

    def _changed(client: str, action: str, key: object) -> None:
        bucket = files_changed[(client, action)]
        if len(bucket) < _MAX_DISTINCT:
            bucket.add(key)

    def _record_op(proc: str, args: dict, client: str, server: str, uid: Optional[int], ts) -> Optional[NfsFileOp]:
        """The file-timeline row of a call (READ/WRITE fold per file)."""
        if proc not in _TIMELINE_OPS or args.get("truncated") and not args.get("fh") and not args.get("name"):
            return None
        if proc in ("READ", "WRITE"):
            fh = args.get("fh")
            if not fh:
                return None
            if proc == "READ":
                if len(files_read[client]) < _MAX_DISTINCT:
                    files_read[client].add((server, fh))
            else:
                _changed(client, "WRITE", (server, fh))
            key = (client, server, uid, proc, fh)
            row = rw_rows.get(key)
            if row is None:
                if len(files) >= _MAX_FILE_OPS:
                    return None
                row = NfsFileOp(action=proc, name=_fh_name(server, fh), client_ip=client, server_ip=server,
                                ts=ts, uid=uid, calls=0)
                rw_rows[key] = row
                files.append(row)
            row.calls += 1
            row.last_ts = ts
            if proc == "WRITE":
                row.bytes += int(args.get("count") or 0)
            return row
        sattr = args.get("sattr") or {}
        target, detail = "", ""
        if proc == "SETATTR":
            name = _fh_name(server, args.get("fh"))
            detail = _sattr_text(sattr)
            if not detail:
                return None  # times only: a touch, not worth a row
        elif proc == "LINK":
            name = _fh_name(server, args.get("fh"))
            target = _path(server, args.get("to_dir"), args.get("to_name"))
        else:
            name = _path(server, args.get("dir"), args.get("name"))
            if proc == "RENAME":
                target = _path(server, args.get("to_dir"), args.get("to_name"))
            elif proc == "SYMLINK":
                target = str(args.get("target") or "")
            elif "mode" in sattr:
                detail = f"mode {sattr['mode'] & 0o7777:04o}"
        if proc in ("CREATE", "REMOVE", "RENAME", "SETATTR", "MKNOD", "SYMLINK", "LINK"):
            _changed(client, proc, (server, name))
        if len(files) >= _MAX_FILE_OPS:
            return None
        row = NfsFileOp(action=proc, name=name or "?", client_ip=client, server_ip=server, ts=ts, uid=uid,
                        target=target, detail=detail, mode=sattr.get("mode"))
        files.append(row)
        return row

    def _call(rpc: bytes, xid: int, client: str, server: str, ts, cli: NfsClient, srv: NfsServer,
              convo: NfsConversation) -> None:
        if len(rpc) < 40:
            return
        rpcvers, prog, vers, proc = struct.unpack(">4I", rpc[8:24])
        if prog != NFS_PROGRAM or rpcvers != 2:
            return
        if vers == 3:
            proc_name = NFS_V3_PROC.get(proc, f"PROC_{proc}")
        elif vers == 4:
            proc_name = NFS_V4_PROC.get(proc, f"PROC_{proc}")
        else:
            proc_name = f"PROC_{proc}"
        label = f"NFSv{vers}"
        counter_inc(versions, label)
        set_add_cap(cli.versions, label)
        set_add_cap(srv.versions, label)
        counter_inc(procedures, proc_name)
        counter_inc(requests, proc_name)
        convo.requests += 1
        counter_inc(convo.procedures, proc_name)

        cred_flavor, cred_len = struct.unpack(">2I", rpc[24:32])
        cred_blob = rpc[32 : 32 + cred_len] if 32 + cred_len <= len(rpc) else b""
        uid: Optional[int] = None
        if cred_flavor == AUTH_UNIX:
            machine, uid, gid = _parse_auth_unix(cred_blob)
            if machine:
                set_add_cap(cli.usernames, machine)
                counter_inc(observed_users, machine)
            if uid is not None:
                set_add_cap(cli.uids, uid)
            if gid is not None:
                set_add_cap(cli.gids, gid)
        elif cred_flavor == AUTH_NULL and proc_name != "NULL":
            anon_calls[client] += 1

        sessions[(client, server, xid)] = NfsSession(
            client_ip=client, server_ip=server, xid=xid, start_ts=ts, end_ts=None,
            procedure=proc_name, status=None,
        )

        args: dict = {}
        row: Optional[NfsFileOp] = None
        pos = 32 + _rpc_align(cred_len)
        if vers == 3 and pos + 8 <= len(rpc):
            verf_len = int.from_bytes(rpc[pos + 4 : pos + 8], "big")
            args = _nfs3_args(proc_name, _Xdr(rpc, pos + 8 + _rpc_align(verf_len)))
            row = _record_op(proc_name, args, client, server, uid, ts)
            if row is not None:
                for text in (row.name, row.target):
                    if text and not text.startswith("fh 0x"):
                        set_add_cap(artifacts, text)
        if len(pending) < _MAX_PENDING:
            pending[(client, server, xid)] = (proc_name, args, uid, row, vers)

    def _reply(rpc: bytes, xid: int, client: str, server: str, ts, convo: NfsConversation, tcp: bool) -> None:
        if len(rpc) < 12:
            return
        key = (client, server, xid)
        call = pending.pop(key, None)
        if call is None and tcp:
            return  # a segment continuing an earlier record, read as a reply
        proc = call[0] if call else None
        reply_stat = int.from_bytes(rpc[8:12], "big")
        status_text: Optional[str] = None
        result: dict = {}
        if reply_stat == RPC_MSG_ACCEPTED and len(rpc) >= 24:
            verifier_len = int.from_bytes(rpc[16:20], "big")
            offset = 20 + _rpc_align(verifier_len)
            if verifier_len <= 400 and offset + 4 <= len(rpc):
                accept_stat = int.from_bytes(rpc[offset : offset + 4], "big")
                if accept_stat == RPC_SUCCESS:
                    if proc == "NULL":
                        status_text = "OK"  # NULL returns nothing
                    elif offset + 8 <= len(rpc):
                        nfs_status = int.from_bytes(rpc[offset + 4 : offset + 8], "big")
                        status_text = NFS_STATUS.get(nfs_status, f"NFS_STATUS_{nfs_status}")
                        if nfs_status == 0 and call is not None and call[4] == 3:
                            result = _nfs3_result(str(proc), _Xdr(rpc, offset + 8))
                    else:
                        status_text = "NFS_STATUS_TRUNCATED"
                else:
                    status_text = f"RPC_ACCEPT_{RPC_ACCEPT_STATUS.get(accept_stat, f'UNKNOWN_{accept_stat}')}"
        elif reply_stat == RPC_MSG_DENIED and len(rpc) >= 16:
            # AUTH_ERROR: the server refused the credential itself.
            status_text = "RPC_AUTH_ERROR" if int.from_bytes(rpc[12:16], "big") == 1 else "RPC_MISMATCH"
        if status_text is None:
            return
        counter_inc(status_codes, status_text)
        counter_inc(responses, proc or "REPLY")
        convo.responses += 1
        counter_inc(convo.statuses, status_text)
        sess = sessions.get(key)
        if sess:
            sess.end_ts = ts
            sess.status = status_text
        if call is None:
            if status_text in _DENIALS:
                denied[(client, server)].append("call")
            return

        proc_name, args, _uid, row, _vers = call
        if row is not None:
            if row.action in ("READ", "WRITE"):
                if status_text != "OK" or not row.result:
                    row.result = status_text
                if row.action == "READ":
                    row.bytes += int(result.get("count") or 0)
            else:
                row.result = status_text
            attrs = result.get("attrs")
            if attrs:
                row.owner_uid = attrs.get("uid")
        if status_text == "OK":
            if proc_name in _NAMING_OPS and result.get("obj"):
                _learn(server, result["obj"], _path(server, args.get("dir"), args.get("name")))
            elif proc_name == "RENAME":
                old = _path(server, args.get("dir"), args.get("name"))
                new = _path(server, args.get("to_dir"), args.get("to_name"))
                handle = name_fhs.pop((server, old), None)
                if handle is not None:
                    _learn(server, handle, new)
        elif status_text in _DENIALS:
            what = row.name if row is not None else (
                _path(server, args.get("dir"), args.get("name")) or _fh_name(server, args.get("fh")))
            entries = denied[(client, server)]
            if len(entries) < 1000:
                entries.append(f"{proc_name} {what}".strip())
        elif status_text == "ROFS":
            readonly[(client, server)] += 1

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            total_packets += 1
            if type(pkt) is LitePacket:
                # Only NFS-port traffic is looked at; the ports come from the
                # record's only TCP/UDP header, the rest is never dissected.
                l4 = pkt.lite_l4()
                if l4 is None:
                    continue
                if l4 is not UNSUPPORTED and l4[1] != NFS_PORT and l4[2] != NFS_PORT:
                    continue
                pkt = pkt.materialize()
            if TCP in pkt or UDP in pkt:
                tcp = TCP in pkt
                layer = pkt[TCP] if tcp else pkt[UDP]
                sport = getattr(layer, "sport", None)
                dport = getattr(layer, "dport", None)
                if sport != NFS_PORT and dport != NFS_PORT:
                    continue
                payload = b""
                if Raw in pkt:
                    payload = bytes(pkt[Raw])
                else:
                    try:
                        payload = bytes(layer.payload)
                    except Exception:
                        payload = b""
                if not payload:
                    continue

                nfs_packets += 1
                ts = safe_float(getattr(pkt, "time", None))
                src, dst = _get_ip_pair(pkt)
                is_request = dport == NFS_PORT
                client = src if is_request else dst
                server = dst if is_request else src
                length = len(payload)

                counter_inc(top_clients, client)
                counter_inc(top_servers, server)

                cli = _get_client(client)
                srv = _get_server(server)
                cli.packets += 1
                cli.bytes += length
                srv.packets += 1
                srv.bytes += length
                _update_time(cli, ts)
                _update_time(srv, ts)

                convo = _get_convo(client, server)
                convo.packets += 1
                convo.bytes += length
                _update_time(convo, ts)

                for rpc in (_rpc_records(payload) if tcp else [payload]):
                    if len(rpc) < 8:
                        continue
                    xid, msg_type = struct.unpack(">2I", rpc[:8])
                    if msg_type == RPC_CALL:
                        _call(rpc, xid, client, server, ts, cli, srv, convo)
                    elif msg_type == RPC_REPLY:
                        _reply(rpc, xid, client, server, ts, convo, tcp)
    except Exception as e:
        errors.append(str(e))

    # A setuid or setgid file the server left owned by root: the
    # no_root_squash escalation (copy a shell to the export as root, chmod
    # +s, run it on any host that mounts it). Without the reply's attributes
    # only the caller's uid 0 says so: MEDIUM.
    planted: Dict[Tuple[str, str], List[NfsFileOp]] = defaultdict(list)
    for op in files:
        if (op.action in ("SETATTR", "CREATE", "MKDIR") and op.result == "OK" and op.mode is not None
                and op.mode & 0o6000 and (op.owner_uid == 0 or (op.owner_uid is None and op.uid == 0))):
            planted[(op.client_ip, op.server_ip)].append(op)
    for (client, server), ops in planted.items():
        confirmed = any(op.owner_uid == 0 for op in ops)
        names = ", ".join(f"{op.name} ({op.mode & 0o7777:04o})" for op in ops[:3]) + (  # type: ignore[operator]
            f" +{len(ops) - 3}" if len(ops) > 3 else "")
        anomalies.append(NfsAnomaly(
            "HIGH" if confirmed else "MEDIUM",
            "Setuid root file planted over NFS" if confirmed else "Setuid bit set over NFS by a root client",
            names + ("; the server kept root as owner (no_root_squash)" if confirmed
                     else "; the reply did not say who owns it"),
            total_packets, client, server, mitre="T1548.001",
        ))

    # Root on the client stays root on the export: a file created as uid 0
    # came back owned by uid 0 (a squashing server makes it nobody's).
    honored = sorted({(op.client_ip, op.server_ip) for op in files
                      if op.action in ("CREATE", "MKDIR", "SYMLINK", "MKNOD") and op.uid == 0
                      and op.owner_uid == 0 and op.result == "OK"} - set(planted))
    for client, server in honored:
        anomalies.append(NfsAnomaly(
            "LOW", "NFS export honors client root (no_root_squash)",
            f"{client} created files as uid 0 and they stayed root's: root on any client is root on {server}'s export.",
            total_packets, client, server,
        ))

    for (client, server), entries in denied.items():
        probing = len(entries) >= _DENIAL_PROBE
        top = Counter(entries).most_common(3)
        anomalies.append(NfsAnomaly(
            "MEDIUM" if probing else "INFO", "NFS Access Denied",
            f"{server} refused {len(entries)} call(s) from {client}"
            + (" (trying files or UIDs?)" if probing else "") + ": "
            + ", ".join(text + (f" ×{n}" if n > 1 else "") for text, n in top),
            total_packets, client, server, mitre="T1083" if probing else "",
        ))
    for (client, server), n in readonly.items():
        anomalies.append(NfsAnomaly(
            "INFO", "NFS Read-only", f"{server} refused {n} write(s) from {client}: the export is read-only.",
            total_packets, client, server,
        ))
    for client, n in anon_calls.items():
        anomalies.append(NfsAnomaly(
            "INFO", "Anonymous (AUTH_NULL) NFS calls", f"{n} call(s) from {client} carried no credentials.",
            total_packets, client, "",
        ))

    # Mass reads are a harvest, a backup or a build; mass renames, or writes
    # with removals, are how ransomware leaves a share.
    for client, handles in files_read.items():
        if len(handles) >= _BULK_FILES:
            anomalies.append(NfsAnomaly(
                "MEDIUM", "NFS Bulk File Access",
                f"{client} read {len(handles)} distinct files: data harvesting, a backup or a build?",
                total_packets, client, "", mitre="T1039",
            ))
    by_client: Dict[str, Counter] = defaultdict(Counter)
    for (client, action), keys in files_changed.items():
        by_client[client][action] = len(keys)
    for client, counts in by_client.items():
        renamed, written, removed = counts.get("RENAME", 0), counts.get("WRITE", 0), counts.get("REMOVE", 0)
        changed = sum(counts.values())
        if renamed >= _BULK_FILES // 2 or (written >= _BULK_FILES and removed >= _BULK_FILES // 2):
            anomalies.append(NfsAnomaly(
                "HIGH", "NFS Bulk File Modification",
                f"{client} wrote {written}, renamed {renamed} and removed {removed} distinct files: "
                "the encrypt-and-rename or copy-and-delete pattern of ransomware.",
                total_packets, client, "", mitre="T1486",
            ))
        elif changed >= _BULK_FILES:
            anomalies.append(NfsAnomaly(
                "MEDIUM", "NFS Bulk File Modification",
                f"{client} changed {changed} distinct files ({', '.join(f'{a} {n}' for a, n in counts.most_common())}): "
                "a build, a sync or tampering?",
                total_packets, client, "",
            ))

    return NfsSummary(
        path=path,
        total_packets=total_packets,
        nfs_packets=nfs_packets,
        versions=versions,
        procedures=procedures,
        requests=requests,
        responses=responses,
        status_codes=status_codes,
        conversations=list(conversations.values()),
        servers=list(servers.values()),
        clients=list(clients.values()),
        sessions=list(sessions.values()),
        files=files,
        artifacts=sorted(artifacts),
        observed_users=observed_users,
        anomalies=anomalies,
        top_clients=top_clients,
        top_servers=top_servers,
        errors=errors,
    )
