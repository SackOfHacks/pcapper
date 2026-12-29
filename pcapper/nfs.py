"""NFS: which client, by which machine and user name it claims, mounted what and
did what to which file, and whether the server let it -- with what the port
mapper and the mount service gave away before.

A file's name comes from the call that produced its handle, as in Wireshark,
never from strings in a payload; reads and writes of a file are one row with the
bytes moved. The user is a number that the client makes up (AUTH_SYS), so what a
finding goes by is the server's answer: that root's file stayed root's, that a
call was refused. User 0 in a call is none: Linux sends it with every mount."""

from __future__ import annotations

import zlib
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import nfs_wire as wire
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import SEQ, Directions, Messages, Piece
from .utils import env_int, format_bytes_as_mb, is_outside, memoize_analysis, plural, safe_float, some, tcp_ack_of, transport_of

MAX_ROWS = env_int("PCAPPER_MAX_NFS_ROWS", 50_000, minimum=100)
_WAITING, _HANDLES = 65_536, 200_000
_MANY, _LOOKED_FOR = 100, 5  # files that one client reads or changes; hosts asked for one RPC service
_REFUSALS = 10
_SILENT = "no answer captured"
_WORDS = {
    "READ": "read", "WRITE": "write", "CREATE": "create", "MKDIR": "create folder", "SYMLINK": "create link", "MKNOD": "create device",
    "REMOVE": "delete", "RMDIR": "delete folder", "RENAME": "rename", "LINK": "hard link", "SETATTR": "change",
}
_MADE = frozenset({"create", "create folder", "create link", "create device"})
_ROOT = ("0", "root")


@dataclass
class NfsClient:
    """What one client asked of one server."""

    client: str
    server: str
    machines: Counter[str] = field(default_factory=Counter)  # its own names for itself
    users: set[int] = field(default_factory=set)
    groups: set[int] = field(default_factory=set)
    versions: Counter[str] = field(default_factory=Counter)
    call_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NfsExport:
    server: str
    path: str
    open_to: str  # hosts and networks, or everybody
    listed_count: int = 0


@dataclass
class NfsMount:
    ts: Optional[float]
    packet: int
    client: str
    machine: str
    server: str
    path: str
    what: str  # mount, unmount
    outcome: str = _SILENT


@dataclass
class NfsFileOp:
    action: str
    name: str
    client: str
    server: str
    user: Optional[int]
    ts: Optional[float]
    packet: int  # of the first call
    target: str = ""  # the new name, or what a link points to
    detail: str = ""  # the mode, owner or size that was set
    outcome: str = _SILENT
    owner: str = ""  # of the file, by the answer
    mode: Optional[int] = None  # that was set
    bytes: int = 0
    call_count: int = 1


@dataclass
class RpcService:
    """A service that a client asked a port mapper for."""

    client: str
    server: str
    service: str
    protocol: str
    port: int = 0  # 0: not there, or no answer
    asked_count: int = 0
    answer_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NfsSummary:
    path: Path
    total_packets: int = 0
    message_count: int = 0
    call_count: int = 0
    unanswered_count: int = 0
    versions: Counter[str] = field(default_factory=Counter)
    procedures: Counter[str] = field(default_factory=Counter)
    outcomes: Counter[str] = field(default_factory=Counter)
    clients: list[NfsClient] = field(default_factory=list)
    exports: list[NfsExport] = field(default_factory=list)
    mounts: list[NfsMount] = field(default_factory=list)
    files: list[NfsFileOp] = field(default_factory=list)
    services: list[RpcService] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def _seen(row: Any, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)


@dataclass
class _Origin:
    packet: int
    ts: Optional[float]


@dataclass
class _Asked:
    """A call that waits for its answer, with what it is about."""

    call: wire.RpcCall
    client: str
    server: str
    origin: _Origin
    about: Any = None

    @property
    def pair(self) -> tuple[str, str]:
        return self.client, self.server


def _settings(given: dict[str, Any]) -> str:
    parts = [f"mode {given['mode'] & 0o7777:04o}"] if "mode" in given else []
    parts += [f"owner {given.get('uid', '-')}:{given.get('gid', '-')}"] if "uid" in given or "gid" in given else []
    parts += [f"size {format_bytes_as_mb(given['size'])}"] if "size" in given else []
    return ", ".join(parts)


class _Reader:
    def __init__(self) -> None:
        self.clients: dict[tuple[str, str], NfsClient] = {}
        self.exports: dict[tuple[str, str], NfsExport] = {}
        self.mounts: list[NfsMount] = []
        self.files: list[NfsFileOp] = []
        self.services: dict[tuple, RpcService] = {}
        self.open: dict[tuple, _Asked] = {}
        self.names: dict[tuple[str, bytes], str] = {}  # (server, handle) -> path
        self.handles: dict[tuple[str, str], bytes] = {}
        self.moving: dict[tuple, NfsFileOp] = {}  # the rows of reads and writes
        self.refused: dict[tuple[str, str], list[tuple[str, Optional[int], _Origin]]] = defaultdict(list)
        self.let_in: dict[tuple[str, str], tuple[str, int, Optional[int], _Origin]] = {}  # (file, user refused, user let in, call)
        self.listings: dict[tuple[str, str, str], list] = {}  # (client, server, what) -> [times, the first]
        self.outside: dict[tuple[str, str, str], list] = {}
        self.versions: Counter[str] = Counter()
        self.procedures: Counter[str] = Counter()
        self.outcomes: Counter[str] = Counter()
        self.messages = self.calls = self.unanswered = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.full = False

    def _row(self, rows: dict, key: Any, kind: type, *start: Any) -> Any:
        row = rows.get(key)
        if row is None:
            row = kind(*start)
            if len(rows) < MAX_ROWS:
                rows[key] = row
            else:
                self.full = True
        return row

    def _keep(self, rows: list, row: Any) -> Any:
        if len(rows) < MAX_ROWS:
            rows.append(row)
        else:
            self.full = True
        return row

    def message(self, data: bytes, src: str, dst: str, sport: int, dport: int, origin: _Origin) -> None:
        said = wire.read(data)
        if said is None:
            return
        if isinstance(said, wire.RpcReply):
            asked = self.open.pop((dst, dport, src, sport, said.xid), None)
            if asked is not None:
                self._count(origin)
                self._answered(asked, said, origin)
            return
        if said.program not in wire.PROGRAMS:
            return
        self._count(origin)
        self.calls += 1
        key = (src, sport, dst, dport, said.xid)
        if key in self.open:  # sent again
            return
        asked = _Asked(said, src, dst, origin)
        try:
            self._asked(asked)
        except (IndexError, ValueError):
            pass  # cut short
        if len(self.open) >= _WAITING:
            self._silent(self.open.pop(next(iter(self.open))))
        self.open[key] = asked

    def _count(self, origin: _Origin) -> None:
        self.messages += 1
        if origin.ts is not None:
            self.first = origin.ts if self.first is None else min(self.first, origin.ts)
            self.last = origin.ts if self.last is None else max(self.last, origin.ts)

    def _asked(self, asked: _Asked) -> None:
        call = asked.call
        name = call.name
        if call.program == wire.NFS:
            self.versions[f"NFSv{call.version}"] += 1
            self.procedures[name] += 1
        if call.program in (wire.NFS, wire.MOUNT):
            client = self._row(self.clients, asked.pair, NfsClient, *asked.pair)
            client.call_count += 1
            client.versions[f"v{call.version}" if call.program == wire.NFS else "mount"] += 1
            if call.machine:
                client.machines[call.machine[:80]] += 1
            if call.user is not None and len(client.users) < 1_000:
                client.users.add(call.user)
                client.groups.add(call.group or 0)
            _seen(client, asked.origin.ts)
        if call.sealed:
            return
        if call.program == wire.PORTMAP and name == "GETPORT":
            program, version, protocol = wire.asked_service(call)
            asked.about = self._service(asked, program, version, protocol)
            asked.about.asked_count += 1
        elif call.program == wire.MOUNT and name in ("MNT", "UMNT"):
            what = "mount" if name == "MNT" else "unmount"
            asked.about = self._keep(self.mounts, NfsMount(
                asked.origin.ts, asked.origin.packet, asked.client, call.machine, asked.server, call.body.string(), what))
        elif call.program == wire.NFS and call.version == 3:
            asked.about = wire.arguments3(name, call.body)
        elif call.program == wire.NFS and name == "COMPOUND":
            asked.about = wire.arguments4(call.body)
            self.procedures.update(f"v4 {operation}" for operation, _about in asked.about)

    def _service(self, asked: _Asked, program: int, version: int, protocol: str) -> RpcService:
        service = f"{wire.PROGRAMS.get(program, f'program {program}')} v{version}"
        row = self._row(self.services, (*asked.pair, service, protocol), RpcService, *asked.pair, service, protocol)
        _seen(row, asked.origin.ts)
        return row

    def _answered(self, asked: _Asked, said: wire.RpcReply, origin: _Origin) -> None:
        call, name = asked.call, asked.call.name
        about_files = call.program in (wire.NFS, wire.MOUNT)
        if (about_files or call.program == wire.PORTMAP) and is_outside(*asked.pair) and not is_outside(asked.server, asked.client):
            self.outside.setdefault(("NFS" if about_files else "Port mapper", *asked.pair), [0, asked.origin])[0] += 1
        client = self.clients.get(asked.pair) if about_files else None
        if client is not None:
            _seen(client, origin.ts)
        if said.refusal:
            self._refusal(asked, client, said.refusal, name)
            return
        if call.sealed or name == "NULL":
            return
        try:
            if call.program == wire.PORTMAP:
                self._mapped(asked, said)
            elif call.program == wire.MOUNT:
                self._mounted(asked, said, client)
            elif call.program == wire.NFS and call.version == 3:
                self._answered3(asked, said, client)
            elif call.program == wire.NFS and call.version == 4:
                self._answered4(asked, said, client)
        except (IndexError, ValueError):
            pass  # cut short

    def _refusal(self, asked: _Asked, client: Optional[NfsClient], reason: str, what: str) -> None:
        """A call that the server did not take, or an operation that it refused."""
        self.outcomes[reason] += 1
        if client is not None and reason in wire.DENIED:
            client.refused_count += 1
            tried = self.refused[asked.pair]
            if len(tried) < MAX_ROWS:
                tried.append((what, asked.call.user, asked.origin))

    # --- the port mapper and the mount service

    def _mapped(self, asked: _Asked, said: wire.RpcReply) -> None:
        if asked.call.name == "GETPORT" and asked.about is not None:
            asked.about.answer_count += 1
            asked.about.port = wire.told_port(asked.call.version, said.body) or asked.about.port
        elif asked.call.name == "DUMP":
            self._listed(asked, "services")
            for program, version, protocol, port in wire.told_services(asked.call.version, said.body):
                row = self._service(asked, program, version, protocol)
                row.answer_count += 1
                row.port = port

    def _listed(self, asked: _Asked, what: str) -> None:
        self.listings.setdefault((*asked.pair, what), [0, asked.origin])[0] += 1

    def _mounted(self, asked: _Asked, said: wire.RpcReply, client: Optional[NfsClient]) -> None:
        name, row = asked.call.name, asked.about
        if name == "UMNT" and row is not None:
            row.outcome = "done"
        elif name == "MNT" and row is not None:
            reason = wire.status_text(said.body.u32())
            row.outcome = f"refused: {reason}" if reason else "done"
            if reason:
                self._refusal(asked, client, reason, f"mount {row.path}")
                return
            handle = said.body.opaque(128) if asked.call.version == 3 else said.body.data[said.body.at : said.body.at + 32]
            self._learn(asked.server, handle, row.path)
        elif name == "EXPORT":
            self._listed(asked, "exports")
            for path, groups in wire.told_exports(said.body):
                open_to = some(groups, 8) if groups else "everybody"
                self._row(self.exports, (asked.server, path), NfsExport, asked.server, path, open_to).listed_count += 1

    # --- files

    def _learn(self, server: str, handle: Optional[bytes], name: str) -> None:
        if handle and name and len(self.names) < _HANDLES:
            self.names[(server, handle)] = name
            self.handles[(server, name)] = handle

    def _named(self, server: str, handle: Optional[bytes]) -> str:
        """The path of a handle; one that no call produced goes by its hash, as in Wireshark."""
        return self.names.get((server, handle)) or f"file {zlib.crc32(handle):08x}" if handle else ""

    def _below(self, server: str, handle: Optional[bytes], name: str) -> str:
        base = self.names.get((server, handle)) if handle else None
        return f"{base.rstrip('/')}/{name}" if base else name

    def _moved(self, server: str, old: str, new: str) -> None:
        handle = self.handles.pop((server, old), None)
        if handle is not None:
            self._learn(server, handle, new)

    def _tell(self, asked: _Asked, operation: str, name: str, outcome: str, *, target: str = "", given: Optional[dict] = None,
              owner: object = "", size: int = 0, handle: Optional[bytes] = None) -> Optional[NfsFileOp]:
        action, given, user, origin = _WORDS[operation], given or {}, asked.call.user, asked.origin
        if action in ("read", "write"):
            key = (*asked.pair, user, action, handle or name)
            row = self.moving.get(key)
            if row is None:
                row = self.moving[key] = self._keep(self.files, NfsFileOp(action, name, *asked.pair, user, origin.ts, origin.packet, call_count=0))
            row.call_count += 1
            row.bytes += size
            if outcome != "done" or row.outcome == _SILENT:
                row.outcome = outcome
        else:
            detail = _settings(given)
            if action == "change" and not detail:
                return None  # the times only
            row = self._keep(self.files, NfsFileOp(action, name or "?", *asked.pair, user, origin.ts, origin.packet, target, detail, outcome,
                                                   mode=given.get("mode")))
        row.owner = str(owner).partition("@")[0] or row.owner
        return row

    def _verdict(self, asked: _Asked, client: Optional[NfsClient], status: int, what: str) -> str:
        reason, user = wire.status_text(status), asked.call.user
        if reason in wire.DENIED:
            self._refusal(asked, client, reason, what)
            return f"refused: {reason}"
        self.outcomes[reason or "done"] += 1
        if reason:
            return f"failed: {reason}"
        if user is not None and asked.pair not in self.let_in:
            for tried, refused, _origin in reversed(self.refused.get(asked.pair, [])[-50:]):
                if tried == what and refused not in (None, user):
                    self.let_in[asked.pair] = (what, user, refused, asked.origin)
                    break
        return "done"

    def _answered3(self, asked: _Asked, said: wire.RpcReply, client: Optional[NfsClient]) -> None:
        name, about, server = asked.call.name, asked.about or {}, asked.server
        status = said.body.u32()
        told = {} if status else wire.result3(name, said.body)
        file, target = self._about3(asked)
        outcome = self._verdict(asked, client, status, file)
        self._learn(server, told.get("handle"), file)
        if name in _WORDS:
            size = 0 if status else told.get("size", about.get("size", 0) if name == "WRITE" else 0)
            self._tell(asked, name, file, outcome, target=target, given=about.get("set"), owner=told.get("is", {}).get("uid", ""), size=size,
                       handle=about.get("at"))
        if name == "RENAME" and not status:
            self._moved(server, file, target)

    def _about3(self, asked: _Asked) -> tuple[str, str]:
        """(the file, its new name or what it points to) of a call of version 3"""
        about, server = asked.about, asked.server
        file = self._below(server, about.get("at"), about["name"]) if "name" in about else self._named(server, about.get("at"))
        return file, self._below(server, about.get("to"), about["new"]) if "new" in about else about.get("target", "")

    def _answered4(self, asked: _Asked, said: wire.RpcReply, client: Optional[NfsClient]) -> None:
        """The operations of a call work on a current file, one after the other,
        and on a second one that was put aside."""
        server, results = asked.server, wire.result4(said.body)[1]
        here, aside, handle = "", "", None
        latest: Optional[NfsFileOp] = None
        for (operation, about), (_name, status, told) in zip(asked.about or (), results):
            if operation in ("PUTROOTFH", "PUTPUBFH"):
                here, handle = "/", None
            elif operation == "PUTFH":
                here, handle = self._named(server, about.get("at")), about.get("at")
            elif operation == "SAVEFH":
                aside = here
            elif operation == "RESTOREFH":
                here, handle = aside, None
            elif operation == "GETFH":
                handle = told.get("handle")
                self._learn(server, handle, here)
            elif operation == "GETATTR":
                if latest is not None:
                    latest.owner = str(told.get("is", {}).get("uid", latest.owner)).partition("@")[0]
            elif operation in ("LOOKUP", "OPEN", "CREATE", "REMOVE", "RENAME", "LINK", "SETATTR", "READ", "WRITE"):
                below = here.rstrip("/")
                file = f"{aside.rstrip('/')}/{about['name']}" if operation == "RENAME" else f"{below}/{about['name']}" if "name" in about else here
                file, target = (aside if operation == "LINK" else file), f"{below}/{about['new']}" if "new" in about else about.get("target", "")
                outcome = self._verdict(asked, client, status, file)
                word = operation
                if operation == "CREATE":
                    word = {2: "MKDIR", 5: "SYMLINK"}.get(about.get("kind", 0), "MKNOD")
                elif operation == "OPEN":
                    word = "CREATE" if about.get("creates") else "" if not status else "WRITE" if about.get("access", 1) & 2 else "READ"
                if word in _WORDS:
                    latest = self._tell(asked, word, file, outcome, target=target, given=about.get("set"), size=told.get("size", 0),
                                        handle=handle if operation in ("READ", "WRITE") else None)
                if operation == "RENAME" and not status:
                    self._moved(server, file, target)
                if operation in ("LOOKUP", "OPEN", "CREATE") and not status:
                    here, handle = file, None

    # --- the end

    def _silent(self, asked: _Asked) -> None:
        self.unanswered += 1
        client = self.clients.get(asked.pair) if asked.call.program in (wire.NFS, wire.MOUNT) else None
        if client is not None:
            client.unanswered_count += 1
        name, about = asked.call.name, asked.about
        if asked.call.program == wire.NFS and asked.call.version == 3 and about and name in _WORDS:
            file, target = self._about3(asked)
            self._tell(asked, name, file, _SILENT, target=target, given=about.get("set"), size=about.get("size", 0) if name == "WRITE" else 0,
                       handle=about.get("at"))

    def finish(self) -> list[dict[str, object]]:
        for asked in list(self.open.values()):
            self._silent(asked)
        self.files.sort(key=lambda row: (row.ts or 0, row.packet))
        return [*self._planted(), *self._denied(), *self._many(), *self._given_away(), *self._looked_for()]

    def _planted(self) -> Iterable[dict[str, object]]:
        """A file that runs as root for everybody: copied to the export by root
        and marked so. It works where the server keeps root's files root's."""
        planted: dict[tuple[str, str], list[NfsFileOp]] = defaultdict(list)
        trusting: dict[tuple[str, str], list[NfsFileOp]] = defaultdict(list)
        for row in self.files:
            if row.outcome != "done":
                continue
            if (row.mode or 0) & 0o6000 and (row.owner in _ROOT or not row.owner and row.user == 0):
                planted[(row.client, row.server)].append(row)
            elif row.action in _MADE and row.user == 0 and row.owner in _ROOT:
                trusting[(row.client, row.server)].append(row)
        for pair, rows in planted.items():
            proven = any(row.owner for row in rows)
            names = some([f"{row.name} ({(row.mode or 0) & 0o7777:04o})" for row in rows], 3)
            said = "which the server keeps as root's: whoever runs it is root" if proven else "by root of the client; no answer says whose it is"
            yield _finding("high" if proven else "warning", "Setuid root file planted over NFS", f"{names}, {said}", *pair, rows[0], "T1548.001")
        for pair, rows in trusting.items():
            if pair not in planted:
                yield _finding("low", "NFS export trusts root of its clients",
                               f"{plural(len(rows), 'file')} made by root of {pair[0]} stayed root's, {rows[0].name} for one: "
                               "root of any client is root there", *pair, rows[0])

    def _denied(self) -> Iterable[dict[str, object]]:
        for pair, tried in self.refused.items():
            names = list(dict.fromkeys(what for what, _user, _origin in tried))
            many = len(names) >= _REFUSALS
            yield _finding("warning" if many else "low", "Many files refused over NFS" if many else "Access refused over NFS",
                           f"{pair[1]} refused {plural(len(tried), 'call')}: {some(names, 3)}", *pair, tried[0][2], "T1083" if many else "")
        for pair, (what, user, refused, origin) in self.let_in.items():
            text = f"{what}: refused to user {refused}, then given to user {user} of the same client, which makes up its users itself"
            yield _finding("warning", "Refused NFS file given to another user", text, *pair, origin)

    def _many(self) -> Iterable[dict[str, object]]:
        done: dict[tuple[str, str], dict[str, list[NfsFileOp]]] = defaultdict(lambda: defaultdict(list))
        for row in self.files:
            if row.outcome == "done":
                done[(row.client, row.server)][row.action].append(row)
        for pair, rows in done.items():
            read, written, renamed, deleted = (rows.get(action, []) for action in ("read", "write", "rename", "delete"))
            text = f"{len(written):,} written, {len(renamed):,} renamed, {len(deleted):,} deleted"
            if len(renamed) >= _MANY // 2 or len(written) >= _MANY and len(deleted) >= _MANY // 2:
                yield _finding("high", "Many files rewritten over NFS", f"{text}, as when files are encrypted", *pair, (renamed or written)[0],
                               "T1486")
            elif len(written) + len(renamed) + len(deleted) >= _MANY:
                yield _finding("warning", "Many files changed over NFS", text, *pair, (written + renamed + deleted)[0])
            if len(read) >= _MANY:
                size = format_bytes_as_mb(sum(row.bytes for row in read))
                yield _finding("warning", "Many files read over NFS", f"{plural(len(read), 'file')}, {size}", *pair, read[0], "T1039")

    def _given_away(self) -> Iterable[dict[str, object]]:
        for (client, server, what), (count, origin) in self.listings.items():
            if what == "exports":
                times = f" {count:,} times" if count > 1 else ""
                yield _finding("low", "NFS exports listed", f"{server} named its exports{times}", client, server, origin, "T1135")
            else:
                yield _finding("low", "RPC services of a host listed", f"the port mapper of {server} named all its services", client, server, origin)
        for server in dict.fromkeys(row.server for row in self.exports.values()):
            paths = [row.path for row in self.exports.values() if row.server == server and row.open_to == "everybody"]
            if paths:
                yield _finding("low", "NFS export open to every host", f"{some(paths, 3)}, by the server's own list", "", server, _Origin(0, None))
        for (program, client, server), (count, origin) in self.outside.items():
            yield _finding("warning", f"{program} answers the internet", f"{server} answered {plural(count, 'call')} of {client}", client, server,
                           origin)

    def _looked_for(self) -> Iterable[dict[str, object]]:
        wanted: dict[tuple[str, str], list[RpcService]] = defaultdict(list)
        for service in self.services.values():
            if service.asked_count:
                wanted[(service.client, service.service)].append(service)
        for (client, name), rows in wanted.items():
            hosts, having = {row.server for row in rows}, {row.server for row in rows if row.port}
            if len(hosts) < _LOOKED_FOR:
                continue
            first = min((row.first_seen for row in rows if row.first_seen is not None), default=None)
            text = f"{name} asked of {plural(len(hosts), 'port mapper')}, " + (f"{len(having):,} have it" if having else "none is seen to have it")
            yield {**_finding("warning", "RPC service looked for on many hosts", text, client, "", _Origin(0, first), "T1046"),
                   "top_destinations": [(row.server, row.asked_count) for row in sorted(rows, key=lambda row: not row.port)[:10]]}


def _finding(severity: str, title: str, details: str, src: str, dst: str, origin: Any, attack: str = "") -> dict[str, object]:
    out: dict[str, object] = {"severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": origin.ts}
    if origin.packet:
        out["packet"] = origin.packet
    if attack:
        out["attack"] = attack
    return out


@memoize_analysis
def analyze_nfs(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> NfsSummary:
    """The calls of ONC RPC that have to do with NFS, on any port."""
    read = _Reader()
    streams = Directions(lambda: Messages(wire.record_size))
    known: set[tuple[bool, int, int]] = set()  # the ports of what carried a call, both ways
    total = 0
    errors: list[str] = []

    def told(pieces: Iterable[Piece]) -> None:
        for piece in pieces:
            if piece.whole and piece.data:
                read.message(wire.record_body(piece.data), *piece.key, piece.origin)

    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None:
                    continue
                at = 4 if l4 is not UNSUPPORTED and l4[0] else 0  # behind the mark of a record
                if l4 is not UNSUPPORTED and (bool(l4[0]), l4[1], l4[2]) not in known and not wire.is_call(pkt.original, l4[7] + at):
                    continue
            found = transport_of(pkt)
            if found is None:
                continue
            is_tcp, src, dst, sport, dport, seq, flags, data, lost = found
            is_tcp = bool(is_tcp)
            if (is_tcp, sport, dport) not in known:
                if not wire.is_call(data, 4 if is_tcp else 0):
                    continue
                known |= {(is_tcp, sport, dport), (is_tcp, dport, sport)}
            origin = _Origin(frame_number(pkt, total), safe_float(getattr(pkt, "time", None)))
            if not is_tcp:
                read.message(data, src, dst, sport, dport, origin)
                continue
            key = (src, dst, sport, dport)
            if flags & 0x02:
                if streams.opens(key, seq):
                    told(streams.restart(key))
                    streams.begins(key, (seq + 1) % SEQ)
                continue
            ack = tcp_ack_of(pkt) if streams.waiting else None
            if ack is not None:
                told(streams.acknowledged((dst, src, dport, sport), ack))
            if data:
                told(streams.feed(key, seq, data, lost, origin))
            if flags & 0x05:
                told(streams.restart(key))
        told(streams.finish())
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    detections = read.finish()
    if read.full:
        errors.append(f"More than {MAX_ROWS:,} files, mounts or services: only the first are listed (PCAPPER_MAX_NFS_ROWS).")
    return NfsSummary(
        path=path, total_packets=total, message_count=read.messages, call_count=read.calls, unanswered_count=read.unanswered, versions=read.versions,
        procedures=read.procedures, outcomes=read.outcomes, exports=list(read.exports.values()), mounts=read.mounts, files=read.files,
        clients=sorted(read.clients.values(), key=lambda row: (-row.call_count, row.client, row.server)), services=list(read.services.values()),
        detections=detections, errors=errors, first_seen=read.first, last_seen=read.last,
        duration_seconds=read.last - read.first if read.first is not None and read.last is not None else None,
    )
