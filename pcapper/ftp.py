"""FTP: who logged on where and how that went, the files that moved with their
size and outcome, what the listings showed, what was changed on the servers, and
what was tried against them: guessed passwords, a server told to connect to a
third host, paths that climb out of its directory, backdoors.

The dialog is read by :mod:`ftp_control`. ``--creds`` lists the passwords,
``--files`` has the files themselves."""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, List, Optional, Sequence

from .ftp_control import (
    CONTROL_PORTS, TRANSFERS, DataConnections, FtpCommand, FtpDataCommand, FtpSession, FtpSessions, eprt_argument, pasv_reply, port_argument,
)
from .logon_tries import Try, guessing_findings
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import SEQ, InOrder
from .utils import env_int, ip_object, is_outside, is_public_ip, lines_of, memoize_analysis, plural, some, tcp_ack_of, time_of, whole_number
from .utils import text_of, transport_of
from .utils import format_bytes_as_mb as size_of

GUESTS = frozenset({"anonymous", "ftp", "guest"})
_MAX_CONNECTIONS = env_int("PCAPPER_MAX_FTP_DATA_CONNECTIONS", 100_000, minimum=1)
_LISTING_BYTES = 1 << 16  # kept of what a data connection carried, for the listings
_LISTED = 500  # entries kept of a listing
_LONGEST = 500  # characters; attacks on a server's buffers need more, paths and names do not
_BACKDOOR_PORT = 6200
_LARGE_UPLOAD = 10_000_000

# How malware names what it stole. Agent Tesla: the kind, the user, the computer
# and the time (Fortinet, "New Agent Tesla Campaign Targeting Spanish-Speaking
# People"; malware-traffic-analysis.net, 2023-11-22). Qbot: a random name and the
# seconds since 1970 (Talos, "The Resurgence of Qbot").
_LOOT = (
    ("Agent Tesla", re.compile(r"(PW|KL|SC|CO)_[^/\\]{0,200}?_?\d{4}_\d\d_\d\d_\d\d_\d\d_\d\d[^/\\]{0,200}\.(?:html?|jpe?g|zip|txt)$")),
    ("Qbot", re.compile(r"(article|seclog)_[a-z]{6}\d{6}_\d{10}\.(?:zip|kcb)$")),
)
_LOOT_KINDS = {"PW": "passwords", "KL": "keystrokes", "SC": "screenshots", "CO": "cookies"}
_WEB_SCRIPT = re.compile(r"\.(?:php\d?|phtml|jspx?|aspx?|ashx|asmx|cfm)$", re.IGNORECASE)

_CHANGES = {
    "DELE": "File deleted", "RMD": "Directory deleted", "XRMD": "Directory deleted", "MKD": "Directory created",
    "XMKD": "Directory created", "RNTO": "File renamed", "MFMT": "File time changed",
}
_LOGGED_ON = frozenset({"PASV", "EPSV", "PORT", "EPRT", "TYPE", "PWD"})  # said after the logon
_WITH_PATH = TRANSFERS | {"CWD", "DELE", "MDTM", "MKD", "MLST", "RMD", "RNFR", "RNTO", "SIZE", "XCWD", "XMKD", "XRMD"}
_SITE_CHANGES = {"CHMOD": "Permissions changed", "CPTO": "File copied", "RMDIR": "Directory deleted", "MKDIR": "Directory created"}


@dataclass
class FtpLogon:
    """The sessions of one client at one server under one account."""

    client: str
    server: str
    server_port: int
    account: str  # empty: nobody logged on, or the capture lacks it
    logon: str  # accepted, refused, no answer, none, before the capture, encrypted
    session_count: int = 0
    attempt_count: int = 0
    listing_count: int = 0
    download_count: int = 0
    download_bytes: int = 0
    upload_count: int = 0
    upload_bytes: int = 0
    programs: Counter[str] = field(default_factory=Counter)  # by its own word (CLNT)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class FtpMove:
    """A file that moved, or was meant to."""

    packet: int  # of the command
    ts: Optional[float]
    client: str
    server: str
    direction: str  # upload, download
    path: str  # on the server; without a leading slash it is seen from the directory of the logon
    result: str  # complete, refused, aborted; empty: the capture has no answer
    reply: str
    size: Optional[int]  # of what moved, as the server says it or the data connection shows it
    captured: int  # bytes of it in the capture
    account: str = ""
    data_port: int = 0
    first_seen: Optional[float] = None  # of the data
    last_seen: Optional[float] = None


@dataclass
class FtpListing:
    packet: int
    ts: Optional[float]
    client: str
    server: str
    directory: str
    result: str  # as of a transfer
    entry_count: Optional[int]  # None: the capture doesn't hold it
    entries: List[str] = field(default_factory=list)  # name, a directory's with a slash, a file's with its size


@dataclass
class FtpChange:
    packet: int
    ts: Optional[float]
    client: str
    server: str
    action: str
    detail: str
    outcome: str


@dataclass
class FtpRefusal:
    """A command that a server didn't carry out."""

    client: str
    server: str
    command: str
    reply: str
    count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class FtpServer:
    address: str
    port: int
    greeting: str = ""
    system: str = ""
    tls: str = ""  # used, offered, refused
    session_count: int = 0
    clients: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class FtpSummary:
    path: Path
    total_packets: int = 0
    ftp_packets: int = 0  # of the control connections, with something in them
    ftp_bytes: int = 0
    data_bytes: int = 0  # captured on the data connections
    session_count: int = 0
    logons: List[FtpLogon] = field(default_factory=list)
    transfers: List[FtpMove] = field(default_factory=list)
    listings: List[FtpListing] = field(default_factory=list)
    changes: List[FtpChange] = field(default_factory=list)
    refusals: List[FtpRefusal] = field(default_factory=list)
    servers: List[FtpServer] = field(default_factory=list)
    client_counts: Counter[str] = field(default_factory=Counter)  # sessions
    command_counts: Counter[str] = field(default_factory=Counter)
    reply_counts: Counter[str] = field(default_factory=Counter)
    detections: List[dict] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


class _Carried(InOrder):
    """What one direction of a data connection carried."""

    def __init__(self) -> None:
        super().__init__()
        self.size = self.missing = self.packet = 0
        self.head = bytearray()
        self.begun: Optional[float] = None
        self.ended: Optional[float] = None

    def take(self, data: bytes, origin: Any) -> list:
        if not self.size:
            self.packet = origin[0]
        self.size += len(data)
        self.head += data[: max(0, _LISTING_BYTES - len(self.head))]
        if origin[1] is not None:
            self.begun = origin[1] if self.begun is None else min(self.begun, origin[1])
            self.ended = origin[1] if self.ended is None else max(self.ended, origin[1])
        return []

    def skip(self, missing: int, origin: Any) -> list:
        self.missing += missing
        return []


class _DataFlows:
    """The connections on the ports that FTP named for its data."""

    def __init__(self) -> None:
        self.flows: dict[tuple, _Carried] = {}  # (source, destination, their ports, n)
        self._last: dict[tuple, int] = {}
        self.answering: dict[tuple[str, str, int], int] = {}  # (server, client, port): first packet that accepts a connection
        self.full = False

    def feed(self, ends: tuple, seq: int, flags: int, data: bytes, lost: int, origin: tuple) -> None:
        known = self.flows.get((*ends, self._last.get(ends, 0)))
        if flags & 0x02:
            seq = (seq + 1) % SEQ
            if flags & 0x10:
                self.answering.setdefault((ends[0], ends[1], ends[2]), origin[0])
            if known is None or known.first != seq:
                self._last[ends] = self._last.get(ends, -1) + 1
                known = self._begin(ends)
                if known is not None:
                    known.first = known.expected = seq
        elif known is None and (data or lost):
            self._last.setdefault(ends, 0)
            known = self._begin(ends)
        if known is None or not (data or lost):
            return
        known.feed(seq, data, lost, origin)

    def _begin(self, ends: tuple) -> Optional[_Carried]:
        if len(self.flows) >= _MAX_CONNECTIONS:
            self.full = True
            return None
        self.flows[(*ends, self._last[ends])] = carried = _Carried()
        return carried

    def finish(self) -> None:
        for carried in self.flows.values():
            carried.finish()


class _Directory:
    """Where in the server's tree a session stands, by the server's answers:
    from its directory at the logon on where nobody asked for the whole path."""

    _TOLD = re.compile(r'"((?:[^"]|"")*)"')
    _DEEPEST = 1_000  # characters that are kept of a path; no session gets that deep

    def __init__(self) -> None:
        self.at = ""

    def of(self, path: str) -> str:
        if not path:
            return self.at or "start directory"
        path = path.replace("\\", "/") if "/" not in path else path
        if path.startswith("/") or path[1:2] == ":":
            return posixpath.normpath(path)
        return posixpath.normpath(posixpath.join(self.at, path))

    def above_root(self, path: str) -> bool:
        """Whether a path climbs higher than the tree goes. Nobody knows how
        deep the directory of the logon is: three levels are let pass there."""
        path = path.replace("\\", "/")
        depth = 0 if path.startswith("/") else sum(1 for part in self.at.split("/") if part) + (0 if self.at.startswith("/") else 3)
        for part in path.split("/"):
            depth += -1 if part == ".." else 1 if part not in ("", ".") else 0
            if depth < 0:
                return True
        return False

    def note(self, command: FtpCommand) -> None:
        if command.code[:1] != "2":
            return
        told = self._TOLD.search(command.reply)
        if told and told[1].startswith("/") and (command.verb in ("PWD", "XPWD") or " is current directory" in command.reply):
            self.at = told[1].replace('""', '"')
        elif command.verb in ("CWD", "XCWD"):
            self.at = self.of(command.argument)
        elif command.verb in ("CDUP", "XCUP"):
            self.at = self.of("..")
        self.at = self.at[-self._DEEPEST:]


_UNIX_ENTRY = re.compile(r"([-dlbcps])[-rwxsStT]{9}\S*\s+\d+\s+\S+(?:\s+\S+)?\s+(\d+)\s+\w{3}\s+\d+\s+[\d:]+\s(.+)$")
_DOS_ENTRY = re.compile(r"\d\d-\d\d-\d\d(?:\d\d)?\s+\d\d:\d\d(?:[AP]M)?\s+(?:(<DIR>)|(\d[\d,]*))\s+(.+)$")
_FACTS_ENTRY = re.compile(r"((?:[\w.\-]+=[^;]*;)+) (.+)$")


def _with_size(name: str, size: str) -> str:
    number = whole_number(size)
    return name if number is None else f"{name} ({size_of(number)})"


def listed_entries(text: str) -> List[str]:
    """The names in a listing, a directory's with a slash behind it, a file's
    with its size: the forms of ls, of IIS, of MLSD, or names alone."""
    out = []
    for line in lines_of(text):
        line = line.rstrip()
        if not line or re.match(r"total \d+$", line):
            continue
        unix, dos, facts = _UNIX_ENTRY.match(line), _DOS_ENTRY.match(line), _FACTS_ENTRY.match(line)
        if unix:
            kind, size, name = unix.groups()
            out.append(f"{name}/" if kind == "d" else name.partition(" -> ")[0] if kind == "l" else _with_size(name, size))
        elif dos:
            out.append(f"{dos[3]}/" if dos[1] else _with_size(dos[3], dos[2].replace(",", "")))
        elif facts:
            told = dict(fact.lower().split("=", 1) for fact in facts[1].split(";") if "=" in fact)
            if told.get("type") not in ("cdir", "pdir"):
                out.append(f"{facts[2]}/" if told.get("type") == "dir" else _with_size(facts[2], told.get("size", "")))
        else:
            out.append(line)
    return [name for name in out if name not in ("./", "../", ".", "..")]


def _seen(row: Any, *times: Optional[float]) -> None:
    for ts in times:
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)


def _outcome(command: FtpCommand) -> str:
    if not command.code:
        return "no answer captured"
    return f"refused ({command.code} {command.reply[:60]})" if command.refused else "accepted"


def _technique(client: str, server: str) -> str:
    """Of an attack on the server's software."""
    return "T1190" if is_outside(client, server) or is_outside(server, client) else "T1210"


class _Judge:
    """What the sessions show, as rows and findings."""

    def __init__(self, summary: FtpSummary, flows: _DataFlows) -> None:
        self.out, self.flows = summary, flows
        self.found: List[dict] = []
        self.logons: dict[tuple, FtpLogon] = {}
        self.servers: dict[tuple, FtpServer] = {}
        self.refusals: dict[tuple, FtpRefusal] = {}
        self.tries: List[Try] = []
        self.data = DataConnections((flow, carried.packet) for flow, carried in flows.flows.items() if carried.size)

    def _tell(self, severity: str, title: str, session: FtpSession, command: FtpCommand, details: str, attack: str = "",
              evidence: Iterable[str] = ()) -> None:
        item = {"severity": severity, "summary": title, "details": details, "src": session.client, "dst": session.server, "ts": command.ts,
                "packet": command.packet, "evidence": [f"first in packet {command.packet:,}", *evidence]}
        self.found.append({**item, "attack": attack} if attack else item)

    # ---- one session after the other --------------------------------------

    def read(self, session: FtpSession) -> None:
        directory, renamed = _Directory(), ""
        logins = {login.packet: login for login in session.logins}
        account, row = "", self._logon(session)
        climbs: List[FtpCommand] = []
        for command in session.commands:
            self.out.command_counts[command.verb] += 1
            login = logins.get(command.packet)
            if login is not None and login.accepted:
                account = login.user or ""
            verb, argument = command.verb, command.argument
            if verb == "SITE":
                verb, _, argument = argument.partition(" ")
                verb = verb.upper()
            if command.verb in _WITH_PATH and directory.above_root(argument):
                climbs.append(command)
            if command.about is not None and command.verb != "PASS":
                self._move(session, command.about, directory, account, row)
            action = (_SITE_CHANGES if command.verb == "SITE" else _CHANGES).get(verb)
            if action:
                place = argument.split(" ", 1)[1] if verb in ("CHMOD", "MFMT") and " " in argument else argument
                detail = directory.of(place) + (f" to {argument.split(' ', 1)[0]}" if place != argument and verb == "CHMOD" else "")
                self.out.changes.append(FtpChange(
                    command.packet, command.ts, session.client, session.server, action,
                    f"{renamed or '?'} -> {detail}" if verb in ("RNTO", "CPTO") else detail, _outcome(command)))
            if verb in ("RNFR", "CPFR"):
                renamed = directory.of(argument)
            elif verb == "CLNT" and argument:
                row.programs[argument[:80]] += 1
            if command.refused and command.verb not in ("USER", "PASS"):
                self._refusal(session, command)
            directory.note(command)
        self._misuse(session, climbs)

    def _logon(self, session: FtpSession) -> FtpLogon:
        login = next((one for one in reversed(session.logins) if one.accepted), session.logins[-1] if session.logins else None)
        asked = next((command for command in reversed(session.commands) if command.verb == "USER"), None)
        account = (login.user if login else asked.argument if asked else "") or ""
        if session.encrypted:
            logon = "encrypted"
        elif login is not None:
            logon = {True: "accepted", False: "refused", None: "no answer"}[login.accepted]
        else:
            logon = "none" if asked or not any(command.verb in _WITH_PATH or command.verb in _LOGGED_ON for command in session.commands) else "before the capture"
        key = (session.client, session.server, session.server_port, account, logon)
        row = self.logons.setdefault(key, FtpLogon(*key))
        row.session_count += 1
        row.attempt_count += len(session.logins)
        _seen(row, session.first, session.last)
        self.out.client_counts[session.client] += 1
        server = self.servers.setdefault((session.server, session.server_port), FtpServer(session.server, session.server_port))
        server.session_count += 1
        server.clients[session.client] += 1
        server.greeting = server.greeting or session.greeting[:200]
        server.system = server.system or session.system[:80]
        asks = [command for command in session.commands if command.verb == "AUTH"]
        if session.encrypted:
            server.tls = "used"
        elif not server.tls and asks and all(command.refused for command in asks):
            server.tls = "refused"
        elif server.tls in ("", "refused") and any("AUTH TLS" in name.upper() or "PROT" in name.upper().split() for name in session.features):
            server.tls = "offered"
        _seen(server, session.first, session.last)
        for one in session.logins:
            if (one.user or "").lower() not in GUESTS:
                self.tries.append(Try(session.client, session.server, one.accepted, one.user, one.password, one.packet, one.ts))
        return row

    def _refusal(self, session: FtpSession, command: FtpCommand) -> None:
        said = f"{command.verb} {command.argument}".strip()[:120]
        key = (session.client, session.server, said, f"{command.code} {command.reply}"[:120].strip())
        row = self.refusals.setdefault(key, FtpRefusal(*key))
        row.count += 1
        _seen(row, command.ts)

    def _move(self, session: FtpSession, move: FtpDataCommand, directory: _Directory, account: str, row: FtpLogon) -> None:
        command, flow = move.command, self.data.of(session, move)
        carried = self.flows.flows[flow] if flow else None  # type: ignore[index]
        captured = carried.size if carried else 0
        if move.kind == "listing":
            row.listing_count += 1
            # "LIST -la /pub": the options are not part of the path.
            where = " ".join(word for word in move.path.split(" ") if not re.fullmatch(r"-\w+", word))
            entries = listed_entries(text_of(bytes(carried.head))) if carried else []
            if carried and carried.size > len(carried.head) and entries:
                entries.pop()  # cut short
            self.out.listings.append(FtpListing(
                command.packet, command.ts, session.client, session.server, directory.of(where), move.result, len(entries) if carried else None,
                entries[:_LISTED]))
            return
        size = max(0, move.size - move.start) if move.size is not None else None
        if carried:
            size = max(size or 0, carried.size + carried.missing)
        if move.result == "refused":
            size = None
        elif move.kind == "upload":
            row.upload_count += 1
            row.upload_bytes += size or 0
        else:
            row.download_count += 1
            row.download_bytes += size or 0
        self.out.transfers.append(FtpMove(
            command.packet, command.ts, session.client, session.server, move.kind, directory.of(move.path), move.result,
            command.reply[:120], size, captured, account, move.port, carried.begun if carried else None, carried.ended if carried else None))

    def _misuse(self, session: FtpSession, climbs: Sequence[FtpCommand]) -> None:
        technique = _technique(session.client, session.server)
        if climbs:
            done = [command for command in climbs if command.code[:1] == "2" and command.verb not in ("CWD", "XCWD", "CDUP")]
            first = (done or climbs)[0]
            self._tell("high" if done else "warning", "Path traversal over FTP", session, first,
                       f"{first.verb} {first.argument[:70]} leads out of the server's directory: {_outcome(first)}"
                       + (f"; {plural(len(climbs), 'such command')}" if len(climbs) > 1 else ""), technique)
        logged_on = any(login.accepted for login in session.logins)
        copies = [command for command in session.commands if command.verb == "SITE" and command.argument.upper().startswith("CPTO ")]
        for title, commands, why, attack in (
                ("Files copied on the server without a logon", [] if logged_on else copies, " (CVE-2015-3306, mod_copy of ProFTPD)", technique),
                ("SITE EXEC on an FTP server", [command for command in session.commands if command.verb == "SITE"
                                               and command.argument.upper().startswith("EXEC ")], " runs a program there", "T1059")):
            if commands:
                done = [command for command in commands if command.code[:1] == "2"]
                first = (done or commands)[0]
                self._tell("high" if done else "warning", title, session, first,
                           f"SITE {first.argument[:70]}{why}: {_outcome(first)}", attack)
        long = max((command for command in session.commands if command.verb != "STAT"), key=lambda one: len(one.argument), default=None)
        if long is not None and len(long.argument) >= _LONGEST:
            self._tell("high", "Overlong FTP command", session, long,
                       f"{long.verb} with {len(long.argument):,} characters, as attacks on a server's buffers have: {_outcome(long)}", technique)
        self._backdoors(session, technique)

    def _backdoors(self, session: FtpSession, technique: str) -> None:
        smile = next((command for command in session.commands if command.verb == "USER" and ":)" in command.argument), None)
        if smile is not None:
            ends = (session.server, session.client, _BACKDOOR_PORT)
            opened = self.flows.answering.get(ends, 0)
            talk = [carried for (src, dst, sport, dport, _n), carried in self.flows.flows.items()
                    if (src, dst, sport) == ends or (dst, src, dport) == ends]
            worked = opened > smile.packet or any(carried.size and carried.packet > smile.packet for carried in talk)
            volume = sum(carried.size for carried in talk)
            self._tell("critical" if worked else "high", f"Backdoor of vsftpd 2.3.4 {'opened' if worked else 'tried'}", session, smile,
                       "a user name with a smiley opens port 6200 of that version (CVE-2011-2523): "
                       + (f"it answered, {size_of(volume)} went over it" if worked else "nothing answered there"), technique)
        word = next((command for command in session.commands if command.verb == "HELP" and command.argument.startswith("ACIDB")), None)
        if word is not None:
            self._tell("high", "Backdoor of ProFTPD 1.3.3c tried", session, word,
                       f"the HELP command with the word that gives a root shell in that version: {_outcome(word)}", technique)

    # ---- over all sessions ------------------------------------------------

    def _group(self, sessions: Iterable[tuple[FtpSession, FtpCommand, Any]]) -> dict[tuple[str, str], list]:
        out: dict[tuple[str, str], list] = {}
        for session, command, what in sessions:
            out.setdefault((session.client, session.server), []).append((session, command, what))
        return out

    def _addresses(self, sessions: Sequence[FtpSession]) -> None:
        """Addresses in PORT and PASV that are neither side's."""
        passive = {pasv_reply(command.reply) for session in sessions for command in session.commands if command.verb == "PASV"}
        bounces, elsewhere = [], []
        for session in sessions:
            for at, command in enumerate(session.commands):
                if command.verb == "PASV":
                    named = pasv_reply(command.reply) if command.code == "227" else None
                    if named and named[0] != session.server:
                        elsewhere.append((session, command, named[0]))
                    continue
                named = {"PORT": port_argument, "EPRT": eprt_argument}.get(command.verb, lambda _text: None)(command.argument)
                if not named or named[0] == session.client or named in passive:  # the last: a transfer between two servers
                    continue
                host = ip_object(named[0])
                translated = is_public_ip(session.client) and not is_public_ip(named[0]) or is_outside(session.server, session.client) and named[1] >= 1024
                if translated and not (host is not None and host.is_loopback):
                    continue  # the client's address on the other side of a router
                after = next((one.about for one in session.commands[at + 1:at + 3] if isinstance(one.about, FtpDataCommand)), None)
                bounces.append((session, command, (f"{named[0]}:{named[1]}", after.result if after else "")))
        for group in self._group(bounces).values():
            done = [row for row in group if row[1].code[:1] == "2"]
            session, command, (target, _result) = (done or group)[0]
            targets = list(dict.fromkeys(row[2][0] for row in group))
            reached = [row[2][0] for row in done if row[2][1] == "complete"]
            self._tell("high" if done else "warning", "FTP bounce to a third host", session, command,
                       f"the server is to connect to {some(targets)}: {_outcome(command)}"
                       + (f"; it reached {some(reached)}" if reached else ""), "T1046", [f"{command.verb} {command.argument}"])
        for group in self._group(elsewhere).values():
            session, command, host = group[0]
            self._tell("low", "Data connections sent to another address", session, command,
                       f"the server names {host} for them, {plural(len(group), 'time')}")

    def _guests(self, sessions: Sequence[FtpSession]) -> None:
        """Whoever asks is let in; on a public server that is what it is for."""
        servers: dict[str, List[tuple[FtpSession, FtpCommand]]] = {}
        for session in sessions:
            login = next((one for one in session.logins if one.accepted and (one.user or "").lower() in GUESTS), None)
            if login and not is_outside(session.server, session.client):
                command = next((one for one in session.commands if one.packet == login.packet), FtpCommand("USER", "", login.packet, login.ts))
                servers.setdefault(session.server, []).append((session, command))
        for server, group in servers.items():
            session, command = group[0]
            clients = Counter(one.client for one, _command in group)
            moves = [move for move in self.out.transfers if move.server == server and move.account.lower() in GUESTS and move.result != "refused"]
            up = sum(1 for move in moves if move.direction == "upload")
            did = [text for text in (f"{plural(len(moves) - up, 'file')} read" if len(moves) > up else "", f"{plural(up, 'file')} written" if up else "") if text]
            self._tell("warning", "Anonymous FTP logon accepted", session, command,
                       f"whoever reaches the server gets in: {plural(len(group), 'session')}" + (f", {' and '.join(did)}" if did else ""))
            if len(clients) > 1:
                self.found[-1]["top_sources"] = clients.most_common(8)

    def _uploads(self) -> None:
        groups: dict[tuple, List[FtpMove]] = {}
        for move in self.out.transfers:
            if move.direction == "upload" and move.result != "refused" and (move.result or move.captured):
                name = move.path.replace("\\", "/").rpartition("/")[2]
                if is_outside(move.server, move.client):
                    family = next((family for family, form in _LOOT if form.match(name)), "")
                    groups.setdefault((move.client, move.server, "loot" if family else "out", family), []).append(move)
                elif _WEB_SCRIPT.search(name):
                    groups.setdefault((move.client, move.server, "script", ""), []).append(move)
        for (client, server, kind, family), moves in groups.items():
            volume = sum(move.size or 0 for move in moves)
            names = [move.path.rpartition("/")[2] for move in moves]
            text = f"{plural(len(moves), 'file')}, {size_of(volume)}: {some(names, 2)}"
            severity, title, attack = {
                "loot": ("high", "Stolen data uploaded over FTP", "T1048.003"),
                "out": ("high" if volume >= _LARGE_UPLOAD else "warning", "Files uploaded to a public FTP server", "T1048.003"),
                "script": ("high" if moves[0].account.lower() in GUESTS else "warning", "Web script uploaded over FTP", "T1505.003"),
            }[kind]
            if family:
                stolen = sorted({_LOOT_KINDS[name[:2]] for name in names if name[:2] in _LOOT_KINDS})
                text = f"named as {family} names {' and '.join(stolen) or 'what it stole'}; {text}"
            self.found.append({
                "severity": severity, "summary": title, "details": text, "src": client, "dst": server, "attack": attack, "ts": moves[0].ts,
                "packet": moves[0].packet,
                "evidence": [f"{move.path}: {size_of(move.size or 0)}, {move.result or 'no answer captured'}, packet {move.packet:,}" for move in moves[:8]],
            })

    def finish(self, sessions: Sequence[FtpSession]) -> None:
        for session in sessions:
            self.read(session)
        self._addresses(sessions)
        self._guests(sessions)
        self._uploads()
        out = self.out
        out.logons = sorted(self.logons.values(), key=lambda row: (row.first_seen or 0.0, row.client, row.server))
        out.servers = sorted(self.servers.values(), key=lambda row: (-row.session_count, row.address))
        out.refusals = sorted(self.refusals.values(), key=lambda row: (-row.count, row.first_seen or 0.0))
        out.detections = guessing_findings("FTP", self.tries) + self.found
        left = [(flow, self.flows.flows[flow]) for flow in self.data.unnamed()]  # type: ignore[index]
        for (src, dst, _sport, _dport, _n), carried in left[:5]:
            out.notes.append(f"Port 20 carried {size_of(carried.size)} from {src} to {dst} (packet {carried.packet:,}); no command for it is in the capture.")
        if len(left) > 5:
            out.notes.append(f"{plural(len(left) - 5, 'more connection')} on port 20 without a command in the capture.")


@memoize_analysis
def analyze_ftp(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> FtpSummary:
    summary = FtpSummary(path)
    reader, flows = FtpSessions(), _DataFlows()
    reader.data_ports.add(_BACKDOOR_PORT)
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            summary.total_packets += 1
            segment = transport_of(pkt)
            if segment is None or not segment[0] or not (segment[7] or segment[8] or segment[6] & 0x02):
                continue
            _is_tcp, src, dst, sport, dport, seq, flags, data, lost = segment
            number, ts = frame_number(pkt, summary.total_packets), time_of(pkt)
            if (sport in reader.data_ports or dport in reader.data_ports) and not reader.knows(src, dst, sport, dport):
                flows.feed((src, dst, sport, dport), seq, flags, data, lost, (number, ts))
                if not {sport, dport} & CONTROL_PORTS:
                    continue
            if reader.waiting and flags & 0x10:
                reader.acknowledged(src, dst, sport, dport, tcp_ack_of(pkt) or 0)
            reader.feed(src, dst, sport, dport, seq, data, lost=lost, flags=flags, packet=number, ts=ts)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        summary.errors.append(f"{type(exc).__name__}: {exc}")
    sessions = reader.finish()
    flows.finish()
    _Judge(summary, flows).finish(sessions)
    summary.session_count = len(sessions)
    for session in sessions:
        summary.ftp_packets += session.packets
        summary.ftp_bytes += session.size
        summary.reply_counts.update(session.codes)
        _seen(summary, session.first, session.last)
    for (_src, _dst, sport, dport, _n), carried in flows.flows.items():
        summary.data_bytes += carried.size if _BACKDOOR_PORT not in (sport, dport) else 0
    if reader.full:
        summary.errors.append("More FTP sessions than are read: the later ones are missing.")
    if flows.full:
        summary.errors.append(f"Only the first {_MAX_CONNECTIONS:,} data connections are read (PCAPPER_MAX_FTP_DATA_CONNECTIONS).")
    return summary

