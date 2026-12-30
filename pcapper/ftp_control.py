"""FTP control connections read as the dialog they are.

A line means something only in its place: a reply beside the command it
answers, a PORT or PASV beside the transfer that follows. Taken one by one, the
features a server lists pass for commands, a greeting of ten lines for ten
replies, and a text file on a data connection for a login.
:class:`FtpSessions` finds the control connections of a capture and reads both
directions together, so that every command has its reply, every login its
outcome and every transfer its data connection. --ftp and --files share it.

RFC 959, 2228 (AUTH), 2428 (EPRT, EPSV), 3659 (SIZE, REST, MLSD).
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Any, Iterable, List, Optional, Tuple

from .tcp_order import SEQ, Directions, Lines
from .utils import text_of, whole_number

CONTROL_PORTS = frozenset({21, 2100, 2121, 8021})
DATA_PORT = 20

LISTINGS = frozenset({"LIST", "NLST", "MLSD"})
UPLOADS = frozenset({"STOR", "STOU", "APPE"})
TRANSFERS = LISTINGS | UPLOADS | {"RETR"}
# Said by other line protocols too (POP3, SMTP, NNTP, IRC).
_SHARED = frozenset({"AUTH", "DELE", "HELP", "HOST", "LIST", "MODE", "NOOP", "PASS", "QUIT", "RETR", "STAT", "USER"})
_ONLY_FTP = frozenset({
    "ABOR", "ALLO", "APPE", "CDUP", "CWD", "EPRT", "EPSV", "FEAT", "MDTM", "MFMT", "MKD", "MLSD", "MLST", "NLST",
    "OPTS", "PASV", "PBSZ", "PORT", "PROT", "PWD", "REST", "RMD", "RNFR", "RNTO", "SITE", "SIZE", "STOR", "STOU",
    "STRU", "SYST", "TYPE", "XCUP", "XCWD", "XMKD", "XPWD", "XRMD",
})
COMMANDS = _SHARED | _ONLY_FTP | {"ACCT", "ADAT", "CCC", "CLNT", "LANG", "REIN", "SMNT", "XCRC", "XMD5", "XSHA1", "XSHA256"}
_ONLY_FTP_CODES = frozenset({"125", "150", "213", "226", "227", "229", "257", "331", "332", "350"})

# The commands a code answers, where that is certain: it finds the command
# again when the capture misses a line in between.
_ANSWERS = {
    "215": {"SYST"}, "220": {"HOST", "REIN"}, "221": {"QUIT"}, "226": TRANSFERS | {"ABOR"}, "227": {"PASV"},
    "229": {"EPSV"}, "230": {"USER", "PASS", "ACCT", "ADAT", "AUTH"}, "234": {"AUTH"}, "257": {"PWD", "XPWD", "MKD", "XMKD"},
    "331": {"USER"}, "332": {"USER", "PASS"}, "350": {"REST", "RNFR", "SITE"},
}
_VERB = re.compile(r"[A-Z][A-Z0-9]{2,}$")
_REPLY = re.compile(r"(\d{3})(?:([ -])(.*))?$", re.S)
_ANNOUNCED = re.compile(r"\((\d{1,18}) bytes\)")
_LINES_WITHOUT_PROOF = 64

Flow = Tuple[str, str, int, int]  # source, destination, source port, destination port


def port_argument(argument: str) -> Optional[tuple[str, int]]:
    """``192,0,2,1,7,138`` of a PORT command or a 227 reply."""
    values = [number for part in argument.split(",") if (number := whole_number(part.strip(), 3)) is not None and number <= 255]
    if len(values) != 6 or argument.count(",") != 5:
        return None
    port = values[4] * 256 + values[5]
    return (".".join(map(str, values[:4])), port) if port else None


def eprt_argument(argument: str) -> Optional[tuple[str, int]]:
    """``|1|192.0.2.1|1930|`` of an EPRT command, any delimiter."""
    mark = argument[:1]
    if not mark or not "!" <= mark <= "~" or mark.isdigit() or mark in "+-":
        return None
    parts = argument.split(mark)
    port = whole_number(parts[3], 5) if len(parts) == 5 else None
    if port is None or parts[0] or parts[4] or parts[1] not in ("1", "2"):
        return None
    try:
        address = ipaddress.ip_address(parts[2])
    except ValueError:
        return None
    if address.version != (4 if parts[1] == "1" else 6) or not 1 <= port <= 65535:
        return None
    return str(address), port


def pasv_reply(text: str) -> Optional[tuple[str, int]]:
    """``Entering Passive Mode (192,0,2,1,7,138)`` of a 227 reply. The
    parentheses are common, not certain (RFC 1123 4.1.2.6)."""
    match = re.search(r"\d{1,3}(?:,\d{1,3}){5}", text)
    return port_argument(match.group(0)) if match else None


def _epsv_reply(text: str) -> int:
    match = re.search(r"\((.)\1\1(\d{1,5})\1\)", text)
    port = int(match.group(2)) if match else 0
    return port if port <= 65535 else 0


@dataclass
class FtpCommand:
    verb: str
    argument: str
    packet: int = 0
    ts: Optional[float] = None
    code: str = ""  # the server's answer; empty when the capture has none
    reply: str = ""
    about: Any = None  # the FtpLogin or FtpTransfer that it started

    @property
    def refused(self) -> bool:
        return self.code[:1] in ("4", "5")


@dataclass
class FtpLogin:
    user: Optional[str]
    password: Optional[str]
    packet: int = 0
    ts: Optional[float] = None
    accepted: Optional[bool] = None  # None: the capture has no answer


@dataclass
class FtpDataCommand:
    """A file or a listing that moves over a data connection of its own."""

    command: FtpCommand
    host: str = ""  # who listens for that connection, and where
    port: int = 0
    passive: bool = False  # the server listens (PASV, EPSV), else the client (PORT, EPRT)
    offered: int = 0  # packet of that PORT or PASV
    reused: int = 0  # packet from which on the port serves a later transfer
    opened: bool = False  # 125 or 150: the data comes
    size: Optional[int] = None  # the file's size, where the server says it
    start: int = 0  # REST: not the whole file, but from this byte on

    @property
    def kind(self) -> str:
        verb = self.command.verb
        return "listing" if verb in LISTINGS else "upload" if verb in UPLOADS else "download"

    @property
    def path(self) -> str:
        return self.command.argument

    @property
    def result(self) -> str:
        """complete, refused or aborted; empty when the capture has no answer."""
        if not self.command.code:
            return ""
        if not self.command.refused:
            return "complete"
        return "aborted" if self.opened else "refused"


class FtpSession:
    """One control connection."""

    def __init__(self, client: str, client_port: int, server: str, server_port: int) -> None:
        self.client, self.client_port = client, client_port
        self.server, self.server_port = server, server_port
        self.on_ftp_port = server_port in CONTROL_PORTS
        self.proven = False  # something was said that only FTP says
        self.refuted = False
        self.encrypted = False  # AUTH TLS was accepted: the rest is unreadable
        self.packets = self.size = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.commands: List[FtpCommand] = []
        self.logins: List[FtpLogin] = []
        self.transfers: List[FtpDataCommand] = []
        self.codes: Counter[str] = Counter()
        self.greeting = self.system = ""
        self.features: List[str] = []
        self._lines = 0
        self._pending: deque[FtpCommand] = deque(maxlen=_LINES_WITHOUT_PROOF)
        self._user: Optional[str] = None
        self._listener: Optional[tuple[str, int, bool, int]] = None  # of the last PORT or PASV
        self._served: dict[int, FtpDataCommand] = {}  # port: the last transfer on it
        self._start = 0
        self._sizes: dict[str, int] = {}
        self.data_ports: set[int] = set()  # that a PORT or PASV named
        self._reply: Optional[tuple[str, List[str], int]] = None  # one of several lines, being read
        self._replies_lost = False  # since the last one

    def client_says(self, line: str, packet: int = 0, ts: Optional[float] = None) -> None:
        verb, _, argument = line.lstrip().partition(" ")
        verb = verb.upper()
        if not verb or not self._makes_sense(verb in COMMANDS, verb in _ONLY_FTP) or not _VERB.match(verb):
            return
        if verb != "PASS":  # a password may well end in a space
            argument = argument.strip()
        command = FtpCommand(verb[:20], argument, packet, ts)
        self.commands.append(command)
        self._pending.append(command)
        if verb == "USER":
            self._user = argument
        elif verb == "PASS":
            if self.logins and self.logins[-1].password is None and self.logins[-1].user == self._user:
                self.logins.pop()  # USER was answered at once, and the client went on
            command.about = FtpLogin(self._user, argument, packet, ts)
            self.logins.append(command.about)
        elif verb in ("PORT", "EPRT"):
            self._listens(port_argument(argument) if verb == "PORT" else eprt_argument(argument), False, packet)
        elif verb == "REST":
            self._start = whole_number(argument) or 0
        elif verb in TRANSFERS:
            move = FtpDataCommand(command, size=self._sizes.get(argument), start=self._start)
            self._start = 0
            command.about = move
            self.transfers.append(move)
            if self._listener:
                self._assign(move)

    def server_says(self, line: str, packet: int = 0, ts: Optional[float] = None) -> None:
        match = _REPLY.match(line)
        if self._reply:
            code, texts, began = self._reply
            if match and match[1] != code and match[2] != "-":
                self.close()  # its last line is not in the capture
            elif match and match[1] == code and match[2] != "-":
                self._reply = None
                self._answer(code, texts + [match[3] or ""], began)
                return
            else:
                if len(texts) < 200:
                    texts.append((match[3] or "") if match and match[1] == code else line)
                return
        if not self._makes_sense(bool(match), bool(match) and match[1] in _ONLY_FTP_CODES) or not match:
            return
        if match[2] == "-":
            self._reply = (match[1], [match[3] or ""], packet)
        else:
            self._answer(match[1], [match[3] or ""], packet)

    def close(self) -> None:
        """A reply whose end the capture does not hold."""
        if self._reply:
            code, texts, began = self._reply
            self._reply = None
            self._answer(code, texts, began)

    def _makes_sense(self, known: bool, only_ftp: bool) -> bool:
        """Whether this is FTP is settled by what is said: on its own ports by
        any command or reply, elsewhere by one that no other protocol has."""
        self._lines += 1
        if only_ftp or (known and self.on_ftp_port):
            self.proven = True
        elif not self.proven and (not self.on_ftp_port and not known or self._lines > _LINES_WITHOUT_PROOF):
            self.refuted = True
        return not self.refuted

    def _answer(self, code: str, texts: List[str], packet: int) -> None:
        text = " ".join(t.strip() for t in texts if t.strip())
        self.codes[code] += 1
        if code == "220" and "ftp" in text.lower():
            self.proven = True
        if code[0] == "1":
            move = next((c.about for c in self._pending if c.verb in TRANSFERS and not c.about.opened), None)
            if move:
                move.opened = True
                announced = _ANNOUNCED.search(text)
                if announced:
                    move.size = int(announced.group(1))
            return
        command = self._answered(code, packet)
        verb = command.verb if command else ""
        if command:
            command.code, command.reply = code, text
        elif code == "220" and not self.greeting:
            self.greeting = text
        if code == "227":
            self._listens(pasv_reply(text), True, packet)
        elif code == "229":
            port = _epsv_reply(text)
            self._listens((self.server, port) if port else None, True, packet)
        elif code == "215":
            self.system = text
        elif code == "211" and verb == "FEAT":
            self.features = [t.strip() for t in texts[1:-1] if t.strip()]
        elif code == "213" and verb == "SIZE" and (size := whole_number(text)) is not None:
            self._sizes[command.argument] = size  # type: ignore[union-attr]
        elif code == "234":
            self.encrypted = True
        elif verb in ("PORT", "EPRT") and command.refused:  # type: ignore[union-attr]
            self._listener = None
        elif verb == "USER" and code[0] != "3":
            self.logins.append(FtpLogin(command.argument, None, command.packet, command.ts, code[0] == "2"))  # type: ignore[union-attr]
        elif verb == "PASS" and code[0] != "3":
            command.about.accepted = code[0] == "2"  # type: ignore[union-attr]

    def lost(self, from_client: bool) -> None:
        """The capture lacks something that this side said."""
        if from_client:
            self._user = None  # another account may have been named
        else:
            self._reply = None
            self._replies_lost = True

    def _answered(self, code: str, packet: int) -> Optional[FtpCommand]:
        """The command that a final reply answers: the oldest one open, save
        where the code says which. After a gap in the replies it is the last
        one sent before this reply: a client waits for each answer."""
        wanted = _ANSWERS.get(code)
        fits = [place for place, command in enumerate(self._pending) if wanted is None or command.verb in wanted]
        if self._replies_lost:
            self._replies_lost = False
            fits = [place for place in fits if not packet or self._pending[place].packet < packet][-1:]
        if not fits:
            return None
        for _ in range(fits[0]):
            self._pending.popleft()
        return self._pending.popleft()

    def _listens(self, endpoint: Optional[tuple[str, int]], passive: bool, packet: int) -> None:
        if endpoint is None:
            return
        self.data_ports.add(endpoint[1])
        earlier = self._served.get(endpoint[1])
        if earlier and not earlier.reused:
            earlier.reused = packet
        self._listener = (*endpoint, passive, packet)
        # PASV and RETR sent in one go: the transfer waits for this reply.
        waiting = next((c.about for c in self._pending if c.verb in TRANSFERS and not c.about.port), None)
        if waiting:
            self._assign(waiting)

    def _assign(self, move: FtpDataCommand) -> None:
        move.host, move.port, move.passive, move.offered = self._listener  # type: ignore[misc]
        self._served[move.port] = move
        self._listener = None


def _text(line: bytes) -> str:
    # ABOR comes behind the Telnet signals IP and Synch.
    return text_of(line.rstrip(b"\r").replace(b"\xff\xf4", b"").replace(b"\xff\xf2", b""))


def speaker(data: bytes) -> str:
    """Who would open a segment like this: "server" with a reply, "client"
    with a command, or empty: no FTP line."""
    line = _text(data[:512].split(b"\n", 1)[0])
    if _REPLY.match(line):
        return "server"
    return "client" if line.partition(" ")[0].upper() in COMMANDS else ""


class _Lines(Lines):
    """Lines, and None where some are missing."""

    def skip(self, missing: int, origin: Any) -> list:
        return super().skip(missing, origin) + [(origin, None)]


class FtpSessions:
    """The FTP control connections among the TCP segments fed to it, on any
    port: elsewhere than on FTP's own, a connection counts once something was
    said that only FTP says."""

    def __init__(self, most: int = 50_000) -> None:
        self.full = False
        self.data_ports: set[int] = {DATA_PORT}  # on which data goes, or will
        self._most = most
        self._sessions: List[FtpSession] = []
        self._lines = Directions(lambda: _Lines(speaker))
        self._known: dict[tuple, Optional[FtpSession]] = {}  # each direction's session; None: not FTP

    def feed(self, src: str, dst: str, sport: int, dport: int, seq: int, data: bytes, *, lost: int = 0,
             flags: int = 0, packet: int = 0, ts: Optional[float] = None) -> Optional[FtpSession]:
        """The session that the segment belongs to, if it is one of FTP's."""
        key, back = (src, sport, dst, dport), (dst, dport, src, sport)
        if flags & 0x02 and self._lines.opens(key, seq):
            self._read(self._lines.restart(key))
            if not flags & 0x10 and key in self._known:  # a new connection on these ports
                del self._known[key]
                self._known.pop(back, None)
        if not data and not lost:
            return self._known.get(key)
        if key not in self._known:
            session = self._open(data, *key)
            self._known[key] = self._known[back] = session
        session = self._known[key]
        if session is None or session.encrypted:
            return session
        session.packets += 1
        session.size += len(data)
        if ts is not None:
            session.first = ts if session.first is None else min(session.first, ts)
            session.last = ts if session.last is None else max(session.last, ts)
        origin = (session, src == session.client and sport == session.client_port, packet, ts)
        self._read(self._lines.feed(key, (seq + (flags >> 1 & 1)) % SEQ, data, lost, origin))
        if session.refuted:
            self._known[key] = self._known[back] = None
            self._lines.restart(key)
            self._lines.restart(back)
            return None
        return session

    @property
    def waiting(self) -> bool:
        """Whether a segment is held back for one that has not come."""
        return bool(self._lines.waiting)

    def acknowledged(self, src: str, dst: str, sport: int, dport: int, ack: int) -> None:
        """The sender of a packet has all that the other side sent before
        ``ack``: what is still missing of it is not in the capture."""
        self._read(self._lines.acknowledged((dst, dport, src, sport), ack))

    def knows(self, src: str, dst: str, sport: int, dport: int) -> bool:
        """Whether a connection is one of the sessions being read."""
        return self._known.get((src, sport, dst, dport)) is not None

    def finish(self) -> List[FtpSession]:
        """The sessions of the capture, in the order they began."""
        self._read(self._lines.finish())
        for session in self._sessions:
            session.close()
        return [s for s in self._sessions if s.proven and not s.refuted]

    def _open(self, data: bytes, src: str, sport: int, dst: str, dport: int) -> Optional[FtpSession]:
        opened_by = speaker(data)
        if not opened_by and not {sport, dport} & CONTROL_PORTS:
            return None
        if len(self._sessions) >= self._most:
            self.full = True
            return None
        from_client = opened_by == "client" if opened_by else dport in CONTROL_PORTS
        session = FtpSession(src, sport, dst, dport) if from_client else FtpSession(dst, dport, src, sport)
        session.data_ports = self.data_ports
        self._sessions.append(session)
        return session

    @staticmethod
    def _read(lines: list) -> None:
        for (session, from_client, packet, ts), raw in lines:
            if raw is None:
                session.lost(from_client)
                continue
            line = _text(raw)
            if line.strip() and not session.refuted and not session.encrypted:
                (session.client_says if from_client else session.server_says)(line, packet, ts)


class DataConnections:
    """Finds the TCP connection that carried each transfer: on the port its
    PORT or PASV named, in the direction the file takes, and opened after it."""

    def __init__(self, flows: Iterable[tuple[Flow, int]]) -> None:
        """``flows`` are the directions that carry data, each with the number
        of its first packet that does."""
        self._by_port: dict[tuple[bool, int], List[tuple[int, Flow]]] = defaultdict(list)
        for flow, first in flows:
            self._by_port[(True, flow[2])].append((first, flow))
            self._by_port[(False, flow[3])].append((first, flow))
        for found in self._by_port.values():
            found.sort()
        self._taken: set[Flow] = set()

    def of(self, session: FtpSession, move: FtpDataCommand) -> Optional[Flow]:
        upload = move.kind == "upload"
        sender, receiver = (session.client, session.server) if upload else (session.server, session.client)
        from_listener = move.passive != upload
        listener, caller = (sender, receiver) if from_listener else (receiver, sender)
        second = None
        for first, flow in self._by_port.get((from_listener, move.port), ()) if move.port else ():
            if flow in self._taken or first <= move.offered or (move.reused and first >= move.reused):
                continue
            ends = flow[:2] if from_listener else flow[1::-1]
            if ends == (listener, caller):
                self._taken.add(flow)
                return flow
            if second is None and (ends[0] == move.host or ends[1] == caller):
                second = flow  # address translation, or a transfer between two servers
        if second:
            self._taken.add(second)
        return second

    def unnamed(self) -> List[Flow]:
        """What the server sent or took on its data port for a command that
        the capture does not hold."""
        flows = {flow: first for side in (True, False) for first, flow in self._by_port.get((side, DATA_PORT), ())}
        return sorted((f for f in flows if f not in self._taken), key=lambda f: flows[f])
