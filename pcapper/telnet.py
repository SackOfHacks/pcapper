"""Telnet: the dialogs with the option negotiation taken out of them: who logged
on where and how that went, the commands that were typed, what the devices say
they are, and what attacks the service itself. Whoever is on the way reads it
all; ``--creds`` lists the passwords. With it come rexec, rlogin and rsh
(:mod:`.r_services`).

RFC 854 and 855, 1572 (environment), 2946 (encryption)."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from .command_lines import CommandLine, command_findings, commands_in
from .logon_tries import Try, guessing_findings
from .pcap_cache import PcapMeta
from .talks import End, Origin, OtherService, Talk, finding, others_of, read_talks, seen
from .utils import env_int, is_outside, is_public_ip, memoize_analysis, plural, text_of
from .utils import format_bytes_as_mb as size_of

TELNET_PORTS = frozenset({23, 2323, 9923})
_MAX_SESSIONS = env_int("PCAPPER_MAX_TELNET_SESSIONS", 50_000, minimum=1)
_MAX_COMMANDS = env_int("PCAPPER_MAX_TELNET_COMMANDS", 20_000, minimum=1)

_IAC, _SE, _SB = 0xFF, 0xF0, 0xFA
_VERBS = {251: "WILL", 252: "WON'T", 253: "DO", 254: "DON'T"}
_TERMINAL, _OLD_ENVIRON, _ENCRYPT, _ENVIRON, _START_TLS = 24, 36, 38, 39, 46
_OPTIONS = {
    0: "binary", 1: "echo", 3: "suppress go ahead", 5: "status", 6: "timing mark", 24: "terminal type", 25: "end of record", 31: "window size",
    32: "terminal speed", 33: "flow control", 34: "line mode", 35: "X display", 36: "environment", 37: "authentication", 38: "encryption",
    39: "new environment", 40: "TN3270E", 42: "charset", 44: "serial port control", 45: "suppress local echo", 46: "START_TLS",
}
_KEY_ID = (7, 8)  # ENC_KEYID and DEC_KEYID; telnetd copied them into 64 bytes
_LONGEST_KEY_ID = 64
_MAX_LOOKS = 500  # packets from the server in which the answer to a logon is looked for

_ACCOUNT_PROMPT = re.compile(r"(?i)(?:^|[^a-z])(?:log ?[io]n(?: ?name| ?id)?|user(?: ?name| ?id)?|account)\s*[:>?]\s*$")
_PASSWORD_PROMPT = re.compile(r"(?i)(?:pass(?:word|wd|code|phrase)?|passwort|kennwort|mot de passe|contrase..?a|senha|\bpin)\b[^:>?]{0,40}[:>?]\s*$")
_NEW_PASSWORD = re.compile(r"(?i)\b(?:new|retype|re-enter|confirm|verify|again|change)\b")
_NO_SIGN = re.compile(r"[\x00-\x07\x09-\x1f\x7f]+")
_SHELL_PROMPT = re.compile(r"[$#%>\]]\s?$")
_LAST_LOGON = re.compile(r"(?i)\blast (?:successful |failed |unsuccessful )?log[io]n\b")
_REFUSAL = re.compile(
    r"(?i)log[io]n incorrect|(?:log[io]n|authentication|authorization|access|password|permission|user ?name)[^\r\n]{0,24}"
    r"(?:fail|denied|invalid|incorrect|refused|reject|not (?:valid|correct|recogni))"
    r"|(?:invalid|bad|wrong|unknown|incorrect)[^\r\n]{0,12}(?:log[io]n|password|user|account|credential)|not authori[sz]ed|none set")
_ESCAPE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[ -/]*[0-~])")
_ANOTHER_LOGON = re.compile(r"(?:su|sudo|enable|en|ena|telnet|ssh|rlogin|ftp|login)\b")
# Only bots ask a device's busybox for an applet that no build has: the answer
# "applet not found" tells them that their shell works (Mirai's scanner.c).
_BOT_PROBE = re.compile(r"/bin/busybox\s+[A-Z]{3,12}\b")


@dataclass
class TelnetLogin:
    """An account and a password as they were typed."""

    packet: int  # in which the password was complete
    ts: Optional[float]
    client: str
    client_port: int
    server: str
    server_port: int
    account: str
    secret: Optional[str] = field(repr=False, metadata={"export": False})  # for --creds; None: the capture ends before it
    accepted: Optional[bool] = None  # None: the capture has no answer
    about: str = ""  # the command that asked for it, such as "enable" or "su -"


@dataclass
class TelnetCommand:
    packet: int
    ts: Optional[float]
    client: str
    server: str
    account: str
    command: str


@dataclass
class TelnetLogon:
    """The sessions of one client at one server under one account."""

    client: str
    server: str
    server_port: int
    account: str
    logon: str  # accepted, refused, no answer, none
    session_count: int = 0
    attempt_count: int = 0
    command_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    max_seconds: float = 0.0  # of the longest session
    terminals: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TelnetServer:
    address: str
    port: int
    banner: str = ""  # what it says before the logon
    welcome: str = ""  # and after it
    session_count: int = 0
    clients: Counter[str] = field(default_factory=Counter)
    options: Counter[str] = field(default_factory=Counter)  # that both sides named
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TelnetSummary:
    path: Path
    total_packets: int = 0
    telnet_packets: int = 0  # with something in them
    session_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    logons: List[TelnetLogon] = field(default_factory=list)
    logins: List[TelnetLogin] = field(default_factory=list)
    commands: List[TelnetCommand] = field(default_factory=list)
    servers: List[TelnetServer] = field(default_factory=list)
    others: List[OtherService] = field(default_factory=list)
    client_counts: Counter[str] = field(default_factory=Counter)  # sessions
    server_counts: Counter[str] = field(default_factory=Counter)
    detections: List[dict] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# ---- the negotiation ------------------------------------------------------


class _Cutter:
    """Takes the commands out of what one side sends."""

    _LONGEST = 1 << 14

    def __init__(self) -> None:
        self.rest = b""  # a command that the last segment cut
        self._looked = 0  # how much of it was searched for its end

    def cut(self, data: bytes) -> List[Tuple[str, int, bytes]]:
        """("text", 0, bytes), ("WILL", option, b""), ("SB", option, what it
        says) or ("signal", code, b"")."""
        data, self.rest = self.rest + data, b""
        looked, self._looked = self._looked, 0
        out: List[Tuple[str, int, bytes]] = []
        text, at = bytearray(), 0
        while at < len(data):
            mark = data.find(b"\xff", at)
            if mark < 0:
                text += data[at:]
                break
            text += data[at:mark]
            code = data[mark + 1] if mark + 1 < len(data) else -1
            if code == _IAC:  # an escaped 255
                text.append(_IAC)
                at = mark + 2
                continue
            if code == _SB:
                end, upto = self._end(data, max(mark + 2, looked))
                looked = 0
                if end < 0 and len(data) - mark < self._LONGEST:
                    self.rest, self._looked = data[mark:], upto - mark
                    break
                end = len(data) if end < 0 else end
                item = ("SB", data[mark + 2] if end > mark + 2 else -1, data[mark + 3:end].replace(b"\xff\xff", b"\xff"))
                at = end + 2
            elif code in _VERBS:
                if mark + 2 >= len(data):
                    self.rest = data[mark:]
                    break
                item = (_VERBS[code], data[mark + 2], b"")
                at = mark + 3
            elif code < 0:
                self.rest = data[mark:]
                break
            else:
                item = ("signal", code, b"")
                at = mark + 2
            if text:
                out.append(("text", 0, bytes(text)))
                text.clear()
            out.append(item)
        if text:
            out.append(("text", 0, bytes(text)))
        return out

    @staticmethod
    def _end(data: bytes, at: int) -> Tuple[int, int]:
        """Where the IAC SE of a subnegotiation stands, -1 if it is still to
        come, and up to where that is settled."""
        while (mark := data.find(b"\xff", at)) >= 0:
            following = data[mark + 1:mark + 2]
            if following == b"\xf0":
                return mark, mark
            if not following:
                return -1, mark
            at = mark + (2 if following == b"\xff" else 1)
        return -1, len(data)


def _is_text(data: bytes) -> bool:
    odd = sum(1 for byte in data if byte < 32 and byte not in b"\x00\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x1b" or byte == 127)
    return odd * 20 <= len(data) and sum(1 for byte in data if byte > 126) * 4 <= len(data)


def negotiates(data: bytes, _sport: int = 0, _dport: int = 0) -> bool:
    """Whether a side opens with Telnet's negotiation: commands about options
    that exist, and nothing but text behind them. The two bytes alone also
    start the frames of an MP3 file."""
    items = _Cutter().cut(data[:2048]) if data[:1] == b"\xff" else []
    named = [option for kind, option, _content in items if kind != "text"]
    return bool(named) and items[0][0] != "text" and all(option in _OPTIONS for option in named) and all(
        kind != "signal" and _is_text(content) for kind, _option, content in items if kind != "SB")


# ---- the dialog -----------------------------------------------------------


def _screen_line(text: str) -> str:
    """The line on which the cursor stands, as a terminal shows it."""
    shown = _ESCAPE.sub("", text[text.rfind("\n") + 1:])
    shown = _NO_SIGN.sub("", shown[shown.rfind("\r") + 1:])
    if "\b" not in shown:
        return shown
    line: List[str] = []
    for char in shown:
        if char != "\b":
            line.append(char)
        elif line:
            line.pop()
    return "".join(line)


def _asked(prompt: str) -> str:
    """What a prompt asks for: "account", "password" or, empty, a command."""
    return "password" if _PASSWORD_PROMPT.search(prompt) else "account" if _ACCOUNT_PROMPT.search(prompt) else ""


class _Dialog(Talk):
    """One Telnet connection."""

    service = ""  # one of the others

    def __init__(self, client: End, server: End) -> None:
        super().__init__(client, server)
        self._cutters = {True: _Cutter(), False: _Cutter()}  # the client's and the server's
        self._first = {True: b"", False: b""}  # text of the client and of the server
        self.named: dict[bool, set[int]] = {True: set(), False: set()}  # options
        self.logins: List[TelnetLogin] = []
        self.commands: List[TelnetCommand] = []
        self.whole: set[int] = set()  # packets that brought a command in one piece
        self.terminal = self.account = ""
        self.sealed = False  # encrypted from here on
        self.overflow: Optional[Tuple[Origin, int]] = None  # a key ID too long, and its length
        self.after = {True: 0, False: 0}  # bytes that came behind it
        self.bypass: Optional[Tuple[Origin, str]] = None  # the account name that is an option of login(1)
        self.let_in = False  # a shell without a password
        self.banner = self.welcome = ""
        self._shown = ""  # on the screen when the line was begun
        self._screen = ""  # what the server wrote since the last Enter
        self._read = ("", "")  # a screen and the line its cursor stands on
        self._looks = 0  # at the answers to one logon
        self._waiting: Optional[TelnetLogin] = None  # for the server's answer
        self._inside = False  # a logon was accepted
        self._line: List[str] = []
        self._begun: Optional[Origin] = None
        self._pieces: set[int] = set()  # the packets that the line came in
        self._edited = False  # by keys whose effect only the server knows
        self._escape = ""
        self._after_return = False
        self._user: Optional[str] = None  # typed at the last account prompt
        self._last_command = ""

    @property
    def is_telnet(self) -> bool:
        """Both sides negotiate, or one does or the port is Telnet's and the
        server writes text."""
        if self.named[True] and self.named[False]:
            return True
        said = self._first[False]
        return bool(self.named[True] or self.named[False] or self.server_port in TELNET_PORTS) and len(said) > 1 and _is_text(said) and (
            _is_text(self._first[True]))

    # what comes

    def says(self, end: End, data: bytes, origin: Origin) -> None:
        by_client = self.by_client(end)
        if self.sealed:
            return
        for kind, option, content in self._cutters[by_client].cut(data):
            if kind == "text":
                if len(self._first[by_client]) < 256:
                    self._first[by_client] += content[:256]
                if self.overflow:
                    self.after[by_client] += len(content)
                    continue
                if by_client:
                    self._typed(content.decode("latin-1"), origin)
                else:
                    self._heard(content.decode("latin-1"))
            elif kind != "signal":
                self.named[by_client].add(option)
                if kind == "SB":
                    self._told(by_client, option, content, origin)

    def misses(self, end: End, count: int, origin: Origin) -> None:
        self._cutters[self.by_client(end)] = _Cutter()
        self._edited = True

    def over(self) -> None:
        self._greeted(self._screen if self._begun is None else self._shown)
        if self._user is not None:
            self._add_login(self._user, None, self._begun or (self.packet, self.first))

    def _told(self, by_client: bool, option: int, content: bytes, origin: Origin) -> None:
        if option == _TERMINAL and by_client and content[:1] == b"\0":
            self.terminal = self.terminal or text_of(content[1:])[:40]
        elif option == _ENCRYPT:
            if content[:1] and content[0] in _KEY_ID and len(content) - 1 > _LONGEST_KEY_ID:
                self.overflow = self.overflow or (origin, len(content) - 1)
            elif content[:1] == b"\x03":  # START
                self.sealed = True
        elif option == _START_TLS and content[:1] == b"\x01":
            self.sealed = True
        elif option in (_ENVIRON, _OLD_ENVIRON) and by_client and content[:1] in (b"\0", b"\x02"):
            for name, value in re.findall(rb"[\x00\x03]([^\x00-\x03]*)\x01([^\x00\x01\x03]*)", content[1:]):
                if name == b"USER" and value:
                    account = text_of(value)[:120]
                    self.account = self.account or account
                    if account.startswith("-f"):
                        self.bypass = self.bypass or (origin, account)

    def _greeted(self, shown: str) -> None:
        """What the server wrote between the logon and the first command."""
        if self._inside and not self.welcome and not self.commands:
            self.welcome = shown

    @property
    def turned_away(self) -> bool:
        """The server lets nobody log on ("Password required, but none set")."""
        return not self.logins and not self.commands and bool(_REFUSAL.search(self.banner))

    @property
    def _cursor_line(self) -> str:
        if self._read[0] is not self._screen:
            self._read = self._screen, _screen_line(self._screen)
        return self._read[1]

    def _heard(self, text: str) -> None:
        if len(self.banner) < 2000 and not self.commands and not self.logins and self._begun is None and self._user is None:
            self.banner += text
        self._screen = (self._screen + text)[-8000:]
        self._looks += 1
        if self._looks > _MAX_LOOKS:
            return
        if self._waiting:
            self._answered()
        elif self.bypass and not self.logins and _SHELL_PROMPT.search(self._cursor_line):
            self.let_in = True

    def _answered(self, more: bool = False) -> None:
        """Whether the server took the password, once its answer tells;
        ``more``: the client went on to something else."""
        login, shown = self._waiting, _ESCAPE.sub("", self._screen)
        line = self._cursor_line
        shell = bool(_SHELL_PROMPT.search(line)) and not _asked(line)
        assert login is not None
        if _LAST_LOGON.search(shown):
            login.accepted = True
        elif _REFUSAL.search(shown) and not (shell and shown.count("\n") > 6) or _asked(line):
            login.accepted = False
        elif shell or more and shown.strip():
            login.accepted = True
        else:
            return
        self._waiting = None
        self._inside = self._inside or login.accepted
        if login.accepted and not login.about:
            self.account = login.account

    # what is typed

    def _typed(self, text: str, origin: Origin) -> None:
        for char in text:
            if self._escape:
                self._escape += char
                if _ESCAPE.fullmatch(self._escape) or len(self._escape) > 12:
                    self._escape = ""
                continue
            if char in "\n\0" and self._after_return:  # Enter is CR LF or CR NUL
                self._after_return = False
                continue
            self._after_return = char == "\r"
            if char in "\r\n":
                self._entered(origin)
                continue
            if self._begun is None:
                self._begun, self._shown = origin, self._screen
            self._pieces.add(origin[0])
            if char == "\x1b":
                self._escape, self._edited = char, True
            elif char in "\b\x7f":
                if self._line:
                    self._line.pop()
            elif char == "\x15":  # Ctrl-U
                self._line.clear()
            elif char == "\x03":  # Ctrl-C
                self._line.clear()
                self._begun, self._edited = None, False
            elif char == "\t" or char < " ":
                self._edited = True
            elif len(self._line) < 4096:
                self._line.append(char)

    def _entered(self, origin: Origin) -> None:
        typed, prompt = "".join(self._line), _screen_line(self._shown) if self._begun else self._cursor_line
        begun, pieces, edited = self._begun or origin, self._pieces, self._edited
        shown = self._cursor_line
        if edited and shown.startswith(prompt):
            typed = shown[len(prompt):]  # as the server completed or recalled it
        self._line, self._pieces, self._edited, self._begun = [], set(), False, None
        kind = _asked(prompt)
        if self._waiting and kind != "password":
            self._answered(more=kind == "")
        self._greeted(self._shown if edited or typed else self._screen)
        if kind == "account":
            if self._user is not None:
                self._add_login(self._user, None, begun)
            self._user = text_of(typed.encode("latin-1")).strip()[:200]
        elif kind == "password" and _NEW_PASSWORD.search(prompt):
            self._command("(a new password)", begun, pieces)
        elif kind == "password":
            about = self._last_command if _ANOTHER_LOGON.match(self._last_command) else ""
            self._waiting = self._add_login(self._user if self._user is not None else _account_of(about) or self.account, typed, origin, about)
            self._user = None
        elif typed.strip():
            # In a shell that echoes, a line that never showed is a secret.
            hidden = 1 in self.named[False] and len(pieces) > 3 and not edited and shown == prompt
            self._command("(typed without an echo)" if hidden else text_of(typed.encode("latin-1")).strip(), begun, pieces)
        self._screen = ""

    def _add_login(self, account: str, secret: Optional[str], origin: Origin, about: str = "") -> TelnetLogin:
        login = TelnetLogin(origin[0], origin[1], self.client, self.client_port, self.server, self.server_port, account,
                            None if secret is None else text_of(secret.encode("latin-1")), about=about)
        self.logins.append(login)
        self._looks = 0
        return login

    def _command(self, text: str, origin: Origin, pieces: set[int]) -> None:
        self._last_command = text
        if self.terminal.upper().startswith("IBM-"):
            return  # a screen of a mainframe, not lines
        self.commands.append(TelnetCommand(origin[0], origin[1], self.client, self.server, self.account, text[:1000]))
        if len(pieces) == 1:
            self.whole.add(origin[0])


def _account_of(command: str) -> str:
    """Whose password a command asks for."""
    words = [word for word in command.split()[1:] if not word.startswith("-")]
    if command.startswith("su") and not command.startswith("sudo"):
        return words[0] if words else "root"
    return "enable" if command.startswith("en") else ""


def _banner(text: str) -> str:
    """The lines that say something, without the prompt behind them."""
    lines = [" ".join(re.split(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", line)[0].split())
             for line in _ESCAPE.sub("", text).replace("\r", "\n").replace("\0", "").split("\n")]
    lines = [line for line in lines if sum(char.isalnum() for char in line) > 1]
    if lines and (_asked(lines[-1] + " ") or _asked(lines[-1]) or _SHELL_PROMPT.search(lines[-1])):
        lines.pop()
    return " / ".join(line for line in lines if not _LAST_LOGON.search(line))[:400]


# ---- what it amounts to ---------------------------------------------------


def _logon_of(dialog: _Dialog) -> Tuple[str, str]:
    """The account of a session and how its logon went."""
    if dialog.service:
        return dialog.logon()  # type: ignore[attr-defined]
    own = [login for login in dialog.logins if not login.about]
    login = next((one for one in reversed(own) if one.accepted), own[-1] if own else None)
    if login is None:
        return dialog.account, "refused" if dialog.turned_away else "none"
    return login.account, {True: "accepted", False: "refused", None: "no answer"}[login.accepted]


def _attacks(dialog: _Dialog) -> List[dict]:
    """What was done to the service rather than with it."""
    out = []
    technique = "T1190" if is_outside(dialog.client, dialog.server) or is_outside(dialog.server, dialog.client) else "T1210"
    if dialog.overflow:
        origin, size = dialog.overflow
        sent, back = dialog.after[True], dialog.after[False]
        worked = sent > 0 and back > 0
        out.append(finding(
            "critical" if worked else "high", "Telnet key overflow answered" if worked else "Telnet key overflow", [dialog],
            f"an encryption key ID of {size:,} bytes, telnetd has room for {_LONGEST_KEY_ID} (CVE-2011-4862)"
            + (f"; the connection went on with {size_of(sent)} to the server and {size_of(back)} back that are not Telnet" if worked else ""),
            technique, origin=origin))
    if dialog.bypass:
        origin, name = dialog.bypass
        out.append(finding(
            "critical" if dialog.let_in else "high", "Telnet logon bypassed" if dialog.let_in else "Telnet logon bypass tried", [dialog],
            f'the account name "{name[:30]}" is an option by which login asks for no password (CVE-2026-24061, CVE-2007-0882): '
            + ("a command prompt came without one" if dialog.let_in else "no command prompt came"), technique, origin=origin))
    return out


def _typed_commands(dialogs: Sequence[_Dialog]) -> List[dict]:
    """Commands with a meaning of their own. Where a line went in one piece,
    the command analysis finds it, too, and tells of it."""
    out: List[dict] = []
    for in_one_piece in (False, True):
        lines = []
        for dialog in dialogs:
            for row in dialog.commands:
                if (row.packet in dialog.whole) == in_one_piece:
                    lines += [CommandLine(*item, src=row.client, dst=row.server, protocol="TCP", src_port=dialog.client_port,
                                          dst_port=dialog.server_port, packet=row.packet, ts=row.ts) for item in commands_in(row.command)[:1]]
        for item in command_findings(lines):
            item.pop("source")
            out.append({**item, "from": "Commands"} if in_one_piece else item)
    probes: dict[tuple[str, str], List[TelnetCommand]] = {}
    for dialog in dialogs:
        for row in dialog.commands:
            if _BOT_PROBE.search(row.command):
                probes.setdefault((row.client, row.server), []).append(row)
    for (client, server), rows in probes.items():
        out.append({
            "severity": "high", "summary": "Botnet probe over Telnet", "src": client, "dst": server, "ts": rows[0].ts, "packet": rows[0].packet,
            "attack": "T1059.004", "details": f"{rows[0].command[:70]}: bots of the Mirai kind ask so whether their shell works",
            "evidence": [f"packet {row.packet:,}: {row.command[:100]}" for row in rows[:8]]})
    return out


def _exposure(dialogs: Sequence[_Dialog]) -> List[dict]:
    """Servers that let the internet in, and dialogs that anyone can read."""
    out = []
    groups: dict[tuple[str, str, str], List[_Dialog]] = {}
    for dialog in dialogs:
        if is_public_ip(dialog.client) and not is_public_ip(dialog.server) and dialog.received:
            groups.setdefault((dialog.client, dialog.server, dialog.service), []).append(dialog)
    for group in groups.values():
        inside, name = [dialog for dialog in group if _logon_of(dialog)[1] == "accepted"], group[0].service or "Telnet"
        out.append(finding("high" if inside else "warning", f"{name} logon from the internet" if inside else f"{name} answers the internet",
                           inside or group, f"{plural(len(group), 'session')} on port {group[0].server_port}"
                           + (f", let in as {_logon_of(inside[0])[0]}" if inside else ""), "T1133" if inside else ""))
    servers: dict[tuple[str, str], List[_Dialog]] = {}
    for dialog in dialogs:
        if not dialog.sealed and (dialog.commands or dialog.logins):
            servers.setdefault((dialog.server, dialog.service), []).append(dialog)
    for group in servers.values():
        count = sum(len(dialog.commands) for dialog in group)
        noun = f"{group[0].service or 'Telnet'} session"
        out.append(finding("low", "Session without encryption", group, plural(len(group), noun)
                           + (f", {plural(count, 'command')}" if count else "") + ": whoever is on the way reads the passwords and the output"))
    return out


@memoize_analysis
def analyze_telnet(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> TelnetSummary:
    from .r_services import SERVICES, RemoteShell, trust_findings

    reading = read_talks(path, lambda client, server: (RemoteShell if server[1] in SERVICES else _Dialog)(client, server), TELNET_PORTS | frozenset(SERVICES),
                         negotiates, limit=_MAX_SESSIONS, limit_name="PCAPPER_MAX_TELNET_SESSIONS", name="Telnet",
                         packets=packets, meta=meta, show_status=show_status)
    summary = TelnetSummary(path, reading.total_packets, errors=reading.errors)
    dialogs: List[_Dialog] = [talk for talk in reading.talks if talk.is_telnet]
    logons: dict[tuple, TelnetLogon] = {}
    servers: dict[tuple, TelnetServer] = {}
    tries: dict[str, List[Try]] = {}
    left_out = 0
    for dialog in dialogs:
        account, logon = _logon_of(dialog)
        key = (dialog.client, dialog.server, dialog.server_port, account, logon)
        row = logons.setdefault(key, TelnetLogon(*key))
        row.session_count += 1
        row.attempt_count += len(dialog.logins)
        row.command_count += len(dialog.commands)
        row.client_bytes += dialog.sent
        row.server_bytes += dialog.received
        row.max_seconds = max(row.max_seconds, (dialog.last or 0.0) - (dialog.first or 0.0))
        if dialog.terminal:
            row.terminals[dialog.terminal] += 1
        place = (dialog.server, dialog.server_port)
        server = servers.setdefault(place, TelnetServer(*place))
        server.banner = server.banner or _banner(dialog.banner)
        server.welcome = server.welcome or _banner(dialog.welcome)
        server.session_count += 1
        server.clients[dialog.client] += 1
        server.options.update(_OPTIONS[option] for option in dialog.named[True] & dialog.named[False] if option in _OPTIONS)
        for one in (row, server, summary):
            seen(one, dialog.first, dialog.last)
        summary.client_counts[dialog.client] += 1
        summary.server_counts[dialog.server] += 1
        summary.telnet_packets += dialog.packets
        summary.client_bytes += dialog.sent
        summary.server_bytes += dialog.received
        summary.logins += dialog.logins
        room = _MAX_COMMANDS - len(summary.commands)
        summary.commands += dialog.commands[:room]
        left_out += max(0, len(dialog.commands) - room)
        tries.setdefault(dialog.service or "Telnet", []).extend(Try(login.client, login.server, login.accepted, login.account, login.secret, login.packet, login.ts)
                  for login in dialog.logins if login.secret is not None)
    if left_out:
        summary.errors.append(f"{plural(left_out, 'command')} beyond the first {_MAX_COMMANDS:,} not listed (PCAPPER_MAX_TELNET_COMMANDS).")
    summary.session_count = len(dialogs)
    summary.logons = sorted(logons.values(), key=lambda row: (row.first_seen or 0.0, row.client, row.server))
    summary.servers = sorted(servers.values(), key=lambda row: (-row.session_count, row.address))
    summary.logins.sort(key=lambda login: login.packet)
    summary.commands.sort(key=lambda row: row.packet)
    summary.detections = [item for name, tried in tries.items() for item in guessing_findings(name, tried)]
    summary.detections += trust_findings([dialog for dialog in dialogs if isinstance(dialog, RemoteShell)])
    for dialog in dialogs:
        summary.detections += _attacks(dialog)
    summary.others, strange = others_of([talk for talk in reading.talks if not talk.is_telnet and not talk.service], 23, "Telnet")
    summary.detections += _typed_commands(dialogs) + _exposure(dialogs) + strange
    return summary
