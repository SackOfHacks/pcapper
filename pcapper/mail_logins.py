"""Mail sessions, SMTP, POP3 and IMAP, on any port, and their logins.

The lines of both sides are read in the order they were sent, so that an
account, its password and the server's answer to them belong together. The
messages that pass by (DATA, BDAT, RETR, APPEND, FETCH) are told apart from
what the two sides say; :mod:`pcapper.email` reads them.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Union

from .tcp_order import SEQ, Directions, Lines
from .utils import text_of, whole_number

PORTS = {25: "SMTP", 587: "SMTP", 2525: "SMTP", 110: "POP3", 143: "IMAP"}
_REPLY = re.compile(r"\d{3}(?:[ -]|$)")
_SMTP_OPENS = re.compile(r"(?i)(?:EHLO|HELO|LHLO) \S|MAIL FROM:")
_POP3_OPENS = re.compile(r"(?i)(?:USER|APOP) \S|(?:CAPA|STLS|AUTH(?: \S+)?)$")
_IMAP_OPENS = re.compile(
    r"(?i)[A-Z0-9.]{1,20} (?:LOGIN|AUTHENTICATE|SELECT|EXAMINE|UID (?:FETCH|STORE|SEARCH|COPY|MOVE)) \S|[A-Z0-9.]{1,20} (?:CAPABILITY|STARTTLS|NAMESPACE)$")
_IMAP_ANSWERS = re.compile(r"\* (?:\d{1,10} (?:(?:EXISTS|RECENT|EXPUNGE)$|FETCH \()|(?:FLAGS|LIST) \(|CAPABILITY IMAP4|PREAUTH )")  # of a session under way, too
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')
_LITERAL = re.compile(r"\{(\d{1,12})\+?\}$")
_SMTP_COMMAND = re.compile(r"(?i)(?:MAIL FROM:|RCPT TO:|(?:HELO|EHLO|LHLO|BDAT|AUTH|VRFY|EXPN) \S|(?:DATA|RSET|QUIT|NOOP|STARTTLS|HELP)\b.{0,20}$)")
_LONG_ANSWER = re.compile(r"RETR |TOP |LIST$|UIDL$|CAPA$|AUTH$")  # of POP3, up to a lone dot
_BEARERS = ("XOAUTH2", "OAUTHBEARER")
_MOST_SILENT = 40  # lines of a session that show no protocol


@dataclass
class MailLogin:
    mechanism: str  # "AUTH LOGIN", "USER/PASS", "APOP" ...
    user: str = ""
    secret: str = ""  # the password; or what was made with it, see ``challenge``
    challenge: str = ""  # the server's, where ``secret`` is a digest or an NTLM message
    packet: int = 0
    ts: Optional[float] = None
    accepted: Optional[bool] = None  # None: the capture has no answer
    reply: str = ""


def _decoded(text: str) -> str:
    try:
        return text_of(base64.b64decode(text.strip() + "=" * (-len(text.strip()) % 4), validate=True))
    except ValueError:
        return ""


def _words(text: str, most: int = 2) -> List[str]:
    """The arguments of an IMAP command, quoted or not."""
    found = []
    for match in _QUOTED.finditer(text):
        found.append(re.sub(r"\\(.)", r"\1", match[1]) if match[1] is not None else match[2])
        if len(found) == most:
            break
    return found


def speaks(line: str) -> tuple[str, str]:
    """(protocol, who says it) of a line that opens a mail session; the
    protocol is empty for a reply that could be FTP's as well."""
    if line.startswith("220"):
        return ("SMTP" if "smtp" in line.lower() else "", "server")
    if line.startswith("+OK"):
        return "POP3", "server"
    if line.startswith("* OK") or line.startswith("* ") and _IMAP_ANSWERS.match(line):
        return "IMAP", "server"
    for protocol, opens in (("SMTP", _SMTP_OPENS), ("IMAP", _IMAP_OPENS)):
        if opens.match(line):
            return protocol, "client"
    return "", ""


class MailSession:
    """One connection."""

    def __init__(self, client: str, client_port: int, server: str, server_port: int, protocol: str) -> None:
        self.client, self.client_port = client, client_port
        self.server, self.server_port = server, server_port
        self.protocol = protocol
        self.proven = False  # something was said that belongs to the protocol
        self.refuted = False
        self.encrypted = False
        # By side (True is the client): it sends a message that a lone dot
        # ends, or the next bytes of one that is counted; bytes are missing.
        self.in_message = {True: False, False: False}
        self.left = {True: 0, False: 0}
        self.broken = {True: False, False: False}
        self.data_asked = False  # DATA waits for its answer, which the capture may lack
        self.logins: List[MailLogin] = []
        self._lines = 0
        self._user = ""
        self._challenge = ""
        self._running: Optional[MailLogin] = None  # its parts are still being exchanged
        self._unanswered: Optional[MailLogin] = None
        self._tag = ""  # of the IMAP command that waits for its answer
        self._tls = False
        self._literal = ""  # an IMAP command whose arguments follow on their own
        self._asked: List[str] = []  # what a POP3 client asked for, until it is answered

    @property
    def asks_more(self) -> bool:
        """Whether a POP3 client has sent a command that is not answered."""
        return bool(self._asked)

    def content(self, data: bytes, from_client: bool, packet: int, ts: Optional[float]) -> None:
        """A part of a message, as it was before its dots were doubled."""

    def content_ends(self, from_client: bool) -> None:
        """The message is over."""

    def lost(self, from_client: bool, missing: int) -> None:
        """The capture lacks ``missing`` bytes of one side."""
        self.broken[from_client] = True
        self.left[from_client] = max(0, self.left[from_client] - missing)

    def client_says(self, line: str, packet: int, ts: Optional[float]) -> None:
        if self._running is not None:
            self._respond(line.strip(), packet, ts)
            return
        if self._literal:
            line = self._literal + " " + (line if _LITERAL.search(line) else f'"{line}"')
            self._literal = ""
        if self.protocol == "IMAP" and (counted := _LITERAL.search(line)):
            if re.match(r"(?i)\S+ APPEND ", line):
                self.left[True] = int(counted[1])
            else:
                self._literal = _LITERAL.sub("", line)
            return
        protocol, who = speaks(line)
        if not self.protocol and who == "client":
            self.protocol = protocol
        tag, words = "", line.split(None, 2)
        if self.protocol == "IMAP" and len(words) > 1:
            tag, words = words[0], [words[1], words[2] if len(words) > 2 else ""]
        elif words:
            words = [words[0], line.lstrip()[len(words[0]) + 1 :]]
        else:
            return
        verb, rest = words[0].upper(), words[1]
        if self.protocol == "POP3":
            self._asked.append(f"{verb} {rest}".strip())
        elif verb == "BDAT" and rest.strip() and (size := whole_number(rest.split()[0], 12)) is not None:  # RFC 3030
            self.left[True] = size
        self.data_asked = verb == "DATA" and self.protocol == "SMTP"
        if verb in ("AUTH", "AUTHENTICATE") and rest.strip() and self.protocol:
            mechanism, _, first = rest.strip().partition(" ")
            self._tag = tag
            self._running = MailLogin(f"AUTH {mechanism.upper()}"[:24], packet=packet, ts=ts)
            if first.strip():
                self._respond(first.strip(), packet, ts)
        elif self.protocol == "IMAP" and verb == "LOGIN":
            arguments = _words(rest)
            if len(arguments) == 2:
                self._tag = tag
                self._add(MailLogin("LOGIN", arguments[0], arguments[1], packet=packet, ts=ts))
        elif self.protocol == "POP3" and verb == "USER":
            self._user = rest.strip()
        elif self.protocol == "POP3" and verb == "PASS":
            self._add(MailLogin("USER/PASS", self._user, rest.rstrip("\r"), packet=packet, ts=ts))
        elif self.protocol == "POP3" and verb == "APOP" and len(rest.split()) == 2:
            user, digest = rest.split()
            self._add(MailLogin("APOP", user, digest, self._challenge, packet, ts))
        elif verb in ("STARTTLS", "STLS"):
            self._tls, self._tag = True, tag
        else:
            self._makes_sense(who == "client" or self.proven or bool(_POP3_OPENS.match(line)) and self.protocol == "POP3")
            return
        self.proven = self.proven or bool(self.protocol)

    def server_says(self, line: str, packet: int, ts: Optional[float]) -> None:
        protocol, who = speaks(line)
        if not self.protocol and who == "server":
            self.protocol = protocol
        if self.protocol == "POP3" and line.startswith("+OK") and "<" in line and not self._challenge:
            self._challenge = line[line.index("<"):].partition(">")[0] + ">"  # for APOP
        challenge = line[4:] if line.startswith("334 ") else line[2:] if line.startswith("+ ") else None
        if challenge is not None or line in ("334", "+"):
            if self._running is not None:
                self._challenge = (challenge or "").strip()
            return
        if self.protocol == "SMTP":
            final = bool(_REPLY.match(line)) and line[3:4] != "-"
            good = line[:1] in "23"
            if final and self.in_message[True]:  # the dot that ended the message is not in the capture
                self.in_message[True] = False
                self.content_ends(True)
            self.in_message[True] = line.startswith("354")
            self.data_asked = self.data_asked and not final
        elif self.protocol == "POP3":
            final, good = line.startswith(("+OK", "-ERR")), line.startswith("+OK")
            if final:
                asked = self._asked.pop(0) if self._asked else ""
                self.in_message[False] = good and bool(_LONG_ANSWER.match(asked))
        else:
            if counted := _LITERAL.search(line):
                self.left[False] = int(counted[1])
            tag, _, answer = line.partition(" ")
            final = bool(self._tag) and tag == self._tag
            good = answer[:3].upper() == "OK "
        self._makes_sense(final or bool(who) or self.proven or bool(_REPLY.match(line)))
        if not final:
            return
        if self._tls:
            self._tls, self.encrypted = False, good
        self._running = None
        if self._unanswered is not None:
            self._unanswered.accepted, self._unanswered.reply = good, line.strip()[:120]
            self._unanswered = None
        elif self.protocol == "POP3" and not good:
            self._user = ""

    def _respond(self, text: str, packet: int, ts: Optional[float]) -> None:
        """The client's next part of the login that is under way."""
        login = self._running
        assert login is not None
        mechanism = login.mechanism.partition(" ")[2]
        plain = _decoded(text)
        if text == "*":
            self._running = None
        elif mechanism == "PLAIN":
            parts = plain.split("\0")
            if len(parts) == 3:
                login.user, login.secret = parts[1] or parts[0], parts[2]
                self._add(login)
        elif mechanism == "LOGIN":
            if not login.user:
                login.user = plain
            else:
                login.secret = plain
                login.packet, login.ts = packet, ts
                self._add(login)
        elif mechanism == "CRAM-MD5":
            login.user, _, login.secret = plain.rpartition(" ")
            login.challenge = _decoded(self._challenge)
            self._add(login)
        elif mechanism in _BEARERS:
            fields = dict(part.partition("=")[::2] for part in re.split(r"[\x01,]", plain) if "=" in part)
            login.user = fields.get("user") or fields.get("a", "")
            login.secret = fields.get("auth", "").partition(" ")[2]
            self._add(login)
        elif mechanism == "NTLM" and self._challenge:
            login.secret, login.challenge = text, self._challenge
            login.packet, login.ts = packet, ts
            self._add(login)

    def _add(self, login: MailLogin) -> None:
        self._running = None
        if login.user or login.secret:
            self.logins.append(login)
            self._unanswered = login

    def _makes_sense(self, known: bool) -> None:
        self._lines += 1
        self.proven = self.proven or (known and bool(self.protocol))
        self.refuted = not self.proven and self._lines > (_MOST_SILENT if self.protocol else 4)


class _MailLines(Lines):
    """Lines as long as they are, since some messages are counted by their
    bytes, and for a gap in the capture the number of bytes it lacks."""

    longest = 1 << 20

    def skip(self, missing: int, origin: Any) -> list:
        missing += len(self.buffer)
        return super().skip(missing, origin) + [(origin, missing)]


class MailSessions:
    """The mail connections among the TCP segments fed to it, each read by a
    session of ``kind``."""

    def __init__(self, most: int = 50_000, kind: Callable[..., MailSession] = MailSession) -> None:
        self.full = False
        self._most, self._kind = most, kind
        self._sessions: List[MailSession] = []
        self._lines = Directions(lambda: _MailLines(lambda data: speaks(_text(data[:512].split(b"\n", 1)[0]))[1]))
        self._known: dict[tuple, Optional[MailSession]] = {}  # each direction's session; None: no mail
        self._through: set[tuple] = set()  # directions of connections that asked a web proxy for a way through

    def feed(self, src: str, dst: str, sport: int, dport: int, seq: int, data: bytes, *, lost: int = 0,
             flags: int = 0, packet: int = 0, ts: Optional[float] = None, ack: int = 0) -> Optional[MailSession]:
        """The session that the segment belongs to, if it is one of mail.
        With ``ack`` a side is read on behind what the capture lacks as soon
        as the other one has it."""
        key, back = (src, sport, dst, dport), (dst, dport, src, sport)
        if ack and flags & 0x10 and back in self._lines.waiting:
            self._read(self._lines.acknowledged(back, ack))
        if flags & 0x02 and self._lines.opens(key, seq):
            self._read(self._lines.restart(key))
            if not flags & 0x10 and key in self._known:  # a new connection on these ports
                del self._known[key]
                self._known.pop(back, None)
        if not data and not lost:
            return self._known.get(key)
        if key not in self._known:
            if data[:8] == b"CONNECT " and len(self._through) < self._most:
                self._through.add(key)
                self._through.add(back)
                return None
            if key in self._through and data[:7] == b"HTTP/1.":  # the proxy's answer: what comes next may be mail
                return None
            self._known[key] = self._known[back] = self._open(data, *key)
        session = self._known[key]
        if session is None or session.encrypted:
            return session
        origin = (session, src == session.client and sport == session.client_port, packet, ts)
        self._read(self._lines.feed(key, (seq + (flags >> 1 & 1)) % SEQ, data, lost, origin))
        if session.refuted:
            self._known[key] = self._known[back] = None
            self._lines.restart(key)
            self._lines.restart(back)
            return None
        return session

    def finish(self) -> List[MailSession]:
        """The sessions of the capture, in the order they began."""
        self._read(self._lines.finish())
        return [session for session in self._sessions if session.proven and not session.refuted]

    def _open(self, data: bytes, src: str, sport: int, dst: str, dport: int) -> Optional[MailSession]:
        line = _text(data[:512].split(b"\n", 1)[0])
        protocol, who = speaks(line)
        by_port = PORTS.get(dport) or PORTS.get(sport)
        if not who and not (by_port and line.isprintable()):
            return None
        if len(self._sessions) >= self._most:
            self.full = True
            return None
        from_client = who == "client" if who else dport in PORTS
        ends = (src, sport, dst, dport) if from_client else (dst, dport, src, sport)
        session = self._kind(*ends, by_port or protocol)
        self._sessions.append(session)
        return session

    @staticmethod
    def _read(lines: list) -> None:
        for origin, raw in lines:
            _say(origin, raw)


def _say(origin: Any, raw: Union[bytes, int]) -> None:
    session, from_client, packet, ts = origin
    if session.refuted or session.encrypted:
        return
    if isinstance(raw, int):
        session.lost(from_client, raw)
        return
    if left := session.left[from_client]:
        if session.broken[from_client] and speaks(_text(raw))[1]:
            left = session.left[from_client] = 0  # counted wrong, for what is missing
            session.content_ends(from_client)
        else:
            data = raw + b"\n"
            session.content(data[:left], from_client, packet, ts)
            session.left[from_client] = max(0, left - len(data))
            if session.left[from_client]:
                return
            session.content_ends(from_client)
            raw = data[left:-1]
    line = _text(raw)
    if from_client and session.data_asked and not _SMTP_COMMAND.match(line):
        session.in_message[True], session.data_asked = True, False
    if not from_client and session.in_message[False] and session.asks_more and line.startswith(("+OK", "-ERR")):
        session.in_message[False] = False  # the answer to the next command: the dot of the last one is missing
        session.content_ends(False)
    if session.in_message[from_client]:
        if line == ".":
            session.in_message[from_client] = False
            session.content_ends(from_client)
        else:
            session.content((raw[1:] if raw.startswith(b".") else raw) + b"\n", from_client, packet, ts)
    elif line:
        (session.client_says if from_client else session.server_says)(line, packet, ts)


def _text(line: bytes) -> str:
    return text_of(line.rstrip(b"\r"))
