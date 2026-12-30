"""Mail that SMTP, POP3 and IMAP carried: each message with who sent it to
whom, the servers it passed, its files and links, and what the server made of
it; the logons at the mail servers with their outcome.

What is raised is what a message or a dialog proves by itself: a program or a
macro in an attachment, a sender that is not who the message shows, a host
that delivers to many servers on its own, addresses tried in vain, a server
that relays for strangers. The files are judged by :mod:`pcapper.files` as
well, the passwords by :mod:`pcapper.creds`."""

from __future__ import annotations

import hashlib
import html
import io
import re
import zipfile
from collections import Counter, deque
from dataclasses import dataclass, field
from email.message import Message as MimeMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .file_types import EXECUTABLE_FILE_TYPES, SCRIPT_FILE_TYPES, detect_file_type_bytes, extension
from .files import FileArtifact, _file_problems
from .lite import UNSUPPORTED, LitePacket
from .mail_files import Message, attachments, decoded_words, parsed
from .mail_logins import MailSession, MailSessions
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .utils import env_int, is_private_ip, is_public_ip, memoize_analysis, plural, some, tcp_ack_of, text_of, time_of, transport_of, whole_number
from .vendor_hosts import registered_domain

_MOST_MESSAGES = env_int("PCAPPER_MAX_MAILS", 50_000, minimum=1)
_MOST_BYTES = env_int("PCAPPER_MAX_MAIL_BYTES", 256 << 20, minimum=1 << 16)
TLS_PORTS = {465: "SMTP", 993: "IMAP", 995: "POP3"}
NO_ANSWER = "no answer captured"
NOT_SENT = "not sent"  # the client asked whether the server takes it, and left it at that

_MOST_LINKS = 50  # of one message
_NAMESPACES = ("schemas.microsoft.com", "www.w3.org", "schemas.openxmlformats.org", "ns.adobe.com", "purl.org")  # addresses that lead nowhere
_LINK_RE = re.compile(r"https?://[^\s\"'<>\\^`{|}\x00-\x20]{1,2000}", re.IGNORECASE)
_HREF_RE = re.compile(r"\bhref\s*=\s*(?:[\"']\s*)?(https?://[^\s\"'<>]{1,2000})", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^<>]{0,5000}>")
_ADDRESS_RE = re.compile(r"[\w.+%-]{1,64}@(?:[\w-]{1,63}\.)+[A-Za-z]{2,24}")
_HOP_FROM_RE = re.compile(r"\bfrom\s+(\S{1,255})", re.IGNORECASE)
_HOP_BY_RE = re.compile(r"\bby\s+(\S{1,255})", re.IGNORECASE)
_HOP_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]{3,45})\]")
_CHECK_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_FETCHED_RE = re.compile(r"(?i)\* (\d+) FETCH .*?\b(BODY\[(?:HEADER[^\]]*)?\](?:<(\d+)>)?|RFC822(?:\.HEADER)?) \{\d+\+?\}$")
_ENVELOPE_RE = re.compile(r"<\s*(|[^<>\s]+\s*)>|(\S+)")
_UNKNOWN_RE = re.compile(r"(?i)unknown|no such|not (?:exist|found)|n't exist|no mailbox|invalid (?:recipient|mailbox|user)|\b5\.1\.1\b")

_SCRIPT_NAMES = frozenset(".js .jse .vbs .vbe .wsf .wsh .hta .scr .pif .lnk .ps1 .bat .cmd .jar .cpl".split())
_PROGRAM_NAMES = frozenset(".exe .scr .pif .com .cpl .dll .msi".split())
_VBA = "_VBA_PROJECT".encode("utf-16-le")  # the storage of an Office document's macros
# What a OneNote section begins with, and each file that was put into it
# (MS-ONESTORE 2.3.1 and 2.6.13: the object's number, a size, 12 bytes, the file).
_ONENOTE = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")
_ONENOTE_FILE = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
_MOST_NOTED = 1_000  # files in one note that are looked at


@dataclass
class MailAttachment:
    name: str
    file_type: str
    size_bytes: int
    sha256: str
    whole: bool
    holds: str = ""  # a macro, a script or a program that is inside: by its name there, or its kind


@dataclass
class MailMessage:
    protocol: str
    client: str
    server: str
    port: int
    fetched: bool = False  # read out of a mailbox; else sent
    envelope_from: str = ""
    recipients: list[str] = field(default_factory=list)  # that the server took
    refused: list[str] = field(default_factory=list)  # and those it did not, with its answer
    outcome: str = NO_ANSWER
    sender: str = ""
    to: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    reply_to: str = ""
    program: str = ""
    passed: list[str] = field(default_factory=list)  # the servers, the first one first
    checks: dict[str, str] = field(default_factory=dict)  # SPF, DKIM, DMARC as a server noted them
    attachments: list[MailAttachment] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)  # the findings that name it
    size_bytes: int = 0
    whole: bool = True
    packet: int = 0
    ts: Optional[float] = None

    @property
    def flow(self) -> tuple[str, str]:
        """(from where, to where) it went."""
        return (self.server, self.client) if self.fetched else (self.client, self.server)


@dataclass
class MailLogon:
    protocol: str
    client: str
    server: str
    port: int
    account: str
    mechanism: str
    outcome: str
    packet: int
    ts: Optional[float]


@dataclass
class MailConnection:
    protocol: str
    client: str
    server: str
    port: int
    called: str = ""  # what the client says it is
    greeting: str = ""  # of the server
    tls: str = ""  # "from the start", "after STARTTLS"
    message_count: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class EmailSummary:
    path: Path
    messages: list[MailMessage] = field(default_factory=list)
    logons: list[MailLogon] = field(default_factory=list)
    connections: list[MailConnection] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# --- the dialog ------------------------------------------------------------------


def _envelope(rest: str) -> str:
    """The address of MAIL FROM:<...> or RCPT TO:<...>."""
    found = _ENVELOPE_RE.search(rest.partition(":")[2])
    return (found[1].rstrip() if found and found[1] is not None else found[2] if found else "")[:320]


class _Budget:
    def __init__(self) -> None:
        self.left, self.spent = _MOST_BYTES, False

    def take(self, data: bytes) -> bytes:
        part = data[: self.left]
        self.left -= len(part)
        self.spent = self.spent or len(part) < len(data)
        return part


class _Dialog(MailSession):
    """One mail connection, with the messages it carried."""

    def __init__(self, budget: _Budget, *ends: Any) -> None:
        super().__init__(*ends)
        self.budget = budget
        self.row = MailConnection(self.protocol, self.client, self.server, self.server_port)
        self.messages: list[MailMessage] = []
        self.unknown: list[tuple[str, int, Optional[float]]] = []  # addresses the server has not, asked for in packet, time
        self._open: deque[tuple[str, str, Optional[MailMessage], int, Optional[float]]] = deque()  # SMTP commands that wait for a reply
        self._mail: Optional[MailMessage] = None  # the one being sent or fetched
        self._text = bytearray()
        self._damaged = False
        self._chunk = ""  # the last BDAT, whose text may come after its answer
        self._fetching = ""  # the number of an IMAP message whose parts may still come

    # -- the client
    def client_says(self, line: str, packet: int, ts: Optional[float]) -> None:
        inside = self._running is not None  # the lines of a logon are no commands
        super().client_says(line, packet, ts)
        if inside or self.protocol != "SMTP":
            if self.protocol == "IMAP" and self.left[True]:  # APPEND
                self._begin(MailMessage("IMAP", self.client, self.server, self.server_port, packet=packet, ts=ts))
            return
        verb, _, rest = line.strip().partition(" ")
        verb = verb.upper()
        if verb in ("MAIL", "RSET", "QUIT") and self._text:
            self._finish(whole=False)  # without the end that the protocol asks for
        if verb in ("EHLO", "HELO", "LHLO"):
            self.row.called = self.row.called or rest.strip()[:255]
        elif verb == "MAIL":
            self._mail = MailMessage("SMTP", self.client, self.server, self.server_port, envelope_from=_envelope(rest), packet=packet, ts=ts)
            self._list(self._mail)
        elif verb in ("RCPT", "DATA", "BDAT") and self._mail is None:  # the capture begins behind its MAIL
            self._mail = MailMessage("SMTP", self.client, self.server, self.server_port, packet=packet, ts=ts)
            self._list(self._mail)
        argument = _envelope(rest) if verb == "RCPT" else rest.strip()
        self._chunk = argument.upper() if verb == "BDAT" else ""
        self._open.append((verb, argument, self._mail, packet, ts))
        if verb in ("RSET", "QUIT"):
            self._mail = None
        elif verb == "BDAT" and "LAST" in self._chunk and not self.left[True]:
            self.content_ends(True)  # the last chunk is empty

    # -- the server
    def server_says(self, line: str, packet: int, ts: Optional[float]) -> None:
        if self.protocol == "IMAP" and (found := _FETCHED_RE.match(line)):
            self._fetch(found, packet, ts)
        elif self.protocol == "POP3" and line.startswith("+OK") and self._asked and self._asked[0].startswith(("RETR ", "TOP ")):
            self._begin(MailMessage("POP3", self.client, self.server, self.server_port, fetched=True, outcome="read", packet=packet, ts=ts))
        super().server_says(line, packet, ts)
        if self.protocol != "SMTP" or not line[:3].isdigit() or line[3:4] == "-" or line.startswith("334"):
            return
        if not self._open or line.startswith("220") and not self.row.greeting and self._open[0][0] != "STARTTLS":
            if line.startswith("220"):
                self.row.greeting = self.row.greeting or line[4:][:200]
            return
        verb, argument, mail, asked, when = self._open.popleft()
        good = line[:1] in "23"
        if verb == "RCPT" and mail is not None:
            if good:
                mail.recipients.append(argument)
            else:
                mail.refused.append(f"{argument} ({line.strip()[:100]})")
        if verb in ("RCPT", "VRFY", "EXPN") and not good and _UNKNOWN_RE.search(line) and len(self.unknown) < 1000:
            self.unknown.append((argument, asked, when))
        if mail is None or verb not in ("MAIL", "DATA", "BDAT", "END"):
            return
        if not good:
            mail.outcome = f"refused ({line.strip()[:100]})"
        elif verb == "END" or verb == "BDAT" and "LAST" in argument.upper():
            mail.outcome = "accepted"

    # -- a message
    def content(self, data: bytes, from_client: bool, packet: int, ts: Optional[float]) -> None:
        if self._mail is not None and (self._mail.fetched or from_client):
            kept = self.budget.take(data)
            self._text += kept
            self._damaged = self._damaged or len(kept) < len(data)

    def content_ends(self, from_client: bool) -> None:
        if self.protocol == "SMTP":
            if self._chunk:
                if "LAST" not in self._chunk:
                    return
            else:
                self._open.append(("END", "", self._mail, 0, None))
            self._finish(whole=True)
            self._mail = None
        elif self.protocol == "POP3" or from_client:
            self._finish(whole=True)

    def lost(self, from_client: bool, missing: int) -> None:
        super().lost(from_client, missing)
        self._damaged = True

    def close(self) -> None:
        """The end of the connection or of the capture."""
        self._finish(whole=not (any(self.in_message.values()) or any(self.left.values())))
        self.messages = [mail for mail in self.messages if mail.envelope_from or mail.recipients or mail.size_bytes
                         or not mail.outcome.startswith("refused")]
        for mail in self.messages:
            if mail.outcome != NO_ANSWER or mail.size_bytes or mail.fetched:
                continue
            if mail.refused and not mail.recipients:
                mail.outcome = f"refused ({mail.refused[-1].partition(' (')[2]}"
            elif mail.recipients:
                mail.outcome = NOT_SENT

    def _begin(self, mail: MailMessage) -> None:
        self._finish(whole=True)
        self._mail = mail
        self._list(mail)

    def _list(self, mail: MailMessage) -> None:
        self.messages.append(mail)

    def _fetch(self, found: re.Match[str], packet: int, ts: Optional[float]) -> None:
        number, part, offset = found[1], found[2].upper(), whole_number(found[3] or "") or 0
        if offset and number == self._fetching and offset == len(self._text):
            return  # the next part of the same message
        self._begin(MailMessage("IMAP", self.client, self.server, self.server_port, fetched=True,
                                outcome="headers read" if "HEADER" in part else "read",
                                packet=packet, ts=ts))
        self._fetching = number

    def _finish(self, whole: bool) -> None:
        mail, content = self._mail, bytes(self._text)
        self._text.clear()
        self._fetching = ""
        damaged, self._damaged = self._damaged, False
        if mail is not None and content:
            mail.whole = whole and not damaged
            _read_into(mail, content, damaged)
        if self.protocol != "SMTP":
            self._mail = None


# --- the message -----------------------------------------------------------------


def _header(mime: MimeMessage, name: str) -> str:
    """A header on one line, its encoded words read (RFC 2047)."""
    value = mime.get(name)
    if value is None:
        return ""
    plain = str(value)
    if any("\udc80" <= ch <= "\udcff" for ch in plain):  # raw bytes, which the parser keeps so
        raw = plain.encode("utf-8", "surrogateescape")
        try:
            plain = raw.decode(str(mime.get_content_charset() or "utf-8"))
        except (LookupError, UnicodeDecodeError):
            plain = text_of(raw)
    return " ".join(decoded_words(plain).split())[:998]


def _person(value: str) -> str:
    """"Ann <ann@example.org>", or the address alone where it has no name."""
    name, address = parseaddr(value)
    return address if address and not name.strip() and "@" in address else value


def _hops(received: Iterable[object]) -> list[str]:
    """The servers a message passed, the first one first: each noted where it
    had it from above the notes of those before it."""
    passed: list[str] = []
    for note in reversed([" ".join(str(value).split()) for value in received]):
        if not note.lower().startswith(("from ", "by ")):
            continue  # qmail's "(qmail 71 invoked by uid 60001)"
        by = _HOP_BY_RE.search(note)
        if not passed and (sender := _HOP_FROM_RE.match(note)):
            address = _HOP_IP_RE.search(note[: by.start() if by else None])
            name = sender[1].strip("[]();")
            passed.append(f"{name} [{address[1]}]" if address and address[1] != name else name)
        if by and (name := by[1].strip("[]();")) and passed[-1:] != [name]:
            passed.append(name)
    return passed[:30]


def _links(mime: MimeMessage) -> list[str]:
    found: dict[str, None] = {}
    for part in mime.walk():
        if part.is_multipart() or part.get_content_maintype() != "text" or part.get_filename():
            continue
        try:
            content = part.get_payload(decode=True) or b""
        except (ValueError, LookupError):
            continue
        text = text_of(bytes(content))  # type: ignore[arg-type]
        links: list[str] = []
        if part.get_content_subtype() == "html":  # what a reader can follow, not the pictures of the page
            links = [html.unescape(link) for link in _HREF_RE.findall(text)]
            text = html.unescape(_TAG_RE.sub(" ", text))
        for link in links + _LINK_RE.findall(text):
            if link.partition("://")[2].startswith(_NAMESPACES):
                continue
            found.setdefault(link.rstrip(".,;:!?)]"))
            if len(found) >= _MOST_LINKS:
                return list(found)
    return list(found)


def _inside(name: str, content: bytes, kind: str) -> str:
    """What an attachment holds that can run: a macro, a script put into a
    note, or in an archive a program or a script, by its name there."""
    if kind == "OLE2/Office":
        return "a macro" if _VBA in content else ""
    if kind == "OneNote":
        at = content.find(_ONENOTE_FILE)
        for _ in range(_MOST_NOTED):
            if at < 0:
                break
            size = int.from_bytes(content[at + 16 : at + 24], "little")
            inner = detect_file_type_bytes(content[at + 36 : at + 36 + min(size, 1 << 16)])
            if inner in EXECUTABLE_FILE_TYPES | SCRIPT_FILE_TYPES | {"LNK"}:
                return f"a {inner}"
            at = content.find(_ONENOTE_FILE, at + 16)
        return ""
    if not content.startswith(b"PK\x03\x04"):
        return ""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            members = [entry for entry in archive.infolist()[:2000] if not entry.is_dir()]
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return ""
    if any(entry.filename.lower().endswith("vbaproject.bin") for entry in members):
        return "a macro"
    armed = next((entry for entry in members if extension(entry.filename) in _PROGRAM_NAMES | _SCRIPT_NAMES), None)
    if armed is None or extension(name) in (".jar", ".xpi", ".apk"):
        return ""
    return armed.filename.rsplit("/", 1)[-1][-80:] + (" (behind a password)" if armed.flag_bits & 1 else "")


def _read_into(mail: MailMessage, content: bytes, damaged: bool) -> None:
    mail.size_bytes = len(content)
    try:
        mime = parsed(content)
        mail.sender, mail.to = _person(_header(mime, "from")), _person(_header(mime, "to") or _header(mime, "cc"))
        mail.subject, mail.date = _header(mime, "subject"), _header(mime, "date")
        mail.message_id, mail.reply_to = _header(mime, "message-id"), _header(mime, "reply-to")
        mail.program = _header(mime, "x-mailer") or _header(mime, "user-agent")
        mail.passed = _hops(mime.get_all("received") or [])
        for name in ("received-spf", "authentication-results"):
            for value in mime.get_all(name) or []:
                text = f"spf={str(value).split(None, 1)[0]}" if name == "received-spf" and str(value).strip() else str(value)
                for check, result in _CHECK_RE.findall(text):
                    mail.checks.setdefault(check.upper(), result.lower())
        mail.links = _links(mime)
        for item in attachments(Message(0, len(content), content, mail.whole), damaged):
            kind = "OneNote" if item.content.startswith(_ONENOTE) else detect_file_type_bytes(item.content)
            mail.attachments.append(MailAttachment(
                item.name, kind, len(item.content), hashlib.sha256(item.content).hexdigest(), item.whole, _inside(item.name, item.content, kind)))
    except Exception:  # noqa: BLE001 - a malformed message is listed with what could be read of it
        mail.whole = False


# --- what speaks against it -------------------------------------------------------


def _domain(address: str) -> str:
    return registered_domain(address.rpartition("@")[2].strip("[]<>. ").lower())


def _short(text: str, most: int = 60) -> str:
    return text if len(text) <= most else text[: most - 1] + "…"


def _forged(mail: MailMessage) -> tuple[list[str], list[str]]:
    """What its headers say against the sender: (proofs, hints)."""
    name, address = parseaddr(mail.sender)
    proofs, hints = [], []
    if "@" not in address:
        addresses = _ADDRESS_RE.findall(mail.sender)
        address = addresses[-1] if addresses else ""
        name = mail.sender.rpartition(address)[0] if address else ""
    shown = next((one for one in _ADDRESS_RE.findall(name) if address and _domain(one) != _domain(address)), "")
    if shown:
        proofs.append(f"the sender's name shows {shown}, the address is {address}")
    for check in ("DMARC", "SPF", "DKIM"):
        result = mail.checks.get(check, "")
        if result in ("fail", "hardfail"):
            (hints if check == "DKIM" else proofs).append(f"{check} failed")
        elif result == "softfail":
            hints.append(f"{check} failed softly")
    answers = parseaddr(mail.reply_to)[1]
    if "@" in answers and address and _domain(answers) != _domain(address):
        hints.append(f"answers go to {answers}")
    return proofs, hints


def _armed(item: MailAttachment) -> tuple[str, str]:
    """(title, severity) of an attachment that can run something."""
    ending = extension(item.name)
    if item.file_type in EXECUTABLE_FILE_TYPES:
        return "Program sent by mail", "high"
    if item.holds == "a macro":
        return "Document with a macro sent by mail", "warning"
    if item.holds:
        return f"{'OneNote file with a script' if item.file_type == 'OneNote' else 'Archive with a program'} sent by mail", "high"
    if item.file_type in SCRIPT_FILE_TYPES | {"LNK"} or ending in _SCRIPT_NAMES and item.file_type in ("TEXT", "HTML", "BINARY"):
        return "Script sent by mail", "high" if ending in _SCRIPT_NAMES or item.file_type == "LNK" else "warning"
    return "", ""


_LOWER = {"critical": "high", "high": "warning", "warning": "low", "low": "low"}


def _told_by_files(mail: MailMessage, item: MailAttachment) -> bool:
    """Whether --files raises the attachment, too."""
    src, dst = mail.flow
    file = FileArtifact(mail.protocol, src, dst, 0, 0, item.name, item.size_bytes, mail.packet, None, item.file_type, to_server=not mail.fetched)
    return any(severity != "info" for _item, (severity, *_rest) in _file_problems([file]))


def _about(mail: MailMessage) -> str:
    """A message as a finding names it."""
    address = parseaddr(mail.sender)[1] or mail.envelope_from or "an unnamed sender"
    to = mail.recipients or [address for _name, address in getaddresses([mail.to]) if address]
    return f'"{_short(mail.subject, 40) or "no subject"}" from {_short(address, 50)}' + (f" to {some(to, 1)}" if to else "")


def _message_findings(messages: list[MailMessage]) -> Iterator[dict[str, object]]:
    groups: dict[tuple, list[tuple[MailMessage, str, bool]]] = {}
    for mail in messages:
        if mail.outcome == NOT_SENT:
            continue
        refused = mail.outcome.startswith("refused")
        src = mail.flow[0]
        inside = is_private_ip(mail.client) and is_private_ip(mail.server) and _domain(mail.envelope_from or parseaddr(mail.sender)[1]) in {
            _domain(one) for one in mail.recipients}
        for item in mail.attachments:
            title, severity = _armed(item)
            if title:
                what = f"{item.name} holds {item.holds}" if item.holds else item.name
                key = (title + (", refused" if refused else ""), _LOWER[severity] if refused else severity, "T1534" if inside else "T1566.001", src)
                groups.setdefault(key, []).append((mail, f"{_short(what, 70)}: {_about(mail)}", _told_by_files(mail, item)))
        proofs, hints = _forged(mail)
        if proofs or len(hints) > 1:
            severity = "high" if len(proofs) > 1 or proofs and hints else "warning"
            key = ("Mail with a forged sender" + (", refused" if refused else ""), _LOWER[severity] if refused else severity, "T1684.002", src)
            groups.setdefault(key, []).append((mail, f"{', '.join(proofs + hints)}: {_about(mail)}", False))
    for (title, severity, attack, src), told in groups.items():
        targets = Counter(mail.flow[1] for mail, _text, _known in told)
        first = min(told, key=lambda one: one[0].ts or 0.0)
        for mail, _text, _known in told:
            mail.problems.append(title)
        finding: dict[str, object] = {
            "severity": severity, "summary": title, "src": src, "dst": next(iter(targets)) if len(targets) == 1 else "", "ts": first[0].ts,
            "packet": first[0].packet, "details": first[1] + (f"; +{len(told) - 1:,} more" if len(told) > 1 else ""),
            "evidence": [f"packet {mail.packet:,}: {text}" for mail, text, _known in told[:200]]}
        if severity != "low":
            finding["attack"] = attack
        if 1 < len(targets) <= 10:
            finding["top_destinations"] = targets.most_common()
        if all(known for _mail, _text, known in told):
            finding["from"] = "Files"
        yield finding


_MANY = 5  # mail servers, or sender domains, of a host that is no mail server
_TRIED = 10  # addresses a server has not


def _sender_findings(dialogs: list[_Dialog]) -> Iterator[dict[str, object]]:
    """Hosts that deliver mail as only a mail server or a spam program does."""
    takes_mail = {dialog.server for dialog in dialogs if dialog.protocol == "SMTP"}
    talks: dict[str, list[_Dialog]] = {}
    for dialog in dialogs:
        if dialog.protocol == "SMTP" and dialog.client not in takes_mail:
            talks.setdefault(dialog.client, []).append(dialog)
    for client, theirs in talks.items():
        servers = Counter(dialog.server for dialog in theirs if dialog.server_port == 25)
        mails = [mail for dialog in theirs for mail in dialog.messages if mail.outcome != NOT_SENT]
        domains = {_domain(mail.envelope_from) for mail in mails if "@" in mail.envelope_from}
        if len(servers) < _MANY and not (len(domains) >= _MANY and len(mails) >= _MANY):
            continue
        refused = sum(mail.outcome.startswith("refused") for mail in mails)
        names = sorted({dialog.row.called for dialog in theirs if dialog.row.called})
        accounts = {login.user.lower() for dialog in theirs for login in dialog.logins if login.user}
        share = "" if not refused else f", {'all' if refused == len(mails) > 1 else f'{refused:,}'} refused,"
        sent = f"{plural(len(mails), 'mail')} under {plural(len(domains), 'sender domain')}{share} to " if mails else ""
        yield {
            "severity": "high" if len(domains) >= _MANY else "warning", "attack": "T1566",
            "summary": "Mail sent in bulk by a host" if len(mails) >= _MANY else "Host contacts many mail servers",
            "details": f"{sent}{plural(len({dialog.server for dialog in theirs}), 'mail server')}"
            + (f", logged on as {plural(len(accounts), 'account')}" if len(accounts) > 1 else "")
            + (f"; it calls itself {some(names, 2)}" if names else "")
            + ". A mail server does this, a workstation that does so sends spam.",
            "src": client, "dst": next(iter(servers)) if len(servers) == 1 else "",
            "top_destinations": servers.most_common() if 1 < len(servers) <= 10 else [],
            "ts": min((dialog.row.first_seen for dialog in theirs if dialog.row.first_seen is not None), default=None),
            "evidence": [f"packet {mail.packet:,}: {_about(mail)}, {mail.outcome}" for mail in mails[:200]]}


def _guess_findings(dialogs: list[_Dialog]) -> Iterator[dict[str, object]]:
    """Who tried many addresses that a server has not."""
    tried: dict[tuple[str, str], list[tuple[str, int, Optional[float]]]] = {}
    for dialog in dialogs:
        if dialog.unknown:
            tried.setdefault((dialog.client, dialog.server), []).extend(dialog.unknown)
    for (client, server), asked in tried.items():
        names = {address.lower(): None for address, _packet, _ts in asked}
        if len(names) >= _TRIED:
            yield {
                "severity": "warning", "summary": "Mail addresses guessed at a server", "src": client, "dst": server, "ts": asked[0][2],
                "packet": asked[0][1],
                "attack": "T1589.002" if is_public_ip(client) else "T1087.003",
                "details": f"{plural(len(names), 'address', 'addresses')} it does not have: {some(names, 3)}",
                "evidence": [f"packet {packet:,}: {address}" for address, packet, _ts in asked[:200]]}


def _relay_findings(dialogs: list[_Dialog]) -> Iterator[dict[str, object]]:
    """A mail that a server took from outside without a logon, and sent on
    to another domain's server."""
    sent_on: dict[tuple[str, str], tuple[_Dialog, MailMessage]] = {}
    for dialog in dialogs:
        for mail in dialog.messages:
            for address in mail.recipients:
                sent_on.setdefault((dialog.client, address.lower()), (dialog, mail))
    seen: set[tuple[str, str]] = set()
    for dialog in dialogs:
        if not is_public_ip(dialog.client) or any(login.accepted for login in dialog.logins) or (dialog.client, dialog.server) in seen:
            continue
        for mail in dialog.messages:
            way = next((sent_on[(dialog.server, address.lower())] for address in mail.recipients if (dialog.server, address.lower()) in sent_on),
                       None)
            if mail.outcome == "accepted" and way and is_public_ip(way[0].server) and _domain(way[1].envelope_from) == _domain(mail.envelope_from):
                seen.add((dialog.client, dialog.server))
                yield {
                    "severity": "warning", "summary": "Mail server relays for strangers", "src": dialog.client, "dst": dialog.server, "ts": mail.ts,
                    "packet": mail.packet,
                    "details": f"took a mail from {mail.envelope_from or 'nobody'} to {way[1].recipients[0]} without a logon and sent it on to "
                    f"{way[0].server} (packet {way[1].packet:,})"}
                break


@memoize_analysis
def analyze_email(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> EmailSummary:
    summary, budget = EmailSummary(path), _Budget()
    sessions = MailSessions(kind=lambda *ends: _Dialog(budget, *ends))
    inside_tls: dict[tuple, MailConnection] = {}
    try:
        for position, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), 1):
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or (l4 is not UNSUPPORTED and not l4[0]):
                    continue
            found = transport_of(pkt)
            if found is None or not found[0]:
                continue
            _tcp, src, dst, sport, dport, seq, flags, payload, lost = found
            ts = time_of(pkt)
            row: Optional[MailConnection] = None
            if dport in TLS_PORTS or sport in TLS_PORTS:
                key = (src, sport, dst, dport) if dport in TLS_PORTS else (dst, dport, src, sport)
                if dport in TLS_PORTS and payload[:2] == b"\x16\x03" and payload[5:6] == b"\x01" and key not in inside_tls:  # a ClientHello
                    inside_tls[key] = MailConnection(TLS_PORTS[dport], src, dst, dport, tls="from the start")
                row = inside_tls.get(key)
            else:
                session = sessions.feed(src, dst, sport, dport, seq, payload, lost=lost, flags=flags, packet=frame_number(pkt, position), ts=ts,
                                        ack=tcp_ack_of(pkt) or 0)
                row = session.row if session is not None else None  # type: ignore[attr-defined]
            if row is not None and (payload or lost):
                row.bytes += len(payload) + lost
                if ts is not None:
                    row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
                    row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
    except Exception as exc:  # noqa: BLE001 - what was read so far is still reported
        summary.errors.append(f"The capture could not be read to its end: {type(exc).__name__}: {exc}")
    dialogs: list[_Dialog] = sessions.finish()  # type: ignore[assignment]
    for dialog in dialogs:
        dialog.close()
        dialog.row.protocol = dialog.protocol
        dialog.row.message_count = len(dialog.messages)
        dialog.row.tls = "after STARTTLS" if dialog.encrypted else ""
        summary.logons += [MailLogon(
            dialog.protocol, dialog.client, dialog.server, dialog.server_port, login.user, login.mechanism.removeprefix("AUTH "),
            NO_ANSWER if login.accepted is None else "accepted" if login.accepted else f"refused ({login.reply[:100]})", login.packet, login.ts)
            for login in dialog.logins]
    messages = sorted((mail for dialog in dialogs for mail in dialog.messages), key=lambda mail: mail.packet)
    summary.messages = messages[:_MOST_MESSAGES]
    summary.connections = [dialog.row for dialog in dialogs] + list(inside_tls.values())
    if len(messages) > _MOST_MESSAGES:
        summary.errors.append(f"{plural(len(messages) - _MOST_MESSAGES, 'mail')} beyond the first {_MOST_MESSAGES:,} not listed (PCAPPER_MAX_MAILS).")
    if budget.spent:
        summary.errors.append(
            f"The text of all mails together is read up to {_MOST_BYTES >> 20:,} MB: later ones lack theirs (PCAPPER_MAX_MAIL_BYTES).")
    if sessions.full:
        summary.errors.append("More mail connections than are read: the later ones are missing.")
    summary.first_seen = min((row.first_seen for row in summary.connections if row.first_seen is not None), default=None)
    summary.last_seen = max((row.last_seen for row in summary.connections if row.last_seen is not None), default=None)
    summary.detections = [*_message_findings(messages), *_sender_findings(dialogs), *_guess_findings(dialogs), *_relay_findings(dialogs)]
    return summary
