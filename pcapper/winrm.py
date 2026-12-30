"""WinRM (WS-Management over HTTP, MS-WSMV) and its cousin for Linux, OMI: who
manages which host, with which account, and whether the server let him.

The messages are sealed unless somebody switched that off, so of most sessions
the capture tells the logon, the client's program and how much was sent.
Commands and their output are read where they crossed the wire in clear."""

from __future__ import annotations

import base64
import binascii
import html
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .headed_messages import HeadedMessage, HeadedMessages
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import SEQ, Directions
from .utils import (
    LATERAL_HOSTS,
    env_int,
    is_outside,
    is_private_ip,
    is_public_ip,
    memoize_analysis,
    ntlm_names,
    plural,
    some,
    tcp_ack_of,
    text_of,
    time_of,
    transport_of,
)

TLS_PORT = 5986
_PORTS = frozenset({5985, TLS_PORT, 1270})  # 1270: System Center's agent on Linux, an OMI server
_MOST_CONNECTIONS = env_int("PCAPPER_MAX_WINRM_CONNECTIONS", 50_000, minimum=1)
_MOST_COMMANDS = env_int("PCAPPER_MAX_WINRM_COMMANDS", 5_000, minimum=1)
SHOWN = 70  # characters of a command

# A request to WinRM's own address, or of PowerShell to one of another name,
# as Exchange has it (/PowerShell/?...PSVersion=5.1).
_REQUEST_RE = re.compile(rb"(?i)POST (?:http://[^/ ]+)?/(?:wsman\b|[^ ]{0,500}\bPSVersion=)")
_FIRST_LINE_RE = re.compile(rb"[A-Z]{3,8} \S|HTTP/1\.")
_VERSION_RE = re.compile(r"(?i)\bPSVersion=([\w.]{1,40})")
_SEALED_RE = re.compile(r"(?i)application/HTTP-(\w+)-session-encrypted")
_KERBEROS_OIDS = (b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02", b"\x06\x09\x2a\x86\x48\x82\xf7\x12\x01\x02\x02")
_NTLM = b"NTLMSSP\0"
_PIPELINE_RE = re.compile(rb'<S N="Cmd">([^<]*)</S>')  # of a PowerShell pipeline, MS-PSRP 2.2.3.11
# What a resource's address says that the session is for.
_RESOURCES = (
    ("/powershell/", "PowerShell"), ("/windows/shell", "WinRS"), ("/scx_", "OMI"), ("/wmi/", "WMI"), ("/cim-schema/", "CIM"), ("/wscim/", "CIM"),
    ("/windows/eventlog", "event forwarding"), ("/wsman/1/config", "settings"),
)
# The address of an object of WMI: as winrm.exe writes it, with the namespace; as PowerShell's CIM cmdlets do, which name that in a selector.
_WMI_RE = re.compile(r"(?i)/(?:wsman/1/wmi/([\w/-]{1,200})|wscim/1(?:/cim-schema/2)?|cim-xml/2/cim-schema/2)/([\w*]{1,200})$")
_SELECTOR_RE = re.compile(r'<(?:[\w.-]{1,40}:)?Selector\b[^>]{0,200}\bName="([^"]{0,200})"[^>]{0,200}>([^<]*)<')
_VALUE_RE = re.compile(r"<(?:[\w.-]{1,40}:)?(\w{1,200})\b[^>]{0,1000}>([^<]+)<")


@dataclass
class WinrmSession:
    """One account of a client at a server, over all its connections."""

    client: str
    server: str
    port: int
    account: str = ""
    logon: str = ""  # NTLM, Kerberos, Basic, none ...; empty when TLS hides it
    sealed: str = ""  # by what; empty: sent in clear
    use: str = ""
    powershell: str = ""  # the client's version
    program: str = ""  # as it calls itself
    library: str = ""  # whose way of writing requests it has
    accepted_count: int = 0
    refused_count: int = 0
    connection_count: int = 0
    request_count: int = 0
    clear_count: int = 0  # messages that anybody can read
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class RemoteCommand:
    """A command that crossed the wire in clear."""

    text: str
    client: str
    server: str
    through: str  # what ran it: WinRS, PowerShell, WMI, OMI
    account: str = ""
    logon: str = ""
    outcome: str = "no answer captured"
    output: str = ""  # its first line
    packet: int = 0
    ts: Optional[float] = None


@dataclass
class WmiRequest:
    """A request for objects of WMI that crossed the wire in clear."""

    client: str
    server: str
    action: str  # Get, Put, Create, Delete, Enumerate, or the method that it calls
    name: str  # the class, "*" where a query names it
    account: str = ""
    namespace: str = ""
    is_method: bool = False
    text: str = ""  # the query, or which object
    values: dict[str, str] = field(default_factory=dict)  # the parameters of the method
    results: dict[str, str] = field(default_factory=dict)  # what it gave back
    outcome: str = "no answer captured"
    packet: int = 0
    ts: Optional[float] = None


@dataclass
class WinrmSummary:
    path: Path
    sessions: list[WinrmSession] = field(default_factory=list)
    commands: list[RemoteCommand] = field(default_factory=list)
    wmi: list[WmiRequest] = field(default_factory=list)  # for --wmi
    request_count: int = 0
    answer_count: int = 0
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# The order of the headers shows whose client it is, whatever it calls itself:
# measured by github.com/Pb-22/Network_Detections (2026) in 80 requests of
# Windows' own clients, 529 of Python's, 30 of Ruby's, and in Metasploit's Rex.
_WINDOWS, _PYTHON, _RUBY, _REX = "Windows", "Python", "Ruby", "Rex"
_LAYOUTS = {
    _WINDOWS: re.compile("connection,(?:transfer-encoding,)?content-type,(?:authorization,)?user-agent,(?:content-length,)?host"),
    _PYTHON: re.compile("host,user-agent,accept-encoding,accept,connection,(?:content-type,content-length|content-length,content-type)(?:,authorization)?"),
    _RUBY: re.compile("user-agent,(?:authorization,)?content-type,accept,date,content-length,host"),
    _REX: re.compile("host,user-agent,(?:authorization,)?content-type,content-length"),
}
_OF_TOOLS = {
    _RUBY: ("WinRM client of evil-winrm's kind", "Ruby's WinRM library, which evil-winrm uses, and Vagrant and Chef do too"),
    _REX: ("WinRM client of Metasploit's kind", "Metasploit's library Rex; a plain Python script may have the same"),
    _PYTHON: ("Tool poses as Windows' WinRM client", "a Python program"),
}
_CALLS_ITSELF_WINDOWS = "Microsoft WinRM Client"


def _library(message: HeadedMessage) -> str:
    order = ",".join(name for name, _value in message.headers[:12])
    return next((name for name, layout in _LAYOUTS.items() if layout.fullmatch(order)), "")


def shortened(text: str) -> str:
    """A command as reports show it: on one line, and no more than its start."""
    line = " ".join(text.split())
    return line if len(line) <= SHOWN else line[: SHOWN - 1] + "…"


def _decoded(text: str) -> bytes:
    try:
        return base64.b64decode(text.strip() + "=" * (-len(text.strip()) % 4))
    except (binascii.Error, ValueError):
        return b""


def _logon(header: str) -> tuple[str, str, bool]:
    """(kind, account, whether the server can judge it) of an Authorization
    header: the first message of NTLM asks for the challenge only."""
    scheme, _, token = header.strip().partition(" ")
    raw = _decoded(token)
    if scheme.lower() == "basic":
        return "Basic", text_of(raw.partition(b":")[0]), True
    if _NTLM in raw:
        names = ntlm_names(raw)
        if names is None:
            return "NTLM", "", False
        user, domain, _workstation = names
        return "NTLM", f"{domain}\\{user}" if domain and user else user or "anonymous", True
    if scheme.lower() == "kerberos" or any(oid in raw for oid in _KERBEROS_OIDS):
        return "Kerberos", "", True
    return scheme[:20], "", True


def _body_text(body: bytes, kind: str) -> str:
    """PowerShell writes UTF-8, winrm.exe UTF-16."""
    if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return body.decode("utf-16", errors="replace")
    return body.decode("utf-16-le", errors="replace") if "utf-16" in kind.lower() and b"\0" in body[:4] else text_of(body)


def _element(body: str, name: str) -> str:
    """The text of the first XML element of this name, in any name space."""
    found = re.search(rf"<(?:[\w.-]{{1,40}}:)?{name}\b[^>]{{0,1000}}>([^<]*)<", body, re.IGNORECASE)
    return html.unescape(found[1]).strip() if found else ""


def _use(resource: str) -> str:
    return next((name for part, name in _RESOURCES if part in resource.lower()), "")


def _command(body: str) -> str:
    """The command in a request, "" when it runs none."""
    for name in ("command", "commandline"):
        if text := _element(body, name):
            return " ".join([text, *(html.unescape(part) for part in re.findall(r"<(?:[\w.-]{1,40}:)?Arguments\b[^>]*>([^<]*)<", body))]).strip()
    if script := _element(body, "script"):  # OMI's ExecuteScript
        plain = _decoded(script)
        return text_of(plain) if plain and _element(body, "b64encoded").lower() != "false" else script
    pipeline = _PIPELINE_RE.findall(_decoded(_element(body, "arguments")))
    return html.unescape(" | ".join(text_of(part) for part in pipeline))


def _values(body: str, name: str) -> dict[str, str]:
    """The texts of the elements within the element of this name."""
    begin = re.search(rf"<(?:[\w.-]{{1,40}}:)?{re.escape(name)}\b[^>]{{0,1000}}>", body)
    if begin is None:
        return {}
    end = re.compile(rf"</(?:[\w.-]{{1,40}}:)?{re.escape(name)}>").search(body, begin.end())
    inner = body[begin.end() : end.start() if end else len(body)]
    return {key: html.unescape(text).strip() for key, text in _VALUE_RE.findall(inner)[:100]}


def _wmi_request(body: str, client: str, server: str) -> Optional[WmiRequest]:
    place, action = _WMI_RE.search(_element(body, "resourceuri")), _element(body, "action")
    if place is None or not action or "/scx_" in body.lower():
        return None
    selectors = {name: html.unescape(text) for name, text in _SELECTOR_RE.findall(body)}
    space = place[1] or selectors.pop("__cimnamespace", "")
    name = selectors.pop("ClassName", "") if place[2] == "*" and "ClassName" in selectors else place[2]
    what = action.rpartition("/")[2]
    if what in ("Pull", "Release"):  # it goes on with what was asked before
        return None
    is_method = "/ws/2004/" not in action
    return WmiRequest(
        client, server, what, name, namespace=space.strip("/").replace("/", "\\"), is_method=is_method,
        text=_element(body, "filter") or ", ".join(selectors.values()), values=_values(body, f"{what}_INPUT") if is_method else {})


def _output(body: str) -> str:
    """The first line that the command wrote."""
    streams = re.findall(r"<(?:[\w.-]{1,40}:)?Stream\b[^>]{0,1000}>([^<]+)<", body)  # of WinRS
    text = _element(body, "stdout") or text_of(_decoded(streams[0]) if streams else b"") or _element(body, "stderr")
    return shortened(next((line for line in text.splitlines() if line.strip()), ""))


class _Connection:
    def __init__(self, client: str, server: str, port: int, over_tls: bool) -> None:
        self.session = WinrmSession(client, server, port, sealed="TLS" if over_tls else "", connection_count=1)
        self.begun = False  # the capture has it from its start
        self.asked: Optional[HeadedMessage] = None  # the request that waits for its answer
        self.judged = False  # it carries a logon that the answer accepts or refuses
        self.answered = 0
        self.command: Optional[RemoteCommand] = None
        self.wmi: Optional[WmiRequest] = None

    def seen(self, ts: Optional[float]) -> None:
        session = self.session
        if ts is not None:
            session.first_seen = ts if session.first_seen is None else min(session.first_seen, ts)
            session.last_seen = ts if session.last_seen is None else max(session.last_seen, ts)


def _answers_a_head(message: HeadedMessage) -> bool:
    connection, by_client, *_when = message.origin
    return not by_client and connection.asked is not None and connection.asked.first_line.startswith("HEAD ")


class _Reader:
    def __init__(self) -> None:
        self.connections: list[_Connection] = []
        self.commands: list[RemoteCommand] = []
        self.wmi: list[WmiRequest] = []
        self.ports: set[tuple[int, int]] = set()  # of the connections being read
        self.left_out = self.commands_left_out = 0
        self._streams = Directions(lambda: HeadedMessages(_FIRST_LINE_RE.match, _answers_a_head))
        self._known: dict[tuple, _Connection] = {}
        self._begun: set[tuple] = set()  # connections to WinRM's ports whose SYN was seen
        self._running: dict[str, RemoteCommand] = {}  # by the id the server gave it

    def feed(self, found: tuple, ack: int, packet: int, ts: Optional[float]) -> None:
        _tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        key, back = (src, sport, dst, dport), (dst, dport, src, sport)
        if flags & 0x12 == 0x02 and dport in _PORTS and len(self._begun) < _MOST_CONNECTIONS:
            self._begun.add(key)
        if flags & 0x02 and key in self._known and self._streams.opens(key, seq):
            self._read(self._streams.restart(key))
            if not flags & 0x10:  # a new connection on these ports
                del self._known[key]
                self._known.pop(back, None)
        if flags & 0x10 and back in self._streams.waiting:
            self._read(self._streams.acknowledged(back, ack))
        if not payload and not lost:
            return
        connection = self._known.get(key) or self._open(payload, src, sport, dst, dport)
        if connection is None:
            return
        by_client = src == connection.session.client and dport == connection.session.port
        if by_client:
            connection.session.client_bytes += len(payload) + lost
        else:
            connection.session.server_bytes += len(payload) + lost
        connection.seen(ts)
        if connection.session.sealed != "TLS":
            origin = (connection, by_client, packet, ts)
            self._read(self._streams.feed(key, (seq + (flags >> 1 & 1)) % SEQ, payload, lost, origin))

    def finish(self) -> None:
        self._read(self._streams.finish())

    def _open(self, payload: bytes, src: str, sport: int, dst: str, dport: int) -> Optional[_Connection]:
        # A client's TLS greeting on the port that is WinRM's for it.
        over_tls = dport == TLS_PORT and payload[:2] == b"\x16\x03" and payload[5:6] == b"\x01"
        if not over_tls and not _REQUEST_RE.match(payload):
            return None
        if len(self.connections) >= _MOST_CONNECTIONS:
            self.left_out += 1
            return None
        connection = _Connection(src, dst, dport, over_tls)
        connection.begun = (src, sport, dst, dport) in self._begun
        self.connections.append(connection)
        self._known[(src, sport, dst, dport)] = self._known[(dst, dport, src, sport)] = connection
        self.ports |= {(sport, dport), (dport, sport)}
        return connection

    def _read(self, messages: Iterable[HeadedMessage]) -> None:
        for message in messages:
            connection, by_client, packet, ts = message.origin
            if by_client:
                self._request(connection, message, packet, ts)
            elif message.first_line.startswith("HTTP/1.") and message.first_line[9:12] != "100":
                self._answer(connection, message)

    def _request(self, connection: _Connection, message: HeadedMessage, packet: int, ts: Optional[float]) -> None:
        session = connection.session
        session.request_count += 1
        connection.asked, connection.judged, connection.command, connection.wmi = message, False, None, None
        address = message.first_line.split(" ")[1] if " " in message.first_line else ""
        if version := _VERSION_RE.search(address):
            session.use, session.powershell = "PowerShell", version[1]
        elif "subscription" in address.lower():
            session.use = "event forwarding"
        session.program = session.program or message.get("user-agent")[:80]
        session.library = session.library or _library(message)
        if header := message.get("authorization"):
            kind, account, connection.judged = _logon(header)
            session.logon, session.account = kind, account or session.account
        elif not session.logon and connection.begun:
            session.logon = "none"
        body = self._clear(session, message)
        session.use = session.use or _use(_element(body, "resourceuri"))
        if body and len(self.wmi) < _MOST_COMMANDS and (asked := _wmi_request(body, session.client, session.server)) is not None:
            asked.account, asked.packet, asked.ts = session.account, packet, ts
            connection.wmi = asked
            self.wmi.append(asked)
        text = _command(body) if body else ""
        if not text:
            return
        if len(self.commands) >= _MOST_COMMANDS:
            self.commands_left_out += 1
            return
        connection.command = RemoteCommand(
            text, session.client, session.server, _use(_element(body, "resourceuri")) or session.use or "WS-Management", session.account,
            session.logon, packet=packet, ts=ts)
        self.commands.append(connection.command)

    def _answer(self, connection: _Connection, message: HeadedMessage) -> None:
        connection.answered += 1
        session, code = connection.session, message.first_line[9:12]
        body = self._clear(session, message)
        if connection.asked is None:
            return
        if code == "401":
            session.refused_count += connection.judged
        elif connection.judged:
            session.accepted_count += 1
        why = "" if code == "200" else f"refused ({shortened(_element(body, 'message') or _element(body, 'text')) or code})"
        if (asked := connection.wmi) is not None:
            asked.outcome = why or "done"
            asked.results = _values(body, f"{asked.action}_OUTPUT") if asked.is_method else {}
        command, connection.command, connection.asked, connection.wmi = connection.command, None, None, None
        if command is not None:
            if code == "200":
                command.outcome, command.output = "accepted", _output(body)
                if name := _element(body, "commandid"):
                    self._running[name] = command
            else:
                command.outcome = why
        elif (told := _output(body)) and (running := self._running.get(_command_id(body))) is not None:
            running.output = running.output or told

    @staticmethod
    def _clear(session: WinrmSession, message: HeadedMessage) -> str:
        """The body of a message that is not sealed."""
        kind = message.get("content-type")
        if sealed := _SEALED_RE.search(kind):
            session.sealed = sealed[1]
            return ""
        if not message.body or "xml" not in kind.lower():
            return ""
        session.clear_count += 1
        return _body_text(message.body, kind)


def _command_id(body: str) -> str:
    found = re.search(r'\bCommandId="([^"]{1,80})"', body)
    return found[1] if found else ""


def _joined(connections: Iterable[_Connection]) -> list[WinrmSession]:
    """The connections of one account at a server as one session."""
    rows: dict[tuple, WinrmSession] = {}
    for connection in connections:
        new = connection.session
        key = (new.client, new.server, new.port, new.account, new.logon)
        row = rows.setdefault(key, new)
        if row is new:
            continue
        for name in ("accepted_count", "refused_count", "connection_count", "request_count", "clear_count", "client_bytes", "server_bytes"):
            setattr(row, name, getattr(row, name) + getattr(new, name))
        for name in ("sealed", "use", "powershell", "program", "library"):
            setattr(row, name, getattr(row, name) or getattr(new, name))
        for name, best in (("first_seen", min), ("last_seen", max)):
            times = [ts for ts in (getattr(row, name), getattr(new, name)) if ts is not None]
            setattr(row, name, best(times) if times else None)
    return sorted(rows.values(), key=lambda row: (row.first_seen or 0.0, row.client, row.server, row.account))


def _findings(sessions: list[WinrmSession], commands: list[RemoteCommand]) -> Iterator[dict[str, object]]:
    groups: dict[tuple, list[RemoteCommand]] = {}
    for command in commands:
        unasked = command.logon == "none" and command.through == "OMI"
        groups.setdefault((unasked, command.client, command.server, command.outcome == "accepted"), []).append(command)
    for (unasked, client, server, accepted), told in groups.items():
        base = {"src": client, "dst": server, "ts": told[0].ts, "packet": told[0].packet,
                "evidence": [f"packet {command.packet:,}: {shortened(command.text)}, {command.outcome}"
                             + (f": {command.output}" if command.output else "") for command in told[:50]]}
        shown = some([f'"{shortened(command.text)}"' for command in told], 2)
        if unasked:
            # OMI ran what came without an Authorization header at all.
            yield {
                "severity": "critical" if accepted else "high", "summary": "Command run without a logon" if accepted else
                "Command without a logon refused", "attack": "T1190" if is_public_ip(server) or is_public_ip(client) else "T1210",
                "details": f"{shown} sent to OMI with no Authorization header, "
                + (f'answered "{told[0].output}"' if accepted and told[0].output else told[0].outcome) + " (CVE-2021-38647, OMIGOD)", **base}
            continue
        yield {
            "severity": "warning" if accepted else "low", "summary": f"Commands run over WinRM{'' if accepted else ', refused'}",
            "details": f"{plural(len(told), 'command')} through {told[0].through} as {told[0].account or 'an unnamed account'}: {shown}"
            + ("" if accepted else f"; {told[0].outcome}"), **base, **({"attack": "T1021.006"} if accepted else {})}
    for row in sessions:
        ends = {"src": row.client, "dst": row.server, "ts": row.first_seen}
        poses = row.program.startswith(_CALLS_ITSELF_WINDOWS)
        if row.library in _OF_TOOLS and (poses or row.library != _PYTHON):
            title, whose = _OF_TOOLS[row.library]
            yield {
                "severity": "high" if poses else "warning", "summary": title, "attack": "T1021.006", **ends,
                "details": (f"it calls itself {row.program}, " + ("but" if poses else "and") if row.program else "it gives no name,")
                + f" the order of its headers is that of {whose}"}
        if is_outside(row.client, row.server) and row.accepted_count:
            yield {
                "severity": "high", "summary": "WinRM logon from the internet", "attack": "T1133", **ends,
                "details": f"{row.account or 'an unnamed account'} logged on by {row.logon} on port {row.port}, over "
                + plural(row.connection_count, "connection")}
        elif is_outside(row.client, row.server) and row.server_bytes:
            yield {
                "severity": "warning", "summary": "WinRM answers the internet", **ends,
                "details": f"port {row.port} took {plural(row.connection_count, 'connection')} from a public address"
                + (f", {plural(row.refused_count, 'logon')} refused" if row.refused_count else "")}
        if row.clear_count and row.logon != "none":
            yield {
                "severity": "low", "summary": "WinRM messages sent in clear", **ends,
                "details": f"{plural(row.clear_count, 'message')} not sealed: who sees them reads and can change commands and output"}
    reached: dict[str, dict[str, WinrmSession]] = {}
    for row in sessions:
        if row.accepted_count or row.sealed == "TLS" and row.server_bytes:
            reached.setdefault(row.client, {}).setdefault(row.server, row)
    for client, servers in reached.items():
        if len(servers) >= LATERAL_HOSTS:
            # --ips tells of an internal host that administers many others.
            inside = [server for server, row in servers.items() if is_private_ip(server) and row.port in _PORTS]
            told = {"from": "IP intelligence"} if is_private_ip(client) and len(inside) >= LATERAL_HOSTS else {}
            yield {
                "severity": "warning", "summary": "WinRM sessions to many servers", "src": client, "dst": "", "attack": "T1021.006",
                "ts": min((row.first_seen for row in servers.values() if row.first_seen is not None), default=None), **told,
                "details": f"{plural(len(servers), 'server')}: {some(sorted(servers), 4)}. An administrator's script does this too.",
                "evidence": sorted(servers)}


@memoize_analysis
def analyze_winrm(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> WinrmSummary:
    summary, reader = WinrmSummary(path), _Reader()
    ports = reader.ports
    try:
        for position, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), 1):
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or (l4 is not UNSUPPORTED and (
                        not l4[0] or (l4[1], l4[2]) not in ports and l4[2] not in _PORTS and not pkt.original.startswith(b"POST ", l4[7]))):
                    continue
            found = transport_of(pkt)
            if found is not None and found[0]:
                reader.feed(found, tcp_ack_of(pkt) or 0, frame_number(pkt, position), time_of(pkt))
    except Exception as exc:  # noqa: BLE001 - what was read so far is still reported
        summary.errors.append(f"The capture could not be read to its end: {type(exc).__name__}: {exc}")
    reader.finish()
    if reader.left_out:
        summary.errors.append(f"More than {_MOST_CONNECTIONS:,} WinRM connections: the later ones are not read (PCAPPER_MAX_WINRM_CONNECTIONS).")
    if reader.commands_left_out:
        summary.errors.append(
            f"{plural(reader.commands_left_out, 'command')} beyond the first {_MOST_COMMANDS:,} not listed (PCAPPER_MAX_WINRM_COMMANDS).")
    summary.request_count = sum(one.session.request_count for one in reader.connections)
    summary.answer_count = sum(one.answered for one in reader.connections)
    summary.sessions, summary.commands, summary.wmi = _joined(reader.connections), reader.commands, reader.wmi
    summary.first_seen = min((row.first_seen for row in summary.sessions if row.first_seen is not None), default=None)
    summary.last_seen = max((row.last_seen for row in summary.sessions if row.last_seen is not None), default=None)
    summary.detections = list(_findings(summary.sessions, summary.commands))
    return summary
