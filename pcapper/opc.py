"""OPC UA over TCP: who opens sessions at which server, as whom and how well
protected; which values are written, which methods called and what else is
changed there, and what the server says to it."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from . import opcua_wire as wire
from .certificates import read_certificate
from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, analyze_port_protocol
from .opcua_names import status_text
from .opcua_wire import ENCRYPTED, NONE, SIGNED, Endpoint, Identity, Message, Reader, Spot, Value
from .ot_acts import SENT, Act, Exchanges, Identities, Password, Tally, Talk
from .process_values import Values
from .utils import memoize_analysis, plural, some

OPC_UA_PORT = wire.PORT
_MANY = 200_000  # names, watched nodes
_OPEN_PARTS = 256  # messages whose end has not come

_READS = frozenset({
    "Read", "HistoryRead", "Browse", "BrowseNext", "TranslateBrowsePathsToNodeIds", "QueryFirst", "QueryNext", "FindServers", "FindServersOnNetwork",
    "GetEndpoints",
})
_KINDS = {**dict.fromkeys(_READS, "read"), "Write": "write", "HistoryUpdate": "write",
          **dict.fromkeys(("AddNodes", "AddReferences", "DeleteNodes", "DeleteReferences"), "control")}  # the others arrange the session
_LOOKS = frozenset({"FindServers", "FindServersOnNetwork", "GetEndpoints"})  # needs no session
_WRITTEN = Act("MEDIUM", "Values written over OPC UA", "Values written", "T0836")
_CALLED = Act("MEDIUM", "Methods called over OPC UA", "Method called", "T0871")
_ADDED = Act("MEDIUM", "Nodes added over OPC UA", "Nodes added", "T0836")
_DELETED = Act("HIGH", "Nodes deleted over OPC UA", "Nodes deleted", "T0809")
_HISTORY = Act("MEDIUM", "Stored history changed over OPC UA", "Stored history changed", "T0832")
_SECURITY = Act("HIGH", "Security settings changed over OPC UA", "Security settings changed", "T0836")
_SETTINGS = Act("MEDIUM", "Settings changed over OPC UA", "Settings changed", "T0836")
# The methods that the standard defines: by the last word of their name, or
# by the whole name where the word alone is not enough.
_STANDARD = {name: act for act, names in (
    (Act("MEDIUM", "Alarms suppressed over OPC UA", "Alarm suppressed", "T0878"), "Suppress Silence OneShotShelve TimedShelve RemoveFromService Disable"),
    (Act("", "", "Alarm suppression ended"), "Unsuppress Unshelve PlaceInService Enable"),
    (Act("", "", "Alarm acknowledged"), "Acknowledge Confirm"), (Act("", "", "Alarm reset"), "Reset"),
    (Act("", "", "Alarm commented"), "AddComment"), (Act("", "", "Dialog answered"), "Respond"),
    (Act("MEDIUM", "Program started over OPC UA", "Program started", "T0858"), "Start Resume"),
    (Act("HIGH", "Program stopped over OPC UA", "Program stopped", "T0881"), "Suspend Halt"),
    (Act("MEDIUM", "Program reset over OPC UA", "Program reset", "T0858"), "ProgramStateMachineType_Reset"),
    (Act("HIGH", "Server state changed over OPC UA", "Server state changed", "T0816"), "RequestServerStateChange Failover"),
    (Act("HIGH", "File written over OPC UA", "File written", "T0867"), "FileType_Write CreateFile"),
    (Act("MEDIUM", "File read over OPC UA", "", "T0893"), "FileType_Read"), (Act("", "", "Directory created"), "CreateDirectory"),
    (Act("HIGH", "File deleted over OPC UA", "File deleted", "T0809"), "DeleteFileSystemObject"),
    (Act("MEDIUM", "File moved or copied over OPC UA", "File moved or copied", "T0849"), "MoveOrCopy"),
    (_SETTINGS, "PubSubStatusType_Enable PubSubStatusType_Disable PubSubDiagnosticsType_Reset AlarmMetricsType_Reset FileTransferStateMachineType_Reset"),
) for name in names.split()}
_ONLY_ASKS = frozenset(
    "GetMonitoredItems ResendData ConditionRefresh SetSubscriptionDurable GetRejectedList GetGroupMemberships FindAlias FindAliasVerbose GetRecords "
    "ReleaseContinuationPoint GetSecurityGroup GetSecurityKeys GetCertificates GetEncryptingKey Open OpenWithMasks Close Read GetPosition SetPosition "
    "GenerateFileForRead GenerateFileForWrite ExportNamespace CreateSigningRequest CancelChanges RequestTickets ReserveIds".split())
_GUARDS = ("ServerConfiguration", "TrustList", "CertificateGroup", "KeyCredential", "UserManagement", "Role", "Server_ServerCapabilities_RoleSet",
           "SecurityGroup", "PubSubKey", "ProvisionableDevice", "ConfigurationFile")  # what these belong to decides who may do what
_STATES = ("running", "failed", "no configuration", "suspended", "shut down", "test", "communication fault")
_SOFTWARE = {"Server_ServerStatus": "software", "Server_ServerStatus_BuildInfo": "software", "Server_ServerStatus_BuildInfo_ManufacturerName": "maker",
             "Server_ServerStatus_BuildInfo_ProductName": "product", "Server_ServerStatus_BuildInfo_SoftwareVersion": "version"}


@dataclass
class OpcUaLogon:
    """Sessions that a client opened at a server in one and the same way."""

    client: str
    server: str
    application: str  # what the client calls itself
    user: str  # "anonymous", "operator", "certificate of Line 4"
    security: str  # "none", "signed (Basic256Sha256)", "encrypted (Basic256Sha256)"
    attempt_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class OpcUaEndpoint:
    """An address at which a server says it takes sessions."""

    server: str
    url: str
    name: str  # of the server
    security: list[str] = field(default_factory=list)
    logons: list[str] = field(default_factory=list)


@dataclass
class OpcUaAnalysis(IndustrialAnalysis):
    logons: list[OpcUaLogon] = field(default_factory=list)
    endpoints: list[OpcUaEndpoint] = field(default_factory=list)


@dataclass
class _Line:
    """What is known of a connection."""

    policy: Optional[str] = None  # None when its beginning was not captured
    application: str = ""
    sealed: bool = False

    def security(self, how: str) -> str:
        return wire.security(how, self.policy or "")


class _Write(NamedTuple):
    key: tuple[str, tuple[str, Spot]]
    number: float


class _Reader(Exchanges):
    size = staticmethod(wire.frame_size)
    home = frozenset({OPC_UA_PORT})
    by_port = True
    protocol = "OPC UA"
    unknown = frozenset({"service unsupported"})
    absent = frozenset({"node id unknown"})
    wrong = frozenset({"user access denied", "identity token rejected", "identity token invalid"})

    def __init__(self) -> None:
        super().__init__()
        self.lines: dict[Talk, _Line] = {}
        self.reversed: set[Talk] = set()  # the server opened these connections to its client
        self.parts: dict[tuple[Talk, bool, int], tuple[Any, list[bytes]]] = {}  # of a message, and where it began
        self.names: dict[tuple[str, str], str] = {}  # the nodes' own, by server and node
        self.values = Values(name=lambda place: self.place(*place))
        self.watched: dict[tuple[str, int, int, int], Spot] = {}  # by server, port, subscription and the client's number
        self.known = Identities()
        self.known.order = ("name", "software", "maker", "product", "version")
        self.logons: dict[tuple[str, str, str, str, str], Tally] = {}
        self.offers: dict[tuple[str, str], OpcUaEndpoint] = {}
        self.unlocked: dict[str, tuple[str, str, Any]] = {}  # servers that anybody may use: the address, who was told so, when
        self.looked: dict[str, tuple[Tally, Counter[str]]] = {}  # clients that asked what there is, and whom
        self.sealed: Counter[tuple[str, str]] = Counter()
        self.damaged: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}

    def role(self, payload: bytes) -> Optional[bool]:
        said = wire.read(payload) if wire.frame_size(payload) else None
        if said is None or said.kind in ("HEL", "ACK", "ERR", "RHE"):
            return None if said is None else said.kind == "HEL"
        name, answer, _status = wire.service(said.body)
        return not answer if name else None

    # ---- messages ----

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = wire.read(raw)
        if said is None:
            return [self._broken(talk, "a message", origin)]
        if said.kind in ("HEL", "RHE") and (said.kind == "HEL") != asks:
            self.reversed.add(talk)
        if talk in self.reversed:
            talk, asks = talk.turned(), not asks
        line = self.lines.setdefault(talk, _Line())
        if said.kind == "HEL":
            self.asked(talk, "HEL", "Hello", "setup", origin)
            return ["Hello"]
        if said.kind == "ACK":
            self.answered(talk, "HEL")
            return ["Hello (answer)"]
        if said.kind == "RHE":
            return ["Reverse hello"]
        if said.kind == "ERR":
            status, words = wire.error(said.body)
            reason = status_text(status) or words or "no reason given"
            if not asks:
                self.dropped(talk, reason)
            self.artifact("connection ended", reason + (f': "{words}"' if words and words != reason else ""), *(talk.pair if asks else talk.pair[::-1]), origin)
            return ["Error"]
        if said.kind == "CLO":
            self.done(talk, "CloseSecureChannel", "setup", origin)
            return ["CloseSecureChannel"]
        if said.kind == "OPN":
            return [self._channel(said, talk, asks, line, origin)]
        return [self._service(said, talk, asks, line, origin)]

    def gap(self, talk: Talk, asks: bool) -> None:
        for key in [key for key in self.parts if key[:2] == (talk, asks)]:
            del self.parts[key]

    def begins(self, talk: Talk) -> None:
        super().begins(talk)
        self.lines.pop(talk, None)
        self.reversed.discard(talk)

    def _broken(self, talk: Talk, what: str, origin: Any) -> str:
        """Something that breaks off inside, although all of it was captured."""
        tally, names = self.damaged.setdefault(talk.pair, (Tally(), Counter()))
        tally.add(origin, SENT)
        names[what] += 1
        return "Damaged message"

    def _channel(self, said: Message, talk: Talk, asks: bool, line: _Line, origin: Any) -> str:
        """Its number is encrypted with the rest where a channel is secured."""
        holder = read_certificate(said.certificate) if said.certificate else None
        if asks:
            line.policy = said.policy
            line.application = holder.holder if holder is not None else line.application
            self.asked(talk, "OPN", "OpenSecureChannel", "setup", origin)
            return "OpenSecureChannel"
        if holder is not None:
            self.known.learn(talk.server, "certificate", f"certificate of {holder.holder}", talk.client, origin)
        self.answered(talk, "OPN", status_text(wire.service(said.body)[2]))
        return "OpenSecureChannel (answer)"

    def _service(self, said: Message, talk: Talk, asks: bool, line: _Line, origin: Any) -> str:
        """A message of a session, or a part of one."""
        key = talk, asks, said.request
        begun = self.parts.pop(key, None)
        if said.chunk == "A":
            return "Message given up"
        rest = said.body.data[said.body.at:]
        if begun is None and not wire.service(Reader(rest))[0]:
            if line.policy == "None":
                return self._broken(talk, "a message", origin)
            self._encrypted(talk, asks, line, origin)
            return "Encrypted message"
        origin, parts = begun or (origin, [])
        if said.chunk == "C":
            if len(self.parts) < _OPEN_PARTS and sum(map(len, parts)) < wire.LONGEST:
                self.parts[key] = origin, parts + [rest[:len(rest) - wire.signature_size(line.policy or "None")]]
            return "Message part"
        body = Reader(b"".join((*parts, rest)))
        name, answer, status = wire.service(body)
        if answer:
            self._answer(name, status_text(status), body, talk, said.request, origin)
            return name if name == "Fault" else f"{name} (answer)"
        self._request(name, body, talk, said.request, origin)
        return name

    def _encrypted(self, talk: Talk, asks: bool, line: _Line, origin: Any) -> None:
        self.sealed[talk.pair] += 1
        if asks and not line.sealed:
            line.sealed = True
            self._logon(talk, line.application, "not visible", line.security(ENCRYPTED), origin, "")

    # ---- requests ----

    def _request(self, name: str, body: Reader, talk: Talk, number: int, origin: Any) -> None:
        kind, about = _KINDS.get(name, "setup"), None
        parts: list[tuple[str, Optional[Act], str, Any]] = []  # with a result of its own each: kind, act, detail, what it is about
        if name == "Write":
            parts = [("write", _WRITTEN, f"{self.place(talk.server, spot)}: {value.text}",
                      _Write((talk.server, (talk.server, spot)), value.number) if value.number is not None else None) for spot, value in wire.writes(body)]
        elif name == "Call":
            name, kind, parts = self._called(body, talk.server)
        elif name == "AddNodes":
            parts = [("control", _ADDED, text, None) for text in wire.added(body)]
        elif name == "DeleteNodes":
            parts = [("control", _DELETED, self.place(talk.server, Spot(node)), None) for node in wire.deleted(body)]
        elif name in ("AddReferences", "DeleteReferences"):
            parts = [("control", Act("", "", "References added" if name[0] == "A" else "References deleted"), "", None)]
        elif name == "HistoryUpdate":
            parts = [("write", _HISTORY, f"{self.place(talk.server, Spot(node))}: {what}", None) for node, what in wire.history(body)]
        elif name == "Read":
            about = wire.reads(body)
        elif name == "CreateMonitoredItems":
            about = wire.watched(body)
        elif name == "CreateSession":
            session = wire.session(body)
            if session is not None:
                self.lines[talk].application = session.client.name or session.client.uri
        elif name == "ActivateSession":
            about = wire.identity(body) or Identity("not readable")
        if self.lines[talk].policy == "None" and (parts or name in ("Write", "Call", "Read", "CreateMonitoredItems")) and body.left and "References" not in name:
            self._broken(talk, name, origin)
        if name in _LOOKS:
            tally, servers = self.looked.setdefault(talk.client, (Tally(), Counter()))
            tally.add(origin, SENT)
            servers[talk.server] += 1
        for index, (what, act, detail, subject) in enumerate(parts):
            self.asked(talk, (number, index), "", what, origin, act, detail, subject)
        self.asked(talk, number, name, kind, origin, about=about)

    def _called(self, body: Reader, server: str) -> tuple[str, str, list[tuple[str, Optional[Act], str, Any]]]:
        parts: list[tuple[str, Optional[Act], str, Any]] = []
        names: list[tuple[int, str, str]] = []
        for thing, method, given in wire.calls(body):
            shown, kind, act = self.place(server, Spot(method)), "other", _CALLED
            if not method.startswith(("i=", "ns", "s=", "g=", "b=")):
                shown = method.rpartition("_")[2]
                kind, standard = _standard(method)
                names.append((("control", "other", "read").index(kind), f"Call {shown}", kind))
                if standard is None:
                    continue
                act = standard
            else:
                names.append((1, "Call", kind))
            parts.append((kind, act, _call_text(shown, self.place(server, Spot(thing)), given), None))
        _rank, name, kind = min(names, default=(1, "Call", "other"))
        return name, kind, parts

    # ---- answers ----

    def _answer(self, name: str, refusal: str, body: Reader, talk: Talk, number: int, origin: Any) -> None:
        waiting = self.waits(talk, number)
        about = waiting.about if waiting is not None else None
        got = wire.values(body) if name == "Read" and not refusal else []
        codes = [code for code, _value in got]
        if name in _RESULTS and not refusal:
            codes = _RESULTS[name](body)
        results = [status_text(code) for code in codes]
        self.answered_each(talk, number, refusal, results)
        if refusal:
            return
        if name == "Read" and isinstance(about, list):
            for spot, no, (_code, value) in zip(about, results, got):
                if no in self.absent:
                    self.nowhere(talk, str(spot), no, origin)
                elif not no and value is not None:
                    self._seen(talk, spot, value, origin)
        elif name == "CreateMonitoredItems" and isinstance(about, tuple):
            for (spot, handle), no in zip(about[1], results):
                if no in self.absent:
                    self.nowhere(talk, str(spot), no, origin)
                elif not no and len(self.watched) < _MANY:
                    self.watched[talk.server, talk.port, about[0], handle] = spot
        elif name == "Publish":
            subscription, news = wire.news(body)
            for handle, code, value in news:
                watched = self.watched.get((talk.server, talk.port, subscription, handle))
                if watched is not None and value is not None and not status_text(code):
                    self._seen(talk, watched, value, origin)
        elif name in ("Browse", "BrowseNext"):
            for node, shown in wire.neighbours(body):
                if ";s=" not in node and node.startswith(("ns", "i=")) and shown and len(self.names) < _MANY:
                    self.names[talk.server, node] = shown
        elif name in ("GetEndpoints", "CreateSession"):
            for endpoint in wire.endpoints(body) if name == "GetEndpoints" else wire.session_endpoints(body):
                self._offered(talk, endpoint, origin)
        elif name == "FindServers":
            for server in wire.applications(body):
                self.artifact("server", ", ".join(filter(None, (server.name, server.uri))), talk.server, talk.client, origin)

    def _seen(self, talk: Talk, spot: Spot, value: Value, origin: Any) -> None:
        """What a node stands at."""
        what = _SOFTWARE.get(spot.node)
        if what is not None:
            text = value.text.strip('"')
            if not text.startswith("a structure") and text != "null":
                self.known.learn(talk.server, what, text, talk.client, origin)
        elif value.number is not None and spot.attribute == wire.VALUE and not spot.node.startswith("Server"):
            self.values.saw((talk.server, (talk.server, spot)), value.number, origin[1])

    def _offered(self, talk: Talk, endpoint: Endpoint, origin: Any) -> None:
        server = endpoint.server
        self.known.learn(talk.server, "name", server.name or server.uri, talk.client, origin)
        row = self.offers.setdefault((talk.server, endpoint.url), OpcUaEndpoint(talk.server, endpoint.url, server.name or server.uri))
        for texts, more in ((row.security, (endpoint.security,)), (row.logons, endpoint.logons)):
            texts += [text for text in more if text not in texts]
        if endpoint.security == NONE and "anonymous" in endpoint.logons:
            self.unlocked.setdefault(talk.server, (endpoint.url, talk.client, origin))

    # ---- what becomes of a request ----

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        if request.name == "Publish" and refusal is None:
            refusal = SENT  # a server answers these when it has something to tell
        super()._settle(talk, request, refusal)
        about = request.about
        if isinstance(about, _Write) and not refusal:
            self.values.wrote(about.key, about.number, talk.client, request.origin)
        elif isinstance(about, Identity):
            line, user = self.lines.get(talk) or _Line(), about.kind
            if about.kind == "user name":
                user = about.user
                self._passwords.show(*talk.pair, Password.of(about.user, about.secret), request.origin, refusal)
                if about.secret is not None:
                    user += ", password readable"
                    self.artifact("logon", f'"{about.user}" with a readable password', *talk.pair, request.origin)
            elif about.certificate:
                holder = read_certificate(about.certificate)
                user = f"certificate of {holder.holder}" if holder is not None else user
            self._logon(talk, line.application, user, line.security(SIGNED), request.origin, refusal)

    def _logon(self, talk: Talk, application: str, user: str, security: str, origin: Any, refusal: Optional[str]) -> None:
        self.logons.setdefault((*talk.pair, application, user, security), Tally()).add(origin, refusal)

    def place(self, server: str, spot: Spot) -> str:
        """ "ns=2;s=Pump.Speed", "Speed (ns=2;i=77)"."""
        name = self.names.get((server, spot.node))
        return f"{name} ({spot})" if name else str(spot)

    # ---- the end ----

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        plain: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}
        dated: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}
        for (client, server, _application, user, security), tally in self.logons.items():
            policy = security.partition("(")[2].rstrip(")")
            if security == NONE and not tally.failed:
                rows, text = plain, user
            elif policy in wire.SHA1_POLICIES:
                rows, text = dated, policy
            else:
                continue
            total, texts = rows.setdefault((client, server), (Tally(), Counter()))
            total.join(tally)
            texts[text] += tally.asked
        for (client, server), (tally, texts) in plain.items():
            self._weakness("OPC UA sessions without security",
                           f"{plural(tally.asked, 'session')} as {some(texts)}; anybody on the way can read and change what is sent",
                           client, server, (tally.packet, tally.first))
        for (client, server), (tally, texts) in dated.items():
            self._weakness("Outdated OPC UA security policy", f"{some(texts)}, which relies on SHA-1", client, server, (tally.packet, tally.first))
        used = {server for _client, server in plain}
        for server, (url, client, origin) in self.unlocked.items():
            if server not in used:
                self._weakness("OPC UA server open to anyone", f"offers sessions without security and without a logon at {url}", "", server, origin)
        for client, (tally, servers) in self.looked.items():
            if not any(client == row[0] for row in self.logons):
                self.acts.anomalies.append(IndustrialAnomaly(
                    "MEDIUM", "OPC UA servers identified", f"{plural(tally.asked, 'request')} for what they offer; this client opened no session",
                    client, "" if len(servers) > 1 else next(iter(servers)), tally.first or 0.0, attack="T0888", evidence=[f"packet {tally.packet}"],
                    top_destinations=servers.most_common() if len(servers) > 1 else []))
        for (client, server), (tally, names) in self.damaged.items():
            self._weakness("Malformed OPC UA messages", f"{plural(tally.asked, 'message')} whose content breaks off: {some(names)}", client, server,
                           (tally.packet, tally.first))

    def _weakness(self, title: str, text: str, client: str, server: str, origin: Any) -> None:
        self.acts.anomalies.append(IndustrialAnomaly("LOW", title, text, client, server, origin[1] or 0.0, evidence=[f"packet {origin[0]}"]))

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        for (client, server), count in self.sealed.items():
            analysis.errors.append(f"{plural(count, 'OPC UA message')} between {client} and {server} not read: encrypted.")


def _standard(name: str) -> tuple[str, Optional[Act]]:
    """The kind of a method that the standard defines, and what it does."""
    verb = name.rpartition("_")[2].rstrip("2")
    act = _STANDARD.get(name) or _STANDARD.get(verb)
    if act is None:
        if verb in _ONLY_ASKS:
            return "read", None
        act = _SECURITY if name.startswith(_GUARDS) else _SETTINGS
    return "control" if act.action else "read", act


def _call_text(method: str, thing: str, given: list[Value]) -> str:
    """ "Start of ns=2;s=Pump: 5 true"."""
    if method == "RequestServerStateChange" and given and given[0].number is not None:
        state = int(given[0].number)
        return _STATES[state] if 0 <= state < len(_STATES) else f"state {state}"
    values = [value.text for value in given]
    return f"{method} of {thing}" + (f": {' '.join(values[:4])}{' …' if len(values) > 4 else ''}" if values else "")


# What a service's answer says to each part of the request.
_RESULTS: dict[str, Callable[[Reader], list[int]]] = {
    "Write": wire.statuses, "Call": wire.called, "AddNodes": wire.added_as, "DeleteNodes": wire.statuses, "HistoryUpdate": wire.history_changed,
    "CreateMonitoredItems": wire.watching,
}


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """``--creds`` tuples for one TCP payload: a user name with a password
    that is not encrypted."""
    said = wire.read(payload) if payload[:4] == b"MSGF" else None
    if said is None or wire.service(said.body)[:2] != ("ActivateSession", False):
        return []
    who = wire.identity(said.body)
    if who is None or who.kind != "user name" or who.secret is None:
        return []
    return [("OPC UA Password", who.user or None, who.secret or None, "ActivateSession with a user name token that is not encrypted")]


@memoize_analysis
def analyze_opc(path: Path, show_status: bool = True) -> OpcUaAnalysis:
    reader = _Reader()
    seen = analyze_port_protocol(
        port_key="opc", path=path, protocol_name="OPC UA", tcp_ports={OPC_UA_PORT}, reader=reader, show_status=show_status)
    return OpcUaAnalysis(
        **{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
        logons=[OpcUaLogon(*key, tally.asked, sum(tally.refused.values()), tally.unanswered, tally.first, tally.last)
                for key, tally in sorted(reader.logons.items(), key=lambda row: (row[1].packet, row[0]))],
        endpoints=list(reader.offers.values()))
