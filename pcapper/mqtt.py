"""MQTT: which clients a broker let in, what they publish, and who listens.

Read after the OASIS standards 3.1.1 and 5.0. What a published message does is
up to its receivers, unless it follows Eclipse Sparkplug, whose topics say
that it is a command to a node or device, and which value it sets."""

from __future__ import annotations

import re
import struct
from collections import Counter
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .file_types import EXECUTABLE_FILE_TYPES, SCRIPT_FILE_TYPES, detect_file_type_bytes, is_text, script_type
from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, analyze_port_protocol
from .ot_acts import Act, Exchanges, Identities, Password, Talk
from .utils import env_int, is_public_ip, memoize_analysis, plural, some, text_of

PROTOCOL_NAME = "MQTT"
MQTT_PORTS = frozenset({1883, 8883})

CONNECT, CONNACK, PUBLISH, PUBACK, PUBREC, PUBREL, PUBCOMP = range(1, 8)
SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP, DISCONNECT, AUTH = range(8, 16)
_NAMES = {
    CONNECT: "Connect", CONNACK: "Connect (answer)", PUBLISH: "Publish", PUBACK: "Publish (answer)", PUBREC: "Publish (answer)",
    PUBREL: "Publish: release", PUBCOMP: "Publish: complete", SUBSCRIBE: "Subscribe", SUBACK: "Subscribe (answer)", UNSUBSCRIBE: "Unsubscribe",
    UNSUBACK: "Unsubscribe (answer)", PINGREQ: "Ping", PINGRESP: "Ping (answer)", DISCONNECT: "Disconnect", AUTH: "Authentication exchange",
}
_FROM_CLIENT, _FROM_BROKER = frozenset({CONNECT, SUBSCRIBE, UNSUBSCRIBE, PINGREQ}), frozenset({CONNACK, SUBACK, UNSUBACK, PINGRESP})
_FLAGS = {PUBREL: 2, SUBSCRIBE: 2, UNSUBSCRIBE: 2}  # of the other types: none
_LEAST = {CONNECT: 12, CONNACK: 2, PUBLISH: 2, PUBACK: 2, PUBREC: 2, PUBREL: 2, PUBCOMP: 2, SUBSCRIBE: 5, SUBACK: 3, UNSUBSCRIBE: 4, UNSUBACK: 2}
_VERSIONS = {3: "3.1", 4: "3.1.1", 5: "5.0"}
_BAD_LOGON, _NOT_ALLOWED = "bad user name or password", "not authorized"
_REFUSED = {1: "protocol version not supported", 2: "client ID rejected", 3: "server unavailable", 4: _BAD_LOGON, 5: _NOT_ALLOWED}  # before 5.0
_REASONS = {
    128: "unspecified error", 129: "malformed packet", 130: "protocol error", 131: "implementation specific error",
    132: "protocol version not supported", 133: "client ID not valid", 134: _BAD_LOGON, 135: _NOT_ALLOWED, 136: "server unavailable",
    137: "server busy", 138: "banned", 139: "server shutting down", 140: "bad authentication method", 141: "keep alive timeout",
    142: "session taken over", 143: "topic filter invalid", 144: "topic name invalid", 145: "packet identifier in use",
    146: "packet identifier not found", 147: "receive maximum exceeded", 148: "topic alias invalid", 149: "packet too large",
    150: "message rate too high", 151: "quota exceeded", 152: "administrative action", 153: "payload format invalid",
    154: "retain not supported", 155: "QoS not supported", 156: "use another server", 157: "server moved", 158: "shared subscriptions not supported",
    159: "connection rate exceeded", 160: "maximum connect time", 161: "subscription identifiers not supported",
    162: "wildcard subscriptions not supported",
}
# The size of each property of 5.0: bytes, or "s" a text, "p" two of them, "v" a number of variable length.
_PROPERTIES: dict[int, Any] = {
    0x01: 1, 0x02: 4, 0x03: "s", 0x08: "s", 0x09: "s", 0x0B: "v", 0x11: 4, 0x12: "s", 0x13: 2, 0x15: "s", 0x16: "s", 0x17: 1, 0x18: 4, 0x19: 1,
    0x1A: "s", 0x1C: "s", 0x1F: "s", 0x21: 2, 0x22: 2, 0x23: 2, 0x24: 1, 0x25: 1, 0x26: "p", 0x27: 4, 0x28: 1, 0x29: 1, 0x2A: 1,
}
_TOPIC_ALIAS = 0x23
_ALL = Act("MEDIUM", "All topics subscribed to over MQTT", "", "T0802")
_STATUS = Act("LOW", "Broker status subscribed to over MQTT", "")
_COMMAND = Act("MEDIUM", "Commands sent over MQTT", "Command sent", "T1692.001")
_PROGRAM = Act("HIGH", "Program sent over MQTT", "Program sent", "T0867")
_SCRIPT = Act("MEDIUM", "Script sent over MQTT", "Script sent", "T0867")
_SPARKPLUG = re.compile(r"sp[AB]v1\.0/([^/]+)/([ND])CMD/([^/]+)(?:/(.+))?")
_BROKER_VERSION = "$SYS/broker/version"


@dataclass
class MqttClient:
    """A client that connected to a broker, by the name it gave itself."""

    client: str
    broker: str
    client_id: str
    user: str = ""
    version: str = ""
    will: str = ""  # the topic on which the broker says that the client is gone
    attempt_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class MqttTopic:
    """What was published on a topic, and who got it."""

    broker: str
    topic: str
    messages: int = 0
    bytes: int = 0
    retained_count: int = 0
    publishers: Counter[str] = field(default_factory=Counter)
    receivers: Counter[str] = field(default_factory=Counter)
    said: Counter[str] = field(default_factory=Counter)  # the first messages, as text


@dataclass
class MqttSubscription:
    client: str
    broker: str
    topics: str  # the filter
    attempt_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0


@dataclass
class MqttAnalysis(IndustrialAnalysis):
    clients: list[MqttClient] = field(default_factory=list)
    topics: list[MqttTopic] = field(default_factory=list)
    subscriptions: list[MqttSubscription] = field(default_factory=list)


def _varint(data: bytes, at: int) -> tuple[Optional[int], int]:
    """A number of seven bits a byte, the lowest first, and where it ends.
    None when the data ends before it; -1 when it is longer than allowed."""
    value = 0
    for index in range(4):
        if at + index >= len(data):
            return None, len(data)
        value |= (data[at + index] & 0x7F) << 7 * index
        if not data[at + index] & 0x80:
            return value, at + index + 1
    return -1, at + 4


def _size(data: bytes) -> Optional[int]:
    kind, flags = data[0] >> 4, data[0] & 0x0F
    if not kind or (flags & 6 == 6 if kind == PUBLISH else flags != _FLAGS.get(kind, 0)):
        return 0
    length, at = _varint(data, 1)
    if length is None:
        return None
    if length < _LEAST.get(kind, 0) or kind in (PINGREQ, PINGRESP) and length:
        return 0
    if kind == CONNECT:
        name = data[at:at + 8]
        if not name.startswith((b"\0\4MQTT", b"\0\6MQIsdp"[:8])) and not b"\0\4MQTT".startswith(name):
            return 0
    if kind == PUBLISH and len(data) >= at + 2 and 2 + int.from_bytes(data[at:at + 2], "big") > length:
        return 0
    return at + length


class _Body:
    """What stands in a packet, field by field; ValueError where it ends too
    soon."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    @property
    def rest(self) -> bytes:
        return self.data[self.at:]

    def take(self, size: int) -> bytes:
        part = self.data[self.at:self.at + size]
        if len(part) < size:
            raise ValueError("cut short")
        self.at += size
        return part

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def binary(self) -> bytes:
        return self.take(self.number(2))

    def text(self) -> str:
        return text_of(self.binary())

    def varint(self) -> int:
        value, self.at = _varint(self.data, self.at)
        if value is None or value < 0:
            raise ValueError("no such number")
        return value

    def properties(self) -> dict[int, int]:
        """The numbers among the properties of 5.0."""
        end = self.varint() + self.at
        found: dict[int, int] = {}
        while self.at < end:
            name = self.varint()
            form = _PROPERTIES.get(name)
            if form is None:
                raise ValueError("no such property")
            if form in ("s", "p"):
                for _ in range(2 if form == "p" else 1):
                    self.binary()
            else:
                found[name] = self.varint() if form == "v" else self.number(form)
        self.at = end
        return found


@dataclass
class _Logon:
    """What a client says of itself when it connects."""

    level: int
    client_id: str
    user: Optional[str] = None
    password: Optional[str] = None
    will: str = ""


def _logon(body: bytes) -> _Logon:
    data = _Body(body)
    data.binary()  # "MQTT"
    level, flags = data.number(1) & 0x7F, data.number(1)
    data.number(2)  # keep alive
    if level == 5:
        data.properties()
    said = _Logon(level, data.text())
    if flags & 0x04:
        if level == 5:
            data.properties()
        said.will = data.text()
        data.binary()
    if flags & 0x80:
        said.user = data.text()
    if flags & 0x40:
        said.password = data.text()
    return said


def matches(topic_filter: str, topic: str) -> bool:
    """Whether a subscription gets the messages of a topic."""
    wanted, given = topic_filter.split("/"), topic.split("/")
    if wanted[0] == "$share" and len(wanted) > 2:
        wanted = wanted[2:]
    if topic.startswith("$") and wanted[0] in ("#", "+"):
        return False
    for index, level in enumerate(wanted):
        if level == "#":
            return True
        if index >= len(given) or level not in ("+", given[index]):
            return False
    return len(wanted) == len(given)


def _fields(data: bytes) -> Iterator[tuple[int, Any]]:
    """The fields of a protobuf message, by number."""
    at = 0
    while at < len(data):
        key, at = _long_varint(data, at)
        number, form = key >> 3, key & 7
        if form == 0:
            value, at = _long_varint(data, at)
            yield number, value
        elif form in (1, 5):
            size = 8 if form == 1 else 4
            yield number, data[at:at + size]
            at += size
        elif form == 2:
            size, at = _long_varint(data, at)
            yield number, data[at:at + size]
            at += size
        else:
            return


def _long_varint(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while at < len(data) and shift < 70:
        value |= (data[at] & 0x7F) << shift
        at, shift = at + 1, shift + 7
        if not data[at - 1] & 0x80:
            break
    return value, at


def _metrics(payload: bytes) -> list[str]:
    """What a Sparkplug message sets: "Pump/Speed: 72.5". Numbers of the
    fields after Eclipse Tahu's sparkplug_b.proto."""
    found = []
    for number, metric in _fields(payload):
        if number != 2 or not isinstance(metric, bytes):
            continue
        said = dict(_fields(metric))
        name = text_of(said[1]) if isinstance(said.get(1), bytes) else f"metric {said.get(2, '?')}"
        value = ""
        for at, form in ((12, "<f"), (13, "<d")):
            if isinstance(said.get(at), bytes) and len(said[at]) == struct.calcsize(form):
                value = f"{struct.unpack(form, said[at])[0]:g}"
        if 14 in said:
            value = "on" if said[14] else "off"
        elif 15 in said and isinstance(said[15], bytes):
            value = f'"{text_of(said[15][:40])}"'
        elif said.get(10, said.get(11)) is not None and not value:
            value = str(said.get(10, said.get(11)))
        found.append(f"{name}: {value}" if value else name)
    return found


def _shown(payload: bytes) -> str:
    """The beginning of a message that is text."""
    if not payload or not is_text(payload[:200]):
        return "(binary)" if payload else "(empty)"
    text = " ".join(text_of(payload[:200]).split())
    return text[:60] + ("…" if len(text) > 60 else "")


class _Session:
    """A connection: the version it speaks, and the topics that it calls by
    number, by who says so."""

    def __init__(self, level: int = 4) -> None:
        self.level = level
        self.aliases: dict[tuple[bool, int], str] = {}


class _Reader(Exchanges):
    size = staticmethod(_size)
    home = MQTT_PORTS
    tls = True
    protocol = PROTOCOL_NAME
    wrong = frozenset({_BAD_LOGON, _NOT_ALLOWED})
    MOST = env_int("PCAPPER_MAX_MQTT_TOPICS", 20_000, minimum=1)

    def __init__(self) -> None:
        super().__init__()
        self.sessions: dict[Talk, _Session] = {}
        self.clients: dict[tuple[str, str, str], MqttClient] = {}
        self.topics: dict[tuple[str, str], MqttTopic] = {}
        self.subscriptions: dict[tuple[str, str, str], MqttSubscription] = {}
        self.known = Identities()
        self.programs: set[int] = set()  # those sent to a broker, which passes them on
        self.full = False

    def role(self, payload: bytes) -> Optional[bool]:
        kind = payload[0] >> 4 if (_size(payload) or 0) > 0 else 0
        return True if kind in _FROM_CLIENT else False if kind in _FROM_BROKER else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        kind, flags = raw[0] >> 4, raw[0] & 0x0F
        body = _Body(raw[_varint(raw, 1)[1]:])
        session = self.sessions.setdefault(talk, _Session())
        try:
            if kind == CONNECT and asks:
                self._connect(talk, _logon(body.data), origin)
            elif kind == CONNACK:
                code = body.data[1]
                self.answered(talk, "connect", (_REFUSED.get(code) or _REASONS.get(code, f"reason {code}")) if code else "")
            elif kind == PUBLISH:
                self._publish(talk, session, asks, flags, body, origin)
            elif kind in (PUBACK, PUBREC) and not asks:
                code = body.data[2] if len(body.data) > 2 else 0
                self.answered(talk, ("publish", body.number(2)), _reason(code))
            elif kind in (SUBSCRIBE, UNSUBSCRIBE) and asks:
                self._subscribe(talk, session, kind, body, origin)
            elif kind in (SUBACK, UNSUBACK) and not asks:
                number = body.number(2)
                if session.level == 5:
                    body.properties()
                self.answered_each(talk, (kind, number), "", [_reason(code) for code in body.rest])
        except (ValueError, IndexError):
            return ["Damaged message"]
        return [_NAMES[kind] if kind != PUBLISH or asks else "Publish (to a client)"]

    def _connect(self, talk: Talk, said: _Logon, origin: Any) -> None:
        self.sessions[talk] = _Session(said.level)
        row = self.clients.setdefault((talk.client, talk.server, said.client_id), MqttClient(talk.client, talk.server, said.client_id))
        row.user, row.will = said.user or row.user, said.will or row.will
        row.version = _VERSIONS.get(said.level, str(said.level))
        password = Password.of(said.user or "", said.password) if said.password is not None else None
        self.asked(talk, "connect", "Connect", "setup", origin, about=password if password is not None else row)
        if said.user or password is not None:
            self.artifact("logon", (f'user "{said.user}"' if said.user else "no user") + (" with a password" if password is not None else ""),
                          talk.client, talk.server, origin)
        if password is not None:
            password.row = row  # type: ignore[attr-defined]

    def _publish(self, talk: Talk, session: _Session, asks: bool, flags: int, body: _Body, origin: Any) -> None:
        topic, quality = body.text(), flags >> 1 & 3
        number = body.number(2) if quality else 0
        if session.level == 5:
            alias = body.properties().get(_TOPIC_ALIAS)
            if alias is not None:
                topic = session.aliases.setdefault((asks, alias), topic) if not topic else topic
                session.aliases[asks, alias] = topic
        payload = body.rest
        again = bool(flags & 8)
        if not again:
            self._count(talk, topic, asks, bool(flags & 1), payload)
        if topic == _BROKER_VERSION and not asks:
            self.known.learn(talk.server, "version", _shown(payload), talk.client, origin)
        act, detail, name, kind = self._meaning(topic, payload)
        if not asks:  # the broker passes it on, or nobody saw who published it
            if act in (_PROGRAM, _SCRIPT) and hash(payload) not in self.programs:
                self.programs.add(hash(payload))
                self.done(talk.turned(), "", "write", origin, act, detail)
            return
        if act in (_PROGRAM, _SCRIPT):
            self.programs.add(hash(payload))
        if quality:
            if not again or self.waits(talk, ("publish", number)) is None:
                self.asked(talk, ("publish", number), name, kind, origin, act, detail)
        else:
            self.done(talk, name, kind, origin, act, detail)

    def _meaning(self, topic: str, payload: bytes) -> tuple[Optional[Act], str, str, str]:
        """What a message does, where that can be known, and how the request
        is called."""
        command = _SPARKPLUG.fullmatch(topic)
        if command:
            group, _kind, node, device = command.groups()
            where = f"{group}/{node}" + (f"/{device}" if device else "")
            return _COMMAND, f"{where} {some(_metrics(payload))}".strip(), "Sparkplug command", "write"
        kind = detect_file_type_bytes(payload[:4_096]) if len(payload) >= 64 else ""
        act = _PROGRAM if kind in EXECUTABLE_FILE_TYPES else None
        if act is None and len(payload) >= 64 and payload[:1] not in (b"{", b"["):  # not a value in JSON
            kind = kind if kind in SCRIPT_FILE_TYPES else script_type(payload[:4_096])
            act = _SCRIPT if kind else None
        return act, f"{topic}: {kind}, {plural(len(payload), 'byte')}" if act else "", "Publish", "other"

    def _count(self, talk: Talk, topic: str, asks: bool, retained: bool, payload: bytes) -> None:
        row = self.topics.get((talk.server, topic))
        if row is None:
            if len(self.topics) >= self.MOST:
                self.full = True
                return
            row = self.topics[talk.server, topic] = MqttTopic(talk.server, topic)
        if asks:
            row.messages += 1
            row.bytes += len(payload)
            row.publishers[talk.client] += 1
        else:
            row.receivers[talk.client] += 1
        row.retained_count += retained
        if len(row.said) < 20:
            row.said[_shown(payload)] += 1

    def _subscribe(self, talk: Talk, session: _Session, kind: int, body: _Body, origin: Any) -> None:
        number = body.number(2)
        if session.level == 5:
            body.properties()
        wanted = []
        while body.rest:
            wanted.append(body.text())
            if kind == SUBSCRIBE:
                body.number(1)
        answer = kind + 1
        for index, topics in enumerate(wanted if kind == SUBSCRIBE else ()):
            row = self.subscriptions.setdefault((talk.client, talk.server, topics), MqttSubscription(talk.client, talk.server, topics))
            plain = topics.partition("/")[2].partition("/")[2] if topics.startswith("$share/") else topics
            act = _ALL if plain in ("#", "+/#") else _STATUS if plain.startswith("$SYS") else None
            self.asked(talk, ((answer, number), index), "", "read", origin, act, topics, row)
        self.asked(talk, (answer, number), _NAMES[kind], "read" if kind == SUBSCRIBE else "setup", origin)

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        row = getattr(request.about, "row", request.about)
        if isinstance(row, (MqttClient, MqttSubscription)):
            row.attempt_count += 1
            row.refused_count += bool(refusal)
            row.unanswered_count += refusal is None
        if isinstance(row, MqttClient) and request.origin[1] is not None:
            ts = request.origin[1]
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        hosts: dict[tuple[str, str], list[MqttClient]] = {}
        for row in self.clients.values():
            if row.client_id and row.attempt_count > row.refused_count:
                hosts.setdefault((row.broker, row.client_id), []).append(row)
        for (broker, name), rows in hosts.items():
            if len(rows) > 1:
                rows.sort(key=lambda row: row.first_seen or 0.0)
                self.acts.anomalies.append(IndustrialAnomaly(
                    "LOW", "Client ID used by several hosts over MQTT",
                    f'"{name}", by {some([row.client for row in rows])}: the broker cuts off the one before when the next connects',
                    "", broker, rows[1].first_seen or 0.0, top_sources=[(row.client, row.attempt_count) for row in rows]))

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        if self.full:
            analysis.errors.append(f"Topics beyond the first {self.MOST:,} not listed (PCAPPER_MAX_MQTT_TOPICS).")
        for row in analysis.anomalies:
            if row.title == f"{PROTOCOL_NAME} exposure to a public IP" and not any(is_public_ip(client) for client in analysis.client_ips):
                clear = any(flow.port != 8883 and is_public_ip(flow.server) for flow in analysis.flows)
                row.severity, row.title, row.attack = "MEDIUM" if clear else "LOW", "MQTT broker on the internet", ""
                row.description = f"messages leave the network{', unencrypted' if clear else ''}: {row.description}"


def _reason(code: int) -> str:
    return _REASONS.get(code, f"reason {code}") if code >= 0x80 else ""


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """For ``--creds``: the account with which a client connects."""
    if payload[:1] != b"\x10" or not _size(payload):
        return []
    try:
        said = _logon(payload[_varint(payload, 1)[1]:])
    except ValueError:
        return []
    if not (said.user or said.password):
        return []
    return [("MQTT CONNECT Credentials", said.user or None, said.password or None,
             f"CONNECT client id {said.client_id or '-'!r}" + (" username/password" if said.password else " username"))]


@memoize_analysis
def analyze_mqtt(path: Path, show_status: bool = True) -> MqttAnalysis:
    reader = _Reader()
    seen = analyze_port_protocol(port_key="mqtt", path=path, protocol_name=PROTOCOL_NAME, tcp_ports=set(MQTT_PORTS), reader=reader,
                                 show_status=show_status)
    return MqttAnalysis(**{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
                        clients=sorted(reader.clients.values(), key=lambda row: (-row.attempt_count, row.client, row.client_id)),
                        topics=sorted(reader.topics.values(), key=lambda row: (-row.messages - sum(row.receivers.values()), row.topic)),
                        subscriptions=sorted(reader.subscriptions.values(), key=lambda row: (row.topics not in ("#", "$SYS/#"), row.client,
                            row.topics)))
