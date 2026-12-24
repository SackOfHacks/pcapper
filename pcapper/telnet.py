from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .device_detection import device_fingerprints_from_text
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .textscan import SuffixedRun
from .utils import extract_ascii_strings as _extract_ascii_strings
from .utils import (
    counter_inc,
    extract_packet_endpoints,
    memoize_analysis,
    packet_length,
    safe_float,
    setdict_add,
    tcp_segment_length,
)
from .utils import beacon_score as _beaconing_score

try:
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    IPv6 = None  # type: ignore
    Ether = None  # type: ignore
    Raw = None  # type: ignore


TELNET_PORTS = {23, 2323, 9923}
MAX_TELNET_SESSIONS = 50_000
MAX_TELNET_TRANSCRIPT_BYTES = 64 * 1024 * 1024
MAX_TELNET_TRANSCRIPT_PER_SESSION = 64 * 1024
# A Telnet port on the *source* side is the service only when the destination
# is an ephemeral port; a flow from ephemeral 23 to 443 is not Telnet.
_EPHEMERAL_MIN = 1024

# Negative lookbehind on "last " avoids the ubiquitous "Last login: <weekday>"
# MOTD banner being mistaken for a login prompt (captured "Thu", "Mon", ...).
USERNAME_RE = re.compile(
    r"(?<!last )\b(?:login|user(name)?|username)\s*[:=]\s*(\S+)", re.IGNORECASE
)
PASSWORD_RE = re.compile(
    r"\b(?:password|passwd|pass)\s*[:=]\s*(\S+)", re.IGNORECASE
)
# What a server prints after refusing a login; searched only between one
# password and the next prompt.
# The server letting a login in: the "Last login" banner, or a shell prompt
# ($ # % >) ending a line of its own.
LOGIN_ACCEPTED_RE = re.compile(r"(?im)\blast login\b|^[^\r\n]{0,60}[$#%>] ?$")
LOGIN_REJECTED_RE = re.compile(
    r"\b(?:login incorrect|incorrect|invalid|denied|failed|failure|bad password)\b",
    re.IGNORECASE,
)

SUSPICIOUS_PLAINTEXT = [
    (re.compile(r"password\s*[:=]", re.IGNORECASE), "Credential indicator"),
    (re.compile(r"(?<![\w-])user(name)?\s*[:=]\s*\S", re.IGNORECASE), "User indicator"),
    (re.compile(r"enable\s*$", re.IGNORECASE), "Privilege escalation prompt"),
    (re.compile(r"conf t|configure terminal", re.IGNORECASE), "Config mode entry"),
    (re.compile(r"wget\s+|curl\s+|tftp\s+", re.IGNORECASE), "File transfer tooling"),
    (re.compile(r"busybox|dropbear|mirai", re.IGNORECASE), "IoT malware marker"),
]

FILE_NAME_RE = SuffixedRun(
    r"[\w\-.()\[\]/](?:[\w\-.()\[\]/]| (?! ))*",
    r"\.(?:exe|bin|elf|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|rar|7z|tar|gz|tgz|txt|csv|log|ps1|sh|bat|py|js|jar|apk|iso|img)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class TelnetConversation:
    client_ip: str
    server_ip: str
    server_port: int
    client_port: int
    client_mac: Optional[str]
    server_mac: Optional[str]
    packets: int
    bytes: int
    client_packets: int
    server_packets: int
    client_bytes: int
    server_bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    usernames: list[str]
    passwords: int
    password_values: tuple[str, ...] = ()
    # Every login attempt in the session, in order: (user, password, rejected).
    logins: tuple[tuple[Optional[str], Optional[str], bool], ...] = ()
    # Per login, as ``logins``: "ok", "failed" or "" (transcript_attempts).
    login_outcomes: tuple[str, ...] = ()


@dataclass(frozen=True)
class TelnetSummary:
    path: Path
    total_packets: int
    telnet_packets: int
    total_bytes: int
    client_packets: int
    server_packets: int
    client_bytes: int
    server_bytes: int
    total_sessions: int
    unique_clients: int
    unique_servers: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    client_macs: Counter[str]
    server_macs: Counter[str]
    ip_to_macs: dict[str, list[str]]
    server_ports: Counter[int]
    usernames: Counter[str]
    passwords: Counter[str]
    commands: Counter[str]
    plaintext_strings: Counter[str]
    suspicious_plaintext: Counter[str]
    file_artifacts: Counter[str]
    device_fingerprints: Counter[str]
    conversations: list[TelnetConversation]
    detections: list[dict[str, object]]
    anomalies: list[dict[str, object]]
    artifacts: list[str]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "total_packets": self.total_packets,
            "telnet_packets": self.telnet_packets,
            "total_bytes": self.total_bytes,
            "client_packets": self.client_packets,
            "server_packets": self.server_packets,
            "client_bytes": self.client_bytes,
            "server_bytes": self.server_bytes,
            "total_sessions": self.total_sessions,
            "unique_clients": self.unique_clients,
            "unique_servers": self.unique_servers,
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "client_macs": dict(self.client_macs),
            "server_macs": dict(self.server_macs),
            "ip_to_macs": {key: list(value) for key, value in self.ip_to_macs.items()},
            "server_ports": dict(self.server_ports),
            "usernames": dict(self.usernames),
            "passwords": dict(self.passwords),
            "commands": dict(self.commands),
            "plaintext_strings": dict(self.plaintext_strings),
            "suspicious_plaintext": dict(self.suspicious_plaintext),
            "file_artifacts": dict(self.file_artifacts),
            "device_fingerprints": dict(self.device_fingerprints),
            "conversations": [
                {
                    "client_ip": conv.client_ip,
                    "server_ip": conv.server_ip,
                    "server_port": conv.server_port,
                    "client_port": conv.client_port,
                    "client_mac": conv.client_mac,
                    "server_mac": conv.server_mac,
                    "packets": conv.packets,
                    "bytes": conv.bytes,
                    "client_packets": conv.client_packets,
                    "server_packets": conv.server_packets,
                    "client_bytes": conv.client_bytes,
                    "server_bytes": conv.server_bytes,
                    "first_seen": conv.first_seen,
                    "last_seen": conv.last_seen,
                    "usernames": list(conv.usernames),
                    "passwords": conv.passwords,
                }
                for conv in self.conversations
            ],
            "detections": list(self.detections),
            "anomalies": list(self.anomalies),
            "artifacts": list(self.artifacts),
            "errors": list(self.errors),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
        }


@dataclass
class _SessionState:
    client_ip: str
    server_ip: str
    client_port: int
    server_port: int
    client_mac: Optional[str] = None
    server_mac: Optional[str] = None
    packets: int = 0
    bytes: int = 0
    client_packets: int = 0
    server_packets: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    usernames: Counter[str] = None  # type: ignore[assignment]
    passwords: Counter[str] = None  # type: ignore[assignment]
    # Reassembled chronological transcript (both directions, in packet order).
    # Interactive (character-mode) telnet sends one keystroke per packet with the
    # server echoing it back, so a login prompt + typed value never appears whole
    # in any single packet — it must be reassembled, Wireshark-Follow-Stream
    # style, to pair the server's "login:"/"Password:" prompt with the client's
    # typed value.
    transcript_parts: bytearray = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.usernames is None:
            self.usernames = Counter()
        if self.passwords is None:
            self.passwords = Counter()
        if self.transcript_parts is None:
            self.transcript_parts = bytearray()


def _maybe_dedouble(value: str) -> str:
    """Character-mode telnet interleaves each typed key with the server's echo,
    so a reassembled transcript shows every character doubled ("ffaakkee" for
    "fake"). When a token is fully pair-doubled, collapse it; otherwise leave it
    untouched (line-mode telnet is not doubled, and we must not mangle it)."""
    v = value.strip()
    if len(v) >= 4 and len(v) % 2 == 0 and all(v[i] == v[i + 1] for i in range(0, len(v), 2)):
        return v[::2]
    return v


def _extract_transcript_logins(
    transcript: str,
) -> list[tuple[Optional[str], Optional[str], bool]]:
    """Every login attempt in a reassembled telnet transcript, in order, as
    (user, password, rejected): ``transcript_attempts`` without the success."""
    return [(user, password, outcome == "failed") for user, password, outcome in transcript_attempts(transcript)]


def transcript_attempts(transcript: str) -> list[tuple[Optional[str], Optional[str], str]]:
    """Every login attempt in a reassembled telnet transcript, in order, as
    (user, password, outcome): "failed" when the server rejected it, "ok" when
    a "Last login" banner or a shell prompt followed, "" when neither did. The
    server's "login:"/"Password:" prompt and the client's typed value only sit
    next to each other once both directions are merged in order. A session
    often holds a failed attempt before the one that works, so keeping only
    the first match loses the account that got in."""
    events: list[tuple[int, int, str, str]] = []
    for match in USERNAME_RE.finditer(transcript):
        # Strip trailing CR/LF debris and reject prompt-only / empty captures.
        candidate = _maybe_dedouble(match.group(2)).strip().strip("\r\n")
        if candidate and candidate.lower() not in {"login", "user", "username"}:
            events.append((match.start(), match.end(), "user", candidate))
    for match in PASSWORD_RE.finditer(transcript):
        candidate = _maybe_dedouble(match.group(1)).strip().strip("\r\n")
        if candidate and candidate.lower() not in {"password", "passwd", "pass"}:
            events.append((match.start(), match.end(), "pass", candidate))
    events.sort()
    logins: list[tuple[Optional[str], Optional[str], str]] = []
    user: Optional[str] = None
    for index, (_start, end, kind, value) in enumerate(events):
        if kind == "user":
            if user is not None:
                logins.append((user, None, ""))
            user = value
            continue
        following = events[index + 1][0] if index + 1 < len(events) else len(transcript)
        if LOGIN_REJECTED_RE.search(transcript, end, following) is not None:
            outcome = "failed"
        elif LOGIN_ACCEPTED_RE.search(transcript, end, following) is not None:
            outcome = "ok"
        else:
            outcome = ""
        logins.append((user, value, outcome))
        user = None
    if user is not None:
        logins.append((user, None, ""))
    return logins


def _extract_transcript_credentials(transcript: str) -> tuple[Optional[str], Optional[str]]:
    """The first username and the first password in a reassembled transcript."""
    logins = _extract_transcript_logins(transcript)
    user = next((u for u, _p, _r in logins if u), None)
    pwd = next((p for _u, p, _r in logins if p), None)
    return user, pwd


def _strip_telnet_iac(payload: bytes) -> bytes:
    if not payload:
        return payload
    out = bytearray()
    i = 0
    length = len(payload)
    while i < length:
        b = payload[i]
        if b == 255:  # IAC
            if i + 1 >= length:
                break
            cmd = payload[i + 1]
            if cmd in {251, 252, 253, 254}:  # WILL/WONT/DO/DONT
                i += 3
                continue
            if cmd == 250:  # SB
                i += 2
                while i + 1 < length:
                    if payload[i] == 255 and payload[i + 1] == 240:
                        i += 2
                        break
                    i += 1
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out)


def _scan_plaintext(
    payload: bytes,
    plaintext_counter: Counter[str],
    suspicious_counter: Counter[str],
    file_counter: Counter[str],
    artifacts: list[str],
    commands: Counter[str],
    max_unique: int = 2000,
) -> None:
    for item in _extract_ascii_strings(payload):
        if not item:
            continue
        counter_inc(plaintext_counter, item, max_keys=max_unique)
        for pattern, reason in SUSPICIOUS_PLAINTEXT:
            if pattern.search(item):
                counter_inc(
                    suspicious_counter,
                    f"{reason}: {item}",
                    max_keys=max_unique,
                )
        for match in FILE_NAME_RE.findall(item):
            counter_inc(file_counter, match, max_keys=max_unique)
        if item.strip().startswith(("$", "#", ">")) or "whoami" in item.lower():
            counter_inc(commands, item.strip(), max_keys=max_unique)
        if "login:" in item.lower() or "password:" in item.lower():
            if len(artifacts) < max_unique:
                artifacts.append(item)


def _tcp_payload_bytes(pkt: object, tcp: object) -> bytes:
    """TCP application data without scapy's trailing Ethernet ``Padding``.

    Short frames are padded to 60 bytes and scapy hangs the pad under TCP, so
    ``bytes(tcp.payload)`` of a one-keystroke segment is the keystroke plus
    NULs. The IP total length is immune to padding.
    """
    try:
        raw = bytes(getattr(tcp, "payload", b"") or b"")
    except Exception:
        return b""
    if not raw:
        return b""
    ip_layer = pkt.getlayer(IP) if IP is not None else None  # type: ignore[attr-defined]
    if ip_layer is None and IPv6 is not None:
        ip_layer = pkt.getlayer(IPv6)  # type: ignore[attr-defined]
    length = tcp_segment_length(tcp, ip_layer)
    return raw if length is None else raw[:length]


def _lite_not_telnet(record: LitePacket) -> bool:
    """True when the record is certainly not telnet, read from its bytes: no
    TCP layer, or a segment off the telnet ports whose payload does not open
    with a WILL/DO. The payload checked runs on into any Ethernet padding, so
    it starts with the option only if the padding-stripped one might: a
    record kept here is decided by the scapy path."""
    l4 = record.lite_l4()
    if l4 is None:
        return True
    if l4 is UNSUPPORTED:
        return False
    if not l4[0]:
        return True  # UDP only
    sport, dport = l4[1], l4[2]
    if dport in TELNET_PORTS or (sport in TELNET_PORTS and dport >= _EPHEMERAL_MIN):
        return False
    if l4[5] < 0:
        return False  # scapy dissects the payload further: let it decide
    head = record.original[l4[5] : l4[5] + 2]
    return head != b"\xff\xfb" and head != b"\xff\xfd"


def _direction(
    src_ip: str, dst_ip: str, sport: int, dport: int
) -> tuple[str, str, int, int]:
    if dport in TELNET_PORTS:
        return src_ip, dst_ip, sport, dport
    if sport in TELNET_PORTS and dport >= _EPHEMERAL_MIN:
        return dst_ip, src_ip, dport, sport
    if dport < 1024 and sport >= 1024:
        return src_ip, dst_ip, sport, dport
    if sport < 1024 and dport >= 1024:
        return dst_ip, src_ip, dport, sport
    return src_ip, dst_ip, sport, dport


@memoize_analysis
def analyze_telnet(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> TelnetSummary:
    errors: list[str] = []
    if TCP is None or (IP is None and IPv6 is None):
        errors.append(
            "Scapy IP/TCP layers unavailable; install scapy for Telnet analysis."
        )
        return TelnetSummary(
            path=path,
            total_packets=0,
            telnet_packets=0,
            total_bytes=0,
            client_packets=0,
            server_packets=0,
            client_bytes=0,
            server_bytes=0,
            total_sessions=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            client_macs=Counter(),
            server_macs=Counter(),
            ip_to_macs={},
            server_ports=Counter(),
            usernames=Counter(),
            passwords=Counter(),
            commands=Counter(),
            plaintext_strings=Counter(),
            suspicious_plaintext=Counter(),
            file_artifacts=Counter(),
            device_fingerprints=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=errors,
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )


    total_packets = 0
    telnet_packets = 0
    total_bytes = 0
    client_packets = 0
    server_packets = 0
    client_bytes = 0
    server_bytes = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    sessions: dict[tuple[str, int, str, int], _SessionState] = {}
    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    client_macs: Counter[str] = Counter()
    server_macs: Counter[str] = Counter()
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    server_ports: Counter[int] = Counter()
    usernames: Counter[str] = Counter()
    passwords: Counter[str] = Counter()
    commands: Counter[str] = Counter()

    plaintext_strings: Counter[str] = Counter()
    suspicious_plaintext: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    device_fingerprints: Counter[str] = Counter()
    artifacts: list[str] = []

    short_session_counts: Counter[tuple[str, str]] = Counter()
    short_session_by_client: Counter[str] = Counter()
    short_session_targets: dict[str, set[str]] = defaultdict(set)
    pair_first_seen: dict[tuple[str, str], list[float]] = defaultdict(list)
    transcript_bytes = 0
    session_limit_reported = False
    transcript_limit_reported = False

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len

            if type(pkt) is LitePacket:
                if _lite_not_telnet(pkt):
                    continue
                pkt = pkt.materialize()

            if TCP is None or not pkt.haslayer(TCP):  # type: ignore[truthy-bool]
                continue

            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if not src_ip or not dst_ip:
                continue

            tcp = pkt[TCP]  # type: ignore[index]
            sport = int(getattr(tcp, "sport", 0) or 0)
            dport = int(getattr(tcp, "dport", 0) or 0)

            payload = _tcp_payload_bytes(pkt, tcp)

            payload_prefix = payload[:16] if payload else b""
            is_telnet = (
                dport in TELNET_PORTS
                or (sport in TELNET_PORTS and dport >= _EPHEMERAL_MIN)
                or payload_prefix.startswith(b"\xff\xfb")
                or payload_prefix.startswith(b"\xff\xfd")
            )
            if not is_telnet:
                continue

            telnet_packets += 1
            ts = safe_float(getattr(pkt, "time", None))
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts

            eth_src = None
            eth_dst = None
            if Ether is not None and pkt.haslayer(Ether):  # type: ignore[truthy-bool]
                try:
                    eth_layer = pkt[Ether]  # type: ignore[index]
                    eth_src = str(getattr(eth_layer, "src", "")) or None
                    eth_dst = str(getattr(eth_layer, "dst", "")) or None
                except Exception:
                    eth_src = None
                    eth_dst = None

            client_ip, server_ip, client_port, server_port = _direction(
                src_ip, dst_ip, sport, dport
            )

            session_key = (client_ip, client_port, server_ip, server_port)
            session = sessions.get(session_key)
            if session is None:
                if len(sessions) >= MAX_TELNET_SESSIONS:
                    if not session_limit_reported:
                        errors.append(
                            "Telnet session tracking limit reached; additional "
                            "sessions are not decoded."
                        )
                        session_limit_reported = True
                    continue
                session = _SessionState(
                    client_ip=client_ip,
                    server_ip=server_ip,
                    client_port=client_port,
                    server_port=server_port,
                    packets=0,
                    bytes=0,
                    first_seen=ts,
                    last_seen=ts,
                )
                sessions[session_key] = session

            counter_inc(server_ports, server_port)
            counter_inc(client_counts, client_ip)
            counter_inc(server_counts, server_ip)
            if eth_src and src_ip:
                setdict_add(ip_to_macs, src_ip, eth_src.lower(), max_values=32)
            if eth_dst and dst_ip:
                setdict_add(ip_to_macs, dst_ip, eth_dst.lower(), max_values=32)
            if eth_src and src_ip == client_ip:
                counter_inc(client_macs, eth_src.lower())
            if eth_dst and dst_ip == server_ip:
                counter_inc(server_macs, eth_dst.lower())

            if session.client_mac is None and eth_src and src_ip == client_ip:
                session.client_mac = eth_src.lower()
            if session.server_mac is None and eth_dst and dst_ip == server_ip:
                session.server_mac = eth_dst.lower()

            session.packets += 1
            session.bytes += pkt_len
            if src_ip == client_ip:
                session.client_packets += 1
                session.client_bytes += pkt_len
                client_packets += 1
                client_bytes += pkt_len
            else:
                session.server_packets += 1
                session.server_bytes += pkt_len
                server_packets += 1
                server_bytes += pkt_len

            if ts is not None:
                if session.first_seen is None or ts < session.first_seen:
                    session.first_seen = ts
                if session.last_seen is None or ts > session.last_seen:
                    session.last_seen = ts

            clean_payload = _strip_telnet_iac(payload)
            text = ""
            if clean_payload:
                try:
                    text = clean_payload.decode("latin-1", errors="ignore")
                except Exception:
                    text = ""

            if text:
                # Accumulate the reassembled chronological transcript for a
                # post-loop credential pass (catches character-mode telnet that
                # the per-packet regex below cannot see).
                transcript_room = min(
                    MAX_TELNET_TRANSCRIPT_PER_SESSION - len(session.transcript_parts),
                    MAX_TELNET_TRANSCRIPT_BYTES - transcript_bytes,
                )
                if transcript_room > 0:
                    transcript = clean_payload[:transcript_room]
                    session.transcript_parts.extend(transcript)
                    transcript_bytes += len(transcript)
                if len(clean_payload) > transcript_room and not transcript_limit_reported:
                    errors.append(
                        "Telnet transcript retention limit reached; extracted "
                        "credentials may be incomplete."
                    )
                    transcript_limit_reported = True
                user_match = USERNAME_RE.search(text)
                if user_match:
                    value = user_match.group(2)
                    counter_inc(session.usernames, value, max_keys=2000)
                    counter_inc(usernames, value)
                pass_match = PASSWORD_RE.search(text)
                if pass_match:
                    value = pass_match.group(1)
                    counter_inc(session.passwords, value, max_keys=2000)
                    counter_inc(passwords, value)
                _scan_plaintext(
                    clean_payload,
                    plaintext_strings,
                    suspicious_plaintext,
                    file_artifacts,
                    artifacts,
                    commands,
                )

    except Exception as exc:
        errors.append(str(exc))

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    for text, count in plaintext_strings.most_common(50):
        for detail in device_fingerprints_from_text(text, source="Telnet plaintext"):
            device_fingerprints[detail] += count

    conversations: list[TelnetConversation] = []
    for session in sessions.values():
        # Reassembled-transcript credential pass: recovers interactive
        # (character-mode) logins the per-packet regex above cannot see.
        logins: list[tuple[Optional[str], Optional[str], bool]] = []
        outcomes: tuple[str, ...] = ()
        if session.transcript_parts:
            transcript = session.transcript_parts.decode("latin-1")
            attempts = transcript_attempts(transcript)
            logins = [(u, pw, outcome == "failed") for u, pw, outcome in attempts]
            outcomes = tuple(outcome for _u, _pw, outcome in attempts)
            for t_user, t_pass, _rejected in logins:
                if t_user and t_user not in session.usernames:
                    counter_inc(session.usernames, t_user, max_keys=2000)
                    counter_inc(usernames, t_user)
                if t_pass and t_pass not in session.passwords:
                    counter_inc(session.passwords, t_pass, max_keys=2000)
                    counter_inc(passwords, t_pass)
        conversations.append(
            TelnetConversation(
                client_ip=session.client_ip,
                server_ip=session.server_ip,
                server_port=session.server_port,
                client_port=session.client_port,
                client_mac=session.client_mac,
                server_mac=session.server_mac,
                packets=session.packets,
                bytes=session.bytes,
                client_packets=session.client_packets,
                server_packets=session.server_packets,
                client_bytes=session.client_bytes,
                server_bytes=session.server_bytes,
                first_seen=session.first_seen,
                last_seen=session.last_seen,
                usernames=list(session.usernames.keys()),
                passwords=sum(session.passwords.values()),
                password_values=tuple(session.passwords.keys()),
                logins=tuple(logins),
                login_outcomes=outcomes,
            )
        )
        if session.packets <= 6 and session.bytes < 2000:
            short_session_counts[(session.client_ip, session.server_ip)] += 1
            short_session_by_client[session.client_ip] += 1
            short_session_targets[session.client_ip].add(session.server_ip)
        if session.first_seen is not None:
            pair_first_seen[(session.client_ip, session.server_ip)].append(
                session.first_seen
            )

    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []

    non_standard_ports = [port for port in server_ports if port not in TELNET_PORTS]
    if non_standard_ports:
        detections.append(
            {
                "severity": "info",
                "summary": "Telnet observed on non-standard ports",
                "details": ", ".join(str(port) for port in sorted(non_standard_ports)),
            }
        )

    if usernames or passwords:
        detections.append(
            {
                "severity": "warning",
                "summary": "Cleartext Telnet credentials observed",
                "details": "Usernames and/or passwords were extracted from Telnet sessions.",
            }
        )

    if suspicious_plaintext:
        detections.append(
            {
                "severity": "warning",
                "summary": "Suspicious plaintext strings observed in Telnet payloads",
                "details": "Potential credentials, tooling, or sensitive strings in cleartext.",
            }
        )

    for (client_ip, server_ip), count in short_session_counts.items():
        if count >= 20:
            anomalies.append(
                {
                    "title": "Potential brute force or probing",
                    "details": f"{client_ip} -> {server_ip} short sessions: {count}",
                }
            )

    for client_ip, count in short_session_by_client.items():
        targets = short_session_targets.get(client_ip, set())
        if count >= 30 and len(targets) >= 10:
            anomalies.append(
                {
                    "title": "Potential Telnet scanning",
                    "details": f"{client_ip} short sessions: {count} across {len(targets)} servers",
                }
            )

    for (client_ip, server_ip), times in pair_first_seen.items():
        score = _beaconing_score(times)
        if score:
            detections.append(
                {
                    "severity": "info",
                    "summary": "Potential Telnet beaconing",
                    "details": f"{client_ip} -> {server_ip} avg interval {score['avg']:.1f}s, stddev {score['stddev']:.1f}s",
                }
            )

    for session in sessions.values():
        if (
            session.client_bytes >= 50 * 1024 * 1024
            and session.client_bytes > session.server_bytes * 3
        ):
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Potential Telnet data upload/exfiltration",
                    "details": (
                        f"{session.client_ip} -> {session.server_ip} "
                        f"client->server {session.client_bytes / (1024 * 1024):.1f} MB"
                    ),
                }
            )
        if session.last_seen is not None and session.first_seen is not None:
            duration = session.last_seen - session.first_seen
            if duration >= 4 * 3600:
                anomalies.append(
                    {
                        "title": "Long-lived Telnet session",
                        "details": f"{session.client_ip} -> {session.server_ip} duration {duration:.0f}s",
                    }
                )

    total_sessions = len(conversations)

    return TelnetSummary(
        path=path,
        total_packets=total_packets,
        telnet_packets=telnet_packets,
        total_bytes=total_bytes,
        client_packets=client_packets,
        server_packets=server_packets,
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        total_sessions=total_sessions,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        client_macs=client_macs,
        server_macs=server_macs,
        ip_to_macs={key: sorted(value) for key, value in ip_to_macs.items()},
        server_ports=server_ports,
        usernames=usernames,
        passwords=passwords,
        commands=commands,
        plaintext_strings=plaintext_strings,
        suspicious_plaintext=suspicious_plaintext,
        file_artifacts=file_artifacts,
        device_fingerprints=device_fingerprints,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )


def merge_telnet_summaries(
    summaries: list[TelnetSummary] | tuple[TelnetSummary, ...] | set[TelnetSummary],
) -> TelnetSummary:
    summary_list = list(summaries)
    if not summary_list:
        return TelnetSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            telnet_packets=0,
            total_bytes=0,
            client_packets=0,
            server_packets=0,
            client_bytes=0,
            server_bytes=0,
            total_sessions=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            client_macs=Counter(),
            server_macs=Counter(),
            ip_to_macs={},
            server_ports=Counter(),
            usernames=Counter(),
            passwords=Counter(),
            commands=Counter(),
            plaintext_strings=Counter(),
            suspicious_plaintext=Counter(),
            file_artifacts=Counter(),
            device_fingerprints=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    telnet_packets = 0
    total_bytes = 0
    client_packets = 0
    server_packets = 0
    client_bytes = 0
    server_bytes = 0
    total_sessions = 0

    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    client_macs: Counter[str] = Counter()
    server_macs: Counter[str] = Counter()
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    server_ports: Counter[int] = Counter()
    usernames: Counter[str] = Counter()
    passwords: Counter[str] = Counter()
    commands: Counter[str] = Counter()
    plaintext_strings: Counter[str] = Counter()
    suspicious_plaintext: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    device_fingerprints: Counter[str] = Counter()
    conversations: list[TelnetConversation] = []
    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []
    artifacts: list[str] = []
    errors: list[str] = []

    for summary in summary_list:
        total_packets += summary.total_packets
        telnet_packets += summary.telnet_packets
        total_bytes += summary.total_bytes
        client_packets += summary.client_packets
        server_packets += summary.server_packets
        client_bytes += summary.client_bytes
        server_bytes += summary.server_bytes
        total_sessions += summary.total_sessions

        if summary.first_seen is not None:
            first_seen = (
                summary.first_seen
                if first_seen is None
                else min(first_seen, summary.first_seen)
            )
        if summary.last_seen is not None:
            last_seen = (
                summary.last_seen
                if last_seen is None
                else max(last_seen, summary.last_seen)
            )

        client_counts.update(summary.client_counts)
        server_counts.update(summary.server_counts)
        client_macs.update(summary.client_macs)
        server_macs.update(summary.server_macs)
        for ip_value, macs in summary.ip_to_macs.items():
            ip_to_macs[ip_value].update(macs)
        server_ports.update(summary.server_ports)
        usernames.update(summary.usernames)
        passwords.update(summary.passwords)
        commands.update(summary.commands)
        plaintext_strings.update(summary.plaintext_strings)
        suspicious_plaintext.update(summary.suspicious_plaintext)
        file_artifacts.update(summary.file_artifacts)
        device_fingerprints.update(summary.device_fingerprints)
        conversations.extend(summary.conversations)
        detections.extend(summary.detections)
        anomalies.extend(summary.anomalies)
        artifacts.extend(summary.artifacts)
        errors.extend(summary.errors)

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    return TelnetSummary(
        path=Path("ALL_PCAPS"),
        total_packets=total_packets,
        telnet_packets=telnet_packets,
        total_bytes=total_bytes,
        client_packets=client_packets,
        server_packets=server_packets,
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        total_sessions=total_sessions,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        client_macs=client_macs,
        server_macs=server_macs,
        ip_to_macs={key: sorted(value) for key, value in ip_to_macs.items()},
        server_ports=server_ports,
        usernames=usernames,
        passwords=passwords,
        commands=commands,
        plaintext_strings=plaintext_strings,
        suspicious_plaintext=suspicious_plaintext,
        file_artifacts=file_artifacts,
        device_fingerprints=device_fingerprints,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )
