from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .textscan import SuffixedRun
from .utils import extract_packet_endpoints, memoize_analysis, safe_float, packet_length, tcp_segment_length, extract_ascii_strings as _extract_ascii_strings
from .utils import is_public_ip as _is_public_ip
from .utils import beacon_score as _beaconing_score
from .utils import env_int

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


WINRM_PORTS = {5985, 5986}
MAX_WINRM_SESSIONS = env_int("PCAPPER_MAX_WINRM_SESSIONS", 50000, minimum=1)
MAX_WINRM_UNIQUE_VALUES = env_int("PCAPPER_MAX_WINRM_UNIQUE_VALUES", 2000, minimum=1)
MAX_WINRM_ARTIFACTS = env_int("PCAPPER_MAX_WINRM_ARTIFACTS", 2000, minimum=1)
MAX_WINRM_MACS_PER_IP = env_int("PCAPPER_MAX_WINRM_MACS_PER_IP", 32, minimum=1)
HTTP_PORTS = {80, 5985, 8080, 8000}
HTTPS_PORTS = {443, 5986, 8443}
# A WinRM port on the *source* side is the service only when the destination
# is an ephemeral port; a flow from ephemeral 5985 to 443 is not WinRM.
_EPHEMERAL_MIN = 1024

WSMAN_RE = re.compile(r"(WSMAN|WinRM|wsman)", re.IGNORECASE)
SOAP_ACTION_RE = re.compile(r"SOAPAction:\s*([^\r\n]+)", re.IGNORECASE)
# WSMan carries the operation in the WS-Addressing <a:Action> element inside the
# SOAP body, NOT the HTTP SOAPAction header. Extract the trailing operation
# segment (shell/Command = remote command execution, shell/Create = remote
# shell, transfer/Create = resource create, etc.). Only visible when the SOAP is
# cleartext (HTTP + AllowUnencrypted / Basic auth); default PSRemoting encrypts
# the body and these are not recoverable.
WSMAN_ACTION_RE = re.compile(
    r"http://schemas\.[^\s<>\"']{0,256}?/"
    r"(shell/(?:Create|Command|Send|Receive|Signal|Delete)"
    r"|transfer/(?:Create|Delete|Get|Put)"
    r"|wsman/1/wsman/(?:Enumerate|Pull)"
    r"|windows/shell/cmd)",
    re.IGNORECASE,
)
HOST_RE = re.compile(r"Host:\s*([^\r\n]+)", re.IGNORECASE)
USER_AGENT_RE = re.compile(r"User-Agent:\s*([^\r\n]+)", re.IGNORECASE)
AUTH_RE = re.compile(r"Authorization:\s*([^\r\n]+)", re.IGNORECASE)

SUSPICIOUS_PLAINTEXT = [
    (re.compile(r"powershell", re.IGNORECASE), "PowerShell usage"),
    (re.compile(r"wmi|wmic|winrs", re.IGNORECASE), "Remote exec tooling"),
    (re.compile(r"whoami|hostname|ipconfig", re.IGNORECASE), "Recon command"),
    (
        re.compile(r"invoke-|downloadstring|base64", re.IGNORECASE),
        "Suspicious script patterns",
    ),
]

FILE_NAME_RE = SuffixedRun(
    r"[\w\-.()\[\]/](?:[\w\-.()\[\]/]| (?! ))*",
    r"\.(?:exe|bin|elf|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|rar|7z|tar|gz|tgz|txt|csv|log|ps1|sh|bat|py|js|jar|apk|iso|img)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class WinrmConversation:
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
    http_detected: bool
    https_detected: bool
    hosts: list[str]


@dataclass(frozen=True)
class WinrmSummary:
    path: Path
    total_packets: int
    winrm_packets: int
    total_bytes: int
    client_packets: int
    server_packets: int
    client_bytes: int
    server_bytes: int
    total_sessions: int
    http_sessions: int
    https_sessions: int
    unique_clients: int
    unique_servers: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    client_macs: Counter[str]
    server_macs: Counter[str]
    ip_to_macs: dict[str, list[str]]
    server_ports: Counter[int]
    http_hosts: Counter[str]
    user_agents: Counter[str]
    auth_schemes: Counter[str]
    soap_actions: Counter[str]
    plaintext_strings: Counter[str]
    suspicious_plaintext: Counter[str]
    file_artifacts: Counter[str]
    conversations: list[WinrmConversation]
    detections: list[dict[str, object]]
    anomalies: list[dict[str, object]]
    artifacts: list[str]
    errors: list[str]
    deterministic_checks: dict[str, list[str]]
    threat_hypotheses: list[dict[str, object]]
    benign_context: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "total_packets": self.total_packets,
            "winrm_packets": self.winrm_packets,
            "total_bytes": self.total_bytes,
            "client_packets": self.client_packets,
            "server_packets": self.server_packets,
            "client_bytes": self.client_bytes,
            "server_bytes": self.server_bytes,
            "total_sessions": self.total_sessions,
            "http_sessions": self.http_sessions,
            "https_sessions": self.https_sessions,
            "unique_clients": self.unique_clients,
            "unique_servers": self.unique_servers,
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "client_macs": dict(self.client_macs),
            "server_macs": dict(self.server_macs),
            "ip_to_macs": {key: list(value) for key, value in self.ip_to_macs.items()},
            "server_ports": dict(self.server_ports),
            "http_hosts": dict(self.http_hosts),
            "user_agents": dict(self.user_agents),
            "auth_schemes": dict(self.auth_schemes),
            "soap_actions": dict(self.soap_actions),
            "plaintext_strings": dict(self.plaintext_strings),
            "suspicious_plaintext": dict(self.suspicious_plaintext),
            "file_artifacts": dict(self.file_artifacts),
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
                    "http_detected": conv.http_detected,
                    "https_detected": conv.https_detected,
                    "hosts": list(conv.hosts),
                }
                for conv in self.conversations
            ],
            "detections": list(self.detections),
            "anomalies": list(self.anomalies),
            "artifacts": list(self.artifacts),
            "errors": list(self.errors),
            "deterministic_checks": {
                key: list(value) for key, value in self.deterministic_checks.items()
            },
            "threat_hypotheses": list(self.threat_hypotheses),
            "benign_context": list(self.benign_context),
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
    http_detected: bool = False
    https_detected: bool = False
    hosts: Counter[str] = field(default_factory=Counter)


# A sealed WinRM message: multipart/encrypted;protocol="application/
# HTTP-SPNEGO-session-encrypted" (or -Kerberos-, -CredSSP-).
_SEALED_RE = re.compile(rb"application/HTTP-(SPNEGO|Kerberos|CredSSP)-session-encrypted", re.IGNORECASE)


def _scan_plaintext(
    payload: bytes,
    plaintext_counter: Counter[str],
    suspicious_counter: Counter[str],
    file_counter: Counter[str],
    artifacts: list[str],
    soap_actions: Counter[str],
    user_agents: Counter[str],
    auth_schemes: Counter[str],
    hosts: Counter[str],
    max_unique: int = MAX_WINRM_UNIQUE_VALUES,
) -> None:
    def _increment_limited(counter: Counter[str], key: str) -> None:
        if key in counter or len(counter) < max_unique:
            counter[key] += 1

    for item in _extract_ascii_strings(payload):
        if not item:
            continue
        if len(plaintext_counter) < max_unique or item in plaintext_counter:
            plaintext_counter[item] += 1
        for pattern, reason in SUSPICIOUS_PLAINTEXT:
            if pattern.search(item):
                _increment_limited(suspicious_counter, f"{reason}: {item}")
        for match in FILE_NAME_RE.findall(item):
            _increment_limited(file_counter, match)
        soap_match = SOAP_ACTION_RE.search(item)
        if soap_match:
            _increment_limited(soap_actions, soap_match.group(1).strip())
        # WS-Addressing <a:Action> operation from the SOAP body.
        for action_match in WSMAN_ACTION_RE.finditer(item):
            _increment_limited(soap_actions, action_match.group(1))
        host_match = HOST_RE.search(item)
        if host_match:
            _increment_limited(hosts, host_match.group(1).strip())
        ua_match = USER_AGENT_RE.search(item)
        if ua_match:
            _increment_limited(user_agents, ua_match.group(1).strip())
        auth_match = AUTH_RE.search(item)
        if auth_match:
            auth_value = auth_match.group(1).strip()
            scheme = auth_value.split()[0] if auth_value else auth_value
            if scheme:
                _increment_limited(auth_schemes, scheme)
        if WSMAN_RE.search(item) and len(artifacts) < MAX_WINRM_ARTIFACTS:
            artifacts.append(item)


def _lite_not_winrm(record: LitePacket) -> bool:
    """True when the scapy path certainly drops the record, read from its
    bytes: no TCP layer, or a segment off the WinRM ports whose first 64
    payload bytes name no WSMAN/WinRM. The scapy path searches a prefix of
    those bytes (``bytes(Raw)`` cut to the IP/TCP length, else
    ``bytes(tcp.payload)``: both start at the payload), and the pattern found
    in a prefix is found in the whole."""
    l4 = record.lite_l4()
    if l4 is None:
        return True
    if l4 is UNSUPPORTED:
        return False
    if not l4[0]:
        return True  # UDP only
    sport, dport = l4[1], l4[2]
    if dport in WINRM_PORTS or (sport in WINRM_PORTS and dport >= _EPHEMERAL_MIN):
        return False
    if l4[5] < 0:
        return False  # scapy dissects the payload further: let it decide
    head = record.original[l4[5] : l4[5] + 64]
    return not WSMAN_RE.search(head.decode("latin-1", errors="ignore"))


def _direction(
    src_ip: str, dst_ip: str, sport: int, dport: int
) -> tuple[str, str, int, int]:
    if dport in WINRM_PORTS:
        return src_ip, dst_ip, sport, dport
    if sport in WINRM_PORTS and dport >= _EPHEMERAL_MIN:
        return dst_ip, src_ip, dport, sport
    if dport < 1024 and sport >= 1024:
        return src_ip, dst_ip, sport, dport
    if sport < 1024 and dport >= 1024:
        return dst_ip, src_ip, dport, sport
    return src_ip, dst_ip, sport, dport


@memoize_analysis
def analyze_winrm(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> WinrmSummary:
    errors: list[str] = []
    if TCP is None or (IP is None and IPv6 is None):
        errors.append(
            "Scapy IP/TCP layers unavailable; install scapy for WinRM analysis."
        )
        return WinrmSummary(
            path=path,
            total_packets=0,
            winrm_packets=0,
            total_bytes=0,
            client_packets=0,
            server_packets=0,
            client_bytes=0,
            server_bytes=0,
            total_sessions=0,
            http_sessions=0,
            https_sessions=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            client_macs=Counter(),
            server_macs=Counter(),
            ip_to_macs={},
            server_ports=Counter(),
            http_hosts=Counter(),
            user_agents=Counter(),
            auth_schemes=Counter(),
            soap_actions=Counter(),
            plaintext_strings=Counter(),
            suspicious_plaintext=Counter(),
            file_artifacts=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=errors,
            deterministic_checks={},
            threat_hypotheses=[],
            benign_context=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )


    total_packets = 0
    winrm_packets = 0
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
    http_hosts: Counter[str] = Counter()
    user_agents: Counter[str] = Counter()
    auth_schemes: Counter[str] = Counter()
    soap_actions: Counter[str] = Counter()

    plaintext_strings: Counter[str] = Counter()
    suspicious_plaintext: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    artifacts: list[str] = []

    short_session_counts: Counter[tuple[str, str]] = Counter()
    # (client, server) -> sealed messages, and the sealing each used.
    sealed_messages: Counter[tuple[str, str]] = Counter()
    sealing: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    sealed_first: dict[tuple[str, str], float] = {}
    short_session_by_client: Counter[str] = Counter()
    short_session_targets: dict[str, set[str]] = defaultdict(set)
    pair_first_seen: dict[tuple[str, str], list[float]] = defaultdict(list)
    session_cap_reached = False

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len

            if type(pkt) is LitePacket:
                if _lite_not_winrm(pkt):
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

            payload = b""
            if Raw is not None and pkt.haslayer(Raw):  # type: ignore[truthy-bool]
                try:
                    payload = bytes(pkt[Raw])  # type: ignore[index]
                except Exception:
                    payload = b""
            ip_layer = pkt.getlayer(IP) if IP is not None else None
            if ip_layer is None and IPv6 is not None:
                ip_layer = pkt.getlayer(IPv6)
            actual_payload_length = tcp_segment_length(tcp, ip_layer)
            if actual_payload_length is not None:
                payload = payload[:actual_payload_length]
            else:
                try:
                    payload = bytes(tcp.payload)
                except Exception:
                    payload = b""

            payload_prefix = payload[:64] if payload else b""
            text_hint = (
                payload_prefix.decode("latin-1", errors="ignore")
                if payload_prefix
                else ""
            )
            is_winrm = (
                dport in WINRM_PORTS
                or (sport in WINRM_PORTS and dport >= _EPHEMERAL_MIN)
                or (text_hint and WSMAN_RE.search(text_hint))
            )
            if not is_winrm:
                continue

            winrm_packets += 1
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
                if len(sessions) >= MAX_WINRM_SESSIONS:
                    if not session_cap_reached:
                        errors.append(
                            f"WinRM session tracking capped at {MAX_WINRM_SESSIONS}; "
                            "additional session details were omitted."
                        )
                        session_cap_reached = True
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

            server_ports[server_port] += 1
            client_counts[client_ip] += 1
            server_counts[server_ip] += 1
            if eth_src and src_ip:
                if (
                    len(ip_to_macs[src_ip]) < MAX_WINRM_MACS_PER_IP
                    or eth_src.lower() in ip_to_macs[src_ip]
                ):
                    ip_to_macs[src_ip].add(eth_src.lower())
            if eth_dst and dst_ip:
                if (
                    len(ip_to_macs[dst_ip]) < MAX_WINRM_MACS_PER_IP
                    or eth_dst.lower() in ip_to_macs[dst_ip]
                ):
                    ip_to_macs[dst_ip].add(eth_dst.lower())
            if eth_src and src_ip == client_ip:
                client_macs[eth_src.lower()] += 1
            if eth_dst and dst_ip == server_ip:
                server_macs[eth_dst.lower()] += 1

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

            if server_port in HTTP_PORTS or dport in HTTP_PORTS or sport in HTTP_PORTS:
                session.http_detected = True
            if (
                server_port in HTTPS_PORTS
                or dport in HTTPS_PORTS
                or sport in HTTPS_PORTS
            ):
                session.https_detected = True

            sealed = _SEALED_RE.search(payload[:2048]) if payload else None
            if sealed:
                # Which end asked: the request side is the one talking to the
                # service port.
                pair = (str(session.client_ip), str(session.server_ip))
                sealed_messages[pair] += 1
                sealing[pair][sealed.group(1).decode("ascii", "ignore")] += 1
                if ts is not None and pair not in sealed_first:
                    sealed_first[pair] = float(ts)
            if payload:
                _scan_plaintext(
                    payload,
                    plaintext_strings,
                    suspicious_plaintext,
                    file_artifacts,
                    artifacts,
                    soap_actions,
                    user_agents,
                    auth_schemes,
                    http_hosts,
                )
                for host in _extract_ascii_strings(payload):
                    host_match = HOST_RE.search(host)
                    if host_match:
                        host = host_match.group(1).strip()
                        if (
                            host in session.hosts
                            or len(session.hosts) < MAX_WINRM_UNIQUE_VALUES
                        ):
                            session.hosts[host] += 1

    except Exception as exc:
        errors.append(str(exc))

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    conversations: list[WinrmConversation] = []
    http_sessions = 0
    https_sessions = 0
    for session in sessions.values():
        conversations.append(
            WinrmConversation(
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
                http_detected=session.http_detected,
                https_detected=session.https_detected,
                hosts=list(session.hosts.keys()),
            )
        )
        if session.http_detected:
            http_sessions += 1
        if session.https_detected:
            https_sessions += 1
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

    non_standard_ports = [port for port in server_ports if port not in WINRM_PORTS]
    if non_standard_ports:
        detections.append(
            {
                "severity": "info",
                "summary": "WinRM observed on non-standard ports",
                "details": ", ".join(str(port) for port in sorted(non_standard_ports)),
            }
        )

    if auth_schemes:
        weak_schemes = {
            scheme for scheme in auth_schemes if scheme.lower() in {"basic"}
        }
        if weak_schemes:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Weak WinRM authentication schemes observed",
                    "details": ", ".join(sorted(weak_schemes)),
                }
            )

    if suspicious_plaintext:
        detections.append(
            {
                "severity": "warning",
                "summary": "Suspicious plaintext strings observed in WinRM payloads",
                "details": "Potential credentials, tooling, or sensitive strings in cleartext.",
            }
        )

    # WSMan shell Create/Command actions = remote command execution over WinRM
    # (interactive PSRemoting / WinRS lateral movement). T1021.006 / T1059.001.
    exec_actions = sorted(
        {
            a
            for a in soap_actions
            if "shell/command" in a.lower() or "shell/create" in a.lower()
        }
    )
    if exec_actions:
        detections.append(
            {
                "severity": "high",
                "summary": "WinRM remote command/shell execution (WSMan) [T1021.006]",
                "details": "WSMan shell operations observed (cleartext WinRM): "
                + ", ".join(exec_actions),
            }
        )
    for (client_ip, server_ip), count in sealed_messages.most_common(5):
        kinds = ", ".join(sorted(sealing[(client_ip, server_ip)]))
        detections.append(
            {
                "severity": "warning",
                "summary": "Sealed WinRM session (PowerShell remoting)",
                "details": (
                    f"{count} WinRM message(s) {client_ip} -> {server_ip} sealed with {kinds}: "
                    "PowerShell remoting (Enter-PSSession, Invoke-Command) or WinRS ran here, "
                    "and the commands are encrypted -- the account is in the NTLM/Kerberos "
                    "handshake (--ntlm, --kerberos). Confirm it is sanctioned administration."
                ),
                "attack": "T1021.006 Windows Remote Management",
                "src": client_ip,
                "dst": server_ip,
                "ts": sealed_first.get((client_ip, server_ip)),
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
                    "title": "Potential WinRM scanning",
                    "details": f"{client_ip} short sessions: {count} across {len(targets)} servers",
                }
            )

    for (client_ip, server_ip), times in pair_first_seen.items():
        score = _beaconing_score(times)
        if score:
            detections.append(
                {
                    "severity": "info",
                    "summary": "Potential WinRM beaconing",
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
                    "summary": "Potential WinRM data upload/exfiltration",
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
                        "title": "Long-lived WinRM session",
                        "details": f"{session.client_ip} -> {session.server_ip} duration {duration:.0f}s",
                    }
                )

    deterministic_checks: dict[str, list[str]] = {
        "winrm_plaintext_exposure": [],
        "winrm_weak_auth_scheme": [],
        "winrm_nonstandard_port_usage": [],
        "winrm_command_exec_telemetry": [],
        "winrm_scanning_or_bruteforce": [],
        "winrm_periodic_beaconing": [],
        "winrm_data_staging_asymmetry": [],
        "winrm_public_endpoint_exposure": [],
    }
    threat_hypotheses: list[dict[str, object]] = []
    benign_context: list[str] = []

    if http_sessions > 0:
        deterministic_checks["winrm_plaintext_exposure"].append(
            f"WinRM over HTTP sessions={http_sessions} on ports {', '.join(str(p) for p in sorted(HTTP_PORTS))}"
        )
    for scheme, count in auth_schemes.most_common(6):
        if str(scheme).lower() in {"basic"}:
            deterministic_checks["winrm_weak_auth_scheme"].append(
                f"Weak authentication scheme observed {scheme} count={int(count)}"
            )
    for port, count in server_ports.items():
        if int(port) not in WINRM_PORTS:
            deterministic_checks["winrm_nonstandard_port_usage"].append(
                f"WinRM on non-standard port={int(port)} count={int(count)}"
            )
    for signal, count in suspicious_plaintext.most_common(20):
        deterministic_checks["winrm_command_exec_telemetry"].append(
            f"{signal[:120]} hits={int(count)}"
        )
    for action in exec_actions:
        deterministic_checks["winrm_command_exec_telemetry"].append(
            f"WSMan {action} (remote command/shell execution)"
        )

    for (client_ip, server_ip), count in short_session_counts.items():
        if count >= 20:
            deterministic_checks["winrm_scanning_or_bruteforce"].append(
                f"{client_ip}->{server_ip} short-session burst count={int(count)}"
            )
    for client_ip, count in short_session_by_client.items():
        targets = short_session_targets.get(client_ip, set())
        if count >= 30 and len(targets) >= 10:
            deterministic_checks["winrm_scanning_or_bruteforce"].append(
                f"{client_ip} short-session fan-out count={int(count)} targets={len(targets)}"
            )
    for (client_ip, server_ip), times in pair_first_seen.items():
        score = _beaconing_score(times)
        if score:
            deterministic_checks["winrm_periodic_beaconing"].append(
                f"{client_ip}->{server_ip} periodic interval avg={score['avg']:.1f}s stddev={score['stddev']:.1f}s"
            )
    for session in sessions.values():
        if (
            session.client_bytes >= 50 * 1024 * 1024
            and session.client_bytes > session.server_bytes * 3
        ):
            deterministic_checks["winrm_data_staging_asymmetry"].append(
                f"{session.client_ip}->{session.server_ip} c2s_bytes={int(session.client_bytes)} s2c_bytes={int(session.server_bytes)}"
            )

    for ip_value, count in server_counts.items():
        if _is_public_ip(ip_value):
            deterministic_checks["winrm_public_endpoint_exposure"].append(
                f"WinRM server endpoint on public IP {ip_value} count={int(count)}"
            )
    for ip_value, count in client_counts.items():
        if _is_public_ip(ip_value):
            deterministic_checks["winrm_public_endpoint_exposure"].append(
                f"WinRM client endpoint on public IP {ip_value} count={int(count)}"
            )

    if (
        deterministic_checks["winrm_plaintext_exposure"]
        and deterministic_checks["winrm_weak_auth_scheme"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Credential exposure risk from HTTP WinRM with weak auth scheme",
                "confidence": "high",
                "evidence": len(deterministic_checks["winrm_plaintext_exposure"])
                + len(deterministic_checks["winrm_weak_auth_scheme"]),
            }
        )
    if (
        deterministic_checks["winrm_command_exec_telemetry"]
        and deterministic_checks["winrm_scanning_or_bruteforce"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "WinRM remote execution activity with brute-force or scan-like access pattern",
                "confidence": "high",
                "evidence": len(deterministic_checks["winrm_command_exec_telemetry"])
                + len(deterministic_checks["winrm_scanning_or_bruteforce"]),
            }
        )
    if deterministic_checks["winrm_data_staging_asymmetry"]:
        threat_hypotheses.append(
            {
                "hypothesis": "Potential WinRM-based payload staging or exfiltration over management channel",
                "confidence": "medium",
                "evidence": len(deterministic_checks["winrm_data_staging_asymmetry"]),
            }
        )

    if not deterministic_checks["winrm_scanning_or_bruteforce"]:
        benign_context.append(
            "No substantial WinRM short-session scan/bruteforce burst observed"
        )
    if not deterministic_checks["winrm_periodic_beaconing"]:
        benign_context.append("No strong periodic WinRM beacon cadence identified")
    if not deterministic_checks["winrm_public_endpoint_exposure"]:
        benign_context.append("No WinRM public Internet endpoint exposure observed")

    total_sessions = len(conversations)

    return WinrmSummary(
        path=path,
        total_packets=total_packets,
        winrm_packets=winrm_packets,
        total_bytes=total_bytes,
        client_packets=client_packets,
        server_packets=server_packets,
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        total_sessions=total_sessions,
        http_sessions=http_sessions,
        https_sessions=https_sessions,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        client_macs=client_macs,
        server_macs=server_macs,
        ip_to_macs={key: sorted(value) for key, value in ip_to_macs.items()},
        server_ports=server_ports,
        http_hosts=http_hosts,
        user_agents=user_agents,
        auth_schemes=auth_schemes,
        soap_actions=soap_actions,
        plaintext_strings=plaintext_strings,
        suspicious_plaintext=suspicious_plaintext,
        file_artifacts=file_artifacts,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        deterministic_checks={k: v[:80] for k, v in deterministic_checks.items()},
        threat_hypotheses=threat_hypotheses[:24],
        benign_context=benign_context[:24],
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )


def merge_winrm_summaries(
    summaries: list[WinrmSummary] | tuple[WinrmSummary, ...] | set[WinrmSummary],
) -> WinrmSummary:
    summary_list = list(summaries)
    if not summary_list:
        return WinrmSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            winrm_packets=0,
            total_bytes=0,
            client_packets=0,
            server_packets=0,
            client_bytes=0,
            server_bytes=0,
            total_sessions=0,
            http_sessions=0,
            https_sessions=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            client_macs=Counter(),
            server_macs=Counter(),
            ip_to_macs={},
            server_ports=Counter(),
            http_hosts=Counter(),
            user_agents=Counter(),
            auth_schemes=Counter(),
            soap_actions=Counter(),
            plaintext_strings=Counter(),
            suspicious_plaintext=Counter(),
            file_artifacts=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=[],
            deterministic_checks={},
            threat_hypotheses=[],
            benign_context=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    winrm_packets = 0
    total_bytes = 0
    client_packets = 0
    server_packets = 0
    client_bytes = 0
    server_bytes = 0
    total_sessions = 0
    http_sessions = 0
    https_sessions = 0

    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    client_macs: Counter[str] = Counter()
    server_macs: Counter[str] = Counter()
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    server_ports: Counter[int] = Counter()
    http_hosts: Counter[str] = Counter()
    user_agents: Counter[str] = Counter()
    auth_schemes: Counter[str] = Counter()
    soap_actions: Counter[str] = Counter()
    plaintext_strings: Counter[str] = Counter()
    suspicious_plaintext: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    conversations: list[WinrmConversation] = []
    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []
    artifacts: list[str] = []
    errors: list[str] = []
    deterministic_checks: dict[str, list[str]] = defaultdict(list)
    threat_hypotheses: list[dict[str, object]] = []
    benign_context: list[str] = []

    for summary in summary_list:
        total_packets += summary.total_packets
        winrm_packets += summary.winrm_packets
        total_bytes += summary.total_bytes
        client_packets += summary.client_packets
        server_packets += summary.server_packets
        client_bytes += summary.client_bytes
        server_bytes += summary.server_bytes
        total_sessions += summary.total_sessions
        http_sessions += summary.http_sessions
        https_sessions += summary.https_sessions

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
        http_hosts.update(summary.http_hosts)
        user_agents.update(summary.user_agents)
        auth_schemes.update(summary.auth_schemes)
        soap_actions.update(summary.soap_actions)
        plaintext_strings.update(summary.plaintext_strings)
        suspicious_plaintext.update(summary.suspicious_plaintext)
        file_artifacts.update(summary.file_artifacts)
        errors.extend(summary.errors)
        checks = getattr(summary, "deterministic_checks", {}) or {}
        if isinstance(checks, dict):
            for key, values in checks.items():
                for value in list(values or []):
                    text = str(value).strip()
                    if text and text not in deterministic_checks[key]:
                        deterministic_checks[key].append(text)
        for item in list(getattr(summary, "threat_hypotheses", []) or []):
            if item not in threat_hypotheses:
                threat_hypotheses.append(item)
        for item in list(getattr(summary, "benign_context", []) or []):
            text = str(item).strip()
            if text and text not in benign_context:
                benign_context.append(text)

    # A row or string seen in several captures is listed once, its counts added.
    from .rollup import merge_records

    conversations = merge_records([list(summary.conversations or []) for summary in summary_list])
    detections = merge_records([list(summary.detections or []) for summary in summary_list])
    anomalies = merge_records([list(summary.anomalies or []) for summary in summary_list])
    artifacts = merge_records([list(summary.artifacts or []) for summary in summary_list])
    total_sessions = len(conversations)  # as the analyzer counts them
    http_sessions = sum(1 for conv in conversations if conv.http_detected)

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    return WinrmSummary(
        path=Path("ALL_PCAPS"),
        total_packets=total_packets,
        winrm_packets=winrm_packets,
        total_bytes=total_bytes,
        client_packets=client_packets,
        server_packets=server_packets,
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        total_sessions=total_sessions,
        http_sessions=http_sessions,
        https_sessions=https_sessions,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        client_macs=client_macs,
        server_macs=server_macs,
        ip_to_macs={key: sorted(value) for key, value in ip_to_macs.items()},
        server_ports=server_ports,
        http_hosts=http_hosts,
        user_agents=user_agents,
        auth_schemes=auth_schemes,
        soap_actions=soap_actions,
        plaintext_strings=plaintext_strings,
        suspicious_plaintext=suspicious_plaintext,
        file_artifacts=file_artifacts,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        deterministic_checks={
            key: values[:80] for key, values in deterministic_checks.items()
        },
        threat_hypotheses=threat_hypotheses[:24],
        benign_context=benign_context[:24],
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )
