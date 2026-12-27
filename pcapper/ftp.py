from __future__ import annotations

from .textscan import SuffixedRun
from .utils import is_public_ip as _is_public_ip, packet_length
import ipaddress
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import (
    counter_inc,
    decode_payload,
    extract_packet_endpoints,
    memoize_analysis,
    safe_float,
    setdict_add,
    tcp_segment_length,
)

try:
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    Ether = None  # type: ignore
    IP = None  # type: ignore
    TCP = None  # type: ignore
    IPv6 = None  # type: ignore
    Raw = None  # type: ignore


FTP_CONTROL_PORTS = {21, 2100, 2121, 8021}
FTP_DATA_PORTS = {20}

FTP_COMMANDS = {
    "USER",
    "PASS",
    "ACCT",
    "CWD",
    "CDUP",
    "PWD",
    "XPWD",
    "LIST",
    "NLST",
    "MLSD",
    "MLST",
    "RETR",
    "STOR",
    "APPE",
    "DELE",
    "RMD",
    "MKD",
    "RNFR",
    "RNTO",
    "TYPE",
    "SYST",
    "FEAT",
    "STAT",
    "NOOP",
    "QUIT",
    "PASV",
    "EPSV",
    "PORT",
    "EPRT",
    "AUTH",
    "PBSZ",
    "PROT",
    "SITE",
    "OPTS",
    "HOST",
}

FTP_DATA_COMMANDS = {"LIST", "NLST", "MLSD", "MLST", "RETR", "STOR", "APPE"}

# Evidence that a flow on a NON-control port really is FTP. Every line-oriented
# "NNN text" protocol (SMTP, NNTP) and every USER/PASS protocol (POP3) shares
# the ambiguous part of the FTP grammar: "220 mail.example ESMTP", "250 OK",
# "530 Authentication required", "AUTH LOGIN", "USER bob"/"PASS x", "QUIT".
# Only the commands and reply codes below are FTP-specific, so a flow that is
# not on an FTP control port is held back until one of them is seen.
_FTP_DISTINCTIVE_COMMANDS = {
    "PASV", "EPSV", "PORT", "EPRT", "CWD", "CDUP", "PWD", "XPWD", "NLST",
    "MLSD", "MLST", "STOR", "APPE", "RMD", "MKD", "RNFR", "RNTO", "TYPE",
    "SYST", "FEAT", "PBSZ", "PROT", "SITE", "OPTS",
}
_FTP_DISTINCTIVE_CODES = {"125", "150", "213", "226", "227", "229", "257", "331", "332", "350"}
_MAX_DEFERRED_LINES = 64

# Executable / script / installer extensions whose transfer over cleartext FTP
# is a malware-staging or tool-drop indicator.
_FTP_RISKY_EXTS = {
    "exe", "dll", "scr", "com", "pif", "cpl", "msi", "msp", "bat", "cmd",
    "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "jar", "py",
    "sh", "elf", "bin", "apk", "lnk", "sys", "ko", "o",
}

SUSPICIOUS_SITE_SUBCMDS = {"EXEC", "SYSTEM", "CHMOD", "CPFR", "CPTO"}

FTP_RESPONSE_RE = re.compile(r"^(?P<code>\d{3})(?P<sep>[ -])(?P<msg>.*)$")
HOSTNAME_RE = SuffixedRun(r"[A-Za-z0-9.-]+", r"\.[A-Za-z]{2,}")

MAX_FTP_UNIQUE = int(os.getenv("PCAPPER_MAX_FTP_UNIQUE", "50000"))


@dataclass
class _FlowState:
    """Per-FTP-flow control-channel state.

    This class was referenced throughout the analyzer but never defined, so
    analyze_ftp raised NameError on the first FTP payload of every capture and
    aborted after a handful of packets — no FTP detection (cleartext creds,
    brute force, anonymous login, transfers) ever ran.
    """

    client_ip: str
    server_ip: str
    client_port: int
    server_port: int
    banner_active: bool = False
    banner_lines: list = field(default_factory=list)
    feat_active: bool = False
    feat_lines: list = field(default_factory=list)
    last_user: Optional[str] = None
    last_pass: Optional[str] = None
    pending_data_cmd: Optional[str] = None
    pending_filename: Optional[str] = None
    pending_pasv: bool = False
    last_data_host: Optional[str] = None
    last_data_port: Optional[int] = None
    noop_times: list = field(default_factory=list)
    cleartext_reported: bool = False
    # True once the flow is known to be FTP: immediately for a control port,
    # otherwise on the first FTP-distinctive command or reply code. Lines seen
    # before that are parked in ``deferred`` and replayed on confirmation.
    confirmed: bool = False
    deferred: list = field(default_factory=list)


@dataclass(frozen=True)
class FtpCredential:
    client_ip: str
    server_ip: str
    username: Optional[str]
    password: Optional[str]
    packet_number: int
    ts: Optional[float]


@dataclass(frozen=True)
class FtpTransfer:
    client_ip: str
    server_ip: str
    direction: str
    filename: Optional[str]
    bytes: int
    data_host: Optional[str]
    data_port: Optional[int]
    first_seen: Optional[float]
    last_seen: Optional[float]
    command: Optional[str]


@dataclass(frozen=True)
class FtpSummary:
    path: Path
    total_packets: int
    ftp_packets: int
    total_bytes: int
    ftp_bytes: int
    unique_clients: int
    unique_servers: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    server_ports: Counter[int]
    command_counts: Counter[str]
    response_counts: Counter[str]
    user_counts: Counter[str]
    password_counts: Counter[str]
    host_counts: Counter[str]
    banner_counts: Counter[str]
    server_software: Counter[str]
    system_types: Counter[str]
    feature_counts: Counter[str]
    suspicious_commands: Counter[str]
    mac_addresses: dict[str, set[str]]
    credential_hits: list[FtpCredential]
    transfers: list[FtpTransfer]
    detections: list[dict[str, object]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    deterministic_checks: dict[str, list[str]] = None
    sequence_violations: list[dict[str, object]] = None
    control_data_integrity: list[dict[str, object]] = None
    auth_abuse_profiles: list[dict[str, object]] = None
    exfil_profiles: list[dict[str, object]] = None
    lateral_clusters: list[dict[str, object]] = None
    host_attack_paths: list[dict[str, object]] = None
    incident_clusters: list[dict[str, object]] = None
    campaign_indicators: list[dict[str, object]] = None
    benign_context: list[str] = None

    def __post_init__(self) -> None:
        if self.deterministic_checks is None:
            object.__setattr__(self, "deterministic_checks", {})
        if self.sequence_violations is None:
            object.__setattr__(self, "sequence_violations", [])
        if self.control_data_integrity is None:
            object.__setattr__(self, "control_data_integrity", [])
        if self.auth_abuse_profiles is None:
            object.__setattr__(self, "auth_abuse_profiles", [])
        if self.exfil_profiles is None:
            object.__setattr__(self, "exfil_profiles", [])
        if self.lateral_clusters is None:
            object.__setattr__(self, "lateral_clusters", [])
        if self.host_attack_paths is None:
            object.__setattr__(self, "host_attack_paths", [])
        if self.incident_clusters is None:
            object.__setattr__(self, "incident_clusters", [])
        if self.campaign_indicators is None:
            object.__setattr__(self, "campaign_indicators", [])
        if self.benign_context is None:
            object.__setattr__(self, "benign_context", [])


def merge_ftp_summaries(
    summaries: list[FtpSummary] | tuple[FtpSummary, ...] | set[FtpSummary],
) -> FtpSummary:
    summary_list = list(summaries)
    if not summary_list:
        return FtpSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            ftp_packets=0,
            total_bytes=0,
            ftp_bytes=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            server_ports=Counter(),
            command_counts=Counter(),
            response_counts=Counter(),
            user_counts=Counter(),
            password_counts=Counter(),
            host_counts=Counter(),
            banner_counts=Counter(),
            server_software=Counter(),
            system_types=Counter(),
            feature_counts=Counter(),
            suspicious_commands=Counter(),
            mac_addresses={},
            credential_hits=[],
            transfers=[],
            detections=[],
            errors=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    ftp_packets = 0
    total_bytes = 0
    ftp_bytes = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_ports: Counter[int] = Counter()
    command_counts: Counter[str] = Counter()
    response_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    password_counts: Counter[str] = Counter()
    host_counts: Counter[str] = Counter()
    banner_counts: Counter[str] = Counter()
    server_software: Counter[str] = Counter()
    system_types: Counter[str] = Counter()
    feature_counts: Counter[str] = Counter()
    suspicious_commands: Counter[str] = Counter()
    mac_addresses: dict[str, set[str]] = defaultdict(set)

    credential_hits: list[FtpCredential] = []
    transfers: list[FtpTransfer] = []
    detections: list[dict[str, object]] = []
    errors: list[str] = []
    deterministic_checks: dict[str, list[str]] = defaultdict(list)
    sequence_violations: list[dict[str, object]] = []
    control_data_integrity: list[dict[str, object]] = []
    auth_abuse_profiles: list[dict[str, object]] = []
    exfil_profiles: list[dict[str, object]] = []
    lateral_clusters: list[dict[str, object]] = []
    host_attack_paths: list[dict[str, object]] = []
    incident_clusters: list[dict[str, object]] = []
    campaign_indicators: list[dict[str, object]] = []
    benign_context: list[str] = []

    for summary in summary_list:
        total_packets += summary.total_packets
        ftp_packets += summary.ftp_packets
        total_bytes += summary.total_bytes
        ftp_bytes += summary.ftp_bytes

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
        server_ports.update(summary.server_ports)
        command_counts.update(summary.command_counts)
        response_counts.update(summary.response_counts)
        user_counts.update(summary.user_counts)
        password_counts.update(summary.password_counts)
        host_counts.update(summary.host_counts)
        banner_counts.update(summary.banner_counts)
        server_software.update(summary.server_software)
        system_types.update(summary.system_types)
        feature_counts.update(summary.feature_counts)
        suspicious_commands.update(summary.suspicious_commands)
        for ip_value, macs in summary.mac_addresses.items():
            mac_addresses[ip_value].update(macs)

        credential_hits.extend(summary.credential_hits)
        transfers.extend(summary.transfers)
        detections.extend(summary.detections)
        errors.extend(summary.errors)
        checks = getattr(summary, "deterministic_checks", {}) or {}
        for key, values in checks.items():
            for value in values or []:
                deterministic_checks[str(key)].append(str(value))
        sequence_violations.extend(
            list(getattr(summary, "sequence_violations", []) or [])
        )
        control_data_integrity.extend(
            list(getattr(summary, "control_data_integrity", []) or [])
        )
        auth_abuse_profiles.extend(
            list(getattr(summary, "auth_abuse_profiles", []) or [])
        )
        exfil_profiles.extend(list(getattr(summary, "exfil_profiles", []) or []))
        lateral_clusters.extend(list(getattr(summary, "lateral_clusters", []) or []))
        host_attack_paths.extend(list(getattr(summary, "host_attack_paths", []) or []))
        incident_clusters.extend(list(getattr(summary, "incident_clusters", []) or []))
        campaign_indicators.extend(
            list(getattr(summary, "campaign_indicators", []) or [])
        )
        benign_context.extend(list(getattr(summary, "benign_context", []) or []))

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    return FtpSummary(
        path=Path("ALL_PCAPS"),
        total_packets=total_packets,
        ftp_packets=ftp_packets,
        total_bytes=total_bytes,
        ftp_bytes=ftp_bytes,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        server_ports=server_ports,
        command_counts=command_counts,
        response_counts=response_counts,
        user_counts=user_counts,
        password_counts=password_counts,
        host_counts=host_counts,
        banner_counts=banner_counts,
        server_software=server_software,
        system_types=system_types,
        feature_counts=feature_counts,
        suspicious_commands=suspicious_commands,
        mac_addresses={key: set(value) for key, value in mac_addresses.items()},
        credential_hits=credential_hits,
        transfers=transfers,
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        deterministic_checks={
            k: list(dict.fromkeys(v)) for k, v in deterministic_checks.items()
        },
        sequence_violations=sequence_violations,
        control_data_integrity=control_data_integrity,
        auth_abuse_profiles=auth_abuse_profiles,
        exfil_profiles=exfil_profiles,
        lateral_clusters=lateral_clusters,
        host_attack_paths=host_attack_paths,
        incident_clusters=incident_clusters,
        campaign_indicators=campaign_indicators,
        benign_context=list(dict.fromkeys(benign_context)),
    )


def _build_ftp_enrichment(
    *,
    transfers: list[FtpTransfer],
    detections: list[dict[str, object]],
    login_attempts: dict[tuple[str, str], dict[str, object]],
    client_servers_seen: dict[str, set[str]],
    username_servers: dict[str, set[str]],
    data_expectations: list[dict[str, object]],
) -> dict[str, object]:
    _ = (client_servers_seen, username_servers)
    checks: dict[str, list[str]] = defaultdict(list)
    auth_abuse_profiles: list[dict[str, object]] = []
    exfil_profiles: list[dict[str, object]] = []
    control_data_integrity: list[dict[str, object]] = []
    benign_context: list[str] = []

    # --- Auth abuse (brute force / password spray) ---
    # Reuse the per-(client,server) login tallies the parser already collected.
    for (client, server), info in (login_attempts or {}).items():
        fails = int(info.get("fails", 0) or 0)
        success = int(info.get("success", 0) or 0)
        users = info.get("users") or set()
        user_count = len(users) if hasattr(users, "__len__") else 0
        if fails >= 5 or user_count >= 5:
            kind = "password spray" if user_count >= 5 else "brute force"
            ev = (
                f"{client} -> {server}: {fails} failed login(s), "
                f"{user_count} distinct user(s), {success} success(es)"
            )
            checks["bruteforce_or_spray"].append(ev)
            auth_abuse_profiles.append(
                {
                    "client": client,
                    "server": server,
                    "failures": fails,
                    "distinct_users": user_count,
                    "successes": success,
                    "pattern": kind,
                }
            )

    # --- Exfiltration signal: uploads to a public/Internet FTP server ---
    upload_bytes: dict[tuple[str, str], int] = defaultdict(int)
    for tr in transfers or []:
        if str(getattr(tr, "direction", "")).lower() == "upload":
            try:
                if _is_public_ip(tr.server_ip):
                    upload_bytes[(tr.client_ip, tr.server_ip)] += int(tr.bytes or 0)
            except Exception:
                pass
    for (client, server), nbytes in upload_bytes.items():
        if nbytes >= 1_000_000:  # >= 1 MB uploaded to a public host
            ev = f"{client} -> {server}: {nbytes / (1024 * 1024):.1f} MB uploaded to public FTP server"
            checks["ftp_exfiltration_signal"].append(ev)
            exfil_profiles.append(
                {
                    "client": client,
                    "server": server,
                    "bytes": nbytes,
                    "channel": "ftp-upload-to-public",
                }
            )

    # --- Control/data-channel integrity (PASV mismatch, PORT/EPRT bounce/FXP) ---
    for det in detections or []:
        summary_text = str(det.get("summary", ""))
        low = summary_text.lower()
        if (
            "pasv host mismatch" in low
            or "bounce" in low
            or "fxp" in low
            or ("data" in low and "mismatch" in low)
        ):
            ev = summary_text + (
                f" — {det.get('details', '')}" if det.get("details") else ""
            )
            checks["data_channel_integrity"].append(ev)
            control_data_integrity.append(
                {"summary": summary_text, "details": str(det.get("details", ""))}
            )
    # A declared PASV/PORT data host that differs from the control server is a
    # split-channel / bounce indicator even without an explicit detection.
    for exp in data_expectations or []:
        data_host = exp.get("data_host")
        server = exp.get("server_ip")
        if data_host and server and data_host != server:
            ev = (
                f"{exp.get('client_ip', '?')} -> {server}: data channel redirected "
                f"to {data_host}:{exp.get('data_port', '?')} ({exp.get('direction', '?')})"
            )
            checks["data_channel_integrity"].append(ev)

    # FTP is a cleartext protocol: surface observed credential exposure and
    # anonymous/guest logins as deterministic checks (the parser already emits
    # these as detections). These are core FTP hunt signals.
    for det in detections:
        summ = str(det.get("summary", "") or "").lower()
        evidence = str(det.get("details", "") or det.get("summary", "") or "")
        if "cleartext credential" in summ or "plaintext credential" in summ:
            checks["cleartext_credential_exposure"].append(evidence)
        elif "anonymous ftp login" in summ or (
            "anonymous" in summ and "ftp" in summ
        ):
            checks["anonymous_or_guest_abuse"].append(evidence)

    if not checks.get("bruteforce_or_spray"):
        benign_context.append("No FTP brute-force / password-spray pattern observed")
    if not checks.get("ftp_exfiltration_signal"):
        benign_context.append("No large FTP upload to a public server observed")
    if not checks.get("cleartext_credential_exposure"):
        benign_context.append("No FTP cleartext credentials captured")

    return {
        "deterministic_checks": {k: list(dict.fromkeys(v)) for k, v in checks.items()},
        "sequence_violations": [],
        "control_data_integrity": control_data_integrity,
        "auth_abuse_profiles": auth_abuse_profiles,
        "exfil_profiles": exfil_profiles,
        "lateral_clusters": [],
        "host_attack_paths": [],
        "incident_clusters": [],
        "campaign_indicators": [],
        "benign_context": benign_context,
    }

def _tcp_payload_bytes(ip_layer: object, tcp_layer: object) -> bytes:
    """TCP application data without scapy's trailing Ethernet ``Padding``.

    ``bytes(tcp.payload)`` on a short frame includes the pad bytes, which a
    line parser then reads as a NUL "command".
    """
    try:
        raw = bytes(getattr(tcp_layer, "payload", b"") or b"")
    except Exception:
        return b""
    if not raw:
        return b""
    length = tcp_segment_length(tcp_layer, ip_layer)
    if length is None:
        return raw
    return raw[:length]


def _lite_no_tcp_payload(record: LitePacket) -> bool:
    """True when ``analyze_ftp`` drops ``record`` before reading a payload,
    read from its bytes: no TCP layer, or a segment whose ``Raw`` load is
    empty. Then :func:`_tcp_payload_bytes` is empty too: ``bytes(tcp.payload)``
    is nothing but padding and the IP length leaves no data (or there are no
    bytes at all), so the scapy path's ``if not payload: continue`` drops it."""
    l4 = record.lite_l4()
    if l4 is None:
        return True
    if l4 is UNSUPPORTED:
        return False
    if not l4[0]:
        return True  # UDP only: getlayer(TCP) finds nothing
    return 0 <= l4[5] == l4[6]


def _lite_macs(
    record: LitePacket, src_ip: str, dst_ip: str
) -> Optional[tuple[tuple[str, str], ...]]:
    """The (IP, MAC) pairs ``_record_mac`` adds for ``record``, read from its
    bytes: the first Ethernet layer's source and destination MAC beside the
    first IPv4 layer's addresses (``src_ip``/``dst_ip``, which
    extract_packet_endpoints read from that IPv4 header). None when only
    scapy can tell."""
    try:
        ether = record.lite_first_ether()
    except Exception:  # noqa: BLE001 - any surprise means "ask scapy"
        return None
    if ether is UNSUPPORTED:
        return None
    if ether is None:
        return ()  # Ether not in pkt
    l3 = record.headers()[1]
    if l3 is UNSUPPORTED:
        return None
    if l3 is None or l3[0] != 4:
        return ()  # IP not in pkt: an IPv6 or ARP record parsed here has none below
    return ((src_ip, ether[1]), (dst_ip, ether[2]))


def _confirms_ftp(is_response: bool, response: Optional[tuple[str, str, str]], command: str) -> bool:
    """Is this line FTP-specific enough to confirm a flow on a non-FTP port?"""
    if is_response and response is not None:
        code, _sep, msg = response
        if code in _FTP_DISTINCTIVE_CODES:
            return True
        return code == "220" and "ftp" in msg.lower()
    return command in _FTP_DISTINCTIVE_COMMANDS


def _parse_ftp_response(line: str) -> Optional[tuple[str, str, str]]:
    match = FTP_RESPONSE_RE.match(line)
    if not match:
        return None
    return match.group("code"), match.group("sep"), match.group("msg")


def _parse_port_command(arg: str) -> Optional[tuple[str, int]]:
    parts = [p.strip() for p in arg.split(",")]
    if len(parts) != 6:
        return None
    try:
        values = [int(part, 10) for part in parts]
        if any(not 0 <= value <= 255 for value in values):
            return None
        host = str(ipaddress.IPv4Address(bytes(values[:4])))
        port = (values[4] * 256) + values[5]
        if port == 0:
            return None
        return host, port
    except Exception:
        return None


def _parse_eprt_command(arg: str) -> Optional[tuple[str, int]]:
    if not arg:
        return None
    try:
        delimiter = arg[0]
        if (
            not 33 <= ord(delimiter) <= 126
            or delimiter.isdigit()
            or delimiter in "+-"
        ):
            return None
        parts = arg.split(delimiter)
        if len(parts) != 5 or parts[0] or parts[-1]:
            return None
        address_family, address_text, port_text = parts[1:4]
        if address_family not in {"1", "2"}:
            return None
        address = ipaddress.ip_address(address_text)
        port = int(port_text, 10)
        expected_version = 4 if address_family == "1" else 6
        if address.version != expected_version or not 1 <= port <= 65535:
            return None
        return str(address), port
    except Exception:
        return None


def _parse_pasv_response(msg: str) -> Optional[tuple[str, int]]:
    match = re.search(r"\((\d+,\d+,\d+,\d+,\d+,\d+)\)", msg)
    if not match:
        return None
    return _parse_port_command(match.group(1))


def _parse_epsv_response(msg: str) -> Optional[int]:
    match = re.search(r"\(\|\|\|(\d+)\|\)", msg)
    if not match:
        return None
    try:
        return int(match.group(1))
    except Exception:
        return None


def _infer_flow_key(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    is_response: bool,
) -> tuple[str, str, int, int]:
    if dport in FTP_CONTROL_PORTS:
        return src, dst, sport, dport
    if sport in FTP_CONTROL_PORTS:
        return dst, src, dport, sport
    if is_response:
        return dst, src, dport, sport
    return src, dst, sport, dport


def _extract_filename(arg: str) -> Optional[str]:
    if not arg:
        return None
    token = arg.strip().strip('"').strip("'")
    if not token:
        return None
    return token


@memoize_analysis
def analyze_ftp(
    path: Path,
    *,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> FtpSummary:
    if TCP is None:
        return FtpSummary(
            path=path,
            total_packets=0,
            ftp_packets=0,
            total_bytes=0,
            ftp_bytes=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            server_ports=Counter(),
            command_counts=Counter(),
            response_counts=Counter(),
            user_counts=Counter(),
            password_counts=Counter(),
            host_counts=Counter(),
            banner_counts=Counter(),
            server_software=Counter(),
            system_types=Counter(),
            feature_counts=Counter(),
            suspicious_commands=Counter(),
            mac_addresses={},
            credential_hits=[],
            transfers=[],
            detections=[],
            errors=["Scapy not available"],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    ftp_packets = 0
    total_bytes = 0
    ftp_bytes = 0
    # The report window spans FTP control traffic, not every packet in scope.
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_ports: Counter[int] = Counter()
    command_counts: Counter[str] = Counter()
    response_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    password_counts: Counter[str] = Counter()
    host_counts: Counter[str] = Counter()
    banner_counts: Counter[str] = Counter()
    server_software: Counter[str] = Counter()
    system_types: Counter[str] = Counter()
    feature_counts: Counter[str] = Counter()
    suspicious_commands: Counter[str] = Counter()
    mac_addresses: dict[str, set[str]] = defaultdict(set)

    credential_hits: list[FtpCredential] = []
    cleartext_cred_seen: set[tuple[str, str]] = set()
    cleartext_logins: list[tuple[str, str, str]] = []  # (client, server, user), one per flow
    transfers: list[FtpTransfer] = []
    detections: list[dict[str, object]] = []
    errors: list[str] = []

    flow_states: dict[tuple[str, str, int, int], _FlowState] = {}
    login_attempts: dict[tuple[str, str], dict[str, object]] = defaultdict(
        lambda: {"attempts": 0, "fails": 0, "users": set(), "success": 0}
    )
    client_server_commands: dict[tuple[str, str], int] = Counter()
    client_server_failures: dict[tuple[str, str], int] = Counter()
    client_servers_seen: dict[str, set[str]] = defaultdict(set)
    username_servers: dict[str, set[str]] = defaultdict(set)
    data_expectations: list[dict[str, object]] = []
    tcp_flow_bytes: dict[tuple[str, str, int, int], int] = Counter()
    tcp_flow_first: dict[tuple[str, str, int, int], float] = {}
    tcp_flow_last: dict[tuple[str, str, int, int], float] = {}
    flow_state_limit_reported = False
    flow_tracking_limit_reported = False

    def _register_flow_state(key: tuple[str, str, int, int]) -> _FlowState:
        if key in flow_states:
            return flow_states[key]
        client_ip, server_ip, client_port, server_port = key
        state = _FlowState(
            client_ip=client_ip,
            server_ip=server_ip,
            client_port=client_port,
            server_port=server_port,
        )
        flow_states[key] = state
        return state

    def _record_banner(state: _FlowState, text: str) -> None:
        banner = text.strip()
        if banner:
            counter_inc(banner_counts, banner)
            for match in HOSTNAME_RE.findall(banner):
                counter_inc(host_counts, match.lower())
            tokens = re.split(r"[;()]", banner)
            for token in tokens:
                token = token.strip()
                if not token:
                    continue
                if re.search(
                    r"ftp|ftpd|proftpd|vsftpd|filezilla|serv-u|pure-ftpd",
                    token,
                    re.IGNORECASE,
                ):
                    counter_inc(server_software, token)

    def _record_mac(pkt) -> None:
        if Ether is None:
            return
        try:
            if Ether in pkt:
                src_mac = getattr(pkt[Ether], "src", None)
                dst_mac = getattr(pkt[Ether], "dst", None)
                if src_mac and IP is not None and IP in pkt:
                    setdict_add(
                        mac_addresses,
                        str(pkt[IP].src),
                        str(src_mac),
                        max_values=MAX_FTP_UNIQUE,
                    )
                if dst_mac and IP is not None and IP in pkt:
                    setdict_add(
                        mac_addresses,
                        str(pkt[IP].dst),
                        str(dst_mac),
                        max_values=MAX_FTP_UNIQUE,
                    )
        except Exception:
            return

    def _handle_response(
        state: _FlowState, response: tuple[str, str, str], ts: Optional[float]
    ) -> None:
        code, sep, msg = response
        counter_inc(response_counts, code)
        counter_inc(server_counts, state.server_ip)
        counter_inc(server_ports, state.server_port)
        setdict_add(
            client_servers_seen,
            state.client_ip,
            state.server_ip,
            max_values=MAX_FTP_UNIQUE,
        )
        counter_inc(client_server_commands, (state.client_ip, state.server_ip), 0)

        if code == "220":
            if sep == "-":
                state.banner_active = True
                state.banner_lines.append(msg)
            else:
                if state.banner_active:
                    state.banner_lines.append(msg)
                    banner_text = " ".join(state.banner_lines)
                    _record_banner(state, banner_text)
                    state.banner_lines = []
                    state.banner_active = False
                else:
                    _record_banner(state, msg)

        if code == "215" and msg:
            counter_inc(system_types, msg.strip())

        if code == "211":
            if sep == "-":
                state.feat_active = True
                if msg:
                    state.feat_lines.append(msg)
            else:
                if state.feat_active:
                    if msg:
                        state.feat_lines.append(msg)
                    for feat in state.feat_lines:
                        feat = feat.strip()
                        if feat:
                            counter_inc(feature_counts, feat)
                    state.feat_lines = []
                    state.feat_active = False
                elif msg:
                    counter_inc(feature_counts, msg.strip())

        pair = (state.client_ip, state.server_ip)
        if code in {"530", "430", "421"}:
            counter_inc(client_server_failures, pair)
            login_attempts[pair]["fails"] = int(login_attempts[pair]["fails"]) + 1

        if code in {"230"}:
            login_attempts[pair]["success"] = int(login_attempts[pair]["success"]) + 1

        if state.pending_pasv and code == "227":
            parsed = _parse_pasv_response(msg)
            if parsed:
                host, port = parsed
                state.last_data_host = host
                state.last_data_port = port
                state.pending_pasv = False
                if host and host != state.server_ip:
                    detections.append(
                        {
                            "severity": "medium",
                            "summary": "FTP PASV host mismatch",
                            "details": f"Server {state.server_ip} offered PASV host {host}:{port}",
                            "source": "FTP",
                        }
                    )

        if state.pending_pasv and code == "229":
            port = _parse_epsv_response(msg)
            if port:
                state.last_data_host = state.server_ip
                state.last_data_port = port
                state.pending_pasv = False

        if code in {"150", "125"} and state.pending_data_cmd:
            data_expectations.append(
                {
                    "client_ip": state.client_ip,
                    "server_ip": state.server_ip,
                    "data_host": state.last_data_host,
                    "data_port": state.last_data_port,
                    "direction": "upload"
                    if state.pending_data_cmd in {"STOR", "APPE"}
                    else "download",
                    "filename": state.pending_filename,
                    "command": state.pending_data_cmd,
                    "ts": ts,
                }
            )
            state.pending_data_cmd = None
            state.pending_filename = None

    def _handle_command(
        state: _FlowState, line: str, ts: Optional[float], packet_number: int
    ) -> None:
        command = line.split(" ", 1)[0].upper()
        arg = line[len(command) :].strip() if len(line) > len(command) else ""
        counter_inc(command_counts, command)
        counter_inc(client_counts, state.client_ip)
        setdict_add(
            client_servers_seen,
            state.client_ip,
            state.server_ip,
            max_values=MAX_FTP_UNIQUE,
        )
        counter_inc(client_server_commands, (state.client_ip, state.server_ip))
        pair = (state.client_ip, state.server_ip)

        if command == "NOOP" and ts is not None:
            state.noop_times.append(ts)
            if len(state.noop_times) > 30:
                state.noop_times = state.noop_times[-30:]

        if command == "USER":
            user = arg.strip()
            if user:
                state.last_user = user
                counter_inc(user_counts, user)
                login_attempts[pair]["attempts"] = int(login_attempts[pair]["attempts"]) + 1
                login_attempts[pair]["users"].add(user)
                setdict_add(
                    username_servers,
                    user,
                    state.server_ip,
                    max_values=MAX_FTP_UNIQUE,
                )
                if user.lower() in {"anonymous", "ftp"}:
                    detections.append(
                        {
                            "severity": "medium",
                            "summary": "Anonymous FTP login observed",
                            "details": f"{state.client_ip} -> {state.server_ip} USER {user}",
                            "source": "FTP",
                        }
                    )

        if command == "PASS":
            password = arg.strip()
            if password:
                state.last_pass = password
                counter_inc(password_counts, password)
                credential_hits.append(
                    FtpCredential(
                        client_ip=state.client_ip,
                        server_ip=state.server_ip,
                        username=state.last_user,
                        password=password,
                        packet_number=packet_number,
                        ts=ts,
                    )
                )
                # Every credential pair is captured in credential_hits;
                # emit the detection once per flow so a brute-force run
                # (e.g. 1,400 PASS attempts) doesn't produce one HIGH
                # finding per attempt. Attempt volume surfaces via
                # password_counts and the auth-failure heuristics.
                if pair not in cleartext_cred_seen:
                    cleartext_cred_seen.add(pair)
                    cleartext_logins.append((state.client_ip, state.server_ip, state.last_user or "-"))

        if command == "HOST" and arg:
            counter_inc(host_counts, arg.lower())

        if command == "AUTH" and arg.upper().startswith("TLS"):
            detections.append(
                {
                    "severity": "info",
                    "summary": "FTP TLS upgrade requested",
                    "details": f"{state.client_ip} -> {state.server_ip} AUTH {arg}",
                    "source": "FTP",
                }
            )

        if command in {"PASV", "EPSV"}:
            state.pending_pasv = True

        if command == "PORT" and arg:
            parsed = _parse_port_command(arg)
            if parsed:
                host, port = parsed
                state.last_data_host = host
                state.last_data_port = port
                if host and host != state.client_ip:
                    detections.append(
                        {
                            "severity": "high",
                            "summary": "FTP PORT bounce/FXP attempt",
                            "details": f"{state.client_ip} requested PORT {host}:{port} (server {state.server_ip})",
                            "source": "FTP",
                        }
                    )

        if command == "EPRT" and arg:
            parsed = _parse_eprt_command(arg)
            if parsed:
                host, port = parsed
                state.last_data_host = host
                state.last_data_port = port
                if host and host != state.client_ip:
                    detections.append(
                        {
                            "severity": "high",
                            "summary": "FTP EPRT bounce/FXP attempt",
                            "details": f"{state.client_ip} requested EPRT {host}:{port} (server {state.server_ip})",
                            "source": "FTP",
                        }
                    )

        if command in FTP_DATA_COMMANDS:
            state.pending_data_cmd = command
            state.pending_filename = _extract_filename(arg)
            if state.pending_filename and (
                "../" in state.pending_filename or "..\\" in state.pending_filename
            ):
                detections.append(
                    {
                        "severity": "high",
                        "summary": "FTP directory traversal attempt",
                        "details": f"{state.client_ip} -> {state.server_ip} {command} {state.pending_filename}",
                        "source": "FTP",
                    }
                )
            # Executable/script transfers over cleartext FTP are a common
            # malware-staging / tool-drop pattern (RETR = pull to victim,
            # STOR = push to a drop server). Flag the dangerous types.
            if state.pending_filename and command in {"RETR", "STOR", "APPE"}:
                ext = state.pending_filename.rsplit(".", 1)[-1].lower()
                if "." in state.pending_filename and ext in _FTP_RISKY_EXTS:
                    direction = "download" if command == "RETR" else "upload"
                    detections.append(
                        {
                            "severity": "warning",
                            "summary": "Executable/script transfer over FTP",
                            "details": (
                                f"{state.client_ip} -> {state.server_ip} "
                                f"{command} {state.pending_filename} "
                                f"({direction} of .{ext}) — possible "
                                "malware staging / tool drop over cleartext."
                            ),
                            "source": "FTP",
                        }
                    )

        if command == "SITE":
            subcmd = arg.split(" ", 1)[0].upper() if arg else ""
            if subcmd in SUSPICIOUS_SITE_SUBCMDS:
                counter_inc(suspicious_commands, subcmd)
                detections.append(
                    {
                        "severity": "high",
                        "summary": "Suspicious FTP SITE command",
                        "details": f"{state.client_ip} -> {state.server_ip} SITE {arg}",
                        "source": "FTP",
                    }
                )

    def _mark_window(ts: Optional[float]) -> None:
        nonlocal first_seen, last_seen
        if ts is None:
            return
        if first_seen is None or ts < first_seen:
            first_seen = ts
        if last_seen is None or ts > last_seen:
            last_seen = ts

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len
            ts = safe_float(getattr(pkt, "time", None))

            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if not src_ip or not dst_ip:
                continue

            if type(pkt) is LitePacket:
                # A record without a TCP payload is dropped from its bytes,
                # after the MAC bookkeeping _record_mac does for every packet.
                macs = _lite_macs(pkt, src_ip, dst_ip)
                if macs is not None and _lite_no_tcp_payload(pkt):
                    for ip_value, mac in macs:
                        setdict_add(mac_addresses, ip_value, mac, max_values=MAX_FTP_UNIQUE)
                    continue
                pkt = pkt.materialize()

            _record_mac(pkt)

            tcp = pkt.getlayer(TCP)
            if tcp is None:
                continue
            try:
                sport = int(tcp.sport)
                dport = int(tcp.dport)
            except Exception:
                continue

            flow_key = (src_ip, dst_ip, sport, dport)

            ip_layer = pkt.getlayer(IP) if IP is not None else None
            if ip_layer is None and IPv6 is not None:
                ip_layer = pkt.getlayer(IPv6)
            payload = _tcp_payload_bytes(ip_layer, tcp)
            if not payload:
                continue
            if flow_key in tcp_flow_bytes or len(tcp_flow_bytes) < MAX_FTP_UNIQUE:
                tcp_flow_bytes[flow_key] += len(payload)
                if ts is not None:
                    if flow_key not in tcp_flow_first:
                        tcp_flow_first[flow_key] = ts
                    tcp_flow_last[flow_key] = ts
            elif not flow_tracking_limit_reported:
                errors.append(
                    "FTP data-flow tracking limit reached; additional flows "
                    "are excluded from transfer accounting."
                )
                flow_tracking_limit_reported = True

            text = decode_payload(payload, encoding="latin-1")
            if not text:
                continue

            lines = [line.strip() for line in text.splitlines() if line.strip()]
            if not lines:
                continue

            on_control_port = sport in FTP_CONTROL_PORTS or dport in FTP_CONTROL_PORTS
            ftp_seen = False
            for line in lines:
                response = _parse_ftp_response(line)
                is_response = response is not None
                command = "" if is_response else line.split(" ", 1)[0].upper()
                if not is_response and command not in FTP_COMMANDS:
                    # Continuation of a multi-line banner / FEAT block, on a
                    # flow already known to be FTP.
                    state = flow_states.get(_infer_flow_key(src_ip, dst_ip, sport, dport, True))
                    if state is not None and state.confirmed:
                        if state.banner_active:
                            state.banner_lines.append(line)
                        if state.feat_active:
                            state.feat_lines.append(line)
                    continue

                key = _infer_flow_key(src_ip, dst_ip, sport, dport, is_response)
                if key not in flow_states and len(flow_states) >= MAX_FTP_UNIQUE:
                    if not flow_state_limit_reported:
                        errors.append(
                            "FTP control-flow state limit reached; additional "
                            "sessions are not decoded."
                        )
                        flow_state_limit_reported = True
                    continue
                state = _register_flow_state(key)

                if not state.confirmed:
                    if on_control_port or _confirms_ftp(is_response, response, command):
                        state.confirmed = True
                        replayed_packets: set[int] = set()
                        for d_response, d_line, d_ts, d_pkt_no, d_len in state.deferred:
                            if d_pkt_no not in replayed_packets:
                                replayed_packets.add(d_pkt_no)
                                ftp_packets += 1
                                ftp_bytes += d_len
                                _mark_window(d_ts)
                            if d_response is not None:
                                _handle_response(state, d_response, d_ts)
                            else:
                                _handle_command(state, d_line, d_ts, d_pkt_no)
                        state.deferred = []
                    else:
                        if len(state.deferred) < _MAX_DEFERRED_LINES:
                            state.deferred.append(
                                (response, line, ts, total_packets, len(payload))
                            )
                        continue

                if not ftp_seen:
                    ftp_packets += 1
                    ftp_bytes += len(payload)
                    ftp_seen = True
                    _mark_window(ts)

                if is_response:
                    _handle_response(state, response, ts)
                else:
                    _handle_command(state, line, ts, total_packets)

    except Exception as exc:
        errors.append(f"{type(exc).__name__}: {exc}")

    used_data_flows: set[tuple[str, str, int, int]] = set()
    for expected in data_expectations:
        client_ip = expected.get("client_ip")
        server_ip = expected.get("server_ip")
        data_host = expected.get("data_host") or server_ip
        data_port = expected.get("data_port")
        if not data_port:
            continue
        matched_bytes = 0
        matched_first = None
        matched_last = None
        for flow_key, bytes_count in tcp_flow_bytes.items():
            src, dst, sport, dport = flow_key
            if flow_key in used_data_flows:
                continue
            if data_port not in (sport, dport):
                continue
            if data_host and data_host not in (src, dst):
                continue
            if client_ip and client_ip not in (src, dst):
                continue
            if server_ip and server_ip not in (src, dst):
                continue
            matched_bytes += bytes_count
            matched_first = tcp_flow_first.get(flow_key, matched_first)
            matched_last = tcp_flow_last.get(flow_key, matched_last)
            used_data_flows.add(flow_key)

        if matched_bytes > 0:
            transfers.append(
                FtpTransfer(
                    client_ip=client_ip or "-",
                    server_ip=server_ip or "-",
                    direction=expected.get("direction", "unknown"),
                    filename=expected.get("filename"),
                    bytes=matched_bytes,
                    data_host=data_host,
                    data_port=data_port,
                    first_seen=matched_first,
                    last_seen=matched_last,
                    command=expected.get("command"),
                )
            )

    for flow_key, bytes_count in tcp_flow_bytes.items():
        src, dst, sport, dport = flow_key
        if flow_key in used_data_flows:
            continue
        if sport in FTP_DATA_PORTS or dport in FTP_DATA_PORTS:
            transfers.append(
                FtpTransfer(
                    client_ip=src,
                    server_ip=dst,
                    direction="data",
                    filename=None,
                    bytes=bytes_count,
                    data_host=dst if dport in FTP_DATA_PORTS else src,
                    data_port=dport if dport in FTP_DATA_PORTS else sport,
                    first_seen=tcp_flow_first.get(flow_key),
                    last_seen=tcp_flow_last.get(flow_key),
                    command=None,
                )
            )

    # A cleartext login per flow, graded by what the server said: a guess
    # that failed is exposure (the attempted password may be real elsewhere);
    # one it accepted is a live credential.
    for client_ip, server_ip, user in cleartext_logins:
        stats = login_attempts.get((client_ip, server_ip)) or {}
        worked = int(stats.get("success", 0) or 0)
        detections.append(
            {
                "severity": "high" if worked else "warning",
                "summary": "FTP cleartext credentials observed",
                "details": (
                    f"{client_ip} -> {server_ip} USER {user}: "
                    + (f"{worked} login(s) accepted -- a live password in the clear"
                       if worked else "the server refused it")
                    + " (--creds lists every pair)."
                ),
                "source": "FTP",
                # An accepted login is a valid account in use; a refused one is
                # the exposure of what was typed.
                "mitre": "T1078" if worked else "T1040",
                "src": client_ip,
                "dst": server_ip,
            }
        )

    for (client_ip, server_ip), stats in login_attempts.items():
        fails = int(stats["fails"])
        success = int(stats["success"])
        user_count = len(stats["users"])
        if fails >= 10 and user_count >= 5:
            detections.append(
                {
                    "severity": "high",
                    "summary": "FTP password spraying suspected",
                    "details": f"{client_ip} -> {server_ip} failed logins: {fails} (distinct users: {user_count})"
                    + (f", {success} succeeded" if success else ""),
                    "source": "FTP",
                    "mitre": "T1110.003",
                    "src": client_ip,
                    "dst": server_ip,
                }
            )
        elif fails >= 10:
            detections.append(
                {
                    "severity": "high",
                    "summary": "FTP brute-force suspected",
                    "details": f"{client_ip} -> {server_ip} failed logins: {fails} (users: {user_count})"
                    + (f", then {success} succeeded: the guess that worked is in the credential list" if success
                       else ", none succeeded"),
                    "source": "FTP",
                    "mitre": "T1110.001",
                    "src": client_ip,
                    "dst": server_ip,
                }
            )

    for client_ip, servers in client_servers_seen.items():
        if len(servers) >= 20:
            detections.append(
                {
                    "severity": "medium",
                    "summary": "FTP scanning/probing suspected",
                    "details": f"{client_ip} touched {len(servers)} FTP servers",
                    "source": "FTP",
                }
            )

    for user, servers in username_servers.items():
        if len(servers) >= 10:
            detections.append(
                {
                    "severity": "medium",
                    "summary": "FTP credential reuse across servers",
                    "details": f"Username {user} observed on {len(servers)} servers",
                    "source": "FTP",
                }
            )

    for state in flow_states.values():
        times = state.noop_times
        if len(times) >= 6:
            intervals = [b - a for a, b in zip(times, times[1:]) if b > a]
            if intervals:
                mean = sum(intervals) / len(intervals)
                if mean > 0:
                    variance = sum((i - mean) ** 2 for i in intervals) / len(intervals)
                    std = variance**0.5
                    if mean > 5 and (std / mean) < 0.2:
                        detections.append(
                            {
                                "severity": "medium",
                                "summary": "FTP beaconing-like keepalive pattern",
                                "details": f"{state.client_ip} -> {state.server_ip} NOOP interval ~{mean:.1f}s",
                                "source": "FTP",
                            }
                        )

    for transfer in transfers:
        if (
            transfer.direction == "upload"
            and transfer.bytes >= 10_000_000
            and _is_public_ip(transfer.server_ip)
        ):
            detections.append(
                {
                    "severity": "high",
                    "summary": "FTP possible data exfiltration",
                    "details": f"{transfer.client_ip} uploaded {transfer.bytes} bytes to {transfer.server_ip}",
                    "source": "FTP",
                }
            )

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    enriched = _build_ftp_enrichment(
        transfers=transfers,
        detections=detections,
        login_attempts=login_attempts,
        client_servers_seen=client_servers_seen,
        username_servers=username_servers,
        data_expectations=data_expectations,
    )

    checks = enriched["deterministic_checks"]
    if checks.get("ftp_exfiltration_signal"):
        detections.append(
            {
                "severity": "high",
                "summary": "Deterministic FTP exfiltration signals",
                "details": "; ".join(checks.get("ftp_exfiltration_signal", [])[:3]),
                "source": "FTP",
            }
        )
    if checks.get("data_channel_integrity"):
        detections.append(
            {
                "severity": "medium",
                "summary": "FTP control/data integrity anomalies",
                "details": "; ".join(checks.get("data_channel_integrity", [])[:3]),
                "source": "FTP",
            }
        )
    # (The deterministic brute-force/spray check restated the finding above.)

    return FtpSummary(
        path=path,
        total_packets=total_packets,
        ftp_packets=ftp_packets,
        total_bytes=total_bytes,
        ftp_bytes=ftp_bytes,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        server_ports=server_ports,
        command_counts=command_counts,
        response_counts=response_counts,
        user_counts=user_counts,
        password_counts=password_counts,
        host_counts=host_counts,
        banner_counts=banner_counts,
        server_software=server_software,
        system_types=system_types,
        feature_counts=feature_counts,
        suspicious_commands=suspicious_commands,
        mac_addresses={key: set(value) for key, value in mac_addresses.items()},
        credential_hits=credential_hits,
        transfers=sorted(transfers, key=lambda item: item.bytes, reverse=True),
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        deterministic_checks=enriched["deterministic_checks"],
        sequence_violations=enriched["sequence_violations"],
        control_data_integrity=enriched["control_data_integrity"],
        auth_abuse_profiles=enriched["auth_abuse_profiles"],
        exfil_profiles=enriched["exfil_profiles"],
        lateral_clusters=enriched["lateral_clusters"],
        host_attack_paths=enriched["host_attack_paths"],
        incident_clusters=enriched["incident_clusters"],
        campaign_indicators=enriched["campaign_indicators"],
        benign_context=enriched["benign_context"],
    )
