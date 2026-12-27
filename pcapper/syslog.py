from __future__ import annotations

from .textscan import SuffixedRun
from .utils import is_public_ip as _is_public_ip, packet_length, extract_ascii_strings as _extract_ascii_strings
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import extract_packet_endpoints, memoize_analysis, safe_float

try:
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    IPv6 = None  # type: ignore
    Raw = None  # type: ignore


SYSLOG_UDP_PORTS = {514, 5514}
SYSLOG_TCP_PORTS = {514, 601, 6514}
SYSLOG_PORTS = SYSLOG_UDP_PORTS | SYSLOG_TCP_PORTS
MAX_MESSAGES = 2000
MAX_MESSAGE_CHARS = 1024
_PRI_RE = re.compile(rb"^<\d{1,3}>")

SYSLOG_PRI_RE = re.compile(r"^<(\d{1,3})>")
SYSLOG_5424_RE = re.compile(
    r"^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$"
)
SYSLOG_3164_RE = re.compile(
    r"^<(\d{1,3})>([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s*(.*)$"
)
# rsyslog's high-precision template: an RFC 3339 timestamp in the RFC 3164
# layout (no version field).
SYSLOG_3339_RE = re.compile(r"^<(\d{1,3})>(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s*(.*)$")
# The RFC 3164 TAG that starts the MSG part: "sshd[1234]: text", "su: text".
SYSLOG_TAG_RE = re.compile(r"^([A-Za-z0-9_./@-]{1,48})(?:\[([^\]\s]{1,16})\])?:\s*(.*)$", re.DOTALL)

FACILITY_NAMES = {
    0: "kernel",
    1: "user",
    2: "mail",
    3: "daemon",
    4: "auth",
    5: "syslog",
    6: "lpr",
    7: "news",
    8: "uucp",
    9: "clock",
    10: "authpriv",
    11: "ftp",
    12: "ntp",
    13: "audit",
    14: "alert",
    15: "clock2",
    16: "local0",
    17: "local1",
    18: "local2",
    19: "local3",
    20: "local4",
    21: "local5",
    22: "local6",
    23: "local7",
}

SEVERITY_NAMES = {
    0: "Emergency",
    1: "Alert",
    2: "Critical",
    3: "Error",
    4: "Warning",
    5: "Notice",
    6: "Informational",
    7: "Debug",
}

SUSPICIOUS_PATTERNS = [
    (re.compile(r"failed\s+password", re.IGNORECASE), "Authentication failure"),
    (re.compile(r"invalid\s+user", re.IGNORECASE), "Invalid user attempts"),
    (re.compile(r"authentication\s+failure", re.IGNORECASE), "Authentication failure"),
    (
        re.compile(r"sudo:\s+authentication\s+failure", re.IGNORECASE),
        "Privileged auth failure",
    ),
    (
        re.compile(r"session\s+opened|session\s+closed", re.IGNORECASE),
        "Auth session activity",
    ),
    (re.compile(r"accepted\s+password", re.IGNORECASE), "Password login accepted"),
    (re.compile(r"root\s+login|root\s+user", re.IGNORECASE), "Root login activity"),
    (re.compile(r"useradd|usermod|passwd\s+", re.IGNORECASE), "Account management"),
    (re.compile(r"\bnmap\b|\bmasscan\b|\bsqlmap\b", re.IGNORECASE), "Recon tooling"),
    (re.compile(r"wget\s+http|curl\s+http", re.IGNORECASE), "Download tooling"),
    (
        re.compile(r"powershell|cmd\.exe|/bin/(sh|bash)", re.IGNORECASE),
        "Command execution",
    ),
    # Word-boundaried: bare "SSH-2.0" banners, "MalwareBytes" / "anti-ransomware
    # service" / "beacon frame" log lines were firing as malware indicators.
    (
        re.compile(r"\bransomware?\b|\bmalware\b|\bc2\b|\bbeacon(?:ing)?\b", re.IGNORECASE),
        "Malware indicator",
    ),
    # Anti-forensics / log tampering (ATT&CK T1070 Indicator Removal) — clearing
    # audit logs or stopping the logging daemon is a high-value IR signal.
    (
        re.compile(
            r"(audit\s+log|event\s+log|security\s+log|the\s+audit\s+log)\s+(was\s+)?cleared",
            re.IGNORECASE,
        ),
        "Log cleared (anti-forensics)",
    ),
    (
        re.compile(r"\beventid[=:\s]+1102\b|\b1102\b.*log\s+cleared", re.IGNORECASE),
        "Windows Security log cleared (EventID 1102)",
    ),
    (
        re.compile(
            r"auditd.{0,256}(halt|stopp|exiting)|stopping\s+(rsyslog|systemd-journald|auditd)|"
            r"audit.{0,256}daemon.{0,256}(stop|disabl)",
            re.IGNORECASE,
        ),
        "Logging daemon stopped (anti-forensics)",
    ),
    (
        re.compile(r"history\s+-c|unset\s+HISTFILE|HISTSIZE=0", re.IGNORECASE),
        "Shell history cleared (anti-forensics)",
    ),
]

FILE_NAME_RE = SuffixedRun(
    r"[\w\-.()\[\]/](?:[\w\-.()\[\]/]| (?! ))*",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|rar|7z|tar|gz|tgz|txt|csv|log|ps1|sh|bat|py|js|jar|apk|iso|img)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SyslogConversation:
    client_ip: str
    server_ip: str
    protocol: str
    server_port: int
    packets: int
    bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]


@dataclass(frozen=True)
class SyslogArtifact:
    kind: str
    detail: str
    src: str
    dst: str


@dataclass(frozen=True)
class SyslogAnomaly:
    title: str
    details: str
    severity: str


@dataclass(frozen=True)
class SyslogSummary:
    path: Path
    total_packets: int
    syslog_packets: int
    total_bytes: int
    total_messages: int
    unique_clients: int
    unique_servers: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    server_ports: Counter[int]
    protocol_counts: Counter[str]
    hostname_counts: Counter[str]
    appname_counts: Counter[str]
    procid_counts: Counter[str]
    msgid_counts: Counter[str]
    facility_counts: Counter[str]
    severity_counts: Counter[str]
    version_counts: Counter[str]
    request_counts: Counter[str]
    response_codes: Counter[str]
    plaintext_strings: Counter[str]
    file_artifacts: Counter[str]
    conversations: list[SyslogConversation]
    detections: list[dict[str, object]]
    anomalies: list[SyslogAnomaly]
    artifacts: list[SyslogArtifact]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    # The parsed messages in capture order (the first MAX_MESSAGES): time,
    # sender, receiver, facility, severity, host, app and text.
    messages: list[dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "total_packets": self.total_packets,
            "syslog_packets": self.syslog_packets,
            "total_bytes": self.total_bytes,
            "total_messages": self.total_messages,
            "unique_clients": self.unique_clients,
            "unique_servers": self.unique_servers,
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "server_ports": dict(self.server_ports),
            "protocol_counts": dict(self.protocol_counts),
            "hostname_counts": dict(self.hostname_counts),
            "appname_counts": dict(self.appname_counts),
            "procid_counts": dict(self.procid_counts),
            "msgid_counts": dict(self.msgid_counts),
            "facility_counts": dict(self.facility_counts),
            "severity_counts": dict(self.severity_counts),
            "version_counts": dict(self.version_counts),
            "request_counts": dict(self.request_counts),
            "response_codes": dict(self.response_codes),
            "plaintext_strings": dict(self.plaintext_strings),
            "file_artifacts": dict(self.file_artifacts),
            "conversations": [
                {
                    "client_ip": conv.client_ip,
                    "server_ip": conv.server_ip,
                    "protocol": conv.protocol,
                    "server_port": conv.server_port,
                    "packets": conv.packets,
                    "bytes": conv.bytes,
                    "first_seen": conv.first_seen,
                    "last_seen": conv.last_seen,
                }
                for conv in self.conversations
            ],
            "detections": list(self.detections),
            "anomalies": [
                {
                    "title": item.title,
                    "details": item.details,
                    "severity": item.severity,
                }
                for item in self.anomalies
            ],
            "artifacts": [
                {
                    "kind": item.kind,
                    "detail": item.detail,
                    "src": item.src,
                    "dst": item.dst,
                }
                for item in self.artifacts
            ],
            "errors": list(self.errors),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
            "messages": list(self.messages),
        }


def _lite_not_syslog(record: LitePacket) -> bool:
    """True when the packet loop certainly drops the record, read from its
    bytes: no TCP/UDP layer, or one off the syslog ports whose payload does
    not open with a PRI. That payload -- ``bytes(pkt[Raw])``, else
    ``bytes(transport.payload)`` -- runs from the payload's start on into any
    Ethernet padding either way. Anything else is decided by the scapy path."""
    l4 = record.lite_l4()
    if l4 is None:
        return True
    if l4 is UNSUPPORTED:
        return False
    sport, dport = l4[1], l4[2]
    if dport in SYSLOG_PORTS or (sport in SYSLOG_PORTS and dport >= 1024):
        return False
    if l4[5] < 0:
        return False  # scapy dissects the payload further: let it decide
    return not _PRI_RE.match(record.original[l4[5] :])


def is_text_message(message: str) -> bool:
    """True when ``message`` reads as text: at least 85% printable ASCII
    (tabs and line breaks included, trailing NULs ignored)."""
    body = (message or "").rstrip("\x00\r\n ")
    if not body:
        return False
    printable = sum(1 for ch in body if (" " <= ch < "\x7f") or ch in "\t\r\n")
    return printable >= 0.85 * len(body)


def _parse_syslog(text: str) -> dict[str, Optional[str]]:
    match_5424 = SYSLOG_5424_RE.match(text)
    if match_5424:
        pri, version, timestamp, hostname, appname, procid, msgid, message = (
            match_5424.groups()
        )
        return {
            "pri": pri,
            "version": version,
            "timestamp": timestamp,
            "hostname": hostname,
            "appname": appname,
            "procid": procid,
            "msgid": msgid,
            "message": message or "",
        }

    match_3164 = SYSLOG_3164_RE.match(text) or SYSLOG_3339_RE.match(text)
    if match_3164:
        pri, timestamp, hostname, message = match_3164.groups()
        rest: str = message or ""
        # RFC 3164 lets a sender omit HOSTNAME: then the token after the
        # timestamp is already the TAG ("robin: Hello" or "sshd[42]: ...").
        if SYSLOG_TAG_RE.match(hostname + (" " + rest if rest else "")) and (hostname.endswith(":") or "[" in hostname):
            rest, hostname = f"{hostname} {rest}".strip(), None
        appname = procid = None
        tag = SYSLOG_TAG_RE.match(rest)
        if tag:
            appname, procid = tag.group(1), tag.group(2)
        return {
            "pri": pri,
            "version": None,
            "timestamp": timestamp,
            "hostname": hostname,
            "appname": appname,
            "procid": procid,
            "msgid": None,
            "message": rest,
        }

    match_pri = SYSLOG_PRI_RE.match(text)
    if match_pri:
        return {
            "pri": match_pri.group(1),
            "version": None,
            "timestamp": None,
            "hostname": None,
            "appname": None,
            "procid": None,
            "msgid": None,
            "message": text,
        }

    return {
        "pri": None,
        "version": None,
        "timestamp": None,
        "hostname": None,
        "appname": None,
        "procid": None,
        "msgid": None,
        "message": text,
    }


@memoize_analysis
def analyze_syslog(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> SyslogSummary:
    errors: list[str] = []
    if TCP is None and UDP is None:
        errors.append(
            "Scapy TCP/UDP layers unavailable; install scapy for syslog analysis."
        )
        return SyslogSummary(
            path=path,
            total_packets=0,
            syslog_packets=0,
            total_bytes=0,
            total_messages=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            server_ports=Counter(),
            protocol_counts=Counter(),
            hostname_counts=Counter(),
            appname_counts=Counter(),
            procid_counts=Counter(),
            msgid_counts=Counter(),
            facility_counts=Counter(),
            severity_counts=Counter(),
            version_counts=Counter(),
            request_counts=Counter(),
            response_codes=Counter(),
            plaintext_strings=Counter(),
            file_artifacts=Counter(),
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
    syslog_packets = 0
    total_bytes = 0
    total_messages = 0
    messages: list[dict[str, object]] = []
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_ports: Counter[int] = Counter()
    protocol_counts: Counter[str] = Counter()

    hostname_counts: Counter[str] = Counter()
    appname_counts: Counter[str] = Counter()
    procid_counts: Counter[str] = Counter()
    msgid_counts: Counter[str] = Counter()
    facility_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    version_counts: Counter[str] = Counter()

    request_counts: Counter[str] = Counter()
    response_codes: Counter[str] = Counter()

    plaintext_strings: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    artifacts: list[SyslogArtifact] = []
    anomalies: list[SyslogAnomaly] = []
    detections: list[dict[str, object]] = []

    conversations: dict[tuple[str, str, str, int], SyslogConversation] = {}
    suspicious_counter: Counter[str] = Counter()
    message_cache: set[str] = set()

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len

            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if not src_ip or not dst_ip:
                continue

            if type(pkt) is LitePacket:
                if _lite_not_syslog(pkt):
                    continue
                pkt = pkt.materialize()

            proto = None
            sport = 0
            dport = 0
            payload = b""

            if TCP is not None and pkt.haslayer(TCP):  # type: ignore[truthy-bool]
                tcp = pkt[TCP]  # type: ignore[index]
                sport = int(getattr(tcp, "sport", 0) or 0)
                dport = int(getattr(tcp, "dport", 0) or 0)
                proto = "TCP"
                try:
                    payload = bytes(tcp.payload)
                except Exception:
                    payload = b""
            elif UDP is not None and pkt.haslayer(UDP):  # type: ignore[truthy-bool]
                udp = pkt[UDP]  # type: ignore[index]
                sport = int(getattr(udp, "sport", 0) or 0)
                dport = int(getattr(udp, "dport", 0) or 0)
                proto = "UDP"
                try:
                    payload = bytes(udp.payload)
                except Exception:
                    payload = b""
            else:
                continue

            if Raw is not None and pkt.haslayer(Raw):  # type: ignore[truthy-bool]
                try:
                    payload = bytes(pkt[Raw])  # type: ignore[index]
                except Exception:
                    pass

            if not payload:
                continue

            # Off the syslog ports the message must open with a PRI ("<13>");
            # a bare "<" matched every HTML/XML segment on port 80/443 and
            # counted it as a syslog message.
            is_syslog = dport in SYSLOG_PORTS or (sport in SYSLOG_PORTS and dport >= 1024)
            if not is_syslog and not _PRI_RE.match(payload):
                continue

            text = payload.decode("latin-1", errors="ignore").strip()
            if not text:
                continue

            syslog_packets += 1
            total_messages += 1

            ts = safe_float(getattr(pkt, "time", None))
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts

            if dport in SYSLOG_PORTS:
                client_ip = src_ip
                server_ip = dst_ip
                server_port = dport
            elif sport in SYSLOG_PORTS and dport >= 1024:
                client_ip = dst_ip
                server_ip = src_ip
                server_port = sport
            else:
                client_ip = src_ip
                server_ip = dst_ip
                server_port = dport

            client_counts[client_ip] += 1
            server_counts[server_ip] += 1
            server_ports[server_port] += 1
            protocol_counts[proto or "-"] += 1

            conv_key = (client_ip, server_ip, proto or "-", server_port)
            existing = conversations.get(conv_key)
            if existing is None:
                conversations[conv_key] = SyslogConversation(
                    client_ip=client_ip,
                    server_ip=server_ip,
                    protocol=proto or "-",
                    server_port=server_port,
                    packets=1,
                    bytes=pkt_len,
                    first_seen=ts,
                    last_seen=ts,
                )
            else:
                first_seen = existing.first_seen
                last_seen = existing.last_seen
                if ts is not None:
                    if first_seen is None or ts < first_seen:
                        first_seen = ts
                    if last_seen is None or ts > last_seen:
                        last_seen = ts
                conversations[conv_key] = SyslogConversation(
                    client_ip=existing.client_ip,
                    server_ip=existing.server_ip,
                    protocol=existing.protocol,
                    server_port=existing.server_port,
                    packets=existing.packets + 1,
                    bytes=existing.bytes + pkt_len,
                    first_seen=first_seen,
                    last_seen=last_seen,
                )

            parsed = _parse_syslog(text)
            pri_text = parsed.get("pri")
            facility = severity = None
            if pri_text and pri_text.isdigit() and int(pri_text) <= 191:
                pri_val = int(pri_text)
                facility = FACILITY_NAMES.get(pri_val // 8, f"facility_{pri_val // 8}")
                severity = SEVERITY_NAMES.get(pri_val % 8, f"severity_{pri_val % 8}")
                facility_counts[facility] += 1
                severity_counts[severity] += 1
                response_codes[severity] += 1
            if len(messages) < MAX_MESSAGES:
                messages.append({
                    "ts": ts, "src": client_ip, "dst": server_ip, "facility": facility,
                    "severity": severity, "pri": int(pri_text) % 8 if pri_text and pri_text.isdigit() and int(pri_text) <= 191 else None,
                    "hostname": parsed.get("hostname"), "appname": parsed.get("appname"),
                    "logged": parsed.get("timestamp"),
                    "message": (parsed.get("message") or text)[:MAX_MESSAGE_CHARS],
                })

            version = parsed.get("version")
            if version:
                version_counts[str(version)] += 1

            hostname = parsed.get("hostname")
            if hostname:
                hostname_counts[hostname] += 1

            appname = parsed.get("appname")
            if appname:
                appname_counts[appname] += 1
                request_counts[appname] += 1

            procid = parsed.get("procid")
            if procid:
                procid_counts[procid] += 1

            msgid = parsed.get("msgid")
            if msgid:
                msgid_counts[msgid] += 1

            message = parsed.get("message") or text
            # Binary payloads on a syslog port (fuzzing, padding, another
            # protocol) are not log messages: random bytes matched \bc2\b and
            # raised "Malware indicator" on 1,000 such packets.
            if message and is_text_message(message):
                if len(plaintext_strings) < 2000 or message in plaintext_strings:
                    plaintext_strings[message] += 1
                for match in FILE_NAME_RE.findall(message):
                    file_artifacts[match] += 1
                    if len(artifacts) < 200:
                        artifacts.append(
                            SyslogArtifact("file", match, client_ip, server_ip)
                        )

                for pattern, summary in SUSPICIOUS_PATTERNS:
                    if pattern.search(message):
                        suspicious_counter[summary] += 1

            for value in _extract_ascii_strings(payload):
                if len(plaintext_strings) < 2000 or value in plaintext_strings:
                    plaintext_strings[value] += 1

    except Exception as exc:
        errors.append(str(exc))

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    conversation_rows = sorted(
        conversations.values(),
        key=lambda item: (item.packets, item.bytes),
        reverse=True,
    )

    if suspicious_counter:
        for summary, count in suspicious_counter.most_common(10):
            # Log-tampering / anti-forensics is a high-confidence IR signal.
            severity = "high" if "anti-forensics" in summary or "cleared" in summary.lower() else "warning"
            detections.append(
                {
                    "severity": severity,
                    "summary": summary,
                    "details": f"Observed {count} occurrences in syslog messages.",
                }
            )

    for server_ip, count in server_counts.most_common(10):
        if _is_public_ip(server_ip) and count > 10:
            anomalies.append(
                SyslogAnomaly(
                    title="Syslog to public endpoint",
                    details=f"{server_ip} received {count} syslog messages.",
                    severity="MEDIUM",
                )
            )

    for client_ip, count in client_counts.most_common(5):
        if count >= 5000:
            anomalies.append(
                SyslogAnomaly(
                    title="High-volume syslog source",
                    details=f"{client_ip} sent {count} messages.",
                    severity="LOW",
                )
            )

    _high_sev = (
        int(severity_counts.get("Emergency", 0) or 0)
        + int(severity_counts.get("Alert", 0) or 0)
        + int(severity_counts.get("Critical", 0) or 0)
    )
    if _high_sev:
        # Routine infrastructure (link flaps, daemon restarts) legitimately
        # emits Critical/Alert/Emergency, so this is context (LOW), not a HIGH
        # alert on its own -- the real high-value syslog signals are the
        # log-cleared / anti-forensics patterns handled separately at HIGH.
        anomalies.append(
            SyslogAnomaly(
                title="Critical/Alert/Emergency syslog events",
                details=(
                    f"{_high_sev} Critical/Alert/Emergency event(s) observed "
                    f"(Emergency={int(severity_counts.get('Emergency', 0) or 0)}, "
                    f"Alert={int(severity_counts.get('Alert', 0) or 0)}, "
                    f"Critical={int(severity_counts.get('Critical', 0) or 0)}); "
                    "review against expected device health."
                ),
                severity="LOW",
            )
        )

    for value in list(file_artifacts.keys())[:30]:
        if len(artifacts) >= 200:
            break
        if value not in message_cache:
            message_cache.add(value)
            artifacts.append(SyslogArtifact("file", value, "-", "-"))

    return SyslogSummary(
        path=path,
        total_packets=total_packets,
        syslog_packets=syslog_packets,
        total_bytes=total_bytes,
        total_messages=total_messages,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        server_ports=server_ports,
        protocol_counts=protocol_counts,
        hostname_counts=hostname_counts,
        appname_counts=appname_counts,
        procid_counts=procid_counts,
        msgid_counts=msgid_counts,
        facility_counts=facility_counts,
        severity_counts=severity_counts,
        version_counts=version_counts,
        request_counts=request_counts,
        response_codes=response_codes,
        plaintext_strings=plaintext_strings,
        file_artifacts=file_artifacts,
        conversations=conversation_rows,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        messages=messages,
    )
