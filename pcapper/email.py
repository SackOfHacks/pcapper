from __future__ import annotations

import base64
import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Iterable, Optional

from .device_detection import device_fingerprints_from_text
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import iter_packets
from .textscan import SuffixedRun
from .utils import (
    memoize_analysis,
    beacon_score,
    extract_packet_endpoints,
    is_private_ip,
    is_public_ip,
    packet_length,
    safe_float,
)

try:
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    IPv6 = None  # type: ignore


SMTP_PORTS = {25, 465, 587, 2525}
POP3_PORTS = {110, 995}
IMAP_PORTS = {143, 993}
MAIL_PORTS = SMTP_PORTS | POP3_PORTS | IMAP_PORTS
MAX_EMAIL_STREAMS = 50_000
MAX_EMAIL_LINE_BUFFER_BYTES = 64 * 1024
MAX_EMAIL_TOTAL_LINE_BUFFER_BYTES = 32 * 1024 * 1024
MAX_EMAIL_MIME_BYTES_PER_MESSAGE = 4 * 1024 * 1024
MAX_EMAIL_TOTAL_MIME_BYTES = 64 * 1024 * 1024
MAX_EMAIL_MIME_LINES_PER_MESSAGE = 100_000
MAX_EMAIL_TOTAL_MIME_LINES = 250_000

# RFC 5321 limits: 254 characters an address, 253 (so 127 labels) a domain.
EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-]{1,254}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63})")
DOMAIN_RE = re.compile(r"\b([A-Za-z0-9-]{1,63}\.){1,127}[A-Za-z]{2,63}\b")
HELO_HOST_RE = re.compile(r"^(?:HELO|EHLO)\s+(\S+)", re.IGNORECASE)
SUBJECT_RE = re.compile(r"^Subject:\s*(.+)$", re.IGNORECASE)
FROM_RE = re.compile(r"^From:\s*(.+)$", re.IGNORECASE)
TO_RE = re.compile(r"^(?:To|Cc|Bcc):\s*(.+)$", re.IGNORECASE)
MESSAGE_ID_RE = re.compile(r"^Message-ID:\s*<?([^>\s]+)>?$", re.IGNORECASE)
AUTH_RE = re.compile(r"^AUTH\s+([A-Za-z0-9_-]+)\s*(.*)$", re.IGNORECASE)
SMTP_RESPONSE_RE = re.compile(r"^(\d{3})(?:\s|$)")
IMAP_LINE_RE = re.compile(r"^([A-Za-z0-9._-]+)\s+([A-Za-z]+)\s*(.*)$")
IMAP_STATUS_RE = re.compile(r"^[A-Za-z0-9._-]+\s+(OK|NO|BAD)\b", re.IGNORECASE)
POP3_STATUS_RE = re.compile(r"^(\+OK|-ERR)\b", re.IGNORECASE)
FILE_NAME_RE = SuffixedRun(
    r"[\w\-.()\[\]/](?:[\w\-.()\[\]/]| (?! ))*",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|rar|7z|tar|gz|tgz|txt|csv|log|ps1|sh|bat|py|js|jar|apk|iso|img|eml|msg)\b",
    re.IGNORECASE,
)
ATTACHMENT_RE = re.compile(r'filename\*?="?([^";\r\n]+)', re.IGNORECASE)
NAME_RE = re.compile(r'name="?([^";\r\n]+)', re.IGNORECASE)
USER_RE = re.compile(
    r"\b(?:user|username|login|account|uid|screenname)\b\s*[:=]\s*([^\s&;,]{1,128})",
    re.IGNORECASE,
)
PASS_RE = re.compile(
    r"\b(?:pass|password|pwd)\b\s*[:=]\s*([^\s&;,]{1,128})", re.IGNORECASE
)
SECRET_RE = re.compile(
    r"\b(?:secret|token|apikey|api_key|api-key|session|sessionid|auth|authorization)\b\s*[:=]\s*([^\s&;,]{3,256})",
    re.IGNORECASE,
)
# "AUTH=PLAIN", "AUTH=LOGIN", "AUTH=XAOL-UAS-MB": a server advertising its
# SASL mechanisms (SMTP EHLO, IMAP CAPABILITY), which SECRET_RE's "auth="
# would otherwise read as a secret.
_SASL_MECHANISM_RE = re.compile(r"[A-Z][A-Z0-9_-]{1,39}")

# --- Forensic header / content extraction (threat-hunt / IR additions) -----
# Email-authentication results. Authentication-Results / ARC headers carry
# spf=, dkim= and dmarc= verdicts; a fail/softfail/none on a message claiming
# to be from a trusted brand is a primary spoofing/phishing/BEC signal.
AUTH_RESULT_TOKEN_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*([A-Za-z]+)", re.IGNORECASE
)
RECEIVED_SPF_RE = re.compile(r"^Received-SPF:\s*([A-Za-z]+)", re.IGNORECASE)
RETURN_PATH_RE = re.compile(r"^Return-Path:\s*(?:<\s*)?([^>\s]+)\s*>?", re.IGNORECASE)
REPLY_TO_RE = re.compile(r"^Reply-To:\s*(.+)$", re.IGNORECASE)
# Mail-client / sender software fingerprint (forensic context; malspam toolkits
# such as PHPMailer/mass-mailers leave recognizable X-Mailer strings).
X_MAILER_RE = re.compile(r"^(?:X-Mailer|X-Mimeole):\s*(.+)$", re.IGNORECASE)
USER_AGENT_HDR_RE = re.compile(r"^User-Agent:\s*(.+)$", re.IGNORECASE)
# Originating-IP family — the true client IP a relay recorded.
X_ORIGINATING_IP_RE = re.compile(
    r"^X-(?:Originating|Sender|Source|Originated)-IP:\s*(?:\[\s*)?([0-9A-Fa-f:.]+)\s*\]?",
    re.IGNORECASE,
)
# First public/private IP recorded in a "Received: from ... [ip]" hop.
RECEIVED_FROM_IP_RE = re.compile(
    r"^Received:\s+from\b.*?[\[(]\s*((?:\d{1,3}\.){3}\d{1,3})\s*[\])]",
    re.IGNORECASE,
)
# SMTP envelope sender (compared against the displayed From: header).
MAIL_FROM_ADDR_RE = re.compile(r"MAIL\s+FROM:\s*(?:<\s*)?([^>\s]*)\s*>?", re.IGNORECASE)
# URLs in message bodies — phishing links are primary IOCs.
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]}]+", re.IGNORECASE)
IP_LITERAL_URL_RE = re.compile(r"^https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", re.IGNORECASE)
# Common link-shorteners abused to mask phishing destinations.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "bl.ink",
    "lnkd.in", "trib.al", "soo.gd", "shor.by",
}
# Verdicts that indicate the message failed (or was not covered by) an
# anti-spoofing control. "neutral" is intentionally NOT treated as a failure.
AUTH_FAIL_VERDICTS = {"fail", "softfail", "none", "temperror", "permerror", "hardfail"}

SUSPICIOUS_SUBJECT_RE = re.compile(
    r"invoice|payment|wire|urgent|action required|verify account|password reset|gift card|bank transfer|mfa",
    re.IGNORECASE,
)
SUSPICIOUS_CONTENT_RE = [
    (
        re.compile(r"powershell|cmd\.exe|wmic|winrs", re.IGNORECASE),
        "Command execution tooling",
    ),
    (
        re.compile(r"mimikatz|cobalt|beacon|meterpreter", re.IGNORECASE),
        "Malware tooling",
    ),
    (
        # `at\s+` matched the English word "at " in any message body; restrict to
        # the remote-scheduling `at \\host` lateral-movement invocation.
        re.compile(r"rundll32|regsvr32|schtasks|\bat\s+\\\\", re.IGNORECASE),
        "Execution/persistence tooling",
    ),
    (re.compile(r"nmap|masscan|sqlmap", re.IGNORECASE), "Recon tooling"),
]
RISKY_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".bat",
    ".cmd",
    ".ps1",
    ".hta",
    ".jar",
    ".lnk",
    ".iso",
    ".img",
    ".docm",
    ".xlsm",
    ".pptm",
}

MAIL_TEXT_CUES = (
    "mail from:",
    "rcpt to:",
    "subject:",
    "message-id:",
    "from:",
    "to:",
    "pop3",
    "imap",
    "smtp",
    "auth login",
    "content-disposition: attachment",
)

HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
HTTP_REQUEST_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d", re.IGNORECASE
)
HTTP_HOST_RE = re.compile(r"^Host:\s*([^\s:]+)", re.IGNORECASE)
HTTP_REFERER_RE = re.compile(r"^Referer:\s*(\S+)", re.IGNORECASE)
HTTP_UA_RE = re.compile(r"^User-Agent:\s*(.+)$", re.IGNORECASE)
WEBMAIL_PROVIDER_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("Gmail", ("mail.google.com", "gmail.com", "googlemail.com")),
    (
        "Microsoft/Outlook",
        (
            "outlook.live.com",
            "outlook.office.com",
            "office365.com",
            "outlook.com",
            "hotmail.com",
            "live.com",
            "microsoftonline.com",
        ),
    ),
    ("Yahoo Mail", ("mail.yahoo.com", "yahoo.com", "ymail.com")),
    ("Proton Mail", ("mail.proton.me", "protonmail.com", "proton.me")),
    ("Zoho Mail", ("mail.zoho.com", "zoho.com")),
    ("AOL Mail", ("mail.aol.com", "aol.com")),
    ("iCloud Mail", ("icloud.com", "me.com", "mac.com")),
    ("Yandex Mail", ("mail.yandex.com", "yandex.com", "yandex.ru")),
    ("GMX/Web.de", ("gmx.com", "web.de", "gmx.net")),
    ("Fastmail", ("fastmail.com", "fastmail.fm")),
    ("Tutanota", ("mail.tutanota.com", "tutanota.com")),
    ("Roundcube", ("roundcube",)),
    ("SquirrelMail", ("squirrelmail",)),
    ("Horde", ("horde",)),
    ("Zimbra", ("zimbra",)),
    ("RainLoop", ("rainloop",)),
    ("Atmail", ("atmail",)),
]
WEBMAIL_PATH_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    (
        "Login",
        ("/login", "/signin", "/auth", "/owa/auth", "/account/login", "/session"),
    ),
    ("Inbox", ("/inbox", "/mail", "/messages", "/mailbox")),
    ("Compose", ("/compose", "/send", "/newmessage", "/mail/compose")),
    ("Attachment", ("/attachment", "/download", "/upload", "attachment", "filename=")),
    ("API", ("/api/", "/ews/", "/mapi/", "/autodiscover", "/activesync", "/graphql")),
]


@dataclass(frozen=True)
class EmailConversation:
    client_ip: str
    server_ip: str
    protocol: str
    server_port: int
    packets: int
    bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]


@dataclass(frozen=True)
class EmailArtifact:
    kind: str
    detail: str
    src: str
    dst: str
    packet: int | None = None


@dataclass(frozen=True)
class EmailTimelineEvent:
    ts: Optional[float]
    protocol: str
    direction: str
    stage: str
    action: str
    detail: str
    src: str
    dst: str
    packet: int | None = None


@dataclass(frozen=True)
class EmailSummary:
    path: Path
    total_packets: int
    email_packets: int
    total_bytes: int
    total_messages: int
    unique_clients: int
    unique_servers: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    server_ports: Counter[int]
    protocol_counts: Counter[str]
    email_counts: Counter[str]
    from_counts: Counter[str]
    to_counts: Counter[str]
    subject_counts: Counter[str]
    username_counts: Counter[str]
    password_counts: Counter[str]
    secret_counts: Counter[str]
    auth_methods: Counter[str]
    smtp_command_counts: Counter[str]
    imap_command_counts: Counter[str]
    pop3_command_counts: Counter[str]
    response_counts: Counter[str]
    webmail_provider_counts: Counter[str]
    webmail_host_counts: Counter[str]
    webmail_page_counts: Counter[str]
    webmail_action_counts: Counter[str]
    attachment_counts: Counter[str]
    message_id_counts: Counter[str]
    auth_result_counts: Counter[str]
    originating_ip_counts: Counter[str]
    mailer_counts: Counter[str]
    url_counts: Counter[str]
    hostname_counts: Counter[str]
    domain_counts: Counter[str]
    auth_failure_ip_counts: Counter[str]
    auth_success_ip_counts: Counter[str]
    plaintext_strings: Counter[str]
    conversations: list[EmailConversation]
    detections: list[dict[str, object]]
    anomalies: list[dict[str, object]]
    artifacts: list[EmailArtifact]
    timeline_events: list[EmailTimelineEvent]
    deterministic_checks: dict[str, list[str]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "total_packets": self.total_packets,
            "email_packets": self.email_packets,
            "total_bytes": self.total_bytes,
            "total_messages": self.total_messages,
            "unique_clients": self.unique_clients,
            "unique_servers": self.unique_servers,
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "server_ports": dict(self.server_ports),
            "protocol_counts": dict(self.protocol_counts),
            "email_counts": dict(self.email_counts),
            "from_counts": dict(self.from_counts),
            "to_counts": dict(self.to_counts),
            "subject_counts": dict(self.subject_counts),
            "username_counts": dict(self.username_counts),
            "password_counts": dict(self.password_counts),
            "secret_counts": dict(self.secret_counts),
            "auth_methods": dict(self.auth_methods),
            "smtp_command_counts": dict(self.smtp_command_counts),
            "imap_command_counts": dict(self.imap_command_counts),
            "pop3_command_counts": dict(self.pop3_command_counts),
            "response_counts": dict(self.response_counts),
            "webmail_provider_counts": dict(self.webmail_provider_counts),
            "webmail_host_counts": dict(self.webmail_host_counts),
            "webmail_page_counts": dict(self.webmail_page_counts),
            "webmail_action_counts": dict(self.webmail_action_counts),
            "attachment_counts": dict(self.attachment_counts),
            "message_id_counts": dict(self.message_id_counts),
            "auth_result_counts": dict(self.auth_result_counts),
            "originating_ip_counts": dict(self.originating_ip_counts),
            "mailer_counts": dict(self.mailer_counts),
            "url_counts": dict(self.url_counts),
            "hostname_counts": dict(self.hostname_counts),
            "domain_counts": dict(self.domain_counts),
            "auth_failure_ip_counts": dict(self.auth_failure_ip_counts),
            "auth_success_ip_counts": dict(self.auth_success_ip_counts),
            "plaintext_strings": dict(self.plaintext_strings),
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
            "anomalies": list(self.anomalies),
            "artifacts": [
                {
                    "kind": item.kind,
                    "detail": item.detail,
                    "src": item.src,
                    "dst": item.dst,
                    "packet": item.packet,
                }
                for item in self.artifacts
            ],
            "timeline_events": [
                {
                    "ts": item.ts,
                    "protocol": item.protocol,
                    "direction": item.direction,
                    "stage": item.stage,
                    "action": item.action,
                    "detail": item.detail,
                    "src": item.src,
                    "dst": item.dst,
                    "packet": item.packet,
                }
                for item in self.timeline_events
            ],
            "deterministic_checks": {
                k: list(v) for k, v in self.deterministic_checks.items()
            },
            "errors": list(self.errors),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
        }


def _readable_text(payload: bytes) -> str:
    try:
        return payload.decode("latin-1", errors="ignore")
    except Exception:
        return ""


def _looks_like_mail_text(text: str) -> bool:
    lowered = text.lower()
    cue_hits = sum(1 for cue in MAIL_TEXT_CUES if cue in lowered)
    if cue_hits >= 1:
        return True
    return bool(("subject:" in lowered or "auth " in lowered) and EMAIL_RE.search(text))


def _extract_http_context(text: str) -> dict[str, str]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return {}
    first_line = lines[0]
    context: dict[str, str] = {"request_line": first_line}
    req_match = HTTP_REQUEST_RE.match(first_line)
    if req_match:
        context["method"] = req_match.group(1).upper()
        context["uri"] = req_match.group(2)
    for line in lines[1:40]:
        host_match = HTTP_HOST_RE.match(line)
        if host_match and "host" not in context:
            context["host"] = host_match.group(1).strip().lower()
            continue
        ref_match = HTTP_REFERER_RE.match(line)
        if ref_match and "referer" not in context:
            context["referer"] = ref_match.group(1).strip()
            continue
        ua_match = HTTP_UA_RE.match(line)
        if ua_match and "user_agent" not in context:
            context["user_agent"] = ua_match.group(1).strip()
    return context


def _webmail_provider_from_host(host: str) -> str:
    host_value = (host or "").lower().strip()
    if not host_value:
        return ""
    for provider, patterns in WEBMAIL_PROVIDER_PATTERNS:
        for pattern in patterns:
            check = str(pattern).lower()
            if check in host_value:
                return provider
    return ""


def _webmail_pages_from_uri(uri: str) -> list[str]:
    uri_value = (uri or "").lower().strip()
    if not uri_value:
        return []
    pages: list[str] = []
    for label, tokens in WEBMAIL_PATH_KEYWORDS:
        if any(token in uri_value for token in tokens):
            pages.append(label)
    return pages


def _detect_webmail_context(text: str) -> dict[str, object] | None:
    context = _extract_http_context(text)
    host = str(context.get("host", "")).lower().strip()
    uri = str(context.get("uri", "")).strip()
    referer = str(context.get("referer", "")).strip().lower()
    request_line = str(context.get("request_line", ""))
    user_agent = str(context.get("user_agent", ""))
    provider = _webmail_provider_from_host(host)
    pages = _webmail_pages_from_uri(uri)

    host_hit = bool(provider) or (
        host
        and any(
            token in host
            for token in (
                "mail.",
                "webmail",
                "roundcube",
                "squirrelmail",
                "zimbra",
                "horde",
                "rainloop",
                "owa",
            )
        )
    )
    # NOTE: `pages` (from WEBMAIL_PATH_KEYWORDS) deliberately does NOT classify a
    # packet as webmail on its own — it includes generic paths like /download,
    # /login and /api/ that any website has, so a plain software-download URL
    # (e.g. /download/foo.tar.gz) would otherwise be flagged as webmail and its
    # URL mined for "attachments". Classification requires a webmail-SPECIFIC
    # URI; `pages` is used only to label the action once webmail is established.
    uri_hit = any(
        token in uri.lower()
        for token in (
            "/owa/",
            "/ews/",
            "/webmail",
            "/roundcube",
            "/squirrelmail",
            "/zimbra",
            "/mail/",
        )
    )
    referer_hit = any(
        token in referer
        for token in (
            "mail.",
            "webmail",
            "/owa/",
            "/mail",
            "/roundcube",
            "/zimbra",
            "/horde",
        )
    )
    ua_hit = "outlook" in user_agent.lower() and "http" in request_line.lower()

    if not (host_hit or uri_hit or referer_hit or ua_hit):
        return None

    method = str(context.get("method", "")).upper()
    actions: list[str] = []
    if method:
        actions.append(method)
    for page in pages:
        actions.append(page)
    if not actions and host_hit:
        actions.append("Browse")
    return {
        "provider": provider or "Generic Webmail",
        "host": host or "-",
        "uri": uri or "-",
        "request_line": request_line or "-",
        "method": method or "-",
        "pages": pages,
        "actions": actions,
        "user_agent": user_agent,
    }


def _protocol_from_ports_or_text(sport: int, dport: int, text: str) -> str:
    if sport in SMTP_PORTS or dport in SMTP_PORTS:
        return "SMTP"
    if sport in POP3_PORTS or dport in POP3_PORTS:
        return "POP3"
    if sport in IMAP_PORTS or dport in IMAP_PORTS:
        return "IMAP"
    upper = text.upper()
    if any(
        token in upper
        for token in ("MAIL FROM", "RCPT TO", "HELO", "EHLO", "STARTTLS", "AUTH")
    ):
        return "SMTP"
    if " LOGIN " in upper or " FETCH " in upper or " UID " in upper:
        return "IMAP"
    if "USER " in upper or "PASS " in upper or "+OK" in upper or "-ERR" in upper:
        return "POP3"
    return "MAIL-OTHER"


def _lite_not_email(record: LitePacket) -> bool:
    """True when the record is certainly not mail, read from its bytes: no
    TCP layer, no payload at all, or a segment off the mail ports whose text
    neither reads like mail nor like webmail. The text is the payload and any
    padding behind it, as ``bytes(tcp.payload)`` gives it to the scapy path;
    a check that raises leaves the record to that path."""
    l4 = record.lite_l4()
    if l4 is None:
        return True
    if l4 is UNSUPPORTED:
        return False
    if not l4[0]:
        return True  # UDP only: getlayer(TCP) finds nothing
    if l4[5] < 0:
        return False  # scapy dissects the payload further: let it decide
    payload = record.original[l4[7] :]
    if not payload:
        return True
    if l4[1] in MAIL_PORTS or l4[2] in MAIL_PORTS:
        return False
    try:
        text = _readable_text(payload)
        return _detect_webmail_context(text) is None and not _looks_like_mail_text(text)
    except Exception:  # noqa: BLE001
        return False


def _is_client_to_server(sport: int, dport: int, text: str) -> bool:
    if dport in MAIL_PORTS:
        return True
    if sport in MAIL_PORTS:
        return False
    line = (text.splitlines()[0] if text.splitlines() else "").strip()
    upper = line.upper()
    if SMTP_RESPONSE_RE.match(line):
        return False
    if POP3_STATUS_RE.match(line):
        return False
    if IMAP_STATUS_RE.match(line):
        return False
    if upper.startswith(
        ("MAIL FROM", "RCPT TO", "HELO", "EHLO", "AUTH ", "USER ", "PASS ")
    ):
        return True
    return True


def _safe_b64decode(value: str) -> str:
    token = value.strip()
    if not token:
        return ""
    try:
        raw = base64.b64decode(token.encode("ascii"), validate=False)
    except Exception:
        return ""
    if not raw:
        return ""
    text = raw.decode("utf-8", errors="ignore").replace("\x00", " ").strip()
    return text


def _looks_reasonable_credential(value: str, max_len: int = 128) -> bool:
    token = str(value or "").strip()
    if not token or len(token) > max_len:
        return False
    if any(ch in token for ch in ("\r", "\n", "\t")):
        return False
    printable = sum(1 for ch in token if ch.isprintable())
    if printable < len(token):
        return False
    return True


def _looks_human_text(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    if len(text) > 240:
        text = text[:240]
    printable = sum(1 for ch in text if ch.isprintable())
    if printable < max(1, int(len(text) * 0.9)):
        return False
    alpha = sum(1 for ch in text if ch.isalpha())
    return alpha >= 3


def _looks_base64_blob(value: str) -> bool:
    token = str(value or "").strip()
    if len(token) < 40:
        return False
    if " " in token:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9+/=]{40,}", token))


def _is_qp_artifact(token: str) -> bool:
    """True when a captured credential token is nothing but quoted-printable
    noise. A QP body encodes a literal '=' as '=3D'; when PASS_RE/SECRET_RE
    consume the '=' as the key/value separator, the leftover '3D' (optionally
    repeated, e.g. '3D=3D') is captured as a bogus password. Drop those —
    real creds recovered from the base64 AUTH path are unaffected."""
    if token in {"=", "=3D"}:
        return True
    # Nothing left once the quoted-printable escapes go: "=0D" (CR), "=20=0A".
    if not re.sub(r"=[0-9A-Fa-f]{2}|=", "", token).strip():
        return True
    return bool(re.fullmatch(r"(?:3D)(?:=?3D)*", token, re.IGNORECASE))


def _extract_pair_tokens(
    text: str,
    username_counts: Counter[str],
    password_counts: Counter[str],
    secret_counts: Counter[str],
) -> None:
    for user in USER_RE.findall(text):
        token = user.strip()
        if token and not _is_qp_artifact(token):
            username_counts[token] += 1
    for password in PASS_RE.findall(text):
        token = password.strip()
        if token and not _is_qp_artifact(token):
            password_counts[token] += 1
            secret_counts[token] += 1
    for match in SECRET_RE.finditer(text):
        token = match.group(1).strip()
        key = text[match.start() : match.start(1)].rstrip(" \t:=").lower()
        if key == "auth" and _SASL_MECHANISM_RE.fullmatch(token):
            continue
        if token and not _is_qp_artifact(token):
            secret_counts[token] += 1


def _parse_mime_message(mime_text: str) -> dict[str, object]:
    result: dict[str, object] = {
        "subject": "",
        "from": "",
        "to": "",
        "message_id": "",
        "emails": set(),
        "attachments": [],
        "body_lines": [],
        "errors": [],
    }
    if not mime_text or not mime_text.strip():
        return result
    try:
        raw = mime_text.encode("utf-8", errors="ignore")
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:
        result["errors"] = [f"MIME parse failed: {type(exc).__name__}: {exc}"]
        return result

    def _add_emails(value: str) -> None:
        for addr in EMAIL_RE.findall(str(value or "")):
            if isinstance(result.get("emails"), set):
                result["emails"].add(addr)  # type: ignore[union-attr]

    subject = str(msg.get("Subject", "") or "").strip()
    from_value = str(msg.get("From", "") or "").strip()
    to_value = " ".join(
        str(msg.get(name, "") or "").strip() for name in ("To", "Cc", "Bcc")
    ).strip()
    message_id = str(msg.get("Message-ID", "") or "").strip("<> ")
    result["subject"] = subject
    result["from"] = from_value
    result["to"] = to_value
    result["message_id"] = message_id
    _add_emails(subject)
    _add_emails(from_value)
    _add_emails(to_value)

    attachments: list[dict[str, object]] = []
    body_lines: list[str] = []
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        ctype = str(part.get_content_type() or "").lower()
        cdisp = str(part.get_content_disposition() or "").lower()
        filename = str(part.get_filename() or "").strip()
        if not filename:
            filename = str(part.get_param("name", header="content-type") or "").strip()
        payload_bytes: bytes = b""
        try:
            decoded = part.get_payload(decode=True)
            if isinstance(decoded, bytes):
                payload_bytes = decoded
            elif decoded is None:
                fallback = part.get_payload()
                if isinstance(fallback, str):
                    payload_bytes = fallback.encode("utf-8", errors="ignore")
        except Exception:
            payload_bytes = b""
        payload_size = len(payload_bytes)

        is_attachment = bool(filename) or cdisp == "attachment"
        if is_attachment:
            att_name = filename or f"part-{len(attachments) + 1}"
            sha256 = hashlib.sha256(payload_bytes).hexdigest() if payload_bytes else ""
            attachments.append(
                {
                    "filename": att_name,
                    "content_type": ctype or "-",
                    "size": payload_size,
                    "sha256": sha256,
                }
            )

        if ctype.startswith("text/") and len(body_lines) < 24:
            text_payload = ""
            try:
                text_payload = part.get_content()
            except Exception:
                if payload_bytes:
                    text_payload = payload_bytes.decode("utf-8", errors="ignore")
            if text_payload:
                for line in str(text_payload).splitlines():
                    line_text = line.strip()
                    if not line_text:
                        continue
                    _add_emails(line_text)
                    if (
                        len(body_lines) < 24
                        and _looks_human_text(line_text)
                        and not _looks_base64_blob(line_text)
                    ):
                        body_lines.append(line_text[:220])
    result["attachments"] = attachments
    result["body_lines"] = body_lines
    return result


def _from_header_address(value: str) -> str:
    """Best-effort extraction of the actual mailbox from a From/Sender header
    value (``"Display Name" <user@dom>`` -> ``user@dom``)."""
    text = str(value or "")
    angle = re.search(r"<\s*([^<>\s][^<>\s@]*@[^<>\s]+)\s*>", text)
    if angle:
        return angle.group(1).strip().lower()
    found = EMAIL_RE.findall(text)
    return found[0].strip().lower() if found else ""


def _from_display_name_spoof(value: str) -> Optional[str]:
    """Return a spoofed brand address when a From: display name *contains* an
    email/domain that differs from the real mailbox — a classic phishing/BEC
    lure (``From: "billing@paypal.com" <attacker@evil.ru>``)."""
    text = str(value or "")
    real = _from_header_address(text)
    if not real:
        return None
    # Display name is everything before the <real@addr> token.
    display = re.split(r"<[^<>]*>", text)[0]
    real_domain = real.split("@")[-1]
    for addr in EMAIL_RE.findall(display):
        if addr.strip().lower() != real and addr.split("@")[-1].lower() != real_domain:
            return f"display '{addr.strip()}' vs actual <{real}>"
    return None


_DOUBLE_EXT_LURE_RE = re.compile(
    r"\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|jpeg|png|htm|html|zip|csv|rtf)"
    r"\.(?:exe|scr|com|pif|cpl|bat|cmd|ps1|vbs|js|jse|wsf|hta|jar|lnk)\s*$",
    re.IGNORECASE,
)


def _attachment_risk(filename: str, content_type: str = "") -> Optional[str]:
    """Classify a MIME attachment for malspam-style payload-delivery risk and
    return a short reason, or None when it is unremarkable."""
    name = (filename or "").strip().strip("\"'").lower()
    if not name or "." not in name:
        return None
    if _DOUBLE_EXT_LURE_RE.search(name):
        return "double-extension lure (benign name hiding an executable)"
    ext = "." + name.rsplit(".", 1)[-1]
    if ext in RISKY_EXTENSIONS:
        return f"executable/script/container extension ({ext})"
    return None


def _classify_url(url: str) -> list[str]:
    """Return phishing/IOC reason tags for a URL found in a message body."""
    reasons: list[str] = []
    lowered = url.lower()
    if IP_LITERAL_URL_RE.match(url):
        reasons.append("IP-literal host (no domain)")
    host = re.sub(r"^https?://", "", lowered).split("/")[0].split(":")[0].strip("[]")
    host = host.split("@")[-1]  # strip any userinfo
    if host in URL_SHORTENERS:
        reasons.append(f"link shortener ({host})")
    if "xn--" in host:
        reasons.append("punycode/IDN host (possible homograph)")
    # NB: do NOT flag on label depth — multi-label ccTLDs (.ac.uk, .co.uk,
    # .com.au) and CDN/tracking hosts routinely have 4+ labels, so a depth
    # heuristic produces constant false positives on legitimate mail.
    return reasons


@memoize_analysis
def analyze_email(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> EmailSummary:
    errors: list[str] = []
    if TCP is None:
        errors.append("Scapy TCP layers unavailable; install scapy for email analysis.")
        return EmailSummary(
            path=path,
            total_packets=0,
            email_packets=0,
            total_bytes=0,
            total_messages=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            server_ports=Counter(),
            protocol_counts=Counter(),
            email_counts=Counter(),
            from_counts=Counter(),
            to_counts=Counter(),
            subject_counts=Counter(),
            username_counts=Counter(),
            password_counts=Counter(),
            secret_counts=Counter(),
            auth_methods=Counter(),
            smtp_command_counts=Counter(),
            imap_command_counts=Counter(),
            pop3_command_counts=Counter(),
            response_counts=Counter(),
            webmail_provider_counts=Counter(),
            webmail_host_counts=Counter(),
            webmail_page_counts=Counter(),
            webmail_action_counts=Counter(),
            attachment_counts=Counter(),
            message_id_counts=Counter(),
            auth_result_counts=Counter(),
            originating_ip_counts=Counter(),
            mailer_counts=Counter(),
            url_counts=Counter(),
            hostname_counts=Counter(),
            domain_counts=Counter(),
            auth_failure_ip_counts=Counter(),
            auth_success_ip_counts=Counter(),
            plaintext_strings=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            timeline_events=[],
            deterministic_checks={},
            errors=errors,
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    email_packets = 0
    total_bytes = 0
    total_messages = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_ports: Counter[int] = Counter()
    protocol_counts: Counter[str] = Counter()
    email_counts: Counter[str] = Counter()
    from_counts: Counter[str] = Counter()
    to_counts: Counter[str] = Counter()
    subject_counts: Counter[str] = Counter()
    username_counts: Counter[str] = Counter()
    password_counts: Counter[str] = Counter()
    secret_counts: Counter[str] = Counter()
    auth_methods: Counter[str] = Counter()
    smtp_command_counts: Counter[str] = Counter()
    imap_command_counts: Counter[str] = Counter()
    pop3_command_counts: Counter[str] = Counter()
    response_counts: Counter[str] = Counter()
    webmail_provider_counts: Counter[str] = Counter()
    webmail_host_counts: Counter[str] = Counter()
    webmail_page_counts: Counter[str] = Counter()
    webmail_action_counts: Counter[str] = Counter()
    attachment_counts: Counter[str] = Counter()
    message_id_counts: Counter[str] = Counter()
    auth_result_counts: Counter[str] = Counter()
    originating_ip_counts: Counter[str] = Counter()
    mailer_counts: Counter[str] = Counter()
    url_counts: Counter[str] = Counter()
    hostname_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    plaintext_strings: Counter[str] = Counter()

    conv_map: dict[tuple[str, str, str, int], dict[str, object]] = {}
    artifacts: list[EmailArtifact] = []
    timeline_events: list[EmailTimelineEvent] = []
    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []

    seen_device_artifacts: set[str] = set()
    seen_mime_messages: set[str] = set()
    seen_forensic_markers: set[str] = set()
    client_server_fanout: dict[str, set[str]] = defaultdict(set)
    auth_failures_by_client: Counter[str] = Counter()
    auth_success_by_client: Counter[str] = Counter()
    bytes_by_client_server: Counter[tuple[str, str]] = Counter()
    flow_times: dict[tuple[str, str], list[float]] = defaultdict(list)
    vrfy_expn_by_client: Counter[str] = Counter()
    stream_state: dict[tuple[str, str, int, int], dict[str, object]] = {}
    dropped_stream_packets = 0
    truncated_mime_messages = 0
    dropped_partial_bytes = 0
    dropped_mime_bytes = 0
    retained_partial_bytes = 0
    retained_mime_bytes = 0
    retained_mime_lines = 0

    def _stream_bucket(
        src: str, dst: str, sport: int, dport: int
    ) -> Optional[dict[str, object]]:
        nonlocal dropped_stream_packets
        key = (src, dst, sport, dport)
        state = stream_state.get(key)
        if state is None:
            if len(stream_state) >= MAX_EMAIL_STREAMS:
                dropped_stream_packets += 1
                return None
            state = {
                "buf": "",
                "buf_bytes": 0,
                "in_data": False,
                "data_lines": [],
                "data_bytes": 0,
                "mime_truncated": False,
                "body_preview_count": 0,
                "smtp_auth_login": False,
                "smtp_pending_user": None,
                "smtp_expect": None,
            }
            stream_state[key] = state
        return state

    def _process_line(
        line: str,
        src_ip: str,
        dst_ip: str,
        packet_no: int,
        proto: str,
        ts: Optional[float],
        direction: str,
        state: dict[str, object],
    ) -> None:
        nonlocal total_messages, retained_mime_bytes, retained_mime_lines
        nonlocal truncated_mime_messages, dropped_mime_bytes
        if not line:
            return
        total_messages += 1
        upper = line.upper()
        stage = "Interaction"

        def _timeline_emit(event_stage: str, action: str, detail: str) -> None:
            timeline_events.append(
                EmailTimelineEvent(
                    ts=ts,
                    protocol=proto,
                    direction=direction,
                    stage=event_stage,
                    action=action,
                    detail=detail[:220],
                    src=src_ip,
                    dst=dst_ip,
                    packet=packet_no,
                )
            )

        for mail_addr in EMAIL_RE.findall(line):
            email_counts[mail_addr] += 1
            domain = mail_addr.rsplit("@", 1)[-1].lower()
            if domain:
                domain_counts[domain] += 1
        for match in DOMAIN_RE.finditer(line):
            host = match.group(0).lower().strip(".")
            if host and "@" not in host and len(domain_counts) < 4000:
                domain_counts[host] += 1
        _extract_pair_tokens(line, username_counts, password_counts, secret_counts)

        # --- Forensic header & content extraction (all mail protocols) -----
        # Email-authentication verdicts (SPF/DKIM/DMARC). Failures on inbound
        # mail are the primary spoofing / phishing / BEC signal.
        for mech, verdict in AUTH_RESULT_TOKEN_RE.findall(line):
            mech_l = mech.lower()
            verdict_l = verdict.lower()
            if verdict_l not in {
                "pass", "fail", "softfail", "neutral", "none",
                "temperror", "permerror", "hardfail", "bestguesspass",
            }:
                continue
            auth_result_counts[f"{mech_l}={verdict_l}"] += 1
            if verdict_l in AUTH_FAIL_VERDICTS:
                marker = f"authfail:{src_ip}:{dst_ip}:{mech_l}={verdict_l}"
                if marker not in seen_forensic_markers:
                    seen_forensic_markers.add(marker)
                    sev = "high" if mech_l == "dmarc" and verdict_l in {"fail", "hardfail"} else "warning"
                    detections.append(
                        {
                            "severity": sev,
                            "summary": f"Email authentication failure ({mech_l.upper()}={verdict_l})",
                            "details": (
                                f"{src_ip}->{dst_ip} {mech_l.upper()}={verdict_l} — "
                                "sender failed anti-spoofing validation (possible "
                                f"spoofing/phishing). Evidence: {line[:160]}"
                            ),
                            "source": "EMAIL",
                        }
                    )
                    _timeline_emit("Authentication", f"{mech_l.upper()} {verdict_l}", line)
        spf_match = RECEIVED_SPF_RE.match(line)
        if spf_match:
            verdict_l = spf_match.group(1).lower()
            auth_result_counts[f"spf={verdict_l}"] += 1

        # Originating client IP recorded by relays (true sender location).
        orig_ip = ""
        xorig = X_ORIGINATING_IP_RE.match(line)
        if xorig:
            orig_ip = xorig.group(1).strip()
        else:
            recv = RECEIVED_FROM_IP_RE.match(line)
            if recv:
                orig_ip = recv.group(1).strip()
        # Loopback Received hops (127.0.0.0/8, ::1) are local relay noise, not a
        # sender location — drop them so the IOC list stays actionable.
        if orig_ip.startswith("127.") or orig_ip == "::1":
            orig_ip = ""
        if orig_ip:
            originating_ip_counts[orig_ip] += 1
            marker = f"origip:{orig_ip}"
            if marker not in seen_forensic_markers:
                seen_forensic_markers.add(marker)
                scope = (
                    "public" if is_public_ip(orig_ip)
                    else "private" if is_private_ip(orig_ip) else "?"
                )
                artifacts.append(
                    EmailArtifact(
                        "originating_ip",
                        f"{orig_ip} ({scope})",
                        src_ip,
                        dst_ip,
                        packet_no,
                    )
                )

        # Sending-client / mailer fingerprint.
        mailer_match = X_MAILER_RE.match(line) or USER_AGENT_HDR_RE.match(line)
        if mailer_match:
            mailer = mailer_match.group(1).strip()[:120]
            if mailer:
                mailer_counts[mailer] += 1
                marker = f"mailer:{mailer}"
                if marker not in seen_forensic_markers:
                    seen_forensic_markers.add(marker)
                    artifacts.append(
                        EmailArtifact("mailer", mailer, src_ip, dst_ip, packet_no)
                    )

        # Display-name spoofing in the From: header.
        from_hdr = FROM_RE.match(line)
        if from_hdr:
            spoof = _from_display_name_spoof(from_hdr.group(1))
            if spoof:
                marker = f"dispspoof:{src_ip}:{spoof}"
                if marker not in seen_forensic_markers:
                    seen_forensic_markers.add(marker)
                    detections.append(
                        {
                            "severity": "high",
                            "summary": "From: display-name spoofing",
                            "details": (
                                f"{src_ip}->{dst_ip} From header shows a different "
                                f"address in the display name than the real mailbox "
                                f"({spoof}) — classic phishing/BEC lure."
                            ),
                            "source": "EMAIL",
                        }
                    )

        # URLs in message content — phishing links are primary IOCs.
        for url in URL_RE.findall(line):
            clean_url = url.rstrip(".,;)\"'>")
            if len(url_counts) < 800 or clean_url in url_counts:
                url_counts[clean_url] += 1
            reasons = _classify_url(clean_url)
            if reasons:
                marker = f"url:{clean_url[:120]}"
                if marker not in seen_forensic_markers:
                    seen_forensic_markers.add(marker)
                    artifacts.append(
                        EmailArtifact(
                            "suspicious_url",
                            f"{clean_url[:160]} [{'; '.join(reasons)}]",
                            src_ip,
                            dst_ip,
                            packet_no,
                        )
                    )
                    detections.append(
                        {
                            "severity": "warning",
                            "summary": "Suspicious URL in email content",
                            "details": (
                                f"{src_ip}->{dst_ip} {clean_url[:160]} "
                                f"({'; '.join(reasons)})"
                            ),
                            "source": "EMAIL",
                        }
                    )

        subject_match = SUBJECT_RE.search(line)
        if subject_match:
            subject_value = subject_match.group(1).strip()
            if subject_value:
                subject_counts[subject_value] += 1
                artifacts.append(
                    EmailArtifact("subject", subject_value, src_ip, dst_ip, packet_no)
                )
                _timeline_emit("Message Build", "Subject", subject_value)
                if SUSPICIOUS_SUBJECT_RE.search(subject_value):
                    detections.append(
                        {
                            "severity": "warning",
                            "summary": "Suspicious email subject content",
                            "details": f"{src_ip}->{dst_ip} Subject: {subject_value[:140]}",
                            "source": "EMAIL",
                        }
                    )

        from_match = FROM_RE.search(line)
        if from_match:
            for mail_addr in EMAIL_RE.findall(from_match.group(1)):
                from_counts[mail_addr] += 1
                _timeline_emit("Message Build", "From", mail_addr)

        to_match = TO_RE.search(line)
        if to_match:
            for mail_addr in EMAIL_RE.findall(to_match.group(1)):
                to_counts[mail_addr] += 1
                _timeline_emit("Message Build", "Recipient", mail_addr)

        msg_match = MESSAGE_ID_RE.search(line)
        if msg_match:
            msg_id = msg_match.group(1).strip()
            if msg_id:
                message_id_counts[msg_id] += 1

        for match in ATTACHMENT_RE.findall(line):
            name = match.strip()
            if name:
                attachment_counts[name] += 1
                artifacts.append(
                    EmailArtifact("attachment", name, src_ip, dst_ip, packet_no)
                )
                _timeline_emit("Attachment", "Attachment Name", name)
        # NAME_RE (`name="..."`) and FILE_NAME_RE (bare *.js/*.txt/*.tar.gz)
        # match HTML form fields, JS object keys and arbitrary URLs in web
        # pages — none of which are mail attachments. Only mine them when the
        # line is an actual MIME part header (Content-Disposition/Content-Type),
        # so we extract real attachment/part names instead of web noise.
        line_l = line.lower()
        if (
            "content-disposition" in line_l
            or "content-type" in line_l
            or "filename" in line_l
        ):
            for match in NAME_RE.findall(line):
                name = match.strip()
                if name:
                    attachment_counts[name] += 1
            for match in FILE_NAME_RE.findall(line):
                name = match.strip()
                if name:
                    attachment_counts[name] += 1

        if proto == "SMTP":
            smtp_auth_login = bool(state.get("smtp_auth_login"))
            smtp_pending_user = state.get("smtp_pending_user")
            smtp_expect = state.get("smtp_expect")
            if upper.startswith("220"):
                _timeline_emit("Server Response", "SMTP Banner", line)
                banner = line[3:].lstrip("- ").strip()
                if banner:
                    for detail in device_fingerprints_from_text(
                        banner, source="SMTP banner"
                    ):
                        marker = f"device:{detail}"
                        if marker in seen_device_artifacts:
                            continue
                        seen_device_artifacts.add(marker)
                        artifacts.append(
                            EmailArtifact("device", detail, src_ip, dst_ip, packet_no)
                        )
            if upper.startswith("AUTH "):
                _timeline_emit("Authentication", "SMTP AUTH", line)
                auth_match = AUTH_RE.search(line)
                if auth_match:
                    method = auth_match.group(1).upper()
                    blob = auth_match.group(2).strip()
                    auth_methods[method] += 1
                    if method == "LOGIN":
                        smtp_auth_login = True
                        smtp_expect = "username"
                        smtp_pending_user = None
                    if blob:
                        decoded = _safe_b64decode(blob)
                        if decoded and _looks_reasonable_credential(decoded):
                            artifacts.append(
                                EmailArtifact(
                                    "auth_blob", decoded, src_ip, dst_ip, packet_no
                                )
                            )
                            _extract_pair_tokens(
                                decoded, username_counts, password_counts, secret_counts
                            )
                            _timeline_emit(
                                "Authentication", "Decoded AUTH Blob", decoded
                            )
                            # AUTH PLAIN carries authzid\0authcid\0passwd in one
                            # blob — split on the NUL boundaries so the username
                            # and password land in the credential tables (not
                            # just the raw artifact).
                            if method == "PLAIN":
                                try:
                                    raw = base64.b64decode(
                                        blob.encode("ascii"), validate=False
                                    )
                                except Exception:
                                    raw = b""
                                parts = raw.split(b"\x00")
                                if len(parts) >= 2:
                                    authcid = parts[-2].decode(
                                        "utf-8", errors="ignore"
                                    ).strip()
                                    passwd = parts[-1].decode(
                                        "utf-8", errors="ignore"
                                    ).strip()
                                    if authcid and _looks_reasonable_credential(authcid):
                                        username_counts[authcid] += 1
                                        _timeline_emit(
                                            "Authentication", "Username", authcid
                                        )
                                    if passwd and _looks_reasonable_credential(passwd):
                                        password_counts[passwd] += 1
                                        secret_counts[passwd] += 1
                                        _timeline_emit(
                                            "Authentication", "Password", passwd
                                        )
                                    if authcid and passwd:
                                        artifacts.append(
                                            EmailArtifact(
                                                "credential_pair",
                                                f"{authcid}:{passwd}",
                                                src_ip,
                                                dst_ip,
                                                packet_no,
                                            )
                                        )
                            if method == "LOGIN":
                                decoded_clean = decoded.replace("\x00", " ").strip()
                                if decoded_clean and _looks_reasonable_credential(
                                    decoded_clean
                                ):
                                    if smtp_expect == "username":
                                        username_counts[decoded_clean] += 1
                                        smtp_pending_user = decoded_clean
                                        smtp_expect = "password"
                                        _timeline_emit(
                                            "Authentication", "Username", decoded_clean
                                        )
                                    elif smtp_expect == "password":
                                        password_counts[decoded_clean] += 1
                                        secret_counts[decoded_clean] += 1
                                        _timeline_emit(
                                            "Authentication", "Password", decoded_clean
                                        )
                                        smtp_auth_login = False
                                        smtp_expect = None
            for cmd in (
                "HELO",
                "EHLO",
                "MAIL FROM",
                "RCPT TO",
                "DATA",
                "STARTTLS",
                "VRFY",
                "EXPN",
                "RSET",
                "NOOP",
                "QUIT",
            ):
                if upper.startswith(cmd):
                    smtp_command_counts[cmd] += 1
                    if cmd in {"EHLO", "HELO"}:
                        stage = "Session Setup"
                        helo_match = HELO_HOST_RE.search(line)
                        if helo_match:
                            hostname_counts[helo_match.group(1)] += 1
                    elif cmd in {"MAIL FROM", "RCPT TO"}:
                        stage = "Envelope"
                    elif cmd == "DATA":
                        stage = "Message Build"
                    elif cmd == "QUIT":
                        stage = "Session End"
                    else:
                        stage = "Interaction"
                    _timeline_emit(stage, f"SMTP {cmd}", line)
                    # Capture the SMTP envelope so it can be compared with the
                    # message From: header (sender spoofing) and used for
                    # open-relay analysis.
                    if cmd == "MAIL FROM":
                        m = MAIL_FROM_ADDR_RE.search(line)
                        if m and m.group(1):
                            state["envelope_from"] = m.group(1).strip().lower()
                    elif cmd in {"VRFY", "EXPN"}:
                        # SMTP user/alias enumeration (recon).
                        vrfy_expn_by_client[src_ip] += 1
                    break
            smtp_resp = SMTP_RESPONSE_RE.match(line)
            if smtp_resp:
                code = smtp_resp.group(1)
                response_counts[f"SMTP {code}"] += 1
                _timeline_emit("Server Response", f"SMTP {code}", line)
                if smtp_auth_login and line.startswith("334"):
                    challenge = line[4:].strip()
                    decoded_challenge = (_safe_b64decode(challenge) or "").lower()
                    if "username" in decoded_challenge:
                        smtp_expect = "username"
                    elif "password" in decoded_challenge:
                        smtp_expect = "password"
                if code in {"535", "534", "530", "454"}:
                    auth_failures_by_client[src_ip] += 1
                    smtp_auth_login = False
                    smtp_pending_user = None
                    smtp_expect = None
                if code in {"235", "250"}:
                    auth_success_by_client[src_ip] += 1
                    smtp_auth_login = False
                    smtp_pending_user = None
                    smtp_expect = None

            if (
                smtp_auth_login
                and smtp_expect in {"username", "password"}
                and re.fullmatch(r"[A-Za-z0-9+/=]{8,}", line)
            ):
                decoded_blob = _safe_b64decode(line)
                decoded_clean = (
                    decoded_blob.replace("\x00", " ").strip() if decoded_blob else ""
                )
                if decoded_clean and _looks_reasonable_credential(decoded_clean):
                    artifacts.append(
                        EmailArtifact(
                            "auth_blob", decoded_clean, src_ip, dst_ip, packet_no
                        )
                    )
                    if smtp_expect == "username":
                        username_counts[decoded_clean] += 1
                        smtp_pending_user = decoded_clean
                        smtp_expect = "password"
                        _timeline_emit("Authentication", "Username", decoded_clean)
                    elif smtp_expect == "password":
                        password_counts[decoded_clean] += 1
                        secret_counts[decoded_clean] += 1
                        _timeline_emit("Authentication", "Password", decoded_clean)
                        if smtp_pending_user:
                            artifacts.append(
                                EmailArtifact(
                                    "credential_pair",
                                    f"{smtp_pending_user}:{decoded_clean}",
                                    src_ip,
                                    dst_ip,
                                    packet_no,
                                )
                            )
                            _timeline_emit(
                                "Authentication",
                                "Credential Pair",
                                f"{smtp_pending_user}:{decoded_clean}",
                            )
                        smtp_auth_login = False
                        smtp_expect = None
            if upper.startswith(("MAIL FROM", "RCPT TO", "DATA", "RSET", "QUIT")):
                smtp_auth_login = False
                smtp_pending_user = None
                smtp_expect = None

            in_data = bool(state.get("in_data"))
            data_lines = state.get("data_lines")
            if not isinstance(data_lines, list):
                data_lines = []
            body_preview_count = int(state.get("body_preview_count") or 0)
            if in_data:
                if line == ".":
                    mime_text = "\n".join(data_lines)
                    for match in ATTACHMENT_RE.findall(mime_text):
                        name = match.strip()
                        if name:
                            attachment_counts[name] += 1
                    mime_fingerprint = hashlib.sha256(
                        mime_text.encode("utf-8", errors="ignore")
                    ).hexdigest()[:24]
                    if mime_fingerprint not in seen_mime_messages and mime_text.strip():
                        seen_mime_messages.add(mime_fingerprint)
                        parsed_mime = _parse_mime_message(mime_text)
                        parsed_subject = str(
                            parsed_mime.get("subject", "") or ""
                        ).strip()
                        parsed_from = str(parsed_mime.get("from", "") or "").strip()
                        parsed_to = str(parsed_mime.get("to", "") or "").strip()
                        parsed_mid = str(
                            parsed_mime.get("message_id", "") or ""
                        ).strip()

                        if parsed_subject:
                            subject_counts[parsed_subject] += 1
                            artifacts.append(
                                EmailArtifact(
                                    "mime_subject",
                                    parsed_subject,
                                    src_ip,
                                    dst_ip,
                                    packet_no,
                                )
                            )
                            _timeline_emit(
                                "Message Build", "MIME Subject", parsed_subject
                            )
                            if SUSPICIOUS_SUBJECT_RE.search(parsed_subject):
                                detections.append(
                                    {
                                        "severity": "warning",
                                        "summary": "Suspicious MIME email subject content",
                                        "details": f"{src_ip}->{dst_ip} Subject: {parsed_subject[:140]}",
                                        "source": "EMAIL",
                                    }
                                )
                        if parsed_from:
                            for addr in EMAIL_RE.findall(parsed_from):
                                from_counts[addr] += 1
                                email_counts[addr] += 1
                                _timeline_emit("Message Build", "MIME From", addr)
                            # Display-name spoofing in the MIME From: header.
                            mime_spoof = _from_display_name_spoof(parsed_from)
                            if mime_spoof:
                                marker = f"dispspoof:{src_ip}:{mime_spoof}"
                                if marker not in seen_forensic_markers:
                                    seen_forensic_markers.add(marker)
                                    detections.append(
                                        {
                                            "severity": "high",
                                            "summary": "From: display-name spoofing",
                                            "details": (
                                                f"{src_ip}->{dst_ip} From header shows a "
                                                f"different address in the display name "
                                                f"than the real mailbox ({mime_spoof}) — "
                                                "classic phishing/BEC lure."
                                            ),
                                            "source": "EMAIL",
                                        }
                                    )
                            # Envelope (MAIL FROM) vs header From: domain mismatch.
                            envelope_from = str(state.get("envelope_from") or "")
                            header_from = _from_header_address(parsed_from)
                            if envelope_from and header_from:
                                env_dom = envelope_from.split("@")[-1]
                                hdr_dom = header_from.split("@")[-1]
                                if env_dom and hdr_dom and env_dom != hdr_dom:
                                    marker = f"envmismatch:{envelope_from}:{header_from}"
                                    if marker not in seen_forensic_markers:
                                        seen_forensic_markers.add(marker)
                                        detections.append(
                                            {
                                                "severity": "warning",
                                                "summary": "Envelope/header sender mismatch",
                                                "details": (
                                                    f"{src_ip}->{dst_ip} envelope MAIL FROM "
                                                    f"<{envelope_from}> differs from header "
                                                    f"From <{header_from}> — common in "
                                                    "spoofing/BEC (also seen with legitimate "
                                                    "forwarders/mailing lists)."
                                                ),
                                                "source": "EMAIL",
                                            }
                                        )
                        if parsed_to:
                            for addr in EMAIL_RE.findall(parsed_to):
                                to_counts[addr] += 1
                                email_counts[addr] += 1
                                _timeline_emit("Message Build", "MIME Recipient", addr)
                        if parsed_mid:
                            message_id_counts[parsed_mid] += 1
                            artifacts.append(
                                EmailArtifact(
                                    "mime_message_id",
                                    parsed_mid,
                                    src_ip,
                                    dst_ip,
                                    packet_no,
                                )
                            )

                        parsed_emails = parsed_mime.get("emails", set())
                        if isinstance(parsed_emails, set):
                            for addr in parsed_emails:
                                email_counts[str(addr)] += 1

                        parsed_attachments = parsed_mime.get("attachments", [])
                        if isinstance(parsed_attachments, list):
                            for item in parsed_attachments[:50]:
                                if not isinstance(item, dict):
                                    continue
                                att_name = str(item.get("filename", "") or "").strip()
                                att_type = str(
                                    item.get("content_type", "") or ""
                                ).strip()
                                att_size = int(item.get("size", 0) or 0)
                                att_hash = str(item.get("sha256", "") or "").strip()
                                if att_name:
                                    attachment_counts[att_name] += 1
                                detail = f"{att_name or '-'} type={att_type or '-'} size={att_size}"
                                if att_hash:
                                    detail += f" sha256={att_hash[:16]}"
                                artifacts.append(
                                    EmailArtifact(
                                        "mime_attachment",
                                        detail,
                                        src_ip,
                                        dst_ip,
                                        packet_no,
                                    )
                                )
                                _timeline_emit("Attachment", "MIME Attachment", detail)
                                # Malspam payload-delivery risk, with the full
                                # SHA-256 surfaced as an IOC for VT/sandbox pivot.
                                att_risk = _attachment_risk(att_name, att_type)
                                if att_risk:
                                    detections.append(
                                        {
                                            "severity": "high",
                                            "summary": "Risky email attachment (malspam payload delivery)",
                                            "details": (
                                                f"{src_ip}->{dst_ip} attachment "
                                                f"'{att_name}' — {att_risk}; "
                                                f"type={att_type or '-'} size={att_size} "
                                                f"sha256={att_hash or 'n/a'}"
                                            ),
                                            "source": "EMAIL",
                                        }
                                    )

                        parsed_body = parsed_mime.get("body_lines", [])
                        if isinstance(parsed_body, list):
                            for body_line in parsed_body[:16]:
                                body_text = str(body_line).strip()
                                if not body_text:
                                    continue
                                _extract_pair_tokens(
                                    body_text,
                                    username_counts,
                                    password_counts,
                                    secret_counts,
                                )
                                _timeline_emit(
                                    "Message Body", "MIME Body Line", body_text
                                )
                    state["in_data"] = False
                    state["data_lines"] = []
                    data_bytes = int(state.get("data_bytes") or 0)
                    retained_mime_bytes = max(0, retained_mime_bytes - data_bytes)
                    retained_mime_lines = max(
                        0, retained_mime_lines - len(data_lines)
                    )
                    state["data_bytes"] = 0
                    state["mime_truncated"] = False
                    state["body_preview_count"] = 0
                    _timeline_emit(
                        "Send", "SMTP Message End", "DATA terminator received"
                    )
                else:
                    encoded_line = line.encode("utf-8", errors="replace")
                    message_capacity = max(
                        0,
                        MAX_EMAIL_MIME_BYTES_PER_MESSAGE
                        - int(state.get("data_bytes") or 0),
                    )
                    total_capacity = max(
                        0, MAX_EMAIL_TOTAL_MIME_BYTES - retained_mime_bytes
                    )
                    keep_bytes = min(
                        len(encoded_line), message_capacity, total_capacity
                    )
                    if (
                        len(data_lines) >= MAX_EMAIL_MIME_LINES_PER_MESSAGE
                        or retained_mime_lines >= MAX_EMAIL_TOTAL_MIME_LINES
                    ):
                        keep_bytes = 0
                    kept_line = encoded_line[:keep_bytes].decode(
                        "utf-8", errors="ignore"
                    )
                    kept_bytes = len(kept_line.encode("utf-8", errors="replace"))
                    if kept_line:
                        data_lines.append(kept_line)
                        retained_mime_lines += 1
                        state["data_bytes"] = int(state.get("data_bytes") or 0) + kept_bytes
                        retained_mime_bytes += kept_bytes
                    if keep_bytes < len(encoded_line):
                        dropped_mime_bytes += len(encoded_line) - kept_bytes
                        if not state.get("mime_truncated"):
                            truncated_mime_messages += 1
                            state["mime_truncated"] = True
                    state["data_lines"] = data_lines
                    if (
                        body_preview_count < 14
                        and _looks_human_text(line)
                        and not _looks_base64_blob(line)
                        and not line.lower().startswith(
                            ("content-", "mime-version:", "message-id:", "date:", "x-")
                        )
                    ):
                        _timeline_emit("Message Body", "Body Line", line)
                        body_preview_count += 1
                state["smtp_auth_login"] = smtp_auth_login
                state["smtp_pending_user"] = smtp_pending_user
                state["smtp_expect"] = smtp_expect
                state["body_preview_count"] = body_preview_count
                return
            if upper.startswith("DATA"):
                state["in_data"] = True
                state["data_lines"] = []
                state["body_preview_count"] = 0
            state["smtp_auth_login"] = smtp_auth_login
            state["smtp_pending_user"] = smtp_pending_user
            state["smtp_expect"] = smtp_expect

        if proto == "POP3":
            if upper.startswith("USER "):
                pop3_command_counts["USER"] += 1
                user = line[5:].strip()
                if user:
                    username_counts[user] += 1
                    _timeline_emit("Authentication", "POP3 USER", user)
            elif upper.startswith("PASS "):
                pop3_command_counts["PASS"] += 1
                password = line[5:].strip()
                if password:
                    password_counts[password] += 1
                    secret_counts[password] += 1
                    _timeline_emit("Authentication", "POP3 PASS", password)
            else:
                for cmd in (
                    "STAT",
                    "LIST",
                    "RETR",
                    "TOP",
                    "UIDL",
                    "DELE",
                    "QUIT",
                    "APOP",
                    "CAPA",
                ):
                    if upper.startswith(cmd):
                        pop3_command_counts[cmd] += 1
                        _timeline_emit("Interaction", f"POP3 {cmd}", line)
                        break
            pop_status = POP3_STATUS_RE.match(line)
            if pop_status:
                status_text = pop_status.group(1)
                response_counts[f"POP3 {status_text}"] += 1
                _timeline_emit("Server Response", f"POP3 {status_text}", line)
                if status_text == "-ERR":
                    auth_failures_by_client[src_ip] += 1
                elif status_text == "+OK":
                    auth_success_by_client[src_ip] += 1

        if proto == "IMAP":
            imap_match = IMAP_LINE_RE.match(line)
            if imap_match:
                cmd = imap_match.group(2).upper()
                args = imap_match.group(3).strip()
                imap_command_counts[cmd] += 1
                _timeline_emit("Interaction", f"IMAP {cmd}", line)
                if cmd == "LOGIN":
                    parts = [part.strip('"') for part in args.split()]
                    if parts:
                        username_counts[parts[0]] += 1
                        _timeline_emit("Authentication", "IMAP Username", parts[0])
                    if len(parts) > 1:
                        password_counts[parts[1]] += 1
                        secret_counts[parts[1]] += 1
                        _timeline_emit("Authentication", "IMAP Password", parts[1])
                if cmd == "AUTHENTICATE":
                    method = args.split()[0].upper() if args else "UNKNOWN"
                    auth_methods[f"IMAP-{method}"] += 1
            imap_status = IMAP_STATUS_RE.match(line)
            if imap_status:
                status_text = imap_status.group(1).upper()
                response_counts[f"IMAP {status_text}"] += 1
                _timeline_emit("Server Response", f"IMAP {status_text}", line)
                if status_text in {"NO", "BAD"}:
                    auth_failures_by_client[src_ip] += 1
                elif status_text == "OK":
                    auth_success_by_client[src_ip] += 1
            decoded = _safe_b64decode(line)
            if "\x00" in decoded or " " in decoded:
                _extract_pair_tokens(
                    decoded.replace("\x00", " "),
                    username_counts,
                    password_counts,
                    secret_counts,
                )

        for pattern, reason in SUSPICIOUS_CONTENT_RE:
            if pattern.search(line):
                detections.append(
                    {
                        "severity": "warning",
                        "summary": f"Suspicious email content: {reason}",
                        "details": f"{src_ip}->{dst_ip} {line[:140]}",
                        "source": "EMAIL",
                    }
                )

    skipped_packets = 0
    first_skip_error: Optional[str] = None
    for pkt_no, pkt in enumerate(
        iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True),
        start=1,
    ):
        total_packets += 1
        pkt_len = packet_length(pkt)
        total_bytes += pkt_len
        if type(pkt) is LitePacket:
            if _lite_not_email(pkt):
                continue
            pkt = pkt.materialize()
        tcp_layer = pkt.getlayer(TCP) if TCP is not None else None
        if tcp_layer is None:
            continue
        try:
            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if not src_ip or not dst_ip:
                continue

            sport = int(getattr(tcp_layer, "sport", 0) or 0)
            dport = int(getattr(tcp_layer, "dport", 0) or 0)
            try:
                payload = bytes(tcp_layer.payload)
            except Exception:
                payload = b""
            if not payload:
                continue

            text = _readable_text(payload)
            if not text:
                continue

            ts = safe_float(getattr(pkt, "time", None))

            webmail_context = _detect_webmail_context(text)
            known_port_mail = sport in MAIL_PORTS or dport in MAIL_PORTS
            if (
                not known_port_mail
                and not _looks_like_mail_text(text)
                and webmail_context is None
            ):
                continue

            email_packets += 1
            # The report window spans mail traffic, not every packet in scope.
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts
            if webmail_context is not None:
                proto = "WEBMAIL"
            else:
                proto = _protocol_from_ports_or_text(sport, dport, text)
            protocol_counts[proto] += 1

            if proto == "WEBMAIL":
                client_to_server = True
                first_line = (text.splitlines()[0] if text.splitlines() else "").strip()
                if first_line.upper().startswith("HTTP/"):
                    client_to_server = False
                elif dport in {80, 443, 8080, 8443}:
                    client_to_server = True
                elif sport in {80, 443, 8080, 8443}:
                    client_to_server = False
            else:
                client_to_server = _is_client_to_server(sport, dport, text)
            if client_to_server:
                client_ip = src_ip
                server_ip = dst_ip
                server_port = dport if dport else sport
            else:
                client_ip = dst_ip
                server_ip = src_ip
                server_port = sport if sport else dport

            client_counts[client_ip] += 1
            server_counts[server_ip] += 1
            server_ports[int(server_port)] += 1
            client_server_fanout[client_ip].add(server_ip)
            bytes_by_client_server[(client_ip, server_ip)] += pkt_len
            # Connection cadence for SMTP beaconing (mail-protocol C2/exfil):
            # only client->server packets carrying payload to the SMTP submit
            # path, so keep-alive ACKs do not pollute the interval series.
            if client_to_server and proto == "SMTP" and ts is not None:
                flow_times[(client_ip, server_ip)].append(ts)

            conv_key = (client_ip, server_ip, proto, int(server_port))
            conv = conv_map.get(conv_key)
            if conv is None:
                conv = {"packets": 0, "bytes": 0, "first_seen": ts, "last_seen": ts}
                conv_map[conv_key] = conv
                timeline_events.append(
                    EmailTimelineEvent(
                        ts=ts,
                        protocol=proto,
                        direction="C->S",
                        stage="Session Setup",
                        action=f"{proto} Connection",
                        detail=f"{client_ip}:{sport} -> {server_ip}:{server_port}",
                        src=client_ip,
                        dst=server_ip,
                        packet=pkt_no,
                    )
                )
            conv["packets"] = int(conv["packets"]) + 1
            conv["bytes"] = int(conv["bytes"]) + pkt_len
            if ts is not None:
                if conv["first_seen"] is None or ts < conv["first_seen"]:
                    conv["first_seen"] = ts
                if conv["last_seen"] is None or ts > conv["last_seen"]:
                    conv["last_seen"] = ts

            if proto == "WEBMAIL" and isinstance(webmail_context, dict):
                provider = str(webmail_context.get("provider", "")).strip()
                host = str(webmail_context.get("host", "")).strip()
                uri = str(webmail_context.get("uri", "")).strip()
                request_line = str(webmail_context.get("request_line", "")).strip()
                method = str(webmail_context.get("method", "")).strip()
                pages = list(webmail_context.get("pages", []) or [])
                actions = list(webmail_context.get("actions", []) or [])
                user_agent = str(webmail_context.get("user_agent", "")).strip()
                if provider:
                    webmail_provider_counts[provider] += 1
                if host and host != "-":
                    webmail_host_counts[host] += 1
                for page in pages:
                    if page:
                        webmail_page_counts[str(page)] += 1
                for action in actions:
                    if action:
                        webmail_action_counts[str(action)] += 1
                if request_line:
                    timeline_events.append(
                        EmailTimelineEvent(
                            ts=ts,
                            protocol="WEBMAIL",
                            direction="C->S" if client_to_server else "S->C",
                            stage="Webmail",
                            action=f"{method or 'HTTP'} Request",
                            detail=f"{provider} host={host or '-'} uri={uri or '-'} line={request_line[:120]}",
                            src=src_ip,
                            dst=dst_ip,
                            packet=pkt_no,
                        )
                    )
                if user_agent and len(user_agent) > 2:
                    marker = f"webmail-ua:{provider}:{user_agent[:120]}"
                    if marker not in seen_device_artifacts:
                        seen_device_artifacts.add(marker)
                        artifacts.append(
                            EmailArtifact(
                                "webmail_user_agent",
                                f"{provider} {user_agent[:120]}",
                                src_ip,
                                dst_ip,
                                pkt_no,
                            )
                        )
                if host and host != "-":
                    artifacts.append(
                        EmailArtifact(
                            "webmail_host", f"{provider} {host}", src_ip, dst_ip, pkt_no
                        )
                    )

            state = _stream_bucket(src_ip, dst_ip, sport, dport)
            if state is None:
                continue
            previous_buf = str(state.get("buf", ""))
            previous_buf_bytes = int(state.get("buf_bytes") or 0)
            encoded_text = text.encode("utf-8", errors="replace")
            partial_capacity = max(
                0, MAX_EMAIL_LINE_BUFFER_BYTES - previous_buf_bytes
            )
            total_partial_capacity = max(
                0, MAX_EMAIL_TOTAL_LINE_BUFFER_BYTES - retained_partial_bytes
            )
            keep_bytes = min(
                len(encoded_text), partial_capacity, total_partial_capacity
            )
            text_part = encoded_text[:keep_bytes].decode("utf-8", errors="ignore")
            text_part_bytes = len(text_part.encode("utf-8", errors="replace"))
            buf = previous_buf + text_part
            retained_partial_bytes += text_part_bytes
            if keep_bytes < len(encoded_text):
                dropped_partial_bytes += len(encoded_text) - text_part_bytes
            state["buf"] = buf
            state["buf_bytes"] = previous_buf_bytes + text_part_bytes
            if "\n" not in buf:
                continue
            raw_lines = buf.splitlines()
            if not (buf.endswith("\n") or buf.endswith("\r\n")):
                state["buf"] = raw_lines[-1]
                raw_lines = raw_lines[:-1]
            else:
                state["buf"] = ""
            remaining_buf_bytes = len(str(state["buf"]).encode("utf-8", errors="replace"))
            retained_partial_bytes = max(
                0,
                retained_partial_bytes
                - int(state.get("buf_bytes") or 0)
                + remaining_buf_bytes,
            )
            state["buf_bytes"] = remaining_buf_bytes
            lines = [line.strip() for line in raw_lines if line.strip()]

            for line in lines[:250]:
                if len(plaintext_strings) < 5000 or line in plaintext_strings:
                    plaintext_strings[line] += 1
                _process_line(
                    line,
                    src_ip,
                    dst_ip,
                    pkt_no,
                    proto,
                    ts,
                    "C->S" if client_to_server else "S->C",
                    state,
                )

        except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    if skipped_packets:
        errors.append(
            f"{skipped_packets} packet(s) skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if dropped_stream_packets:
        errors.append(
            f"Email stream limit reached at {MAX_EMAIL_STREAMS}; "
            f"omitted {dropped_stream_packets} packet(s) from untracked streams."
        )
    if truncated_mime_messages:
        errors.append(
            f"Email MIME data limits reached; truncated "
            f"{truncated_mime_messages} message(s) after retaining at most "
            f"{MAX_EMAIL_MIME_BYTES_PER_MESSAGE} bytes per message and "
            f"{MAX_EMAIL_TOTAL_MIME_BYTES} bytes/{MAX_EMAIL_TOTAL_MIME_LINES} "
            "lines total "
            f"({dropped_mime_bytes} bytes omitted)."
        )
    if dropped_partial_bytes:
        errors.append(
            f"Email partial-line buffer limits reached; omitted "
            f"{dropped_partial_bytes} bytes after per-stream/total limits of "
            f"{MAX_EMAIL_LINE_BUFFER_BYTES}/{MAX_EMAIL_TOTAL_LINE_BUFFER_BYTES}."
        )

    deterministic_checks: dict[str, list[str]] = {
        "credential_exposure": [],
        "auth_abuse": [],
        "suspicious_attachments": [],
        "phishing_indicators": [],
        "email_auth_failures": [],
        "sender_spoofing": [],
        "phishing_urls": [],
        "smtp_recon": [],
        "exfiltration_signals": [],
        "beaconing": [],
        "server_fanout": [],
        "originating_ips": [],
        "webmail_activity": [],
        "webmail_credential_submission": [],
    }

    # Email-authentication failures (SPF/DKIM/DMARC) — spoofing/phishing signal.
    auth_fail_summary = [
        f"{token} ({count})"
        for token, count in auth_result_counts.most_common()
        if token.split("=", 1)[-1] in AUTH_FAIL_VERDICTS
    ]
    if auth_fail_summary:
        deterministic_checks["email_auth_failures"].extend(auth_fail_summary[:8])

    # Display-name / envelope spoofing detections already raised inline; mirror
    # them into the deterministic-check ribbon for the verdict roll-up.
    for det in detections:
        summ = str(det.get("summary", ""))
        if summ in {"From: display-name spoofing", "Envelope/header sender mismatch"}:
            deterministic_checks["sender_spoofing"].append(str(det.get("details", ""))[:160])
        elif summ == "Suspicious URL in email content":
            deterministic_checks["phishing_urls"].append(str(det.get("details", ""))[:160])
    deterministic_checks["sender_spoofing"] = deterministic_checks["sender_spoofing"][:8]
    deterministic_checks["phishing_urls"] = deterministic_checks["phishing_urls"][:8]

    # SMTP VRFY/EXPN user enumeration (recon).
    for client, count in vrfy_expn_by_client.items():
        deterministic_checks["smtp_recon"].append(
            f"{client} issued {count} VRFY/EXPN command(s)"
        )
        detections.append(
            {
                "severity": "warning",
                "summary": "SMTP user enumeration (VRFY/EXPN)",
                "details": (
                    f"{client} issued {count} VRFY/EXPN command(s) — address/alias "
                    "harvesting reconnaissance (ATT&CK T1087 Account Discovery)."
                ),
                "source": "EMAIL",
            }
        )

    # Originating IPs recovered from Received/X-Originating-IP headers (IOCs).
    if originating_ip_counts:
        deterministic_checks["originating_ips"].extend(
            f"{ip} ({count})" for ip, count in originating_ip_counts.most_common(8)
        )

    # Mail-protocol beaconing (regular cadence => possible C2 / scripted exfil).
    for (client, server), times in flow_times.items():
        if len(times) < 6:
            continue
        score = beacon_score(
            sorted(times),
            min_interval=1.0,
            max_interval=3600.0,
            rel_jitter=0.15,
            abs_jitter_floor=0.0,
        )
        if score:
            deterministic_checks["beaconing"].append(
                f"{client}->{server} ~{score['avg']:.1f}s interval x{len(times)}"
            )
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Mail-protocol beaconing suspected",
                    "details": (
                        f"{client}->{server} sent SMTP traffic on a regular "
                        f"~{score['avg']:.1f}s cadence ({len(times)} events) — "
                        "possible C2 or scripted exfil over mail "
                        "(ATT&CK T1071.003)."
                    ),
                    "source": "EMAIL",
                }
            )

    if username_counts or password_counts or secret_counts:
        top_users = ", ".join(
            f"{name}({count})" for name, count in username_counts.most_common(6)
        )
        top_passwords = ", ".join(
            f"{name}({count})" for name, count in password_counts.most_common(6)
        )
        if top_users:
            deterministic_checks["credential_exposure"].append(
                f"usernames: {top_users}"
            )
        if top_passwords:
            deterministic_checks["credential_exposure"].append(
                f"passwords: {top_passwords}"
            )
        # A token in a message body (an HTML link's token= parameter) is not
        # a mail login: only usernames or passwords make this HIGH.
        logins = bool(username_counts or password_counts)
        detections.append(
            {
                "severity": "high" if logins else "medium",
                "summary": "Email credential exposure detected" if logins else "Token or secret in email content",
                # Whose, and where: the counts alone ("1 password and 1 secret
                # artifacts") named neither. The values are --creds'.
                "details": (
                    (f"Cleartext mail login for {', '.join(u for u, _ in username_counts.most_common(3))}"
                     if username_counts else f"{sum(password_counts.values())} password(s) in the clear")
                    + (", accepted by the server" if auth_success_by_client else "")
                    + (f"; {sum(secret_counts.values())} token(s) in content" if secret_counts else "")
                    + " (T1040; --creds shows the secrets and whether they worked)."
                ) if logins else f"Observed {sum(secret_counts.values())} token or secret artifact(s) in message content.",
                "source": "EMAIL",
                "mitre": "T1040" if logins else "",
            }
        )

    for client, count in auth_failures_by_client.items():
        if count >= 6:
            deterministic_checks["auth_abuse"].append(
                f"{client} had {count} mail authentication failures"
            )
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Mail authentication abuse suspected",
                    "details": f"{client} produced {count} failed auth responses.",
                    "source": "EMAIL",
                }
            )

    for filename, count in attachment_counts.items():
        suffix = Path(filename).suffix.lower()
        if suffix in RISKY_EXTENSIONS and count > 0:
            deterministic_checks["suspicious_attachments"].append(
                f"{filename} ({count})"
            )

    if deterministic_checks["suspicious_attachments"]:
        detections.append(
            {
                "severity": "warning",
                "summary": "Potentially dangerous email attachments observed",
                "details": ", ".join(
                    deterministic_checks["suspicious_attachments"][:8]
                ),
                "source": "EMAIL",
            }
        )

    for subject, count in subject_counts.items():
        if SUSPICIOUS_SUBJECT_RE.search(subject):
            deterministic_checks["phishing_indicators"].append(f"{subject} ({count})")
    if deterministic_checks["phishing_indicators"]:
        detections.append(
            {
                "severity": "warning",
                "summary": "Potential phishing indicators in email subjects",
                "details": ", ".join(deterministic_checks["phishing_indicators"][:8]),
                "source": "EMAIL",
            }
        )

    for (client, server), bytes_sent in bytes_by_client_server.items():
        if bytes_sent >= 1_000_000:
            deterministic_checks["exfiltration_signals"].append(
                f"{client}->{server} sent {bytes_sent} bytes over mail protocols"
            )
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Potential email data exfiltration",
                    "details": f"{client}->{server} sent {bytes_sent} bytes.",
                    "source": "EMAIL",
                }
            )

    for client, servers in client_server_fanout.items():
        if len(servers) >= 8:
            deterministic_checks["server_fanout"].append(
                f"{client} contacted {len(servers)} mail servers"
            )
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Mail server fan-out/scanning behavior",
                    "details": f"{client} contacted {len(servers)} unique mail endpoints.",
                    "source": "EMAIL",
                }
            )

    if webmail_provider_counts or webmail_host_counts:
        deterministic_checks["webmail_activity"].append(
            "providers: "
            + ", ".join(
                f"{name}({count})"
                for name, count in webmail_provider_counts.most_common(8)
            )
        )
        deterministic_checks["webmail_activity"].append(
            "hosts: "
            + ", ".join(
                f"{name}({count})" for name, count in webmail_host_counts.most_common(8)
            )
        )
        detections.append(
            {
                "severity": "info",
                "summary": "Webmail client/page activity identified",
                "details": f"Providers={len(webmail_provider_counts)} Hosts={len(webmail_host_counts)} Actions={sum(webmail_action_counts.values())}",
                "source": "EMAIL",
            }
        )

    if webmail_action_counts.get("POST", 0) > 0 and (
        username_counts or password_counts
    ):
        deterministic_checks["webmail_credential_submission"].append(
            f"Observed POST webmail actions ({webmail_action_counts.get('POST', 0)}) with extracted username/password artifacts."
        )
        detections.append(
            {
                "severity": "warning",
                "summary": "Potential webmail credential submission observed",
                "details": f"POST actions={webmail_action_counts.get('POST', 0)} usernames={sum(username_counts.values())} passwords={sum(password_counts.values())}",
                "source": "EMAIL",
            }
        )

    conversations: list[EmailConversation] = []
    for (client_ip, server_ip, proto, port), item in conv_map.items():
        conversations.append(
            EmailConversation(
                client_ip=client_ip,
                server_ip=server_ip,
                protocol=proto,
                server_port=port,
                packets=int(item["packets"]),
                bytes=int(item["bytes"]),
                first_seen=item.get("first_seen"),
                last_seen=item.get("last_seen"),
            )
        )
    conversations.sort(key=lambda c: c.packets, reverse=True)

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    timeline_events.sort(
        key=lambda item: (item.ts is None, item.ts or 0.0, item.packet or 0)
    )
    if len(timeline_events) > 1200:
        timeline_events = timeline_events[:1200]

    # `total_messages` was incremented once per parsed protocol LINE above, so it
    # reported line count (e.g. 1291 for a single 78-packet message). Derive a
    # real message count from actual message boundaries, preferring the
    # strongest available signal: unique Message-IDs, then SMTP DATA
    # transactions, then POP3 RETR / IMAP FETCH retrievals.
    message_estimate = (
        len(message_id_counts)
        or int(smtp_command_counts.get("DATA", 0))
        or int(pop3_command_counts.get("RETR", 0))
        or int(imap_command_counts.get("FETCH", 0))
    )

    return EmailSummary(
        path=path,
        total_packets=total_packets,
        email_packets=email_packets,
        total_bytes=total_bytes,
        total_messages=message_estimate,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        server_ports=server_ports,
        protocol_counts=protocol_counts,
        email_counts=email_counts,
        from_counts=from_counts,
        to_counts=to_counts,
        subject_counts=subject_counts,
        username_counts=username_counts,
        password_counts=password_counts,
        secret_counts=secret_counts,
        auth_methods=auth_methods,
        smtp_command_counts=smtp_command_counts,
        imap_command_counts=imap_command_counts,
        pop3_command_counts=pop3_command_counts,
        response_counts=response_counts,
        webmail_provider_counts=webmail_provider_counts,
        webmail_host_counts=webmail_host_counts,
        webmail_page_counts=webmail_page_counts,
        webmail_action_counts=webmail_action_counts,
        attachment_counts=attachment_counts,
        message_id_counts=message_id_counts,
        auth_result_counts=auth_result_counts,
        originating_ip_counts=originating_ip_counts,
        mailer_counts=mailer_counts,
        url_counts=url_counts,
        hostname_counts=hostname_counts,
        domain_counts=domain_counts,
        auth_failure_ip_counts=auth_failures_by_client,
        auth_success_ip_counts=auth_success_by_client,
        plaintext_strings=plaintext_strings,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        timeline_events=timeline_events,
        deterministic_checks=deterministic_checks,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )


def merge_email_summaries(summaries: Iterable[EmailSummary]) -> EmailSummary:
    summary_list = list(summaries)
    if not summary_list:
        return EmailSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            email_packets=0,
            total_bytes=0,
            total_messages=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            server_ports=Counter(),
            protocol_counts=Counter(),
            email_counts=Counter(),
            from_counts=Counter(),
            to_counts=Counter(),
            subject_counts=Counter(),
            username_counts=Counter(),
            password_counts=Counter(),
            secret_counts=Counter(),
            auth_methods=Counter(),
            smtp_command_counts=Counter(),
            imap_command_counts=Counter(),
            pop3_command_counts=Counter(),
            response_counts=Counter(),
            webmail_provider_counts=Counter(),
            webmail_host_counts=Counter(),
            webmail_page_counts=Counter(),
            webmail_action_counts=Counter(),
            attachment_counts=Counter(),
            message_id_counts=Counter(),
            auth_result_counts=Counter(),
            originating_ip_counts=Counter(),
            mailer_counts=Counter(),
            url_counts=Counter(),
            hostname_counts=Counter(),
            domain_counts=Counter(),
            auth_failure_ip_counts=Counter(),
            auth_success_ip_counts=Counter(),
            plaintext_strings=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            timeline_events=[],
            deterministic_checks={},
            errors=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=0.0,
        )

    total_packets = 0
    email_packets = 0
    total_bytes = 0
    total_messages = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds = 0.0

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_ports: Counter[int] = Counter()
    protocol_counts: Counter[str] = Counter()
    email_counts: Counter[str] = Counter()
    from_counts: Counter[str] = Counter()
    to_counts: Counter[str] = Counter()
    subject_counts: Counter[str] = Counter()
    username_counts: Counter[str] = Counter()
    password_counts: Counter[str] = Counter()
    secret_counts: Counter[str] = Counter()
    auth_methods: Counter[str] = Counter()
    smtp_command_counts: Counter[str] = Counter()
    imap_command_counts: Counter[str] = Counter()
    pop3_command_counts: Counter[str] = Counter()
    response_counts: Counter[str] = Counter()
    webmail_provider_counts: Counter[str] = Counter()
    webmail_host_counts: Counter[str] = Counter()
    webmail_page_counts: Counter[str] = Counter()
    webmail_action_counts: Counter[str] = Counter()
    attachment_counts: Counter[str] = Counter()
    message_id_counts: Counter[str] = Counter()
    auth_result_counts: Counter[str] = Counter()
    originating_ip_counts: Counter[str] = Counter()
    mailer_counts: Counter[str] = Counter()
    url_counts: Counter[str] = Counter()
    hostname_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    auth_failure_ip_counts: Counter[str] = Counter()
    auth_success_ip_counts: Counter[str] = Counter()
    plaintext_strings: Counter[str] = Counter()
    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []
    artifacts: list[EmailArtifact] = []
    timeline_events: list[EmailTimelineEvent] = []
    errors: list[str] = []
    deterministic_checks: dict[str, list[str]] = defaultdict(list)

    conv_map: dict[tuple[str, str, str, int], dict[str, object]] = {}
    seen_detections: set[tuple[str, str, str]] = set()
    seen_errors: set[str] = set()
    seen_checks: set[tuple[str, str]] = set()

    for summary in summary_list:
        total_packets += summary.total_packets
        email_packets += summary.email_packets
        total_bytes += summary.total_bytes
        total_messages += summary.total_messages
        if summary.first_seen is not None and (
            first_seen is None or summary.first_seen < first_seen
        ):
            first_seen = summary.first_seen
        if summary.last_seen is not None and (
            last_seen is None or summary.last_seen > last_seen
        ):
            last_seen = summary.last_seen
        if summary.duration_seconds is not None:
            duration_seconds += summary.duration_seconds

        client_counts.update(summary.client_counts)
        server_counts.update(summary.server_counts)
        server_ports.update(summary.server_ports)
        protocol_counts.update(summary.protocol_counts)
        email_counts.update(summary.email_counts)
        from_counts.update(summary.from_counts)
        to_counts.update(summary.to_counts)
        subject_counts.update(summary.subject_counts)
        username_counts.update(summary.username_counts)
        password_counts.update(summary.password_counts)
        secret_counts.update(summary.secret_counts)
        auth_methods.update(summary.auth_methods)
        smtp_command_counts.update(summary.smtp_command_counts)
        imap_command_counts.update(summary.imap_command_counts)
        pop3_command_counts.update(summary.pop3_command_counts)
        response_counts.update(summary.response_counts)
        webmail_provider_counts.update(summary.webmail_provider_counts)
        webmail_host_counts.update(summary.webmail_host_counts)
        webmail_page_counts.update(summary.webmail_page_counts)
        webmail_action_counts.update(summary.webmail_action_counts)
        attachment_counts.update(summary.attachment_counts)
        message_id_counts.update(summary.message_id_counts)
        auth_result_counts.update(summary.auth_result_counts)
        originating_ip_counts.update(summary.originating_ip_counts)
        mailer_counts.update(summary.mailer_counts)
        url_counts.update(summary.url_counts)
        hostname_counts.update(summary.hostname_counts)
        domain_counts.update(summary.domain_counts)
        auth_failure_ip_counts.update(summary.auth_failure_ip_counts)
        auth_success_ip_counts.update(summary.auth_success_ip_counts)
        plaintext_strings.update(summary.plaintext_strings)

        for det in summary.detections:
            key = (
                str(det.get("severity", "")),
                str(det.get("summary", "")),
                str(det.get("details", "")),
            )
            if key in seen_detections:
                continue
            seen_detections.add(key)
            detections.append(det)


        for key, values in (summary.deterministic_checks or {}).items():
            for value in values:
                marker = (str(key), str(value))
                if marker in seen_checks:
                    continue
                seen_checks.add(marker)
                deterministic_checks[str(key)].append(str(value))

        for err in summary.errors:
            if err in seen_errors:
                continue
            seen_errors.add(err)
            errors.append(err)

        for conv in summary.conversations:
            key = (conv.client_ip, conv.server_ip, conv.protocol, conv.server_port)
            current = conv_map.get(key)
            if current is None:
                conv_map[key] = {
                    "packets": conv.packets,
                    "bytes": conv.bytes,
                    "first_seen": conv.first_seen,
                    "last_seen": conv.last_seen,
                }
                continue
            current["packets"] = int(current["packets"]) + conv.packets
            current["bytes"] = int(current["bytes"]) + conv.bytes
            if conv.first_seen is not None and (
                current["first_seen"] is None or conv.first_seen < current["first_seen"]
            ):
                current["first_seen"] = conv.first_seen
            if conv.last_seen is not None and (
                current["last_seen"] is None or conv.last_seen > current["last_seen"]
            ):
                current["last_seen"] = conv.last_seen

    # A row or string seen in several captures is listed once, its counts added.
    from .rollup import merge_records

    anomalies = merge_records([list(summary.anomalies or []) for summary in summary_list])
    artifacts = merge_records([list(summary.artifacts or []) for summary in summary_list])
    timeline_events = merge_records([list(summary.timeline_events or []) for summary in summary_list])

    conversations = [
        EmailConversation(
            client_ip=key[0],
            server_ip=key[1],
            protocol=key[2],
            server_port=key[3],
            packets=int(value["packets"]),
            bytes=int(value["bytes"]),
            first_seen=value.get("first_seen"),
            last_seen=value.get("last_seen"),
        )
        for key, value in conv_map.items()
    ]
    conversations.sort(key=lambda c: c.packets, reverse=True)

    timeline_events = sorted(
        timeline_events, key=lambda item: (item.ts is None, item.ts or 0.0, item.packet or 0)
    )

    # The rolled-up duration is the window the merged report spans (min
    # first_seen to max last_seen), as the base summary does; summing the
    # per-capture durations made one report show two different durations for
    # the same inputs, and undercounted every rate derived from it.
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, float(last_seen) - float(first_seen))
    return EmailSummary(
        path=Path(f"ALL_PCAPS_{len(summary_list)}"),
        total_packets=total_packets,
        email_packets=email_packets,
        total_bytes=total_bytes,
        total_messages=total_messages,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        server_ports=server_ports,
        protocol_counts=protocol_counts,
        email_counts=email_counts,
        from_counts=from_counts,
        to_counts=to_counts,
        subject_counts=subject_counts,
        username_counts=username_counts,
        password_counts=password_counts,
        secret_counts=secret_counts,
        auth_methods=auth_methods,
        smtp_command_counts=smtp_command_counts,
        imap_command_counts=imap_command_counts,
        pop3_command_counts=pop3_command_counts,
        response_counts=response_counts,
        webmail_provider_counts=webmail_provider_counts,
        webmail_host_counts=webmail_host_counts,
        webmail_page_counts=webmail_page_counts,
        webmail_action_counts=webmail_action_counts,
        attachment_counts=attachment_counts,
        message_id_counts=message_id_counts,
        auth_result_counts=auth_result_counts,
        originating_ip_counts=originating_ip_counts,
        mailer_counts=mailer_counts,
        url_counts=url_counts,
        hostname_counts=hostname_counts,
        domain_counts=domain_counts,
        auth_failure_ip_counts=auth_failure_ip_counts,
        auth_success_ip_counts=auth_success_ip_counts,
        plaintext_strings=plaintext_strings,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        timeline_events=timeline_events,
        deterministic_checks={k: list(v) for k, v in deterministic_checks.items()},
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )
