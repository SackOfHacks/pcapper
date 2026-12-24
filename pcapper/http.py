from __future__ import annotations

from .utils import shannon_entropy as _shannon_entropy, packet_length

import base64
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .device_detection import append_device_fingerprints, device_fingerprints_from_text
from .dns import vt_lookup_candidate
from .lite import UNSUPPORTED, LitePacket
from .skeptical import is_software_update_host
from .pcap_cache import PcapMeta, iter_packets
from .utils import (
    counter_inc,
    decode_payload,
    detect_file_type_bytes,
    env_int,
    extract_packet_endpoints,
    memoize_analysis,
    network_egress_allowed,
    safe_float,
    set_add_cap,
    setdict_add,
)
from .utils import vt_api_key

try:
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    IPv6 = None  # type: ignore
    Raw = None  # type: ignore


HTTP_METHODS = {
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "TRACE",
    "CONNECT",
    # WebDAV (RFC 4918/3253/5323). The method-misuse detection below tests
    # for PROPFIND, which could never fire while the verb was not parsed.
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "REPORT",
    "SEARCH",
}
# Cheap gate applied to the first bytes of a TCP payload before any decoding:
# an HTTP request start line or a status line. Everything else in the capture
# (TLS, SMB, RDP, ...) is skipped without being UTF-8 decoded and split.
_HTTP_START_RE = re.compile(
    rb"^(?:" + b"|".join(sorted(m.encode() for m in HTTP_METHODS)) + rb") \S"
    rb"|^HTTP/\S+ \d"
)
_WINDOWS_NT_RE = re.compile(r"Windows NT (\d+\.\d+)")
_URI_SPLIT_RE = re.compile(r"[/?&=]")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
_HAS_DIGIT_RE = re.compile(r"\d")
_IPV4_LITERAL_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_TOKEN_RE = re.compile(
    r"(?i)(session|sessid|jsessionid|phpsessid|token|auth|sid)=([A-Za-z0-9._-]{6,})"
)
_FILENAME_DISPOSITION_RE = re.compile(r"filename=\"?([^\";]+)", re.IGNORECASE)
_EXTENSIONLESS_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,}")
# Bounded per-entity sample lists; see the DNS analyzer for the same pattern.
_MAX_CHANNEL_TIMES = 512
_MAX_POST_PAYLOADS = 2000
SUSPICIOUS_UA = (
    "sqlmap",
    "nikto",
    "nmap",
    "acunetix",
    "python-requests",
    "curl",
    "wget",
    "masscan",
)
# Extensions worth surfacing as "suspicious file artifacts" when served over
# HTTP. `.js` is deliberately excluded: JavaScript is ubiquitous in normal web
# traffic (jquery, plugins, etc.) and flagging every script resource buries the
# real executable/dropper downloads. Malicious script delivery still surfaces
# via high-entropy URI, content-type mismatch, and the file-carving module.
SUSPICIOUS_EXT = {
    ".exe",
    ".dll",
    ".ps1",
    ".vbs",
    ".jar",
    ".bat",
    ".scr",
    ".zip",
    ".rar",
}
# Content types that are executable code. A download whose magic bytes resolve
# to one of these while the filename/Content-Type claims a non-executable type
# is the high-confidence "masquerading" case (e.g. an EXE served as image.gif).
EXECUTABLE_FILE_TYPES = {"EXE/DLL", "ELF"}

# Webshell / command-injection URI markers. Tokens are bounded by non-alnum so
# "exec" doesn't fire on "/execute", "eval" on "/evaluation", "curl" on "curly",
# etc. (the old `token in uri` substring test produced heavy false positives).
SUSPICIOUS_URI_RE = re.compile(
    r"(?<![a-z0-9])cmd=|(?<![a-z0-9])"
    r"(?:exec|eval|powershell|whoami|wget|curl|nc -|/bin/sh|/bin/bash)"
    r"(?![a-z0-9])|/(?:shell|webshell|c99|r57|wso|b374k)(?![a-z0-9])",
    re.IGNORECASE,
)
SUSPICIOUS_UPLOAD_PATH_KEYWORDS = {
    "upload",
    "import",
    "sync",
    "backup",
    "dump",
    "export",
    "submit",
    "collect",
    "exfil",
    "archive",
}
WEB_SHELL_EXTS = {
    ".php",
    ".jsp",
    ".jspx",
    ".asp",
    ".aspx",
    ".ashx",
    ".cfm",
    ".pl",
    ".cgi",
}
COMMON_AUTH_SCHEMES = {
    "BASIC",
    "BEARER",
    "DIGEST",
    "NEGOTIATE",
    "NTLM",
    "AWS4-HMAC-SHA256",
}

MAX_HTTP_UNIQUE = env_int("PCAPPER_MAX_HTTP_UNIQUE", 50000, minimum=1)
MAX_HTTP_CONVERSATIONS = env_int("PCAPPER_MAX_HTTP_CONVERSATIONS", 50000, minimum=1)
MAX_HTTP_PENDING = env_int("PCAPPER_MAX_HTTP_PENDING", 200, minimum=1)
MAX_HTTP_CHANNELS = env_int("PCAPPER_MAX_HTTP_CHANNELS", 10000, minimum=1)
MIN_HTTP_DOWNLOAD_BYTES = env_int("PCAPPER_MIN_HTTP_DOWNLOAD_BYTES", 512, minimum=0)
MAX_HTTP_DETECTION_EVIDENCE = env_int("PCAPPER_MAX_HTTP_DETECTION_EVIDENCE", 12, minimum=1)
MAX_VT_CACHE = env_int("PCAPPER_VT_CACHE_SIZE", 2048, minimum=1)
MAX_VT_LOOKUPS = env_int("PCAPPER_VT_MAX_LOOKUPS", 500, minimum=1)
VT_TIMEOUT = float(env_int("PCAPPER_VT_TIMEOUT", 8, minimum=1))
VT_BUDGET_SECONDS = float(env_int("PCAPPER_VT_BUDGET_SECONDS", 120, minimum=1))

_VT_CACHE: "OrderedDict[str, dict[str, object]]" = OrderedDict()


@dataclass(frozen=True)
class HttpConversation:
    client_ip: str
    server_ip: str
    requests: int
    responses: int
    bytes: int
    methods: Counter[str]
    statuses: Counter[str]
    first_seen: Optional[float]
    last_seen: Optional[float]


@dataclass(frozen=True)
class HttpSummary:
    path: Path
    total_packets: int
    total_bytes: int
    total_requests: int
    total_responses: int
    unique_clients: int
    unique_servers: int
    method_counts: Counter[str]
    status_counts: Counter[str]
    host_counts: Counter[str]
    host_ip_counts: dict[str, Counter[str]]
    url_counts: Counter[str]
    referrer_counts: Counter[str]
    referrer_request_host_counts: dict[str, Counter[str]]
    referrer_host_counts: Counter[str]
    referrer_scheme_counts: Counter[str]
    referrer_path_counts: Counter[str]
    referrer_token_counts: Counter[str]
    referrer_ip_hosts: Counter[str]
    referrer_present: int
    referrer_missing: int
    referrer_cross_host: int
    referrer_https_to_http: int
    user_agents: Counter[str]
    server_headers: Counter[str]
    device_fingerprints: Counter[str]
    content_types: Counter[str]
    file_artifacts: Counter[str]
    session_tokens: Counter[str]
    client_counts: Counter[str]
    server_counts: Counter[str]
    client_host_counts: dict[str, Counter[str]]
    server_host_counts: dict[str, Counter[str]]
    version_counts: Counter[str]
    post_payloads: list[dict[str, object]]
    downloads: list[dict[str, object]]
    conversations: list[HttpConversation]
    detections: list[dict[str, object]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_requests": self.total_requests,
            "total_responses": self.total_responses,
            "unique_clients": self.unique_clients,
            "unique_servers": self.unique_servers,
            "method_counts": dict(self.method_counts),
            "status_counts": dict(self.status_counts),
            "host_counts": dict(self.host_counts),
            "host_ip_counts": {
                host: dict(ips) for host, ips in self.host_ip_counts.items()
            },
            "url_counts": dict(self.url_counts),
            "referrer_counts": dict(self.referrer_counts),
            "referrer_request_host_counts": {
                ref: dict(hosts)
                for ref, hosts in self.referrer_request_host_counts.items()
            },
            "referrer_host_counts": dict(self.referrer_host_counts),
            "referrer_scheme_counts": dict(self.referrer_scheme_counts),
            "referrer_path_counts": dict(self.referrer_path_counts),
            "referrer_token_counts": dict(self.referrer_token_counts),
            "referrer_ip_hosts": dict(self.referrer_ip_hosts),
            "referrer_present": self.referrer_present,
            "referrer_missing": self.referrer_missing,
            "referrer_cross_host": self.referrer_cross_host,
            "referrer_https_to_http": self.referrer_https_to_http,
            "user_agents": dict(self.user_agents),
            "server_headers": dict(self.server_headers),
            "device_fingerprints": dict(self.device_fingerprints),
            "content_types": dict(self.content_types),
            "file_artifacts": dict(self.file_artifacts),
            "session_tokens": dict(self.session_tokens),
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "client_host_counts": {
                ip: dict(hosts) for ip, hosts in self.client_host_counts.items()
            },
            "server_host_counts": {
                ip: dict(hosts) for ip, hosts in self.server_host_counts.items()
            },
            "version_counts": dict(self.version_counts),
            "post_payloads": list(self.post_payloads),
            "downloads": list(self.downloads),
            "conversations": [
                {
                    "client_ip": conv.client_ip,
                    "server_ip": conv.server_ip,
                    "requests": conv.requests,
                    "responses": conv.responses,
                    "bytes": conv.bytes,
                    "methods": dict(conv.methods),
                    "statuses": dict(conv.statuses),
                    "first_seen": conv.first_seen,
                    "last_seen": conv.last_seen,
                }
                for conv in self.conversations
            ],
            "detections": list(self.detections),
            "errors": list(self.errors),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
        }


def _parse_headers(lines: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in lines:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return headers


def _extract_url(host: str, uri: str) -> str:
    if uri.startswith("http://") or uri.startswith("https://"):
        return uri
    if host:
        return f"http://{host}{uri}"
    return uri


def _safe_urlparse(url: str):
    """urlparse() that never raises. Python's urlsplit rejects malformed
    netlocs (e.g. an unbalanced IPv6 bracket -> "Invalid IPv6 URL"), which would
    otherwise crash the whole HTTP analysis on a single bad request URL."""
    try:
        return urlparse(url)
    except ValueError:
        return urlparse("")


def _normalize_host(host: str) -> str:
    value = host.strip().lower()
    parsed = _safe_urlparse(f"//{value}")
    return parsed.hostname or value.split(":", 1)[0]


def _parse_referrer(referrer: str) -> tuple[str, str, str]:
    ref = referrer.strip()
    if not ref or ref == "-":
        return "", "", ""
    parsed = _safe_urlparse(ref)
    if not parsed.scheme and not parsed.netloc and ref.startswith("/"):
        return "", "", ref
    if not parsed.scheme and not parsed.netloc:
        parsed = _safe_urlparse(f"http://{ref}")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, path


def _extract_filename(headers: dict[str, str], uri: str) -> Optional[str]:
    content_disp = headers.get("content-disposition", "")
    match = _FILENAME_DISPOSITION_RE.search(content_disp)
    if match:
        return match.group(1)
    if "/" in uri:
        name = uri.split("?")[0].rsplit("/", 1)[-1]
        if "." in name:
            return name
        # Malware delivery paths are sometimes extensionless random-like tokens.
        # Keep strict bounds to avoid normal endpoint path noise.
        if len(name) >= 24 and _EXTENSIONLESS_TOKEN_RE.fullmatch(name):
            return name
    return None


def _expected_type_from_filename(
    filename: str | None,
    content_type: str | None,
) -> Optional[str]:
    ext = ""
    if filename and "." in filename:
        ext = "." + filename.lower().rsplit(".", 1)[-1]
    if ext in {".exe", ".dll", ".sys", ".scr"}:
        return "EXE/DLL"
    if ext in {".zip", ".rar", ".7z", ".iso", ".img"}:
        return "ZIP/Office"
    if ext == ".pdf":
        return "PDF"
    if ext == ".png":
        return "PNG"
    if ext in {".jpg", ".jpeg"}:
        return "JPG"
    if ext == ".gif":
        return "GIF"

    ctype = (content_type or "").lower()
    if "pdf" in ctype:
        return "PDF"
    if "zip" in ctype:
        return "ZIP/Office"
    if "msword" in ctype or "word" in ctype:
        return "DOC"
    if "excel" in ctype:
        return "XLS"
    if "powerpoint" in ctype:
        return "PPT"
    if "png" in ctype:
        return "PNG"
    if "jpeg" in ctype or "jpg" in ctype:
        return "JPG"
    if "gif" in ctype:
        return "GIF"
    return None


def _extract_tokens(text: str) -> list[str]:
    return [match.group(0) for match in _TOKEN_RE.finditer(text)]


def _token_fingerprint(token: str) -> str:
    # Token redaction intentionally disabled: session/auth tokens are shown in
    # full by default (this is a forensic tool). The value is still used as the
    # grouping key for replay/reuse detection, so behavior is unchanged.
    return token


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    mid = len(sorted_vals) // 2
    if len(sorted_vals) % 2 == 0:
        return (sorted_vals[mid - 1] + sorted_vals[mid]) / 2.0
    return sorted_vals[mid]


def _mad(values: list[float], center: float) -> float:
    if not values:
        return 0.0
    return _median([abs(v - center) for v in values])


def _parse_content_length(headers: dict[str, str]) -> Optional[int]:
    value = headers.get("content-length", "")
    if not value:
        return None
    try:
        length = int(value.strip())
    except Exception:
        return None
    if length < 0:
        return None
    return length


def _vt_url_id(url: str) -> str:
    return (
        base64.urlsafe_b64encode(url.encode("utf-8", errors="ignore"))
        .decode("ascii")
        .rstrip("=")
    )


def _vt_lookup_domain(
    domain: str, api_key: str
) -> tuple[Optional[dict[str, object]], Optional[str]]:
    if not network_egress_allowed():
        return None, f"VT lookup skipped for {domain}: network egress is disabled."
    # Wire-derived name: percent-encode so it cannot rewrite the request path.
    vt_url = "https://www.virustotal.com/api/v3/domains/" + urllib.parse.quote(domain, safe="")
    headers = {"x-apikey": api_key}
    req = urllib.request.Request(vt_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=VT_TIMEOUT) as resp:
            if resp.status != 200:
                return None, f"VT lookup failed for {domain}: HTTP {resp.status}"
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, None
        return None, f"VT lookup failed for {domain}: HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return None, f"VT lookup failed for {domain}: {exc.reason}"
    except Exception as exc:
        return None, f"VT lookup failed for {domain}: {type(exc).__name__}: {exc}"

    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    result = {
        "target": domain,
        "type": "domain",
        "harmless": int(stats.get("harmless", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "malicious": int(stats.get("malicious", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
        "reputation": attrs.get("reputation", 0),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "report_url": f"https://www.virustotal.com/gui/domain/{domain}",
    }
    return result, None


def _vt_lookup_url(
    url: str, api_key: str
) -> tuple[Optional[dict[str, object]], Optional[str]]:
    if not network_egress_allowed():
        return None, f"VT lookup skipped for {url}: network egress is disabled."
    url_id = _vt_url_id(url)
    vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key}
    req = urllib.request.Request(vt_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=VT_TIMEOUT) as resp:
            if resp.status != 200:
                return None, f"VT lookup failed for {url}: HTTP {resp.status}"
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, None
        return None, f"VT lookup failed for {url}: HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return None, f"VT lookup failed for {url}: {exc.reason}"
    except Exception as exc:
        return None, f"VT lookup failed for {url}: {type(exc).__name__}: {exc}"

    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    result = {
        "target": url,
        "type": "url",
        "harmless": int(stats.get("harmless", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "malicious": int(stats.get("malicious", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
        "reputation": attrs.get("reputation", 0),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "report_url": f"https://www.virustotal.com/gui/url/{url_id}",
    }
    return result, None


def _vt_target_allowed(kind: str, target: str) -> bool:
    """Only public hostnames — and URLs on public hostnames — leave the box."""
    if kind == "url":
        host = (_safe_urlparse(target).hostname or "").lower()
        return bool(host) and vt_lookup_candidate(host)
    return vt_lookup_candidate(target)


def _vt_lookup_targets(
    targets: list[tuple[str, str]],
    api_key: str,
    *,
    lookup_domain=None,
    lookup_url=None,
    budget_seconds: float | None = None,
) -> tuple[list[dict[str, object]], list[str]]:
    """Look up ``(kind, target)`` pairs until the count cap or the time budget.

    Internal / non-public targets are withheld and counted, never sent.
    ``lookup_domain``/``lookup_url``/``budget_seconds`` are injectable for tests.
    """
    results: list[dict[str, object]] = []
    errors: list[str] = []
    if not targets:
        return results, errors
    lookup_domain = lookup_domain or _vt_lookup_domain
    lookup_url = lookup_url or _vt_lookup_url
    budget = VT_BUDGET_SECONDS if budget_seconds is None else budget_seconds

    max_lookups = MAX_VT_LOOKUPS
    if max_lookups <= 0:
        max_lookups = len(targets)

    allowed = [(kind, target) for kind, target in targets if _vt_target_allowed(kind, target)]
    withheld = len(targets) - len(allowed)
    if withheld:
        errors.append(
            f"VT: {withheld} internal/non-public target(s) withheld from lookup "
            "(local TLDs, IP-literal and single-label hosts are never sent)."
        )
    if len(allowed) > max_lookups:
        errors.append(
            f"VT lookups capped at {max_lookups} targets (set PCAPPER_VT_MAX_LOOKUPS to raise)."
        )
        allowed = allowed[:max_lookups]

    started = time.monotonic()
    for idx, (kind, target) in enumerate(allowed):
        key = f"{kind}:{target}"
        cached = _VT_CACHE.get(key)
        if cached is not None:
            _VT_CACHE.move_to_end(key)
            results.append(cached)
            continue
        if time.monotonic() - started > budget:
            errors.append(
                f"VT time budget of {budget:.0f}s spent after {idx}/{len(allowed)} "
                "lookups; remaining targets not looked up (PCAPPER_VT_BUDGET_SECONDS)."
            )
            break
        if kind == "url":
            vt_result, err = lookup_url(target, api_key)
        else:
            vt_result, err = lookup_domain(target, api_key)
        if vt_result:
            results.append(vt_result)
            _VT_CACHE[key] = vt_result
            if len(_VT_CACHE) > MAX_VT_CACHE:
                _VT_CACHE.popitem(last=False)
        if err:
            errors.append(err)
        if idx + 1 < len(allowed):
            time.sleep(0.05)
    return results, errors


def _append_evidence(bucket: list[dict[str, object]], item: dict[str, object]) -> None:
    if len(bucket) >= MAX_HTTP_DETECTION_EVIDENCE:
        return
    bucket.append(item)


def _summarize_evidence(
    evidence: list[dict[str, object]],
) -> tuple[Counter[str], list[int]]:
    ip_counts: Counter[str] = Counter()
    packets: list[int] = []
    for item in evidence:
        for key in ("src", "dst", "client", "server", "ip"):
            value = item.get(key)
            if value:
                ip_counts[str(value)] += 1
        pkt = item.get("packet")
        if isinstance(pkt, int):
            packets.append(pkt)
    return ip_counts, packets


@memoize_analysis
def analyze_http(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    vt_lookup: bool = False,
    target_ip: str | None = None,
    hostname_query: str | None = None,
    port_filter: int | None = None,
    search_query: str | None = None,
    discover_files: bool = True,
) -> HttpSummary:
    """``discover_files=False`` skips the file analysis that replaces the
    file transfers seen packet by packet with the reassembled ones (and the
    suspicious-file and masquerading evidence drawn from them): for callers
    that read only the requests and URLs."""
    errors: list[str] = []
    if IP is None and IPv6 is None:
        errors.append("Scapy IP layers unavailable; install scapy for HTTP analysis.")
        return HttpSummary(
            path=path,
            total_packets=0,
            total_bytes=0,
            total_requests=0,
            total_responses=0,
            unique_clients=0,
            unique_servers=0,
            method_counts=Counter(),
            status_counts=Counter(),
            host_counts=Counter(),
            host_ip_counts={},
            url_counts=Counter(),
            referrer_counts=Counter(),
            referrer_request_host_counts={},
            referrer_host_counts=Counter(),
            referrer_scheme_counts=Counter(),
            referrer_path_counts=Counter(),
            referrer_token_counts=Counter(),
            referrer_ip_hosts=Counter(),
            referrer_present=0,
            referrer_missing=0,
            referrer_cross_host=0,
            referrer_https_to_http=0,
            user_agents=Counter(),
            server_headers=Counter(),
            device_fingerprints=Counter(),
            content_types=Counter(),
            file_artifacts=Counter(),
            session_tokens=Counter(),
            client_counts=Counter(),
            server_counts=Counter(),
            client_host_counts={},
            server_host_counts={},
            version_counts=Counter(),
            post_payloads=[],
            downloads=[],
            conversations=[],
            detections=[],
            errors=errors,
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    total_bytes = 0
    total_requests = 0
    total_responses = 0
    method_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    host_counts: Counter[str] = Counter()
    host_ip_counts: dict[str, Counter[str]] = defaultdict(Counter)
    url_counts: Counter[str] = Counter()
    referrer_counts: Counter[str] = Counter()
    referrer_request_host_counts: dict[str, Counter[str]] = defaultdict(Counter)
    referrer_host_counts: Counter[str] = Counter()
    referrer_scheme_counts: Counter[str] = Counter()
    referrer_path_counts: Counter[str] = Counter()
    referrer_token_counts: Counter[str] = Counter()
    referrer_ip_hosts: Counter[str] = Counter()
    referrer_present = 0
    referrer_missing = 0
    referrer_cross_host = 0
    referrer_https_to_http = 0
    user_agents: Counter[str] = Counter()
    server_headers: Counter[str] = Counter()
    device_fingerprints: Counter[str] = Counter()
    content_types: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    session_tokens: Counter[str] = Counter()
    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    # client_host_counts is derived after the loop from server_host_counts (see
    # the summary construction) -- the Host header names servers, not clients.
    server_host_counts: dict[str, Counter[str]] = defaultdict(Counter)
    version_counts: Counter[str] = Counter()
    post_payloads: list[dict[str, object]] = []
    downloads: list[dict[str, object]] = []
    risky_method_evidence: list[dict[str, object]] = []
    suspicious_ua_evidence: list[dict[str, object]] = []
    long_url_evidence: list[dict[str, object]] = []
    suspicious_file_evidence: list[dict[str, object]] = []
    error_response_evidence: list[dict[str, object]] = []
    referrer_https_to_http_evidence: list[dict[str, object]] = []
    referrer_token_evidence: list[dict[str, object]] = []
    referrer_ip_evidence: list[dict[str, object]] = []
    referrer_cross_host_evidence: list[dict[str, object]] = []
    auth_evidence: list[dict[str, object]] = []
    unusual_auth_evidence: list[dict[str, object]] = []
    upload_profile_evidence: list[dict[str, object]] = []
    webshell_evidence: list[dict[str, object]] = []
    beacon_http_evidence: list[dict[str, object]] = []
    uri_entropy_evidence: list[dict[str, object]] = []
    host_header_anomaly_evidence: list[dict[str, object]] = []
    ua_spoof_evidence: list[dict[str, object]] = []
    token_replay_evidence: list[dict[str, object]] = []
    burst_fanout_evidence: list[dict[str, object]] = []
    content_type_mismatch_evidence: list[dict[str, object]] = []

    auth_scheme_counts: Counter[str] = Counter()
    auth_attempts_by_src: Counter[str] = Counter()
    auth_failures_by_client: Counter[str] = Counter()
    upload_profiles: dict[tuple[str, str, str, str, str], dict[str, object]] = {}
    request_channel_times: dict[tuple[str, str, str, str, str], list[float]] = (
        defaultdict(list)
    )
    suspicious_exec_uri_hits: Counter[str] = Counter()
    token_to_sources: dict[str, set[str]] = defaultdict(set)
    source_to_hosts: dict[str, set[str]] = defaultdict(set)
    client_user_agents: dict[str, set[str]] = defaultdict(set)
    source_to_urls: dict[str, set[str]] = defaultdict(set)
    source_requests: Counter[str] = Counter()
    source_error_responses: Counter[str] = Counter()
    uri_to_targets: dict[str, set[str]] = defaultdict(set)

    conversations: dict[tuple[str, str], dict[str, object]] = defaultdict(
        lambda: {
            "requests": 0,
            "responses": 0,
            "bytes": 0,
            "methods": Counter(),
            "statuses": Counter(),
            "first_seen": None,
            "last_seen": None,
        }
    )
    pending_requests: dict[tuple[str, int, str, int], list[dict[str, str]]] = (
        defaultdict(list)
    )

    clients: set[str] = set()
    servers: set[str] = set()

    skipped_conversations = 0
    skipped_pending_flows = 0
    skipped_upload_profiles = 0
    skipped_channel_keys = 0

    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    target_ip_value = str(target_ip or "").strip()
    hostname_token = str(hostname_query or "").strip().lower()
    search_token = str(search_query or "").strip().lower()
    port_filter_value = int(port_filter) if isinstance(port_filter, int) else None
    skipped_packets = 0
    first_skip_error: str | None = None

    for pkt_index, pkt in enumerate(
        iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True),
        start=1,
    ):
        total_packets += 1
        pkt_len = packet_length(pkt)
        total_bytes += pkt_len

        if TCP is None or Raw is None:
            continue
        if type(pkt) is LitePacket:
            # Only a TCP segment whose payload opens like HTTP goes further:
            # decided from the record's bytes, the rest is never dissected.
            l4 = pkt.lite_l4()
            if l4 is None:
                continue  # no TCP layer
            if l4 is not UNSUPPORTED:
                if not l4[0]:
                    continue  # UDP: getlayer(TCP) finds nothing
                if l4[5] >= 0 and (
                    l4[6] <= l4[5]  # empty segment: no Raw layer
                    # bytes(Raw)[:64]: the payload, then any padding behind it
                    or not _HTTP_START_RE.match(pkt.original[l4[5] : l4[5] + 64])
                ):
                    continue
            pkt = pkt.materialize()
        tcp_layer = pkt.getlayer(TCP)  # type: ignore[arg-type]
        if tcp_layer is None:
            continue
        raw_layer = tcp_layer.getlayer(Raw)
        if raw_layer is None:
            continue
        payload = bytes(raw_layer)
        # Start-line gate before any decoding: the vast majority of TCP
        # payloads in a capture are not HTTP and used to be UTF-8 decoded
        # and CRLF-split anyway.
        if not payload or not _HTTP_START_RE.match(payload[:64]):
            continue
        try:
            sport = getattr(tcp_layer, "sport", None)
            dport = getattr(tcp_layer, "dport", None)
            if sport is None or dport is None:
                continue

            src_ip, dst_ip = extract_packet_endpoints(pkt)

            if not src_ip or not dst_ip:
                continue
            if target_ip_value and target_ip_value not in {src_ip, dst_ip}:
                continue
            if (
                isinstance(port_filter_value, int)
                and port_filter_value > 0
                and int(sport) != port_filter_value
                and int(dport) != port_filter_value
            ):
                continue

            text = decode_payload(payload, encoding="utf-8", limit=8192)
            if not text:
                continue
            text_lc = text.lower()
            if search_token and not (
                search_token in text_lc
                or search_token in src_ip.lower()
                or search_token in dst_ip.lower()
                or search_token in str(sport)
                or search_token in str(dport)
            ):
                continue

            lines = text.split("\r\n")
            if not lines:
                continue

            start = lines[0]
            headers = _parse_headers(lines[1:])
            ts = safe_float(getattr(pkt, "time", None))
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts

            if any(start.startswith(m + " ") for m in HTTP_METHODS):
                parts = start.split(" ")
                if len(parts) >= 2:
                    method = parts[0]
                    uri = parts[1]
                    version = parts[2] if len(parts) >= 3 else "HTTP/1.1"
                    if version.startswith("HTTP/"):
                        counter_inc(version_counts, version)
                    host = headers.get("host", "")
                    host_norm = _normalize_host(host) if host else ""
                    url = _extract_url(host, uri)
                    uri_lc = uri.lower()
                    if hostname_token:
                        ref = headers.get("referer") or headers.get("referrer", "")
                        name_blob = f"{host_norm} {host} {uri} {url} {ref}".lower()
                        if (
                            hostname_token not in name_blob
                            and hostname_token not in src_ip.lower()
                            and hostname_token not in dst_ip.lower()
                        ):
                            continue

                    source_requests[src_ip] += 1
                    if host_norm:
                        setdict_add(source_to_hosts, src_ip, host_norm)
                    setdict_add(source_to_urls, src_ip, url)
                    if uri:
                        setdict_add(uri_to_targets, uri, dst_ip)

                    channel_key = (src_ip, dst_ip, host_norm or host, uri, method)
                    if ts is not None:
                        if (
                            channel_key not in request_channel_times
                            and len(request_channel_times) >= MAX_HTTP_CHANNELS
                        ):
                            skipped_channel_keys += 1
                        else:
                            channel_times = request_channel_times[channel_key]
                            if len(channel_times) < _MAX_CHANNEL_TIMES:
                                channel_times.append(ts)

                    auth_header = headers.get("authorization", "")
                    if auth_header:
                        scheme = (
                            auth_header.split(" ", 1)[0].strip().upper()
                            if " " in auth_header
                            else auth_header.strip().upper()
                        )
                        counter_inc(auth_scheme_counts, scheme or "UNKNOWN")
                        auth_attempts_by_src[src_ip] += 1
                        _append_evidence(
                            auth_evidence,
                            {
                                "packet": pkt_index,
                                "src": src_ip,
                                "dst": dst_ip,
                                "method": method,
                                "host": host_norm or host,
                                "uri": uri,
                                "scheme": scheme or "UNKNOWN",
                            },
                        )
                        if scheme and scheme not in COMMON_AUTH_SCHEMES:
                            _append_evidence(
                                unusual_auth_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "method": method,
                                    "host": host_norm or host,
                                    "uri": uri,
                                    "scheme": scheme,
                                },
                            )

                    # Track token reuse across multiple client IPs for session replay heuristics.
                    cookie_header = headers.get("cookie", "")
                    for raw_token in (
                        _extract_tokens(uri)
                        + _extract_tokens(cookie_header)
                        + _extract_tokens(auth_header)
                    ):
                        token_fp = _token_fingerprint(raw_token)
                        setdict_add(token_to_sources, token_fp, src_ip)

                    if host_norm:
                        try:
                            host_ip = ipaddress.ip_address(host_norm)
                        except ValueError:
                            host_ip = None  # a hostname, not an IP literal
                        if host_ip is not None and host_norm != dst_ip:
                            _append_evidence(
                                host_header_anomaly_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "host": host_norm,
                                    "uri": uri,
                                },
                            )

                    if SUSPICIOUS_URI_RE.search(uri_lc):
                        counter_inc(suspicious_exec_uri_hits, uri)
                        _append_evidence(
                            webshell_evidence,
                            {
                                "packet": pkt_index,
                                "src": src_ip,
                                "dst": dst_ip,
                                "host": host_norm or host,
                                "uri": uri,
                                "method": method,
                            },
                        )

                    # An OCSP GET carries its DER request base64-encoded in
                    # the path (RFC 6960 A.1): high entropy by design.
                    ocsp = str(host_norm or host or "").lower().startswith(("ocsp.", "status.", "crl.")) or uri.startswith("/MF")
                    for chunk in ([] if ocsp else _URI_SPLIT_RE.split(uri)):
                        token = chunk.strip()
                        if len(token) < 24:
                            continue
                        if not _HAS_ALPHA_RE.search(token) or not _HAS_DIGIT_RE.search(token):
                            continue
                        entropy = _shannon_entropy(token)
                        if entropy >= 3.9:
                            _append_evidence(
                                uri_entropy_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "host": host_norm or host,
                                    "uri": uri,
                                    "token": token[:48],
                                    "entropy": round(entropy, 2),
                                },
                            )
                            break

                    if method in ("TRACE", "CONNECT"):
                        _append_evidence(
                            risky_method_evidence,
                            {
                                "packet": pkt_index,
                                "src": src_ip,
                                "dst": dst_ip,
                                "method": method,
                                "host": host_norm or host,
                                "uri": uri,
                                "url": url,
                            },
                        )

                    if len(url) > 200:
                        _append_evidence(
                            long_url_evidence,
                            {
                                "packet": pkt_index,
                                "src": src_ip,
                                "dst": dst_ip,
                                "url": url,
                                "length": len(url),
                            },
                        )

                    referrer = headers.get("referer") or headers.get("referrer", "")
                    if referrer:
                        referrer_present += 1
                        counter_inc(referrer_counts, referrer)
                        if host_norm:
                            counter_inc(
                                referrer_request_host_counts[referrer], host_norm
                            )
                        scheme, ref_host, ref_path = _parse_referrer(referrer)
                        if scheme:
                            counter_inc(referrer_scheme_counts, scheme)
                        if ref_host:
                            counter_inc(referrer_host_counts, ref_host)
                            if _IPV4_LITERAL_RE.fullmatch(ref_host) or ":" in ref_host:
                                counter_inc(referrer_ip_hosts, ref_host)
                                _append_evidence(
                                    referrer_ip_evidence,
                                    {
                                        "packet": pkt_index,
                                        "src": src_ip,
                                        "dst": dst_ip,
                                        "referrer_host": ref_host,
                                        "referrer": referrer,
                                        "host": host_norm or host,
                                        "uri": uri,
                                    },
                                )
                        if ref_path:
                            counter_inc(referrer_path_counts, ref_path)
                        if host_norm and ref_host and ref_host != host_norm:
                            referrer_cross_host += 1
                            _append_evidence(
                                referrer_cross_host_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "referrer_host": ref_host,
                                    "host": host_norm or host,
                                    "uri": uri,
                                    "referrer": referrer,
                                },
                            )
                        if scheme == "https":
                            referrer_https_to_http += 1
                            _append_evidence(
                                referrer_https_to_http_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "referrer": referrer,
                                    "host": host_norm or host,
                                    "uri": uri,
                                },
                            )
                        for token in _extract_tokens(referrer):
                            token_fp = _token_fingerprint(token)
                            counter_inc(referrer_token_counts, token_fp)
                            _append_evidence(
                                referrer_token_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "token_fp": token_fp,
                                    "referrer": referrer,
                                    "host": host_norm or host,
                                    "uri": uri,
                                },
                            )
                    else:
                        referrer_missing += 1

                    total_requests += 1
                    counter_inc(method_counts, method)
                    if host:
                        counter_inc(host_counts, host)
                    host_key = host_norm or host.lower()
                    if host_key:
                        # The HTTP Host header names the SERVER (request target),
                        # so it maps to the destination IP only. Do NOT attribute
                        # it to the client (src_ip) -- that stamped every client
                        # with the hostname of the server it was talking to.
                        counter_inc(host_ip_counts[host_key], dst_ip)
                        counter_inc(server_host_counts[dst_ip], host_key)
                    counter_inc(url_counts, url)

                    ua = headers.get("user-agent", "")
                    if ua:
                        counter_inc(user_agents, ua)
                        set_add_cap(client_user_agents[src_ip], ua, max_size=50)
                        append_device_fingerprints(
                            device_fingerprints,
                            device_fingerprints_from_text(ua, source="HTTP User-Agent"),
                        )
                        if any(tag in ua.lower() for tag in SUSPICIOUS_UA):
                            _append_evidence(
                                suspicious_ua_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "user_agent": ua,
                                    "host": host_norm or host,
                                    "uri": uri,
                                },
                            )
                        ua_lc = ua.lower()
                        if "mozilla/" in ua_lc:
                            has_accept = bool(headers.get("accept", ""))
                            has_lang = bool(headers.get("accept-language", ""))
                            has_modern_hint = bool(
                                headers.get("sec-ch-ua", "")
                                or headers.get("sec-fetch-site", "")
                            )
                            if not has_accept or not has_lang:
                                _append_evidence(
                                    ua_spoof_evidence,
                                    {
                                        "packet": pkt_index,
                                        "src": src_ip,
                                        "dst": dst_ip,
                                        "host": host_norm or host,
                                        "uri": uri,
                                        "user_agent": ua,
                                        "accept": headers.get("accept", "-"),
                                        "accept_language": headers.get(
                                            "accept-language", "-"
                                        ),
                                        "sec_ch_ua": headers.get("sec-ch-ua", "-")
                                        if has_modern_hint
                                        else "-",
                                    },
                                )

                    tokens = _extract_tokens(uri)
                    for token in tokens:
                        counter_inc(session_tokens, _token_fingerprint(token))

                    filename = _extract_filename(headers, uri)
                    if filename:
                        counter_inc(file_artifacts, filename)
                        if any(
                            filename.lower().endswith(ext) for ext in SUSPICIOUS_EXT
                        ):
                            _append_evidence(
                                suspicious_file_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "filename": filename,
                                    "host": host_norm or host,
                                    "uri": uri,
                                },
                            )
                    pending_key = (src_ip, int(sport), dst_ip, int(dport))
                    if (
                        pending_key not in pending_requests
                        and len(pending_requests) >= MAX_HTTP_CONVERSATIONS
                    ):
                        skipped_pending_flows += 1
                    elif len(pending_requests[pending_key]) < MAX_HTTP_PENDING:
                        pending_requests[pending_key].append(
                            {
                                "uri": uri,
                                "filename": filename or "",
                                "host": host_norm or host.lower(),
                            }
                        )

                    conv_key = (src_ip, dst_ip)
                    conv = None
                    if (
                        conv_key not in conversations
                        and len(conversations) >= MAX_HTTP_CONVERSATIONS
                    ):
                        skipped_conversations += 1
                    else:
                        conv = conversations[conv_key]
                        conv["requests"] = int(conv["requests"]) + 1
                        counter_inc(conv["methods"], method)
                        conv["bytes"] = int(conv["bytes"]) + pkt_len
                    if conv is not None:
                        if conv["first_seen"] is None or (
                            ts is not None and ts < conv["first_seen"]
                        ):
                            conv["first_seen"] = ts
                        if conv["last_seen"] is None or (
                            ts is not None and ts > conv["last_seen"]
                        ):
                            conv["last_seen"] = ts

                    set_add_cap(clients, src_ip, max_size=MAX_HTTP_UNIQUE)
                    set_add_cap(servers, dst_ip, max_size=MAX_HTTP_UNIQUE)
                    counter_inc(client_counts, src_ip)
                    counter_inc(server_counts, dst_ip)

                    if method == "POST":
                        body = b""
                        if b"\r\n\r\n" in payload:
                            body = payload.split(b"\r\n\r\n", 1)[1]
                        if body and len(post_payloads) < _MAX_POST_PAYLOADS:
                            content_length = headers.get("content-length", "")
                            content_type = headers.get("content-type", "")
                            sample = body[:160]
                            sample_text = (
                                decode_payload(sample, encoding="latin-1")
                                .replace("\r", " ")
                                .replace("\n", " ")
                            )
                            post_payloads.append(
                                {
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "host": host,
                                    "uri": uri,
                                    "packet": pkt_index,
                                    "bytes": len(body),
                                    "content_type": content_type,
                                    "content_length": content_length,
                                    "sample": sample_text,
                                }
                            )

                    if method in {"POST", "PUT", "PATCH"}:
                        content_length = _parse_content_length(headers)
                        content_type = headers.get("content-type", "")
                        body = b""
                        if b"\r\n\r\n" in payload:
                            body = payload.split(b"\r\n\r\n", 1)[1]
                        req_body_size = int(
                            content_length if content_length is not None else len(body)
                        )

                        if req_body_size > 0:
                            profile_key = (
                                src_ip,
                                dst_ip,
                                host_norm or host,
                                uri,
                                method,
                            )
                            profile = upload_profiles.get(profile_key)
                            if profile is None and len(upload_profiles) < MAX_HTTP_CONVERSATIONS:
                                profile = {
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "host": host_norm or host,
                                    "uri": uri,
                                    "method": method,
                                    "requests": 0,
                                    "bytes": 0,
                                    "content_types": set(),
                                }
                                upload_profiles[profile_key] = profile
                            elif profile is None:
                                skipped_upload_profiles += 1
                            if profile is not None:
                                profile["requests"] = int(profile.get("requests", 0)) + 1
                                profile["bytes"] = (
                                    int(profile.get("bytes", 0)) + req_body_size
                                )
                                cset = profile.get("content_types")
                                if isinstance(cset, set) and content_type:
                                    set_add_cap(cset, content_type, max_size=32)

                            is_uploadish = any(
                                key in uri_lc for key in SUSPICIOUS_UPLOAD_PATH_KEYWORDS
                            )
                            if is_uploadish or req_body_size >= 150_000:
                                _append_evidence(
                                    upload_profile_evidence,
                                    {
                                        "packet": pkt_index,
                                        "src": src_ip,
                                        "dst": dst_ip,
                                        "host": host_norm or host,
                                        "uri": uri,
                                        "method": method,
                                        "bytes": req_body_size,
                                        "content_type": content_type or "-",
                                    },
                                )

                            if content_type:
                                ctype_lc = content_type.lower()
                                if (
                                    any(
                                        tag in ctype_lc
                                        for tag in (
                                            "application/json",
                                            "text/",
                                            "xml",
                                            "x-www-form-urlencoded",
                                        )
                                    )
                                    and body
                                ):
                                    non_printable = sum(
                                        1 for b in body[:512] if b < 9 or (13 < b < 32)
                                    )
                                    ratio = non_printable / max(1, min(len(body), 512))
                                    if ratio >= 0.20:
                                        _append_evidence(
                                            content_type_mismatch_evidence,
                                            {
                                                "packet": pkt_index,
                                                "src": src_ip,
                                                "dst": dst_ip,
                                                "host": host_norm or host,
                                                "uri": uri,
                                                "content_type": content_type,
                                                "bytes": req_body_size,
                                                "ratio": round(ratio, 2),
                                            },
                                        )

            elif start.startswith("HTTP/"):
                parts = start.split(" ")
                if len(parts) >= 2 and parts[1].isdigit():
                    if hostname_token:
                        pending_key = (dst_ip, int(dport), src_ip, int(sport))
                        req_preview = (
                            pending_requests.get(pending_key, [{}])[0]
                            if pending_requests.get(pending_key)
                            else {}
                        )
                        host_value = str(req_preview.get("host", "") or "")
                        uri_value = str(req_preview.get("uri", "") or "")
                        name_blob = (
                            f"{host_value} {uri_value} {src_ip} {dst_ip}"
                        ).lower()
                        if hostname_token not in name_blob:
                            continue
                    version = parts[0]
                    if version.startswith("HTTP/"):
                        counter_inc(version_counts, version)
                    status_code = parts[1]
                    total_responses += 1
                    counter_inc(status_counts, status_code)

                    server = headers.get("server", "")
                    if server:
                        counter_inc(server_headers, server)
                        append_device_fingerprints(
                            device_fingerprints,
                            device_fingerprints_from_text(server, source="HTTP Server"),
                        )

                    content_type = headers.get("content-type", "")
                    if content_type:
                        counter_inc(content_types, content_type)
                    if status_code.startswith("4") or status_code.startswith("5"):
                        source_error_responses[dst_ip] += 1
                        _append_evidence(
                            error_response_evidence,
                            {
                                "packet": pkt_index,
                                "src": src_ip,
                                "dst": dst_ip,
                                "status": status_code,
                                "server": server,
                                "content_type": content_type,
                            },
                        )
                        if status_code in {"401", "403"}:
                            auth_failures_by_client[dst_ip] += 1

                    filename = _extract_filename(headers, "")
                    if filename:
                        counter_inc(file_artifacts, filename)
                        if any(
                            filename.lower().endswith(ext) for ext in SUSPICIOUS_EXT
                        ):
                            _append_evidence(
                                suspicious_file_evidence,
                                {
                                    "packet": pkt_index,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "filename": filename,
                                },
                            )

                    set_cookie = headers.get("set-cookie", "")
                    if set_cookie:
                        tokens = _extract_tokens(set_cookie)
                        for token in tokens:
                            token_fp = _token_fingerprint(token)
                            counter_inc(session_tokens, token_fp)
                            setdict_add(token_to_sources, token_fp, dst_ip)

                    conv_key = (dst_ip, src_ip)
                    conv = None
                    if (
                        conv_key not in conversations
                        and len(conversations) >= MAX_HTTP_CONVERSATIONS
                    ):
                        skipped_conversations += 1
                    else:
                        conv = conversations[conv_key]
                        conv["responses"] = int(conv["responses"]) + 1
                        counter_inc(conv["statuses"], status_code)
                        conv["bytes"] = int(conv["bytes"]) + pkt_len
                    if conv is not None:
                        if conv["first_seen"] is None or (
                            ts is not None and ts < conv["first_seen"]
                        ):
                            conv["first_seen"] = ts
                        if conv["last_seen"] is None or (
                            ts is not None and ts > conv["last_seen"]
                        ):
                            conv["last_seen"] = ts

                    set_add_cap(servers, src_ip, max_size=MAX_HTTP_UNIQUE)
                    set_add_cap(clients, dst_ip, max_size=MAX_HTTP_UNIQUE)
                    counter_inc(server_counts, src_ip)
                    counter_inc(client_counts, dst_ip)

                    body = b""
                    if b"\r\n\r\n" in payload:
                        body = payload.split(b"\r\n\r\n", 1)[1]
                    if body:
                        content_length = _parse_content_length(headers)
                        transfer_encoding = headers.get("transfer-encoding", "").lower()
                        is_chunked = "chunked" in transfer_encoding
                        body_complete = True
                        if content_length is not None:
                            body_complete = len(body) >= content_length
                            if body_complete and len(body) > content_length:
                                body = body[:content_length]
                        elif is_chunked:
                            body_complete = b"\r\n0\r\n" in body
                        detected_type = detect_file_type_bytes(body)
                        fname = _extract_filename(headers, "")
                        pending_key = (dst_ip, int(dport), src_ip, int(sport))
                        req_info = None
                        if pending_requests.get(pending_key):
                            req_info = pending_requests[pending_key].pop(0)
                            if not pending_requests[pending_key]:
                                del pending_requests[pending_key]
                        if req_info and not fname:
                            fname = req_info.get("filename") or fname
                            if not fname:
                                uri = req_info.get("uri", "")
                                fname = _extract_filename({}, uri) or fname
                        expected_type = _expected_type_from_filename(
                            fname,
                            headers.get("content-type", ""),
                        )
                        # Only executable content disguised as a non-executable
                        # type is masquerading. Image<->image (gif named, png
                        # bytes) and Office docs (which are ZIP/Office by magic)
                        # are benign and must not raise a CRITICAL.
                        mismatch = bool(
                            body_complete
                            and expected_type
                            and detected_type in EXECUTABLE_FILE_TYPES
                            and expected_type not in EXECUTABLE_FILE_TYPES
                        )
                        allow_small = content_length is not None and content_length > 0
                        if (
                            body_complete
                            and (fname or detected_type not in ("BINARY", "HTML"))
                            and (len(body) >= MIN_HTTP_DOWNLOAD_BYTES or allow_small)
                        ):
                            downloads.append(
                                {
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "filename": fname or "-",
                                    "detected_type": detected_type,
                                    "expected_type": expected_type or "-",
                                    "bytes": len(body),
                                    "content_type": headers.get("content-type", ""),
                                    "status": status_code,
                                    "mismatch": mismatch,
                                    "packet": pkt_index,
                                }
                            )
        except Exception as exc:  # noqa: BLE001 — one malformed message must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)
    if skipped_packets:
        errors.append(
            f"{skipped_packets} HTTP message(s) skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if skipped_conversations:
        errors.append(
            f"HTTP conversation cap reached; {skipped_conversations} updates skipped."
        )
    if skipped_pending_flows:
        errors.append(
            f"HTTP pending-request flow cap reached; {skipped_pending_flows} requests "
            "were not queued for response correlation."
        )
    if skipped_upload_profiles:
        errors.append(
            f"HTTP upload-profile cap reached; {skipped_upload_profiles} request "
            "profile update(s) were omitted."
        )
    if skipped_channel_keys:
        errors.append(
            f"HTTP beacon-channel cap reached; {skipped_channel_keys} channel "
            "observation(s) were omitted."
        )

    conversation_rows: list[HttpConversation] = []
    for (client, server), data in conversations.items():
        conversation_rows.append(
            HttpConversation(
                client_ip=client,
                server_ip=server,
                requests=int(data["requests"]),
                responses=int(data["responses"]),
                bytes=int(data["bytes"]),
                methods=data["methods"],
                statuses=data["statuses"],
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
            )
        )

    # Reuse --files discovery, sharing the packet view when the caller has one.
    try:
        from .files import analyze_files

        dpkt_summary = (
            analyze_files(path, show_status=False, packets=packets, meta=meta)
            if discover_files
            else None
        )
    except Exception as exc:
        dpkt_summary = None
        errors.append(
            f"HTTP file discovery failed: {type(exc).__name__}: {exc}"
        )

    if dpkt_summary is not None:
        file_artifacts = Counter()
        downloads = []
        for art in dpkt_summary.artifacts:
            if getattr(art, "protocol", "") != "HTTP":
                continue
            filename = getattr(art, "filename", "") or "-"
            file_artifacts[filename] += 1
            if filename and any(
                filename.lower().endswith(ext) for ext in SUSPICIOUS_EXT
            ):
                _append_evidence(
                    suspicious_file_evidence,
                    {
                        "packet": getattr(art, "packet_index", None),
                        "src": getattr(art, "src_ip", "-"),
                        "dst": getattr(art, "dst_ip", "-"),
                        "filename": filename,
                    },
                )
            detected_type = getattr(art, "file_type", "") or "UNKNOWN"
            content_type = getattr(art, "content_type", "") or ""
            expected_type = _expected_type_from_filename(filename, content_type)
            # Masquerading = executable content claiming a non-executable type;
            # image<->image and Office(=ZIP) differences are benign (see above).
            mismatch = bool(
                expected_type
                and detected_type in EXECUTABLE_FILE_TYPES
                and expected_type not in EXECUTABLE_FILE_TYPES
            )
            size_bytes = getattr(art, "size_bytes", None)
            downloads.append(
                {
                    "src": getattr(art, "src_ip", "-"),
                    "dst": getattr(art, "dst_ip", "-"),
                    "filename": filename,
                    "detected_type": detected_type,
                    "expected_type": expected_type or "-",
                    "bytes": int(size_bytes) if size_bytes is not None else 0,
                    "content_type": content_type,
                    "status": "-",
                    "mismatch": mismatch,
                    "packet": getattr(art, "packet_index", "-"),
                }
            )
        if dpkt_summary.errors:
            errors.extend(
                [f"HTTP file discovery (dpkt): {err}" for err in dpkt_summary.errors]
            )

    detections: list[dict[str, object]] = []

    def _append_detection(
        severity: str,
        summary: str,
        details: str | None = None,
        *,
        evidence: list[dict[str, object]] | None = None,
        artifacts: list[str] | None = None,
    ) -> None:
        item: dict[str, object] = {
            "severity": severity,
            "summary": summary,
        }
        if details:
            item["details"] = details
        if artifacts:
            item["artifacts"] = artifacts
        if evidence:
            ip_counts, packets = _summarize_evidence(evidence)
            if ip_counts:
                item["ip_counts"] = dict(ip_counts)
            if packets:
                item["packets"] = sorted(set(packets))[:MAX_HTTP_DETECTION_EVIDENCE]
            item["evidence"] = list(evidence)
        detections.append(item)

    error_responses = sum(
        count
        for code, count in status_counts.items()
        if code.startswith("4") or code.startswith("5")
    )
    if total_responses and (error_responses / total_responses) > 0.3:
        error_codes = Counter(
            {
                code: count
                for code, count in status_counts.items()
                if code.startswith("4") or code.startswith("5")
            }
        )
        top_codes = [f"{code}({count})" for code, count in error_codes.most_common(5)]
        details = f"{error_responses}/{total_responses} responses are 4xx/5xx."
        if top_codes:
            details = f"{details} Top: {', '.join(top_codes)}."
        _append_detection(
            "warning",
            "High HTTP error rate",
            details,
            evidence=error_response_evidence,
            artifacts=top_codes or None,
        )

    risky_methods = Counter(
        {m: method_counts[m] for m in method_counts if m in ("TRACE", "CONNECT")}
    )
    if risky_methods:
        detail_methods = ", ".join(f"{m}({c})" for m, c in risky_methods.most_common())
        _append_detection(
            "warning",
            "Risky HTTP methods observed",
            f"Methods: {detail_methods}.",
            evidence=risky_method_evidence,
            artifacts=[m for m, _ in risky_methods.most_common(5)],
        )

    suspicious_ua_counts = Counter(
        {
            ua: count
            for ua, count in user_agents.items()
            if any(tag in ua.lower() for tag in SUSPICIOUS_UA)
        }
    )
    if suspicious_ua_counts:
        ua_details = ", ".join(
            f"{ua}({count})" for ua, count in suspicious_ua_counts.most_common(5)
        )
        _append_detection(
            "warning",
            "Suspicious user agents observed",
            ua_details,
            evidence=suspicious_ua_evidence,
            artifacts=[ua for ua, _ in suspicious_ua_counts.most_common(5)],
        )

    long_urls = [url for url in url_counts if len(url) > 200]
    if long_urls:
        artifacts = [url for url in long_urls[:5]]
        _append_detection(
            "info",
            "Long URLs observed",
            f"{len(long_urls)} URL(s) longer than 200 chars.",
            evidence=long_url_evidence,
            artifacts=artifacts,
        )

    suspicious_files = [
        name
        for name in file_artifacts
        if any(name.lower().endswith(ext) for ext in SUSPICIOUS_EXT)
    ]
    if suspicious_files:
        _append_detection(
            "warning",
            "Suspicious file artifacts observed",
            ", ".join(suspicious_files[:5]),
            evidence=suspicious_file_evidence,
            artifacts=suspicious_files[:10],
        )

    mismatch_downloads = [item for item in downloads if item.get("mismatch")]
    if mismatch_downloads:
        mismatch_evidence: list[dict[str, object]] = []
        mismatch_artifacts: list[str] = []
        for item in mismatch_downloads:
            filename = str(item.get("filename", "-"))
            mismatch_artifacts.append(filename)
            _append_evidence(
                mismatch_evidence,
                {
                    "packet": item.get("packet"),
                    "src": item.get("src"),
                    "dst": item.get("dst"),
                    "filename": filename,
                    "detected_type": item.get("detected_type"),
                    "expected_type": item.get("expected_type"),
                    "bytes": item.get("bytes"),
                    "status": item.get("status"),
                },
            )
        _append_detection(
            "critical",
            "HTTP file type discrepancies",
            f"{len(mismatch_downloads)} downloads where filename/type mismatched (possible masquerading).",
            evidence=mismatch_evidence,
            artifacts=mismatch_artifacts[:10],
        )

    if post_payloads:
        post_evidence: list[dict[str, object]] = []
        for item in post_payloads:
            _append_evidence(
                post_evidence,
                {
                    "packet": item.get("packet"),
                    "src": item.get("src"),
                    "dst": item.get("dst"),
                    "host": item.get("host"),
                    "uri": item.get("uri"),
                    "bytes": item.get("bytes"),
                    "content_type": item.get("content_type"),
                },
            )
        _append_detection(
            "info",
            "HTTP POST payloads observed",
            f"{len(post_payloads)} POST payload(s) captured.",
            evidence=post_evidence,
        )

    if referrer_counts:
        if referrer_https_to_http:
            _append_detection(
                "info",
                "HTTPS referrer to HTTP request",
                f"{referrer_https_to_http} HTTP requests referenced HTTPS pages (mixed content/downgrade).",
                evidence=referrer_https_to_http_evidence,
            )
        if referrer_token_counts:
            token_artifacts = [
                token for token, _ in referrer_token_counts.most_common(8)
            ]
            _append_detection(
                "warning",
                "Potential tokens in HTTP referrers",
                f"{sum(referrer_token_counts.values())} referrer token(s) observed.",
                evidence=referrer_token_evidence,
                artifacts=token_artifacts,
            )
        if referrer_ip_hosts:
            ip_artifacts = [host for host, _ in referrer_ip_hosts.most_common(8)]
            _append_detection(
                "warning",
                "IP-literal HTTP referrers observed",
                f"{len(referrer_ip_hosts)} referrer host(s) are IP addresses.",
                evidence=referrer_ip_evidence,
                artifacts=ip_artifacts,
            )
        if referrer_cross_host and referrer_present:
            ratio = referrer_cross_host / max(1, referrer_present)
            if ratio > 0.7:
                _append_detection(
                    "info",
                    "High cross-site HTTP referrer rate",
                    f"{referrer_cross_host}/{referrer_present} referrers point to different hosts.",
                    evidence=referrer_cross_host_evidence,
                )

    # 1) HTTP authentication abuse / spray heuristics.
    auth_bruteforce_sources = [
        src
        for src, attempts in auth_attempts_by_src.items()
        if attempts >= 10
        and auth_failures_by_client.get(src, 0) >= 5
        and (auth_failures_by_client.get(src, 0) / max(attempts, 1)) >= 0.4
    ]
    if auth_bruteforce_sources:
        _append_detection(
            "warning",
            "Potential HTTP authentication abuse",
            ", ".join(
                f"{src} failures={auth_failures_by_client.get(src, 0)} attempts={auth_attempts_by_src.get(src, 0)}"
                for src in auth_bruteforce_sources[:6]
            ),
            evidence=auth_evidence,
            artifacts=auth_bruteforce_sources[:10],
        )

    unusual_auth_schemes = [
        scheme
        for scheme, count in auth_scheme_counts.items()
        if scheme and scheme not in COMMON_AUTH_SCHEMES and count >= 2
    ]
    if unusual_auth_schemes:
        _append_detection(
            "warning",
            "Unusual HTTP authorization schemes observed",
            ", ".join(
                f"{scheme}({auth_scheme_counts.get(scheme, 0)})"
                for scheme in unusual_auth_schemes[:8]
            ),
            evidence=unusual_auth_evidence,
            artifacts=unusual_auth_schemes[:10],
        )

    # 2) Suspicious upload endpoint profiling.
    suspicious_upload_profiles: list[dict[str, object]] = []
    for (_src, _dst, _host, _uri, _method), profile in upload_profiles.items():
        reqs = int(profile.get("requests", 0) or 0)
        sent = int(profile.get("bytes", 0) or 0)
        uri = str(profile.get("uri", "") or "")
        if reqs >= 3 and (
            sent >= 1_000_000
            or any(key in uri.lower() for key in SUSPICIOUS_UPLOAD_PATH_KEYWORDS)
        ):
            suspicious_upload_profiles.append(profile)
    suspicious_upload_profiles.sort(
        key=lambda item: (
            int(item.get("bytes", 0) or 0),
            int(item.get("requests", 0) or 0),
        ),
        reverse=True,
    )
    if suspicious_upload_profiles:
        _append_detection(
            "warning",
            "Suspicious HTTP upload profile",
            "; ".join(
                f"{p.get('src')}->{p.get('dst')} {p.get('method')} {p.get('uri')} req={p.get('requests')} bytes={p.get('bytes')}"
                for p in suspicious_upload_profiles[:6]
            ),
            evidence=upload_profile_evidence,
            artifacts=[str(p.get("uri", "-")) for p in suspicious_upload_profiles[:10]],
        )

    # 3) Web shell/dropper behavior.
    webshell_uri_hits = [
        uri for uri, count in suspicious_exec_uri_hits.items() if count >= 2
    ]
    if webshell_uri_hits:
        _append_detection(
            "warning",
            "Web shell-like HTTP request patterns",
            ", ".join(webshell_uri_hits[:6]),
            evidence=webshell_evidence,
            artifacts=webshell_uri_hits[:10],
        )

    script_downloads = [
        item
        for item in downloads
        if str(item.get("filename", "")).lower().endswith(tuple(WEB_SHELL_EXTS))
    ]
    if script_downloads:
        followup_hits: list[str] = []
        for item in script_downloads:
            fname = str(item.get("filename", "")).lower()
            for uri, count in suspicious_exec_uri_hits.items():
                if fname and fname != "-" and fname in uri.lower() and count >= 1:
                    followup_hits.append(fname)
                    break
        if followup_hits:
            _append_detection(
                "high",
                "Potential web shell/dropper follow-up activity",
                ", ".join(sorted(set(followup_hits))[:8]),
                evidence=webshell_evidence,
                artifacts=sorted(set(followup_hits))[:10],
            )

    # 4) Periodic HTTP beaconing-like patterns.
    beacon_channels: list[dict[str, object]] = []
    for (src, dst, host, uri, method), times in request_channel_times.items():
        if len(times) < 8 or method not in {"GET", "POST"}:
            continue
        ts = sorted(times)
        deltas = [b - a for a, b in zip(ts, ts[1:]) if b > a]
        if len(deltas) < 6:
            continue
        med = _median(deltas)
        mad = _mad(deltas, med)
        periodicity = 1.0 - min(1.0, mad / med) if med > 0 else 0.0
        # A vendor's updater fetching ranges and a certificate check (OCSP,
        # CRL) poll at a cadence of their own: not an implant's check-in.
        host_name = str(host or "").lower().split(":", 1)[0]
        if host_name and (is_software_update_host(host_name)
                          or host_name.split(".", 1)[0].rstrip("0123456789") in ("ocsp", "crl", "oneocsp")):
            continue
        if med >= 5 and med <= 900 and periodicity >= 0.80:
            beacon_channels.append(
                {
                    "src": src,
                    "dst": dst,
                    "host": host,
                    "uri": uri,
                    "method": method,
                    "count": len(ts),
                    "median_interval": round(med, 2),
                    "mad_interval": round(mad, 2),
                    "periodicity": round(periodicity, 2),
                }
            )
            _append_evidence(
                beacon_http_evidence,
                {
                    "src": src,
                    "dst": dst,
                    "host": host,
                    "uri": uri,
                    "method": method,
                    "count": len(ts),
                    "median_interval": round(med, 2),
                    "mad_interval": round(mad, 2),
                    "periodicity": round(periodicity, 2),
                },
            )
    if beacon_channels:
        beacon_channels.sort(
            key=lambda row: (
                float(row.get("periodicity", 0.0) or 0.0),
                int(row.get("count", 0) or 0),
            ),
            reverse=True,
        )
        # Ten or more check-ins at a steady cadence is how an implant polls
        # its C2 (--malware rates the same channel HIGH).
        strong = any(float(row.get("periodicity", 0) or 0) >= 0.9 and int(row.get("count", 0) or 0) >= 10
                     for row in beacon_channels)
        _append_detection(
            "high" if strong else "warning",
            "Periodic HTTP check-in behavior",
            "; ".join(
                f"{row.get('src')}->{row.get('dst')} {row.get('method')} {row.get('uri')} count={row.get('count')} period={row.get('median_interval')}s score={row.get('periodicity')}"
                for row in beacon_channels[:6]
            ),
            evidence=beacon_http_evidence,
            artifacts=[
                f"{row.get('host')} {row.get('uri')}" for row in beacon_channels[:10]
            ],
        )
        detections[-1]["top_sources"] = Counter(str(r.get("src")) for r in beacon_channels).most_common(3)
        detections[-1]["top_destinations"] = Counter(str(r.get("dst")) for r in beacon_channels).most_common(3)
        detections[-1]["attack"] = "T1071.001 Web Protocols"

    # 5) High-entropy URI/cookie/token indicators.
    if uri_entropy_evidence:
        _append_detection(
            "warning",
            "High-entropy URI/token patterns",
            f"{len(uri_entropy_evidence)} high-entropy token observations in request paths/queries.",
            evidence=uri_entropy_evidence,
        )

    # 6) Host header anomalies / potential fronting.
    high_churn_hosts = [host for host, ips in host_ip_counts.items() if len(ips) >= 8]
    if high_churn_hosts or host_header_anomaly_evidence:
        details_bits: list[str] = []
        if high_churn_hosts:
            details_bits.append(
                "host-to-IP churn: "
                + ", ".join(
                    f"{host}({len(host_ip_counts.get(host, {}))} IPs)"
                    for host in high_churn_hosts[:6]
                )
            )
        if host_header_anomaly_evidence:
            details_bits.append(
                f"host header IP mismatch events={len(host_header_anomaly_evidence)}"
            )
        _append_detection(
            "warning",
            "Host header / destination anomalies",
            "; ".join(details_bits),
            evidence=host_header_anomaly_evidence,
            artifacts=high_churn_hosts[:10] if high_churn_hosts else None,
        )

    # 7) Method misuse and tunneling patterns.
    method_misuse_counts = Counter(
        {
            m: method_counts[m]
            for m in method_counts
            if m
            in {"PUT", "DELETE", "PROPFIND", "OPTIONS", "PATCH", "TRACE", "CONNECT"}
        }
    )
    method_misuse_total = sum(method_misuse_counts.values())
    if method_misuse_total >= 10:
        _append_detection(
            "warning",
            "HTTP method misuse/tunneling indicators",
            ", ".join(f"{m}({c})" for m, c in method_misuse_counts.most_common(8)),
            evidence=risky_method_evidence,
            artifacts=[m for m, _ in method_misuse_counts.most_common(10)],
        )

    # 8) UA impersonation quality checks.
    if ua_spoof_evidence:
        _append_detection(
            "warning",
            "Potential browser UA impersonation",
            f"{len(ua_spoof_evidence)} request(s) used browser-like UA strings but missing expected companion headers.",
            evidence=ua_spoof_evidence,
        )

    # 8b) Multiple distinct User-Agents from a single client. A normal host
    # presents one (or a couple of) UA(s); several different browser UA strings
    # from one source is a strong malware/C2 indicator (different modules use
    # different hardcoded UAs, or the UA is rotated to evade fingerprinting).
    # Browser strings only: a Windows host also speaks as BITS, CryptoAPI,
    # Windows Update and the like, which no one hardcodes into an implant.
    browser_uas = {client: sorted(ua for ua in uas if str(ua).startswith("Mozilla/"))
                   for client, uas in client_user_agents.items()}
    multi_ua_clients = [
        (client, uas)
        for client, uas in browser_uas.items()
        if len(uas) >= 3
    ]
    if multi_ua_clients:
        multi_ua_clients.sort(key=lambda row: len(row[1]), reverse=True)
        multi_ua_evidence: list[dict[str, object]] = []
        for client, uas in multi_ua_clients[:MAX_HTTP_DETECTION_EVIDENCE]:
            _append_evidence(
                multi_ua_evidence,
                {"src": client, "ua_count": len(uas), "user_agents": uas[:6]},
            )
        top = multi_ua_clients[0]
        _append_detection(
            "warning",
            "Multiple User-Agents from a single host",
            (
                f"{top[0]} presented {len(top[1])} distinct User-Agents. A single host "
                "using several browser UA strings is a common malware/C2 indicator "
                "(per-module UAs or UA rotation)."
            ),
            evidence=multi_ua_evidence,
            artifacts=[c for c, _ in multi_ua_clients[:10]],
        )

    # 8c) User-Agents naming different Windows versions from one host: a host
    # runs one OS, so a UA claiming another (Windows NT 6.1 from a Windows 10
    # host) is a hardcoded string -- Cobalt Strike's and many loaders' default.
    nt_mismatch: list[tuple[str, list[str]]] = []
    for client, uas in browser_uas.items():
        versions = sorted({m.group(1) for ua in uas for m in [_WINDOWS_NT_RE.search(str(ua))] if m})
        if len(versions) >= 2:
            nt_mismatch.append((client, versions))
    if nt_mismatch:
        client, versions = nt_mismatch[0]
        _append_detection(
            "warning",
            "User-Agents claim different Windows versions",
            (
                f"{client} sent browser User-Agents for Windows NT {', '.join(versions)}: one host runs one "
                "Windows, so the others are hardcoded strings (an implant's or a tool's default UA)."
            ),
            evidence=[{"src": c, "windows_nt": v} for c, v in nt_mismatch[:MAX_HTTP_DETECTION_EVIDENCE]],
            artifacts=[c for c, _ in nt_mismatch[:10]],
        )
        detections[-1]["top_sources"] = [(c, len(v)) for c, v in nt_mismatch[:3]]
        detections[-1]["attack"] = "T1071.001 Web Protocols"

    # 9) Session hijack/token replay heuristics.
    replay_tokens = [
        token for token, sources in token_to_sources.items() if len(sources) >= 2
    ]
    if replay_tokens:
        for token in replay_tokens[:MAX_HTTP_DETECTION_EVIDENCE]:
            _append_evidence(
                token_replay_evidence,
                {
                    "token_fp": token,
                    "src": ",".join(sorted(token_to_sources[token])[:5]),
                    "dst": "-",
                },
            )
        _append_detection(
            "warning",
            "Potential session token replay",
            f"{len(replay_tokens)} token fingerprint(s) reused across multiple source IPs.",
            evidence=token_replay_evidence,
            artifacts=replay_tokens[:10],
        )

    # 10) Burst + fan-out anomaly checks.
    fanout_sources = []
    for src, req_count in source_requests.items():
        host_count = len(source_to_hosts.get(src, set()))
        url_count = len(source_to_urls.get(src, set()))
        err_count = int(source_error_responses.get(src, 0) or 0)
        err_ratio = (err_count / max(req_count, 1)) if req_count else 0.0
        if req_count >= 100 and (
            host_count >= 20 or url_count >= 80 or err_ratio >= 0.4
        ):
            fanout_sources.append((src, req_count, host_count, url_count, err_ratio))
            _append_evidence(
                burst_fanout_evidence,
                {
                    "src": src,
                    "dst": "-",
                    "requests": req_count,
                    "hosts": host_count,
                    "urls": url_count,
                    "error_ratio": round(err_ratio, 2),
                },
            )
    if fanout_sources:
        fanout_sources.sort(key=lambda row: (row[1], row[2], row[3]), reverse=True)
        _append_detection(
            "warning",
            "HTTP burst/fan-out reconnaissance pattern",
            "; ".join(
                f"{src} req={req} hosts={hosts} urls={urls} err_ratio={err_ratio:.2f}"
                for src, req, hosts, urls, err_ratio in fanout_sources[:6]
            ),
            evidence=burst_fanout_evidence,
            artifacts=[src for src, _req, _hosts, _urls, _err in fanout_sources[:10]],
        )

    wide_uri_targets = [
        uri
        for uri, targets in uri_to_targets.items()
        if len(targets) >= 15 and url_counts.get(uri, 0) >= 30
    ]
    if wide_uri_targets:
        _append_detection(
            "info",
            "Single HTTP URI reached many targets",
            ", ".join(
                f"{uri}({len(uri_to_targets.get(uri, set()))} targets)"
                for uri in wide_uri_targets[:6]
            ),
            artifacts=wide_uri_targets[:10],
        )

    # 11) Content-type vs payload mismatch checks.
    if content_type_mismatch_evidence:
        _append_detection(
            "warning",
            "HTTP content-type/payload mismatch patterns",
            f"{len(content_type_mismatch_evidence)} request body mismatch observation(s) (declared text/json but binary-like body).",
            evidence=content_type_mismatch_evidence,
        )

    if vt_lookup:
        api_key = vt_api_key()
        if not api_key:
            errors.append("VT_API_KEY is not set; skipping VirusTotal lookups.")
        else:
            target_counts: dict[tuple[str, str], int] = {}
            # Non-public hosts (local TLDs, IP literals, single labels) are
            # dropped here silently; _vt_lookup_targets re-checks and reports.
            for host, count in host_counts.items():
                host_key = host.lower().split(":", 1)[0]
                if not vt_lookup_candidate(host_key):
                    continue
                target_counts[("domain", host_key)] = target_counts.get(
                    ("domain", host_key), 0
                ) + int(count)
            for url, count in url_counts.items():
                if not url or not _vt_target_allowed("url", url):
                    continue
                target_counts[("url", url)] = target_counts.get(("url", url), 0) + int(
                    count
                )

            ranked_targets = [
                target
                for target, _count in sorted(
                    target_counts.items(), key=lambda item: item[1], reverse=True
                )
            ]
            vt_findings, vt_errors = _vt_lookup_targets(ranked_targets, api_key)
            errors.extend(vt_errors)
            if vt_findings:
                vt_findings.sort(
                    key=lambda item: (
                        int(item.get("malicious", 0) or 0) > 0,
                        int(item.get("suspicious", 0) or 0) > 0,
                        int(item.get("malicious", 0) or 0),
                        int(item.get("suspicious", 0) or 0),
                        int(item.get("harmless", 0) or 0),
                    ),
                    reverse=True,
                )
                severity = (
                    "warning"
                    if any(
                        int(item.get("malicious", 0) or 0) > 0
                        or int(item.get("suspicious", 0) or 0) > 0
                        for item in vt_findings
                    )
                    else "info"
                )
                detections.append(
                    {
                        "severity": severity,
                        "summary": "VirusTotal URL/Domain reputation",
                        "vt_findings": vt_findings,
                    }
                )

                malicious_targets = [
                    str(item.get("target", "-"))
                    for item in vt_findings
                    if int(item.get("malicious", 0) or 0) > 0
                ]
                suspicious_targets = [
                    str(item.get("target", "-"))
                    for item in vt_findings
                    if int(item.get("malicious", 0) or 0) == 0
                    and int(item.get("suspicious", 0) or 0) > 0
                ]
                if malicious_targets:
                    _append_detection(
                        "high",
                        "Threat intelligence malicious HTTP targets",
                        ", ".join(malicious_targets[:8]),
                        artifacts=malicious_targets[:12],
                    )
                elif suspicious_targets:
                    _append_detection(
                        "warning",
                        "Threat intelligence suspicious HTTP targets",
                        ", ".join(suspicious_targets[:8]),
                        artifacts=suspicious_targets[:12],
                    )

    return HttpSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        total_requests=total_requests,
        total_responses=total_responses,
        unique_clients=len(clients),
        unique_servers=len(servers),
        method_counts=method_counts,
        status_counts=status_counts,
        host_counts=host_counts,
        host_ip_counts=dict(host_ip_counts),
        url_counts=url_counts,
        referrer_counts=referrer_counts,
        referrer_request_host_counts=dict(referrer_request_host_counts),
        referrer_host_counts=referrer_host_counts,
        referrer_scheme_counts=referrer_scheme_counts,
        referrer_path_counts=referrer_path_counts,
        referrer_token_counts=referrer_token_counts,
        referrer_ip_hosts=referrer_ip_hosts,
        referrer_present=referrer_present,
        referrer_missing=referrer_missing,
        referrer_cross_host=referrer_cross_host,
        referrer_https_to_http=referrer_https_to_http,
        user_agents=user_agents,
        server_headers=server_headers,
        device_fingerprints=device_fingerprints,
        content_types=content_types,
        file_artifacts=file_artifacts,
        session_tokens=session_tokens,
        client_counts=client_counts,
        server_counts=server_counts,
        # A client's own hostname is not exposed by HTTP request headers (the
        # Host header names the server). The only HTTP-derived name for an IP is
        # the vhost it serves, so a client IP gets a hostname here only when that
        # same IP is independently observed acting as a named HTTP server (e.g. a
        # proxy or an internal service that also makes requests). Pure clients
        # correctly show "-" instead of their destination's name.
        client_host_counts={
            ip: Counter(server_host_counts[ip])
            for ip in client_counts
            if ip in server_host_counts
        },
        server_host_counts=dict(server_host_counts),
        version_counts=version_counts,
        post_payloads=post_payloads,
        downloads=downloads,
        conversations=conversation_rows,
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )
