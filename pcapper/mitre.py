from __future__ import annotations

import ipaddress
import json
import os
import re
from .rollup import record_digests
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

from .ioc import analyze_iocs
from .threats import analyze_threats
from .textscan import SuffixedRun
from .utils import fan_out

_TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_TACTIC_ID_RE = re.compile(r"\bTA\d{4}\b", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PACKET_RE = re.compile(r"\b(?:pkt|packet)\s*[=:]\s*(\d+)\b", re.IGNORECASE)

_DEFAULT_ATTACK_ENTERPRISE_VERSION = "ATT&CK Enterprise v15.1"
_DEFAULT_ATTACK_ICS_VERSION = "ATT&CK ICS v15.1"
_DEFAULT_MAPPING_PACK_VERSION = "pcapper-mitre-ruleset-1.1"


def _load_mapping_metadata() -> tuple[str, str, str, Optional[str]]:
    metadata_file = os.getenv("PCAPPER_MITRE_METADATA_FILE", "").strip()
    if not metadata_file:
        return (
            _DEFAULT_ATTACK_ENTERPRISE_VERSION,
            _DEFAULT_ATTACK_ICS_VERSION,
            _DEFAULT_MAPPING_PACK_VERSION,
            None,
        )
    try:
        with Path(metadata_file).expanduser().open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError("metadata root is not an object")
        enterprise = str(
            data.get("attack_enterprise_version", _DEFAULT_ATTACK_ENTERPRISE_VERSION)
            or _DEFAULT_ATTACK_ENTERPRISE_VERSION
        )
        ics = str(
            data.get("attack_ics_version", _DEFAULT_ATTACK_ICS_VERSION)
            or _DEFAULT_ATTACK_ICS_VERSION
        )
        pack = str(
            data.get("mapping_pack_version", _DEFAULT_MAPPING_PACK_VERSION)
            or _DEFAULT_MAPPING_PACK_VERSION
        )
        return enterprise, ics, pack, None
    except Exception as exc:
        return (
            _DEFAULT_ATTACK_ENTERPRISE_VERSION,
            _DEFAULT_ATTACK_ICS_VERSION,
            _DEFAULT_MAPPING_PACK_VERSION,
            f"MITRE mapping metadata unavailable: {type(exc).__name__}: {exc}",
        )


(
    ATTACK_ENTERPRISE_VERSION,
    ATTACK_ICS_VERSION,
    MAPPING_PACK_VERSION,
    _MAPPING_METADATA_ERROR,
) = _load_mapping_metadata()

_ENTERPRISE_TACTIC_ORDER: dict[str, int] = {
    "Reconnaissance": 1,
    "Resource Development": 2,
    "Initial Access": 3,
    "Execution": 4,
    "Persistence": 5,
    "Privilege Escalation": 6,
    "Defense Evasion": 7,
    "Credential Access": 8,
    "Discovery": 9,
    "Lateral Movement": 10,
    "Collection": 11,
    "Command and Control": 12,
    "Exfiltration": 13,
    "Impact": 14,
}

# Every ATT&CK for ICS tactic, in matrix order. With only seven listed, a hit
# under Execution/Persistence/Evasion/Collection (T0858 Change Operating Mode,
# T0859 Valid Accounts, T0845 Program Upload, which analyzers tag) sat at
# stage 99 and every later hit on the host read as a sequence regression.
_ICS_TACTIC_ORDER: dict[str, int] = {
    "Initial Access": 1,
    "Execution": 2,
    "Persistence": 3,
    "Privilege Escalation": 4,
    "Evasion": 5,
    "Discovery": 6,
    "Lateral Movement": 7,
    "Collection": 8,
    "Command and Control": 9,
    "Impair Process Control": 10,
    "Inhibit Response Function": 11,
    "Impact": 12,
}


@dataclass(frozen=True)
class MitreHit:
    framework: str
    tactic: str
    tactic_id: str
    technique: str
    technique_id: str
    procedure: str
    source: str
    severity: str
    confidence: str
    details: str
    evidence: list[str]
    artifacts: list[str]
    iocs: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    occurrence: int
    matched_keywords: list[str] = field(default_factory=list)
    corroborating_sources: int = 0
    contradictory_signals: list[str] = field(default_factory=list)
    packet_refs: list[str] = field(default_factory=list)
    flow_refs: list[str] = field(default_factory=list)
    host_refs: list[str] = field(default_factory=list)
    rationale: str = ""


@dataclass(frozen=True)
class MitreSummary:
    path: Path
    total_detections: int
    mapped_detections: int
    tactic_counts: Counter[str] = field(default_factory=Counter)
    technique_counts: Counter[str] = field(default_factory=Counter)
    procedure_counts: Counter[str] = field(default_factory=Counter)
    framework_counts: Counter[str] = field(default_factory=Counter)
    ioc_counts: Counter[str] = field(default_factory=Counter)
    artifact_counts: Counter[str] = field(default_factory=Counter)
    attack_path: list[str] = field(default_factory=list)
    hits: list[MitreHit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None
    attack_enterprise_version: str = ATTACK_ENTERPRISE_VERSION
    attack_ics_version: str = ATTACK_ICS_VERSION
    mapping_pack_version: str = MAPPING_PACK_VERSION
    executive_verdict: str = ""
    executive_confidence: str = "low"
    executive_reasons: list[str] = field(default_factory=list)
    sequence_issues: list[str] = field(default_factory=list)
    alternate_explanations: list[str] = field(default_factory=list)
    host_attack_paths: dict[str, list[str]] = field(default_factory=dict)
    host_roles: dict[str, list[str]] = field(default_factory=dict)
    technique_heat: list[dict[str, object]] = field(default_factory=list)
    # The detections mapped, as digests: -summarize counts a detection several
    # captures report once (not exported).
    detection_digests: Counter = field(default_factory=Counter, repr=False, compare=False,
                                       metadata={"export": False})
    checks: dict[str, list[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class _TechniqueRule:
    framework: str
    tactic: str
    tactic_id: str
    technique: str
    technique_id: str
    keywords: tuple[str, ...]
    context: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    min_keyword_hits: int = 1
    min_score: int = 2


_RULES: tuple[_TechniqueRule, ...] = (
    _TechniqueRule(
        "enterprise",
        "Reconnaissance",
        "TA0043",
        "Active Scanning",
        "T1595",
        ("scan", "probing", "sweep", "enumeration"),
        ("ports", "services", "targets"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Credential Access",
        "TA0006",
        "Brute Force",
        "T1110",
        ("brute", "auth failure", "login fail", "password"),
        ("attempts", "credential"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Execution",
        "TA0002",
        "PowerShell",
        "T1059.001",
        ("powershell", "encodedcommand", "-enc", "invoke-webrequest"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Execution",
        "TA0002",
        "Windows Management Instrumentation",
        "T1047",
        ("wmic", "process call create"),
        ("wmi",),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Lateral Movement",
        "TA0008",
        "Remote Services",
        "T1021",
        ("lateral movement", "winrm", "rdp", "smb", "ssh"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Command and Control",
        "TA0011",
        "Application Layer Protocol",
        "T1071",
        ("beacon", "c2", "command and control"),
        ("dns", "http", "https", "quic"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Exfiltration",
        "TA0010",
        "Exfiltration Over Alternative Protocol",
        "T1048",
        ("exfil", "dns tunneling", "outbound transfer"),
        ("txt-query", "public_destinations"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Discovery",
        "TA0007",
        "Network Service Discovery",
        "T1046",
        (
            "service discovery",
            "open ports",
            "banner",
            "fingerprint",
            "nbns scan",
            "nbns name scanning",
            "netbios probe",
            "probe sweep",
            "nbstat",
        ),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Discovery",
        "TA0007",
        "Account Discovery",
        "T1087",
        (
            "netlogon enumeration",
            "netlogon",
            "logon mailslot",
            "sam_logon",
            "user enumeration",
            "account enumeration",
        ),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Credential Access",
        "TA0006",
        "Adversary-in-the-Middle",
        "T1557",
        (
            "arp spoof",
            "arp poison",
            "poisoning",
            "address impersonation",
            "mitm",
            # NBT-NS/LLMNR poisoning + browser takeover = T1557.001.
            "nbns spoofing",
            "nbns poison",
            "name conflict",
            "rogue master browser",
            "master browser",
            "browser election",
            "role conflict",
            "role spoofing",
            "browser reset",
            "nbt-ns",
        ),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Credential Access",
        "TA0006",
        "OS Credential Dumping",
        "T1003",
        ("mimikatz", "sekurlsa", "lsass", "credential dump"),
        min_score=3,
    ),
    # A logon seen in clear (FTP USER/PASS, Telnet): an account was used to
    # authenticate, the root/Administrator ones included. The OT analyzers tag
    # their cleartext logons T0859 Valid Accounts; this is the Enterprise one.
    _TechniqueRule(
        "enterprise",
        "Initial Access",
        "TA0001",
        "Valid Accounts",
        "T1078",
        (
            "cleartext credentials",
            "cleartext telnet credentials",
            "credentials in cleartext",
            "plaintext credentials",
            "cleartext login",
            "cleartext logon",
        ),
        ("root", "admin", "administrator", "user", "pass", "login", "logon"),
        excluded=("brute", "spray", "spraying", "failed", "failure"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Impact",
        "TA0040",
        "Network Denial of Service",
        "T1498",
        ("syn flood", "udp flood", "denial of service", "flood"),
        excluded=("server error",),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Command and Control",
        "TA0011",
        "Protocol Tunneling",
        "T1572",
        ("protocol tunneling", "tunnel", "vpn tunnel"),
        ("dns", "icmp", "covert"),
        min_score=3,
    ),
    _TechniqueRule(
        "enterprise",
        "Command and Control",
        "TA0011",
        "Ingress Tool Transfer",
        "T1105",
        ("malicious file", "file download", "suspicious file", "malware", "payload"),
        ("artifact", "executable", "download"),
        min_score=3,
    ),
    _TechniqueRule(
        "ics",
        "Discovery",
        "TA0102",
        "Remote System Discovery",
        "T0846",
        ("ot reconnaissance", "enip session", "identity request", "plc", "scada"),
        ("discovery",),
        min_score=3,
    ),
    _TechniqueRule(
        "ics",
        "Lateral Movement",
        "TA0109",
        "Exploitation of Remote Services",
        "T0866",
        ("engineering workstation", "ot protocol traffic"),
        ("remote services",),
        min_score=3,
    ),
    _TechniqueRule(
        "ics",
        "Command and Control",
        "TA0101",
        "Standard Application Layer Protocol",
        "T0869",
        (
            "modbus",
            "dnp3",
            "iec-104",
            "s7",
            "opc",
            "bacnet",
            "cip",
            "enip",
            "ethernet/ip",
            "mms",
            "profinet",
            "goose",
        ),
        min_score=3,
    ),
    _TechniqueRule(
        "ics",
        "Impair Process Control",
        "TA0106",
        "Unauthorized Command Message",
        "T0855",
        ("high-risk ot commands", "control/program operations", "setpoint", "trip"),
        ("write", "operate"),
        min_score=3,
    ),
    # A program/logic transfer to the controller, said so. "engineering
    # command" matched the generic "OT control/engineering command activity"
    # detection (any write-like command name) and mapped ADS symbol lookups
    # to a Program Download; a firmware update is System Firmware (T0857).
    _TechniqueRule(
        "ics",
        "Impair Process Control",
        "TA0106",
        "Program Download",
        "T0843",
        ("program download", "logic download"),
        ("program", "download"),
        min_score=3,
    ),
    _TechniqueRule(
        "ics",
        "Persistence",
        "TA0110",
        "System Firmware",
        "T0857",
        (
            "firmware update",
            "firmware upload",
            "firmware download",
            "firmware transfer",
            "firmware image transfer",
            "update firmware",
        ),
        ("firmware", "plc", "controller"),
        min_score=3,
    ),
    _TechniqueRule(
        "ics",
        "Inhibit Response Function",
        "TA0107",
        "Device Restart/Shutdown",
        "T0816",
        ("plc stop", "device restart", "shutdown", "change program state", "cpu stop"),
        ("stop", "restart", "reset"),
        min_score=3,
    ),
    _TechniqueRule(
        "ics",
        "Inhibit Response Function",
        "TA0107",
        "Denial of Service",
        "T0814",
        ("safety plc", "sis", "server error response surge"),
        ("flood", "impact", "dos"),
        min_score=3,
    ),
)


# Crown-jewel ICS techniques (Industroyer/FrostyGoop/Stuxnet-grade process and
# safety impact). Mapping a low-severity, generic "OT control activity" warning
# to these over-claims, so they require a high/critical source detection — a
# real unauthorized command / program download / device stop is emitted at
# high/critical by the OT analyzers, not as a 2-command warning.
_HIGH_SEVERITY_REQUIRED_TECHNIQUES: frozenset[str] = frozenset(
    {"T0855", "T0843", "T0816", "T0814", "T0857", "T0889"}
)


_ICS_STRONG_TOKENS: tuple[str, ...] = (
    "ics",
    "scada",
    "plc",
    "modbus",
    "dnp3",
    "iec-104",
    "s7",
    "opc",
    "bacnet",
    "cip",
    "enip",
    "ethernet/ip",
    "profinet",
    "mms",
    "goose",
    "sv",
)


def _extract_explicit_ids(text: str) -> tuple[list[str], list[str]]:
    tactic_ids = [m.group(0).upper() for m in _TACTIC_ID_RE.finditer(text)]
    technique_ids = [m.group(0).upper() for m in _TECHNIQUE_ID_RE.finditer(text)]
    return tactic_ids, technique_ids


@lru_cache(maxsize=1024)
def _token_pattern(token: str) -> "re.Pattern[str]":
    # Whole-token match: "s7" must not fire inside "s7comm-plus-xyz123".
    return re.compile(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", re.IGNORECASE)


def _contains_token(blob: str, token: str) -> bool:
    """Called for every rule keyword against every detection; the pattern
    per token is compiled once for the life of the process."""
    if not token:
        return False
    return _token_pattern(token).search(blob) is not None


def _rule_from_text(blob: str) -> tuple[_TechniqueRule | None, int]:
    best: tuple[int, _TechniqueRule] | None = None
    for rule in _RULES:
        if any(_contains_token(blob, token) for token in rule.excluded):
            continue
        keyword_hits = sum(1 for token in rule.keywords if _contains_token(blob, token))
        context_hits = sum(1 for token in rule.context if _contains_token(blob, token))
        if keyword_hits < rule.min_keyword_hits:
            continue
        score = (keyword_hits * 3) + context_hits
        if score < rule.min_score:
            continue
        if best is None or score > best[0]:
            best = (score, rule)
    if best is None:
        return None, 0
    return best[1], best[0]


def _matched_keywords(rule: _TechniqueRule | None, blob: str) -> list[str]:
    if rule is None:
        return []
    found = [
        token
        for token in (rule.keywords + rule.context)
        if _contains_token(blob, token)
    ]
    return sorted(set(found))


def _infer_framework(blob: str) -> str:
    if any(_contains_token(blob, token) for token in _ICS_STRONG_TOKENS):
        return "ics"
    return "enterprise"


def _normalize_confidence(value: object) -> str:
    text = str(value or "").strip().lower()
    if text in {"high", "medium", "low"}:
        return text
    if text in {"critical", "warning", "warn", "info"}:
        return (
            "high"
            if text == "critical"
            else ("medium" if text in {"warning", "warn"} else "low")
        )
    return "low"


def _parse_ip(value: str) -> Optional[str]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except Exception:
        return None


# File extensions and other suffixes that look domain-shaped in free text
# (e.g. "forum.php", "beacon.dll") but are not network IOCs.
_NON_DOMAIN_TLDS = {
    "php", "html", "htm", "asp", "aspx", "jsp", "js", "css", "json", "xml",
    "exe", "dll", "sys", "scr", "bat", "ps1", "vbs", "bin", "dat", "tmp",
    "zip", "rar", "7z", "gz", "tar", "docm", "xlsm", "csv", "pcap", "log",
    "py", "sh", "txt", "png", "jpg", "gif", "local", "arpa", "lan",
}


def _looks_like_domain(value: str) -> bool:
    text = str(value or "").strip().lower().rstrip(".")
    if not text or len(text) > 253:
        return False
    # Reject bare ATT&CK identifiers (T1234, TA0001, T1059.001) that appear in
    # the mapped text, without discarding real domains that happen to start
    # with 't' (teamviewer.com, twitter.com, target.com, ...).
    if re.fullmatch(r"ta?\d{3,4}(?:\.\d{3})?", text):
        return False
    labels = [part for part in text.split(".") if part]
    if len(labels) < 2:
        return False
    if not all(re.fullmatch(r"[a-z0-9-]{1,63}", part) for part in labels):
        return False
    if any(part.startswith("-") or part.endswith("-") for part in labels):
        return False
    tld = labels[-1]
    if not any(ch.isalpha() for ch in tld):
        return False
    # A real TLD is at least two characters and alphabetic; reject file
    # extensions and known non-routable suffixes.
    if tld in _NON_DOMAIN_TLDS or not re.fullmatch(r"[a-z]{2,}", tld):
        return False
    return True


def _extract_evidence(item: dict[str, object]) -> list[str]:
    evidence = item.get("evidence")
    if isinstance(evidence, list):
        return [str(v) for v in evidence if str(v).strip()]
    if isinstance(evidence, str) and evidence.strip():
        return [evidence.strip()]
    details = str(item.get("details", "") or "").strip()
    if details:
        return [details]
    return []


def _extract_iocs(evidence: list[str]) -> list[str]:
    iocs: set[str] = set()
    for entry in evidence:
        for token in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", entry):
            parsed = _parse_ip(token)
            if parsed:
                iocs.add(parsed)
        for token in _HOST_TOKEN_RE.findall(entry):
            lowered = token.lower()
            if _looks_like_domain(lowered):
                iocs.add(lowered)
        # MD5 / SHA-1 / SHA-256 exactly; a 33–63-char hex run is not a hash.
        for token in re.findall(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b", entry):
            iocs.add(token.lower())
    return sorted(iocs)


_ARTIFACT_RE = SuffixedRun(
    r"\b[\w.-]+",
    r"\.(?:exe|dll|ps1|bat|zip|7z|rar|docm|xlsm|csv|bin|pcap)\b",
    re.IGNORECASE,
)
_HOST_TOKEN_RE = SuffixedRun(r"\b[a-zA-Z0-9.-]+", r"\.[a-zA-Z]{2,}\b")


def _extract_artifacts(summary_text: str, details: str) -> list[str]:
    artifacts: set[str] = set()
    blob = f"{summary_text} {details}"
    for match in _ARTIFACT_RE.findall(blob):
        artifacts.add(match)
    return sorted(artifacts)


def _extract_hosts_from_text(text: str) -> set[str]:
    hosts: set[str] = set()
    for ip_token in _IP_RE.findall(text):
        parsed = _parse_ip(ip_token)
        if parsed:
            hosts.add(parsed)
    for token in _HOST_TOKEN_RE.findall(text):
        lowered = token.lower()
        if _looks_like_domain(lowered):
            hosts.add(lowered)
    return hosts


def _extract_detection_times(
    item: dict[str, object],
    fallback_first: Optional[float],
    fallback_last: Optional[float],
) -> tuple[Optional[float], Optional[float]]:
    hit_first = item.get("first_seen")
    hit_last = item.get("last_seen")
    ts = item.get("ts")
    time_val = item.get("time")

    parsed_first = None
    parsed_last = None
    for value in (hit_first, ts, time_val):
        parsed = None
        try:
            parsed = float(value) if value is not None else None
        except Exception:
            parsed = None
        if parsed is not None:
            parsed_first = parsed
            break
    for value in (hit_last, ts, time_val):
        parsed = None
        try:
            parsed = float(value) if value is not None else None
        except Exception:
            parsed = None
        if parsed is not None:
            parsed_last = parsed
            break

    if parsed_first is None:
        parsed_first = fallback_first
    if parsed_last is None:
        parsed_last = fallback_last
    return parsed_first, parsed_last


def _mapping_gate(
    rule: _TechniqueRule | None,
    rule_score: int,
    tactic_ids: list[str],
    technique_ids: list[str],
    evidence: list[str],
    matched_keywords: list[str],
    confidence: str,
) -> tuple[bool, str]:
    if tactic_ids or technique_ids:
        return True, "explicit ATT&CK ID present"
    if rule is None:
        return False, "no matching ATT&CK rule"
    if rule_score < rule.min_score:
        return False, f"rule score below threshold ({rule_score}<{rule.min_score})"
    if len(matched_keywords) < max(1, rule.min_keyword_hits):
        return False, "insufficient keyword evidence"
    if not evidence and confidence == "low":
        return False, "low confidence without evidence"
    return True, "keyword/context threshold satisfied"


def _collect_provenance(
    item: dict[str, object], evidence: list[str]
) -> tuple[list[str], list[str], list[str]]:
    packet_refs: set[str] = set()
    flow_refs: set[str] = set()
    host_refs: set[str] = set()

    src = str(item.get("src", "") or "").strip()
    dst = str(item.get("dst", "") or "").strip()
    proto = str(item.get("proto", "") or item.get("protocol", "") or "").strip().upper()

    packet_value = item.get("packet")
    if isinstance(packet_value, int):
        packet_refs.add(str(packet_value))

    if src:
        host_refs.add(src)
    if dst:
        host_refs.add(dst)
    if src and dst:
        flow_refs.add(f"{src}->{dst}" + (f" {proto}" if proto else ""))

    for entry in evidence:
        for packet_match in _PACKET_RE.findall(entry):
            packet_refs.add(packet_match)
        for host in _extract_hosts_from_text(entry):
            host_refs.add(host)
        src_match = re.search(r"\bsrc\s*=\s*([^\s,]+)", entry, re.IGNORECASE)
        dst_match = re.search(r"\bdst\s*=\s*([^\s,]+)", entry, re.IGNORECASE)
        proto_match = re.search(r"\bproto\s*=\s*([^\s,]+)", entry, re.IGNORECASE)
        src_val = src_match.group(1) if src_match else ""
        dst_val = dst_match.group(1) if dst_match else ""
        proto_val = proto_match.group(1).upper() if proto_match else ""
        if src_val and dst_val:
            flow_refs.add(
                f"{src_val}->{dst_val}" + (f" {proto_val}" if proto_val else "")
            )

    return sorted(packet_refs), sorted(flow_refs), sorted(host_refs)


def _tactic_stage_index(framework: str, tactic: str) -> int:
    if framework == "ics":
        return _ICS_TACTIC_ORDER.get(tactic, 99)
    return _ENTERPRISE_TACTIC_ORDER.get(tactic, 99)


def _host_role_from_hit(hit: MitreHit) -> str:
    tactic = hit.tactic
    if tactic in {"Reconnaissance", "Discovery"}:
        return "recon"
    if tactic in {"Credential Access"}:
        return "credential"
    if tactic in {"Lateral Movement"}:
        return "lateral"
    if tactic in {"Command and Control"}:
        return "c2"
    if tactic in {"Exfiltration"}:
        return "exfil"
    if tactic in {"Impair Process Control", "Inhibit Response Function", "Impact"}:
        return "impact"
    return "other"


def _confidence_rank(confidence: str) -> int:
    if confidence == "high":
        return 3
    if confidence == "medium":
        return 2
    return 1


def _confidence_text(rank: int) -> str:
    if rank >= 3:
        return "high"
    if rank == 2:
        return "medium"
    return "low"


# Tactics that represent post-compromise / objective-stage adversary behavior.
# Their presence matters far more for an intrusion verdict than how many raw
# detections happened to map (the prior "mapping coverage %" rewarded noisy
# captures and under-called a single decisive C2/Impact finding).
_HIGH_IMPACT_TACTICS = {
    "Lateral Movement",
    "Command and Control",
    "Exfiltration",
    "Impact",
    "Impair Process Control",
    "Inhibit Response Function",
}
_OT_IMPACT_TACTICS = {"Impair Process Control", "Inhibit Response Function", "Impact"}


def _executive_assessment(
    total_detections: int,
    hits: list[MitreHit],
    sequence_issues: list[str],
) -> tuple[str, str, list[str]]:
    reasons: list[str] = []
    score = 0

    if not hits:
        return (
            "NO MAPPED TTPs",
            "low",
            ["No detections mapped to ATT&CK techniques in this capture"],
        )

    distinct_tactics = {hit.tactic for hit in hits}
    high_impact = distinct_tactics & _HIGH_IMPACT_TACTICS
    # Only ICS-framework hits are OT process/safety impact: enterprise
    # "Impact" (e.g. T1498 network DoS) is not a process-control effect.
    ot_impact = {hit.tactic for hit in hits if str(hit.framework).lower() == "ics"} & _OT_IMPACT_TACTICS

    # Objective-stage tactics are the strongest intrusion signal.
    if len(high_impact) >= 2:
        score += 3
        reasons.append(
            f"Multiple objective-stage tactics: {', '.join(sorted(high_impact))}"
        )
    elif high_impact:
        score += 2
        reasons.append(f"Objective-stage tactic present: {', '.join(sorted(high_impact))}")

    # Kill-chain breadth (distinct tactics observed) indicates progression.
    if len(distinct_tactics) >= 4:
        score += 2
        reasons.append(f"Broad kill-chain coverage ({len(distinct_tactics)} tactics)")
    elif len(distinct_tactics) >= 2:
        score += 1
        reasons.append(f"Multiple kill-chain tactics ({len(distinct_tactics)})")

    high_conf_hits = sum(1 for hit in hits if hit.confidence == "high")
    if high_conf_hits >= 3:
        score += 2
        reasons.append(f"Multiple high-confidence TTPs ({high_conf_hits})")
    elif high_conf_hits:
        score += 1
        reasons.append(f"At least one high-confidence TTP ({high_conf_hits})")

    corroborated_hits = sum(1 for hit in hits if hit.corroborating_sources >= 2)
    if corroborated_hits >= 2:
        score += 2
        reasons.append(f"Cross-source corroboration on {corroborated_hits} TTPs")
    elif corroborated_hits:
        score += 1
        reasons.append("Limited cross-source corroboration present")

    if ot_impact:
        score += 1
        reasons.append(
            f"OT process/safety-impact tactic(s) present: {', '.join(sorted(ot_impact))} "
            "(validate with process telemetry)"
        )

    if sequence_issues:
        score -= 1
        reasons.append(f"Sequence plausibility issues present ({len(sequence_issues)})")

    if score >= 6:
        return "LIKELY INTRUSION", "high", reasons
    if score >= 3:
        return "POSSIBLE INTRUSION", "medium", reasons
    return (
        "LOW-CONFIDENCE SIGNAL",
        "low",
        reasons if reasons else ["Insufficient corroboration"],
    )


# ATT&CK for ICS: each technique's primary tactic. Used when a detection
# names a technique explicitly but no keyword rule covers it; the fallback
# used to file every such technique under Command and Control (TA0101), so a
# TriStation "Change Operating Mode" became C2 and broke sequence checks.
_ICS_TACTICS = {
    "TA0108": "Initial Access", "TA0104": "Execution", "TA0110": "Persistence",
    "TA0111": "Privilege Escalation", "TA0103": "Evasion", "TA0102": "Discovery",
    "TA0109": "Lateral Movement", "TA0100": "Collection", "TA0101": "Command and Control",
    "TA0107": "Inhibit Response Function", "TA0106": "Impair Process Control", "TA0105": "Impact",
}
_ICS_TECHNIQUE_TACTIC = {
    "T0800": "TA0107", "T0801": "TA0100", "T0802": "TA0100", "T0803": "TA0107",
    "T0804": "TA0107", "T0806": "TA0106", "T0807": "TA0104", "T0809": "TA0107",
    "T0811": "TA0100", "T0812": "TA0109", "T0813": "TA0105", "T0814": "TA0107",
    "T0815": "TA0105", "T0816": "TA0107", "T0819": "TA0108", "T0821": "TA0104",
    "T0822": "TA0108", "T0826": "TA0105", "T0827": "TA0105", "T0828": "TA0105",
    "T0829": "TA0105", "T0830": "TA0100", "T0831": "TA0105", "T0832": "TA0105",
    "T0835": "TA0106", "T0836": "TA0106", "T0837": "TA0105", "T0838": "TA0107",
    "T0839": "TA0110", "T0840": "TA0102", "T0842": "TA0102", "T0843": "TA0109",
    "T0845": "TA0100", "T0846": "TA0102", "T0848": "TA0108", "T0849": "TA0103",
    "T0851": "TA0103", "T0852": "TA0100", "T0853": "TA0104", "T0855": "TA0106",
    "T0856": "TA0103", "T0857": "TA0110", "T0858": "TA0104", "T0859": "TA0110",
    "T0861": "TA0100", "T0866": "TA0108", "T0867": "TA0109", "T0868": "TA0100",
    "T0869": "TA0101", "T0872": "TA0103", "T0877": "TA0100", "T0878": "TA0107",
    "T0879": "TA0105", "T0880": "TA0105", "T0881": "TA0107", "T0883": "TA0108",
    "T0885": "TA0101", "T0886": "TA0109", "T0888": "TA0102", "T0890": "TA0111",
    "T0891": "TA0109",
}
_ICS_TECHNIQUE_NAMES = {
    "T0800": "Activate Firmware Update Mode", "T0801": "Monitor Process State",
    "T0802": "Automated Collection", "T0803": "Block Command Message",
    "T0804": "Block Reporting Message", "T0806": "Brute Force I/O",
    "T0807": "Command-Line Interface", "T0809": "Data Destruction",
    "T0811": "Data from Information Repositories", "T0812": "Default Credentials",
    "T0813": "Denial of Control", "T0814": "Denial of Service", "T0815": "Denial of View",
    "T0816": "Device Restart/Shutdown", "T0819": "Exploit Public-Facing Application",
    "T0821": "Modify Controller Tasking", "T0822": "External Remote Services",
    "T0826": "Loss of Availability", "T0827": "Loss of Control",
    "T0828": "Loss of Productivity and Revenue", "T0829": "Loss of View",
    "T0830": "Adversary-in-the-Middle", "T0831": "Manipulation of Control",
    "T0832": "Manipulation of View", "T0835": "Manipulate I/O Image",
    "T0836": "Modify Parameter", "T0837": "Loss of Protection",
    "T0838": "Modify Alarm Settings", "T0839": "Module Firmware",
    "T0840": "Network Connection Enumeration", "T0842": "Network Sniffing",
    "T0843": "Program Download", "T0845": "Program Upload",
    "T0846": "Remote System Discovery", "T0848": "Rogue Master", "T0849": "Masquerading",
    "T0851": "Rootkit", "T0852": "Screen Capture", "T0853": "Scripting",
    "T0855": "Unauthorized Command Message", "T0856": "Spoof Reporting Message",
    "T0857": "System Firmware", "T0858": "Change Operating Mode", "T0859": "Valid Accounts",
    "T0861": "Point & Tag Identification", "T0866": "Exploitation of Remote Services",
    "T0867": "Lateral Tool Transfer", "T0868": "Detect Operating Mode",
    "T0869": "Standard Application Layer Protocol", "T0872": "Indicator Removal on Host",
    "T0877": "I/O Image", "T0878": "Alarm Suppression", "T0879": "Damage to Property",
    "T0880": "Loss of Safety", "T0881": "Service Stop", "T0883": "Internet Accessible Device",
    "T0885": "Commonly Used Port", "T0886": "Remote Services",
    "T0888": "Remote System Information Discovery",
    "T0890": "Exploitation for Privilege Escalation", "T0891": "Hardcoded Credentials",
}

# ATT&CK Enterprise: the tactics, and the techniques analyzers tag or name
# (id -> primary tactic, name). A technique listed under several tactics is
# filed under the one a network detection of it evidences.
_ENTERPRISE_TACTICS = {
    "TA0043": "Reconnaissance", "TA0042": "Resource Development", "TA0001": "Initial Access",
    "TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion", "TA0006": "Credential Access", "TA0007": "Discovery",
    "TA0008": "Lateral Movement", "TA0009": "Collection", "TA0011": "Command and Control",
    "TA0010": "Exfiltration", "TA0040": "Impact",
}
_ENTERPRISE_TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1003": ("TA0006", "OS Credential Dumping"), "T1003.006": ("TA0006", "OS Credential Dumping: DCSync"),
    "T1016": ("TA0007", "System Network Configuration Discovery"),
    "T1018": ("TA0007", "Remote System Discovery"),
    "T1021": ("TA0008", "Remote Services"),
    "T1021.001": ("TA0008", "Remote Services: Remote Desktop Protocol"),
    "T1021.002": ("TA0008", "Remote Services: SMB/Windows Admin Shares"),
    "T1021.003": ("TA0008", "Remote Services: Distributed Component Object Model"),
    "T1021.004": ("TA0008", "Remote Services: SSH"),
    "T1021.005": ("TA0008", "Remote Services: VNC"),
    "T1021.006": ("TA0008", "Remote Services: Windows Remote Management"),
    "T1027": ("TA0005", "Obfuscated Files or Information"),
    "T1029": ("TA0010", "Scheduled Transfer"), "T1030": ("TA0010", "Data Transfer Size Limits"),
    "T1036": ("TA0005", "Masquerading"), "T1040": ("TA0006", "Network Sniffing"),
    "T1041": ("TA0010", "Exfiltration Over C2 Channel"),
    "T1046": ("TA0007", "Network Service Discovery"),
    "T1047": ("TA0002", "Windows Management Instrumentation"),
    "T1048": ("TA0010", "Exfiltration Over Alternative Protocol"),
    "T1049": ("TA0007", "System Network Connections Discovery"),
    "T1053": ("TA0002", "Scheduled Task/Job"), "T1053.002": ("TA0002", "Scheduled Task/Job: At"),
    "T1053.005": ("TA0002", "Scheduled Task/Job: Scheduled Task"),
    "T1059": ("TA0002", "Command and Scripting Interpreter"),
    "T1069": ("TA0007", "Permission Groups Discovery"),
    "T1070": ("TA0005", "Indicator Removal"),
    "T1070.001": ("TA0005", "Indicator Removal: Clear Windows Event Logs"),
    "T1071": ("TA0011", "Application Layer Protocol"),
    "T1071.001": ("TA0011", "Application Layer Protocol: Web Protocols"),
    "T1071.003": ("TA0011", "Application Layer Protocol: Mail Protocols"),
    "T1071.004": ("TA0011", "Application Layer Protocol: DNS"),
    "T1078": ("TA0001", "Valid Accounts"), "T1082": ("TA0007", "System Information Discovery"),
    "T1087": ("TA0007", "Account Discovery"), "T1087.002": ("TA0007", "Account Discovery: Domain Account"),
    "T1090": ("TA0011", "Proxy"), "T1090.001": ("TA0011", "Proxy: Internal Proxy"),
    "T1095": ("TA0011", "Non-Application Layer Protocol"),
    "T1105": ("TA0011", "Ingress Tool Transfer"), "T1110": ("TA0006", "Brute Force"),
    "T1112": ("TA0005", "Modify Registry"), "T1132": ("TA0011", "Data Encoding"),
    "T1133": ("TA0001", "External Remote Services"),
    "T1135": ("TA0007", "Network Share Discovery"),
    "T1187": ("TA0006", "Forced Authentication"),
    "T1189": ("TA0001", "Drive-by Compromise"),
    "T1190": ("TA0001", "Exploit Public-Facing Application"),
    "T1200": ("TA0001", "Hardware Additions"),
    "T1204": ("TA0002", "User Execution"),
    "T1210": ("TA0008", "Exploitation of Remote Services"),
    "T1218": ("TA0005", "System Binary Proxy Execution"),
    "T1219": ("TA0011", "Remote Access Software"),
    "T1482": ("TA0007", "Domain Trust Discovery"),
    "T1485": ("TA0040", "Data Destruction"), "T1486": ("TA0040", "Data Encrypted for Impact"),
    "T1489": ("TA0040", "Service Stop"), "T1496": ("TA0040", "Resource Hijacking"),
    "T1498": ("TA0040", "Network Denial of Service"),
    "T1499": ("TA0040", "Endpoint Denial of Service"),
    "T1543": ("TA0003", "Create or Modify System Process"),
    "T1543.003": ("TA0003", "Create or Modify System Process: Windows Service"),
    "T1550": ("TA0005", "Use Alternate Authentication Material"),
    "T1552": ("TA0006", "Unsecured Credentials"),
    "T1557": ("TA0006", "Adversary-in-the-Middle"),
    "T1557.001": ("TA0006", "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay"),
    "T1558": ("TA0006", "Steal or Forge Kerberos Tickets"),
    "T1558.003": ("TA0006", "Steal or Forge Kerberos Tickets: Kerberoasting"),
    "T1558.004": ("TA0006", "Steal or Forge Kerberos Tickets: AS-REP Roasting"),
    "T1566": ("TA0001", "Phishing"), "T1567": ("TA0010", "Exfiltration Over Web Service"),
    "T1568": ("TA0011", "Dynamic Resolution"), "T1569": ("TA0002", "System Services"),
    "T1570": ("TA0008", "Lateral Tool Transfer"), "T1571": ("TA0011", "Non-Standard Port"),
    "T1572": ("TA0011", "Protocol Tunneling"), "T1573": ("TA0011", "Encrypted Channel"),
    "T1590": ("TA0043", "Gather Victim Network Information"),
    "T1592": ("TA0043", "Gather Victim Host Information"),
    "T1595": ("TA0043", "Active Scanning"),
}
_RULE_BY_TECHNIQUE: dict[str, _TechniqueRule] = {}
for _rule in _RULES:
    _RULE_BY_TECHNIQUE.setdefault(_rule.technique_id, _rule)
del _rule

# Detection keys an analyzer files its own ATT&CK technique under (the same
# ones the report's findings read).
_ANALYZER_TAG_KEYS = ("attack", "technique", "mitre")


def _technique_entry(technique_id: str) -> tuple[str, str, str, str] | None:
    """``(framework, tactic, tactic id, name)`` of a technique this mapper
    knows, or None for an id it does not (a typo, a retired or unrelated
    T-number). A technique a keyword rule maps reads as that rule does, so it
    is filed the same whichever way it was reached; a sub-technique of a
    known technique is known."""
    tid = str(technique_id or "").strip().upper()
    rule = _RULE_BY_TECHNIQUE.get(tid)
    if rule is not None:
        return rule.framework, rule.tactic, rule.tactic_id, rule.technique
    tactic_id = _ICS_TECHNIQUE_TACTIC.get(tid)
    if tactic_id is not None:
        return "ics", _ICS_TACTICS[tactic_id], tactic_id, _ICS_TECHNIQUE_NAMES.get(tid, tid)
    known = _ENTERPRISE_TECHNIQUES.get(tid)
    if known is not None:
        return "enterprise", _ENTERPRISE_TACTICS[known[0]], known[0], known[1]
    parent, dot, _sub = tid.partition(".")
    if dot:
        return _technique_entry(parent)
    return None


def _analyzer_technique_ids(item: dict[str, object], blob: str) -> list[str]:
    """The techniques the analyzer that raised a detection attached to it:
    its ``attack``/``technique``/``mitre`` tag, else the ids its summary or
    details name ("... (ATT&CK T1571 Non-Standard Port)"). Each once, in the
    analyzer's order, and only those this mapper's tables know."""
    tagged: list[str] = []
    for key in _ANALYZER_TAG_KEYS:
        value = item.get(key)
        if isinstance(value, (set, frozenset)):
            value = sorted(str(entry) for entry in value)
        for entry in value if isinstance(value, (list, tuple)) else (value,):
            if entry:
                tagged.extend(m.group(0).upper() for m in _TECHNIQUE_ID_RE.finditer(str(entry)))
    known = [tid for tid in dict.fromkeys(tagged) if _technique_entry(tid) is not None]
    if known:
        return known
    named = (m.group(0).upper() for m in _TECHNIQUE_ID_RE.finditer(blob))
    return [tid for tid in dict.fromkeys(named) if _technique_entry(tid) is not None]


def _fallback_from_explicit_ids(
    tactic_ids: list[str],
    technique_ids: list[str],
    framework: str,
    summary_text: str,
) -> tuple[str, str, str, str] | None:
    if not tactic_ids and not technique_ids:
        return None
    known = _ICS_TECHNIQUE_TACTIC.get(technique_ids[0]) if technique_ids else None
    tactic_id = (
        tactic_ids[0]
        if tactic_ids
        else known or ("TA0101" if framework == "ics" else "TA0007")
    )
    technique_id = (
        technique_ids[0]
        if technique_ids
        else ("T0869" if framework == "ics" else "T1046")
    )
    tactic = "Mapped Tactic"
    technique = "Mapped Technique"
    for rule in _RULES:
        if rule.tactic_id == tactic_id:
            tactic = rule.tactic
            break
    for rule in _RULES:
        if rule.technique_id == technique_id:
            technique = rule.technique
            break
    if tactic == "Mapped Tactic" and tactic_id in _ICS_TACTICS:
        tactic = _ICS_TACTICS[tactic_id]
    if tactic == "Mapped Tactic" and framework == "ics":
        tactic = "ICS ATT&CK"
    if tactic == "Mapped Tactic" and framework != "ics":
        tactic = "Enterprise ATT&CK"
    if technique == "Mapped Technique":
        technique = summary_text[:100] if summary_text else "Technique Heuristic"
    return tactic, tactic_id, technique, technique_id


def _alternate_explanations(hits: list, sequence_issues: list) -> list[str]:
    """Caveats to the mapping, from the hits and sequence issues: the same
    for one capture and for a -summarize merge (where one clean capture's
    "no regression" must not stand beside another capture's regressions)."""
    out: list[str] = []
    low_conf_count = sum(1 for hit in hits if hit.confidence == "low")
    single_source_count = sum(1 for hit in hits if hit.corroborating_sources <= 1)
    if low_conf_count >= 3:
        out.append(
            "Multiple low-confidence mappings could reflect noisy scanning or baseline variability."
        )
    if single_source_count >= 3:
        out.append(
            "Several mappings are single-source and should be corroborated with endpoint or IDS telemetry."
        )
    if not sequence_issues:
        out.append(
            "No ATT&CK sequence order regression was detected in this capture."
        )
    return out


def _hit_counters(hits: list[MitreHit]) -> tuple[Counter[str], ...]:
    """The counts the analyzer makes from its hits (one per hit)."""
    tactics: Counter[str] = Counter()
    techniques: Counter[str] = Counter()
    procedures: Counter[str] = Counter()
    frameworks: Counter[str] = Counter()
    iocs: Counter[str] = Counter()
    artifacts: Counter[str] = Counter()
    for hit in hits:
        tactics[f"{hit.tactic} ({hit.tactic_id})"] += 1
        techniques[f"{hit.technique} ({hit.technique_id})"] += 1
        procedures[hit.procedure] += 1
        frameworks[hit.framework] += 1
        iocs.update(hit.iocs)
        artifacts.update(hit.artifacts)
    return tactics, techniques, procedures, frameworks, iocs, artifacts


_CONFIDENCE_ORDER = {"high": 3, "medium": 2, "low": 1}


def _merge_technique_heat(lists: list[list[dict[str, object]]]) -> list[dict[str, object]]:
    """Technique heat rows of several captures, one per technique: hits added,
    hosts and sources at the most any capture saw, the widest window and the
    highest confidence; ranked as the analyzer ranks them."""
    merged: dict[tuple, dict[str, object]] = {}
    for rows in lists:
        for row in rows:
            key = (row.get("framework"), row.get("tactic"), row.get("technique"), row.get("technique_id"))
            current = merged.get(key)
            if current is None:
                merged[key] = dict(row)
                continue
            for name in ("count", "evidence_count"):
                current[name] = int(current.get(name, 0) or 0) + int(row.get(name, 0) or 0)
            for name in ("host_count", "source_count"):
                current[name] = max(int(current.get(name, 0) or 0), int(row.get(name, 0) or 0))
            firsts = [t for t in (current.get("first_seen"), row.get("first_seen")) if t is not None]
            lasts = [t for t in (current.get("last_seen"), row.get("last_seen")) if t is not None]
            current["first_seen"] = min(firsts) if firsts else None
            current["last_seen"] = max(lasts) if lasts else None
            if _CONFIDENCE_ORDER.get(str(row.get("confidence", "")).lower(), 0) > _CONFIDENCE_ORDER.get(
                str(current.get("confidence", "")).lower(), 0
            ):
                current["confidence"] = row.get("confidence")
    return sorted(
        merged.values(),
        key=lambda item: (
            -int(item.get("count", 0) or 0),
            -int(item.get("host_count", 0) or 0),
            -int(item.get("source_count", 0) or 0),
            str(item.get("technique_id", "")),
        ),
    )


def merge_mitre_summaries(summaries: list[MitreSummary]) -> MitreSummary:
    if not summaries:
        return MitreSummary(
            path=Path("ALL_PCAPS"), total_detections=0, mapped_detections=0
        )

    tactic_counts: Counter[str] = Counter()
    technique_counts: Counter[str] = Counter()
    procedure_counts: Counter[str] = Counter()
    framework_counts: Counter[str] = Counter()
    ioc_counts: Counter[str] = Counter()
    artifact_counts: Counter[str] = Counter()
    attack_path: list[str] = []
    hits: list[MitreHit] = []
    errors: list[str] = []
    sequence_issues: list[str] = []
    host_attack_paths: dict[str, list[str]] = defaultdict(list)
    host_roles: dict[str, set[str]] = defaultdict(set)
    technique_heat_rows: list[dict[str, object]] = []
    merged_checks: dict[str, list[str]] = defaultdict(list)

    total_detections = 0
    mapped_detections = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    for summary in summaries:
        total_detections += int(summary.total_detections)
        mapped_detections += int(summary.mapped_detections)
        tactic_counts.update(summary.tactic_counts)
        technique_counts.update(summary.technique_counts)
        procedure_counts.update(summary.procedure_counts)
        framework_counts.update(summary.framework_counts)
        ioc_counts.update(summary.ioc_counts)
        artifact_counts.update(summary.artifact_counts)
        errors.extend(summary.errors)
        sequence_issues.extend(summary.sequence_issues)
        for host, roles in summary.host_roles.items():
            for role in roles:
                host_roles[host].add(role)
        for key, values in summary.checks.items():
            for value in values:
                merged_checks[key].append(value)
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

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    # A technique hit several captures share is one hit, its evidence joined;
    # the counts hits make are recounted from the merged hits, the rest (IOC
    # matches) added. Heat rows merge per technique, host paths per host.
    from .rollup import merge_records, union_count

    hits = merge_records([list(summary.hits or []) for summary in summaries])
    attack_path = merge_records([list(summary.attack_path or []) for summary in summaries])
    technique_heat_rows = _merge_technique_heat([list(summary.technique_heat or []) for summary in summaries])
    for host in sorted({h for summary in summaries for h in summary.host_attack_paths}):
        host_attack_paths[host] = merge_records(
            [list(summary.host_attack_paths.get(host) or []) for summary in summaries]
        )
    recounted = _hit_counters(hits)
    for summary in summaries:
        own = _hit_counters(summary.hits or [])
        totals = (summary.tactic_counts, summary.technique_counts, summary.procedure_counts,
                  summary.framework_counts, summary.ioc_counts, summary.artifact_counts)
        for merged_counter, total, part in zip(recounted, totals, own):
            merged_counter.update(Counter(total) - part)
    tactic_counts, technique_counts, procedure_counts, framework_counts, ioc_counts, artifact_counts = recounted
    # Detections and hits several captures share are counted once.
    mapped_detections = len(hits)
    if all(summary.detection_digests or not summary.total_detections for summary in summaries):
        total_detections, detection_digests = union_count(summary.detection_digests for summary in summaries)
    else:
        detection_digests = Counter()

    sequence_issues = list(dict.fromkeys(sequence_issues))
    executive_verdict, executive_confidence, executive_reasons = _executive_assessment(
        total_detections,
        hits,
        sequence_issues,
    )

    dedup_checks: dict[str, list[str]] = {}
    for key, values in merged_checks.items():
        seen: set[str] = set()
        deduped: list[str] = []
        for value in values:
            text = str(value)
            if text in seen:
                continue
            seen.add(text)
            deduped.append(text)
            if len(deduped) >= 80:
                break
        dedup_checks[key] = deduped

    return MitreSummary(
        path=Path("ALL_PCAPS"),
        total_detections=total_detections,
        mapped_detections=mapped_detections,
        detection_digests=detection_digests,
        tactic_counts=tactic_counts,
        technique_counts=technique_counts,
        procedure_counts=procedure_counts,
        framework_counts=framework_counts,
        ioc_counts=ioc_counts,
        artifact_counts=artifact_counts,
        attack_path=attack_path,
        hits=hits,
        errors=list(dict.fromkeys(e for e in errors if e)),
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        executive_verdict=executive_verdict,
        executive_confidence=executive_confidence,
        executive_reasons=executive_reasons,
        sequence_issues=list(dict.fromkeys(sequence_issues)),
        alternate_explanations=_alternate_explanations(hits, sequence_issues),
        host_attack_paths={
            key: value[:120]
            for key, value in sorted(
                host_attack_paths.items(), key=lambda item: item[0]
            )
        },
        host_roles={
            key: sorted(value)
            for key, value in sorted(host_roles.items(), key=lambda item: item[0])
        },
        technique_heat=technique_heat_rows[:300],
        checks=dedup_checks,
    )


@fan_out
def analyze_mitre(
    path: Path,
    show_status: bool = True,
    ioc_file: Path | None = None,
    threat_summary=None,
    packets: list[object] | None = None,
    meta=None,
) -> MitreSummary:
    if threat_summary is None:
        threat_summary = analyze_threats(
            path, show_status=show_status, packets=packets, meta=meta
        )

    ioc_summary = None
    ioc_errors: list[str] = []
    if ioc_file:
        try:
            ioc_summary = analyze_iocs(
                path, ioc_file, show_status=show_status, packets=packets, meta=meta
            )
        except Exception as exc:
            ioc_errors.append(f"IOC mapping unavailable: {type(exc).__name__}: {exc}")

    tactic_counts: Counter[str] = Counter()
    technique_counts: Counter[str] = Counter()
    procedure_counts: Counter[str] = Counter()
    framework_counts: Counter[str] = Counter()
    ioc_counts: Counter[str] = Counter()
    artifact_counts: Counter[str] = Counter()
    attack_path: list[str] = []
    hits: list[MitreHit] = []
    checks: dict[str, list[str]] = {
        "cross_signal_corroboration": [],
        "sequence_plausibility": [],
        "ics_process_impact": [],
        "host_boundary_activity": [],
    }
    sequence_issues: list[str] = []
    alternate_explanations: list[str] = []
    gate_reason_by_occurrence: dict[int, str] = {}
    # How each hit was mapped: "analyzer tag", "keyword" or "fallback".
    method_by_hit: dict[tuple[int, str], str] = {}

    previous_node = "Initial Access"

    for idx, item in enumerate(threat_summary.detections, start=1):
        summary_text = str(item.get("summary", "") or "").strip()
        details = str(item.get("details", "") or "").strip()
        if not summary_text and not details:
            continue
        # The threat engine has already classified this periodicity as
        # baseline (broadcast/discovery chatter, HMI<->PLC cyclic polling).
        # Its text still says "beacon", which mapped it to a Command and
        # Control technique and credited the executive assessment with an
        # objective-stage tactic for a controller being polled.
        periodicity = str(item.get("internal_periodicity", "") or "")
        if periodicity in {"broadcast", "ot_baseline"}:
            checks["sequence_plausibility"].append(
                f"Detection {idx} left unmapped: internal periodic baseline ({periodicity}), not C2"
            )
            continue

        blob = f"{summary_text} {details}".lower()
        # The techniques the analyzer attached itself come first: it knows
        # what it decoded (an ADS AddRoute carrying credentials is T0859 Valid
        # Accounts + T0886 Remote Services, not T1110 Brute Force for the word
        # "password"). Keyword inference is the fallback for untagged ones.
        # One hit per tagged technique, in kill-chain order, so two tags of
        # one detection never read as a sequence regression.
        rule: _TechniqueRule | None = None
        rule_score = 0
        mappings: list[tuple[str, str, str, str, str]] = []
        for tid in _analyzer_technique_ids(item, blob):
            entry = _technique_entry(tid)
            if entry is not None:
                mappings.append((*entry, tid))
        mappings.sort(key=lambda mapping: _tactic_stage_index(mapping[0], mapping[1]))
        if mappings:
            tactic_ids, technique_ids = [], [mapping[4] for mapping in mappings]
            method = "analyzer tag"
        else:
            # An id the technique tables do not know is no mapping.
            tactic_ids, _unknown_ids = _extract_explicit_ids(blob)
            technique_ids = []
            rule, rule_score = _rule_from_text(blob)
            if rule:
                mappings = [(rule.framework, rule.tactic, rule.tactic_id, rule.technique, rule.technique_id)]
                method = "keyword"
            else:
                framework = _infer_framework(blob)
                fallback = _fallback_from_explicit_ids(
                    tactic_ids,
                    technique_ids,
                    framework,
                    summary_text,
                )
                if fallback is None:
                    checks["sequence_plausibility"].append(
                        f"Detection {idx} left unmapped: no ATT&CK IDs and no high-confidence keyword rule"
                    )
                    continue
                tactic, tactic_id, technique, technique_id = fallback
                mappings = [(framework, tactic, tactic_id, technique, technique_id)]
                method = "fallback"

        matched_keywords = _matched_keywords(rule, blob)
        evidence = _extract_evidence(item)
        iocs = _extract_iocs(evidence)
        artifacts = _extract_artifacts(summary_text, details)
        packet_refs, flow_refs, host_refs = _collect_provenance(item, evidence)

        confidence = _normalize_confidence(item.get("confidence"))
        allowed, gate_reason = _mapping_gate(
            rule,
            rule_score,
            tactic_ids,
            technique_ids,
            evidence,
            matched_keywords,
            confidence,
        )
        if not allowed:
            checks["sequence_plausibility"].append(
                f"Detection {idx} left unmapped: {gate_reason}"
            )
            continue
        if method == "analyzer tag":
            gate_reason = "analyzer ATT&CK tag"

        detection_severity = str(item.get("severity", "info") or "info").lower()
        if detection_severity in {"info", "low"}:
            # Context, not an observed technique: an informational finding's
            # tag is a hint (periodic TLS to a telemetry service made three
            # Microsoft hosts "C2" here).
            checks["sequence_plausibility"].append(
                f"Detection {idx} left unmapped: informational ({detection_severity})"
            )
            continue
        hit_first, hit_last = _extract_detection_times(
            item,
            threat_summary.first_seen,
            threat_summary.last_seen,
        )

        for framework, tactic, tactic_id, technique, technique_id in mappings:
            # Crown-jewel ICS process/safety-impact techniques require a high or
            # critical source detection. A low-severity, generic "OT control
            # activity" warning (which can fire on port collisions in IT captures)
            # must not be mapped to Industroyer/FrostyGoop-grade techniques.
            if (
                technique_id in _HIGH_SEVERITY_REQUIRED_TECHNIQUES
                and detection_severity not in {"high", "critical"}
                and not (tactic_ids or technique_ids)
            ):
                checks["sequence_plausibility"].append(
                    f"Detection {idx} not mapped to {technique_id}: high-impact ICS "
                    f"technique requires high/critical severity (was {detection_severity})"
                )
                continue
            gate_reason_by_occurrence[idx] = gate_reason
            method_by_hit[(idx, technique_id)] = method

            contradictory_signals: list[str] = []

            if framework == "ics" and tactic in {
                "Impair Process Control",
                "Inhibit Response Function",
                "Impact",
            }:
                checks["ics_process_impact"].append(
                    f"Potential process/safety impact from {technique_id} at occurrence {idx}"
                )

            if len(host_refs) >= 2:
                checks["host_boundary_activity"].append(
                    f"Multi-host evidence for {technique_id}: {', '.join(host_refs[:4])}"
                )

            hit = MitreHit(
                framework=framework,
                tactic=tactic,
                tactic_id=tactic_id,
                technique=technique,
                technique_id=technique_id,
                procedure=summary_text or "Detection Procedure",
                source=str(item.get("source", "threats") or "threats"),
                severity=detection_severity,
                confidence=confidence,
                details=details,
                evidence=evidence,
                artifacts=artifacts,
                iocs=iocs,
                first_seen=hit_first,
                last_seen=hit_last,
                occurrence=idx,
                matched_keywords=matched_keywords,
                contradictory_signals=contradictory_signals,
                packet_refs=packet_refs,
                flow_refs=flow_refs,
                host_refs=host_refs,
            )
            hits.append(hit)

            tactic_counts[f"{tactic} ({tactic_id})"] += 1
            technique_counts[f"{technique} ({technique_id})"] += 1
            procedure_counts[hit.procedure] += 1
            framework_counts[framework] += 1
            for value in iocs:
                ioc_counts[value] += 1
            for value in artifacts:
                artifact_counts[value] += 1

    if hits:
        source_by_technique: dict[str, set[str]] = defaultdict(set)
        for hit in hits:
            source_by_technique[hit.technique_id].add(hit.source)

        enriched_hits: list[MitreHit] = []
        for hit in hits:
            corroborating_sources = len(
                source_by_technique.get(hit.technique_id, set())
            )
            contradictions = list(hit.contradictory_signals)
            if hit.confidence == "high" and corroborating_sources < 2:
                contradictions.append("High confidence without source corroboration")

            if corroborating_sources >= 2:
                checks["cross_signal_corroboration"].append(
                    f"{hit.technique_id} corroborated by {corroborating_sources} sources"
                )

            method = method_by_hit.get((hit.occurrence, hit.technique_id)) or (
                "keyword" if hit.matched_keywords else "fallback"
            )
            rationale_parts = [
                f"Technique mapped via {method} logic",
                f"keywords={','.join(hit.matched_keywords[:5]) or '-'}",
                f"evidence_items={len(hit.evidence)}",
                f"sources_for_technique={corroborating_sources}",
                f"mapping_gate={gate_reason_by_occurrence.get(hit.occurrence, '-')}",
            ]
            if contradictions:
                rationale_parts.append("contradictions=" + ",".join(contradictions[:3]))

            enriched_hits.append(
                MitreHit(
                    framework=hit.framework,
                    tactic=hit.tactic,
                    tactic_id=hit.tactic_id,
                    technique=hit.technique,
                    technique_id=hit.technique_id,
                    procedure=hit.procedure,
                    source=hit.source,
                    severity=hit.severity,
                    confidence=hit.confidence,
                    details=hit.details,
                    evidence=hit.evidence,
                    artifacts=hit.artifacts,
                    iocs=hit.iocs,
                    first_seen=hit.first_seen,
                    last_seen=hit.last_seen,
                    occurrence=hit.occurrence,
                    matched_keywords=hit.matched_keywords,
                    corroborating_sources=corroborating_sources,
                    contradictory_signals=contradictions,
                    packet_refs=hit.packet_refs,
                    flow_refs=hit.flow_refs,
                    host_refs=hit.host_refs,
                    rationale="; ".join(rationale_parts),
                )
            )
        hits = enriched_hits

    hits_sorted = sorted(
        hits,
        key=lambda item: (
            item.first_seen is None,
            item.first_seen if item.first_seen is not None else 0.0,
            item.occurrence,
        ),
    )
    host_attack_paths: dict[str, list[str]] = defaultdict(list)
    host_roles: dict[str, set[str]] = defaultdict(set)
    stage_by_host: dict[str, int] = defaultdict(int)
    for hit in hits_sorted:
        node = f"{hit.tactic} [{hit.technique_id}]"
        hosts = hit.host_refs[:8] if hit.host_refs else ["GLOBAL"]
        for host in hosts:
            stage_index = _tactic_stage_index(hit.framework, hit.tactic)
            prev = stage_by_host.get(host, 0)
            if stage_index < prev:
                msg = (
                    f"Host {host} sequence regression: {hit.tactic}({stage_index}) "
                    f"after stage {prev}"
                )
                sequence_issues.append(msg)
                checks["sequence_plausibility"].append(msg)
            stage_by_host[host] = max(prev, stage_index)
            host_attack_paths[host].append(node)
            host_roles[host].add(_host_role_from_hit(hit))
            if previous_node != node:
                attack_path.append(f"{previous_node} -> {node}")
                previous_node = node

    technique_rollup: dict[str, dict[str, object]] = {}
    for hit in hits:
        row = technique_rollup.setdefault(
            hit.technique_id,
            {
                "framework": hit.framework,
                "tactic": hit.tactic,
                "technique": hit.technique,
                "technique_id": hit.technique_id,
                "count": 0,
                "hosts": set(),
                "evidence_count": 0,
                "sources": set(),
                "first_seen": hit.first_seen,
                "last_seen": hit.last_seen,
                "confidence_rank": 0,
            },
        )
        row["count"] = int(row.get("count", 0) or 0) + 1
        row["evidence_count"] = int(row.get("evidence_count", 0) or 0) + len(
            hit.evidence
        )
        hosts = row.get("hosts")
        if isinstance(hosts, set):
            for host in hit.host_refs:
                hosts.add(host)
        sources = row.get("sources")
        if isinstance(sources, set):
            sources.add(hit.source)
        first_seen = row.get("first_seen")
        last_seen = row.get("last_seen")
        if isinstance(hit.first_seen, (int, float)):
            if first_seen is None or hit.first_seen < first_seen:
                row["first_seen"] = hit.first_seen
        if isinstance(hit.last_seen, (int, float)):
            if last_seen is None or hit.last_seen > last_seen:
                row["last_seen"] = hit.last_seen
        row["confidence_rank"] = max(
            int(row.get("confidence_rank", 0) or 0), _confidence_rank(hit.confidence)
        )

    technique_heat: list[dict[str, object]] = []
    for row in technique_rollup.values():
        hosts = row.get("hosts")
        sources = row.get("sources")
        host_count = len(hosts) if isinstance(hosts, set) else 0
        source_count = len(sources) if isinstance(sources, set) else 0
        technique_heat.append(
            {
                "framework": str(row.get("framework", "enterprise")),
                "tactic": str(row.get("tactic", "-")),
                "technique": str(row.get("technique", "-")),
                "technique_id": str(row.get("technique_id", "-")),
                "count": int(row.get("count", 0) or 0),
                "host_count": host_count,
                "source_count": source_count,
                "evidence_count": int(row.get("evidence_count", 0) or 0),
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
                "confidence": _confidence_text(int(row.get("confidence_rank", 0) or 0)),
            }
        )
    technique_heat.sort(
        key=lambda item: (
            -int(item.get("count", 0) or 0),
            -int(item.get("host_count", 0) or 0),
            -int(item.get("source_count", 0) or 0),
            str(item.get("technique_id", "")),
        )
    )

    alternate_explanations = _alternate_explanations(hits, sequence_issues)

    if ioc_summary is not None:
        for value, count in ioc_summary.ip_hits.items():
            ioc_counts[value] += int(count)
        for value, count in ioc_summary.domain_hits.items():
            ioc_counts[value] += int(count)
        for value, count in ioc_summary.hash_hits.items():
            ioc_counts[value] += int(count)
        for value, count in ioc_summary.mitre_counts.items():
            technique_counts[f"IOC: {value}"] += int(count)

    duration_seconds = None
    if threat_summary.first_seen is not None and threat_summary.last_seen is not None:
        duration_seconds = max(
            0.0, threat_summary.last_seen - threat_summary.first_seen
        )

    sequence_issues = list(dict.fromkeys(sequence_issues))  # each regression once, counted once
    executive_verdict, executive_confidence, executive_reasons = _executive_assessment(
        len(threat_summary.detections),
        hits,
        sequence_issues,
    )

    all_errors = (
        list(threat_summary.errors)
        + list(ioc_errors)
        + (list(ioc_summary.errors) if ioc_summary else [])
    )
    if _MAPPING_METADATA_ERROR:
        all_errors.append(_MAPPING_METADATA_ERROR)

    return MitreSummary(
        path=path,
        total_detections=len(threat_summary.detections),
        mapped_detections=len(hits),
        detection_digests=record_digests(threat_summary.detections),
        tactic_counts=tactic_counts,
        technique_counts=technique_counts,
        procedure_counts=procedure_counts,
        framework_counts=framework_counts,
        ioc_counts=ioc_counts,
        artifact_counts=artifact_counts,
        attack_path=attack_path,
        hits=hits,
        errors=all_errors,
        first_seen=threat_summary.first_seen,
        last_seen=threat_summary.last_seen,
        duration_seconds=duration_seconds,
        executive_verdict=executive_verdict,
        executive_confidence=executive_confidence,
        executive_reasons=executive_reasons,
        sequence_issues=list(dict.fromkeys(sequence_issues)),  # each regression once
        alternate_explanations=alternate_explanations,
        host_attack_paths={
            key: value[:120]
            for key, value in sorted(
                host_attack_paths.items(), key=lambda item: item[0]
            )
        },
        host_roles={
            key: sorted(value)
            for key, value in sorted(host_roles.items(), key=lambda item: item[0])
        },
        technique_heat=technique_heat,
        checks={key: values[:80] for key, values in checks.items()},
    )
