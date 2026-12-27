from __future__ import annotations


from .textscan import SuffixedRun, magic_suffixes
from .utils import is_public_ip as _is_public_ip
import io
import functools
import base64
import email
import hashlib
import ipaddress
import os
import re
import socket
import struct
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from email import policy
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

try:
    from scapy.packet import Packet, Padding, Raw  # type: ignore
except Exception:  # pragma: no cover
    Raw = Packet = Padding = None  # type: ignore

try:
    import dpkt
except Exception:  # pragma: no cover
    dpkt = None
try:
    import pefile
except Exception:  # pragma: no cover
    pefile = None
try:
    from cryptography import x509 as _x509  # type: ignore
    from cryptography.hazmat.backends import default_backend as _default_backend  # type: ignore
except Exception:  # pragma: no cover
    _x509 = None  # type: ignore
    _default_backend = None  # type: ignore

from .aim import analyze_aim
from .cip import CIP_SERVICE_NAMES
from .nfs import analyze_nfs
from .openvpn import iter_openvpn_tcp_control_payloads, openvpn_tcp_control_opcodes
from .ot_file_transfers import OtFileTransfer, extract_ot_file_transfers
from .capture_parts import capture_parts
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, complete_packet_view, iter_packets
from .utils import open_capture_file
from .utils import (
    collapse_detection_details,
    fan_out,
    detect_file_type_bytes,
    env_int,
    extract_packet_endpoints,
    memoize_analysis,
    packet_length,
    planning,
    restrict_dir_permissions,
    safe_float,
    safe_write_bytes,
)

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
except Exception:
    IP = TCP = UDP = IPv6 = None

# --- Dataclasses ---


@dataclass
class FileArtifact:
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    filename: str
    size_bytes: Optional[int]
    packet_index: int
    note: Optional[str]
    file_type: str = "UNKNOWN"
    payload: Optional[bytes] = None
    hostname: Optional[str] = None
    content_type: Optional[str] = None
    sha256: Optional[str] = None
    md5: Optional[str] = None

    def __post_init__(self) -> None:
        self.filename = _normalize_filename(self.filename)
        if self.payload and (self.sha256 is None or self.md5 is None):
            try:
                self.sha256 = hashlib.sha256(self.payload).hexdigest()
                self.md5 = hashlib.md5(self.payload, usedforsecurity=False).hexdigest()
            except Exception:
                self.sha256 = self.sha256 or None
                self.md5 = self.md5 or None


@dataclass
class FileTransfer:
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    packets: int
    bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    note: Optional[str]


@dataclass
class FileTransferSummary:
    path: Path
    total_candidates: int
    candidates: List[FileTransfer]
    artifacts: List[FileArtifact]
    extracted: List[Path]
    views: List[Any]
    detections: List[Dict[str, str]]
    errors: List[str]
    hashes: List[Dict[str, str]] = field(default_factory=list)
    deterministic_checks: Dict[str, List[str]] = field(default_factory=dict)
    reconstruction_issues: List[Dict[str, Any]] = field(default_factory=list)
    masquerade_signals: List[Dict[str, Any]] = field(default_factory=list)
    archive_abuse_signals: List[Dict[str, Any]] = field(default_factory=list)
    exfil_signals: List[Dict[str, Any]] = field(default_factory=list)
    lateral_copy_clusters: List[Dict[str, Any]] = field(default_factory=list)
    auth_file_correlations: List[Dict[str, Any]] = field(default_factory=list)
    lineage_chains: List[Dict[str, Any]] = field(default_factory=list)
    incident_clusters: List[Dict[str, Any]] = field(default_factory=list)
    campaign_indicators: List[Dict[str, Any]] = field(default_factory=list)
    benign_context: List[str] = field(default_factory=list)


def merge_files_summaries(summaries: List[FileTransferSummary]) -> FileTransferSummary:
    if not summaries:
        return FileTransferSummary(Path("ALL_PCAPS"), 0, [], [], [], [], [], [])
    total_candidates = sum(item.total_candidates for item in summaries)
    candidates: List[FileTransfer] = []
    artifacts: List[FileArtifact] = []
    detections: List[Dict[str, str]] = []
    errors: List[str] = []
    hashes: List[Dict[str, str]] = []
    deterministic_checks: Dict[str, List[str]] = defaultdict(list)
    reconstruction_issues: List[Dict[str, Any]] = []
    masquerade_signals: List[Dict[str, Any]] = []
    archive_abuse_signals: List[Dict[str, Any]] = []
    exfil_signals: List[Dict[str, Any]] = []
    lateral_copy_clusters: List[Dict[str, Any]] = []
    auth_file_correlations: List[Dict[str, Any]] = []
    lineage_chains: List[Dict[str, Any]] = []
    incident_clusters: List[Dict[str, Any]] = []
    campaign_indicators: List[Dict[str, Any]] = []
    benign_context: List[str] = []
    for summary in summaries:
        candidates.extend(summary.candidates)
        artifacts.extend(summary.artifacts)
        detections.extend(summary.detections)
        errors.extend(summary.errors)
        hashes.extend(list(getattr(summary, "hashes", []) or []))
        checks = getattr(summary, "deterministic_checks", {}) or {}
        for key, values in checks.items():
            for value in values or []:
                deterministic_checks[str(key)].append(str(value))
        reconstruction_issues.extend(
            list(getattr(summary, "reconstruction_issues", []) or [])
        )
        masquerade_signals.extend(
            list(getattr(summary, "masquerade_signals", []) or [])
        )
        archive_abuse_signals.extend(
            list(getattr(summary, "archive_abuse_signals", []) or [])
        )
        exfil_signals.extend(list(getattr(summary, "exfil_signals", []) or []))
        lateral_copy_clusters.extend(
            list(getattr(summary, "lateral_copy_clusters", []) or [])
        )
        auth_file_correlations.extend(
            list(getattr(summary, "auth_file_correlations", []) or [])
        )
        lineage_chains.extend(list(getattr(summary, "lineage_chains", []) or []))
        incident_clusters.extend(list(getattr(summary, "incident_clusters", []) or []))
        campaign_indicators.extend(
            list(getattr(summary, "campaign_indicators", []) or [])
        )
        benign_context.extend(list(getattr(summary, "benign_context", []) or []))
    merged_detections = _merge_file_detection_rollups(detections)

    return FileTransferSummary(
        path=Path("ALL_PCAPS"),
        total_candidates=total_candidates,
        candidates=candidates,
        artifacts=artifacts,
        extracted=[],
        views=[],
        detections=merged_detections,
        errors=list(dict.fromkeys(e for e in errors if e)),
        hashes=hashes,
        deterministic_checks={
            k: list(dict.fromkeys(v)) for k, v in deterministic_checks.items()
        },
        reconstruction_issues=reconstruction_issues,
        masquerade_signals=masquerade_signals,
        archive_abuse_signals=archive_abuse_signals,
        exfil_signals=exfil_signals,
        lateral_copy_clusters=lateral_copy_clusters,
        auth_file_correlations=auth_file_correlations,
        lineage_chains=lineage_chains,
        incident_clusters=incident_clusters,
        campaign_indicators=campaign_indicators,
        benign_context=list(dict.fromkeys(benign_context)),
    )


# --- Helper Functions ---


def _parse_ranked_pairs(values: Any) -> Counter[str]:
    counter: Counter[str] = Counter()
    if not isinstance(values, list):
        return counter
    for item in values:
        if not isinstance(item, (list, tuple)) or len(item) < 2:
            continue
        key = str(item[0]).strip()
        if not key:
            continue
        try:
            count = int(item[1])
        except Exception:
            count = 0
        if count <= 0:
            continue
        counter[key] += count
    return counter


def _merge_ranked_pairs(
    primary: Any, secondary: Any, limit: int = 10
) -> list[tuple[str, int]]:
    merged = _parse_ranked_pairs(primary)
    merged.update(_parse_ranked_pairs(secondary))
    return [(str(k), int(v)) for k, v in merged.most_common(limit)]


def _merge_detection_evidence(primary: Any, secondary: Any, limit: int = 10) -> list[str]:
    merged: list[str] = []
    for value in (primary, secondary):
        if isinstance(value, list):
            for item in value:
                text = str(item).strip()
                if text:
                    merged.append(text)
        elif isinstance(value, str):
            text = value.strip()
            if text:
                merged.append(text)
    return list(dict.fromkeys(merged))[:limit]


def _combine_detection_details(details: list[str]) -> str:
    return collapse_detection_details(details)


def _merge_file_detection_items(
    primary: Dict[str, Any], secondary: Dict[str, Any]
) -> Dict[str, Any]:
    merged: Dict[str, Any] = dict(primary)

    merged_count = int(primary.get("_merged_count", 1) or 1) + int(
        secondary.get("_merged_count", 1) or 1
    )
    merged["_merged_count"] = merged_count

    detail_values = list(primary.get("_detail_values", []) or [])
    detail_values.extend(list(secondary.get("_detail_values", []) or []))
    if not detail_values:
        for value in (
            str(primary.get("details", "")).strip(),
            str(secondary.get("details", "")).strip(),
        ):
            if value:
                detail_values.append(value)
    merged["_detail_values"] = detail_values
    merged["details"] = _combine_detection_details(detail_values)

    for key in ("top_sources", "top_destinations", "top_clients", "top_servers", "tools"):
        merged_pairs = _merge_ranked_pairs(primary.get(key), secondary.get(key), limit=10)
        if merged_pairs:
            merged[key] = merged_pairs
        else:
            merged.pop(key, None)

    merged_evidence = _merge_detection_evidence(
        primary.get("evidence"), secondary.get("evidence"), limit=10
    )
    if merged_evidence:
        merged["evidence"] = merged_evidence
    else:
        merged.pop("evidence", None)

    return merged


def _merge_file_detection_rollups(
    detections: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    if not detections:
        return []

    order: list[tuple[str, str, str]] = []
    merged_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for raw in detections:
        if not isinstance(raw, dict):
            continue
        summary = str(raw.get("summary", "")).strip()
        if not summary:
            continue
        source = str(raw.get("source", "Files")).strip() or "Files"
        severity = str(raw.get("severity", "info")).strip().lower() or "info"
        key = (source, severity, summary)

        normalized: dict[str, Any] = dict(raw)
        normalized["source"] = source
        normalized["severity"] = severity
        normalized["summary"] = summary
        detail_text = str(raw.get("details", "")).strip()
        normalized["_detail_values"] = [detail_text] if detail_text else []
        normalized["_merged_count"] = 1

        existing = merged_by_key.get(key)
        if existing is None:
            merged_by_key[key] = normalized
            order.append(key)
        else:
            merged_by_key[key] = _merge_file_detection_items(existing, normalized)

    severity_order = {"critical": 0, "high": 1, "warning": 2, "info": 3}
    ordered_items = [merged_by_key[key] for key in order if key in merged_by_key]
    ordered_items.sort(
        key=lambda item: (
            severity_order.get(str(item.get("severity", "info")), 99),
            str(item.get("source", "")),
            str(item.get("summary", "")),
        )
    )

    cleaned: list[dict[str, Any]] = []
    for item in ordered_items:
        occurrence_count = int(item.get("_merged_count", 1) or 1)
        item.pop("_detail_values", None)
        item.pop("_merged_count", None)
        if occurrence_count > 1:
            item["occurrences"] = occurrence_count
        cleaned.append(item)
    return cleaned

FILE_TRANSFER_PROTOCOLS = {
    "HTTP",
    "HTTPS/SSL",
    "HTTP2",
    "FTP",
    "FTPS",
    "AIM",
    "TFTP",
    "SMB",
    "IMAP",
    "IMAPS",
    "POP3",
    "POP3S",
    "SMTP",
    "SMTPS",
    "SSH/SFTP",
    "NFS",
    "ENIP",
}

AIM_FILENAME_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_.()\[\] -]{0,220}\.(?:docx|xlsx|pptx|txt|rtf|doc|xls|ppt|pdf|zip|rar|7z|jpg|jpeg|png|gif|bmp|avi|mp4|mp3|wav|exe|dll|ps1|js|py|bat)",
    re.IGNORECASE,
)
AIM_FILE_SIGS = (
    b"PK\x03\x04",
    b"MZ",
    b"\x89PNG\r\n\x1a\n",
    b"GIF87a",
    b"GIF89a",
    b"%PDF-",
    b"Rar!\x1a\x07\x00",
    b"7z\xbc\xaf\x27\x1c",
    b"\x1f\x8b\x08",
)

FILE_TYPE_EXTENSIONS: dict[str, set[str]] = {
    "EXE/DLL": {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"},
    "PDF": {".pdf"},
    "RTF": {".rtf"},
    "ZIP/Office": {
        ".zip",
        ".docx",
        ".xlsx",
        ".pptx",
        ".jar",
        ".apk",
        ".odt",
        ".ods",
        ".odp",
        ".docm",
        ".xlsm",
        ".pptm",
    },
    "ELF": {".elf", ".so", ".bin", ".out"},
    "PNG": {".png"},
    "JPG": {".jpg", ".jpeg"},
    "GIF": {".gif"},
    "GZIP": {".gz", ".tgz", ".gzip"},
    "HTML": {".html", ".htm", ".xhtml", ".shtml"},
    "X509": {".cer", ".crt", ".pem", ".der", ".p7b", ".pfx", ".p12"},
    "DICOM": {".dcm"},
}

WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
}

MAX_FILENAME_LENGTH = 200

LOLBAS_BINARIES = {
    "bitsadmin.exe",
    "certutil.exe",
    "cmd.exe",
    "cscript.exe",
    "msbuild.exe",
    "mshta.exe",
    "msiexec.exe",
    "net.exe",
    "net1.exe",
    "powershell.exe",
    "pwsh.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "schtasks.exe",
    "svchost.exe",
    "wmic.exe",
    "wscript.exe",
}
try:
    MAX_DECOMPRESSED_BYTES = int(
        os.environ.get("PCAPPER_MAX_DECOMPRESSED_BYTES", str(10 * 1024 * 1024))
    )
except Exception:
    MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024
if MAX_DECOMPRESSED_BYTES < 0:
    MAX_DECOMPRESSED_BYTES = 0
FILES_TOTAL_STREAM_BYTES = env_int(
    "PCAPPER_FILES_TOTAL_STREAM_BYTES", 512 * 1024 * 1024, minimum=1
)

ENIP_TCP_PORT = 44818
ENIP_UDP_PORT = 2222
ENIP_HEADER_LEN = 24

ENIP_COMMANDS = {
    0x0001: "NOP",
    0x0004: "ListServices",
    0x0063: "ListIdentity",
    0x0064: "ListInterfaces",
    0x0065: "RegisterSession",
    0x0066: "UnregisterSession",
    0x0067: "SendRRData",
    0x0068: "SendUnitData",
    0x0069: "IndicateStatus",
    0x006A: "Cancel",
    0x006B: "FindNextObjectInstance",
    0x006C: "ReadObjectInstanceAttributes",
    0x006D: "WriteObjectInstanceAttributes",
    0x006F: "SendRRData",
    0x0070: "SendUnitData",
}

CIP_FILE_OBJECT_CLASS_ID = 0x37
CIP_FILE_OBJECT_SERVICE_NAMES = {
    0x4B: "FileObjectInitiateUpload",
    0x4C: "FileObjectInitiateDownload",
    0x4D: "FileObjectUploadTransfer",
    0x4E: "FileObjectDownloadTransfer",
    0x4F: "FileObjectClearFile",
    0x50: "FileObjectGetInstanceAttributeList",
}
CIP_FILE_OBJECT_SERVICE_LABELS = set(CIP_FILE_OBJECT_SERVICE_NAMES.values())

S7_PROGRAM_FUNCTIONS = {
    0x1A: "RequestDownload",
    0x1B: "DownloadBlock",
    0x1C: "DownloadEnded",
    0x1D: "StartUpload",
    0x1E: "UploadBlock",
    0x1F: "EndUpload",
}

S7_DOWNLOAD_FUNCTIONS = {"RequestDownload", "DownloadBlock", "DownloadEnded"}
S7_UPLOAD_FUNCTIONS = {"StartUpload", "UploadBlock", "EndUpload"}

OT_FIRMWARE_EXTENSIONS = {
    ".fw",
    ".hex",
    ".s19",
    ".mot",
    ".rom",
    ".img",
    ".pkg",
    ".upd",
    ".upg",
    ".bin",
}

OT_PLC_PROGRAM_EXTENSIONS = {
    ".acd",
    ".l5k",
    ".l5x",
    ".s7p",
    ".ap14",
    ".ap15",
    ".ap16",
    ".ap17",
    ".zap",
    ".awl",
    ".scl",
    ".stu",
    ".xef",
    ".zef",
    ".xsy",
    ".gxw",
    ".gx3",
    ".gxr",
    ".cxp",
    ".smc2",
    ".mer",
    ".prg",
    ".prj",
}

OT_FIRMWARE_TOKENS = (
    "firmware",
    "fw_",
    "fw-",
    "bootloader",
    "firmwareupdate",
    "fwupdate",
    "flash",
)

OT_FIRMWARE_UPDATE_CONTEXT_TOKENS = (
    "plc",
    "controller",
    "rtu",
    "hmi",
    "iot",
    "enip",
    "cip",
    "s7",
    "profinet",
    "modbus",
    "dnp3",
    "melsec",
    "modicon",
    "codesys",
    "ot",
)

WEB_ASSET_EXTENSIONS = {
    ".js",
    ".mjs",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".map",
    ".json",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
}

WEB_ASSET_CONTENT_TOKENS = (
    "image/",
    "javascript",
    "text/css",
    "font/",
    "text/html",
    "application/json",
)

OT_PROGRAM_TOKENS = (
    "programdownload",
    "requestdownload",
    "downloadblock",
    "fileobjectinitiatedownload",
    "fileobjectdownloadtransfer",
    "program_command",
    "program download",
    "plc program",
    "logic download",
    "project download",
    "step7",
    "tia portal",
    "studio5000",
    "rslogix",
    "unity pro",
    "ecostruxure",
    "melsec",
    "gx works",
    "cx-programmer",
    "codesys",
    "pc worx",
)

OT_UPLOAD_TOKENS = (
    "upload",
    "programupload",
    "startupload",
    "uploadblock",
    "fileobjectinitiateupload",
    "fileobjectuploadtransfer",
    "stor",
)

OT_DOWNLOAD_TOKENS = (
    "download",
    "programdownload",
    "requestdownload",
    "downloadblock",
    "fileobjectinitiatedownload",
    "fileobjectdownloadtransfer",
    "retr",
)

CIP_FILE_OBJECT_UPLOAD_TOKENS = (
    "fileobjectinitiateupload",
    "fileobjectuploadtransfer",
)

CIP_FILE_OBJECT_DOWNLOAD_TOKENS = (
    "fileobjectinitiatedownload",
    "fileobjectdownloadtransfer",
)

OT_VENDOR_PROGRAM_SIGNATURES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "Siemens": {
        "extensions": (".s7p", ".ap14", ".ap15", ".ap16", ".ap17", ".zap", ".awl", ".scl"),
        "tokens": ("simatic", "step7", "tia portal"),
    },
    "Rockwell/Allen-Bradley": {
        "extensions": (".acd", ".l5k", ".l5x", ".mer"),
        "tokens": ("studio5000", "rslogix", "logix5000"),
    },
    "Schneider/Modicon": {
        "extensions": (".stu", ".xef", ".zef", ".xsy"),
        "tokens": ("unity pro", "ecostruxure", "modicon"),
    },
    "Mitsubishi MELSEC": {
        "extensions": (".gxw", ".gx3", ".gxr"),
        "tokens": ("melsec", "gx works", "gx developer"),
    },
    "Omron": {
        "extensions": (".cxp", ".smc2"),
        "tokens": ("cx-programmer", "omron"),
    },
    "CODESYS": {
        "extensions": tuple(),
        "tokens": ("codesys",),
    },
}


def _scan_s7_program_transfers(
    stream: bytes, max_events: int = 24
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    offset = 0

    while offset + 7 <= len(stream) and len(events) < max_events:
        idx = stream.find(b"\x03\x00", offset)
        if idx == -1 or idx + 4 > len(stream):
            break
        total_len = int.from_bytes(stream[idx + 2 : idx + 4], "big")
        if total_len < 7:
            offset = idx + 2
            continue
        end = idx + total_len
        if end > len(stream):
            offset = idx + 2
            continue

        frame = stream[idx:end]
        cotp_len = int(frame[4])
        cotp_end = 5 + cotp_len
        if cotp_len < 1 or cotp_end >= len(frame):
            offset = end
            continue
        # COTP DT TPDU carries S7 payload in normal sessions.
        if frame[5] != 0xF0:
            offset = end
            continue

        payload = frame[cotp_end:]
        if len(payload) < 11 or payload[0] != 0x32:
            offset = end
            continue

        rosctr = int(payload[1])
        if rosctr not in {0x01, 0x07}:
            offset = end
            continue

        header_len = 10
        param_len = int.from_bytes(payload[6:8], "big")
        if header_len + 1 > len(payload):
            offset = end
            continue
        param_end = min(len(payload), header_len + max(param_len, 0))
        param = payload[header_len:param_end]
        if not param:
            offset = end
            continue

        func_code = int(param[0])
        func_name = S7_PROGRAM_FUNCTIONS.get(func_code)
        if func_name:
            if func_name in S7_DOWNLOAD_FUNCTIONS:
                direction = "download"
            elif func_name in S7_UPLOAD_FUNCTIONS:
                direction = "upload"
            else:
                direction = "transfer"
            events.append(
                {
                    "function": func_name,
                    "direction": direction,
                    "size_bytes": len(frame),
                    "payload": frame,
                }
            )

        offset = end

    return events


def _artifact_text_blob(artifact: FileArtifact) -> str:
    return " ".join(
        [
            str(getattr(artifact, "protocol", "") or ""),
            str(getattr(artifact, "filename", "") or ""),
            str(getattr(artifact, "note", "") or ""),
            str(getattr(artifact, "content_type", "") or ""),
        ]
    ).lower()


def _is_likely_web_asset_artifact(artifact: FileArtifact) -> bool:
    ext = Path(str(getattr(artifact, "filename", "") or "")).suffix.lower()
    if ext in WEB_ASSET_EXTENSIONS:
        return True
    content_type = str(getattr(artifact, "content_type", "") or "").lower()
    if not content_type:
        return False
    return any(token in content_type for token in WEB_ASSET_CONTENT_TOKENS)


def _is_ot_firmware_artifact(artifact: FileArtifact) -> bool:
    blob = _artifact_text_blob(artifact)
    protocol = str(getattr(artifact, "protocol", "") or "").upper()
    ext = Path(str(getattr(artifact, "filename", "") or "")).suffix.lower()
    has_firmware_token = any(token in blob for token in OT_FIRMWARE_TOKENS)
    if not has_firmware_token and "update" in blob:
        has_firmware_token = any(
            token in blob for token in OT_FIRMWARE_UPDATE_CONTEXT_TOKENS
        )

    if protocol in {"HTTP", "HTTP2", "HTTPS/SSL"} and _is_likely_web_asset_artifact(
        artifact
    ):
        return False

    if ext in OT_FIRMWARE_EXTENSIONS:
        # .bin is noisy; require explicit firmware naming context.
        if ext == ".bin" and not has_firmware_token:
            return False
        return True

    if has_firmware_token and protocol in {
        "ENIP",
        "S7",
        "TFTP",
        "FTP",
        "HTTP",
        "SMB",
        "NFS",
    }:
        return True

    return False


def _is_plc_program_download_artifact(artifact: FileArtifact) -> bool:
    blob = _artifact_text_blob(artifact)
    ext = Path(str(getattr(artifact, "filename", "") or "")).suffix.lower()
    if any(token in blob for token in OT_PROGRAM_TOKENS):
        return True
    if ext in OT_PLC_PROGRAM_EXTENSIONS and any(
        token in blob for token in OT_DOWNLOAD_TOKENS
    ):
        return True
    return False


def _is_cip_file_object_artifact(artifact: FileArtifact) -> bool:
    if str(getattr(artifact, "protocol", "") or "").upper() != "ENIP":
        return False
    blob = _artifact_text_blob(artifact)
    return "fileobject" in blob


def _classify_cip_file_object_direction(artifact: FileArtifact) -> str:
    blob = _artifact_text_blob(artifact)
    if any(token in blob for token in CIP_FILE_OBJECT_UPLOAD_TOKENS):
        return "upload"
    if any(token in blob for token in CIP_FILE_OBJECT_DOWNLOAD_TOKENS):
        return "download"
    if "fileobjectclearfile" in blob:
        return "control"
    return _classify_ot_transfer_direction(artifact)


def _detect_vendor_plc_signature(artifact: FileArtifact) -> Optional[str]:
    blob = _artifact_text_blob(artifact)
    ext = Path(str(getattr(artifact, "filename", "") or "")).suffix.lower()
    for vendor, signatures in OT_VENDOR_PROGRAM_SIGNATURES.items():
        extensions = set(signatures.get("extensions", ()))
        tokens = signatures.get("tokens", ())
        if ext and ext in extensions:
            return vendor
        if any(token in blob for token in tokens):
            return vendor
    return None


def _classify_ot_transfer_direction(artifact: FileArtifact) -> str:
    blob = _artifact_text_blob(artifact)
    if any(token in blob for token in OT_UPLOAD_TOKENS):
        return "upload"
    if any(token in blob for token in OT_DOWNLOAD_TOKENS):
        return "download"
    return "unknown"


def _append_ot_transfer_detections(
    artifacts: List[FileArtifact], detections: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    detections_out = list(detections)

    firmware_download_hits: List[FileArtifact] = []
    firmware_upload_hits: List[FileArtifact] = []
    plc_program_download_hits: List[FileArtifact] = []
    cip_file_download_hits: List[FileArtifact] = []
    cip_file_upload_hits: List[FileArtifact] = []
    cip_file_control_hits: List[FileArtifact] = []
    vendor_signature_hits: Dict[str, List[FileArtifact]] = defaultdict(list)

    for artifact in artifacts:
        if _is_ot_firmware_artifact(artifact):
            direction = _classify_ot_transfer_direction(artifact)
            if direction == "upload":
                firmware_upload_hits.append(artifact)
            else:
                firmware_download_hits.append(artifact)

        if _is_plc_program_download_artifact(artifact):
            plc_program_download_hits.append(artifact)

        if _is_cip_file_object_artifact(artifact):
            cip_direction = _classify_cip_file_object_direction(artifact)
            if cip_direction == "upload":
                cip_file_upload_hits.append(artifact)
            elif cip_direction == "download":
                cip_file_download_hits.append(artifact)
            else:
                cip_file_control_hits.append(artifact)

        vendor = _detect_vendor_plc_signature(artifact)
        if vendor:
            vendor_signature_hits[vendor].append(artifact)

    if firmware_download_hits or firmware_upload_hits:
        firmware_hits = firmware_download_hits + firmware_upload_hits
        src_counts = Counter(item.src_ip for item in firmware_hits if item.src_ip)
        dst_counts = Counter(item.dst_ip for item in firmware_hits if item.dst_ip)
        evidence = [
            f"{item.protocol} {item.filename} {item.src_ip}->{item.dst_ip}"
            for item in firmware_hits[:8]
        ]
        detections_out.append(
            {
                "severity": "warning",
                "summary": "OT firmware transfer activity observed",
                "details": (
                    f"Firmware downloads={len(firmware_download_hits)} "
                    f"uploads={len(firmware_upload_hits)}."
                ),
                "source": "Files",
                "top_sources": src_counts.most_common(5),
                "top_destinations": dst_counts.most_common(5),
                "evidence": evidence,
            }
        )

    if plc_program_download_hits:
        src_counts = Counter(item.src_ip for item in plc_program_download_hits if item.src_ip)
        dst_counts = Counter(item.dst_ip for item in plc_program_download_hits if item.dst_ip)
        evidence = [
            f"{item.protocol} {item.filename} {item.src_ip}->{item.dst_ip}"
            for item in plc_program_download_hits[:8]
        ]
        detections_out.append(
            {
                "severity": "high",
                "summary": "PLC program download activity observed",
                "details": (
                    f"Detected {len(plc_program_download_hits)} PLC program download artifact(s)."
                ),
                "source": "Files",
                "top_sources": src_counts.most_common(5),
                "top_destinations": dst_counts.most_common(5),
                "evidence": evidence,
            }
        )

    if cip_file_download_hits or cip_file_upload_hits or cip_file_control_hits:
        cip_hits = cip_file_download_hits + cip_file_upload_hits + cip_file_control_hits
        src_counts = Counter(item.src_ip for item in cip_hits if item.src_ip)
        dst_counts = Counter(item.dst_ip for item in cip_hits if item.dst_ip)
        evidence = [
            f"{item.protocol} {item.filename} {item.src_ip}->{item.dst_ip}"
            for item in cip_hits[:8]
        ]
        detections_out.append(
            {
                "severity": "warning",
                "summary": "CIP File Object transfer activity observed",
                "details": (
                    f"Downloads={len(cip_file_download_hits)} "
                    f"uploads={len(cip_file_upload_hits)} "
                    f"control_ops={len(cip_file_control_hits)}."
                ),
                "source": "Files",
                "top_sources": src_counts.most_common(5),
                "top_destinations": dst_counts.most_common(5),
                "evidence": evidence,
            }
        )

    if vendor_signature_hits:
        vendor_hits_sorted = sorted(
            vendor_signature_hits.items(), key=lambda item: len(item[1]), reverse=True
        )
        all_hits: List[FileArtifact] = []
        signature_breakdown: List[str] = []
        for vendor, hits in vendor_hits_sorted:
            signature_breakdown.append(f"{vendor}={len(hits)}")
            all_hits.extend(hits)
        src_counts = Counter(item.src_ip for item in all_hits if item.src_ip)
        dst_counts = Counter(item.dst_ip for item in all_hits if item.dst_ip)
        evidence = [
            f"{item.protocol} {item.filename} {item.src_ip}->{item.dst_ip}"
            for item in all_hits[:8]
        ]
        detections_out.append(
            {
                "severity": "warning",
                "summary": "Vendor PLC program transfer signatures observed",
                "details": "Signatures: " + ", ".join(signature_breakdown),
                "source": "Files",
                "top_sources": src_counts.most_common(5),
                "top_destinations": dst_counts.most_common(5),
                "evidence": evidence,
            }
        )

    return detections_out


def _ot_transfer_artifact(transfer: OtFileTransfer) -> FileArtifact:
    """An OT protocol's file transfer as a file artifact. A transfer whose
    content could not be rebuilt has no payload (so no hashes) and its note
    says why."""
    payload = transfer.payload
    return FileArtifact(
        protocol=transfer.protocol,
        src_ip=transfer.src_ip,
        dst_ip=transfer.dst_ip,
        src_port=transfer.src_port,
        dst_port=transfer.dst_port,
        filename=transfer.name,
        size_bytes=transfer.size,
        packet_index=transfer.first_packet,
        note=transfer.detail,
        file_type=detect_file_type_bytes(payload) if payload else "UNKNOWN",
        payload=payload,
    )


def _flow_protocol(sport: Optional[int], dport: Optional[int]) -> str:
    ports = set(filter(None, [sport, dport]))
    if 989 in ports or 990 in ports:
        return "FTPS"
    if 993 in ports:
        return "IMAPS"
    if 995 in ports:
        return "POP3S"
    if 465 in ports:
        return "SMTPS"
    if 80 in ports or 8080 in ports or 8000 in ports:
        return "HTTP"
    if 443 in ports or 8443 in ports:
        return "HTTPS/SSL"
    if 21 in ports:
        return "FTP"
    if 22 in ports:
        return "SSH/SFTP"
    if 23 in ports:
        return "TELNET"
    if 25 in ports:
        return "SMTP"
    if 53 in ports:
        return "DNS"
    if 69 in ports:
        return "TFTP"
    if 445 in ports or 139 in ports:
        return "SMB"
    if 110 in ports:
        return "POP3"
    if 143 in ports:
        return "IMAP"
    if 2049 in ports:
        return "NFS"
    if 3389 in ports:
        return "RDP"
    if 3306 in ports:
        return "MYSQL"
    if ENIP_TCP_PORT in ports or ENIP_UDP_PORT in ports:
        return "ENIP"
    return "UNKNOWN"


_EXECUTABLE_FILE_TYPES = {"EXE/DLL", "ELF"}
_EXECUTABLE_EXTS = {
    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com",
    ".elf", ".so", ".bin", ".o", ".out", ".axf",
}


def _extension_mismatch(
    filename: str, file_type: str
) -> Optional[tuple[str, set[str]]]:
    if not filename or not file_type:
        return None
    ftype = file_type.upper()
    # Only *executable* content wearing a non-executable extension is a real
    # masquerade (e.g. an EXE delivered as image.gif). Benign image<->image
    # mismatches (a .gif that is really a PNG) and Office documents (ZIP by
    # magic) differing from their extension are not security findings and were
    # flagged HIGH on normal web traffic.
    if ftype not in _EXECUTABLE_FILE_TYPES:
        return None
    ext = Path(filename).suffix.lower()
    if not ext:
        return None
    if ext in _EXECUTABLE_EXTS:
        return None  # correctly-named executable
    expected = FILE_TYPE_EXTENSIONS.get(ftype) or _EXECUTABLE_EXTS
    return ext, expected


def _normalize_basename(name: str) -> str:
    base = Path(name).name
    base = base.split("?", 1)[0].split("#", 1)[0]
    return base.strip().lower()


def _is_lolbas_filename(name: str) -> bool:
    base = _normalize_basename(name)
    if not base:
        return False
    if base in LOLBAS_BINARIES:
        return True
    if f"{base}.exe" in LOLBAS_BINARIES:
        return True
    return False


# What no name keeps, in a report or on disk: control characters (terminal
# escapes, line breaks), the bidirectional overrides that make "exe.gpj" read
# "jpg.exe", and what Windows reserves. ":" is the one that matters there:
# "a.exe:b" writes the payload to a stream hidden behind an empty a.exe.
_UNSAFE_NAME_RE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff<>:\"|?*]"
)
_MAX_SUFFIX_LENGTH = 20


def _normalize_filename(name: str) -> str:
    try:
        # Strip path traversal: both separators on every system, so the same
        # capture lists the same names wherever it is read.
        clean = name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        clean = _UNSAFE_NAME_RE.sub("_", clean)
        clean = clean.strip(" .")
        if not clean:
            return "unknown_file"
        # Avoid Windows reserved device names
        stem = Path(clean).stem
        if stem.upper() in WINDOWS_RESERVED_NAMES:
            clean = f"{stem}_"
            if suffix := _UNSAFE_NAME_RE.sub("_", Path(name).suffix):
                clean = f"{clean}{suffix}"
        # Enforce a reasonable length cap for cross-platform compatibility
        if len(clean) > MAX_FILENAME_LENGTH:
            suffix = Path(clean).suffix[:_MAX_SUFFIX_LENGTH]
            base = Path(clean).stem
            max_stem = max(1, MAX_FILENAME_LENGTH - len(suffix))
            clean = f"{base[:max_stem]}{suffix}"
        return clean
    except Exception:
        return "unknown_file"


# Windows treats these as device names in ANY directory, so writing to
# "out/CON" opens the console rather than creating a file.
_WINDOWS_DEVICE_NAMES = frozenset(
    ["con", "prn", "aux", "nul"]
    + ["conin$", "conout$"]
    + [f"{port}{i}" for port in ("com", "lpt") for i in "0123456789\u00b9\u00b2\u00b3"]
)
# File systems limit a name to 255 bytes; this leaves room for "_<n>".
_MAX_NAME_BYTES = 240


def _local_filename(filename: str) -> Optional[str]:
    """Reduce a filename taken off the wire to a bare, local name.

    The name is attacker-controlled, so it is never used as a path: only its
    final component survives, and it is evaluated under *both* POSIX and
    Windows separator rules so a Windows-style name is neutralised on Linux and
    a POSIX-style one on Windows.

    Doing this before any filesystem access matters more than it looks.
    ``_unique_output_path`` calls ``Path.exists()``; on Windows a UNC name such
    as ``\\\\attacker\\share\\x`` turns that into a live SMB connection to a
    host named in the capture — a multi-second stall per artifact, and an
    outbound authentication attempt from the analyst's workstation to a server
    the adversary chose. Reducing the name to its last component first means
    nothing off the wire ever reaches the filesystem as a path.

    Returns ``None`` when nothing usable is left.
    """
    if not filename:
        return None
    name = filename.replace("\\", "/").split("/")[-1]
    # A drive-relative name ("C:evil.bin") keeps the drive in its final
    # component, so it survives the split above.
    if len(name) >= 2 and name[1] == ":":
        name = name[2:]
    name = name.replace("\x00", "").strip()
    if name in {"", ".", ".."}:
        return None
    # Windows silently drops trailing dots and spaces, so "evil.exe. " and
    # "evil.exe" are the same file there but not here.
    name = name.rstrip(". ")
    if not name:
        return None
    name = _UNSAFE_NAME_RE.sub("_", name)
    if name.split(".")[0].rstrip().lower() in _WINDOWS_DEVICE_NAMES:
        name = f"_{name}"
    if len(name.encode("utf-8", errors="replace")) > _MAX_NAME_BYTES:
        suffix = Path(name).suffix[:_MAX_SUFFIX_LENGTH]
        room = _MAX_NAME_BYTES - len(suffix.encode("utf-8", errors="replace"))
        name = name.encode("utf-8", errors="replace")[:room].decode("utf-8", errors="ignore").rstrip(". ") + suffix
    return name


def _safe_output_path(base_dir: Path, filename: str) -> Optional[Path]:
    local = _local_filename(filename)
    if local is None:
        return None
    candidate = _unique_output_path(base_dir, local)
    try:
        base_resolved = base_dir.resolve()
        candidate_resolved = candidate.resolve()
        candidate_resolved.relative_to(base_resolved)
    except Exception:
        return None
    return candidate


# The last number given out per (directory, name), so the ten-thousandth
# "index.html" does not look for the first 9,999 again.
_LAST_NAME_NUMBER: Dict[Tuple[str, str], int] = {}


def _unique_output_path(base_dir: Path, filename: str) -> Path:
    """A path in ``base_dir`` that no file has yet: an artifact never
    replaces another one."""
    candidate = base_dir / filename
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    key = (str(base_dir), filename)
    idx = _LAST_NAME_NUMBER.get(key, 0)
    while True:
        idx += 1
        alt = base_dir / f"{stem}_{idx}{suffix}"
        if not alt.exists():
            _LAST_NAME_NUMBER[key] = idx
            return alt


def _safe_decompress(
    data: bytes, encoding: str, max_output: int = MAX_DECOMPRESSED_BYTES
) -> bytes:
    if not data:
        return data
    if max_output <= 0:
        return b""
    try:
        if encoding == "gzip":
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            decompressor = zlib.decompressobj()
        else:
            return data
        out = decompressor.decompress(data, max_output + 1)
        # flush() inflates whatever input is left with no limit: a gzip bomb
        # (1 GB of zeros in ~1 MB) used to be fully inflated before the cut.
        if not decompressor.unconsumed_tail and len(out) <= max_output:
            out += decompressor.flush()  # input fully consumed under the cap
        if len(out) > max_output:
            return out[:max_output]
        return out
    except Exception:
        return data


def _extract_tftp(payload: bytes) -> Optional[str]:
    if len(payload) < 4:
        return None
    opcode = int.from_bytes(payload[0:2], "big")
    if opcode not in {1, 2}:
        return None
    rest = payload[2:]
    if b"\x00" not in rest:
        return None
    name_bytes = rest.split(b"\x00", 1)[0]
    try:
        return name_bytes.decode("latin-1", errors="ignore")
    except Exception:
        return None


# RFC 9112 section 7.1: a chunk size is hex digits only. int() also takes a
# sign, and a size of -6 moved the cursor back onto its own line: one response
# of "-6\r\n" kept --files, and every report built on it, running for ever.
_CHUNK_SIZE_RE = re.compile(rb"[0-9A-Fa-f]{1,16}")


def _decode_chunked(body: bytes, start: int = 0) -> tuple[bytes, int]:
    """The chunked body at ``start`` and the offset just past it (the end of
    ``body`` when no last chunk is found)."""
    out = bytearray()
    idx = start
    while idx < len(body):
        line_end = body.find(b"\r\n", idx, idx + 4096)
        if line_end == -1:
            break
        size_line = body[idx:line_end].split(b";", 1)[0].strip()
        if not _CHUNK_SIZE_RE.fullmatch(size_line):
            break
        size_val = int(size_line, 16)
        if size_val == 0:
            # Trailer fields may follow the last chunk; an empty line ends them.
            message_end = body.find(b"\r\n\r\n", line_end)
            return bytes(out), len(body) if message_end == -1 else message_end + 4
        idx = line_end + 2
        if idx + size_val > len(body):
            out.extend(body[idx:])  # Partial
            break
        out.extend(body[idx : idx + size_val])
        idx += size_val + 2
    # No last chunk where one should be (a gap in the capture): resume after
    # the next one there is.
    terminator = body.find(b"0\r\n\r\n", max(start, min(idx, len(body))))
    return bytes(out), len(body) if terminator == -1 else terminator + 5


def _extract_request_filename(
    start_line: str, host: Optional[str] = None
) -> Optional[str]:
    try:
        parts = start_line.split(" ")
        if len(parts) < 2:
            return None
        path_part = parts[1]

        if path_part.startswith("http://") or path_part.startswith("https://"):
            try:
                parsed = urlsplit(path_part)
                path_part = parsed.path or "/"
            except Exception:
                pass

        path_part = path_part.split("?")[0].split("#")[0]
        if path_part == "/":
            return None

        name = path_part.split("/")[-1]

        # Check query params in original
        if "?" in parts[1]:
            query = parts[1].split("?", 1)[1]
            for param in query.split("&"):
                if "=" in param:
                    key, val = param.split("=", 1)
                    if key.lower() in ("file", "filename", "download", "name"):
                        fval = unquote(val)
                        if fval and "." in fval:
                            return fval

        if name and "." in name:
            return name

        # Some malware delivery paths use extensionless high-entropy tokens.
        # Keep this conservative to avoid generic web endpoint noise.
        if (
            name
            and host
            and len(name) >= 24
            and re.fullmatch(r"[A-Za-z0-9_-]{16,}", name) is not None
        ):
            return name

        return None
    except Exception:
        return None


def _scapy_segment_payload(layer: Any) -> bytes:
    """Return the genuine TCP/UDP payload bytes from a Scapy transport layer.

    Scapy attaches Ethernet frame padding (the zero bytes that pad frames up to
    the 60-byte minimum, common on pure ACKs and other short segments) as a
    ``Padding`` layer beneath TCP/UDP. A naive ``bytes(tcp.payload)`` pulls those
    null pad bytes into the reassembled stream, corrupting carving and protocol
    detection (e.g. an HTTP response's ``HTTP/1.`` gets overwritten by nulls and
    is mis-detected as HTTP/2). The dpkt/disk path is immune because it derives
    the payload length from the IP header; this mirrors that by excluding the
    Padding so both paths produce identical streams.
    """
    body = getattr(layer, "payload", None)
    if not body or (Padding is not None and isinstance(body, Padding)):
        return b""
    if Raw is not None:
        raw = body.getlayer(Raw)
        if raw is not None:
            return bytes(raw.load)
    data = bytes(body)
    if Padding is not None:
        tail = body.getlayer(Padding)
        if tail is not None:
            pad = bytes(tail)
            if pad and data.endswith(pad):
                data = data[: -len(pad)]
    return data


def _assemble_stream(
    chunks: List[Tuple[int, bytes, int]], limit: int = 50_000_000
) -> Tuple[bytes, int]:
    if not chunks:
        return b"", 0
    # Sort by seq
    chunks.sort(key=lambda item: item[0])

    assembled = bytearray()
    first_packet = min(item[2] for item in chunks)

    expected_seq = chunks[0][0]  # Start with first available

    for seq, payload, _ in chunks:
        if not payload:
            continue

        if seq > expected_seq:
            # GAP - Pad with zeros to preserve offsets (important for PE extraction etc)
            gap = seq - expected_seq
            # Safety cap on gap size to prevent OOM on weird sequence jumps
            if gap < 1_000_000:
                assembled.extend(b"\x00" * gap)
            expected_seq = seq

        if seq < expected_seq:
            # Overlap
            overlap = expected_seq - seq
            if overlap >= len(payload):
                continue
            payload = payload[overlap:]

        assembled.extend(payload)
        expected_seq = seq + len(payload)

        if len(assembled) > limit:
            break

    return bytes(assembled), first_packet


def _detect_protocol_from_stream(
    stream: bytes, sport: int, dport: int, reverse: Optional[bytes] = None
) -> str:
    return _detect_app_protocol_from_stream(stream, sport, dport, reverse)


def _looks_like_http(stream: bytes) -> bool:
    head = stream[:256]
    return b"HTTP/1." in head or head.startswith(
        (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
    )


def _looks_like_ftp_control(stream: bytes) -> bool:
    head = stream[:512]
    if b"\r\n" not in head:
        return False
    text = head.decode("latin-1", errors="ignore")
    for line in text.splitlines():
        upper = line.upper()
        if upper.startswith(
            (
                "USER ",
                "PASS ",
                "RETR ",
                "STOR ",
                "PORT ",
                "PASV",
                "EPSV",
                "EPRT ",
                "LIST ",
                "NLST ",
            )
        ):
            return True
        if re.match(r"^\d{3} ", upper):
            return True
    return False


def _looks_like_smtp(stream: bytes) -> bool:
    head = stream[:512]
    text = head.decode("latin-1", errors="ignore")
    return any(
        tok in text.upper()
        for tok in ("HELO ", "EHLO ", "MAIL FROM:", "RCPT TO:", "DATA", "SMTP")
    )


def _looks_like_pop3(stream: bytes) -> bool:
    head = stream[:512]
    text = head.decode("latin-1", errors="ignore")
    return text.startswith("+OK") or any(
        tok in text.upper()
        for tok in ("USER ", "PASS ", "RETR ", "STAT", "LIST", "UIDL")
    )


def _looks_like_imap(stream: bytes) -> bool:
    head = stream[:512]
    text = head.decode("latin-1", errors="ignore")
    return "IMAP" in text.upper() or any(
        tok in text.upper()
        for tok in (" LOGIN ", " SELECT ", " FETCH ", " APPEND ", " OK ", " BAD ")
    )


def _looks_like_tls(stream: bytes) -> bool:
    if len(stream) < 5:
        return False
    content_type = stream[0]
    if content_type not in {20, 21, 22, 23}:
        return False
    major = stream[1]
    minor = stream[2]
    if major != 3:
        return False
    if minor not in {0, 1, 2, 3, 4}:
        return False
    record_len = int.from_bytes(stream[3:5], "big")
    return 0 < record_len <= 18432


def _parse_tls_certificate_records(stream: bytes) -> List[bytes]:
    certs: List[bytes] = []
    idx = 0
    while idx + 5 <= len(stream):
        content_type = stream[idx]
        if content_type not in (20, 21, 22, 23):
            idx += 1
            continue
        if stream[idx + 1] != 0x03:
            idx += 1
            continue
        record_len = int.from_bytes(stream[idx + 3 : idx + 5], "big")
        if record_len <= 0:
            idx += 1
            continue
        record_end = idx + 5 + record_len
        if record_end > len(stream):
            break
        record = stream[idx + 5 : record_end]
        if content_type == 22:
            hidx = 0
            while hidx + 4 <= len(record):
                htype = record[hidx]
                hlen = int.from_bytes(record[hidx + 1 : hidx + 4], "big")
                body_start = hidx + 4
                body_end = body_start + hlen
                if body_end > len(record):
                    break
                body = record[body_start:body_end]
                if htype == 11 and len(body) >= 3:
                    list_len = int.from_bytes(body[0:3], "big")
                    pos = 3
                    while pos + 3 <= len(body) and (pos - 3) < list_len:
                        cert_len = int.from_bytes(body[pos : pos + 3], "big")
                        pos += 3
                        if pos + cert_len > len(body):
                            break
                        certs.append(bytes(body[pos : pos + cert_len]))
                        pos += cert_len
                hidx = body_end
        idx = record_end
    return certs


def _extract_openvpn_tls_certificates(stream: bytes) -> List[bytes]:
    if not stream or not openvpn_tcp_control_opcodes(stream):
        return []
    chunks: List[bytes] = []
    seen_packet_ids: set[int] = set()
    for item in iter_openvpn_tcp_control_payloads(stream):
        if not item.data:
            continue
        if item.packet_id is not None:
            if item.packet_id in seen_packet_ids:
                continue
            seen_packet_ids.add(item.packet_id)
        chunks.append(item.data)
    openvpn_payload = b"".join(chunks)
    if not openvpn_payload:
        return []
    return [
        cert
        for cert in _parse_tls_certificate_records(openvpn_payload)
        if _is_der_certificate(cert)
    ]


def _extract_openvpn_tls_certificates_from_chunks(
    chunks: List[Tuple[int, bytes, int]],
) -> List[bytes]:
    stream, _ = _assemble_stream(chunks.copy(), limit=131072)
    certificates = _extract_openvpn_tls_certificates(stream)
    if certificates:
        return certificates
    # Some captures contain inconsistent TCP sequence numbers. Preserve packet
    # order as a conservative fallback; certificate framing and DER validation
    # still gate any extracted artifact.
    packet_order_stream = b"".join(
        payload for _seq, payload, packet_index in sorted(chunks, key=lambda item: item[2])
    )
    return _extract_openvpn_tls_certificates(packet_order_stream)


def _looks_like_ssh(stream: bytes) -> bool:
    return stream.startswith(b"SSH-2.0-") or stream.startswith(b"SSH-1.99-")


HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
# SETTINGS identifiers (RFC 9113 6.5.2, RFC 8441, RFC 9218) and the most a
# boolean setting may hold.
_HTTP2_SETTING_IDS = frozenset({1, 2, 3, 4, 5, 6, 8, 9})
_HTTP2_BOOLEAN_SETTINGS = frozenset({2, 8, 9})


def _is_http2_server_preface(stream: bytes) -> bool:
    """The stream opens with the server connection preface: a SETTINGS frame
    (not an ACK) on stream 0, whole in the stream, its payload complete
    (identifier, value) pairs with known identifiers (or GREASE ones) and
    legal values. A frame header of another type, a length that is no
    multiple of 6 or a non-zero stream id is no HTTP/2."""
    if len(stream) < 9 or stream[3] != 0x4 or stream[4] != 0:
        return False
    if stream[5:9] != b"\x00\x00\x00\x00":
        return False
    length = int.from_bytes(stream[0:3], "big")
    if length % 6 or 9 + length > len(stream):
        return False
    for off in range(9, 9 + length, 6):
        ident = int.from_bytes(stream[off : off + 2], "big")
        value = int.from_bytes(stream[off + 2 : off + 6], "big")
        if ident not in _HTTP2_SETTING_IDS and (ident & 0x0F0F) != 0x0A0A:
            return False
        if ident in _HTTP2_BOOLEAN_SETTINGS and value > 1:
            return False
        if ident == 4 and value > 0x7FFFFFFF:
            return False
        if ident == 5 and not 16384 <= value <= 16777215:
            return False
    return True


def _looks_like_http2(stream: bytes, reverse: Optional[bytes] = None) -> bool:
    """HTTP/2 only on real evidence: the client connection preface opening the
    stream, or the server preface (a well-formed SETTINGS frame) opening it
    with the preface opening the other direction. ``reverse`` is the start of
    that other direction, None when the capture holds none of it: a server
    preface alone then decides.

    Any 9 bytes that parse as a frame header used to do: the ADS/AMS header
    (00 00 + length) and Modbus/TCP's (transaction id, protocol id 0) both
    read as a DATA frame, so OT streams were carved as HTTP/2 downloads."""
    if stream.startswith(HTTP2_PREFACE):
        return True
    if not _is_http2_server_preface(stream):
        return False
    return reverse is None or reverse.startswith(HTTP2_PREFACE)


def _reverse_stream_head(
    streams: Dict[Tuple[str, str, int, int], List[Tuple[int, bytes, int]]],
    key: Tuple[str, str, int, int],
) -> Optional[bytes]:
    """The first bytes of the other direction of ``key``'s connection, None
    when the capture holds no payload in that direction."""
    src, dst, sport, dport = key
    chunks = streams.get((dst, src, dport, sport))
    if not chunks:
        return None
    head, _ = _assemble_stream(chunks, limit=len(HTTP2_PREFACE))
    return head


def _parse_http2_data_frames(stream: bytes) -> Dict[int, bytes]:
    preface = HTTP2_PREFACE
    offset = len(preface) if stream.startswith(preface) else 0
    data_by_stream: Dict[int, bytearray] = defaultdict(bytearray)
    max_total = 20_000_000
    consumed = 0
    while offset + 9 <= len(stream) and consumed < max_total:
        frame_len = int.from_bytes(stream[offset : offset + 3], "big")
        frame_type = stream[offset + 3]
        flags = stream[offset + 4]
        stream_id = int.from_bytes(stream[offset + 5 : offset + 9], "big") & 0x7FFFFFFF
        frame_start = offset + 9
        frame_end = frame_start + frame_len
        if frame_len < 0 or frame_end > len(stream):
            break
        frame_payload = stream[frame_start:frame_end]
        if frame_type == 0x0 and stream_id > 0 and frame_payload:
            pad_len = frame_payload[0] if (flags & 0x08) and frame_payload else 0
            if pad_len < len(frame_payload):
                data_start = 1 if (flags & 0x08) else 0
                data_end = len(frame_payload) - pad_len
                if data_start < data_end:
                    chunk = frame_payload[data_start:data_end]
                    buf = data_by_stream[stream_id]
                    remaining = max_total - consumed
                    if remaining <= 0:
                        break
                    take = min(len(chunk), remaining)
                    buf.extend(chunk[:take])
                    consumed += take
        offset = frame_end
    return {sid: bytes(data) for sid, data in data_by_stream.items() if data}


def _looks_like_quic_payload(payload: bytes) -> bool:
    if len(payload) < 6:
        return False
    first = payload[0]
    if (first & 0x80) == 0:
        return False
    version = int.from_bytes(payload[1:5], "big")
    if version == 0:
        return False
    return True


def _detect_app_protocol_from_stream(
    stream: bytes, sport: int, dport: int, reverse: Optional[bytes] = None
) -> str:
    """``reverse``: the start of the connection's other direction (None when
    the capture holds none of it), which HTTP/2 detection needs."""
    # Content-based detection first (handles non-standard ports)
    if openvpn_tcp_control_opcodes(stream):
        return "OpenVPN"
    if _looks_like_http2(stream, reverse):
        return "HTTP2"
    if _looks_like_http(stream):
        return "HTTP"
    if b"\xfeSMB" in stream[:64] or b"\xffSMB" in stream[:64]:
        return "SMB"
    if _looks_like_ftp_control(stream):
        return "FTP"
    if _looks_like_tls(stream):
        return "HTTPS/SSL"
    if _looks_like_ssh(stream):
        return "SSH"
    if _looks_like_smtp(stream):
        return "SMTP"
    if _looks_like_pop3(stream):
        return "POP3"
    if _looks_like_imap(stream):
        return "IMAP"

    proto = _flow_protocol(sport, dport)
    if proto != "UNKNOWN":
        return proto

    return "UNKNOWN"


def _is_tftp_payload(payload: bytes) -> bool:
    if len(payload) < 4:
        return False
    opcode = int.from_bytes(payload[0:2], "big")
    if opcode not in {1, 2, 3, 4, 5}:
        return False
    if opcode in {1, 2}:
        rest = payload[2:]
        return b"\x00" in rest[:256]
    return True


def _parse_enip_frames(stream: bytes) -> list[tuple[int, bytes]]:
    frames: list[tuple[int, bytes]] = []
    offset = 0
    while offset + ENIP_HEADER_LEN <= len(stream):
        header = stream[offset : offset + ENIP_HEADER_LEN]
        cmd = int.from_bytes(header[0:2], "little")
        length = int.from_bytes(header[2:4], "little")
        total_len = ENIP_HEADER_LEN + length
        if cmd not in ENIP_COMMANDS:
            break
        if length < 0 or offset + total_len > len(stream):
            break
        data = stream[offset + ENIP_HEADER_LEN : offset + total_len]
        frames.append((cmd, data))
        offset += total_len
    return frames


def _scan_enip_frames(stream: bytes) -> list[tuple[int, bytes]]:
    frames: list[tuple[int, bytes]] = []
    offset = 0
    max_len = len(stream)
    while offset + ENIP_HEADER_LEN <= max_len:
        cmd = int.from_bytes(stream[offset : offset + 2], "little")
        if cmd not in ENIP_COMMANDS:
            offset += 1
            continue
        length = int.from_bytes(stream[offset + 2 : offset + 4], "little")
        total_len = ENIP_HEADER_LEN + length
        if length < 0 or total_len <= ENIP_HEADER_LEN:
            offset += 1
            continue
        if offset + total_len > max_len:
            offset += 1
            continue
        data = stream[offset + ENIP_HEADER_LEN : offset + total_len]
        frames.append((cmd, data))
        offset += total_len
    return frames


def _parse_enip_cpf(data: bytes) -> Optional[bytes]:
    if len(data) < 6:
        return None
    ptr = 0
    ptr += 4
    ptr += 2
    if ptr + 2 > len(data):
        return None
    item_count = int.from_bytes(data[ptr : ptr + 2], "little")
    ptr += 2
    cip_payload: Optional[bytes] = None
    for _ in range(item_count):
        if ptr + 4 > len(data):
            break
        item_type = int.from_bytes(data[ptr : ptr + 2], "little")
        item_length = int.from_bytes(data[ptr + 2 : ptr + 4], "little")
        ptr += 4
        item_data = data[ptr : ptr + item_length]
        ptr += item_length
        if item_type in {0x00B1, 0x00B2, 0x00B4}:
            cip_payload = item_data
    return cip_payload


def _parse_cip_data(payload: bytes) -> tuple[Optional[int], bool, bytes]:
    if not payload:
        return None, True, b""
    service = payload[0]
    is_request = (service & 0x80) == 0
    if is_request:
        if len(payload) < 2:
            return service, True, b""
        path_size_words = payload[1]
        path_len = path_size_words * 2
        data_offset = 2 + path_len
        if data_offset <= len(payload):
            return service, True, payload[data_offset:]
        return service, True, b""
    if len(payload) >= 4:
        additional_size = payload[3]
        data_offset = 4 + (additional_size * 2)
        if data_offset <= len(payload):
            return service, False, payload[data_offset:]
    return service, False, b""


def _parse_cip_request_class_id(payload: bytes) -> Optional[int]:
    if len(payload) < 2:
        return None
    path_size_words = int(payload[1])
    path_len = path_size_words * 2
    path_start = 2
    path_end = path_start + path_len
    if path_len <= 0 or path_end > len(payload):
        return None

    path = payload[path_start:path_end]
    idx = 0
    while idx < len(path):
        segment = path[idx]
        if segment == 0x00:
            idx += 1
            continue
        if (segment & 0xE0) != 0x20:
            break

        logical_type = segment & 0x1C
        value_fmt = segment & 0x03
        value_len = {0: 1, 1: 2, 2: 4}.get(value_fmt)
        if value_len is None or (idx + 1 + value_len) > len(path):
            break

        value = int.from_bytes(path[idx + 1 : idx + 1 + value_len], "little")
        if logical_type == 0x00:
            return value

        step = 1 + value_len
        if step % 2:
            step += 1
        idx += step

    return None


def _resolve_cip_service_name(
    service_code: int,
    *,
    class_id: Optional[int],
    file_service_hint: bool,
) -> str:
    if class_id == CIP_FILE_OBJECT_CLASS_ID or file_service_hint:
        return CIP_FILE_OBJECT_SERVICE_NAMES.get(
            service_code, f"FileObjectService0x{service_code:02x}"
        )
    return CIP_SERVICE_NAMES.get(service_code, f"service_0x{service_code:02x}")


def _is_cip_program_or_file_service(service_name: str) -> bool:
    if service_name in CIP_FILE_OBJECT_SERVICE_LABELS:
        return True
    return service_name in {"ProgramDownload", "ProgramUpload", "ProgramCommand"}


# --- Protocol Parsers ---


def is_partial_artifact(artifact: object) -> bool:
    """Whether the capture holds only part of the file: a transfer cut short
    (TRUNCATED) or one byte range of it (206 Partial Content). Its magic says
    nothing about the file's type, and its hash is no IOC."""
    note = str(getattr(artifact, "note", "") or (artifact.get("note", "") if isinstance(artifact, dict) else ""))
    return "TRUNCATED" in note or "Partial Content" in note


def _http_body_note(message: Dict[str, Any], body: bytes) -> str:
    """Artifact note for an HTTP response body.

    Names a truncated transfer, and a non-2xx status: a 403/404 error page is
    paired with the requested filename, so without the status it reads as if
    the requested file itself was transferred.
    """
    note = "HTTP Response Body"
    status = message.get("status_code")
    if isinstance(status, int) and not 200 <= status < 300:
        note = f"HTTP {status} Response Body (not the requested file)"
    if status == 206:
        # A byte range (BITS, resumed and segmented downloads): one piece of
        # the file, whose type and hash are the piece's.
        span = str((message.get("headers") or {}).get("content-range", "")).strip()
        return f"HTTP 206 Partial Content ({span})" if span else "HTTP 206 Partial Content"
    if message.get("truncated"):
        declared = message.get("declared_length")
        if isinstance(declared, int) and declared > 0:
            return f"{note} (TRUNCATED: {len(body)} of {declared} declared bytes)"
        return f"{note} (TRUNCATED)"
    return note


_HTTP_MESSAGE_RE = re.compile(rb"GET |POST |PUT |HEAD |DELETE |HTTP/1\.")


def _parse_http_stream(stream: bytes, request_methods: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """The HTTP/1.x messages in one direction of a TCP stream. ``request_methods``
    are the other direction's requests, in order: HTTP/1.1 answers them in
    order, and a response to HEAD carries no body (RFC 9110 9.3.2)."""
    messages = []
    idx = 0
    answered = 0  # final (non-1xx) responses parsed so far
    while idx < len(stream):
        # Find next potential start. One search for all of them: a find() per
        # method read on to the end of the stream for each method it does not
        # hold, again for every message.
        marker = _HTTP_MESSAGE_RE.search(stream, idx)

        # If we are strictly parsing, we should trust our position.
        # But for reassembled streams with potential drops, scanning is safer.
        # However, if we just parsed a body, we should be at the start of the next message.
        if marker is None:
            break
        start = marker.start()

        # header end
        header_end = stream.find(b"\r\n\r\n", start)
        if header_end == -1:
            break

        header_bytes = stream[start:header_end]
        try:
            header_str = header_bytes.decode("latin-1")
        except UnicodeDecodeError:
            idx = start + 1
            continue

        lines = header_str.split("\r\n")
        start_line = lines[0]
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        is_request = not start_line.startswith("HTTP/1.")

        # Body
        body_start = header_end + 4
        content_len = None
        is_chunked = False

        if "content-length" in headers:
            try:
                content_len = int(headers["content-length"])
            except (TypeError, ValueError):
                content_len = None

        transfer_enc = headers.get("transfer-encoding", "").lower()
        if "chunked" in transfer_enc:
            is_chunked = True
            # RFC 7230: Transfer-Encoding overrides Content-Length
            content_len = None

        body = b""
        next_idx = body_start
        truncated = False

        # RFC 9112 §6.3: 1xx, 204 and 304 responses never carry a body,
        # whatever their headers say. Reading them to EOF swallowed every
        # later response on a keep-alive connection as a fake "body".
        status_code = None
        if not is_request:
            parts = start_line.split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
        if status_code is not None and (
            100 <= status_code < 200 or status_code in (204, 304)
        ):
            content_len = 0
            is_chunked = False
        if not is_request and status_code is not None and status_code >= 200:
            method = (request_methods or [])[answered] if answered < len(request_methods or []) else ""
            answered += 1
            if str(method).upper() == "HEAD":
                content_len = 0
                is_chunked = False

        if content_len is not None and content_len >= 0:
            if body_start + content_len <= len(stream):
                body = stream[body_start : body_start + content_len]
                next_idx = body_start + content_len
            else:
                # The stream ended before the declared length: the capture
                # stopped, dropped packets, or was snaplen-truncated. The
                # artifact is still recovered, but it must say so — a partial
                # file carrying a confident hash gets pasted into reports.
                body = stream[body_start:]
                next_idx = len(stream)
                truncated = True
        elif is_chunked:
            body, next_idx = _decode_chunked(stream, body_start)
        else:
            # Identity encoding, no length specified.
            # For requests (GET/HEAD), implies no body.
            # For responses, implies read-until-close (rest of stream).
            # We previously scanned for next method, but that causes false truncation
            # if the binary body contains bytes resembling "GET " or "HTTP/1.".

            if is_request:
                # RFC 7230: Request without Content-Length or Transfer-Encoding => 0 length body
                # (unless it's an old HTTP/1.0 style, but extremely rare for requests to rely on close)
                next_idx = body_start
                body = b""
            else:
                # Response: Consume everything
                body = stream[body_start:]
                next_idx = len(stream)

        # Handle compression
        if headers.get("content-encoding") == "gzip":
            body = _safe_decompress(body, "gzip")
        elif headers.get("content-encoding") == "deflate":
            body = _safe_decompress(body, "deflate")

        messages.append(
            {
                "is_request": is_request,
                "start_line": start_line,
                "headers": headers,
                "body": body,
                "truncated": truncated,
                "declared_length": content_len,
                "status_code": status_code,
            }
        )

        if is_chunked:
            # Because our chunk decoder doesn't return consumed bytes, we have to re-scan
            idx = max(body_start + 1, next_idx)
            # But if next_idx wasn't updated (pass block), we force scan forward
            if idx == body_start + 1:
                # Look for next method
                following = _HTTP_MESSAGE_RE.search(stream, body_start + 10)
                if following:
                    idx = following.start()
                else:
                    idx = len(stream)
        else:
            idx = max(idx + 1, next_idx)

    return messages


# File types and characters (brackets, parens) names in payloads come with.
_PAYLOAD_FILENAME_RE = SuffixedRun(
    r"[\w\-.()\[\]]+",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|txt|rtf|bat|ps1|mkv|mp4|avi|mov|wmv|flv|webm|jpg|jpeg|png|gif|bmp|tiff|iso|img|tar|gz|7z|rar)",
    re.IGNORECASE,
)


def _scan_filenames(data: bytes) -> List[str]:
    # Extract likely filenames from binary blob
    found = set()

    # UTF-16 strings
    try:
        text = data.decode("utf-16-le", errors="ignore")
        found.update(_PAYLOAD_FILENAME_RE.findall(text))
    except (UnicodeDecodeError, re.error):
        pass

    # ASCII
    try:
        text = data.decode("latin-1", errors="ignore")
        found.update(_PAYLOAD_FILENAME_RE.findall(text))
    except (UnicodeDecodeError, re.error):
        pass

    return list(found)


def _is_plausible_filename(name: str) -> bool:
    if not name or len(name) < 4:
        return False
    clean = _normalize_filename(name)
    if clean.count(".") == 0:
        return False
    base = Path(clean).name
    if len(base) < 4:
        return False
    if base.lower() in {"index.html", "default.html", "favicon.ico"}:
        return False
    if base.lower().startswith(("http_", "extracted_", "ftp_data_")):
        return False
    if re.fullmatch(r"\d+\.[a-z0-9]{1,5}", base.lower()):
        return False
    return True


def _iter_smb_records(payload: bytes) -> Tuple[List[bytes], bool]:
    records: List[bytes] = []
    netbios_present = False
    if len(payload) >= 4 and payload[0] == 0x00:
        offset = 0
        while offset + 4 <= len(payload):
            if payload[offset] != 0x00:
                break
            length = int.from_bytes(payload[offset + 1 : offset + 4], "big")
            if length <= 0:
                break
            end = offset + 4 + length
            if end > len(payload):
                break
            records.append(payload[offset + 4 : end])
            offset = end
            netbios_present = True
    if records:
        return records, netbios_present

    # Fallback: scan for SMB magic headers in the raw stream
    return magic_suffixes(payload, (b"\xfeSMB", b"\xffSMB")), netbios_present


def _parse_ftp_address(line: str) -> Optional[Tuple[str, int]]:
    # EPRT |1|ip|port|
    match = re.search(r"EPRT\s+\|\d+\|([^|]+)\|(\d+)\|", line, re.IGNORECASE)
    if match:
        return match.group(1), int(match.group(2))

    # EPSV (|||port|)
    match = re.search(r"\(\|\|\|(\d+)\|\)", line)
    if match:
        return "", int(match.group(1))

    # PORT/PASV h1,h2,h3,h4,p1,p2
    match = re.search(r"(?<!\d)(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})(?!\d)", line)
    if not match:
        return None
    parts = [int(x) for x in match.groups()]
    ip = f"{parts[0]}.{parts[1]}.{parts[2]}.{parts[3]}"
    port = parts[4] * 256 + parts[5]
    return ip, port


def _extract_aim_file_from_stream(
    stream: bytes,
) -> Optional[Tuple[str, Optional[bytes]]]:
    if not stream or len(stream) < 32:
        return None
    head_text = stream[:4096].decode("latin-1", errors="ignore")
    lower = head_text.lower()
    if "oft2" not in lower and "cool filexfer" not in lower:
        return None

    names = AIM_FILENAME_RE.findall(head_text)
    if not names:
        return None
    filename = _normalize_filename(names[0])

    oft_idx = stream.find(b"OFT2")
    search_start = oft_idx + 16 if oft_idx != -1 else 0
    carve_idx = -1
    for sig in AIM_FILE_SIGS:
        idx = stream.find(sig, search_start)
        if idx != -1 and (carve_idx == -1 or idx < carve_idx):
            carve_idx = idx
    if carve_idx == -1 and oft_idx != -1 and len(stream) > oft_idx + 256:
        carve_idx = oft_idx + 256
    if carve_idx == -1:
        return filename, None

    payload = stream[carve_idx:]
    if not payload:
        return filename, None
    return filename, payload


def _ftp_transfer_matches_flow(
    transfer: Dict[str, Any],
    src: str,
    dst: str,
    sport: int,
    dport: int,
) -> bool:
    if int(transfer.get("data_port") or 0) not in (sport, dport):
        return False
    endpoints = {src, dst}
    data_host = str(transfer.get("data_host") or "").strip()
    if not data_host or data_host in endpoints:
        return True
    # NAT/proxy captures often expose a PASV host that does not match packet IPs.
    client_ip = str(transfer.get("client") or "").strip()
    server_ip = str(transfer.get("server") or "").strip()
    return bool(client_ip and client_ip in endpoints) or bool(
        server_ip and server_ip in endpoints
    )


def _collect_ftp_transfers(
    tcp_streams: Dict[Tuple[str, str, int, int], List[Tuple[int, bytes, int]]],
    *,
    strict_port21: bool,
    stream_limit: int = 5_000_000,
) -> List[Dict[str, Any]]:
    ftp_transfers: List[Dict[str, Any]] = []
    sessions: Dict[Tuple[str, str, int], Dict[str, Any]] = defaultdict(
        lambda: {
            "last_cmd": None,
            "last_filename": None,
            "data_host": None,
            "data_port": None,
            "data_role": None,
        }
    )

    for (src, dst, sport, dport), chunks in tcp_streams.items():
        if not chunks:
            continue
        head_payload = chunks[0][1]
        if strict_port21:
            if 21 not in (sport, dport):
                continue
        elif not _looks_like_ftp_control(head_payload) and 21 not in (sport, dport):
            continue

        stream, _ = _assemble_stream(chunks, limit=stream_limit)
        if not stream:
            continue
        try:
            text = stream.decode("latin-1", errors="ignore")
        except Exception:
            continue

        if dport == 21:
            client_ip, server_ip = src, dst
            client_ctrl_port = sport
        elif sport == 21:
            client_ip, server_ip = dst, src
            client_ctrl_port = dport
        else:
            # Non-standard control port: infer direction by FTP reply-like first line.
            first = text.splitlines()[0] if text.splitlines() else ""
            if re.match(r"^\d{3}\s", first):
                client_ip, server_ip = dst, src
                client_ctrl_port = dport
            else:
                client_ip, server_ip = src, dst
                client_ctrl_port = sport

        session = sessions[(client_ip, server_ip, int(client_ctrl_port))]
        for line in text.splitlines():
            upper = line.upper()
            if upper.startswith("RETR "):
                session["last_cmd"] = "RETR"
                session["last_filename"] = line[5:].strip()
            elif upper.startswith("STOR "):
                session["last_cmd"] = "STOR"
                session["last_filename"] = line[5:].strip()
            elif upper.startswith("PORT ") or upper.startswith("EPRT "):
                addr = _parse_ftp_address(line)
                if addr:
                    data_host = addr[0] or server_ip
                    session["data_host"], session["data_port"] = data_host, addr[1]
                    session["data_role"] = "client"
            elif (
                "ENTERING PASSIVE MODE" in upper
                or upper.startswith("227 ")
                or upper.startswith("229 ")
            ):
                addr = _parse_ftp_address(line)
                if addr:
                    data_host = addr[0] or server_ip
                    session["data_host"], session["data_port"] = data_host, addr[1]
                    session["data_role"] = "server"

            if (
                session.get("last_cmd")
                and session.get("last_filename")
                and session.get("data_port")
            ):
                ftp_transfers.append(
                    {
                        "client": client_ip,
                        "server": server_ip,
                        "data_host": session.get("data_host") or server_ip,
                        "data_port": int(session.get("data_port") or 0),
                        "data_role": session.get("data_role") or "server",
                        "filename": session.get("last_filename") or "ftp_transfer.bin",
                        "direction": "download"
                        if session.get("last_cmd") == "RETR"
                        else "upload",
                    }
                )
                session["last_cmd"] = None
                session["last_filename"] = None

    return ftp_transfers


def _scan_smb2_create_filenames(stream: bytes) -> List[str]:
    names: List[str] = []
    offset = 0
    while True:
        idx = stream.find(b"\xfeSMB", offset)
        if idx == -1:
            break
        if idx + 64 > len(stream):
            break
        try:
            cmd = int.from_bytes(stream[idx + 12 : idx + 14], "little")
            flags = int.from_bytes(stream[idx + 16 : idx + 20], "little")
            is_response = (flags & 0x00000001) != 0
            if cmd == 0x05 and not is_response:
                # The name's offset and length are 16-bit: nothing past 128 KB is read.
                data = stream[idx + 64 : idx + 64 + 0x20000]
                if len(data) >= 56:
                    name_offset = int.from_bytes(data[48:50], "little")
                    name_length = int.from_bytes(data[50:52], "little")
                    real_off = name_offset - 64
                    if (
                        name_length > 0
                        and real_off >= 0
                        and real_off + name_length <= len(data)
                    ):
                        try:
                            name = data[real_off : real_off + name_length].decode(
                                "utf-16le", errors="ignore"
                            )
                            if name:
                                names.append(name)
                        except Exception:
                            pass
        except Exception:
            pass
        offset = idx + 4
    return names


def _extract_smb2_write_payloads(record: bytes) -> List[bytes]:
    # SMB2 WRITE request payload carving (best effort).
    if not record.startswith(b"\xfeSMB") or len(record) < 112:
        return []
    try:
        cmd = int.from_bytes(record[12:14], "little")
        flags = int.from_bytes(record[16:20], "little")
        is_response = (flags & 0x00000001) != 0
        if cmd != 0x0009 or is_response:
            return []
        body = record[64:]
        if len(body) < 48:
            return []
        data_offset = int.from_bytes(body[2:4], "little")
        data_length = int.from_bytes(body[4:8], "little")
        if data_offset <= 0 or data_length <= 0:
            return []
        if data_offset + data_length > len(record):
            return []
        chunk = record[data_offset : data_offset + data_length]
        if not chunk:
            return []
        return [chunk]
    except Exception:
        return []


def _guess_extension_from_content_type(content_type: str) -> Optional[str]:
    if not content_type:
        return None
    ct = content_type.split(";", 1)[0].strip().lower()
    mapping = {
        "text/plain": "txt",
        "text/rtf": "rtf",
        "text/html": "html",
        "text/csv": "csv",
        "application/json": "json",
        "application/xml": "xml",
        "application/pdf": "pdf",
        "application/rtf": "rtf",
        "application/x-rtf": "rtf",
        "application/zip": "zip",
        "application/x-zip-compressed": "zip",
        "application/gzip": "gz",
        "application/x-gzip": "gz",
        "application/octet-stream": "bin",
        "image/jpeg": "jpg",
        "image/png": "png",
        "image/gif": "gif",
        "image/bmp": "bmp",
        "image/tiff": "tiff",
        "application/msword": "doc",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
        "application/vnd.ms-excel": "xls",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
        "application/vnd.ms-powerpoint": "ppt",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
    }
    return mapping.get(ct)


def _append_extension_if_missing(
    name: str, content_type: str, fallback_ext: Optional[str] = None
) -> str:
    if not name:
        return name
    if "." in Path(name).name:
        return name
    ext = _guess_extension_from_content_type(content_type) or fallback_ext
    if not ext:
        return name
    return f"{name}.{ext}"


def _parse_smb2_create_filename(record: bytes) -> Optional[str]:
    if len(record) < 120:
        return None
    if not record.startswith(b"\xfeSMB"):
        return None
    cmd = int.from_bytes(record[12:14], "little")
    flags = int.from_bytes(record[16:20], "little")
    is_response = (flags & 0x00000001) != 0
    if cmd != 0x05 or is_response:
        return None
    data = record[64:]
    if len(data) < 56:
        return None
    name_offset = int.from_bytes(data[48:50], "little")
    name_length = int.from_bytes(data[50:52], "little")
    real_off = name_offset - 64
    if name_length <= 0 or real_off < 0 or real_off + name_length > len(data):
        return None
    try:
        return data[real_off : real_off + name_length].decode(
            "utf-16le", errors="ignore"
        )
    except Exception:
        return None


def _extract_smb1_filename(record: bytes) -> Optional[str]:
    if len(record) < 32:
        return None
    if not record.startswith(b"\xffSMB"):
        return None
    # Attempt to find filename candidates within the SMB1 record
    candidates = _scan_filenames(record)
    if candidates:
        return candidates[0]
    return None


def _parse_ntlm_type3(
    payload: bytes,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    signature = b"NTLMSSP\x00"
    idx = payload.find(signature)
    if idx == -1 or len(payload) < idx + 64:
        return None, None, None
    try:
        msg_type = struct.unpack("<I", payload[idx + 8 : idx + 12])[0]
        if msg_type != 3:
            return None, None, None

        def _read_field(offset: int) -> Tuple[int, int]:
            length = struct.unpack("<H", payload[offset : offset + 2])[0]
            field_offset = struct.unpack("<I", payload[offset + 4 : offset + 8])[0]
            return length, field_offset

        domain_len, domain_off = _read_field(idx + 28)
        user_len, user_off = _read_field(idx + 36)
        workstation_len, workstation_off = _read_field(idx + 44)
        domain = (
            payload[idx + domain_off : idx + domain_off + domain_len].decode(
                "utf-16le", errors="ignore"
            )
            if domain_len
            else None
        )
        user = (
            payload[idx + user_off : idx + user_off + user_len].decode(
                "utf-16le", errors="ignore"
            )
            if user_len
            else None
        )
        workstation = (
            payload[
                idx + workstation_off : idx + workstation_off + workstation_len
            ].decode("utf-16le", errors="ignore")
            if workstation_len
            else None
        )
        return user or None, domain or None, workstation or None
    except Exception:
        return None, None, None


def _extract_email_attachments(
    stream: bytes,
    proto: str,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    idx: int,
    need_payload: bool,
    artifacts: List[FileArtifact],
) -> None:
    seen_payloads: set[str] = set()
    segments: List[bytes] = [stream]
    if b"MIME-Version" in stream or b"Content-Type" in stream:
        for marker in (b"MIME-Version", b"Content-Type"):
            start = stream.find(marker)
            if start != -1:
                segments.append(stream[start:])
    if b"\r\n.\r\n" in stream:
        segments.extend(seg for seg in stream.split(b"\r\n.\r\n") if seg)

    for seg in segments:
        try:
            msg = email.message_from_bytes(seg, policy=policy.default)
            for part in msg.walk():
                fn = part.get_filename()
                if fn:
                    payload = part.get_payload(decode=True)
                    if payload:
                        if len(payload) < 32:
                            continue
                        digest = hashlib.sha256(payload).hexdigest()
                        if digest in seen_payloads:
                            continue
                        seen_payloads.add(digest)
                        ft = detect_file_type_bytes(payload)
                        artifacts.append(
                            FileArtifact(
                                protocol=proto,
                                src_ip=src,
                                dst_ip=dst,
                                src_port=sport,
                                dst_port=dport,
                                filename=_normalize_filename(fn),
                                size_bytes=len(payload),
                                packet_index=idx,
                                note=f"{proto} Attachment",
                                file_type=ft,
                                payload=payload if need_payload else None,
                            )
                        )
        except Exception:
            continue


# --- Main Class ---


class FileExtractor:
    def __init__(self, path: Path):
        self.path = path
        self.tcp_streams: Dict[
            Tuple[str, str, int, int], List[Tuple[int, bytes, int]]
        ] = defaultdict(list)
        self.tftp_sessions: Dict[frozenset[str], Dict[str, Any]] = defaultdict(
            lambda: {
                "filename": None,
                "blocks": {},
                "first_packet": 0,
                "sport": 0,
                "dport": 0,
            }
        )
        self.artifacts: List[FileArtifact] = []
        self.candidates: List[FileTransfer] = []
        self.errors: List[str] = []
        self.detections: List[Dict[str, object]] = []
        self.smb_versions: Counter[str] = Counter()
        self.netbios_sources: Counter[str] = Counter()
        self.netbios_destinations: Counter[str] = Counter()
        self.ntlm_users: Counter[str] = Counter()
        self.ntlm_domains: Counter[str] = Counter()
        self.ntlm_sources: Counter[str] = Counter()
        self.ntlm_destinations: Counter[str] = Counter()
        self.http_ntlm_sources: Counter[str] = Counter()
        self.http_ntlm_destinations: Counter[str] = Counter()
        self.smb1_sources: Counter[str] = Counter()
        self.smb1_destinations: Counter[str] = Counter()
        self.flows: Dict[Tuple[str, str, str, int, int], Dict[str, Any]] = defaultdict(
            lambda: {"packets": 0, "bytes": 0, "first_seen": None, "last_seen": None}
        )
        self.flow_protocol_hints: Dict[Tuple[str, str, str, int, int], Counter[str]] = (
            defaultdict(Counter)
        )
        self.smb_encrypted: Counter[str] = Counter()
        self.smb_signed: Counter[str] = Counter()
        # The same retained-payload budget as the dpkt pass: streamed from
        # disk, a large capture's TCP payload would otherwise all be held.
        self._retained_bytes = 0
        self._budget_reported = False

    def _retain(self, payload: bytes, idx: int) -> bytes:
        remaining = FILES_TOTAL_STREAM_BYTES - self._retained_bytes
        if remaining >= len(payload):
            self._retained_bytes += len(payload)
            return payload
        if not self._budget_reported:
            self._budget_reported = True
            self.errors.append(
                f"Stream reconstruction budget of {FILES_TOTAL_STREAM_BYTES} bytes reached at "
                f"packet {idx}; later TCP payload was not retained (PCAPPER_FILES_TOTAL_STREAM_BYTES)."
            )
        kept = payload[: max(0, remaining)]
        self._retained_bytes += len(kept)
        return kept

    def process_packet(self, pkt: Packet, idx: int):
        # IP/IPv6
        src, dst = extract_packet_endpoints(pkt)
        if not src or not dst:
            return

        proto = "IP"
        sport = 0
        dport = 0

        # Statistics
        ts = safe_float(getattr(pkt, "time", 0))

        l4 = pkt.lite_l4() if type(pkt) is LitePacket else UNSUPPORTED
        if l4 is None:
            pass  # no TCP/UDP layer anywhere
        elif l4 is not UNSUPPORTED and l4[5] >= 0:  # type: ignore[index]
            # The packet's only transport layer, its payload a Raw layer.
            data = pkt.original  # type: ignore[attr-defined]
            sport, dport = l4[1], l4[2]  # type: ignore[index]
            if l4[0]:  # type: ignore[index]
                proto = "TCP"
                payload = data[l4[5] : l4[6]]  # type: ignore[index]
                if payload:
                    payload = self._retain(payload, idx)
                if payload:
                    self.tcp_streams[(src, dst, sport, dport)].append((l4[3], payload, idx))  # type: ignore[index]
            else:
                proto = "UDP"
                if l4[6] > l4[5]:  # type: ignore[index]
                    # bytes(pkt[Raw]): the load and the padding scapy put behind it
                    load = data[l4[5] :]  # type: ignore[index]
                    if _is_tftp_payload(load):
                        self._handle_tftp(load, src, dst, sport, dport, idx)
                        self.flow_protocol_hints[(src, dst, "UDP", sport, dport)][
                            "TFTP"
                        ] += 1
        else:
            if type(pkt) is LitePacket:
                pkt = pkt.materialize()
            if TCP and pkt.haslayer(TCP):
                tcp = pkt[TCP]
                proto = "TCP"
                sport, dport = int(tcp.sport), int(tcp.dport)
                try:
                    payload = _scapy_segment_payload(tcp)
                except Exception:
                    payload = b""
                if payload:
                    payload = self._retain(payload, idx)
                if payload:
                    seq = int(tcp.seq)
                    self.tcp_streams[(src, dst, sport, dport)].append((seq, payload, idx))

            elif UDP and pkt.haslayer(UDP):
                udp = pkt[UDP]
                proto = "UDP"
                sport, dport = int(udp.sport), int(udp.dport)

                # TFTP
                if Raw in pkt:
                    load = bytes(pkt[Raw])
                    if _is_tftp_payload(load):
                        self._handle_tftp(load, src, dst, sport, dport, idx)
                        self.flow_protocol_hints[(src, dst, "UDP", sport, dport)][
                            "TFTP"
                        ] += 1

        if proto != "IP":
            key = (src, dst, proto, sport, dport)
            f = self.flows[key]
            f["packets"] += 1
            f["bytes"] += packet_length(pkt)
            if f["first_seen"] is None or ts < f["first_seen"]:
                f["first_seen"] = ts
            if f["last_seen"] is None or ts > f["last_seen"]:
                f["last_seen"] = ts

    def _handle_tftp(
        self, payload: bytes, src: str, dst: str, sport: int, dport: int, idx: int
    ):
        if len(payload) < 4:
            return
        key = frozenset({src, dst})
        sess = self.tftp_sessions[key]
        if sess["first_packet"] == 0:
            sess["first_packet"] = idx
            sess["sport"] = sport
            sess["dport"] = dport

        opcode = int.from_bytes(payload[:2], "big")
        if opcode in {1, 2}:
            fn = _extract_tftp(payload)
            if fn:
                sess["filename"] = fn
        elif opcode == 3:
            blk = int.from_bytes(payload[2:4], "big")
            sess["blocks"][blk] = payload[4:]

    def finalize(self):
        # We need a two-pass approach for HTTP to correlate Requests with Responses
        # Pass 1: Scan for HTTP Requests and build pending_requests map
        pending_requests: Dict[Tuple[str, str, int, int], List[Dict[str, Any]]] = (
            defaultdict(list)
        )

        # Pre-assemble all streams once to avoid double work?
        # No, memory is tight, we iterate self.tcp_streams.
        # But we need to correlate.

        # Let's iterate over ALL streams for Pass 1 (Request Collection)
        for (src, dst, sport, dport), chunks in self.tcp_streams.items():
            # Check just the first chunk or two to see if it's HTTP Request
            if not chunks:
                continue

            # Optimization: Don't assemble everything yet, just peek
            head_payload = chunks[0][1]
            likely_http = (
                _looks_like_http(head_payload) or _flow_protocol(sport, dport) == "HTTP"
            )
            stream = b""
            if likely_http:
                stream, _ = _assemble_stream(
                    chunks, limit=5_000_000
                )  # Smaller check limit
            else:
                stream, _ = _assemble_stream(chunks, limit=65_536)
                if not _looks_like_http(stream):
                    continue

            msgs = _parse_http_stream(stream)
            for m in msgs:
                if m["is_request"]:
                    host_header = m["headers"].get("host", "")
                    fn = _extract_request_filename(m["start_line"], host_header)
                    hostname = (
                        host_header.split(":")[0].strip() if host_header else None
                    )
                    # Record EVERY request (filename may be None) under the
                    # response direction's key, so responses pair with
                    # requests strictly in order. Skipping nameless requests
                    # ("/1", "/") shifted every later name onto the wrong body.
                    pending_requests[(dst, src, dport, sport)].append(
                        {"filename": fn, "hostname": hostname,
                         "method": str(m["start_line"]).split(" ", 1)[0].upper()}
                    )

        # Pass 1b: FTP control parsing (supports non-standard ports)
        ftp_transfers = _collect_ftp_transfers(
            self.tcp_streams, strict_port21=False, stream_limit=5_000_000
        )

        # Pass 2: Process Everything
        for (src, dst, sport, dport), chunks in self.tcp_streams.items():
            stream, first_pkt = _assemble_stream(chunks)
            if not stream:
                continue
            protocol = _detect_protocol_from_stream(
                stream,
                sport,
                dport,
                _reverse_stream_head(self.tcp_streams, (src, dst, sport, dport)),
            )
            if protocol != "UNKNOWN":
                self.flow_protocol_hints[(src, dst, "TCP", sport, dport)][protocol] += 1

            # Lookup Flow Stats for size estimation in SMB
            # Key used in flows: (src, dst, proto, sport, dport)
            # protocol variable here is "SMB" or "HTTP", but flows key uses "TCP" usually
            # But the flows dictate the transport.
            # Let's try to find the flow with matching tuples
            flow_bytes = 0
            # Try TCP
            f_info = self.flows.get((src, dst, "TCP", sport, dport))
            if f_info:
                flow_bytes = f_info["bytes"]

            # Protocol Handlers
            if protocol == "HTTP":
                # Check if we have pending requests for this stream (Client <- Server)
                # Key matching current stream: (src, dst, sport, dport)
                # Because we stored it using that key.
                requests = pending_requests.get((src, dst, sport, dport), [])
                self._extract_http(stream, src, dst, sport, dport, first_pkt, requests)
            elif protocol == "SMB":
                self._extract_smb(stream, src, dst, sport, dport, first_pkt, flow_bytes)
            elif protocol in ("SMTP", "POP3", "IMAP"):
                self._extract_email(stream, protocol, src, dst, sport, dport, first_pkt)

            # Generic binary/PE extraction (only for unknown protocol to reduce noise)
            if protocol == "UNKNOWN":
                self._extract_pe(stream, protocol, src, dst, sport, dport, first_pkt)

            # FTP data flows (match control-derived ports)
            matched_ftp = False
            for transfer in ftp_transfers:
                if not _ftp_transfer_matches_flow(transfer, src, dst, sport, dport):
                    continue
                self.flow_protocol_hints[(src, dst, "TCP", sport, dport)]["FTP"] += 1
                self.artifacts.append(
                    FileArtifact(
                        protocol="FTP",
                        src_ip=src,
                        dst_ip=dst,
                        src_port=sport,
                        dst_port=dport,
                        filename=_normalize_filename(transfer["filename"]),
                        size_bytes=len(stream),
                        packet_index=first_pkt,
                        note=f"FTP {transfer['direction']} data",
                        file_type=detect_file_type_bytes(stream),
                        payload=stream,
                    )
                )
                matched_ftp = True

            # Heuristic raw file for FTP data when control channel unavailable
            if not matched_ftp and protocol == "FTP" and len(stream) > 2000:
                self.artifacts.append(
                    FileArtifact(
                        protocol="FTP",
                        src_ip=src,
                        dst_ip=dst,
                        src_port=sport,
                        dst_port=dport,
                        filename=f"ftp_transfer_{first_pkt}.bin",
                        size_bytes=len(stream),
                        packet_index=first_pkt,
                        note="FTP Data Stream",
                        file_type="BINARY",
                        payload=stream,
                    )
                )

        # 2. Process TFTP
        for endpts, sess in self.tftp_sessions.items():
            if sess["filename"] and sess["blocks"]:
                ordered = sorted(sess["blocks"].items())
                data = b"".join(v for k, v in ordered)
                e_list = list(endpts)
                s = e_list[0]
                d = e_list[1] if len(e_list) > 1 else s

                ftype = "BINARY"
                if sess["filename"].lower().endswith(".exe"):
                    ftype = "EXE/DLL"
                elif sess["filename"].lower().endswith(".txt"):
                    ftype = "TEXT"

                self.artifacts.append(
                    FileArtifact(
                        protocol="TFTP",
                        src_ip=s,
                        dst_ip=d,
                        src_port=sess["sport"],
                        dst_port=sess["dport"],
                        filename=_normalize_filename(sess["filename"]),
                        size_bytes=len(data),
                        packet_index=sess["first_packet"],
                        note="TFTP Transfer",
                        file_type=ftype,
                        payload=data,
                    )
                )

        # Sort artifacts to surface interesting files first
        # 1. Non generic filenames (not http_response.bin, not extracted_pe_N.exe if possible, but PEs are good)
        # 2. Known Extensions (exe, zip, pdf, etc)
        # 3. Size (Largest first)
        def artifact_score(a: FileArtifact) -> tuple:
            name_score = 0
            if "http_response" in a.filename:
                name_score = 3
            elif "extracted_" in a.filename:
                name_score = 2
            else:
                name_score = 1  # Specific name is best

            ext_score = 0
            # Priorities: Executables, Documents, Archives, Media
            priority_exts = (
                ".exe",
                ".dll",
                ".zip",
                ".pdf",
                ".docx",
                ".xlsx",
                ".mkv",
                ".mp4",
                ".avi",
                ".mov",
                ".wmv",
                ".flv",
                ".webm",
                ".jpg",
                ".jpeg",
                ".png",
                ".gif",
                ".bmp",
                ".tiff",
                ".tar",
                ".gz",
                ".7z",
                ".rar",
                ".iso",
            )
            if a.filename.lower().endswith(priority_exts):
                ext_score = 2
            elif a.filename.lower().endswith(".bin"):
                ext_score = 0
            else:
                ext_score = 1

            size_val = a.size_bytes or 0

            # Sort Key: (NameQuality Desc, ExtQuality Desc, Size Desc)
            # Python sorts Ascending by default. We want descending quality.
            # So negate scores.
            return (name_score, -ext_score, -size_val)

        self.artifacts.sort(key=artifact_score)

        if self.smb_versions:
            smb_versions = ", ".join(f"{k}({v})" for k, v in self.smb_versions.items())
            self.detections.append(
                {
                    "severity": "info",
                    "summary": "SMB traffic detected",
                    "details": f"Versions observed: {smb_versions}",
                    "source": "Files",
                }
            )
            if self.smb_versions.get("SMB1"):
                self.detections.append(
                    {
                        # HIGH, not CRITICAL: SMBv1 *presence* is a serious legacy
                        # exposure (EternalBlue/WannaCry-class) but common in
                        # OT/legacy environments; CRITICAL is reserved for active
                        # exploitation. Matches the --smb analyzer's severity.
                        "severity": "info",  # --smb's to raise
                        "summary": "SMBv1 in use",
                        "details": "SMB1 beyond the opening negotiate: an MS17-010 (EternalBlue/WannaCry-class) exposure where unpatched; common on legacy and OT hosts.",
                        "source": "Files",
                        "top_sources": self.smb1_sources.most_common(5),
                        "top_destinations": self.smb1_destinations.most_common(5),
                    }
                )

        if self.netbios_sources or self.netbios_destinations:
            self.detections.append(
                {
                    "severity": "info",  # --smb / --netbios's to raise
                    "summary": "NetBIOS/SMB over port 139 detected",
                    "details": "NetBIOS session traffic observed in SMB streams.",
                    "source": "Files",
                    "top_sources": self.netbios_sources.most_common(5),
                    "top_destinations": self.netbios_destinations.most_common(5),
                }
            )

        if self.ntlm_users or self.ntlm_domains:
            user_text = (
                ", ".join(f"{u}({c})" for u, c in self.ntlm_users.most_common(5)) or "-"
            )
            domain_text = (
                ", ".join(f"{d}({c})" for d, c in self.ntlm_domains.most_common(5))
                or "-"
            )
            self.detections.append(
                {
                    "severity": "info",
                    "summary": "NTLM authentication observed",
                    "details": f"Users: {user_text}; Domains: {domain_text}",
                    "source": "Files",
                    "top_sources": self.ntlm_sources.most_common(5),
                    "top_destinations": self.ntlm_destinations.most_common(5),
                }
            )

        if self.http_ntlm_sources or self.http_ntlm_destinations:
            self.detections.append(
                {
                    "severity": "info",
                    "summary": "HTTP NTLM authentication observed",
                    "details": "NTLM headers seen in HTTP authentication exchange.",
                    "source": "Files",
                    "top_sources": self.http_ntlm_sources.most_common(5),
                    "top_destinations": self.http_ntlm_destinations.most_common(5),
                }
            )

        if self.smb_encrypted:
            self.detections.append(
                {
                    "severity": "info",
                    "summary": "SMB encryption observed",
                    "details": "SMB3 encrypted sessions can hide filenames and payloads.",
                    "source": "Files",
                    "top_sources": self.smb_encrypted.most_common(5),
                }
            )
        if self.smb_signed:
            self.detections.append(
                {
                    "severity": "info",
                    "summary": "SMB signing observed",
                    "details": "SMB signing is enabled on observed sessions.",
                    "source": "Files",
                    "top_sources": self.smb_signed.most_common(5),
                }
            )

    def _extract_http(
        self,
        stream: bytes,
        src: str,
        dst: str,
        sport: int,
        dport: int,
        idx: int,
        known_requests: List[Dict[str, Any]] = None,
    ):
        msgs = _parse_http_stream(stream, [str(r.get("method") or "") for r in (known_requests or [])])
        pending_requests = list(known_requests) if known_requests else []
        current_hostname = None

        for m in msgs:
            if m["is_request"]:
                host_header = m["headers"].get("host", "")
                fn = _extract_request_filename(m["start_line"], host_header)
                pending_requests.append(
                    {"filename": fn, "hostname": None}
                )  # For requests in the same stream (fn may be None)
                auth_header = m["headers"].get("authorization", "")
                if "ntlm" in auth_header.lower():
                    self.http_ntlm_sources[src] += 1
                    self.http_ntlm_destinations[dst] += 1
                # Extract hostname from Host header
                if host_header:
                    # Remove port if present
                    current_hostname = host_header.split(":")[0].strip()
            else:
                # Response
                body = m.get("body", b"")

                auth_header = m["headers"].get("www-authenticate", "")
                if "ntlm" in auth_header.lower():
                    self.http_ntlm_sources[src] += 1
                    self.http_ntlm_destinations[dst] += 1

                fname = "http_response.bin"
                explicit_name = False
                # Robust Content-Disposition Parsing
                disp = m["headers"].get("content-disposition", "")
                if disp:
                    if "filename=" in disp.lower() or "attachment" in disp.lower():
                        explicit_name = True
                    # Look for filename* (RFC 5987)
                    match_star = re.search(
                        r"filename\*=UTF-8\'\'(.+?)(?:;|$)", disp, re.IGNORECASE
                    )
                    if match_star:
                        try:
                            fname = unquote(match_star.group(1))
                        except (TypeError, ValueError):
                            pass
                    else:
                        # Look for filename="foo" or filename=foo
                        match = re.search(
                            r'filename=["\']?([^"\';]+)["\']?', disp, re.IGNORECASE
                        )
                        if match:
                            fname = match.group(1)

                if fname == "http_response.bin":
                    content_location = m["headers"].get("content-location", "")
                    if content_location:
                        fname = content_location
                        explicit_name = True

                # One request is consumed per response, always, so pairing
                # stays in order even when this response is named another way.
                req_info = pending_requests.pop(0) if pending_requests else None
                if req_info and req_info["hostname"]:
                    current_hostname = req_info["hostname"]
                if fname == "http_response.bin" and req_info and req_info["filename"]:
                    fname = req_info["filename"]
                    explicit_name = True

                if not body:
                    continue

                # Determine File Type (Early)
                ft = detect_file_type_bytes(body)
                content_type = m["headers"].get("content-type", "")

                if fname == "http_response.bin":
                    ext = _guess_extension_from_content_type(content_type)
                    if ext:
                        fname = f"http_{idx}.{ext}"

                if fname == "http_response.bin":
                    host = m["headers"].get("host", "")
                    req = m.get("request_line") or m.get("start_line", "")
                    candidate = _extract_request_filename(req, host)
                    if candidate:
                        fname = candidate
                        explicit_name = True

                if fname == "http_response.bin" and ft not in ("UNKNOWN", "BINARY"):
                    ext = ft.lower().split("/")[0]
                    fname = f"extracted_{ext}.bin"

                fname = _append_extension_if_missing(fname, content_type)

                if fname == "http_response.bin":
                    fname = f"http_{idx}.bin"

                # Check Size - Filter out noise unless we have a specific filename or valid type
                is_specific_name = (
                    fname != "http_response.bin" and not fname.startswith("extracted_")
                )
                is_plausible = _is_plausible_filename(fname)
                content_type = m["headers"].get("content-type", "")
                is_binary_like = bool(content_type) and not content_type.startswith(
                    "text/"
                )
                if len(body) < 32 and not is_specific_name:
                    continue
                if (
                    not explicit_name
                    and not is_specific_name
                    and fname.startswith("http_")
                ):
                    continue
                if not explicit_name and not is_specific_name and len(body) < 1024:
                    continue
                if (
                    not explicit_name
                    and fname.startswith("http_")
                    and len(body) < 524288
                ):
                    continue
                if (
                    not is_specific_name
                    and not is_binary_like
                    and ft in ("UNKNOWN", "BINARY")
                ):
                    continue
                if not is_plausible and not is_specific_name:
                    continue

                if body.startswith(b"MZ") and not explicit_name:
                    exe_name = next(
                        (
                            req["filename"]
                            for req in pending_requests
                            if (req["filename"] or "").lower().endswith(".exe")
                        ),
                        None,
                    )
                    if exe_name:
                        fname = exe_name
                        explicit_name = True

                # Fix for Procmon or other PEs inside HTTP (Size > 1MB usually)
                # But keep check small for speed, just header signature
                if len(body) > 64 and body.startswith(b"MZ"):
                    # Double check PE signature
                    try:
                        pe_off = int.from_bytes(body[60:64], "little")
                        if (
                            pe_off < len(body)
                            and body[pe_off : pe_off + 4] == b"PE\x00\x00"
                        ):
                            if fname == "http_response.bin" or fname.endswith(".bin"):
                                fname = "extracted_pe_http.exe"
                            ft = "EXE/DLL"  # Detected
                    except (TypeError, ValueError, IndexError):
                        pass

                self.artifacts.append(
                    FileArtifact(
                        protocol="HTTP",
                        src_ip=src,
                        dst_ip=dst,
                        src_port=sport,
                        dst_port=dport,
                        filename=_normalize_filename(fname),
                        size_bytes=len(body),
                        packet_index=idx,
                        note=_http_body_note(m, body),
                        file_type=ft,
                        payload=body,
                        hostname=current_hostname,
                        content_type=content_type,
                    )
                )

                # Double check for PEs inside HTTP bodies that might be wrapped or just to be sure
                # (although _extract_pe runs on the full stream, sometimes having it isolated in the body is better)
                if len(body) > 64 and body.startswith(b"MZ"):
                    # Already handled above
                    pass

    def _extract_smb(
        self,
        stream: bytes,
        src: str,
        dst: str,
        sport: int,
        dport: int,
        idx: int,
        flow_total_bytes: int = 0,
    ):
        records, netbios_present = _iter_smb_records(stream)
        if netbios_present or sport == 139 or dport == 139:
            self.netbios_sources[src] += 1
            self.netbios_destinations[dst] += 1

        if not records:
            records = [stream]

        write_idx = 0
        for record in records:
            if record.startswith(b"\xfeSMB"):
                self.smb_versions["SMB2/3"] += 1
                filename = _parse_smb2_create_filename(record)
                if filename and _is_plausible_filename(filename):
                    self.artifacts.append(
                        FileArtifact(
                            protocol="SMB2",
                            src_ip=src,
                            dst_ip=dst,
                            src_port=sport,
                            dst_port=dport,
                            filename=_normalize_filename(filename),
                            size_bytes=None,
                            packet_index=idx,
                            note="SMB2 Create",
                            file_type="UNKNOWN",
                            payload=None,
                            hostname=None,
                            content_type=None,
                        )
                    )
                user, domain, _ = _parse_ntlm_type3(record)
                if user:
                    self.ntlm_users[user] += 1
                    self.ntlm_sources[src] += 1
                    self.ntlm_destinations[dst] += 1
                if domain:
                    self.ntlm_domains[domain] += 1
                if len(record) >= 20:
                    flags = int.from_bytes(record[16:20], "little")
                    if flags & 0x00000008:
                        self.smb_signed[src] += 1
                    if flags & 0x00004000:
                        self.smb_encrypted[src] += 1
                for write_blob in _extract_smb2_write_payloads(record):
                    if len(write_blob) < 256:
                        continue
                    write_idx += 1
                    self.artifacts.append(
                        FileArtifact(
                            protocol="SMB2",
                            src_ip=src,
                            dst_ip=dst,
                            src_port=sport,
                            dst_port=dport,
                            filename=f"smb_write_{idx}_{write_idx}.bin",
                            size_bytes=len(write_blob),
                            packet_index=idx,
                            note="SMB2 Write Data",
                            file_type=detect_file_type_bytes(write_blob),
                            payload=write_blob,
                        )
                    )
            elif record.startswith(b"\xffSMB"):
                from .smb import smb1_offer_only

                if not smb1_offer_only(record):
                    self.smb_versions["SMB1"] += 1
                    self.smb1_sources[src] += 1
                    self.smb1_destinations[dst] += 1
                filename = _extract_smb1_filename(record)
                if filename and _is_plausible_filename(filename):
                    self.artifacts.append(
                        FileArtifact(
                            protocol="SMB1",
                            src_ip=src,
                            dst_ip=dst,
                            src_port=sport,
                            dst_port=dport,
                            filename=_normalize_filename(filename),
                            size_bytes=None,
                            packet_index=idx,
                            note="SMB1 Create/Open",
                            file_type="UNKNOWN",
                            payload=None,
                            hostname=None,
                            content_type=None,
                        )
                    )
                user, domain, _ = _parse_ntlm_type3(record)
                if user:
                    self.ntlm_users[user] += 1
                    self.ntlm_sources[src] += 1
                    self.ntlm_destinations[dst] += 1
                if domain:
                    self.ntlm_domains[domain] += 1

        # Do not add heuristic filename scans for SMB streams (too noisy)

    def _extract_email(
        self,
        stream: bytes,
        proto: str,
        src: str,
        dst: str,
        sport: int,
        dport: int,
        idx: int,
    ):
        _extract_email_attachments(
            stream,
            proto,
            src,
            dst,
            sport,
            dport,
            idx,
            True,
            self.artifacts,
        )

    def _extract_pe(
        self,
        stream: bytes,
        protocol: str,
        src: str,
        dst: str,
        sport: int,
        dport: int,
        idx: int,
    ):
        # Look for MZ...PE
        pos = 0
        found_count = 0
        while True:
            mz = stream.find(b"MZ", pos)
            if mz == -1:
                break

            # Sanity check: if we found seemingly infinite MZs (e.g. ZMZMZMZM), break
            if found_count > 10:
                break

            if mz + 64 > len(stream):
                break
            if mz != 0:
                pos = mz + 2
                continue

            try:
                pe_off = int.from_bytes(stream[mz + 60 : mz + 64], "little")
                # PE header must be within reasonable distance (e.g. < 4096 bytes usually)
                if 0 < pe_off < 4096 and mz + pe_off + 4 <= len(stream):
                    if stream[mz + pe_off : mz + pe_off + 4] == b"PE\x00\x00":
                        # Found one
                        # Determine size (Optional Header -> SizeOfImage)
                        # Optional Header starts at PE + 24
                        # SizeOfImage is at offset 56 in Optional Header (Std+Win specific)
                        # PE(4) + FileHeader(20) + OptionalHeader(Standard fields...)
                        # Magic number in Optional Header determines PE32 vs PE32+

                        # Just grab to end of stream or next large block of nulls for now
                        # Ideally we parse the SizeOfImage

                        data = stream[mz:]
                        fname = f"extracted_pe_{found_count}.exe"

                        # Check if we can parse SizeOfImage
                        opt_header_start = mz + pe_off + 24
                        if opt_header_start + 60 < len(stream):
                            # Magic: 0x10b (PE32), 0x20b (PE32+)
                            magic = int.from_bytes(
                                stream[opt_header_start : opt_header_start + 2],
                                "little",
                            )
                            size_of_image = 0
                            if magic == 0x10B:
                                # Offset 56
                                size_of_image = int.from_bytes(
                                    stream[
                                        opt_header_start + 56 : opt_header_start + 60
                                    ],
                                    "little",
                                )
                            elif magic == 0x20B:
                                # Offset 56
                                size_of_image = int.from_bytes(
                                    stream[
                                        opt_header_start + 56 : opt_header_start + 60
                                    ],
                                    "little",
                                )

                            if size_of_image > 4096 and size_of_image < 100_000_000:
                                # If we have enough data, slice it
                                if len(data) >= size_of_image:
                                    data = data[:size_of_image]
                                else:
                                    pos = mz + 2
                                    continue

                        self.artifacts.append(
                            FileArtifact(
                                protocol=protocol,
                                src_ip=src,
                                dst_ip=dst,
                                src_port=sport,
                                dst_port=dport,
                                filename=fname,
                                size_bytes=len(data),
                                packet_index=idx,
                                note="PE Signature Detection",
                                file_type="EXE/DLL",
                                payload=data,
                            )
                        )
                        found_count += 1
                        # Advance past the PE header to avoid tiny loop
                        pos = mz + pe_off + 4
                        continue
            except (TypeError, ValueError, IndexError):
                pass

            pos = mz + 2


def _dpkt_ip_to_str(ip_obj: object) -> str:
    if isinstance(ip_obj, (bytes, bytearray)) and len(ip_obj) == 4:
        return socket.inet_ntoa(ip_obj)
    if isinstance(ip_obj, (bytes, bytearray)) and len(ip_obj) == 16:
        return socket.inet_ntop(socket.AF_INET6, ip_obj)
    return str(ip_obj)


def _decode_dpkt_ip_packet(buf: bytes, datalink: Optional[int]) -> Optional[object]:
    if dpkt is None:
        return None

    dlt_en10mb = getattr(dpkt.pcap, "DLT_EN10MB", 1)
    dlt_null = getattr(dpkt.pcap, "DLT_NULL", 0)
    dlt_loop = getattr(dpkt.pcap, "DLT_LOOP", 108)
    dlt_raw = getattr(dpkt.pcap, "DLT_RAW", 12)
    dlt_linux_sll = getattr(dpkt.pcap, "DLT_LINUX_SLL", 113)

    if datalink == dlt_en10mb:
        try:
            eth = dpkt.ethernet.Ethernet(buf)
            if isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                return eth.data
        except Exception:
            return None

    if datalink in {dlt_null, dlt_loop}:
        # BSD loopback encapsulation prepends a 4-byte family value.
        for candidate in (buf[4:], buf):
            if not candidate:
                continue
            try:
                return dpkt.ip.IP(candidate)
            except Exception:
                pass
            try:
                return dpkt.ip6.IP6(candidate)
            except Exception:
                pass
        return None

    if datalink == dlt_raw:
        try:
            return dpkt.ip.IP(buf)
        except Exception:
            pass
        try:
            return dpkt.ip6.IP6(buf)
        except Exception:
            return None

    if datalink == dlt_linux_sll:
        try:
            sll = dpkt.sll.SLL(buf)
            if isinstance(sll.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                return sll.data
        except Exception:
            return None

    # Fallbacks for unknown link types.
    try:
        eth = dpkt.ethernet.Ethernet(buf)
        if isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
            return eth.data
    except Exception:
        pass
    try:
        return dpkt.ip.IP(buf)
    except Exception:
        pass
    try:
        return dpkt.ip6.IP6(buf)
    except Exception:
        return None


def _extract_pem_certs(data: bytes) -> List[bytes]:
    certs: List[bytes] = []
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    start = 0
    while True:
        b_idx = data.find(begin, start)
        if b_idx == -1:
            break
        e_idx = data.find(end, b_idx)
        if e_idx == -1:
            break
        blob = data[b_idx : e_idx + len(end)]
        certs.append(blob)
        start = e_idx + len(end)
    return certs


def _is_der_certificate(blob: bytes) -> bool:
    """True only if ``blob`` is an actual DER-encoded X.509 certificate.

    The raw DER scanner keys on the ASN.1 SEQUENCE tag (0x30), which every
    BER/DER protocol shares — MMS (port 102), LDAP, SNMP, Kerberos, etc. — so
    without this gate their PDUs were carved as bogus "X509AF" certificates
    (e.g. an IEC-61850 MMS capture with zero TLS reported 31 certs). A real
    certificate is ``SEQUENCE { tbsCertificate SEQUENCE, ... }`` and is always
    several hundred bytes (the RSA/EC public key alone exceeds the small PDUs),
    so a cheap structural gate rejects almost everything before the definitive
    parse via the cryptography library.
    """
    if len(blob) < 256 or blob[0] != 0x30 or blob[1] != 0x82:
        return False
    # First element of the outer SEQUENCE must itself be a (long-form) SEQUENCE
    # — the tbsCertificate. Header is tag(1) + 0x82 + len(2) = 4 bytes.
    if blob[4] != 0x30:
        return False
    if _x509 is None:
        # cryptography unavailable: fall back to the structural gate alone.
        return True
    try:
        _x509.load_der_x509_certificate(blob, _default_backend())
        return True
    except Exception:
        return False


def _extract_der_blobs(data: bytes) -> List[bytes]:
    blobs: List[bytes] = []
    idx = 0
    while idx + 4 < len(data):
        if data[idx] != 0x30:
            idx = data.find(b"\x30", idx)
            if idx == -1:
                break
            continue
        length_byte = data[idx + 1]
        if length_byte == 0x82 and idx + 4 < len(data):
            length = (data[idx + 2] << 8) | data[idx + 3]
            total = 4 + length
        elif length_byte == 0x81 and idx + 3 < len(data):
            length = data[idx + 2]
            total = 3 + length
        elif length_byte < 0x80:
            total = 2 + length_byte
        else:
            idx += 1
            continue
        if total > 0 and idx + total <= len(data):
            blobs.append(data[idx : idx + total])
            idx += total
        else:
            idx += 1
    return blobs


def _normalize_x509_payload(payload: bytes) -> bytes:
    if not payload:
        return b""
    if b"BEGIN CERTIFICATE" in payload:
        try:
            text = payload.decode("ascii", errors="ignore")
            lines = [line.strip() for line in text.splitlines()]
            b64_lines = []
            in_cert = False
            for line in lines:
                if "BEGIN CERTIFICATE" in line:
                    in_cert = True
                    continue
                if "END CERTIFICATE" in line:
                    break
                if in_cert:
                    b64_lines.append(line)
            if b64_lines:
                return base64.b64decode("".join(b64_lines), validate=False)
        except Exception:
            return payload
    return payload


def _compute_imphash(payload: bytes) -> Optional[str]:
    if not payload or pefile is None:
        return None
    try:
        pe = pefile.PE(data=payload, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ]
        )
        value = pe.get_imphash()
        try:
            pe.close()
        except Exception:
            pass
        if value:
            return str(value).lower()
    except Exception:
        return None
    return None


def _capture_datalink(path: Path) -> Optional[int]:
    """The link type the disk branch of :func:`_export_with_dpkt` decodes
    ``path`` with (dpkt's ``reader.datalink()``; the global header's for a
    modified pcap), or None when parts disagree or it cannot be read. Cached
    per version of the capture's parts."""
    from .utils import file_version

    versions = tuple(file_version(part) for part in capture_parts(path))
    if any(v is None for v in versions):
        return _capture_datalink_uncached(path)
    return _capture_datalink_cached(Path(path), versions)


@functools.lru_cache(maxsize=256)
def _capture_datalink_cached(path: Path, _versions: tuple) -> Optional[int]:
    return _capture_datalink_uncached(path)


def _datalink_of(handle) -> Optional[int]:  # type: ignore[no-untyped-def]
    """The link type a capture's header names (dpkt's reading of it)."""
    from .utils import PCAP_MODIFIED_MAGIC_BYTES

    head = handle.read(24)
    if head[:4] in PCAP_MODIFIED_MAGIC_BYTES:
        if len(head) < 24:
            return None
        order = "big" if PCAP_MODIFIED_MAGIC_BYTES[head[:4]] == ">" else "little"
        return int.from_bytes(head[20:24], order)
    handle.seek(0)
    try:
        reader = dpkt.pcapng.Reader(handle)
    except Exception:
        handle.seek(0)
        reader = dpkt.pcap.Reader(handle)
    return reader.datalink()


def _capture_datalink_uncached(path: Path) -> Optional[int]:
    from .utils import PCAP_MODIFIED_MAGIC_BYTES

    found: Optional[int] = None
    for part in capture_parts(path):
        try:
            # A compressed capture's header from its inflated start (no 128 KiB
            # gzip read); a start too short for its pcapng header falls back.
            from .utils import capture_prefix, is_gzip_file

            if is_gzip_file(part):
                try:
                    datalink_found = _datalink_of(io.BytesIO(capture_prefix(part)))
                except Exception:  # noqa: BLE001
                    datalink_found = None
                if datalink_found is not None:
                    datalink = datalink_found
                    if found is None:
                        found = datalink
                    elif datalink != found:
                        return None
                    continue
            with open_capture_file(part, buffering=4096) as handle:
                head = handle.read(24)
                if head[:4] in PCAP_MODIFIED_MAGIC_BYTES:
                    if len(head) < 24:
                        return None
                    order = "big" if PCAP_MODIFIED_MAGIC_BYTES[head[:4]] == ">" else "little"
                    datalink = int.from_bytes(head[20:24], order)
                else:
                    handle.seek(0)
                    try:
                        reader = dpkt.pcapng.Reader(handle)
                    except Exception:
                        handle.seek(0)
                        reader = dpkt.pcap.Reader(handle)
                    datalink = reader.datalink()
        except Exception:
            return None
        if found is None:
            found = datalink
        elif datalink != found:
            return None
    return found



def _dpkt_can_read(path: Path) -> bool:
    """dpkt reads classic pcap and pcapng, but not the modified-pcap variant."""
    from .utils import PCAP_MODIFIED_MAGIC_BYTES

    from .utils import capture_head

    for part in capture_parts(path):
        try:
            if capture_head(part)[:4] in PCAP_MODIFIED_MAGIC_BYTES:
                return False
        except OSError:
            return False
    return True


def _export_with_dpkt(
    path: Path,
    extract_name: Optional[str],
    output_dir: Optional[Path],
    view_name: Optional[str],
    view_raw: bool,
    show_status: bool,
    hash_name: Optional[str],
    filter_ip: Optional[str] = None,
    packets: Optional[List[Packet]] = None,
) -> Optional[FileTransferSummary]:
    artifacts: List[FileArtifact] = []
    extracted_paths: List[Path] = []
    views: List[Any] = []
    hashes: List[Dict[str, str]] = []
    detections: List[Dict[str, str]] = []
    errors: List[str] = []
    # File hashes (MD5/SHA-256) are the single most valuable forensic artifact —
    # they enable VirusTotal / threat-intel correlation and known-bad matching —
    # so the carved bytes are always retained long enough to hash by default,
    # not only when --extract/--view/--hash is requested. The payload is then
    # released (below, in _add_artifact) unless the user actually needs it, so
    # default triage gains hashes without holding every file in memory.
    need_payload = True
    retain_payload = bool(extract_name or view_name or hash_name)
    seen_x509: set[str] = set()
    seen_x509_meta: set[tuple[str, str, str, int]] = set()
    openvpn_cert_artifacts = 0
    enip_buffers: Dict[tuple[str, str, int, int, str, str], Dict[str, object]] = {}
    enip_payload_hashes: set[str] = set()
    enip_best: Dict[tuple[str, str, str, str], tuple[int, str]] = {}
    cip_file_service_context: Dict[tuple[str, str, int, int, int], bool] = {}
    enip_file_services = {0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x55, 0x73, 0x74, 0x75}
    max_enip_bytes = 50_000_000
    min_enip_bytes = 1024
    min_enip_named_bytes = 2048
    s7_transfer_events: List[Dict[str, Any]] = []

    def _add_artifact(artifact: FileArtifact) -> None:
        # __post_init__ has already computed md5/sha256 from the payload; drop
        # the raw bytes unless the user requested extract/view/hash so default
        # runs keep the hashes without retaining every file in memory.
        # A 206 range keeps its bytes until the ranges are put back together
        # (_reassemble_http_ranges), which needs them.
        if not retain_payload and not _HTTP_RANGE_RE.search(str(artifact.note or "")):
            artifact.payload = None
        artifacts.append(artifact)

    tcp_streams: Dict[Tuple[str, str, int, int], List[Tuple[int, bytes, int]]] = (
        defaultdict(list)
    )
    udp_packets: List[Tuple[str, str, int, int, bytes, int]] = []
    retained_payload_bytes = 0
    payload_budget_exhausted = False

    def _retain_payload_budget(payload: bytes, packet_index: int) -> bytes:
        nonlocal retained_payload_bytes, payload_budget_exhausted
        if not payload or payload_budget_exhausted:
            return b""
        remaining = FILES_TOTAL_STREAM_BYTES - retained_payload_bytes
        if remaining <= 0:
            payload_budget_exhausted = True
            errors.append(
                f"Files reconstruction budget of {FILES_TOTAL_STREAM_BYTES} bytes "
                f"reached at packet {packet_index}; later payload was counted but not retained "
                "(PCAPPER_FILES_TOTAL_STREAM_BYTES)."
            )
            return b""
        if len(payload) > remaining:
            payload_budget_exhausted = True
            retained_payload_bytes += remaining
            errors.append(
                f"Files reconstruction budget of {FILES_TOTAL_STREAM_BYTES} bytes "
                f"reached at packet {packet_index}; payload truncated "
                "(PCAPPER_FILES_TOTAL_STREAM_BYTES)."
            )
            return payload[:remaining]
        retained_payload_bytes += len(payload)
        return payload

    def _in_scope(src_ip: str, dst_ip: str) -> bool:
        if not filter_ip:
            return True
        return filter_ip in {str(src_ip), str(dst_ip)}

    def _take_dpkt_ip(ip: object, idx: int) -> None:
        """One record's IP layer as dpkt decoded it: its TCP/UDP payload
        (sized by the IP header, so link padding never enters a stream)."""
        if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            src_ip = _dpkt_ip_to_str(ip.src)
            dst_ip = _dpkt_ip_to_str(ip.dst)
        else:
            return
        if not _in_scope(src_ip, dst_ip):
            return
        if isinstance(ip.data, dpkt.tcp.TCP):
            tcp = ip.data
            payload = bytes(tcp.data or b"")
            payload = _retain_payload_budget(payload, idx)
            if payload:
                tcp_streams[
                    (src_ip, dst_ip, int(tcp.sport), int(tcp.dport))
                ].append((int(tcp.seq), payload, idx))
        elif isinstance(ip.data, dpkt.udp.UDP):
            udp = ip.data
            payload = bytes(udp.data or b"")
            payload = _retain_payload_budget(payload, idx)
            if payload:
                udp_packets.append(
                    (
                        src_ip,
                        dst_ip,
                        int(udp.sport),
                        int(udp.dport),
                        payload,
                        idx,
                    )
                )

    if packets is None and planning():
        # A shared pass making its plan runs each analysis over an empty
        # packet view; reading the file here instead cost a full read per
        # call while the plan was made (15 for --threats, 21 for
        # --compromised), on one core, before any analysis started.
        packets = []
    if packets is None and complete_packet_view(path) is not None:
        # The capture is in memory whole (not a -ip / BPF / time selection):
        # its records are the ones dpkt would read from the file, decoded the
        # same way below, without a read of the file per nested file analysis
        # (--overview, --timeline, --hostdetails, --ctf ...).
        packets = complete_packet_view(path)  # type: ignore[assignment]
    if packets is None and not _dpkt_can_read(path):
        # dpkt cannot open every format pcapper reads (modified pcap); stream
        # those records instead of reporting a parse failure.
        packets = iter_packets(path, show_status=False, lite=True)  # type: ignore[assignment]
    if packets is None:
        from . import sharedpass

        if sharedpass.consuming(path):
            # Inside a shared pass the capture is already being read for every
            # analysis: take its records (each with its captured bytes, decoded
            # below exactly as the dpkt branch decodes them) instead of a read
            # of its own.
            packets = iter_packets(path, show_status=False, lite=True)  # type: ignore[assignment]
    if packets is None:
        if dpkt is None:
            return None
        try:
            idx = 0
            # A joined split capture is read part by part, in order; packet
            # indices continue across parts so they match the joined view.
            for part in capture_parts(path):
                with open_capture_file(part) as handle:
                    try:
                        reader = dpkt.pcapng.Reader(handle)
                    except Exception:
                        handle.seek(0)
                        reader = dpkt.pcap.Reader(handle)
                    datalink = None
                    try:
                        datalink = reader.datalink()
                    except Exception:
                        datalink = None
                    for ts, buf in reader:
                        idx += 1
                        ip = _decode_dpkt_ip_packet(buf, datalink)
                        if ip is not None:
                            _take_dpkt_ip(ip, idx)
        except Exception as exc:
            return FileTransferSummary(path, 0, [], [], [], [], [], [str(exc)])
    else:
        # Packets already read (in memory, or streamed for a format dpkt cannot
        # open): decode each record's own bytes exactly as the disk branch
        # above does, so both give the same streams. Only packets without
        # their captured bytes go through the scapy layers.
        datalink = _capture_datalink(path) if dpkt is not None else None
        idx = 0
        for pkt in packets:
            idx += 1
            raw = getattr(pkt, "original", None)
            if datalink is not None and isinstance(raw, (bytes, bytearray)):
                ip = _decode_dpkt_ip_packet(bytes(raw), datalink)
                if ip is not None:
                    _take_dpkt_ip(ip, idx)
                continue
            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if not src_ip or not dst_ip:
                continue
            if not _in_scope(src_ip, dst_ip):
                continue

            if TCP is not None and pkt.haslayer(TCP):  # type: ignore[truthy-bool]
                tcp = pkt[TCP]  # type: ignore[index]
                payload = _scapy_segment_payload(tcp)
                payload = _retain_payload_budget(payload, idx)
                if payload:
                    seq = int(getattr(tcp, "seq", 0) or 0)
                    tcp_streams[
                        (src_ip, dst_ip, int(tcp.sport), int(tcp.dport))
                    ].append((seq, payload, idx))
            elif UDP is not None and pkt.haslayer(UDP):  # type: ignore[truthy-bool]
                udp = pkt[UDP]  # type: ignore[index]
                payload = _scapy_segment_payload(udp)
                payload = _retain_payload_budget(payload, idx)
                if payload:
                    udp_packets.append(
                        (src_ip, dst_ip, int(udp.sport), int(udp.dport), payload, idx)
                    )

    encrypted_flow_counts: Counter[str] = Counter()
    for flow_key, chunks in tcp_streams.items():
        _src, _dst, sport, dport = flow_key
        stream, _ = _assemble_stream(chunks, limit=131072)
        if not stream:
            continue
        ports = {sport, dport}
        if openvpn_tcp_control_opcodes(stream):
            encrypted_flow_counts["OpenVPN control-channel TLS"] += 1
        if _looks_like_ssh(stream) or 22 in ports:
            encrypted_flow_counts["SSH/SFTP/SCP"] += 1
        if _looks_like_tls(stream):
            if 989 in ports or 990 in ports:
                encrypted_flow_counts["FTPS"] += 1
            elif 993 in ports:
                encrypted_flow_counts["IMAPS"] += 1
            elif 995 in ports:
                encrypted_flow_counts["POP3S"] += 1
            elif 465 in ports or 587 in ports:
                encrypted_flow_counts["SMTPS/STARTTLS"] += 1
            elif 443 in ports or 8443 in ports:
                encrypted_flow_counts["HTTPS/TLS"] += 1
            else:
                encrypted_flow_counts["TLS (unknown app)"] += 1
        if _looks_like_http2(stream, _reverse_stream_head(tcp_streams, flow_key)):
            encrypted_flow_counts["HTTP/2"] += 1

    quic_flow_keys: set[Tuple[str, str, int, int]] = set()
    for src, dst, sport, dport, payload, _pidx in udp_packets:
        if 443 not in (sport, dport):
            continue
        if _looks_like_quic_payload(payload):
            quic_flow_keys.add((src, dst, sport, dport))
    if quic_flow_keys:
        encrypted_flow_counts["QUIC/HTTP3"] += len(quic_flow_keys)

    if encrypted_flow_counts:
        details = ", ".join(
            f"{proto}={count}" for proto, count in encrypted_flow_counts.most_common(8)
        )
        detections.append(
            {
                "severity": "info",
                "summary": "Encrypted file-transfer/application channels observed",
                "details": (
                    "Traffic present on encrypted protocols where file payload carving is limited "
                    "without session keys/decryption context. "
                    f"Observed flows: {details}"
                ),
                "source": "Files",
            }
        )

    # FTP control parsing
    ftp_transfers = _collect_ftp_transfers(
        tcp_streams, strict_port21=True, stream_limit=5_000_000
    )

    # HTTP request correlation
    pending_requests: Dict[Tuple[str, str, int, int], List[Dict[str, Any]]] = (
        defaultdict(list)
    )
    for (src, dst, sport, dport), chunks in tcp_streams.items():
        stream, first_pkt = _assemble_stream(chunks)
        if not stream:
            continue
        if not _looks_like_http(stream):
            continue
        msgs = _parse_http_stream(stream)
        for m in msgs:
            if m["is_request"]:
                host = m["headers"].get("host")
                hostname = host.split(":")[0].strip() if host else None
                fn = _extract_request_filename(m["start_line"], host)
                # Every request, named or not, so responses pair in order.
                pending_requests[(dst, src, dport, sport)].append(
                    {"filename": fn, "hostname": hostname,
                     "method": str(m["start_line"]).split(" ", 1)[0].upper()}
                )

    # HTTP/IMF/SMB/DICOM/X509/FTP data extraction
    for (src, dst, sport, dport), chunks in tcp_streams.items():
        stream, first_pkt = _assemble_stream(chunks)
        if not stream:
            continue

        protocol = _detect_app_protocol_from_stream(
            stream, sport, dport, _reverse_stream_head(tcp_streams, (src, dst, sport, dport))
        )

        # ENIP/CIP extraction (firmware or large object transfers)
        is_enip = ENIP_TCP_PORT in (sport, dport) or stream[:2] in {
            b"\x04\x00",
            b"\x63\x00",
            b"\x6f\x00",
            b"\x70\x00",
        }
        if is_enip:
            enip_frames = _parse_enip_frames(stream)
            if not enip_frames:
                enip_frames = _scan_enip_frames(stream)
            for cmd, data in enip_frames:
                if cmd in {0x006F, 0x0070}:
                    cip_payload = _parse_enip_cpf(data)
                else:
                    cip_payload = data
                if not cip_payload:
                    continue
                service, is_request, cip_data = _parse_cip_data(cip_payload)
                if service is None:
                    continue
                service_code = service & 0x7F
                class_id = (
                    _parse_cip_request_class_id(cip_payload) if is_request else None
                )
                context_key = (src, dst, sport, dport, service_code)
                reverse_context_key = (dst, src, dport, sport, service_code)
                if class_id == CIP_FILE_OBJECT_CLASS_ID:
                    cip_file_service_context[context_key] = True
                    cip_file_service_context[reverse_context_key] = True
                file_service_hint = bool(
                    cip_file_service_context.get(context_key)
                    or cip_file_service_context.get(reverse_context_key)
                )
                is_file_object_service = (
                    class_id == CIP_FILE_OBJECT_CLASS_ID or file_service_hint
                )
                if (
                    service_code not in enip_file_services
                    and not is_file_object_service
                    and len(cip_data) < 1024
                ):
                    continue
                service_name = _resolve_cip_service_name(
                    service_code,
                    class_id=class_id,
                    file_service_hint=file_service_hint,
                )
                is_program_or_file_service = _is_cip_program_or_file_service(
                    service_name
                )
                cip_buffer_data = (
                    cip_data
                    if cip_data
                    else (cip_payload if is_program_or_file_service else b"")
                )
                direction = "request" if is_request else "response"
                key = (src, dst, sport, dport, service_name, direction)
                if key not in enip_buffers:
                    enip_buffers[key] = {
                        "data": bytearray(),
                        "first_pkt": first_pkt,
                        "service": service_name,
                        "direction": direction,
                        "src": src,
                        "dst": dst,
                        "sport": sport,
                        "dport": dport,
                        "is_program_or_file_service": is_program_or_file_service,
                    }
                buf = enip_buffers[key]["data"]
                if isinstance(buf, bytearray) and len(buf) < max_enip_bytes:
                    remaining = max_enip_bytes - len(buf)
                    buf.extend(cip_buffer_data[:remaining])

        # S7 transfer command extraction for PLC program upload/download activity.
        if 102 in (sport, dport):
            s7_events = _scan_s7_program_transfers(stream)
            for event_idx, event in enumerate(s7_events, start=1):
                func_name = str(event.get("function", "S7Transfer"))
                direction = str(event.get("direction", "transfer"))
                size_bytes = int(event.get("size_bytes", 0) or 0)
                s7_transfer_events.append(
                    {
                        "src": src,
                        "dst": dst,
                        "function": func_name,
                        "direction": direction,
                    }
                )
                _add_artifact(
                    FileArtifact(
                        protocol="S7",
                        src_ip=src,
                        dst_ip=dst,
                        src_port=sport,
                        dst_port=dport,
                        filename=(
                            f"s7_{func_name.lower()}_{direction}_{first_pkt}_{event_idx}.bin"
                        ),
                        size_bytes=size_bytes if size_bytes > 0 else None,
                        packet_index=first_pkt,
                        note=f"S7 PLC program {direction} command ({func_name})",
                        file_type="BINARY",
                        payload=(
                            bytes(event.get("payload", b"")) if need_payload else None
                        ),
                        hostname=None,
                        content_type=None,
                    )
                )

        # HTTP/2 (h2/h2c)
        if protocol == "HTTP2":
            data_frames = _parse_http2_data_frames(stream)
            for stream_id, data_blob in data_frames.items():
                if not data_blob:
                    continue
                _add_artifact(
                    FileArtifact(
                        protocol="HTTP2",
                        src_ip=src,
                        dst_ip=dst,
                        src_port=sport,
                        dst_port=dport,
                        filename=f"http2_stream_{stream_id}_{first_pkt}.bin",
                        size_bytes=len(data_blob),
                        packet_index=first_pkt,
                        note=f"HTTP/2 DATA stream {stream_id}",
                        file_type=detect_file_type_bytes(data_blob),
                        payload=data_blob if need_payload else None,
                        hostname=None,
                        content_type=None,
                    )
                )

        # HTTP/1.x
        if protocol == "HTTP":
            requests = pending_requests.get((src, dst, sport, dport), [])
            msgs = _parse_http_stream(stream, [str(r.get("method") or "") for r in requests])
            for m in msgs:
                if m["is_request"]:
                    continue
                body = m.get("body", b"")
                fname = "http_response.bin"
                explicit_name = False
                hostname = None
                disp = m["headers"].get("content-disposition", "")
                if disp:
                    if "filename=" in disp.lower() or "attachment" in disp.lower():
                        explicit_name = True
                    match_star = re.search(
                        r"filename\*=UTF-8\'\'(.+?)(?:;|$)", disp, re.IGNORECASE
                    )
                    if match_star:
                        fname = unquote(match_star.group(1))
                    else:
                        match = re.search(
                            r'filename=["\']?([^"\';]+)["\']?', disp, re.IGNORECASE
                        )
                        if match:
                            fname = match.group(1)
                if fname == "http_response.bin":
                    content_location = m["headers"].get("content-location", "")
                    if content_location:
                        fname = content_location
                        explicit_name = True
                req_info = requests.pop(0) if requests else None
                if req_info:
                    hostname = req_info["hostname"]
                if fname == "http_response.bin" and req_info and req_info["filename"]:
                    fname = req_info["filename"]
                    explicit_name = True
                if fname == "http_response.bin":
                    content_type = m["headers"].get("content-type", "")
                    ext = _guess_extension_from_content_type(content_type) or "bin"
                    fname = f"http_{first_pkt}.{ext}"
                if fname == "http_response.bin":
                    fname = f"http_{first_pkt}.bin"
                ftype = detect_file_type_bytes(body) if body else "UNKNOWN"
                content_type = m["headers"].get("content-type", "")
                fname = _append_extension_if_missing(fname, content_type)
                if fname == "http_response.bin":
                    fname = f"http_{first_pkt}.bin"
                is_specific_name = (
                    fname != "http_response.bin" and not fname.startswith("extracted_")
                )
                is_plausible = _is_plausible_filename(fname)
                is_binary_like = bool(content_type) and not content_type.startswith(
                    "text/"
                )
                if not body:
                    continue
                if len(body) < 32 and not is_specific_name:
                    continue
                if (
                    not explicit_name
                    and not is_specific_name
                    and fname.startswith("http_")
                ):
                    continue
                if not explicit_name and not is_specific_name and len(body) < 1024:
                    continue
                if (
                    not explicit_name
                    and fname.startswith("http_")
                    and len(body) < 524288
                ):
                    continue
                if (
                    not is_specific_name
                    and not is_binary_like
                    and ftype in ("UNKNOWN", "BINARY")
                ):
                    continue
                if not is_plausible and not is_specific_name:
                    continue

                if body.startswith(b"MZ") and not explicit_name:
                    exe_name = next(
                        (
                            req["filename"]
                            for req in requests
                            if (req["filename"] or "").lower().endswith(".exe")
                        ),
                        None,
                    )
                    if exe_name:
                        fname = exe_name
                        explicit_name = True
                _add_artifact(
                    FileArtifact(
                        protocol="HTTP",
                        src_ip=src,
                        dst_ip=dst,
                        src_port=sport,
                        dst_port=dport,
                        filename=fname,
                        size_bytes=len(body) if body else None,
                        packet_index=first_pkt,
                        note=_http_body_note(m, body),
                        file_type=ftype,
                        payload=body if need_payload else None,
                        hostname=hostname,
                        content_type=content_type,
                    )
                )

        # IMF (email attachments)
        if protocol in ("SMTP", "POP3", "IMAP") or (
            b"Content-Type" in stream and b"multipart" in stream
        ):
            _extract_email_attachments(
                stream,
                protocol if protocol in ("SMTP", "POP3", "IMAP") else "IMF",
                src,
                dst,
                sport,
                dport,
                first_pkt,
                need_payload,
                artifacts,
            )

        # SMB (v1/2/3) filename discovery
        if (
            protocol == "SMB"
            or sport in (445, 139)
            or dport in (445, 139)
            or b"\xfeSMB" in stream
            or b"\xffSMB" in stream
        ):
            smb_records, framed = _iter_smb_records(stream)
            if not smb_records:
                smb_records = [stream]

            write_idx = 0
            for number, record in enumerate(smb_records):
                # Unframed records each run on to the stream's end: one scan of
                # the stream finds every name, once. A scan per record found
                # the n-th name n times, in n times the time.
                names = record if framed else stream if number == 0 else b""
                for name in _scan_smb2_create_filenames(names):
                    _add_artifact(
                        FileArtifact(
                            protocol="SMB2",
                            src_ip=src,
                            dst_ip=dst,
                            src_port=sport,
                            dst_port=dport,
                            filename=name,
                            size_bytes=None,
                            packet_index=first_pkt,
                            note="SMB2 Create",
                            file_type="UNKNOWN",
                            payload=None,
                            hostname=None,
                        )
                    )
                for write_blob in _extract_smb2_write_payloads(record):
                    if len(write_blob) < 256:
                        continue
                    write_idx += 1
                    _add_artifact(
                        FileArtifact(
                            protocol="SMB2",
                            src_ip=src,
                            dst_ip=dst,
                            src_port=sport,
                            dst_port=dport,
                            filename=f"smb_write_{first_pkt}_{write_idx}.bin",
                            size_bytes=len(write_blob),
                            packet_index=first_pkt,
                            note="SMB2 Write Data",
                            file_type=detect_file_type_bytes(write_blob),
                            payload=write_blob if need_payload else None,
                            hostname=None,
                        )
                    )
                # Skip heuristic SMB filename scans (too noisy)

        # DICOM
        dicm_positions = []
        start = 0
        while True:
            pos = stream.find(b"DICM", start)
            if pos == -1:
                break
            dicm_positions.append(pos)
            start = pos + 4
        for i, pos in enumerate(dicm_positions):
            start_idx = max(0, pos - 128)
            end_idx = (
                dicm_positions[i + 1] - 128
                if i + 1 < len(dicm_positions)
                else len(stream)
            )
            blob = stream[start_idx:end_idx]
            _add_artifact(
                FileArtifact(
                    protocol="DICOM",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sport,
                    dst_port=dport,
                    filename=f"dicom_{first_pkt}_{i}.dcm",
                    size_bytes=len(blob),
                    packet_index=first_pkt,
                    note="DICOM payload",
                    file_type="DICOM",
                    payload=blob if need_payload else None,
                    hostname=None,
                    content_type=None,
                )
            )

        # OpenVPN control-channel certificates. These explain VPN-over-443
        # captures and should be visible in normal --files output, not only
        # in the optional generic X509 artifact view.
        for cert_idx, der in enumerate(
            _extract_openvpn_tls_certificates_from_chunks(chunks), start=1
        ):
            digest = hashlib.sha256(_normalize_x509_payload(der)).hexdigest()
            meta_key = (
                src,
                dst,
                f"openvpn_server_cert_{first_pkt}_{cert_idx}.cer",
                len(der),
            )
            if digest in seen_x509 or meta_key in seen_x509_meta:
                continue
            seen_x509.add(digest)
            seen_x509_meta.add(meta_key)
            openvpn_cert_artifacts += 1
            _add_artifact(
                FileArtifact(
                    protocol="OpenVPN",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sport,
                    dst_port=dport,
                    filename=f"openvpn_server_cert_{first_pkt}_{cert_idx}.cer",
                    size_bytes=len(der),
                    packet_index=first_pkt,
                    note="OpenVPN control-channel VPN server certificate",
                    file_type="X509",
                    payload=der if need_payload else None,
                    hostname=None,
                    content_type="application/pkix-cert",
                )
            )

        # X509AF
        for pem in _extract_pem_certs(stream):
            digest = hashlib.sha256(_normalize_x509_payload(pem)).hexdigest()
            meta_key = (src, dst, f"x509_{first_pkt}.pem", len(pem))
            if digest in seen_x509 or meta_key in seen_x509_meta:
                continue
            seen_x509.add(digest)
            seen_x509_meta.add(meta_key)
            _add_artifact(
                FileArtifact(
                    protocol="X509AF",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sport,
                    dst_port=dport,
                    filename=f"x509_{first_pkt}.pem",
                    size_bytes=len(pem),
                    packet_index=first_pkt,
                    note="X509 PEM",
                    file_type="X509",
                    payload=pem if need_payload else None,
                    hostname=None,
                    content_type=None,
                )
            )
        for der in _extract_der_blobs(stream):
            if not _is_der_certificate(der):
                continue
            digest = hashlib.sha256(_normalize_x509_payload(der)).hexdigest()
            meta_key = (src, dst, f"x509_{first_pkt}.cer", len(der))
            if digest in seen_x509 or meta_key in seen_x509_meta:
                continue
            seen_x509.add(digest)
            seen_x509_meta.add(meta_key)
            _add_artifact(
                FileArtifact(
                    protocol="X509AF",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sport,
                    dst_port=dport,
                    filename=f"x509_{first_pkt}.cer",
                    size_bytes=len(der),
                    packet_index=first_pkt,
                    note="X509 DER",
                    file_type="X509",
                    payload=der if need_payload else None,
                    hostname=None,
                    content_type=None,
                )
            )

        # FTP data flows
        matched_ftp = False
        for transfer in ftp_transfers:
            if not _ftp_transfer_matches_flow(transfer, src, dst, sport, dport):
                continue
            fname = transfer["filename"]
            _add_artifact(
                FileArtifact(
                    protocol="FTP",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sport,
                    dst_port=dport,
                    filename=fname,
                    size_bytes=len(stream),
                    packet_index=first_pkt,
                    note=f"FTP {transfer['direction']} data",
                    file_type=detect_file_type_bytes(stream),
                    payload=stream if need_payload else None,
                    hostname=None,
                    content_type=None,
                )
            )
            matched_ftp = True

        if (
            not matched_ftp
            and (sport == 20 or dport == 20 or protocol == "FTP")
            and len(stream) > 2000
        ):
            _add_artifact(
                FileArtifact(
                    protocol="FTP",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sport,
                    dst_port=dport,
                    filename=f"ftp_data_{first_pkt}.bin",
                    size_bytes=len(stream),
                    packet_index=first_pkt,
                    note="FTP data",
                    file_type=detect_file_type_bytes(stream),
                    payload=stream if need_payload else None,
                )
            )

        # AIM/OFT file transfers (can run over 5190 or tunneled ports such as 443)
        aim_file = _extract_aim_file_from_stream(stream)
        if aim_file is not None:
            aim_name, aim_payload = aim_file
            blob = aim_payload if aim_payload else stream
            _add_artifact(
                FileArtifact(
                    protocol="AIM",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=sport,
                    dst_port=dport,
                    filename=aim_name,
                    size_bytes=len(blob),
                    packet_index=first_pkt,
                    note="AIM/OFT file transfer",
                    file_type=detect_file_type_bytes(blob),
                    payload=blob if need_payload else None,
                    hostname=None,
                    content_type=None,
                )
            )

    if openvpn_cert_artifacts:
        detections.append(
            {
                "severity": "info",
                "summary": "OpenVPN control-channel certificate observed",
                "details": (
                    f"{openvpn_cert_artifacts} VPN server certificate artifact(s) "
                    "were carried inside OpenVPN control-channel TLS."
                ),
                "source": "Files",
            }
        )

    # TFTP
    tftp_sessions: Dict[frozenset[str], Dict[str, Any]] = defaultdict(
        lambda: {
            "filename": None,
            "blocks": {},
            "first_packet": 0,
            "sport": 0,
            "dport": 0,
        }
    )
    for src, dst, sport, dport, payload, pidx in udp_packets:
        if not _is_tftp_payload(payload):
            continue
        opcode = int.from_bytes(payload[:2], "big")
        key = frozenset({src, dst})
        sess = tftp_sessions[key]
        if sess["first_packet"] == 0:
            sess["first_packet"] = pidx
            sess["sport"] = sport
            sess["dport"] = dport
        if opcode in {1, 2}:
            fn = _extract_tftp(payload)
            if fn:
                sess["filename"] = fn
        elif opcode == 3:
            blk = int.from_bytes(payload[2:4], "big")
            sess["blocks"][blk] = payload[4:]

    for endpts, sess in tftp_sessions.items():
        if sess["filename"] and sess["blocks"]:
            ordered = sorted(sess["blocks"].items())
            data = b"".join(v for _, v in ordered)
            e_list = list(endpts)
            s = e_list[0]
            d = e_list[1] if len(e_list) > 1 else s
            _add_artifact(
                FileArtifact(
                    protocol="TFTP",
                    src_ip=s,
                    dst_ip=d,
                    src_port=sess["sport"],
                    dst_port=sess["dport"],
                    filename=sess["filename"],
                    size_bytes=len(data),
                    packet_index=sess["first_packet"],
                    note="TFTP Transfer",
                    file_type=detect_file_type_bytes(data),
                    payload=data if need_payload else None,
                )
            )

    # ENIP/CIP extraction for UDP payloads
    for src, dst, sport, dport, payload, pidx in udp_packets:
        if ENIP_UDP_PORT not in (sport, dport):
            continue
        if len(payload) < ENIP_HEADER_LEN:
            continue
        enip_frames = _parse_enip_frames(payload)
        if not enip_frames:
            enip_frames = _scan_enip_frames(payload)
        for cmd, data in enip_frames:
            if cmd in {0x006F, 0x0070}:
                cip_payload = _parse_enip_cpf(data)
            else:
                cip_payload = data
            if not cip_payload:
                continue
            service, is_request, cip_data = _parse_cip_data(cip_payload)
            if service is None:
                continue
            service_code = service & 0x7F
            class_id = _parse_cip_request_class_id(cip_payload) if is_request else None
            context_key = (src, dst, sport, dport, service_code)
            reverse_context_key = (dst, src, dport, sport, service_code)
            if class_id == CIP_FILE_OBJECT_CLASS_ID:
                cip_file_service_context[context_key] = True
                cip_file_service_context[reverse_context_key] = True
            file_service_hint = bool(
                cip_file_service_context.get(context_key)
                or cip_file_service_context.get(reverse_context_key)
            )
            is_file_object_service = (
                class_id == CIP_FILE_OBJECT_CLASS_ID or file_service_hint
            )
            if (
                service_code not in enip_file_services
                and not is_file_object_service
                and len(cip_data) < 1024
            ):
                continue
            service_name = _resolve_cip_service_name(
                service_code,
                class_id=class_id,
                file_service_hint=file_service_hint,
            )
            is_program_or_file_service = _is_cip_program_or_file_service(
                service_name
            )
            cip_buffer_data = (
                cip_data
                if cip_data
                else (cip_payload if is_program_or_file_service else b"")
            )
            direction = "request" if is_request else "response"
            key = (src, dst, sport, dport, service_name, direction)
            if key not in enip_buffers:
                enip_buffers[key] = {
                    "data": bytearray(),
                    "first_pkt": pidx,
                    "service": service_name,
                    "direction": direction,
                    "src": src,
                    "dst": dst,
                    "sport": sport,
                    "dport": dport,
                    "is_program_or_file_service": is_program_or_file_service,
                }
            buf = enip_buffers[key]["data"]
            if isinstance(buf, bytearray) and len(buf) < max_enip_bytes:
                remaining = max_enip_bytes - len(buf)
                buf.extend(cip_buffer_data[:remaining])

    # ENIP/CIP buffered artifacts
    for key, meta in enip_buffers.items():
        data = meta.get("data")
        if not isinstance(data, bytearray):
            continue
        service_name = str(meta.get("service", "cip_data"))
        is_program_or_file_service = bool(meta.get("is_program_or_file_service", False))
        min_service_bytes = 32 if is_program_or_file_service else min_enip_bytes
        if len(data) < min_service_bytes:
            continue
        direction = str(meta.get("direction", "payload"))
        first_pkt = int(meta.get("first_pkt", 0) or 0)
        src = str(meta.get("src", ""))
        dst = str(meta.get("dst", ""))
        sport = int(meta.get("sport", 0) or 0)
        dport = int(meta.get("dport", 0) or 0)
        payload = bytes(data)
        digest = hashlib.sha256(payload).hexdigest()
        if digest in enip_payload_hashes:
            continue
        enip_payload_hashes.add(digest)

        candidate_names = _scan_filenames(payload)
        candidate_name = next(
            (n for n in candidate_names if _is_plausible_filename(n)), None
        )
        if not candidate_name:
            alt_names = re.findall(
                r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{3,}\.(?:l5x|l5k|acd|s7p|ap1[4-9]|zap|awl|scl|stu|xef|zef|xsy|gxw|gx3|gxr|cxp|smc2|bin|hex|fw|zip)",
                payload.decode("latin-1", errors="ignore"),
                re.IGNORECASE,
            )
            candidate_name = next(
                (n for n in alt_names if _is_plausible_filename(n)), None
            )
        file_type = detect_file_type_bytes(payload)
        if candidate_name:
            fname = _normalize_filename(candidate_name)
        else:
            if (
                file_type in ("UNKNOWN", "BINARY")
                and len(payload) < min_enip_named_bytes
                and not is_program_or_file_service
            ):
                continue
            short_hash = hashlib.sha256(payload).hexdigest()[:10]
            if _is_cip_program_or_file_service(service_name):
                fname = _normalize_filename(
                    f"enip_{service_name}_{src}_to_{dst}_{direction}_{short_hash}.bin"
                )
            else:
                fname = _normalize_filename(
                    f"enip_{service_name}_{direction}_{short_hash}.bin"
                )
            if file_type not in ("UNKNOWN", "BINARY"):
                expected = _expected_extensions_for_type(file_type)
                if expected:
                    ext = sorted(expected)[0]
                    if not fname.lower().endswith(ext):
                        fname = f"{Path(fname).stem}{ext}"

        best_key = (service_name, direction, src, dst)
        best = enip_best.get(best_key)
        if best and len(payload) <= best[0]:
            continue
        enip_best[best_key] = (len(payload), fname)

        _add_artifact(
            FileArtifact(
                protocol="ENIP",
                src_ip=src,
                dst_ip=dst,
                src_port=sport,
                dst_port=dport,
                filename=fname,
                size_bytes=len(payload),
                packet_index=first_pkt,
                note=f"ENIP/CIP {service_name} payload ({direction})",
                file_type=file_type,
                payload=payload if need_payload else None,
                hostname=None,
                content_type=None,
            )
        )

    # File services of OT protocols: DNP3 (Group 70), MMS, BACnet atomic file.
    ot_transfers, ot_transfer_errors = extract_ot_file_transfers(tcp_streams, udp_packets)
    errors.extend(ot_transfer_errors)
    for transfer in ot_transfers:
        _add_artifact(_ot_transfer_artifact(transfer))
    if ot_transfers:
        by_protocol = Counter(item.protocol for item in ot_transfers)
        carved = sum(1 for item in ot_transfers if item.payload is not None)
        ot_sources = Counter(item.src_ip for item in ot_transfers if item.src_ip)
        ot_destinations = Counter(item.dst_ip for item in ot_transfers if item.dst_ip)
        detections.append(
            {
                "severity": "warning",
                "summary": "OT protocol file transfers observed",
                "details": (
                    ", ".join(f"{proto}={count}" for proto, count in by_protocol.most_common())
                    + f"; content carved for {carved} of {len(ot_transfers)}."
                ),
                "source": "Files",
                "top_sources": ot_sources.most_common(5),
                "top_destinations": ot_destinations.most_common(5),
                "evidence": [
                    f"{item.protocol} {item.operation} {item.name} {item.src_ip}->{item.dst_ip}"
                    for item in ot_transfers[:8]
                ],
            }
        )

    if s7_transfer_events:
        src_counts = Counter(item.get("src", "") for item in s7_transfer_events)
        dst_counts = Counter(item.get("dst", "") for item in s7_transfer_events)
        program_downloads = [
            item
            for item in s7_transfer_events
            if str(item.get("direction", "")).lower() == "download"
        ]
        program_uploads = [
            item
            for item in s7_transfer_events
            if str(item.get("direction", "")).lower() == "upload"
        ]
        evidence = [
            f"S7 {item.get('function', '-')} {item.get('src', '-')}->{item.get('dst', '-')}"
            for item in s7_transfer_events[:8]
        ]
        detections.append(
            {
                "severity": "warning",
                "summary": "S7 PLC program transfer commands observed",
                "details": (
                    f"Program downloads={len(program_downloads)} "
                    f"uploads={len(program_uploads)}."
                ),
                "source": "Files",
                "top_sources": src_counts.most_common(5),
                "top_destinations": dst_counts.most_common(5),
                "evidence": evidence,
            }
        )

    if artifacts:
        mismatch_seen: set[tuple[str, str, str]] = set()
        for art in artifacts:
            mismatch = _extension_mismatch(art.filename, art.file_type)
            if not mismatch:
                continue
            ext, expected = mismatch
            key = (art.filename, art.file_type, ext)
            if key in mismatch_seen:
                continue
            mismatch_seen.add(key)
            detections.append(
                {
                    "severity": "high",
                    "summary": f"File extension/type mismatch: {art.filename}",
                    "details": f"Extension {ext} does not match detected type {art.file_type}. Expected: {', '.join(sorted(expected))}.",
                    "source": "Files",
                }
            )

        if extract_name:
            out_root = output_dir or Path.cwd() / "files"
            restrict_dir_permissions(out_root)
            search = extract_name.lower()
            for art in artifacts:
                if art.payload and search in art.filename.lower():
                    out_p = _safe_output_path(out_root, art.filename)
                    if out_p is None:
                        continue
                    try:
                        safe_write_bytes(out_p, art.payload)
                        extracted_paths.append(out_p)
                    except Exception as exc:  # noqa: BLE001 - the others are still written
                        errors.append(f"Could not write {out_p.name}: {type(exc).__name__}: {exc}")

        if view_name:
            search = view_name.lower()
            for art in artifacts:
                if art.payload and search in art.filename.lower():
                    views.append(
                        {
                            "filename": art.filename,
                            "payload": art.payload,
                            "size": len(art.payload),
                            "raw": view_raw,
                        }
                    )

        if hash_name:
            search = hash_name.lower()
            for art in artifacts:
                if not art.payload or search not in art.filename.lower():
                    continue
                hashes.append(
                    {
                        "filename": art.filename,
                        "protocol": art.protocol,
                        "src_ip": art.src_ip,
                        "dst_ip": art.dst_ip,
                        "packet_index": str(art.packet_index),
                        "sha256": art.sha256 or hashlib.sha256(art.payload).hexdigest(),
                        "md5": art.md5 or hashlib.md5(art.payload, usedforsecurity=False).hexdigest(),
                        "imphash": _compute_imphash(art.payload) or "-",
                    }
                )

        detections.append(
            {
                "severity": "info",
                "summary": "Files extracted via dpkt",
                "details": "Pure-Python protocol parsers used for discovery.",
                "source": "Files",
            }
        )
        return FileTransferSummary(
            path=path,
            total_candidates=0,
            candidates=[],
            artifacts=artifacts,
            extracted=extracted_paths,
            views=views,
            detections=detections,
            errors=errors,
            hashes=hashes,
        )
    return FileTransferSummary(
        path=path,
        total_candidates=0,
        candidates=[],
        artifacts=[],
        extracted=extracted_paths,
        views=views,
        detections=detections,
        errors=errors,
        hashes=hashes,
    )


def _export_with_scapy(
    path: Path,
    show_status: bool = False,
    filter_ip: Optional[str] = None,
    packets: Optional[List[Packet]] = None,
    meta: PcapMeta | None = None,
    hash_name: Optional[str] = None,
) -> Optional[FileTransferSummary]:
    if IP is None and IPv6 is None:
        return None

    extractor = FileExtractor(path)
    errors: List[str] = []
    detections: List[Dict[str, str]] = []
    hashes: List[Dict[str, str]] = []

    def _packet_in_scope(pkt: Packet) -> bool:
        if not filter_ip:
            return True
        try:
            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if src_ip and dst_ip:
                return filter_ip in {src_ip, dst_ip}
        except Exception:
            return False
        return False

    if packets is not None:
        try:
            for idx, pkt in enumerate(packets, start=1):
                if _packet_in_scope(pkt):
                    extractor.process_packet(pkt, idx)
            extractor.finalize()
        except Exception as exc:
            errors.append(f"Scapy file extraction failed: {exc}")
    else:
        try:
            for idx, pkt in enumerate(
                iter_packets(path, meta=meta, show_status=show_status, lite=True), start=1
            ):
                if _packet_in_scope(pkt):
                    extractor.process_packet(pkt, idx)
            extractor.finalize()
        except Exception as exc:
            errors.append(f"Scapy file extraction failed: {exc}")

    if extractor.artifacts:
        if hash_name:
            search = hash_name.lower()
            for art in extractor.artifacts:
                if not art.payload or search not in str(art.filename).lower():
                    continue
                hashes.append(
                    {
                        "filename": art.filename,
                        "protocol": art.protocol,
                        "src_ip": art.src_ip,
                        "dst_ip": art.dst_ip,
                        "packet_index": str(art.packet_index),
                        "sha256": art.sha256 or hashlib.sha256(art.payload).hexdigest(),
                        "md5": art.md5 or hashlib.md5(art.payload, usedforsecurity=False).hexdigest(),
                        "imphash": _compute_imphash(art.payload) or "-",
                    }
                )

    return FileTransferSummary(
        path=path,
        total_candidates=len(extractor.candidates),
        candidates=list(extractor.candidates),
        artifacts=list(extractor.artifacts),
        extracted=[],
        views=[],
        detections=list(extractor.detections) + detections,
        errors=list(extractor.errors) + errors,
        hashes=hashes,
    )


def _same_file_key(art: FileArtifact) -> tuple:
    """One transferred file, whatever name each pass gave it: the dpkt pass
    names an HTTP body after its URL (``404.bin``), the stream pass after its
    content (``extracted_pe_http.exe``)."""
    return (art.protocol, art.src_ip, art.dst_ip, art.packet_index, art.size_bytes)


def _reconcile_scapy_pass(
    dpkt_summary: FileTransferSummary, scapy_summary: Optional[FileTransferSummary]
) -> None:
    """Keep only the stream pass's artifacts the dpkt pass did not already
    report (so a file is listed once), and credit the pass when there are any."""
    if scapy_summary is None or not scapy_summary.artifacts:
        return
    known = {_same_file_key(art) for art in dpkt_summary.artifacts}
    scapy_summary.artifacts = [art for art in scapy_summary.artifacts if _same_file_key(art) not in known]
    if not scapy_summary.artifacts:
        return
    scapy_summary.detections.append(
        {
            "severity": "info",
            "summary": "Files extracted via Scapy fallback",
            "details": "Fallback stream reconstruction was used to recover additional file artifacts.",
            "source": "Files",
        }
    )


def _merge_export_summaries(
    primary: FileTransferSummary, secondary: Optional[FileTransferSummary]
) -> FileTransferSummary:
    if secondary is None:
        return primary
    if not secondary.artifacts and not secondary.candidates and not secondary.detections:
        return primary
    return FileTransferSummary(
        path=primary.path,
        total_candidates=primary.total_candidates + secondary.total_candidates,
        candidates=list(primary.candidates) + list(secondary.candidates),
        artifacts=list(primary.artifacts) + list(secondary.artifacts),
        extracted=list(primary.extracted) + list(secondary.extracted),
        views=list(primary.views) + list(secondary.views),
        detections=list(primary.detections) + list(secondary.detections),
        errors=list(primary.errors) + list(secondary.errors),
        hashes=list(primary.hashes) + list(secondary.hashes),
    )


def _dedupe_x509_artifacts(artifacts: List[FileArtifact]) -> List[FileArtifact]:
    seen: set[str] = set()
    unique: List[FileArtifact] = []
    for art in artifacts:
        if art.protocol != "X509AF":
            unique.append(art)
            continue
        payload = art.payload or b""
        if payload:
            key = hashlib.sha256(_normalize_x509_payload(payload)).hexdigest()
        else:
            key = f"{art.filename}|{art.src_ip}|{art.dst_ip}|{art.size_bytes}|{art.packet_index}"
        if key in seen:
            continue
        seen.add(key)
        unique.append(art)
    return unique


def _dedupe_artifacts(artifacts: List[FileArtifact]) -> List[FileArtifact]:
    seen: set[tuple] = set()
    unique: List[FileArtifact] = []
    for art in artifacts:
        # The content hash too: the responses of one keep-alive connection
        # share its first packet, so two 206 ranges of one length (or two
        # same-sized files under one name) were one artifact.
        key = (
            art.protocol,
            art.src_ip,
            art.dst_ip,
            art.filename,
            art.packet_index,
            art.size_bytes,
            art.sha256,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(art)
    return unique


def _expected_extensions_for_type(file_type: str) -> Optional[set[str]]:
    for key, value in FILE_TYPE_EXTENSIONS.items():
        if key.lower() == file_type.lower():
            return value
    return None


def _collect_extension_mismatches(
    artifacts: List[FileArtifact],
) -> List[Tuple[str, str, str]]:
    # Single source of truth: reuse _extension_mismatch (executable-masquerade
    # only) rather than re-implementing the same rule.
    mismatches: List[Tuple[str, str, str]] = []
    for art in artifacts:
        filename = art.filename or ""
        file_type = getattr(art, "file_type", "") or ""
        result = _extension_mismatch(filename, file_type)
        if result is not None:
            ext, _expected = result
            mismatches.append((filename, file_type, ext))
    return mismatches


_HTTP_RANGE_RE = re.compile(r"206 Partial Content \(bytes (\d+)-(\d+)/(\d+)\)")


def _reassemble_http_ranges(artifacts: List[FileArtifact]) -> List[FileArtifact]:
    """One download's 206 ranges (BITS, segmented and resumed downloads) that
    cover the whole file, contiguously, become that file -- its real type and
    a hash worth looking up -- in place of its pieces. A set with a gap stays
    as its pieces, each one marked partial."""
    groups: Dict[tuple, List[tuple[int, int, int, FileArtifact]]] = defaultdict(list)
    for index, art in enumerate(artifacts):
        match = _HTTP_RANGE_RE.search(str(art.note or ""))
        if match and art.payload is not None:
            key = (art.protocol, art.src_ip, art.dst_ip, art.hostname, art.filename, int(match.group(3)))
            groups[key].append((int(match.group(1)), int(match.group(2)), index, art))
    replace: Dict[int, FileArtifact] = {}
    drop: set[int] = set()
    for key, parts in groups.items():
        total = key[5]
        parts.sort(key=lambda part: (part[0], part[1]))
        data, pos = bytearray(), 0
        for start, end, _index, art in parts:
            if start > pos:
                break  # a gap: the file is not all here
            if end >= pos:
                data += bytes(art.payload or b"")[pos - start:]
                pos = end + 1
        if pos != total or len(data) != total:
            continue
        first = parts[0][3]
        replace[min(part[2] for part in parts)] = FileArtifact(
            protocol=first.protocol, src_ip=first.src_ip, dst_ip=first.dst_ip,
            src_port=first.src_port, dst_port=first.dst_port, filename=first.filename,
            size_bytes=total, packet_index=first.packet_index,
            note=f"HTTP 206 ranges reassembled ({len(parts)} ranges, {total} bytes)",
            file_type=detect_file_type_bytes(bytes(data)), payload=bytes(data),
            hostname=first.hostname, content_type=first.content_type,
        )
        drop.update(part[2] for part in parts)
    if not replace:
        return artifacts
    return [replace[i] if i in replace else art for i, art in enumerate(artifacts) if i in replace or i not in drop]


def _executable_transfer_detection(artifacts: List[FileArtifact]) -> Optional[Dict[str, object]]:
    """The executables the capture carried whole (a piece of one is no
    file), as one finding: what, from where, to whom, its SHA-256."""
    from .skeptical import is_software_update_host

    exes = [a for a in artifacts
            if str(getattr(a, "file_type", "") or "").upper() in _EXECUTABLE_FILE_TYPES and not is_partial_artifact(a)
            and not is_software_update_host(str(getattr(a, "hostname", "") or ""))]
    if not exes:
        return None
    # Served as something it is not: an executable labelled an image, a page
    # or a document (application/octet-stream is merely generic).
    disguised = [a for a in exes if str(getattr(a, "content_type", "") or "").split(";")[0].strip().lower().startswith(
        ("image/", "text/", "audio/", "video/", "application/pdf", "application/json"))]
    return {
        "severity": "high" if disguised else "warning",
        "summary": "Executable files transferred" + (" under a non-executable content type" if disguised else ""),
        "details": "; ".join(
            f"{a.filename} ({a.protocol}, {a.src_ip} -> {a.dst_ip}"
            + (f", {a.hostname}" if getattr(a, "hostname", None) else "")
            + (f", served as {a.content_type}" if getattr(a, "content_type", None) else "")
            + (f", sha256 {a.sha256}" if getattr(a, "sha256", None) else "") + ")"
            for a in (disguised or exes)[:3]
        ) + (f"; +{len(exes) - 3} more" if len(exes) > 3 else ""),
        "source": "Files",
        "attack": "T1105 Ingress Tool Transfer",
        "top_sources": Counter(a.src_ip for a in exes if a.src_ip).most_common(3),
        "top_destinations": Counter(a.dst_ip for a in exes if a.dst_ip).most_common(3),
    }


def _collect_lolbas_hits(artifacts: List[FileArtifact]) -> List[FileArtifact]:
    hits: List[FileArtifact] = []
    for art in artifacts:
        if _is_lolbas_filename(art.filename):
            hits.append(art)
    return hits


# File types that are executable code or the high-risk delivery containers
# malware uses (macro docs, shortcuts, cabinets, archives). Downloading these —
# especially inbound from a public host — is the dropper/lure signature.
_DANGEROUS_DOWNLOAD_TYPES = {
    "EXE/DLL": "Windows executable",
    "ELF": "Linux executable",
    "MACHO": "macOS executable",
    "OLE2/Office": "legacy Office document (macro-malware container)",
    "LNK": "Windows shortcut (exec lure)",
    "CAB": "Microsoft Cabinet archive",
}
# Unambiguous malware-family / offensive-tool names. A transferred file named
# after one is a strong triage lead on its own; kept to names with no benign
# software namesake, so dual-use admin tools (psexec, procdump) are excluded.
_MALWARE_FILENAME_TOKENS = (
    "wannacry", "wanacry", "wannacrypt", "wanacrypt", "wcry", "notpetya",
    "mimikatz", "mimilib", "mimidrv", "lazagne", "rubeus", "sharphound",
    "cobaltstrike", "beacon_x64", "meterpreter", "emotet", "trickbot",
    "ryuk", "lockbit", "conti", "qakbot", "qbot", "icedid", "njrat",
    "darkcomet", "remcos", "agenttesla",
)
_EXECUTABLE_DOWNLOAD_TYPES = {"EXE/DLL", "ELF", "MACHO"}


def _malware_filename_token(name: str) -> Optional[str]:
    base = re.sub(r"[^a-z0-9_]", "", _normalize_basename(name or ""))
    for token in _MALWARE_FILENAME_TOKENS:
        if token in base:
            return token
    return None


def _is_ip_literal(value: Optional[str]) -> bool:
    text = str(value or "").strip().strip("[]")
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


_SCRIPT_FILE_EXTS = {
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".bat", ".cmd", ".sh", ".py", ".jar", ".scr",
}


def _build_files_enrichment(
    artifacts: List[FileArtifact],
    detections: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Derive file-forensic threat signals from the reconstructed artifacts.

    Populates the deterministic-check categories that drive the --files verdict
    and risk matrix, and appends high-signal detections (which also reach the
    triage layer). Kept deliberately low-FP: web assets are excluded, masquerade
    reuses the executable-only rule, and the dropper signal requires a genuine
    executable/lure type arriving inbound from a public host.
    """
    checks: Dict[str, List[str]] = defaultdict(list)
    masquerade_signals: List[Dict[str, Any]] = []
    seen_dropper: set[str] = set()

    def _inbound_from_public(art: FileArtifact) -> bool:
        src = str(art.src_ip or "")
        dst = str(art.dst_ip or "")
        return bool(src) and _is_public_ip(src) and not _is_public_ip(dst)

    # 1. Executable-masquerade (e.g. a PE delivered as image.gif) — the strongest
    #    dropper signal and very low FP, so it is HIGH regardless of direction.
    for filename, file_type, ext in _collect_extension_mismatches(artifacts):
        evidence = f"{filename} is {file_type} but carries a {ext} extension"
        checks["multi_signal_masquerade"].append(evidence)
        masquerade_signals.append(
            {"filename": filename, "file_type": file_type, "extension": ext}
        )
        detections.append(
            {
                "severity": "high",
                "summary": "File masquerade (executable disguised by extension)",
                "details": (
                    f"{evidence} — a real executable served under a benign "
                    "extension is a hallmark of malware delivery."
                ),
                "source": "Files",
            }
        )

    # 2. Macro/script/shortcut delivery FROM A PUBLIC HOST. Legacy Office (OLE2),
    #    Windows shortcuts, and script files downloaded from the internet are the
    #    macro-malware / script-dropper lure pattern (Hancitor/Emotet). Gated on
    #    inbound-from-public so benign internal document sharing doesn't fire;
    #    LOLBAS tool names are flagged regardless of direction.
    for art in artifacts:
        if _is_likely_web_asset_artifact(art):
            continue
        ftype = getattr(art, "file_type", "") or ""
        name = (art.filename or "").lower()
        ext = name[name.rfind(".") :] if "." in name else ""
        reason = None
        external = _inbound_from_public(art)
        if ftype in {"OLE2/Office", "LNK"} and external:
            reason = _DANGEROUS_DOWNLOAD_TYPES.get(ftype, ftype)
        elif ext in _SCRIPT_FILE_EXTS and external:
            reason = f"script/executable file ({ext})"
        elif _is_lolbas_filename(art.filename):
            reason = "LOLBAS tool name"
        if not reason:
            continue
        checks["macro_script_lolbas_staging"].append(
            f"{art.filename} ({reason}) {art.src_ip}->{art.dst_ip}"
        )
        key = f"macro:{art.filename}:{art.src_ip}->{art.dst_ip}"
        if key not in seen_dropper:
            seen_dropper.add(key)
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Macro/script/shortcut file delivered from public host",
                    "details": (
                        f"{art.filename} ({reason}) from {art.src_ip} to "
                        f"{art.dst_ip} over {art.protocol} — macro-doc / script "
                        "lure delivery pattern."
                    ),
                    "source": "Files",
                }
            )

    # 3. Plain executables / archives downloaded from a public host are recorded
    #    at INFO only: they are a real dropper vector but indistinguishable from
    #    legitimate software/update downloads (Windows KB exes, authrootstl.cab),
    #    so they belong in the file inventory rather than the triage alarm path.
    for art in artifacts:
        ftype = getattr(art, "file_type", "") or ""
        label = _DANGEROUS_DOWNLOAD_TYPES.get(ftype)
        if not label or ftype in {"OLE2/Office", "LNK"}:
            continue
        if not _inbound_from_public(art):
            continue
        key = f"exec:{art.filename}:{art.src_ip}"
        if key in seen_dropper:
            continue
        seen_dropper.add(key)
        detections.append(
            {
                "severity": "info",
                "summary": "Executable/archive downloaded from public host",
                "details": (
                    f"{art.filename} ({label}) from {art.src_ip} to {art.dst_ip} "
                    f"over {art.protocol}. Confirm against expected software/update "
                    "sources; correlate the file hash with threat intel."
                ),
                "source": "Files",
            }
        )

    # 4. A transferred file named after a known malware family / offensive
    #    tool. Name-only, so it is a lead rather than proof, but the token list
    #    has no benign namesakes. Direction-independent.
    for art in artifacts:
        token = _malware_filename_token(art.filename)
        if not token:
            continue
        evidence = f"{art.filename} ({token}) {art.src_ip}->{art.dst_ip} over {art.protocol}"
        checks["known_malware_filename"].append(evidence)
        key = f"malname:{art.filename}:{art.src_ip}->{art.dst_ip}"
        if key in seen_dropper:
            continue
        seen_dropper.add(key)
        detections.append(
            {
                "severity": "high",
                "summary": "File named after a known malware family / offensive tool",
                "details": (
                    f"{evidence}. Hash the file and check it against threat intel; "
                    "a truncated transfer yields a partial-file hash."
                ),
                "source": "Files",
            }
        )

    # 5. An executable served over cleartext HTTP by an INTERNAL host that is
    #    addressed by bare IP (no DNS name) to another internal host. Managed
    #    software distribution uses names, SMB or a deployment tool; a raw-IP
    #    web server handing out PEs is the attacker staging pattern
    #    (python -m http.server / Apache on an attack box).
    for art in artifacts:
        ftype = getattr(art, "file_type", "") or ""
        if ftype not in _EXECUTABLE_DOWNLOAD_TYPES:
            continue
        if str(getattr(art, "protocol", "")).upper() != "HTTP":
            continue
        src = str(art.src_ip or "")
        dst = str(art.dst_ip or "")
        if not src or not dst or _is_public_ip(src) or _is_public_ip(dst):
            continue
        hostname = getattr(art, "hostname", None)
        if hostname and not _is_ip_literal(hostname):
            continue
        evidence = f"{art.filename} ({ftype}) {src}->{dst} via http://{hostname or src}/"
        checks["internal_executable_staging"].append(evidence)
        key = f"stage:{art.filename}:{src}->{dst}"
        if key in seen_dropper:
            continue
        seen_dropper.add(key)
        detections.append(
            {
                "severity": "warning",
                "summary": "Executable pulled over HTTP from an internal IP-addressed server",
                "details": (
                    f"{evidence}. Internal executable staging pattern; confirm the "
                    "serving host is a sanctioned distribution point."
                ),
                "source": "Files",
            }
        )

    return {
        "deterministic_checks": {k: list(dict.fromkeys(v)) for k, v in checks.items()},
        "reconstruction_issues": [],
        "masquerade_signals": masquerade_signals,
        "archive_abuse_signals": [],
        "exfil_signals": [],
        "lateral_copy_clusters": [],
        "auth_file_correlations": [],
        "lineage_chains": [],
        "incident_clusters": [],
        "campaign_indicators": [],
        "benign_context": [],
    }

@fan_out
@memoize_analysis
def analyze_files(
    path: Path,
    extract_name: Optional[str] = None,
    output_dir: Optional[Path] = None,
    view_name: Optional[str] = None,
    view_raw: bool = False,
    show_status: bool = True,
    include_x509: bool = False,
    filter_ip: Optional[str] = None,
    hostname_query: Optional[str] = None,
    port_filter: Optional[int] = None,
    search_query: Optional[str] = None,
    executable_only: bool = False,
    hash_name: Optional[str] = None,
    packets: Optional[List[Packet]] = None,
    meta: PcapMeta | None = None,
) -> FileTransferSummary:
    if dpkt is None:
        return FileTransferSummary(path, 0, [], [], [], [], [], ["dpkt unavailable"])

    # For IP-scoped files analysis, prefer raw dpkt parsing from disk instead of
    # prefiltered Scapy packet objects. This preserves full stream reconstruction
    # fidelity (HTTP/HTTP2 carving) while still enforcing scope via filter_ip.
    parse_packets = packets if not filter_ip else None

    # The stream-reconstruction pass runs whether the packets come from memory
    # or from disk (lite records from disk): it adds SMB/NTLM/TFTP findings the
    # dpkt pass does not make, and running it only from memory (or from disk
    # only when dpkt found nothing) made the two give different answers. In a
    # shared pass it starts first, beside the dpkt pass, so the two read the
    # capture in one round instead of one after the other.
    def _scapy_pass() -> FileTransferSummary:
        return _export_with_scapy(
            path,
            show_status=False,
            filter_ip=filter_ip,
            packets=packets,
            meta=meta,
            hash_name=hash_name,
        )

    from . import sharedpass

    scapy_ahead = sharedpass.ahead(path, _scapy_pass) if packets is None else None
    dpkt_summary = _export_with_dpkt(
        path,
        extract_name=extract_name,
        output_dir=output_dir,
        view_name=view_name,
        view_raw=view_raw,
        show_status=show_status,
        hash_name=hash_name,
        filter_ip=filter_ip,
        packets=parse_packets,
    )
    if dpkt_summary is None:
        if scapy_ahead is not None:
            try:
                scapy_ahead()  # never leave the sibling reading for nothing
            except Exception:  # noqa: BLE001
                pass
        return FileTransferSummary(path, 0, [], [], [], [], [], ["dpkt parsing failed"])
    scapy_summary = scapy_ahead() if scapy_ahead is not None else _scapy_pass()
    _reconcile_scapy_pass(dpkt_summary, scapy_summary)
    dpkt_summary = _merge_export_summaries(dpkt_summary, scapy_summary)

    def _append_nfs_context(
        artifacts_in: List[FileArtifact],
        detections_in: List[Dict[str, str]],
        errors_in: List[str],
        filter_ip_in: Optional[str] = None,
    ) -> Tuple[List[FileArtifact], List[Dict[str, str]], List[str]]:
        artifacts_out = list(artifacts_in)
        detections_out = list(detections_in)
        errors_out = list(errors_in)
        try:
            nfs_summary = analyze_nfs(path, show_status=False)
        except Exception as exc:
            errors_out.append(f"NFS analysis failed: {exc}")
            return artifacts_out, detections_out, errors_out
        nfs_added = 0
        for op in getattr(nfs_summary, "files", []) or []:
            src = str(getattr(op, "client_ip", "") or "")
            dst = str(getattr(op, "server_ip", "") or "")
            if filter_ip_in and filter_ip_in not in {src, dst}:
                continue
            # The files that moved or were made: a REMOVE, RENAME or SETATTR
            # is --nfs's timeline, not a file in the capture.
            action = str(getattr(op, "action", "") or "")
            if action not in {"READ", "WRITE", "CREATE"}:
                continue
            name = str(getattr(op, "name", "") or "").strip()
            if not name:
                continue
            artifacts_out.append(
                FileArtifact(
                    protocol="NFS",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=None,
                    dst_port=2049,
                    filename=name,
                    size_bytes=int(getattr(op, "bytes", 0) or 0) or None,
                    packet_index=0,
                    note=f"NFS {action}",
                    file_type="UNKNOWN",
                    payload=None,
                )
            )
            nfs_added += 1
        if nfs_added:
            detections_out.append(
                {
                    "severity": "info",
                    "summary": "NFS file operations observed",
                    "details": f"{nfs_added} NFS file operation(s) surfaced in --files output.",
                    "source": "Files",
                }
            )
        for nfs_error in getattr(nfs_summary, "errors", []) or []:
            if nfs_error:
                errors_out.append(f"NFS: {nfs_error}")
        return artifacts_out, detections_out, errors_out

    def _append_aim_context(
        artifacts_in: List[FileArtifact],
        detections_in: List[Dict[str, str]],
        errors_in: List[str],
        filter_ip_in: Optional[str] = None,
        packets_in: Optional[List[Packet]] = None,
    ) -> Tuple[List[FileArtifact], List[Dict[str, str]], List[str]]:
        artifacts_out = list(artifacts_in)
        detections_out = list(detections_in)
        errors_out = list(errors_in)
        try:
            aim_summary = analyze_aim(path, show_status=False, packets=packets_in)
        except Exception as exc:
            errors_out.append(f"AIM analysis failed: {exc}")
            return artifacts_out, detections_out, errors_out

        existing_aim_names = {
            str(getattr(art, "filename", "") or "").lower()
            for art in artifacts_out
            if str(getattr(art, "protocol", "") or "").upper() == "AIM"
        }
        aim_file_artifacts = [
            a
            for a in getattr(aim_summary, "artifacts", []) or []
            if str(getattr(a, "kind", "")).lower() == "file"
        ]
        aim_added = 0
        for item in aim_file_artifacts:
            src = str(getattr(item, "src", "") or "")
            dst = str(getattr(item, "dst", "") or "")
            if filter_ip_in and filter_ip_in not in {src, dst}:
                continue
            filename = str(getattr(item, "detail", "") or "").strip()
            if not filename:
                continue
            if filename.lower() in existing_aim_names:
                continue
            artifacts_out.append(
                FileArtifact(
                    protocol="AIM",
                    src_ip=src,
                    dst_ip=dst,
                    src_port=None,
                    dst_port=5190,
                    filename=filename,
                    size_bytes=None,
                    packet_index=int(getattr(item, "packet_index", 0) or 0),
                    note="AIM file artifact",
                    file_type="UNKNOWN",
                    payload=None,
                )
            )
            aim_added += 1

        if aim_added:
            detections_out.append(
                {
                    "severity": "info",
                    "summary": "AIM file artifacts observed",
                    "details": f"{aim_added} AIM file artifact(s) surfaced in --files output.",
                    "source": "Files",
                }
            )

        for aim_error in getattr(aim_summary, "errors", []) or []:
            if aim_error:
                errors_out.append(f"AIM: {aim_error}")
        return artifacts_out, detections_out, errors_out

    hostname_token = str(hostname_query or "").strip().lower()
    search_token = str(search_query or "").strip().lower()
    executable_exts = {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".cpl",
        ".ocx",
        ".elf",
        ".so",
        ".bin",
        ".out",
        ".com",
        ".msi",
        ".ps1",
        ".bat",
        ".cmd",
        ".jar",
    }
    active_content_exts = {
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".wsf",
        ".wsh",
        ".hta",
        ".ps1",
        ".psm1",
        ".php",
        ".asp",
        ".aspx",
        ".jsp",
        ".jspx",
        ".swf",
        ".sh",
        ".py",
        ".pl",
        ".rb",
    }
    executable_content_tokens = (
        "application/x-dosexec",
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/x-elf",
        "application/java-archive",
        "application/x-sh",
        "application/x-powershell",
        "application/x-javascript",
        "application/javascript",
        "text/javascript",
        "application/ecmascript",
        "text/ecmascript",
        "application/x-shockwave-flash",
    )

    def _is_executable_artifact(artifact: FileArtifact) -> bool:
        ftype = str(getattr(artifact, "file_type", "") or "").upper()
        if ftype in {"EXE/DLL", "ELF"}:
            return True
        name = str(getattr(artifact, "filename", "") or "").strip().lower()
        if name:
            suffix = Path(name).suffix.lower()
            if suffix in executable_exts:
                return True
            if suffix in active_content_exts:
                return True
        note_blob = str(getattr(artifact, "note", "") or "").lower()
        if any(
            token in note_blob
            for token in (
                "executable",
                "pe signature",
                "dll",
                "shellcode",
                "powershell",
                "script",
            )
        ):
            return True
        ctype_blob = str(getattr(artifact, "content_type", "") or "").lower()
        if any(token in ctype_blob for token in executable_content_tokens):
            return True
        if "application/octet-stream" in ctype_blob and name:
            suffix = Path(name).suffix.lower()
            if suffix in executable_exts or suffix in active_content_exts:
                return True
        payload = getattr(artifact, "payload", None)
        if isinstance(payload, (bytes, bytearray)):
            blob = bytes(payload[:8])
            if blob.startswith(b"MZ") or blob.startswith(b"\x7fELF"):
                return True
            if blob.startswith(b"#!"):
                return True
        lower_type = str(getattr(artifact, "file_type", "") or "").lower()
        if lower_type in {"script", "binary"} and name:
            suffix = Path(name).suffix.lower()
            if suffix in executable_exts:
                return True
        if name.endswith(".bin") and any(
            marker in note_blob for marker in ("http response", "ftp", "tftp")
        ):
            return True
        return False

    def _artifact_matches_filters(artifact: FileArtifact) -> bool:
        if executable_only and not _is_executable_artifact(artifact):
            return False
        if filter_ip and filter_ip not in {str(artifact.src_ip), str(artifact.dst_ip)}:
            return False
        if (
            isinstance(port_filter, int)
            and port_filter > 0
            and int(artifact.src_port or -1) != port_filter
            and int(artifact.dst_port or -1) != port_filter
        ):
            return False
        if hostname_token:
            host_blob = " ".join(
                [
                    str(artifact.hostname or ""),
                    str(artifact.filename or ""),
                    str(artifact.src_ip or ""),
                    str(artifact.dst_ip or ""),
                    str(artifact.note or ""),
                ]
            ).lower()
            if hostname_token not in host_blob:
                return False
        if search_token:
            search_blob = " ".join(
                [
                    str(artifact.protocol or ""),
                    str(artifact.src_ip or ""),
                    str(artifact.dst_ip or ""),
                    str(artifact.src_port if artifact.src_port is not None else ""),
                    str(artifact.dst_port if artifact.dst_port is not None else ""),
                    str(artifact.filename or ""),
                    str(artifact.note or ""),
                    str(artifact.file_type or ""),
                    str(artifact.hostname or ""),
                    str(artifact.content_type or ""),
                    str(artifact.sha256 or ""),
                    str(artifact.md5 or ""),
                ]
            ).lower()
            if search_token not in search_blob:
                return False
        return True

    def _candidate_matches_filters(item: FileTransfer) -> bool:
        if executable_only:
            note_blob = str(item.note or "").lower()
            proto_blob = str(item.protocol or "").lower()
            candidate_blob = f"{note_blob} {proto_blob}"
            if not any(
                token in candidate_blob
                for token in (
                    ".exe",
                    ".dll",
                    ".elf",
                    ".jar",
                    ".js",
                    ".vbs",
                    ".ps1",
                    ".bat",
                    ".cmd",
                    ".php",
                    ".swf",
                    "executable",
                    "script",
                    "powershell",
                    "javascript",
                    "shockwave",
                    "pe signature",
                )
            ):
                return False
        if filter_ip and filter_ip not in {str(item.src_ip), str(item.dst_ip)}:
            return False
        if (
            isinstance(port_filter, int)
            and port_filter > 0
            and int(item.src_port or -1) != port_filter
            and int(item.dst_port or -1) != port_filter
        ):
            return False
        if hostname_token:
            host_blob = " ".join(
                [
                    str(item.src_ip or ""),
                    str(item.dst_ip or ""),
                    str(item.note or ""),
                    str(item.protocol or ""),
                ]
            ).lower()
            if hostname_token not in host_blob:
                return False
        if search_token:
            search_blob = " ".join(
                [
                    str(item.protocol or ""),
                    str(item.src_ip or ""),
                    str(item.dst_ip or ""),
                    str(item.src_port if item.src_port is not None else ""),
                    str(item.dst_port if item.dst_port is not None else ""),
                    str(item.note or ""),
                    str(item.bytes),
                    str(item.packets),
                ]
            ).lower()
            if search_token not in search_blob:
                return False
        return True

    def _build_requested_hashes(artifacts_in: List[FileArtifact]) -> List[Dict[str, str]]:
        if not hash_name:
            return []
        requested = str(hash_name).strip().lower()
        if not requested:
            return []
        rows: List[Dict[str, str]] = []
        seen: set[tuple[str, str, str, str, str]] = set()
        for art in artifacts_in:
            if not art.payload:
                continue
            if requested not in str(art.filename).lower():
                continue
            sha256_val = art.sha256 or hashlib.sha256(art.payload).hexdigest()
            md5_val = art.md5 or hashlib.md5(art.payload, usedforsecurity=False).hexdigest()
            key = (
                str(art.filename),
                str(art.protocol),
                str(art.packet_index),
                sha256_val,
                md5_val,
            )
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "filename": art.filename,
                    "protocol": art.protocol,
                    "src_ip": art.src_ip,
                    "dst_ip": art.dst_ip,
                    "packet_index": str(art.packet_index),
                    "sha256": sha256_val,
                    "md5": md5_val,
                    "imphash": _compute_imphash(art.payload) or "-",
                }
            )
        return rows

    if include_x509:
        artifacts, detections, errors = _append_nfs_context(
            _dedupe_artifacts(_dedupe_x509_artifacts(dpkt_summary.artifacts)),
            list(dpkt_summary.detections),
            list(dpkt_summary.errors),
            filter_ip_in=filter_ip,
        )
        artifacts, detections, errors = _append_aim_context(
            artifacts,
            detections,
            errors,
            filter_ip_in=filter_ip,
            packets_in=parse_packets,
        )
        artifacts = _reassemble_http_ranges(artifacts)
        if not (extract_name or view_name or hash_name):
            for _art in artifacts:
                if "206" in str(_art.note or ""):
                    _art.payload = None  # hashed; the bytes are not wanted
        artifacts = [a for a in artifacts if _artifact_matches_filters(a)]
        requested_hashes = _build_requested_hashes(artifacts)
        candidates = [c for c in dpkt_summary.candidates if _candidate_matches_filters(c)]
        if hash_name and not requested_hashes:
            errors.append(
                f"No payload-bearing artifacts matched -hash query: {hash_name}"
            )
        mismatches = _collect_extension_mismatches(artifacts)
        if mismatches:
            examples = "; ".join(
                f"{name} -> {ftype}" for name, ftype, _ in mismatches[:5]
            )
            detections.append(
                {
                    "severity": "high",
                    "summary": "File extension/type mismatch detected",
                    "details": f"{len(mismatches)} file(s) where extension does not match detected type. Examples: {examples}",
                    "source": "Files",
                }
            )
        exe_detection = _executable_transfer_detection(artifacts)
        if exe_detection:
            detections.append(exe_detection)
        lolbas_hits = _collect_lolbas_hits(artifacts)
        if lolbas_hits:
            tool_counts = Counter(
                _normalize_basename(hit.filename) for hit in lolbas_hits
            )
            src_counts = Counter(hit.src_ip for hit in lolbas_hits if hit.src_ip)
            dst_counts = Counter(hit.dst_ip for hit in lolbas_hits if hit.dst_ip)
            evidence = [
                f"{_normalize_basename(hit.filename)} {hit.protocol} {hit.src_ip}->{hit.dst_ip}"
                for hit in lolbas_hits[:8]
            ]
            detections.append(
                {
                    "severity": "warning",
                    "summary": "LOLBAS tooling artifacts observed",
                    "details": f"{len(lolbas_hits)} artifact(s) matched known living-off-the-land binaries.",
                    "source": "Files",
                    "top_sources": src_counts.most_common(5),
                    "top_destinations": dst_counts.most_common(5),
                    "evidence": evidence,
                    "tools": tool_counts.most_common(6),
                }
            )
        detections = _append_ot_transfer_detections(artifacts, detections)
        enriched = _build_files_enrichment(artifacts, detections)
        return FileTransferSummary(
            path=dpkt_summary.path,
            total_candidates=len(candidates),
            candidates=candidates,
            artifacts=artifacts,
            extracted=dpkt_summary.extracted,
            views=dpkt_summary.views,
            detections=detections,
            errors=errors,
            hashes=requested_hashes,
            deterministic_checks=enriched["deterministic_checks"],
            reconstruction_issues=enriched["reconstruction_issues"],
            masquerade_signals=enriched["masquerade_signals"],
            archive_abuse_signals=enriched["archive_abuse_signals"],
            exfil_signals=enriched["exfil_signals"],
            lateral_copy_clusters=enriched["lateral_copy_clusters"],
            auth_file_correlations=enriched["auth_file_correlations"],
            lineage_chains=enriched["lineage_chains"],
            incident_clusters=enriched["incident_clusters"],
            campaign_indicators=enriched["campaign_indicators"],
            benign_context=enriched["benign_context"],
        )

    artifacts, detections, errors = _append_nfs_context(
        [
            a
            for a in _dedupe_artifacts(_dedupe_x509_artifacts(dpkt_summary.artifacts))
            if a.protocol != "X509AF"
        ],
        list(dpkt_summary.detections),
        list(dpkt_summary.errors),
        filter_ip_in=filter_ip,
    )
    artifacts, detections, errors = _append_aim_context(
        artifacts,
        detections,
        errors,
        filter_ip_in=filter_ip,
        packets_in=parse_packets,
    )
    artifacts = _reassemble_http_ranges(artifacts)
    if not (extract_name or view_name or hash_name):
        for _art in artifacts:
            if "206" in str(_art.note or ""):
                _art.payload = None  # hashed; the bytes are not wanted
    artifacts = [a for a in artifacts if _artifact_matches_filters(a)]
    requested_hashes = _build_requested_hashes(artifacts)
    candidates = [c for c in dpkt_summary.candidates if _candidate_matches_filters(c)]
    if hash_name and not requested_hashes:
        errors.append(f"No payload-bearing artifacts matched -hash query: {hash_name}")
    mismatches = _collect_extension_mismatches(artifacts)
    if mismatches:
        examples = "; ".join(f"{name} -> {ftype}" for name, ftype, _ in mismatches[:5])
        detections.append(
            {
                "severity": "high",
                "summary": "File extension/type mismatch detected",
                "details": f"{len(mismatches)} file(s) where extension does not match detected type. Examples: {examples}",
                "source": "Files",
            }
        )
    exe_detection = _executable_transfer_detection(artifacts)
    if exe_detection:
        detections.append(exe_detection)
    lolbas_hits = _collect_lolbas_hits(artifacts)
    if lolbas_hits:
        tool_counts = Counter(_normalize_basename(hit.filename) for hit in lolbas_hits)
        src_counts = Counter(hit.src_ip for hit in lolbas_hits if hit.src_ip)
        dst_counts = Counter(hit.dst_ip for hit in lolbas_hits if hit.dst_ip)
        evidence = [
            f"{_normalize_basename(hit.filename)} {hit.protocol} {hit.src_ip}->{hit.dst_ip}"
            for hit in lolbas_hits[:8]
        ]
        detections.append(
            {
                "severity": "warning",
                "summary": "LOLBAS tooling artifacts observed",
                "details": f"{len(lolbas_hits)} artifact(s) matched known living-off-the-land binaries.",
                "source": "Files",
                "top_sources": src_counts.most_common(5),
                "top_destinations": dst_counts.most_common(5),
                "evidence": evidence,
                "tools": tool_counts.most_common(6),
            }
        )

    detections = _append_ot_transfer_detections(artifacts, detections)

    enriched = _build_files_enrichment(artifacts, detections)

    return FileTransferSummary(
        path=dpkt_summary.path,
        total_candidates=len(candidates),
        candidates=candidates,
        artifacts=artifacts,
        extracted=dpkt_summary.extracted,
        views=dpkt_summary.views,
        detections=detections,
        errors=errors,
        hashes=requested_hashes,
        deterministic_checks=enriched["deterministic_checks"],
        reconstruction_issues=enriched["reconstruction_issues"],
        masquerade_signals=enriched["masquerade_signals"],
        archive_abuse_signals=enriched["archive_abuse_signals"],
        exfil_signals=enriched["exfil_signals"],
        lateral_copy_clusters=enriched["lateral_copy_clusters"],
        auth_file_correlations=enriched["auth_file_correlations"],
        lineage_chains=enriched["lineage_chains"],
        incident_clusters=enriched["incident_clusters"],
        campaign_indicators=enriched["campaign_indicators"],
        benign_context=enriched["benign_context"],
    )
