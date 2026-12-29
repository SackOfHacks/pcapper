"""Rendered output for --files: every file seen crossing the wire (HTTP, FTP,
TFTP, SMB, NFS, mail, OT protocols ...) with its type, size, flow and host,
programs and disguised files first, each with its hash. -hash adds MD5 and the
import hash, -view the content, -extract writes files to disk."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Iterable

from ..coloring import danger_bg, orange
from ..file_types import EXECUTABLE_FILE_TYPES, SCRIPT_FILE_TYPES, disguise
from ..files import FileArtifact, FileTransferSummary, is_partial_artifact
from ..utils import decode_payload, hexdump
from . import _style as st
from ._common import _verbose_output, set_verbose_output
from ._kv import counter_line, findings_for

# What the server sent in place of the file, which the row is named after.
_ERROR_PAGE_RE = re.compile(r"HTTP(?:/2)? (\d{3}) [^(]*\(not the requested file\)")


def _error_status(item: FileArtifact) -> str:
    found = _ERROR_PAGE_RE.match(str(item.note or ""))
    return found.group(1) if found else ""


def _disguised(item: FileArtifact) -> bool:
    return not _error_status(item) and bool(item.encoding or disguise(item.filename, item.file_type, item.content_type or ""))


def _rank(item: FileArtifact) -> int:
    return 0 if item.file_type in EXECUTABLE_FILE_TYPES else 1 if _disguised(item) or item.file_type in SCRIPT_FILE_TYPES else 2


def _rows_of(summary: FileTransferSummary) -> list[tuple[FileArtifact, int]]:
    """(file, how often), programs, disguised files and scripts first. Several
    captures list the same transfer once, with a count."""
    if not st.is_rollup(summary):
        rows = [(item, 1) for item in summary.artifacts]
    else:
        counts: Counter[tuple] = Counter()
        first: dict[tuple, FileArtifact] = {}
        for item in summary.artifacts:
            key = (item.protocol, item.filename, item.file_type, item.src_ip, item.dst_ip, item.hostname, item.content_type,
                   item.note, item.size_bytes, item.sha256)
            counts[key] += 1
            first.setdefault(key, item)
        rows = [(first[key], times) for key, times in counts.items()]
    return sorted(rows, key=lambda row: (_rank(row[0]), row[0].packet_index))


def _file_table(rows: list[tuple[FileArtifact, int]]) -> list[str]:
    detailed = st.verbose()
    cells, hashes = [], []
    for item, times in rows:
        name, kind, partial = item.filename, item.file_type, is_partial_artifact(item)
        if kind in EXECUTABLE_FILE_TYPES:
            name, kind = danger_bg(name), orange(kind)
        elif _disguised(item):
            name = st.bad(name)
        elif kind in SCRIPT_FILE_TYPES or kind == "BINARY" and not partial:
            name = orange(name)
        if partial:
            kind += f" {st.caution('partial')}"
        elif status := _error_status(item):
            kind += f" {st.dim(f'({status} page)')}"
        cells.append([
            item.packet_index, item.protocol, name + (st.dim(f" ×{times}") if times > 1 else ""), kind,
            st.size(item.size_bytes) if item.size_bytes is not None else "-", st.flow(item.src_ip, item.dst_ip),
            item.hostname or "-", *([item.content_type or "-", str(item.note or "-")] if detailed else []),
        ])
        # The hash whole, since it is the pivot, and whether it can be one: a
        # piece of a file hashes as nothing anyone else has seen.
        remark = "  (part of the file: not an IOC)" if partial else ""
        lines = [f"sha256 {item.sha256}{remark}"] if item.sha256 else []
        if item.decoded_sha256:
            lines.append(f"decoded sha256 {item.decoded_sha256}  ({item.encoding})")
        hashes.append("\n".join(lines))
    return st.table(
        ["Packet", "Proto", "Filename", "Type", "Size", "Flow", "Host"] + (["Content type", "Note"] if detailed else []),
        cells, align="rllllll", widths=(None, None, 34, None, None, 30, 26), max_rows=12, noun="file", beneath=hashes,
    )


def _hash_table(items: Iterable[FileArtifact]) -> list[str]:
    distinct = {item.sha256: item for item in reversed(list(items)) if item.sha256}
    return st.table(
        ["Filename", "Type", "Size", "MD5", "SHA-256"],
        [[item.filename, item.file_type, st.size(item.size_bytes or 0), item.md5 or "-", item.sha256]
         for item in reversed(list(distinct.values()))],
        max_rows=None, noun="file",
    )


def _view_lines(views: Iterable[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for item in views:
        payload = item.get("payload")
        if not isinstance(payload, (bytes, bytearray)):
            continue
        size = st.dim(f"({st.plural(item.get('size'), 'byte')})")
        lines.append(f"  {st.strong(str(item.get('filename', '')))} {size}")
        if item.get("raw"):
            lines.append(decode_payload(bytes(payload), encoding="latin-1") or st.dim("  <no printable text>"))
        else:
            lines.append(hexdump(bytes(payload)))
    return lines


def render_files_summary(
    summary: FileTransferSummary, verbose: bool = False, show_hashes: bool = False, hash_filter: str | None = None,
) -> str:
    previous = _verbose_output()
    set_verbose_output(verbose or previous)
    try:
        return _render(summary, show_hashes, str(hash_filter or "").strip().lower())
    finally:
        set_verbose_output(previous)


def _render(summary: FileTransferSummary, show_hashes: bool, hash_filter: str) -> str:
    rep = st.Report("Files", summary.path)
    findings = findings_for(summary)
    artifacts = list(summary.artifacts)
    if not artifacts and not st.material(findings):
        return rep.absent("file transfers", summary.errors)
    programs = sum(1 for item in artifacts if item.file_type in EXECUTABLE_FILE_TYPES)
    scripts = sum(1 for item in artifacts if item.file_type in SCRIPT_FILE_TYPES)
    disguised = sum(1 for item in artifacts if _disguised(item))
    partial = sum(1 for item in artifacts if is_partial_artifact(item))
    severity, text = st.verdict(findings, high="file activity to investigate", medium="file activity to review",
                                clean=st.join(["no findings", st.plural(len(artifacts), "file")]))
    rep.headline(severity, text, st.join([
        st.plural(len(artifacts), "file"),
        st.bad(st.plural(programs, "program")) if programs else "",
        st.caution(st.plural(scripts, "script")) if scripts else "",
        st.bad(f"{st.count(disguised)} hidden or disguised") if disguised else "",
        st.caution(f"{st.count(partial)} incomplete") if partial else "",
        f"{st.count(len(summary.extracted))} extracted" if summary.extracted else "",
        st.top(Counter(item.protocol for item in artifacts), 5),
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rows = _rows_of(summary)
    if len(rows) < len(artifacts):
        rep.note("MERGED", f"{st.plural(len(artifacts) - len(rows), 'duplicate row')} collapsed; counts are shown as ×N")
    if hash_filter:
        rows = [row for row in rows if hash_filter in row[0].filename.lower()]
    rep.section("Files", _file_table(rows))
    if show_hashes and not hash_filter:
        rep.section("Hashes", _hash_table(artifacts))
    rep.section("Requested hashes", st.table(
        ["Filename", "Proto", "Packet", "SHA-256", "MD5", "Imphash", "Flow"],
        [[row["filename"], row["protocol"], row["packet_index"], row["sha256"], row["md5"], row["imphash"],
          st.flow(row["src_ip"], row["dst_ip"])] for row in summary.hashes], max_rows=None,
    ))
    rep.section("Extracted", st.bullets([st.good(str(path)) for path in summary.extracted], max_items=None))
    raw = any(view.get("raw") for view in summary.views)
    rep.section("File view (raw text)" if raw else "File view (hex)", _view_lines(summary.views))
    rep.section("Endpoints", st.kv([
        counter_line("Sources", Counter(item.src_ip for item in artifacts if item.src_ip), None),
        counter_line("Destinations", Counter(item.dst_ip for item in artifacts if item.dst_ip), None),
        counter_line("Filenames", Counter(item.filename for item in artifacts), None),
    ]), detail=True)

    # The file in hand, then the sessions that carried them.
    lead = next((item for item, _times in rows if item.sha256), None)
    protocols = Counter(item.protocol.lower() for item in artifacts)
    flags = {"smtp": "email", "pop3": "email", "imap": "email", "smb1": "smb", "smb2": "smb"}
    flags.update((name, name) for name in ("http", "http2", "ftp", "nfs", "aim", "dnp3", "mms", "s7", "cip", "bacnet"))
    sessions = next((f"--{flags[name]}" for name, _count in protocols.most_common() if name in flags), "")
    rep.chain(
        (f'--files -extract "{lead.filename}"', "write it to disk (-view shows it, -hash hashes it)") if lead else None,
        ("--malware", "what the programs did next") if programs else None,
        (sessions, "the sessions that carried them") if sessions else None,
    )
    return rep.render()
