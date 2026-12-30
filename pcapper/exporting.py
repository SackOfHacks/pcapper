"""The results of a run as JSON (everything), CSV and SQLite (tables with
fixed columns: findings, files, changes to devices, a host's timeline, other
artifacts, hosts)."""

from __future__ import annotations

import csv
import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, NamedTuple

from .attack import technique
from .coloring import severity_rank
from .findings import read
from .hypothesis import annotate
from .utils import (
    format_ts,
    open_private,
    output_redaction_enabled,
    restrict_dir_permissions,
    safe_float,
    safe_write_text,
    to_serializable,
)
from .verdict_summary import summarize


@dataclass
class ExportBundle:
    path: Path
    summaries: dict[str, Any]
    limited_to: str = ""  # what -ip, --bpf and a window of time left of the capture


def _ensure_parent(path: Path) -> None:
    restrict_dir_permissions(path.parent)


def _detections_of(summary: Any) -> list[dict[str, Any]]:
    """Return the ``detections`` list of a summary object, or []."""
    detections = getattr(summary, "detections", None)
    if isinstance(detections, list):
        return [d for d in detections if isinstance(d, dict)]
    return []


def export_json(bundle: ExportBundle, output_path: Path) -> None:
    _ensure_parent(output_path)
    redact = output_redaction_enabled()
    summaries_payload: dict[str, Any] = {}
    for name, summary in bundle.summaries.items():
        exported = summaries_payload[name] = to_serializable(summary, redact=redact)
        for kind in ("detections", "anomalies"):
            if isinstance(exported, dict) and isinstance(exported.get(kind), list):
                exported[kind] = [annotate(item) if isinstance(item, dict) else item for item in exported[kind]]
    verdict_summaries = {name: summarize(rows) for name, summary in bundle.summaries.items() if (rows := _detections_of(summary))}
    payload: dict[str, Any] = {
        "path": str(bundle.path),
        **({"limited_to": bundle.limited_to} if bundle.limited_to else {}),
        "summaries": summaries_payload,
    }
    if verdict_summaries:
        payload["verdict_summary"] = to_serializable(verdict_summaries, redact=redact)
    safe_write_text(
        output_path,
        json.dumps(payload, indent=2),
        encoding="utf-8",
        context="export_json",
    )


def _csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in a recovered string.

    A cell starting with ``=``, ``+``, ``-``, ``@``, one of them in full width
    or a control character is evaluated as a formula by Excel and LibreOffice
    (OWASP CSV injection).
    Values here come off the wire — a hostname or URL an adversary chose — so
    a leading apostrophe forces them to be read as text.
    """
    if isinstance(value, str):
        stripped = value.lstrip(" ")
        if stripped and stripped[0] in "=+-@\t\r\n\uff1d\uff0b\uff0d\uff20":
            return "'" + value
    return value


def _plain(value: Any) -> Any:
    """What every format can hold: a name from the wire need not be valid
    Unicode, nor a number fit into the 64 bits of SQLite's."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    return str(value) if isinstance(value, int) and not -(1 << 63) <= value < 1 << 63 else value


def _time(value: object) -> str:
    ts = safe_float(value)
    return "" if ts is None else format_ts(ts)


def _texts(value: object) -> str:
    return " | ".join(str(item) for item in value) if isinstance(value, (list, tuple, set)) else str(value or "")


_GRADES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")  # as the reports write them


def _finding(record: Any) -> dict[str, Any]:
    found = read(record)
    ident = found.attack.split()[0].rstrip(";,") if found.attack else ""
    known = technique(ident) if ident else None
    return {
        "source": (record.get("source") if isinstance(record, dict) else "") or "", "severity": _GRADES[severity_rank(found.severity)], "title": found.title, "detail": found.detail,
        "src": _texts([host for host, _count in found.sources]) or found.src, "dst": _texts([host for host, _count in found.destinations]) or found.dst,
        "time": _time(found.ts), "technique": ident, "technique_name": known.name if known else "", "evidence": _texts(found.evidence),
    }


def _file(item: Any) -> dict[str, Any]:
    return {
        "time": _time(item.ts), "packet": item.packet_index, "protocol": item.protocol, "src": item.src_ip, "dst": item.dst_ip, "filename": item.filename,
        "file_type": item.file_type, "size_bytes": item.size_bytes, "sha256": item.sha256 or "", "md5": item.md5 or "", "hostname": item.hostname or "",
        "content_type": item.content_type or "", "note": item.note or "",
    }


def _change(act: Any) -> dict[str, Any]:
    return {"time": _time(act.ts), "packet": act.packet, "protocol": act.protocol, "client": act.src, "device": act.dst, "action": act.action,
            "detail": act.detail, "outcome": act.outcome}


def _event(event: Any) -> dict[str, Any]:
    return {"time": _time(event.ts), "last": _time(event.last), "category": event.category, "what": event.what, "direction": "from" if event.inbound else "to",
            "peer": event.peer, "detail": event.detail, "count": event.count, "packet": event.packet or "", "finding": event.finding}


def _artifact(item: Any) -> dict[str, Any]:
    if isinstance(item, str):
        return {"time": "", "kind": "", "detail": item, "src": "", "dst": ""}
    return {"time": _time(getattr(item, "ts", None)), "kind": str(getattr(item, "kind", "") or ""), "detail": str(getattr(item, "detail", "") or ""),
            "src": str(getattr(item, "src", "") or ""), "dst": str(getattr(item, "dst", "") or "")}


def _host(host: Any) -> dict[str, Any]:
    ports = [f"{port.port}/{str(port.protocol).lower()} {port.service or ''}".strip() + (f" ({port.software})" if port.software else "")
             for port in getattr(host, "open_ports", None) or []]
    return {
        "ip": host.ip, "macs": _texts(host.mac_addresses), "hostnames": _texts(host.hostnames), "operating_system": host.operating_system,
        "os_evidence": _texts(host.os_evidence), "packets_sent": host.packets_sent, "packets_recv": host.packets_recv, "bytes_sent": host.bytes_sent,
        "bytes_recv": host.bytes_recv, "first_seen": _time(host.first_seen), "last_seen": _time(host.last_seen), "open_ports": _texts(ports),
    }


class _Table(NamedTuple):
    name: str
    columns: tuple[str, ...]
    records: Callable[[Any], Iterator[Any]]  # of one report's summary
    row: Callable[[Any], dict[str, Any]]


def _listed(*names: str, fits: Callable[[Any], bool] = lambda item: True) -> Callable[[Any], Iterator[Any]]:
    """What a summary has in lists of these names."""
    def records(summary: Any) -> Iterator[Any]:
        for name in names:
            values = getattr(summary, name, None)
            if isinstance(values, list):
                yield from (item for item in values if fits(item))
    return records


def _is(*fields: str) -> Callable[[Any], bool]:
    return lambda item: all(hasattr(item, name) for name in fields)


_IS_FILE = _is("filename", "sha256", "packet_index")
_TABLES = (
    _Table("detections", ("source", "severity", "title", "detail", "src", "dst", "time", "technique", "technique_name", "evidence"),
           _listed("detections", "anomalies", fits=lambda item: isinstance(item, dict) or hasattr(item, "severity")), _finding),
    _Table("files", ("time", "packet", "protocol", "src", "dst", "filename", "file_type", "size_bytes", "sha256", "md5", "hostname", "content_type", "note"),
           _listed("artifacts", fits=_IS_FILE), _file),
    _Table("changes", ("time", "packet", "protocol", "client", "device", "action", "detail", "outcome"),
           _listed("actions", fits=_is("action", "outcome", "packet")), _change),
    _Table("events", ("time", "last", "category", "what", "direction", "peer", "detail", "count", "packet", "finding"),
           _listed("events", fits=_is("what", "inbound", "category")), _event),
    _Table("artifacts", ("time", "kind", "detail", "src", "dst"), _listed("artifacts", fits=lambda item: not _IS_FILE(item)), _artifact),
    _Table("hosts", ("ip", "macs", "hostnames", "operating_system", "os_evidence", "packets_sent", "packets_recv", "bytes_sent", "bytes_recv", "first_seen",
                     "last_seen", "open_ports"), _listed("hosts", fits=_is("ip", "mac_addresses", "open_ports")), _host),
)


def _rows(bundle: ExportBundle, table: _Table) -> Iterator[tuple[dict[str, Any], Any]]:
    """Each row of a table, and the record it was made from."""
    redact = output_redaction_enabled()
    for module, summary in bundle.summaries.items():
        for part in summary if isinstance(summary, list) else [summary]:
            for record in table.records(part):
                row = {"capture": str(bundle.path), "module": module, **to_serializable(table.row(record), redact=redact)}
                yield {name: _plain(value) for name, value in row.items()}, record


def export_csv(bundle: ExportBundle, output_path: Path) -> None:
    """The findings into ``output_path``, every other table that has rows
    into a file beside it: results.csv, results_files.csv ..."""
    _ensure_parent(output_path)
    for table in _TABLES:
        rows = [row for row, _record in _rows(bundle, table)]
        if table.name != "detections" and not rows:
            continue
        target = output_path if table.name == "detections" else output_path.with_name(f"{output_path.stem}_{table.name}{output_path.suffix or '.csv'}")
        with open_private(target, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=("capture", "module", *table.columns))
            writer.writeheader()
            writer.writerows({key: _csv_safe(value) for key, value in row.items()} for row in rows)


def export_sqlite(bundle: ExportBundle, output_path: Path) -> None:
    """The same tables; ``data`` of a finding is all of it, as JSON."""
    _ensure_parent(output_path)
    if output_path.is_dir():
        raise ValueError(f"SQLite export path is a directory: {output_path}")
    redact = output_redaction_enabled()
    fd, temp_name = tempfile.mkstemp(prefix=f".{output_path.name}.", suffix=".tmp", dir=output_path.parent)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        conn = sqlite3.connect(str(temp_path))
        try:
            for table in _TABLES:
                columns = ("capture", "module", *table.columns, *(("data",) if table.name == "detections" else ()))
                conn.execute(f"CREATE TABLE {table.name} ({', '.join(columns)})")
                rows = [{**row, "data": json.dumps(to_serializable(record, redact=redact))} if table.name == "detections" else row
                        for row, record in _rows(bundle, table)]
                conn.executemany(f"INSERT INTO {table.name} VALUES ({', '.join('?' * len(columns))})", [[row[name] for name in columns] for row in rows])
            conn.commit()
        finally:
            conn.close()
        os.replace(temp_path, output_path)
    finally:
        temp_path.unlink(missing_ok=True)
