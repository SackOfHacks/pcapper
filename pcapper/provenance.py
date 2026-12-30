"""The record of a case folder, ``case.json``: every run of pcapper for that
case, by whom, when, on which captures and with which options, and the files
it wrote, with their hashes."""

from __future__ import annotations

import hashlib
import json
import os
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from .pcap_cache import capture_hashes
from .utils import safe_write_text

RECORD = "case.json"


def files_in(folder: Path) -> dict[str, tuple[int, int]]:
    """The files of a case folder with size and time of change, but for the
    records themselves."""
    found = {}
    for place, _folders, names in os.walk(folder):
        for name in names:
            path = Path(place, name)
            inside = path.relative_to(folder).as_posix()
            if inside == RECORD or (inside.startswith("case-") and inside.endswith(".json")):
                continue
            try:
                about = path.stat()
            except OSError:
                continue
            found[inside] = about.st_size, about.st_mtime_ns
    return found


def _sha256(path: Path) -> Optional[str]:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


def _capture(path: Path) -> dict[str, object]:
    whole = os.path.abspath(path)
    try:
        about = path.stat()
    except OSError as exc:
        return {"path": whole, "error": exc.strerror or str(exc)}
    sha256, sha1 = capture_hashes(path)
    if sha256 is None:
        return {"path": whole, "size_bytes": about.st_size, "error": "could not be read whole"}
    changed = datetime.fromtimestamp(about.st_mtime, tz=timezone.utc)
    return {"path": whole, "size_bytes": about.st_size, "modified_time": changed.isoformat(), "sha256": sha256, "sha1": sha1}


def run_record(
    *, analyst: str, notes: str, version: str, argv: list[str], config_path: str, inputs: Iterable[Path], start_time: datetime, end_time: datetime,
    exit_code: Optional[int], case_dir: Path, files_before: dict[str, tuple[int, int]],
) -> dict[str, object]:
    """One run. ``files_before`` is what :func:`files_in` said before it."""
    written = {name: about for name, about in files_in(case_dir).items() if files_before.get(name) != about}
    return {
        "start_time": start_time.isoformat(), "end_time": end_time.isoformat(), "duration_seconds": (end_time - start_time).total_seconds(),
        "analyst": analyst, "notes": notes, "version": version,
        "system": f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
        "argv": argv, "working_directory": os.getcwd(), "config_path": config_path, "exit_code": exit_code,
        "inputs": [_capture(path) for path in inputs],
        "outputs": [{"path": name, "size_bytes": size, "sha256": _sha256(case_dir / name)} for name, (size, _changed) in sorted(written.items())],
    }


def add_run(case_dir: Path, case_id: str, run: dict[str, object]) -> Path:
    """Add a run to the case's record. A record that can't be read is left as
    it is, and this run gets a file of its own. The file written."""
    target = case_dir / RECORD
    runs: list[object] = []
    if target.exists():
        try:
            known = json.loads(target.read_text(encoding="utf-8"))
            # Up to 3.7 the record held the last run only.
            runs = known["runs"] if "runs" in known else [{name: value for name, value in known.items() if name != "case_id"}]
            case_id = case_id or str(known.get("case_id") or "")
        except (OSError, ValueError, TypeError, AttributeError):
            target = case_dir / datetime.now(timezone.utc).strftime("case-%Y%m%d-%H%M%S.json")
    case_id = case_id or datetime.now(timezone.utc).strftime("case-%Y%m%d-%H%M%S")
    safe_write_text(target, json.dumps({"case_id": case_id, "runs": [*runs, run]}, indent=2) + "\n", context="case record")
    return target
