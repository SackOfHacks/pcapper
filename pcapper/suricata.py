"""Suricata over the capture, its alerts as findings (``--suricata``).

Suricata runs as a program of its own, with the rules it is configured with or
given, and writes what it saw to an ``eve.json``: one event a line. Its alerts
become one finding per signature, graded by the rule's own priority; the other
events (DNS, HTTP, TLS ...) are only counted, pcapper has reports of its own
for them."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import attack
from .capture_parts import capture_parts
from .coloring import severity_rank
from .fifo_feed import FeedRegistry, FifoFeed, can_feed, start_part_feeds
from .pcap_cache import capture_hashes, forget_part_hooks
from .utils import env_int, executable_path_warnings, find_program, is_gzip_file, limit_note, open_capture_file, plural, safe_float


def _env_seconds(name: str, default: float) -> float:
    value = safe_float(os.getenv(name)) or 0.0
    return value if value > 0 else default


VERSION_TIMEOUT_SECONDS = _env_seconds("PCAPPER_SURICATA_VERSION_TIMEOUT", 8.0)
SCAN_TIMEOUT_SECONDS = _env_seconds("PCAPPER_SURICATA_SCAN_TIMEOUT", 900.0)
EVE_MAX_LINES = env_int("PCAPPER_SURICATA_EVE_MAX_LINES", 1_000_000, minimum=1)
EVE_MAX_LINE_BYTES = env_int("PCAPPER_SURICATA_EVE_MAX_LINE_BYTES", 1_000_000, minimum=1024)

# A rule's priority, 1 the highest (doc/userguide/rules/meta.rst): 1 is what
# classification.config gives trojans and gained privileges, 2 what it gives
# leaks and "potentially bad" traffic, 3 the miscellaneous.
_GRADES = {1: "high", 2: "warning", 3: "low"}
_EXAMPLES = 5


@dataclass(frozen=True)
class SuricataSummary:
    path: Path
    scanned: bool  # whether Suricata read the capture to its end
    alert_count: int
    event_counts: Counter[str]  # by type, the alerts among them
    engine: dict[str, object]
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None  # of the alerts
    last_seen: Optional[float] = None


@dataclass
class _Signature:
    name: str
    sid: str
    grade: str
    category: str
    technique: str
    count: int = 0
    sources: Counter[str] = field(default_factory=Counter)
    destinations: Counter[str] = field(default_factory=Counter)
    examples: list[tuple[float, str]] = field(default_factory=list)  # the earliest


def _event_time(event: dict[str, object]) -> float:
    try:
        return datetime.strptime(str(event.get("timestamp")), "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (ValueError, OverflowError, OSError):
        return 0.0


def _ranked(counts: Counter[str]) -> list[tuple[str, int]]:
    """Most seen first, equals by name: Suricata's threads write their events
    in an order that differs from run to run."""
    return sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))


class EveReader:
    """What one or several eve.json files (the parts of a split capture) say."""

    def __init__(self, types: Iterable[str] = (), only: Iterable[str] = (), suppressed: Iterable[str] = ()) -> None:
        self.types, self.only, self.suppressed = set(types), set(only), set(suppressed)
        self.signatures: dict[tuple[str, str], _Signature] = {}
        self.event_counts: Counter[str] = Counter()
        self.errors: list[str] = []
        self.first: Optional[float] = None
        self.last: Optional[float] = None

    def read(self, path: Path) -> None:
        lines = overlong = broken = 0
        with path.open("rb") as handle:
            for raw in handle:
                if not raw.strip():
                    continue
                lines += 1
                if lines > EVE_MAX_LINES:
                    self.errors.append(limit_note(EVE_MAX_LINES, "events", "PCAPPER_SURICATA_EVE_MAX_LINES", "only the first were read"))
                    break
                if len(raw) > EVE_MAX_LINE_BYTES:
                    overlong += 1
                    continue
                try:
                    event = json.loads(raw)
                except (ValueError, RecursionError):
                    event = None
                if isinstance(event, dict):
                    self._event(event)
                else:
                    broken += 1
        if overlong:
            self.errors.append(f"{plural(overlong, 'event')} longer than {EVE_MAX_LINE_BYTES:,} bytes left out (PCAPPER_SURICATA_EVE_MAX_LINE_BYTES).")
        if broken:
            self.errors.append(f"{plural(broken, 'line')} of eve.json could not be read.")

    def _event(self, event: dict[str, object]) -> None:
        kind = str(event.get("event_type") or "").lower()
        if not kind or (self.types and kind not in self.types):
            return
        alert = event.get("alert")
        if kind == "alert" and isinstance(alert, dict):
            sid = str(alert.get("signature_id") or "")
            if (self.only and sid not in self.only) or sid in self.suppressed:
                return
            self._alert(event, alert, sid)
        self.event_counts[kind] += 1

    def _alert(self, event: dict[str, object], alert: dict[str, object], sid: str) -> None:
        name = str(alert.get("signature") or "").strip() or f"Rule {sid or 'without a name'}"
        found = self.signatures.get((sid, name))
        if found is None:
            tags = alert.get("metadata")
            tags = tags if isinstance(tags, dict) else {}
            found = self.signatures[(sid, name)] = _Signature(
                name, sid, _grade(alert.get("severity"), tags), str(alert.get("category") or "").strip(), _technique(tags))
        found.count += 1
        src, dst = str(event.get("src_ip") or ""), str(event.get("dest_ip") or "")
        if src:
            found.sources[src] += 1
        if dst:
            found.destinations[dst] += 1
        ts = _event_time(event)
        if ts:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)
        flow = " -> ".join(f"{ip}:{port}" if port else ip for ip, port in (
            (src or "?", event.get("src_port")), (dst or "?", event.get("dest_port"))))
        text = " ".join(filter(None, (
            f"packet {event['pcap_cnt']}" if event.get("pcap_cnt") else "", flow, str(event.get("proto") or ""),
            "(blocked)" if alert.get("action") == "blocked" else "")))
        found.examples = sorted({*found.examples, (ts, text)})[:_EXAMPLES]

    def findings(self) -> list[dict[str, object]]:
        out = []
        for signature in sorted(self.signatures.values(), key=lambda s: (-severity_rank(s.grade), -s.count, s.name)):
            row: dict[str, object] = {
                "severity": signature.grade,
                "summary": signature.name,
                "details": ", ".join(filter(None, (
                    plural(signature.count, "alert"), signature.category, f"rule {signature.sid}" if signature.sid else ""))),
                "sid": signature.sid,
                "count": signature.count,
                "top_sources": _ranked(signature.sources),
                "top_destinations": _ranked(signature.destinations),
                "evidence": [text for _ts, text in signature.examples],
            }
            if signature.examples and signature.examples[0][0]:
                row["ts"] = signature.examples[0][0]
            if signature.technique:
                row["attack"] = signature.technique
            out.append(row)
        return out


def _tag(tags: dict[str, object], key: str) -> str:
    """A rule's metadata tag; eve.json gives a list for each key."""
    value = tags.get(key)
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value or "").strip()


def _grade(priority: object, tags: dict[str, object]) -> str:
    # Emerging Threats' "Critical": the end system is likely compromised.
    if _tag(tags, "signature_severity").lower() == "critical":
        return "critical"
    try:
        return _GRADES.get(int(priority), "info")  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return "info"


def _technique(tags: dict[str, object]) -> str:
    """The technique the rule's author named, where ATT&CK still has it."""
    named = attack.current_id(_tag(tags, "mitre_technique_id"))
    return named if named and attack.technique(named) else ""


# Suricata runs started on a copy of the run's read (pcapper.fifo_feed), by
# (capture, rules, config), until the --suricata step takes theirs.
_FEEDS = FeedRegistry()


def _binary() -> Optional[str]:
    configured = os.environ.get("PCAPPER_SURICATA_BIN", "").strip()
    if not configured:
        return find_program("suricata")
    program = Path(configured).expanduser()
    return str(program) if program.is_file() else None


def _feed_key(path: Path, rules_path: Optional[Path], config_path: Optional[Path]) -> tuple:
    from .pcap_cache import _path_key

    return (str(_path_key(path)), str(rules_path or ""), str(config_path or ""))


def _command(program: str, source: str, output: Path, rules_path: Optional[Path], config_path: Optional[Path]) -> list[str]:
    command = [program, "-r", source, "-l", str(output)]
    if config_path is not None:
        command += ["-c", str(config_path)]
    if rules_path is not None:
        command += ["-S", str(rules_path)]
    return command


def start_suricata_feed(path: Path, rules_path: Optional[Path] = None, config_path: Optional[Path] = None) -> bool:
    """Start Suricata on a copy of the read the run makes of ``path`` -- one
    Suricata per part of a split capture, as Suricata scans them, each started
    when the read nears its part. Off unless PCAPPER_SURICATA_FEED=1:
    Suricata's results depend on the pace it is fed at -- fed slower than it
    reads a file (a run whose own analyses set the pace), it raises fewer
    alerts (asprox_24hr fed at 1 MB/s: 4,580 alerts, from the file 4,698).
    True when the feeds are set up."""
    program = _binary()
    if os.environ.get("PCAPPER_SURICATA_FEED", "0") != "1" or not program:
        return False

    def _start_command(source: str, workdir: Path) -> list[str]:
        (workdir / "out").mkdir()
        return _command(program, source, workdir / "out", rules_path, config_path)

    def _start(file: Path) -> None:
        key = _feed_key(file, rules_path, config_path)
        if key in _FEEDS or not can_feed(file):
            return
        try:
            _FEEDS.add(key, FifoFeed(file, _start_command, timeout=SCAN_TIMEOUT_SECONDS, name="suricata"))
        except Exception:  # noqa: BLE001 - Suricata then reads the file itself
            return

    start_part_feeds(path, _start)
    return True


def discard_suricata_feeds(path: Optional[Path] = None) -> None:
    """Stop the feeds no Suricata step took up (one capture's, or all)."""
    if path is None:
        _FEEDS.discard()
        return
    for part in capture_parts(path):
        _FEEDS.discard(_feed_key(part, None, None)[0])
    forget_part_hooks(path)


# Free space an inflated copy of a capture leaves on the temporary disk.
_INFLATE_DISK_RESERVE = 1 << 30
_INFLATE_CHECK_BYTES = 64 << 20


def _inflate_to(path: Path, target: Path) -> None:
    """Write the inflated bytes of a gzip-compressed capture to ``target``,
    stopping before the disk is full: gzip packs up to 1,000 to 1, so a few MB
    of capture can ask for all of it."""
    with open_capture_file(path) as source, open(target, "wb") as out:
        written = next_check = 0
        while chunk := source.read(1 << 20):
            due = written >= next_check
            if due:  # reads may be short: a threshold, not a multiple
                next_check = written + _INFLATE_CHECK_BYTES
            if due and shutil.disk_usage(target.parent).free < _INFLATE_DISK_RESERVE:
                raise OSError(
                    f"{path.name} inflates to more than the temporary disk can hold "
                    f"(stopped after {written >> 20} MB)"
                )
            out.write(chunk)
            written += len(chunk)


def _version(program: str) -> str:
    for option in ("--build-info", "-V"):
        try:
            run = subprocess.run(
                [program, option], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                errors="replace", check=False, timeout=VERSION_TIMEOUT_SECONDS)
        except (OSError, subprocess.SubprocessError):
            continue
        said = (run.stdout or run.stderr or "").strip()
        if said:
            return said.splitlines()[0].strip().removeprefix("This is ")
    return ""


def _scan(
    program: str, path: Path, reader: EveReader, rules_path: Optional[Path], config_path: Optional[Path]
) -> tuple[Optional[int], str]:
    """Run Suricata over one capture file and read its events: its exit code
    (None: it did not end) and what went wrong ("")."""
    feed: Optional[FifoFeed] = None
    try:
        with tempfile.TemporaryDirectory(prefix="pcapper-suricata-") as folder:
            output = Path(folder)
            feed = _FEEDS.take(_feed_key(path, rules_path, config_path))
            fed = feed.result() if feed is not None else None  # it ran on a copy of the run's read
            if feed is not None and fed is not None:
                output = feed.workdir / "out"
                code, said, complaint = fed[:3]
            else:
                source = path
                if is_gzip_file(path):  # Suricata reads no gzip: it scans an inflated copy
                    source = output / "capture.inflated"
                    _inflate_to(path, source)
                run = subprocess.run(
                    _command(program, str(source), output, rules_path, config_path), stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", check=False,
                    timeout=SCAN_TIMEOUT_SECONDS)
                code, said, complaint = run.returncode, run.stdout, run.stderr
            if code != 0:
                last = (complaint or said or "").strip().splitlines()[-1:]
                return code, f"Suricata ended with exit code {code}" + (f": {last[0]}" if last else ".")
            if not (output / "eve.json").exists():
                return code, "Suricata wrote no eve.json: its configuration must enable the eve-log output."
            reader.read(output / "eve.json")
            return code, ""
    except subprocess.TimeoutExpired:
        return None, f"Suricata did not finish within {SCAN_TIMEOUT_SECONDS:,.0f} s (PCAPPER_SURICATA_SCAN_TIMEOUT)."
    except Exception as exc:  # noqa: BLE001 - reported
        return None, f"Suricata could not scan the capture: {type(exc).__name__}: {exc}"
    finally:
        if feed is not None:
            feed.close()  # its work directory: the FIFO and the eve.json read above


def analyze_suricata(
    path: Path,
    show_status: bool = True,
    rules_path: Optional[Path] = None,
    config_path: Optional[Path] = None,
    eve_types: Optional[set[str]] = None,
    suppress_sid: Optional[set[str]] = None,
    only_sid: Optional[set[str]] = None,
) -> SuricataSummary:
    """Scan a capture with Suricata; a split one part by part, since Suricata
    reads one file a run: a connection across two parts is two to it."""
    del show_status  # Suricata's own run reports no progress
    reader = EveReader(eve_types or (), only_sid or (), suppress_sid or ())
    program = _binary()
    if program is None:
        return SuricataSummary(path, False, 0, Counter(), {}, [], [
            "Suricata was not found: install it on the PATH, or name the program in PCAPPER_SURICATA_BIN."])
    errors = [f"The Suricata program {warning}" for warning in executable_path_warnings(Path(program))]
    engine: dict[str, object] = {"version": _version(program)}
    for name, file in (("rules", rules_path), ("configuration", config_path)):
        if file is not None:
            engine[name] = file.name
    if rules_path is not None:
        try:
            engine["rules_written"] = datetime.fromtimestamp(rules_path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d")
        except OSError:
            pass
    parts = capture_parts(path)
    if len(parts) > 1:
        engine["parts"] = len(parts)
    scanned = True
    for index, part in enumerate(parts):
        code, problem = _scan(program, part, reader, rules_path, config_path)
        if problem:
            scanned = False
            errors.append(f"part {index:03d}: {problem}" if len(parts) > 1 else problem)
    # After the scan: hashed by the read that fed Suricata, or the run's own.
    engine["sha256"] = capture_hashes(path)[0] or ""
    return SuricataSummary(
        path=path,
        scanned=scanned,
        alert_count=sum(signature.count for signature in reader.signatures.values()),
        event_counts=Counter(dict(_ranked(reader.event_counts))),
        engine=engine,
        detections=reader.findings(),
        errors=errors + reader.errors,
        first_seen=reader.first,
        last_seen=reader.last,
    )
