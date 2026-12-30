"""The findings of all reports by ATT&CK tactic and technique.

A finding that tells what somebody did names its technique itself; here they
stand in the order of the two matrices, with who did it and to whom. A finding
without one is a weakness and stays out, and so do those of LOW and INFO. Two
techniques name what could be done rather than what was (a password that others
could read, a device that the internet reaches): these openings stand apart.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Optional

from .attack import tactics, technique, version
from .coloring import severity_rank
from .findings import host_of
from .ioc import analyze_iocs
from .ips import analyze_ips
from .pcap_cache import PcapMeta
from .rollup import record_digests, rollup_path, union_count
from .threats import ThreatSummary, analyze_threats
from .utils import fan_out, is_public_ip, safe_float
from .verdict_summary import OPENINGS

# Both matrices in one row, as an intrusion goes on. Evasion is the ICS name of
# what Enterprise calls Stealth and Defense Impairment.
KILL_CHAIN = (
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Stealth", "Defense Impairment",
    "Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impair Process Control",
    "Inhibit Response Function", "Impact",
)
_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_MEDIUM = 2


@dataclass(frozen=True)
class MappedFinding:
    """A finding under one of its techniques."""

    technique_id: str
    severity: str
    title: str
    detail: str
    source: str  # the report that tells of it
    by: tuple[str, ...] = ()  # who did it
    on: tuple[str, ...] = ()  # to whom
    ts: Optional[float] = None


@dataclass(frozen=True)
class TechniqueUse:
    technique_id: str
    technique: str
    framework: str  # "enterprise" or "ics"
    tactics: tuple[str, ...]
    severity: str
    findings: tuple[MappedFinding, ...]

    @property
    def is_opening(self) -> bool:
        return self.technique_id in OPENINGS

    @property
    def by(self) -> list[str]:
        return list(dict.fromkeys(host for finding in self.findings for host in finding.by))

    @property
    def on(self) -> list[str]:
        return list(dict.fromkeys(host for finding in self.findings for host in finding.on))

    @property
    def first_seen(self) -> Optional[float]:
        return min((finding.ts for finding in self.findings if finding.ts), default=None)

    @property
    def last_seen(self) -> Optional[float]:
        return max((finding.ts for finding in self.findings if finding.ts), default=None)


@dataclass(frozen=True)
class MitreSummary:
    path: Path
    finding_count: int = 0  # of all reports, LOW included
    findings: list[MappedFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    enterprise_version: str = version("enterprise")
    ics_version: str = version("ics")
    names: dict[str, str] = field(default_factory=dict, repr=False, compare=False, metadata={"export": False})
    # Of all findings, for merging: one that several captures hold counts once.
    digests: Counter[bytes] = field(default_factory=Counter, repr=False, compare=False, metadata={"export": False})

    @property
    def uses(self) -> list[TechniqueUse]:
        """The techniques in the order of the matrices, the openings last."""
        groups: dict[str, list[MappedFinding]] = {}
        for finding in self.findings:
            groups.setdefault(finding.technique_id, []).append(finding)
        rows = []
        for tid, found in groups.items():
            known = technique(tid)
            if known is None:
                continue
            found.sort(key=lambda finding: (-severity_rank(finding.severity), finding.ts or float("inf"), finding.title))
            rows.append(TechniqueUse(tid, known.name, known.framework, tactic_names(tid), found[0].severity, tuple(found)))
        return sorted(rows, key=lambda row: (row.is_opening, KILL_CHAIN.index(row.tactics[0]), -severity_rank(row.severity), row.technique_id))

    @property
    def host_tactics(self) -> dict[str, list[str]]:
        """What was seen of each host of the network, in the order of the
        matrices: the tactics of what it did, or what was done to it by one
        from outside."""
        found: dict[str, set[str]] = {}
        for use in self.uses:
            if use.is_opening:
                continue
            for finding in use.findings:
                inside = [host for host in finding.by if not is_public_ip(host)] or [host for host in finding.on if not is_public_ip(host)]
                for host in inside:
                    found.setdefault(host, set()).add(use.tactics[0])
        rows = {host: sorted(names, key=KILL_CHAIN.index) for host, names in found.items()}
        return dict(sorted(rows.items(), key=lambda row: (-len(row[1]), row[0])))


@lru_cache(maxsize=512)
def tactic_names(technique_id: str) -> tuple[str, ...]:
    known = technique(technique_id)
    if known is None:
        return ()
    names = tactics(known.framework)
    return tuple(sorted((names[tid] for tid in known.tactic_ids), key=KILL_CHAIN.index))


def _hosts(row: dict[str, object], one: str, many: str) -> tuple[str, ...]:
    ends = [row.get(one), *(host for host, _count in row.get(many) or ())]  # type: ignore[attr-defined]
    return tuple(dict.fromkeys(host_of(str(end)) for end in ends if end))


def mapped(rows: Iterable[dict[str, object]]) -> list[MappedFinding]:
    """The findings of --threats that name a technique, once for each."""
    found = []
    for row in rows:
        if severity_rank(row.get("severity")) < _MEDIUM:
            continue
        known = (technique(tid) for tid in dict.fromkeys(_ID_RE.findall(str(row.get("attack") or ""))))
        for one in filter(None, known):
            found.append(MappedFinding(
                one.id, str(row["severity"]), str(row["summary"]), str(row.get("details") or ""), str(row.get("source", "")),
                _hosts(row, "src", "top_sources"), _hosts(row, "dst", "top_destinations"), safe_float(row.get("ts")) or None))
    return found


def _of_the_list(path: Path, ioc_file: Path, packets: list[object] | None, meta: PcapMeta | None
                 ) -> tuple[list[dict[str, object]], list[MappedFinding], list[str]]:
    """The findings about the user's own list of indicators, and what the list says of those it found."""
    try:
        summary = analyze_iocs(path, ioc_file, show_status=False, packets=packets, meta=meta)
    except Exception as exc:  # noqa: BLE001 - reported
        return [], [], [f"--ioc-file not read: {type(exc).__name__}: {exc}"]
    found = [
        MappedFinding(known.id, str(row["severity"]), "Indicator of the list seen", str(row["details"]), "IOC list", _hosts(row, "src", "top_sources"),
                      _hosts(row, "dst", "top_destinations"), safe_float(row.get("ts")) or None)
        for row in summary.detections if severity_rank(row["severity"]) >= _MEDIUM
        for known in filter(None, map(technique, _ID_RE.findall(str(row.get("attack") or ""))))]
    return summary.detections, found, list(summary.errors)


@fan_out
def analyze_mitre(
    path: Path,
    show_status: bool = True,
    ioc_file: Path | None = None,
    threat_summary: ThreatSummary | None = None,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> MitreSummary:
    threats = threat_summary or analyze_threats(path, show_status=show_status, packets=packets, meta=meta)
    more, listed, errors = _of_the_list(path, ioc_file, packets, meta) if ioc_file else ([], [], [])
    rows = [*threats.detections, *more]
    names = {ip: found[0] for ip, found in analyze_ips(path, show_status=False, packets=packets, meta=meta).ip_hostnames.items() if found}
    return MitreSummary(
        path=path,
        finding_count=len(rows),
        digests=record_digests(rows),
        findings=mapped(threats.detections) + listed,
        errors=[*threats.errors, *errors],
        first_seen=threats.first_seen,
        last_seen=threats.last_seen,
        names=names,
    )


def merge_mitre_summaries(summaries: Iterable[MitreSummary]) -> MitreSummary:
    items = list(summaries)
    count, digests = union_count(item.digests for item in items)
    return MitreSummary(
        path=rollup_path(len(items)),
        finding_count=count or sum(item.finding_count for item in items),
        digests=digests,
        findings=list(dict.fromkeys(finding for item in items for finding in item.findings)),  # captures may overlap
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
        first_seen=min((item.first_seen for item in items if item.first_seen is not None), default=None),
        last_seen=max((item.last_seen for item in items if item.last_seen is not None), default=None),
        names={ip: name for item in reversed(items) for ip, name in item.names.items()},
    )
