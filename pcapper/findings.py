"""What a finding says, read from any analyzer's record of it.

Analyzers keep their findings as dicts or as small dataclasses, with field
names of their own. The reports (:mod:`pcapper.reporting._style`) and
``--threats``, with everything built on it, read them here, so all of them
tell a finding alike: the same title, grade, hosts, technique and evidence."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Optional

from .utils import format_ts

SEVERITIES = {4: "critical", 3: "high", 2: "warning", 1: "low", 0: "info"}

# The names an analyzer may file a part of a finding under, the first that
# holds something wins.
_TITLE = ("title", "summary", "name", "kind", "type")
_DETAIL = ("description", "details", "detail", "reason")
_SOURCE = ("src", "src_ip", "client")
_DESTINATION = ("dst", "dst_ip", "server")
_TIME = ("ts", "first_seen", "timestamp")
_TECHNIQUE = ("attack", "technique", "mitre")
# An address and nothing else: an analyzer's name (S7, IEC-104) holds digits too.
_ADDRESS_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:[:/]\d+)?$|[^@\s]+@[^@\s]+$|[a-z]+://|[0-9a-f]*:[0-9a-f:.]+(?:/\d+)?$", re.IGNORECASE)
_SOURCES = ("top_clients", "top_sources")
_DESTINATIONS = ("top_servers", "top_destinations")


@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""
    src: str = ""
    dst: str = ""
    ts: Optional[float] = None
    attack: str = ""
    evidence: list[str] = field(default_factory=list)
    more_sources: bool = False  # ``src`` is the first of several
    more_destinations: bool = False
    # Every host at either end, with how often each was seen (None: not
    # counted), where the analyzer ranked them.
    sources: list[tuple[str, Optional[int]]] = field(default_factory=list)
    destinations: list[tuple[str, Optional[int]]] = field(default_factory=list)
    relevance: str = ""  # to the analyst's hypothesis (pcapper.hypothesis)


def first(record: object, *names: str) -> object:
    """The first of the named fields that holds something."""
    for name in names:
        value = record.get(name) if isinstance(record, dict) else getattr(record, name, None)
        if value not in (None, "", [], ()):
            return value
    return None


def told_elsewhere(record: object) -> bool:
    """Whether the finding belongs to another analysis, which raises it
    itself: a report repeats it for its own reader, ``--threats`` must not.
    Dicts say so under ``from``, objects under ``told_by``."""
    return bool(record.get("from") if isinstance(record, dict) else getattr(record, "told_by", ""))


def plain(value: object, when: Callable[[float], str] = format_ts) -> str:
    """A value as an analyst would write it. Structured evidence (a dict, a
    list, bytes) reads as text: ``10.0.0.5:50111 -> 10.0.0.9:80 · method POST ·
    count 49``, not as Python source. ``when`` writes a time."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, float):
        return f"{value:.3f}".rstrip("0").rstrip(".")
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
        return ", ".join(plain(item, when) for item in items)
    if isinstance(value, dict):
        rest = dict(value)
        parts = []
        src, dst = rest.pop("src", None), rest.pop("dst", None)
        if src and dst:
            sport, dport = rest.pop("sport", None), rest.pop("dport", None)
            parts.append(f"{src}:{sport}" if sport else f"{src}")
            parts[0] += " -> " + (f"{dst}:{dport}" if dport else f"{dst}")
        elif src or dst:
            parts.append(str(src or dst))
        for key, item in rest.items():
            if item in (None, "", [], {}):
                continue
            timed = isinstance(item, float) and key in ("ts", "time", "first", "last", "first_seen", "last_seen")
            parts.append(f"{str(key).replace('_', ' ')} {when(item) if timed else plain(item, when)}")
        return " · ".join(part for part in parts if part)
    return str(value)


def is_endpoint(value: object) -> bool:
    """An IP (with or without port), MAC, prefix or URI-like address -- not an
    analyzer or category name."""
    return _ADDRESS_RE.match(str(value or "").strip()) is not None


def host_of(address: object) -> str:
    """An endpoint's address without its port."""
    text = str(address or "").strip()
    if text.startswith("["):
        return text[1:].partition("]")[0]
    return text.partition(":")[0] if text.count(":") == 1 else text


def _ranked(record: object, names: tuple[str, ...]) -> list[tuple[str, Optional[int]]]:
    values = first(record, *names)
    if not isinstance(values, (list, tuple)):
        return []
    pairs: list[tuple[str, Optional[int]]] = []
    for entry in values:
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            pairs.append((str(entry[0]), entry[1]))
        elif entry not in (None, ""):
            pairs.append((str(entry), None))
    return pairs


def _evidence(record: object, when: Callable[[float], str]) -> list[str]:
    raw = first(record, "evidence")
    if isinstance(raw, (list, tuple)):
        lines = [plain(item, when) for item in raw if str(item).strip()]
    else:
        lines = [plain(raw, when)] if raw else []
    addresses = first(record, "ip_counts", "ips")
    if isinstance(addresses, dict):
        lines.append("IPs: " + ", ".join(
            f"{ip} ({int(n or 0):,})" for ip, n in sorted(addresses.items(), key=lambda pair: -int(pair[1] or 0))))
    elif isinstance(addresses, (list, tuple)):
        lines.append("IPs: " + ", ".join(str(ip) for ip in addresses))
    artifacts = first(record, "artifacts")
    if isinstance(artifacts, (list, tuple)):
        lines += [f"artifact: {item}" for item in artifacts if str(item).strip()]
    verdicts = first(record, "vt_findings")
    if isinstance(verdicts, (list, tuple)):
        lines += [
            f"VirusTotal: {item.get('domain') or item.get('target', '-')} "
            f"malicious {item.get('malicious', 0)} / suspicious {item.get('suspicious', 0)} / "
            f"harmless {item.get('harmless', 0)}" + (f" {item['report_url']}" if item.get("report_url") else "")
            for item in verdicts if isinstance(item, dict)
        ]
    return lines


def read(record: object, when: Callable[[float], str] = format_ts) -> Finding:
    """The finding an analyzer's anomaly object or detection dict tells of (a
    bare string is an informational finding titled by the string). Its texts
    are as captured: a caller that prints them escapes and redacts them."""
    if isinstance(record, str):
        return Finding(severity="info", title=record)
    detail = first(record, *_DETAIL)
    src, dst = first(record, *_SOURCE), first(record, *_DESTINATION)
    # Many analyzers file their own name under "source" ("Files", "OT/ICS");
    # it names an endpoint only when it looks like an address.
    if src is None and is_endpoint(first(record, "source")):
        src = first(record, "source")
    if dst is None and is_endpoint(first(record, "destination")):
        dst = first(record, "destination")
    sources, destinations = _ranked(record, _SOURCES), _ranked(record, _DESTINATIONS)
    more_sources = more_destinations = False
    if src is None and sources:
        src, more_sources = sources[0][0], len(sources) > 1
    if dst is None and destinations:
        # Two-way evidence ranks the same host first on both sides: the flow
        # runs to the first destination that is not the source.
        others = [host for host, _n in destinations if host != str(src)]
        if others:
            dst, more_destinations = others[0], len(others) > 1
        if {host for host, _n in destinations} == {str(src), str(dst)}:
            more_sources = False  # two hosts, both ways
    try:
        seen: Optional[float] = float(first(record, *_TIME) or 0.0)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        seen = None
    return Finding(
        severity=str(first(record, "severity", "level") or "info"),
        title=str(first(record, *_TITLE) or "Finding"),
        detail="" if detail is None else plain(detail, when),
        src="" if src is None else str(src),
        dst="" if dst is None else str(dst),
        ts=seen or None,
        attack=str(first(record, *_TECHNIQUE) or ""),
        evidence=_evidence(record, when),
        more_sources=more_sources,
        more_destinations=more_destinations,
        sources=sources,
        destinations=destinations,
    )
