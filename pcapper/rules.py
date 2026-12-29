"""Rules of the user's own, applied to what the reports of a run found.

A pack is JSON or YAML: a list of rules, ``{"rules": [...]}``, or one rule. A
rule has an ``id``, a ``title`` and a ``severity`` of its own, and says under
``match`` which findings it is about: all conditions of ``all`` and, if there is
an ``any``, one of those. A condition is ``{"field", "op", "value"}``. A rule that
can't be read is left out and named: one that never matches looks the same as
nothing found."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any, Optional

from .coloring import severity_rank
from .findings import SEVERITIES, Finding, host_of, read
from .rollup import merge_records, rollup_path
from .utils import safe_read_text

FIELDS = ("source", "severity", "title", "details", "src", "dst", "host", "attack", "evidence")
_ALSO = {"summary": "title", "detail": "details", "description": "details", "technique": "attack", "mitre": "attack"}
OPERATORS = ("eq", "neq", "in", "contains", "regex", "gt", "gte", "lt", "lte")
_SHORT = {  # what "match" may hold instead of conditions
    "summary_contains": ("title", "contains"), "title_contains": ("title", "contains"), "details_contains": ("details", "contains"),
    "details_regex": ("details", "regex"), "sources": ("source", "in")}
_GRADES = {"critical": 4, "high": 3, "medium": 2, "warning": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    values: tuple[Any, ...]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str = "info"
    every: tuple[Condition, ...] = ()
    some: tuple[Condition, ...] = ()


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    title: str
    severity: str
    count: int
    sources: list[str]  # the reports that had the findings


@dataclass(frozen=True)
class RulesSummary:
    path: Path
    total_rules: int = 0
    findings_seen: int = 0
    hits: list[RuleHit] = field(default_factory=list)
    silent: list[str] = field(default_factory=list)  # the rules that matched nothing
    detections: list[dict[str, object]] = field(default_factory=list)  # a row for each match, graded by its rule
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Record:
    """One finding of a report, as the rules see it."""

    source: str
    names: frozenset[str]  # that its report goes by
    found: Finding
    raw: dict[str, Any]


# --- Reading a pack ---------------------------------------------------------


def _load_yaml(raw: str) -> Any:
    try:
        import yaml  # type: ignore
    except ImportError:
        raise ValueError("YAML needs the package PyYAML; JSON needs nothing") from None
    return yaml.safe_load(raw)


def _condition(entry: object) -> Condition:
    if not isinstance(entry, dict):
        raise ValueError(f"a condition is an object with field, op and value, not {entry!r:.40}")
    unknown = set(entry) - {"field", "op", "value"}
    if unknown or not str(entry.get("field") or "").strip():
        raise ValueError(f"a condition has field, op and value, not {', '.join(sorted(map(str, unknown)))}" if unknown
                         else "a condition names no field")
    name = str(entry["field"]).strip().lower()
    op = str(entry.get("op") or "contains").strip().lower()
    if op not in OPERATORS:
        raise ValueError(f"{op!r} is no operator ({', '.join(OPERATORS)})")
    value = entry.get("value")
    values = tuple(value) if isinstance(value, (list, tuple, set)) else (value,)
    if not values or None in values:
        raise ValueError(f"the condition on {name} has no value")
    if op == "regex":
        try:
            values = tuple(re.compile(str(one), re.IGNORECASE) for one in values)
        except re.error as exc:
            raise ValueError(f"{exc.pattern!r:.60} is no regular expression: {exc.msg}") from None
    return Condition(_ALSO.get(name, name), op, values)


def _rule(entry: dict[str, Any]) -> Rule:
    match = entry.get("match")
    if isinstance(match, str):
        match = {"title_contains": match}
    if not isinstance(match, dict) or not match:
        raise ValueError("it says nothing under match")
    if "field" in match:
        match = {"all": [match]}
    unknown = set(match) - {"all", "any", *_SHORT}
    if unknown:
        raise ValueError(f"match has {', '.join(sorted(map(str, unknown)))}, which is not known (all, any, {', '.join(_SHORT)})")
    groups = []
    for name in ("all", "any"):
        conditions = match.get(name) or []
        if not isinstance(conditions, list):
            raise ValueError(f"{name} is a list of conditions")
        groups.append([_condition(one) for one in conditions])
    groups[0] += [_condition({"field": name, "op": op, "value": match[key]}) for key, (name, op) in _SHORT.items() if key in match]
    if not groups[0] and not groups[1]:
        raise ValueError("it has no condition")
    severity = str(entry.get("severity") or "info").strip().lower()
    if severity not in _GRADES:
        raise ValueError(f"{severity!r} is no severity (critical, high, medium, low, info)")
    name = str(entry.get("id") or entry.get("rule_id") or "").strip()
    return Rule(name, str(entry.get("title") or name).strip(), SEVERITIES[_GRADES[severity]], tuple(groups[0]), tuple(groups[1]))


def load_rules(path: Path) -> tuple[list[Rule], list[str]]:
    errors: list[str] = []
    text = safe_read_text(path, encoding="utf-8-sig", error_list=errors, context="The rules")
    if errors:
        return [], errors
    try:
        data = _load_yaml(text) if path.suffix.lower() in {".yml", ".yaml"} else json.loads(text)
    except Exception as exc:  # noqa: BLE001 - whatever a parser raises
        return [], [f"The rules of {path.name} can't be read: {' '.join(str(exc).split())}."]
    if isinstance(data, dict):
        data = data["rules"] if "rules" in data else [data]
    rules: dict[str, Rule] = {}
    for number, entry in enumerate(data if isinstance(data, list) else [data], start=1):
        name = f"Rule {number}"
        try:
            if not isinstance(entry, dict):
                raise ValueError("it is no object")
            name = str(entry.get("id") or entry.get("rule_id") or "").strip()
            if not name:
                name = f"Rule {number}"
                raise ValueError("it has no id")
            if name in rules:
                raise ValueError("another one has the same id")
            rules[name] = _rule(entry)
        except ValueError as exc:
            errors.append(f"{name} is left out: {exc}.")
    if not rules and not errors:
        errors.append(f"{path.name} holds no rules.")
    return list(rules.values()), errors


# --- What they are applied to -----------------------------------------------


def _key(name: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _names_of(flag: str) -> list[str]:
    from .threats import sources

    return [source.name for source in sources() if source.flag == flag]


def collect_detections(summaries: dict[str, Any]) -> list[Record]:
    """What every report of the run found, each finding once: --threats repeats
    what the others tell, and a report may repeat one of another."""
    records: list[Record] = []
    seen: Counter[tuple] = Counter()
    for report, summary in summaries.items():
        flag = "--" + report.replace("_", "-")
        titles = _names_of(flag)
        mine: Counter[tuple] = Counter()
        for entry in [*(getattr(summary, "detections", None) or []), *(getattr(summary, "anomalies", None) or [])]:
            raw = entry if isinstance(entry, dict) else dict(vars(entry)) if hasattr(entry, "__dict__") else {}
            found = read(entry)
            identity = (found.title, found.src, found.dst, found.ts, found.detail)
            mine[identity] += 1
            if mine[identity] <= seen[identity]:
                continue
            told_by = str(raw.get("source") or "") if report == "threats" else ""
            source = told_by or (titles[0] if titles else report)
            records.append(Record(source, frozenset(map(_key, (report, source, *titles))), found, raw))
        seen |= mine
    return records


def _hosts(end: str, ranked: list[tuple[str, Optional[int]]]) -> list[str]:
    """Every host at one end, with and without a port."""
    ends = [end, *(name for name, _count in ranked)]
    return list(dict.fromkeys(text for one in ends if one for text in (one, host_of(one))))


def _of(record: Record, name: str) -> list[Any]:
    """What a field of a finding holds, one value or several."""
    found = record.found
    if name == "source":
        return [record.source]
    if name == "src":
        return _hosts(found.src, found.sources)
    if name == "dst":
        return _hosts(found.dst, found.destinations)
    if name == "host":
        return _of(record, "src") + _of(record, "dst")
    if name in ("title", "attack", "severity"):
        return [getattr(found, name)]
    if name == "details":
        return [found.detail]
    if name == "evidence":
        return list(found.evidence)
    value = record.raw.get(name)
    return list(value) if isinstance(value, (list, tuple, set)) else [] if value is None else [value]


# --- Conditions -------------------------------------------------------------


def _same(record: Record, name: str, actual: Any, wanted: Any) -> bool:
    if name == "source":
        return _key(wanted) in record.names
    if name == "severity":
        return severity_rank(actual) == _GRADES.get(str(wanted).strip().lower(), -1)
    if name == "attack":  # a technique, and those below it
        return str(actual).upper() == str(wanted).upper() or str(actual).upper().startswith(f"{str(wanted).upper()}.")
    if name in ("src", "dst", "host") and "/" in str(wanted):
        try:
            return ip_address(str(actual)) in ip_network(str(wanted), strict=False)
        except ValueError:
            return False
    return str(actual).strip().lower() == str(wanted).strip().lower()


def _number(name: str, value: Any) -> Optional[float]:
    if name == "severity":
        text = str(value).strip().lower()
        return float(_GRADES[text]) if text in _GRADES else None
    try:
        return float(str(value).replace(",", ""))
    except ValueError:
        return None


def _holds(condition: Condition, record: Record) -> bool:
    name, op = condition.field, condition.op
    actuals = _of(record, name)
    if op in ("eq", "in"):
        return any(_same(record, name, actual, wanted) for actual in actuals for wanted in condition.values)
    if op == "neq":
        return not any(_same(record, name, actual, wanted) for actual in actuals for wanted in condition.values)
    if op == "contains":
        return any(str(wanted).lower() in str(actual).lower() for actual in actuals for wanted in condition.values)
    if op == "regex":
        return any(wanted.search(str(actual)) for actual in actuals for wanted in condition.values)
    for actual in actuals:
        for wanted in condition.values:
            left, right = _number(name, actual), _number(name, wanted)
            if left is not None and right is not None and {"gt": left > right, "gte": left >= right, "lt": left < right, "lte": left <= right}[op]:
                return True
    return False


def _matches(rule: Rule, record: Record) -> bool:
    return all(_holds(one, record) for one in rule.every) and (not rule.some or any(_holds(one, record) for one in rule.some))


def _told(rule: Rule, record: Record) -> dict[str, object]:
    found = record.found
    row: dict[str, object] = {
        "severity": rule.severity, "summary": rule.title, "details": f"{record.source}: {found.title}"
        + (f": {found.detail}" if found.detail else ""),
        "src": found.src, "dst": found.dst, "ts": found.ts, "attack": found.attack, "evidence": list(found.evidence), "rule": rule.rule_id,
        "source": record.source, "from": record.source}
    return {key: value for key, value in row.items() if value not in ("", None, [])}


def apply_rules(path: Path, rules: list[Rule], records: list[Record]) -> RulesSummary:
    hits: list[RuleHit] = []
    detections: list[dict[str, object]] = []
    known = {*FIELDS, *(name for record in records for name in record.raw)}
    errors = [f"{rule.rule_id} asks for {one.field!r}, which no finding of this run has ({', '.join(FIELDS)})." for rule in rules
              for one in (*rule.every, *rule.some) if records and one.field not in known]
    for rule in rules:
        matched = [record for record in records if _matches(rule, record)]
        if matched:
            hits.append(RuleHit(rule.rule_id, rule.title, rule.severity, len(matched), list(dict.fromkeys(record.source for record in matched))))
            detections += [_told(rule, record) for record in matched]
    told = {hit.rule_id for hit in hits}
    return RulesSummary(path, len(rules), len(records), _ranked(hits), [rule.title for rule in rules if rule.rule_id not in told], detections, errors)


def _ranked(hits: Iterable[RuleHit]) -> list[RuleHit]:
    return sorted(hits, key=lambda hit: (-severity_rank(hit.severity), -hit.count, hit.rule_id))


def merge_rules_summaries(summaries: Iterable[RulesSummary]) -> RulesSummary:
    items = list(summaries)
    hits: dict[str, RuleHit] = {}
    for item in items:
        for hit in item.hits:
            have = hits.get(hit.rule_id)
            hits[hit.rule_id] = hit if have is None else replace(have, count=have.count + hit.count,
                                                                 sources=list(dict.fromkeys(have.sources + hit.sources)))
    titles = {hit.title for hit in hits.values()}
    return RulesSummary(
        path=rollup_path(len(items)),
        total_rules=max((item.total_rules for item in items), default=0),
        findings_seen=sum(item.findings_seen for item in items),
        hits=_ranked(hits.values()),
        silent=[title for title in dict.fromkeys(title for item in items for title in item.silent) if title not in titles],
        detections=merge_records([item.detections for item in items]),
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
    )
