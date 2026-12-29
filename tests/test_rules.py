"""--rules: the user's own rules, applied to the findings of a run. A rule that
can't be read is named; it never just matches nothing."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pcapper.reporting import render_rules_summary
from pcapper.rules import Record, apply_rules, collect_detections, load_rules, merge_rules_summaries

WRITTEN = {"severity": "warning", "summary": "Registers written over Modbus", "details": "register 4: 2500, unit 7", "src": "192.168.0.156:49152",
           "dst": "192.168.0.20:502", "ts": 100.0, "attack": "T0836", "evidence": ["packet 2"], "packet": 2, "count": 63}
LOOKED_UP = {"severity": "high", "summary": "Data hidden in DNS names", "details": "1,204 queries", "src": "10.0.0.5", "dst": "10.0.0.1", "ts": 50.0,
             "attack": "T1071.004"}


def _run(**reports: list) -> list[Record]:
    return collect_detections({name: SimpleNamespace(detections=rows) for name, rows in reports.items()})


def _load(folder: Path, pack: object) -> tuple[list, list[str]]:
    path = folder / "pack.json"
    path.write_text(json.dumps(pack), encoding="utf-8")
    return load_rules(path)


def _matches(folder: Path, match: object, records: list[Record] | None = None) -> list[str]:
    rules, errors = _load(folder, [{"id": "R", "match": match}])
    assert errors == []
    summary = apply_rules(Path("a.pcap"), rules, _run(modbus=[WRITTEN], dns=[LOOKED_UP]) if records is None else records)
    return [str(row["details"]).split(":")[0] for row in summary.detections]


@pytest.mark.parametrize(("match", "found"), [
    ("hidden in dns", ["DNS"]),
    ({"field": "title", "op": "eq", "value": "registers written over modbus"}, ["Modbus"]),
    ({"field": "summary", "op": "neq", "value": "Registers written over Modbus"}, ["DNS"]),
    ({"field": "details", "op": "contains", "value": ["nothing", "UNIT 7"]}, ["Modbus"]),
    ({"field": "details", "op": "regex", "value": r"^[\d,]+ queries$"}, ["DNS"]),
    ({"field": "severity", "op": "eq", "value": "medium"}, ["Modbus"]),
    ({"field": "severity", "op": "gte", "value": "medium"}, ["Modbus", "DNS"]),
    ({"field": "severity", "op": "gt", "value": "medium"}, ["DNS"]),
    ({"field": "source", "op": "in", "value": ["Modbus", "S7"]}, ["Modbus"]),
    ({"field": "source", "op": "eq", "value": "--dns"}, ["DNS"]),
    ({"field": "src", "op": "eq", "value": "192.168.0.156"}, ["Modbus"]),
    ({"field": "src", "op": "in", "value": ["192.168.0.0/16", "172.16.0.0/12"]}, ["Modbus"]),
    ({"field": "host", "op": "eq", "value": "10.0.0.1"}, ["DNS"]),
    ({"field": "attack", "op": "eq", "value": "T1071"}, ["DNS"]),
    ({"field": "attack", "op": "eq", "value": "T107"}, []),
    ({"field": "evidence", "op": "contains", "value": "packet 2"}, ["Modbus"]),
    ({"field": "count", "op": "gt", "value": 60}, ["Modbus"]),
    ({"field": "count", "op": "lte", "value": 60}, []),
    ({"sources": ["dns", "modbus"], "summary_contains": "written"}, ["Modbus"]),
    ({"all": [{"field": "severity", "op": "gte", "value": "low"}], "any": [{"field": "src", "op": "eq", "value": "10.0.0.5"},
                                                                           {"field": "dst", "op": "eq", "value": "10.0.0.9"}]}, ["DNS"]),
])
def test_what_a_rule_matches(tmp_path: Path, match: object, found: list[str]) -> None:
    assert _matches(tmp_path, match) == found


@pytest.mark.parametrize(("rule", "why"), [
    ({"title": "x", "match": "x"}, "Rule 1 is left out: it has no id."),
    ({"id": "R", "match": {}}, "R is left out: it says nothing under match."),
    ({"id": "R", "match": {"field": "src", "op": "is", "value": 1}},
     "R is left out: 'is' is no operator (eq, neq, in, contains, regex, gt, gte, lt, lte)."),
    ({"id": "R", "match": {"field": "src", "op": "regex", "value": "("}},
     "R is left out: '(' is no regular expression: missing ), unterminated subpattern."),
    ({"id": "R", "match": {"field": "src", "op": "eq"}}, "R is left out: the condition on src has no value."),
    ({"id": "R", "severity": "urgent", "match": "x"}, "R is left out: 'urgent' is no severity (critical, high, medium, low, info)."),
    ({"id": "R", "match": {"sumary_contains": "x"}},
     "R is left out: match has sumary_contains, which is not known (all, any, summary_contains, title_contains, "
     "details_contains, details_regex, sources)."),
])
def test_a_rule_that_cannot_be_read_is_named(tmp_path: Path, rule: dict, why: str) -> None:
    assert _load(tmp_path, [rule]) == ([], [why])


def test_a_pack_that_cannot_be_read(tmp_path: Path) -> None:
    (tmp_path / "pack.json").write_text("{", encoding="utf-8")
    assert "The rules of pack.json can't be read" in load_rules(tmp_path / "pack.json")[1][0]
    assert load_rules(tmp_path / "missing.json")[0] == [] and load_rules(tmp_path / "missing.json")[1]
    assert _load(tmp_path, []) == ([], ["pack.json holds no rules."])
    rules, errors = _load(tmp_path, {"rules": [{"id": "A", "match": "x"}, {"id": "A", "match": "y"}, {"id": "B", "match": "x"}]})
    assert [rule.rule_id for rule in rules] == ["A", "B"] and errors == ["A is left out: another one has the same id."]


def test_yaml(tmp_path: Path) -> None:
    pytest.importorskip("yaml")
    (tmp_path / "pack.yaml").write_text("rules:\n  - id: A\n    severity: HIGH\n    match: {field: src, op: in, value: [10.0.0.0/8]}\n",
                                        encoding="utf-8")
    rules, errors = load_rules(tmp_path / "pack.yaml")
    assert errors == [] and (rules[0].rule_id, rules[0].severity) == ("A", "high")


def test_a_finding_that_two_reports_tell_counts_once(tmp_path: Path) -> None:
    records = _run(modbus=[WRITTEN], threats=[{**WRITTEN, "source": "Modbus"}, {**LOOKED_UP, "source": "DNS"}])
    assert [record.source for record in records] == ["Modbus", "DNS"]
    assert _matches(tmp_path, {"field": "source", "op": "eq", "value": "dns"}, records) == ["DNS"]  # as --threats alone tells it, too


def test_a_field_that_no_finding_has_is_said(tmp_path: Path) -> None:
    rules, _errors = _load(tmp_path, [{"id": "R", "match": {"field": "colour", "op": "eq", "value": "red"}}])
    assert apply_rules(Path("a.pcap"), rules, _run(dns=[LOOKED_UP])).errors == [
        "R asks for 'colour', which no finding of this run has (source, severity, title, details, src, dst, host, attack, evidence)."]
    assert apply_rules(Path("a.pcap"), rules, []).errors == []  # nothing was found: no wonder


def test_the_report(tmp_path: Path) -> None:
    rules, _errors = _load(tmp_path, [{"id": "W", "title": "Written to a controller", "severity": "critical", "match": {"sources": ["modbus"]}},
                                      {"id": "N", "title": "Never", "match": "no such title"}])
    summary = apply_rules(Path("a.pcap"), rules, _run(modbus=[WRITTEN], dns=[LOOKED_UP]))
    assert summary.detections[0]["severity"] == "critical" and summary.detections[0]["src"] == "192.168.0.156:49152" and summary.silent == ["Never"]
    text = render_rules_summary(summary)
    assert "1 match of 1 rule" in text and "2 rules applied to 2 findings" in text
    assert "Written to a controller" in text and "Modbus: Registers written over Modbus: register 4: 2500" in text
    assert "nothing to judge" in render_rules_summary(apply_rules(Path("a.pcap"), rules, []))
    merged = merge_rules_summaries([summary, summary])
    assert (merged.hits[0].count, merged.total_rules, merged.findings_seen, merged.silent) == (2, 2, 4, ["Never"])
