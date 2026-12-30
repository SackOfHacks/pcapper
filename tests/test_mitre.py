"""--mitre: the findings of all reports by ATT&CK tactic and technique."""

from __future__ import annotations

from pathlib import Path

from test_review_pass3 import _hmi_polling, _reconnecting_c2

from pcapper import utils
from pcapper.mitre import MitreSummary, analyze_mitre, mapped, merge_mitre_summaries
from pcapper.reporting import render_mitre_summary

HOST, PEER, OUTSIDE = "10.0.0.5", "10.0.0.9", "93.184.216.34"


def _row(attack: str, severity: str = "high", src: str = HOST, dst: str = OUTSIDE, **more) -> dict[str, object]:
    return {"source": "HTTP", "severity": severity, "summary": f"Act {attack}", "details": "what was seen", "src": src, "dst": dst, "ts": 5.0,
            "attack": attack, **more}


def _summary(*rows: dict[str, object], name: str = "a.pcap") -> MitreSummary:
    return MitreSummary(path=Path(name), finding_count=len(rows), findings=mapped(rows), first_seen=1.0, last_seen=9.0)


def test_techniques_stand_in_the_order_of_the_matrices() -> None:
    uses = _summary(_row("T1071.001"), _row("T0816", src=HOST, dst=PEER), _row("T1046", "warning"), _row("T1190")).uses
    assert [(use.technique_id, use.tactics) for use in uses] == [
        ("T1190", ("Initial Access",)), ("T1046", ("Discovery",)), ("T1071.001", ("Command and Control",)), ("T0816", ("Inhibit Response Function",))]
    assert [use.framework for use in uses] == ["enterprise"] * 3 + ["ics"]


def test_a_finding_without_a_technique_or_of_a_low_grade_stays_out() -> None:
    summary = _summary({**_row(""), "summary": "SMB signing not required"}, _row("T1046", "low"), _row("T1046", "info"), _row("T9999"))
    assert (summary.finding_count, summary.uses) == (4, [])
    assert "4 findings, none of which names a technique" in render_mitre_summary(summary)


def test_a_finding_with_two_techniques_counts_under_both() -> None:
    (finding,) = [_row("T0859 Valid Accounts; T0886 Remote Services")]
    assert {use.technique_id for use in _summary(finding).uses} == {"T0859", "T0886"}


def test_what_the_same_technique_was_seen_doing() -> None:
    rows = [_row("T1071.001", "warning", ts=9.0), _row("T1071.001", "critical", src=PEER, ts=7.0), _row("T1071.001", dst="", top_destinations=[(PEER, 2), (OUTSIDE, 1)])]
    (use,) = _summary(*rows).uses
    assert (use.severity, len(use.findings), use.by, use.on) == ("critical", 3, [PEER, HOST], [OUTSIDE, PEER])
    assert (use.first_seen, use.last_seen) == (5.0, 9.0)


def test_an_opening_is_no_technique_in_use() -> None:
    summary = _summary(_row("T1040", src=HOST, dst=PEER), _row("T0883", src=OUTSIDE, dst=HOST))
    text = render_mitre_summary(summary)
    assert "no technique seen in use, 2 openings" in text and "Openings: nobody was seen using them" in text
    assert summary.host_tactics == {}
    assert "2 techniques of" not in text


def test_the_tactics_of_each_host() -> None:
    summary = _summary(_row("T1071.001"), _row("T1105", src=OUTSIDE, dst=HOST), _row("T1046", src=HOST, dst=PEER), _row("T1210", src=PEER, dst="10.0.0.7"))
    assert summary.host_tactics == {HOST: ["Discovery", "Command and Control"], PEER: ["Lateral Movement"]}


def test_two_captures_as_one() -> None:
    first, second = _summary(_row("T1046", "warning")), _summary(_row("T1046", "warning", src=PEER), _row("T1190"), name="b.pcap")
    merged = merge_mitre_summaries([first, second])
    assert [(use.technique_id, len(use.findings)) for use in merged.uses] == [("T1190", 1), ("T1046", 2)]
    assert merged.finding_count == 3 and "2 techniques of 2 tactics" in render_mitre_summary(merged)


def test_an_indicator_of_the_users_own_list(tmp_path) -> None:
    listed = tmp_path / "list.json"
    listed.write_text('[{"value": "93.184.216.34", "source": "team", "mitre": "T1071.001"}]', encoding="utf-8")
    utils.clear_analysis_memo()
    summary = analyze_mitre(_reconnecting_c2(tmp_path), show_status=False, ioc_file=listed)
    assert ("T1071.001", "Indicator of the list seen", "IOC list") in {(row.technique_id, row.title, row.source) for row in summary.findings}
    alone = analyze_mitre(_reconnecting_c2(tmp_path), show_status=False)
    assert summary.finding_count > alone.finding_count  # it said "2 of 1 finding name a technique"


def test_check_ins_and_polling(tmp_path) -> None:
    utils.clear_analysis_memo()
    text = render_mitre_summary(analyze_mitre(_reconnecting_c2(tmp_path), show_status=False))
    for piece in ("T1071.001 Application Layer Protocol: Web Protocols", "Command and Control", "--compromised", "192.168.10.50"):
        assert piece in text
    assert not analyze_mitre(_hmi_polling(tmp_path), show_status=False).findings
