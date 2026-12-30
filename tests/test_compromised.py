"""--compromised: whom the findings of all reports accuse, and of what."""

from __future__ import annotations

import random
from pathlib import Path

import pytest
from test_review_pass3 import _hmi_polling, _reconnecting_c2

from pcapper import compromised, utils
from pcapper.compromised import (
    ATTACKED,
    ATTACKER,
    INFECTED,
    CompromiseSummary,
    _accounts,
    _assess,
    _changers,
    _files,
    _outside_hosts,
    _signs,
    analyze_compromised,
    merge_compromised_summaries,
)
from pcapper.creds import CredentialHit
from pcapper.reporting import render_compromised_summary
from pcapper.verdict_summary import summarize

HOST, PEER, OUTSIDE, FAR = "10.0.0.5", "10.0.0.9", "93.184.216.34", "45.125.66.32"


def _row(attack: str, src: str = HOST, dst: str = OUTSIDE, severity: str = "high", title: str = "", **more) -> dict[str, object]:
    return {"source": "HTTP", "severity": severity, "summary": title or f"Act {attack}", "details": "what was seen", "src": src, "dst": dst,
            "ts": 1_600_000_000.0, "attack": attack, **more}


def _roles(*rows: dict[str, object]) -> dict[str, set[str]]:
    return {host: {sign.role for sign in signs} for host, signs in _signs(rows).items()}


@pytest.mark.parametrize("attack, src, dst, expected", [
    ("T1071.001", HOST, OUTSIDE, {HOST: {INFECTED}}),  # it calls out
    ("T1071.001", OUTSIDE, HOST, {HOST: {INFECTED}}),  # the same, told by the answer
    ("T1048.003", HOST, OUTSIDE, {HOST: {INFECTED}}),
    ("T1105", OUTSIDE, HOST, {HOST: {INFECTED}}),  # a program that arrives
    ("T1027.013", OUTSIDE, HOST, {HOST: {INFECTED}}),
    ("T1105", PEER, HOST, {HOST: {INFECTED}, PEER: {ATTACKER}}),  # handed on inside
    ("T1189", HOST, OUTSIDE, {HOST: {INFECTED}}),  # the victim asks for it itself
    ("T1016.001", HOST, OUTSIDE, {HOST: {INFECTED}}),
    ("T1190", HOST, OUTSIDE, {HOST: {ATTACKER}}),
    ("T1190", OUTSIDE, HOST, {HOST: {ATTACKED}}),
    ("T1210", PEER, HOST, {HOST: {ATTACKED}, PEER: {ATTACKER}}),
    ("T1046", HOST, PEER, {HOST: {ATTACKER}}),  # being looked at does no harm
    ("T1046", OUTSIDE, HOST, {}),
    ("T1557.002", HOST, PEER, {HOST: {ATTACKER}}),
    ("T1110.001", HOST, PEER, {HOST: {ATTACKER}}),
    ("T1110.001", OUTSIDE, HOST, {}),
    ("T1499.001", HOST, PEER, {HOST: {ATTACKER}}),
    ("T1040", HOST, OUTSIDE, {}),  # a password that others could read is an opening
    ("T0883", OUTSIDE, HOST, {}),
])
def test_whom_a_finding_accuses(attack, src, dst, expected) -> None:
    assert _roles(_row(attack, src, dst, source="Files" if attack == "T1105" else "HTTP")) == expected


def test_a_program_that_fetches_is_named_by_the_http_report() -> None:
    """There the host that asked comes first, in a report on files the one that sent."""
    for client in (HOST, "200.57.7.10"):
        assert _roles(_row("T1105", client, FAR)) == {client: {INFECTED}}
        assert _roles(_row("T1105", FAR, client, source="Files")) == {client: {INFECTED}}


def test_who_lends_an_address_to_somebody_in_between_is_innocent() -> None:
    """A forged segment comes under its victim's address, and a name server
    didn't give the second, forged answer."""
    code = "\n".join(path.read_text(encoding="utf-8") for path in Path(compromised.__file__).parent.glob("*.py") if path.name != "compromised.py")
    for title in compromised.DOER_UNKNOWN:
        assert f'"{title}"' in code, "a finding of another name"
        assert _roles(_row("T1557", HOST, PEER, title=title)) == {}
    assert _roles(_row("T1557", HOST, PEER, title="Gateway role taken over")) == {HOST: {ATTACKER}}


def test_a_guessed_logon_that_was_accepted_hits_the_server() -> None:
    assert _roles(_row("T1110.001", PEER, HOST, "critical")) == {PEER: {ATTACKER}, HOST: {ATTACKED}}
    assert _roles(_row("T1110.001", OUTSIDE, HOST, "critical")) == {HOST: {ATTACKED}}


def test_an_attempt_that_was_refused_leaves_the_target_alone() -> None:
    assert _roles(_row("T1190", PEER, HOST, title="Path traversal in a web request, refused")) == {PEER: {ATTACKER}}


def test_two_networks_in_public_numbers() -> None:
    assert _roles(_row("T1071.001", "200.57.7.10", FAR)) == {"200.57.7.10": {INFECTED}}
    assert _roles(_row("T1105", FAR, "200.57.7.10", source="Files")) == {"200.57.7.10": {INFECTED}}
    assert _roles(_row("T1210", "200.57.7.10", "200.57.7.11")) == {"200.57.7.10": {ATTACKER}, "200.57.7.11": {ATTACKED}}


def test_work_on_controllers_accuses_nobody_by_itself() -> None:
    engineer = {**_row("T0843", HOST, PEER), "source": "S7"}
    assert _roles(engineer) == {HOST: {""}}
    assert _roles({**engineer, "severity": "critical"}) == {HOST: {ATTACKER}, PEER: {ATTACKED}}  # TRITON, a reset to factory settings
    assert _roles({**engineer, "src": OUTSIDE}) == {PEER: {ATTACKED}}  # from the internet
    assert _roles({**engineer, "attack": "T1571"}) == {HOST: {""}}  # an OT protocol on another port is no channel of an intruder
    assert _changers([engineer]) == {HOST: [PEER]}


def test_a_changed_host_is_attacked_and_one_where_something_runs_infected() -> None:
    for attack, role in (("T1098", ATTACKED), ("T1207", ATTACKED), ("T1685.005", ATTACKED), ("T1112", ATTACKED), ("T1543.003", INFECTED), ("T1047", INFECTED),
                         ("T1569.002", INFECTED), ("T1546.003", INFECTED), ("T1570", ATTACKED)):
        assert _roles(_row(attack, PEER, HOST)) == {PEER: {ATTACKER}, HOST: {role}}, attack


def test_a_resolver_only_answers_and_a_host_that_sends_spam_is_infected() -> None:
    assert _roles(_row("T1071.004", HOST, PEER)) == {HOST: {INFECTED}} == _roles(_row("T1568", HOST, PEER))
    assert _roles(_row("T1071.004", OUTSIDE, HOST)) == {HOST: {INFECTED}}  # told by the answer
    assert _roles(_row("T1566", HOST, OUTSIDE)) == {HOST: {INFECTED}}


def test_a_program_that_fetches_something_speaks_against_its_own_host() -> None:
    for attack in ("T1059.001", "T1197", "T1105"):
        assert _roles(_row(attack, HOST, OUTSIDE)) == {HOST: {INFECTED}}, attack
    assert _roles({**_row("T1059.001", HOST, OUTSIDE), "source": "Commands"}) == {HOST: {ATTACKER}}  # a command that it sends there


def test_weaknesses_and_small_findings_say_nothing() -> None:
    assert _roles({**_row("T1071.001"), "attack": ""}, _row("T1071.001", severity="low"), _row("T1071.001", severity="info")) == {}


def test_one_grave_finding_or_two_different_ones_name_a_host() -> None:
    medium = _row("T1571", severity="warning")
    listed, single = _assess(_signs([medium, medium]), {}, [])
    assert (listed, [host.ip for host in single]) == ([], [HOST])
    listed, single = _assess(_signs([medium, _row("T1071.001", severity="warning")]), {}, [])
    assert ([host.ip for host in listed], single) == ([HOST], [])
    listed, _single = _assess(_signs([_row("T1571")]), {}, [])
    assert [(host.ip, host.severity) for host in listed] == [(HOST, "high")]


def test_the_story_is_in_order_and_holds_the_work_on_controllers() -> None:
    late, early = _row("T1071.001", ts=30.0), _row("T1105", OUTSIDE, HOST, ts=10.0)
    plant = {**_row("T0843", HOST, PEER, ts=20.0), "source": "S7"}
    (host,), _ = _assess(_signs([late, plant, early]), {HOST: "desk"}, [HOST])
    assert [(sign.ts, sign.role) for sign in host.signs] == [(10.0, INFECTED), (20.0, ""), (30.0, INFECTED)]
    assert (host.hostname, host.is_domain_controller, host.roles, host.first_seen, host.last_seen) == ("desk", True, [INFECTED], 10.0, 30.0)


def test_the_order_of_the_hosts_does_not_depend_on_the_input() -> None:
    rows = [_row("T1571", f"10.0.0.{n}", severity=grade) for n, grade in ((5, "high"), (6, "critical"), (7, "high"), (8, "high"))]
    for _ in range(5):
        random.shuffle(rows)
        assert [host.ip for host in _assess(_signs(rows), {}, ["10.0.0.8"])[0]] == ["10.0.0.6", "10.0.0.8", "10.0.0.5", "10.0.0.7"]


def test_what_is_there_to_block_and_to_look_for() -> None:
    first, second = "a" * 64, "b" * 64
    rows = [_row("T1105", OUTSIDE, HOST, evidence=[f"setup.exe: sha256 {first}, packet 9"]), _row("T1071.001", HOST, FAR), _row("T1071.001", PEER, FAR),
            _row("T1027.013", OUTSIDE, HOST, evidence=[f"x.jpg: sha256 {first}, decoded sha256 {second}, packet 12"])]
    hosts, _ = _assess(_signs(rows), {}, [])
    outside = _outside_hosts(hosts, {FAR: "c2.example"})
    assert [(row.ip, row.hostname, row.hosts) for row in outside] == [(FAR, "c2.example", (HOST, PEER)), (OUTSIDE, "", (HOST,))]
    assert set(outside[1].tactics) == {"Command and Control", "Stealth"}
    assert {(row.name, row.sha256, row.hosts) for row in _files(hosts)} == {("setup.exe", first, (HOST,)), ("x.jpg", second, (HOST,))}


def test_the_accounts_that_were_used_on_a_listed_host() -> None:
    def hit(user: str, src: str, outcome: str = "ok") -> CredentialHit:
        return CredentialHit(1, 1.0, src, PEER, 40_000, 21, "FTP", "FTP password", user, "made-up", "", outcome)

    hosts, _ = _assess(_signs([_row("T1571")]), {}, [])
    rows = _accounts([hit("ann", HOST), hit("bob", HOST, "failed"), hit("eve", "10.0.0.7"), hit("anonymous", HOST)], hosts)
    assert [(row.account, row.host, row.protocols, row.servers) for row in rows] == [("ann", HOST, ("FTP",), (PEER,))]


def test_a_client_that_checks_in_with_a_public_server(tmp_path) -> None:
    utils.clear_analysis_memo()
    summary = analyze_compromised(_reconnecting_c2(tmp_path), show_status=False)
    (host,) = summary.compromised_hosts
    assert (host.ip, host.severity, host.roles) == ("192.168.10.50", "high", [INFECTED])
    assert [row.ip for row in summary.outside_hosts] == [OUTSIDE] and summary.host_count == 1
    text = render_compromised_summary(summary)
    for piece in ("1 host looks compromised", "Regular HTTP check-ins with a public host", "Public hosts behind it", "--hostdetails -ip 192.168.10.50"):
        assert piece in text


def test_an_operators_screen_that_polls_its_controllers(tmp_path) -> None:
    utils.clear_analysis_memo()
    summary = analyze_compromised(_hmi_polling(tmp_path), show_status=False)
    assert not summary.compromised_hosts and not summary.single_signs
    assert "no host looks compromised" in render_compromised_summary(summary)


def test_signs_from_several_captures_add_up(tmp_path) -> None:
    def summary(name: str, *rows: dict[str, object]) -> CompromiseSummary:
        listed, single = _assess(_signs(rows), {HOST: "desk"}, [])
        return CompromiseSummary(path=Path(name), host_count=1, compromised_hosts=listed, single_signs=single, assessed_hosts=frozenset({HOST}))

    parts = [summary("a.pcap", _row("T1571", severity="warning")), summary("b.pcap", _row("T1071.001", severity="warning", ts=1_600_000_500.0))]
    for order in (parts, parts[::-1]):
        merged = merge_compromised_summaries(order)
        assert [(host.ip, host.hostname, len(host.signs)) for host in merged.compromised_hosts] == [(HOST, "desk", 2)]
        assert (merged.host_count, merged.single_signs) == (1, [])
    assert "1 host looks compromised" in render_compromised_summary(merged)


def test_a_capture_without_ip(tmp_path) -> None:
    path = tmp_path / "none.pcap"
    path.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    assert "no host looks compromised" in render_compromised_summary(analyze_compromised(path, show_status=False))


def test_what_a_reviewer_has_to_decide() -> None:
    rows = [_row("T1571"), _row("T1571", PEER, severity="warning"), {**_row("T1040"), "summary": "Password in clear text"}, _row("T1046", severity="warning"),
            {**_row(""), "summary": "SMB signing not required", "severity": "warning"}, {**_row(""), "summary": "Nothing much", "severity": "info"}]
    found = summarize(rows)
    assert found["total_detections"] == 6
    assert [(row["category"], row["summary"], row["severity"], row["count"]) for row in found["candidates"]] == [
        ("TP_MALICIOUS_CANDIDATE", "Act T1571", "high", 1), ("TP_HARDENING", "Password in clear text", "high", 1),
        ("TP_HARDENING", "SMB signing not required", "warning", 1), ("INCONCLUSIVE", "Act T1046", "warning", 1),
        ("INCONCLUSIVE", "Act T1571", "warning", 1), ("INCONCLUSIVE", "Nothing much", "info", 1)]
