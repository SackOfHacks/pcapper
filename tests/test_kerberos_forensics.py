"""What ``--kerberos`` says: who asked which KDC for what and whether he got it,
where tickets were shown, and as findings only what the messages prove."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional

import pytest
from auth_talk import (
    AES128, AES256, KRBTGT, RC4, REALM, ap_req, as_rep, as_req, change_reply, change_request, krb_error, record, spnego, tgs_rep, tgs_req, ticket,
)
from ot_talk import CLIENT, DEVICE, OTHER, T0, save, tcp, udp
from smb_talk import logon_reply, smb2

from pcapper import kerberos
from pcapper.kerberos import KerberosAnalysis, analyze_kerberos
from pcapper.reporting import render_kerberos_summary, set_verbose_output

KDC, FILES, SQL = DEVICE, "cifs/fs01.corp.example", "MSSQLSvc/db0{}.corp.example:1433"
SALTED = [(AES256, f"{REALM}bob"), (RC4, "")]
Said = Iterable[tuple[str, bytes]]


def _read(folder: Path, *conversations: list, name: str = "talk.pcap") -> KerberosAnalysis:
    return analyze_kerberos(save(folder, *conversations, name=name), show_status=False)


def _asked(said: Said, *, client: str = CLIENT, at: float = T0, sport: int = 40_000) -> list:
    return udp(88, said, client=client, device=KDC, at=at, sport=sport)


def _logon(user: str = "bob", *, granted: bool = True, error: int = 24, etype: int = AES256, mark: int = 1, given: Optional[bytes] = None) -> list[tuple[str, bytes]]:
    """A client that proves its password, and the KDC's answer."""
    return [("c", as_req(user, sealed_with=etype, mark=mark)), ("d", as_rep(user, given or ticket(mark=mark), etype) if granted else krb_error(error))]


def _service(service: str, etype: int = AES256, *, mark: int = 50, shown: Optional[bytes] = None, user: str = "bob", nonce: int = 2) -> list[tuple[str, bytes]]:
    return [("c", tgs_req(service, shown or ticket(), nonce=nonce)), ("d", tgs_rep(user, ticket(service, etype, mark=mark)))]


def _told(summary: KerberosAnalysis) -> dict[str, dict]:
    return {str(item["summary"]): item for item in summary.detections}


# --- what was asked and answered -----------------------------------------------------
def test_a_logon_and_its_tickets(tmp_path: Path) -> None:
    said = [("c", as_req("bob")), ("d", krb_error(25, offers=SALTED)), *_logon(), *_service(FILES)]
    summary = _read(tmp_path, _asked(said))
    (row,) = summary.logons  # that the client is told to prove itself first belongs to the logon
    assert (row.account, row.client, row.kdc, row.proof, row.encryption) == (f"bob@{REALM}", CLIENT, KDC, "password", "AES256")
    assert (row.granted_count, row.refused_count, row.asked_count) == (1, 0, 1)
    (got,) = summary.tickets
    assert (got.account, got.service, got.encryption, got.granted_count) == (f"bob@{REALM}", FILES, "AES256", 1)
    assert dict(summary.kdcs) == {KDC: 3} and dict(summary.message_counts) == {"AS-REQ": 2, "KRB-ERROR": 1, "AS-REP": 1, "TGS-REQ": 1, "TGS-REP": 1}
    assert summary.accounts() == [(f"bob@{REALM}", CLIENT, KDC, T0)] and dict(summary.realms) == {REALM: 2}
    assert summary.detections == [] and summary.errors == []


def test_over_tcp_in_pieces_it_says_the_same(tmp_path: Path) -> None:
    request, answer = record(as_req("bob", sealed_with=AES256)), record(as_rep("bob"))
    summary = _read(tmp_path, tcp(88, [("c", request[:3]), ("c", request[3:90]), ("c", request[90:]), ("d", answer[:200]), ("d", answer[200:])]))
    assert [(row.account, row.granted_count) for row in summary.logons] == [(f"bob@{REALM}", 1)]
    assert [row.packet for row in summary.exchanges] == [4]  # where the request begins


def test_what_was_sent_twice_counts_once(tmp_path: Path) -> None:
    asked, answer = _logon()
    summary = _read(tmp_path, _asked([asked, asked, answer]))
    assert summary.logons[0].granted_count == 1 and summary.message_counts["AS-REQ"] == 2


def test_an_answer_names_the_client_though_the_request_is_missing(tmp_path: Path) -> None:
    summary = _read(tmp_path, _asked([("d", as_rep("bob"))]))
    (row,) = summary.logons
    assert (row.client, row.kdc, row.account, row.granted_count) == (CLIENT, KDC, f"bob@{REALM}", 1)


def test_no_answer_is_no_refusal(tmp_path: Path) -> None:
    summary = _read(tmp_path, _asked([("c", as_req("bob", sealed_with=AES256))]))
    assert (summary.logons[0].unanswered_count, summary.logons[0].refused_count) == (1, 0)
    assert summary.exchanges[0].outcome == "no answer captured" and summary.accounts() == []


def test_the_realm_is_written_as_the_kdc_writes_it(tmp_path: Path) -> None:
    """Windows may ask for "CORP" first; both are one account."""
    said = [("c", as_req("bob", realm="CORP")), ("d", krb_error(25, offers=SALTED)), ("c", as_req("bob", sealed_with=AES256, realm="CORP")), ("d", as_rep("bob"))]
    assert [row.account for row in _read(tmp_path, _asked(said)).logons] == [f"bob@{REALM}"]


def test_other_traffic_on_the_port_is_no_kerberos(tmp_path: Path) -> None:
    summary = _read(tmp_path, udp(88, [("c", b"\x6a\x20 no Kerberos"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")]), tcp(88, [("c", b"GET / HTTP/1.1\r\n\r\n")]))
    assert not summary.message_counts and not summary.kdcs and not summary.detections
    assert "no Kerberos traffic" in render_kerberos_summary(summary)


def test_the_kdcs_clock_against_the_captures(tmp_path: Path) -> None:
    summary = _read(tmp_path, _asked([("c", as_req("bob", sealed_with=AES256)), ("d", krb_error(37, clock=T0 + 901))]))
    assert [(row.kdc, row.average_offset) for row in summary.clocks] == [(KDC, 900.0)] and summary.logons[0].reasons == {"clocks too far apart": 1}
    assert summary.detections == []  # a wrong clock is no refused password
    assert "ahead of the capture's" in render_kerberos_summary(summary)


def test_a_change_of_the_password(tmp_path: Path) -> None:
    given = ticket("kadmin/changepw", mark=9)
    said = _asked([("c", as_req("bob", sealed_with=AES256, service="kadmin/changepw")), ("d", as_rep("bob", given))])
    summary = _read(tmp_path, said, udp(464, [("c", change_request(given)), ("d", change_reply())], at=T0 + 5))
    assert [(row.kind, row.account, row.outcome) for row in summary.exchanges] == [
        ("password change", f"bob@{REALM}", "granted"), ("password change", f"bob@{REALM}", "answered (sealed)")]
    text = render_kerberos_summary(summary)
    assert "Password changes" in text and "ticket for it" in text and "new password sent" in text and "1 client -> 1 KDC" in text


def test_a_ticket_shown_to_a_service_names_the_account(tmp_path: Path) -> None:
    given = ticket(FILES, mark=50)
    setup = smb2(1, bytes(24) + spnego(ap_req(given)), session=0x11)
    smb = tcp(445, [("c", b"\0" + len(setup).to_bytes(3, "big") + setup), ("d", b"\0\0\0\x48" + logon_reply())], at=T0 + 20, device=OTHER)
    summary = _read(tmp_path, _asked([*_logon(), *_service(FILES)]), smb)
    (use,) = summary.uses
    assert (use.account, use.client, use.server, use.port, use.carrier, use.service) == (f"bob@{REALM}", CLIENT, OTHER, 445, "SMB", FILES)
    assert (use.accepted_count, use.refused_count) == (1, 0) and summary.detections == []
    assert [server for _account, _host, server, _ts in summary.accounts()] == [KDC, OTHER]


# --- what the messages prove ----------------------------------------------------------
def test_ordinary_tickets_of_computers_are_no_finding(tmp_path: Path) -> None:
    services = ["host/ws01.corp.example", "ldap/dc01.corp.example/CORP.EXAMPLE", "cifs/dc01.corp.example", "WS01$", KRBTGT]
    said = [pair for at, service in enumerate(services) for pair in _service(service, RC4, mark=60 + at, nonce=10 + at)]
    assert _read(tmp_path, _asked([*_logon(), *said])).detections == []


def test_a_wrong_password_is_a_refused_logon(tmp_path: Path) -> None:
    item = _told(_read(tmp_path, _asked([*_logon(granted=False), *_logon(mark=2)])))["Kerberos logon refused"]
    assert (item["severity"], item["src"], item["dst"], item["details"]) == ("low", CLIENT, KDC, "bob: wrong password")


def test_many_passwords_for_one_account(tmp_path: Path) -> None:
    said = [pair for mark in range(1, 13) for pair in _logon(granted=False, mark=mark)]
    summary = _read(tmp_path, _asked([*said, *_logon(mark=20)]))
    (item,) = summary.detections
    assert (item["summary"], item["severity"], item["attack"]) == ("Kerberos password guessing, one accepted", "critical", "T1110.001")
    assert (item["src"], item["dst"], item["ts"], item["packet"]) == (CLIENT, KDC, T0, 1)
    assert str(item["details"]).startswith("let in as bob; 13 logons as bob: 12 refused, 1 accepted")


def test_one_password_for_many_accounts(tmp_path: Path) -> None:
    said = [pair for at, user in enumerate(("ann", "ben", "cat", "dan", "eve", "fay", "ANN")) for pair in _logon(user, granted=False, mark=at + 1)]
    (item,) = _read(tmp_path, _asked(said)).detections
    assert (item["summary"], item["severity"], item["attack"]) == ("Kerberos password spraying", "high", "T1110.003")
    assert "6 accounts" in str(item["details"]) and "ann" in str(item["details"])


def test_names_tried_without_a_password(tmp_path: Path) -> None:
    said = [pair for name in ("a1", "a2", "a3", "a4", "a5") for pair in (("c", as_req(name)), ("d", krb_error(6)))]
    (item,) = _read(tmp_path, _asked([*said, ("c", as_req("bob")), ("d", krb_error(25, offers=SALTED))])).detections
    assert (item["summary"], item["severity"], item["attack"], item["src"]) == ("Account names tried over Kerberos", "warning", "T1087.002", CLIENT)
    assert "5 unknown (a1, a2, a3" in str(item["details"]) and "1 there (bob)" in str(item["details"])


@pytest.mark.parametrize("etypes, severity", [((AES256, AES128, RC4), "warning"), ((RC4,), "high")])
def test_a_ticket_without_pre_authentication(tmp_path: Path, etypes: tuple[int, ...], severity: str) -> None:
    summary = _read(tmp_path, _asked([("c", as_req("bob", etypes=etypes)), ("d", as_rep("bob", etype=etypes[-1]))]))
    item = _told(summary)["Ticket issued without pre-authentication"]
    assert (item["severity"], item["attack"], item["src"], item["dst"]) == (severity, "T1558.004", CLIENT, KDC)
    assert str(item["details"]).startswith("bob: ") and "no use of the ticket captured" in str(item["details"])
    (hit,) = summary.guessable
    assert (hit.kind, hit.mode, hit.accepted) == ("reply", 18200, True)


def test_the_owner_of_an_account_without_pre_authentication_uses_the_ticket(tmp_path: Path) -> None:
    item = _told(_read(tmp_path, _asked([("c", as_req("bob")), ("d", as_rep("bob")), *_service(FILES)])))["Ticket issued without pre-authentication"]
    assert item["severity"] == "low" and "attack" not in item


def test_tickets_under_rc4_for_several_services_of_people(tmp_path: Path) -> None:
    said = [pair for at in range(3) for pair in _service(SQL.format(at), RC4, mark=60 + at, nonce=10 + at)]
    (item,) = _read(tmp_path, _asked([*_logon(), *said])).detections
    assert (item["summary"], item["severity"], item["attack"]) == ("Service tickets collected for guessing", "high", "T1558.003")
    assert (item["src"], item["dst"]) == (CLIENT, KDC) and "bob took 3 tickets under RC4" in str(item["details"]) and SQL.format(0) in str(item["details"])


def test_few_tickets_under_aes_are_no_finding_and_one_under_rc4_a_weakness(tmp_path: Path) -> None:
    aes = [pair for at in range(3) for pair in _service(SQL.format(at), AES256, mark=60 + at, nonce=10 + at)]
    assert _read(tmp_path, _asked([*_logon(), *aes]), name="aes.pcap").detections == []
    (item,) = _read(tmp_path, _asked([*_logon(), *_service(SQL.format(1), RC4)]), name="rc4.pcap").detections
    assert (item["summary"], item["severity"]) == ("Service ticket under RC4 or DES", "low") and "attack" not in item


def test_many_tickets_under_aes_within_a_minute(tmp_path: Path) -> None:
    said = [pair for at in range(10) for pair in _service(f"MSSQLSvc/db{at:02}.corp.example", AES256, mark=60 + at, nonce=10 + at)]
    (item,) = _read(tmp_path, _asked([*_logon(), *said])).detections
    assert (item["summary"], item["severity"]) == ("Service tickets collected for guessing", "warning") and "10 tickets" in str(item["details"])


def _moved(mark: int, *, forwarded: bool = False) -> list:
    """bob's ticket for the file server, issued to one host, shown by another."""
    given = ticket(FILES, mark=50)
    asked = [("c", tgs_req(FILES, ticket(), options=0x60810000 if forwarded else 0x40810000)), ("d", tgs_rep("bob", given))]
    setup = smb2(1, bytes(24) + spnego(ap_req(given, mark=mark)))
    shown = [("c", b"\0" + len(setup).to_bytes(3, "big") + setup), ("d", b"\0\0\0\x48" + logon_reply())]
    own = smb2(1, bytes(24) + spnego(ap_req(given, mark=1)))
    return [_asked([*_logon(), *asked]), tcp(445, [("c", b"\0" + len(own).to_bytes(3, "big") + own), ("d", b"\0\0\0\x48" + logon_reply())], device="10.0.0.20", at=T0 + 10),
            tcp(445, shown, client=OTHER, device="10.0.0.20", at=T0 + 60, sport=40_001)]


def test_a_ticket_that_another_host_uses(tmp_path: Path) -> None:
    (item,) = _read(tmp_path, *_moved(mark=2)).detections
    assert (item["summary"], item["attack"], item["src"], item["severity"]) == ("Ticket used by another host", "T1550.003", OTHER, "warning")
    assert f"the ticket of bob@{REALM} for {FILES} was issued to {CLIENT}" in str(item["details"])


def test_a_ticket_that_a_proxy_or_a_trusted_server_passes_on_is_none(tmp_path: Path) -> None:
    assert _read(tmp_path, *_moved(mark=1), name="proxy.pcap").detections == []  # the very same proof, not a new one
    assert _read(tmp_path, *_moved(mark=2, forwarded=True), name="forwarded.pcap").detections == []


def test_a_ticket_granting_ticket_that_the_kdc_does_not_make(tmp_path: Path) -> None:
    forged = ticket(etype=RC4, mark=99)
    said = [*_logon(), ("c", tgs_req(FILES, forged, nonce=5)), ("d", tgs_rep("administrator", ticket(FILES, mark=70)))]
    (item,) = _read(tmp_path, _asked(said)).detections
    assert (item["summary"], item["severity"], item["attack"], item["src"]) == ("Forged ticket-granting ticket", "high", "T1558.001", CLIENT)
    assert "under RC4, while the KDC seals its own with AES256" in str(item["details"])


def test_a_logon_with_the_rc4_key_where_aes_was_offered(tmp_path: Path) -> None:
    said = [("c", as_req("bob")), ("d", krb_error(25, offers=SALTED)), *_logon(etype=RC4)]
    (item,) = _read(tmp_path, _asked(said)).detections
    assert (item["summary"], item["severity"], item["attack"]) == ("RC4 logon though the KDC offered AES", "high", "T1550.002")


def test_a_client_that_offers_rc4_only(tmp_path: Path) -> None:
    def asked(etypes: tuple[int, ...]) -> list:
        return _asked([("c", as_req("bob", sealed_with=RC4, etypes=etypes)), ("d", as_rep("bob", etype=RC4))])

    (item,) = _read(tmp_path, asked((RC4,)), name="tool.pcap").detections
    assert (item["summary"], item["severity"], item["attack"]) == ("Logon that offers RC4 only", "warning", "T1550.002")
    assert _read(tmp_path, asked((RC4, -133, -128, 3, 1)), name="xp.pcap").detections == []  # Windows XP has nothing else


def test_an_account_that_the_kdc_knows_by_rc4_only(tmp_path: Path) -> None:
    (item,) = _read(tmp_path, _asked([("c", as_req("bob")), ("d", krb_error(25, offers=[(RC4, "")])), *_logon(etype=RC4)])).detections
    assert (item["summary"], item["severity"], item["dst"]) == ("Account without AES keys", "low", KDC) and str(item["details"]).startswith("bob: ")


def test_a_kdc_that_answers_a_public_address(tmp_path: Path) -> None:
    (item,) = _read(tmp_path, _asked(_logon(), client="93.184.216.34")).detections
    assert (item["summary"], item["severity"], item["src"], item["dst"]) == ("KDC answers the internet", "warning", "93.184.216.34", KDC)


# --- for --creds, damage, limits, the look --------------------------------------------------
def test_what_can_be_guessed_is_told_once_for_each_password(tmp_path: Path) -> None:
    said = [*_logon(mark=1), *_logon(mark=2), *_logon(granted=False, mark=3), *_logon("ws01$", mark=4)]
    hits = _read(tmp_path, _asked(said)).guessable
    assert [(hit.account, hit.kind, hit.mode, hit.accepted) for hit in hits] == [(f"bob@{REALM}", "timestamp", 19900, True), (f"bob@{REALM}", "timestamp", 19900, False)]


def test_creds_lists_the_logons_and_calls_an_ordinary_one_low(tmp_path: Path) -> None:
    from pcapper.creds import analyze_creds

    said = [*_logon("administrator"), *_logon("ann", granted=False, mark=2), ("c", as_req("bob")), ("d", as_rep("bob", etype=RC4))]
    summary = analyze_creds(save(tmp_path, _asked(said)), show_status=False)
    assert [(hit.username, hit.kind, hit.outcome, hit.evidence) for hit in summary.hits] == [
        (f"administrator@{REALM}", "Kerberos Timestamp", "ok", "offline-crackable: hashcat -m 19900"),
        (f"ann@{REALM}", "Kerberos Timestamp", "failed", "offline-crackable: hashcat -m 19900"),
        (f"bob@{REALM}", "Kerberos AS-REP", "ok", "offline-crackable: hashcat -m 18200")]
    assert {(item["summary"], item["severity"]) for item in summary.detections} == {("Logon that can be guessed offline", "low")}


def test_accounts_used_on_a_compromised_host(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from pcapper.compromised import _accounts

    summary = _read(tmp_path, _asked([*_logon(), *_logon("ws01$", mark=2), *_logon("ann", granted=False, mark=3)]))
    rows = _accounts([], [SimpleNamespace(ip=CLIENT)], summary.accounts())  # type: ignore[list-item]
    assert [(row.account, row.host, row.protocols, row.servers) for row in rows] == [(f"bob@{REALM}", CLIENT, ("Kerberos",), (KDC,))]


def test_a_damaged_message_gives_what_it_holds_and_no_more(tmp_path: Path) -> None:
    whole = as_rep("bob")
    summary = _read(tmp_path, _asked([("c", as_req("bob", sealed_with=AES256)), ("d", whole[: len(whole) // 2])]))
    assert [(row.account, row.granted_count) for row in summary.logons] == [(f"bob@{REALM}", 1)] and summary.errors == []


def test_two_captures_of_one_domain_as_one(tmp_path: Path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    said = [("c", as_req("bob", sealed_with=AES256)), ("d", krb_error(24, clock=T0 + 301)), *_logon(mark=2), *_service(FILES)]
    both = merge_generic_rollup_summaries([_read(tmp_path, _asked(said, at=T0 + at), name=f"{at}.pcap") for at in (0, 0.5)])
    assert [(row.account, row.granted_count, row.refused_count, row.first_seen) for row in both.logons] == [(f"bob@{REALM}", 2, 2, T0)]
    assert [(row.service, row.granted_count) for row in both.tickets] == [(FILES, 2)] and dict(both.kdcs) == {KDC: 6}
    assert [round(row.average_offset) for row in both.clocks] == [300]  # not added up


def test_a_limit_that_was_reached_is_told(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kerberos, "MAX_EXCHANGES", 1)
    summary = _read(tmp_path, _asked([*_logon(), *_service(FILES)]))
    assert len(summary.exchanges) == 1 and any("PCAPPER_MAX_KERBEROS_EXCHANGES" in error for error in summary.errors)
    assert summary.tickets[0].granted_count == 1  # the tables count on


def test_the_report(tmp_path: Path) -> None:
    summary = _read(tmp_path, _asked([*_logon(granted=False), *_logon(mark=2), *_service(FILES), *_logon("ws01$", mark=3)]))
    text = render_kerberos_summary(summary)
    assert f"realm {REALM}" in text and "1 user and 1 computer got tickets" in text
    assert "wrong password" in text and FILES in text and f"--hostdetails -ip {CLIENT}" in text and "--creds" in text
    assert max(map(len, text.splitlines())) <= 120 and "Requests" not in text
    set_verbose_output(True)
    assert "Requests" in render_kerberos_summary(summary) and f"bob@{REALM}" in render_kerberos_summary(summary)


def test_the_realm_that_a_kdc_names_in_a_refusal(tmp_path) -> None:
    """A scanner asks for a made-up realm; the refusal has the KDC's own."""
    summary = _read(tmp_path, _asked([("c", as_req("bob", realm="NOT.HERE")), ("d", krb_error(60))]))
    assert dict(summary.realms) == {REALM.upper(): 1}
    assert not _read(tmp_path, _asked([("c", as_req("bob")), ("d", krb_error(6))]), name="own.pcap").realms  # it may only repeat what it was asked


def _of_its_own(mark: int = 1, *, other: Optional[bytes] = None, service: str = "bob") -> list[tuple[str, bytes]]:
    """A ticket of bob's for bob, sealed with the key of the one he shows."""
    own = ticket(mark=mark)
    return [("c", tgs_req(service, own, other=other or own)), ("d", tgs_rep("bob", ticket(service, mark=90)))]


def test_the_hash_behind_a_certificate(tmp_path: Path) -> None:
    """The ticket for oneself holds the account's NT hash, if it was opened with a certificate."""
    by_certificate = [("c", as_req("bob", certificate=True)), ("d", as_rep("bob", ticket(mark=1)))]
    summary = _read(tmp_path, _asked([*by_certificate, *_of_its_own()]))
    row = _told(summary)["NT hash asked for with a certificate"]
    assert (row["severity"], row["src"], row["dst"], row["attack"]) == ("high", CLIENT, KDC, "T1649") and "bob" in str(row["details"])
    assert any("(user-to-user)" in got.service for got in summary.tickets)


def test_a_ticket_for_oneself_after_a_password_or_an_unknown_logon(tmp_path: Path) -> None:
    assert "NT hash asked for with a certificate" not in _told(_read(tmp_path, _asked([*_logon(mark=1), *_of_its_own()])))
    assert "Account took a ticket for itself" not in _told(_read(tmp_path, _asked([*_logon(mark=1), *_of_its_own()]), name="password.pcap"))
    alone = _told(_read(tmp_path, _asked(_of_its_own()), name="alone.pcap"))
    assert alone["Account took a ticket for itself"]["severity"] == "warning"
    remote = _of_its_own(other=ticket(mark=77))  # another one's ticket: what Remote Desktop does
    assert not {"NT hash asked for with a certificate", "Account took a ticket for itself"} & _told(_read(tmp_path, _asked(remote), name="rdp.pcap")).keys()
