"""What ``--ldap`` says: who logged on to a directory, what was asked and what
came back, what was changed, and as findings only what the messages prove."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

import pytest
from auth_talk import (
    add, added, ap_req, as_rep, as_req, bind, bound, contains, done, entry, equal, every, flagged, modified, modify, ntlm_challenge, ntlm_offer, ntlm_proof, present, refused,
    sasl_bind, search, spnego, tgs_rep, tgs_req, ticket,
)
from ot_talk import CLIENT, DEVICE, OTHER, T0, save, tcp, udp

from pcapper import ldap
from pcapper.ldap import LdapAnalysis, analyze_ldap
from pcapper.reporting import render_ldap_summary, set_verbose_output

BASE = "DC=corp,DC=example"
BOB, FILES = f"CN=bob,CN=Users,{BASE}", f"CN=FS01,OU=Servers,{BASE}"
PUBLIC = "93.184.216.34"
Said = Iterable[tuple[str, bytes]]
# The logon that the tests begin with, sealed by nothing: a clear-text one has findings of its own.
ANN = [("c", sasl_bind(1, "GSS-SPNEGO", ntlm_offer())), ("d", bound(1, 14) + ntlm_challenge()), ("c", sasl_bind(2, "GSS-SPNEGO", ntlm_proof("ann"))), ("d", bound(2))]


def _read(folder: Path, *conversations: list, name: str = "talk.pcap") -> LdapAnalysis:
    return analyze_ldap(save(folder, *conversations, name=name), show_status=False)


def _asked(said: Said, **ends: object) -> list:
    return tcp(389, said, **ends)  # type: ignore[arg-type]


def _one(summary: LdapAnalysis) -> dict:
    (item,) = summary.detections
    return item


# --- who logged on -----------------------------------------------------------------------
def test_logons_by_how_the_client_proved_himself(tmp_path: Path) -> None:
    given = ticket("ldap/dc01.corp.example", mark=50)
    tickets = udp(88, [("c", as_req("bob", sealed_with=18)), ("d", as_rep("bob")), ("c", tgs_req("ldap/dc01.corp.example", ticket())), ("d", tgs_rep("bob", given))])
    kerberos = [("c", sasl_bind(1, "GSS-SPNEGO", spnego(ap_req(given)))), ("d", bound(1))]
    clear, nobody = [("c", bind(1, BOB, "made-up")), ("d", refused(1))], [("c", bind(1, "", "")), ("d", bound(1))]
    summary = _read(tmp_path, tickets, _asked(ANN, at=T0 + 10), _asked(kerberos, sport=40_001, at=T0 + 20), _asked(clear, sport=40_002, at=T0 + 30), _asked(nobody, sport=40_003, at=T0 + 40))
    assert {(row.account, row.how, row.accepted_count, row.refused_count) for row in summary.logons} == {
        ("CORP\\ann", "NTLM", 1, 0), ("bob@CORP.EXAMPLE", "Kerberos", 1, 0), (BOB, "clear text", 0, 1), ("", "anonymous", 1, 0)}
    assert next(row for row in summary.logons if row.account == BOB).reasons == {"wrong password": 1}
    assert dict(summary.connections) == {"in clear text": 4} and dict(summary.servers) == {DEVICE: 10}


def test_searches_with_what_came_back(tmp_path: Path) -> None:
    looked_for = equal("sAMAccountName", "bob")
    said = [*ANN, ("c", search(3, BASE, looked_for, ["cn", "mail"])), ("d", entry(3, BOB, sAMAccountName=["bob"], objectClass=["user"]) + done(3)),
            ("c", search(4, BASE, looked_for, ["cn", "mail"])), ("d", done(4, 32)), ("c", search(5, BASE, looked_for, ["cn", "mail"]))]
    summary = _read(tmp_path, _asked(said))
    (row,) = summary.searches
    assert (row.account, row.base, row.scope, row.filter, row.attributes) == ("CORP\\ann", BASE, "sub", "(sAMAccountName=bob)", "cn, mail")
    assert (row.asked_count, row.entry_count, row.failed_count, row.unanswered_count, dict(row.reasons)) == (3, 1, 1, 1, {"no such object": 1})
    assert {kind: dict(names) for kind, names in summary.entries.items()} == {"Users": {"bob": 1}} and summary.detections == []


def test_a_long_answer_in_pieces(tmp_path: Path) -> None:
    answer = b"".join(entry(3, f"CN=u{at},{BASE}", sAMAccountName=[f"u{at}"]) for at in range(20)) + done(3)
    said = [*ANN, ("c", search(3, BASE, equal("department", "sales"))), *(("d", answer[at : at + 100]) for at in range(0, len(answer), 100))]
    summary = _read(tmp_path, _asked(said))
    assert summary.searches[0].entry_count == 20 and len(summary.entries["Users"]) == 20 and summary.message_counts["SearchResultEntry"] == 20


def test_on_a_port_of_its_own_it_is_known_by_its_first_message(tmp_path: Path) -> None:
    summary = _read(tmp_path, tcp(3890, [("c", bind(1, "", "")), ("d", bound(1))]), tcp(8080, [("c", b"0 is no LDAP message" * 3)], sport=40_001))
    assert [(row.port, row.how) for row in summary.logons] == [(3890, "anonymous")] and sum(summary.connections.values()) == 1


def test_what_is_signed_is_read_and_what_is_sealed_is_counted(tmp_path: Path) -> None:
    def wrapped(flags: int, message: bytes) -> bytes:
        return (16 + len(message) + 12).to_bytes(4, "big") + b"\x05\x04" + bytes((flags,)) + b"\xff\0\x0c\0\0" + bytes(8) + message + bytes(12)

    signed = _read(tmp_path, _asked([*ANN, ("c", wrapped(4, search(3, BASE, equal("cn", "x"))))]), name="signed.pcap")
    assert signed.searches[0].filter == "(cn=x)" and dict(signed.connections) == {"signed": 1}
    sealed = _read(tmp_path, _asked([*ANN, ("c", wrapped(6, search(3, BASE, equal("cn", "x"))))]), name="sealed.pcap")
    assert sealed.searches == [] and dict(sealed.connections) == {"sealed": 1} and sealed.message_counts["(sealed)"] == 1


def test_inside_tls_there_is_nothing_to_read(tmp_path: Path) -> None:
    summary = _read(tmp_path, tcp(636, [("c", b"\x16\x03\x01\x02\x00" + bytes(200))]), _asked([("c", b"\x17\x03\x03\x00\x20" + bytes(32))], sport=40_001, opened=False))
    assert dict(summary.connections)["in TLS"] >= 1 and not summary.logons and not summary.detections


def test_a_client_that_happens_to_use_the_port_is_no_directory(tmp_path: Path) -> None:
    summary = _read(tmp_path, tcp(443, [("c", b"\x16\x03\x01\x02\x00" + bytes(200)), ("d", b"\x16\x03\x03\x00\x40" + bytes(64))], sport=389))
    assert not summary.connections and not summary.servers and summary.first_seen is None


def test_searches_for_a_domain_controller_are_no_connection(tmp_path: Path) -> None:
    summary = _read(tmp_path, udp(389, [("c", search(1, "", every(equal("DnsDomain", "corp.example")), ["Netlogon"], 0)), ("d", entry(1, "", netlogon=[b"\x17"]) + done(1))]))
    assert summary.ping_count == 1 and not summary.connections and summary.detections == []


# --- logons that fail --------------------------------------------------------------------------
def test_a_refused_logon(tmp_path: Path) -> None:
    said = [("c", sasl_bind(1, "GSS-SPNEGO", ntlm_offer())), ("d", bound(1, 14) + ntlm_challenge()), ("c", sasl_bind(2, "GSS-SPNEGO", ntlm_proof("ann"))), ("d", refused(2, "775"))]
    item = _one(_read(tmp_path, _asked(said)))
    assert (item["summary"], item["severity"], item["src"], item["dst"], item["details"]) == ("LDAP logon refused", "low", CLIENT, DEVICE, "CORP\\ann: account locked")


def test_one_password_for_many_accounts(tmp_path: Path) -> None:
    talks = [_asked([("c", bind(1, f"CN={user},{BASE}", "made-up")), ("d", refused(1) if user != "fay" else bound(1))], sport=40_000 + at, at=T0 + 10 * at)
             for at, user in enumerate(("ann", "ben", "cat", "dan", "eve", "fay"))]
    item = next(item for item in _read(tmp_path, *talks).detections if "from" not in item)
    assert (item["summary"], item["severity"], item["attack"], item["src"]) == ("LDAP password spraying, one accepted", "critical", "T1110.003", CLIENT)
    assert str(item["details"]).startswith("let in as CN=fay") and "made-up" not in str(item)


# --- passwords in the directory --------------------------------------------------------------------
def test_passwords_read_and_only_asked_for(tmp_path: Path) -> None:
    question = search(3, BASE, present("ms-Mcs-AdmPwd"), ["cn", "ms-Mcs-AdmPwd"])
    answer = b"".join(entry(3, f"CN=WS{at},{BASE}", ms_Mcs_AdmPwd=["made-up"]) for at in range(3)) + done(3)
    summary = _read(tmp_path, _asked([*ANN, ("c", question), ("d", answer)]), name="read.pcap")
    item = next(item for item in summary.detections if item["summary"] == "Passwords read from the directory")
    assert (item["severity"], item["attack"], item["src"], item["dst"]) == ("high", "T1555", CLIENT, DEVICE)
    assert item["details"] == "LAPS password of 3 entries (WS0, WS1, WS2) as CORP\\ann" and "made-up" not in str(item)
    assert [(row.kind, row.account, row.attribute) for row in summary.secrets] == [("returned", f"CN=WS{at},{BASE}", "ms-mcs-admpwd") for at in range(3)]
    titles = {item["summary"]: item["severity"] for item in _read(tmp_path, _asked([*ANN, ("c", question), ("d", done(3))]), name="asked.pcap").detections}
    assert titles["Passwords asked for in the directory"] == "low" and "Passwords read from the directory" not in titles


def test_passwords_in_clear_text_are_told_by_creds(tmp_path: Path) -> None:
    from pcapper.creds import analyze_creds

    path = save(tmp_path, _asked([("c", bind(1, BOB, "made-up")), ("d", bound(1))]))
    item = _one(analyze_ldap(path, show_status=False))
    (same,) = analyze_creds(path, show_status=False).detections
    assert item["from"] == "Creds" and {key: item[key] for key in ("summary", "severity", "src", "dst")} == {key: same[key] for key in ("summary", "severity", "src", "dst")}


# --- changes ------------------------------------------------------------------------------------------
UAC = "userAccountControl"
CHANGES = [
    ((2, "msDS-KeyCredentialLink", ["B:828:00"]), BOB, "Shadow credentials added", "high", "T1098"),
    ((2, "msDS-AllowedToActOnBehalfOfOtherIdentity", [b"\x01\x00"]), FILES, "Account allowed to act for others", "high", "T1098"),
    ((2, UAC, ["528384"]), FILES, "Account allowed to act for others", "high", "T1098"),
    ((2, UAC, ["4260352"]), BOB, "Pre-authentication switched off", "high", "T1098"),
    ((0, "servicePrincipalName", ["http/web"]), BOB, "Service name added to an account", "warning", "T1098"),
    ((0, "servicePrincipalName", ["E3514235-4B06-11D1-AB04-00C04FC2DCD2/x/corp.example"]), FILES, "Rogue domain controller added", "high", "T1207"),
    ((0, "member", [BOB]), f"CN=Domain Admins,CN=Users,{BASE}", "Member added to a group over LDAP", "high", "T1098.007"),
    ((0, "member", [BOB]), f"CN=Printer users,CN=Users,{BASE}", "Member added to a group over LDAP", "warning", "T1098.007"),
    ((2, "unicodePwd", ['"made-up"'.encode("utf-16le")]), BOB, "Password set over LDAP", "high", "T1098"),
    ((2, "sIDHistory", [b"\x01\x05"]), BOB, "SID history written", "high", "T1134.005"),
    ((2, "scriptPath", ["\\\\10.0.0.6\\x\\a.bat"]), BOB, "Logon script set for an account", "high", "T1037.003"),
    ((2, "altSecurityIdentities", ["X509:<I>CN=x"]), BOB, "Certificate tied to an account", "high", "T1098"),
    ((2, "nTSecurityDescriptor", [b"\x01\x00"]), BOB, "Permissions of an entry changed", "warning", "T1098"),
    ((2, "gPLink", ["[LDAP://cn={1},cn=policies;0]"]), f"OU=Servers,{BASE}", "Group policy changed over LDAP", "warning", "T1484.001"),
    ((2, "msPKI-Certificate-Name-Flag", ["1"]), f"CN=User,CN=Certificate Templates,CN=Public Key Services,{BASE}", "Certificate template changed", "high", "T1649"),
]


@pytest.mark.parametrize("edit, entry_name, title, severity, attack", CHANGES)
def test_a_change_and_what_it_means(tmp_path: Path, edit: tuple, entry_name: str, title: str, severity: str, attack: str) -> None:
    lower = {"high": "warning", "warning": "low"}[severity]
    for code, name, wanted in ((0, "done.pcap", (title, severity, attack)), (50, "refused.pcap", (f"{title}, refused", lower, None))):
        summary = _read(tmp_path, _asked([*ANN, ("c", modify(3, entry_name, edit)), ("d", modified(3, code))]), name=name)
        item = next(item for item in summary.detections if "from" not in item)
        assert (item["summary"], item["severity"], item.get("attack")) == wanted
        assert (item["src"], item["dst"]) == (CLIENT, DEVICE) and "as CORP\\ann" in str(item["details"]) and "made-up" not in str(item)
        assert len(str(item["summary"])) <= 42  # as much as a list of findings always shows
        assert ("accepted" if not code else "refused (insufficient access rights)") in str(item["details"])
    (change,) = summary.changes
    assert (change.what, change.target, change.account, change.accepted) == ("Attribute written", entry_name, "CORP\\ann", False)


def test_what_an_account_changes_of_itself_is_ordinary(tmp_path: Path) -> None:
    """A computer registers its service names and its key; a user sets his
    own password."""
    logon = [*ANN[:2], ("c", sasl_bind(2, "GSS-SPNEGO", ntlm_proof("FS01$"))), ("d", bound(2))]
    edits = [(0, "servicePrincipalName", ["host/fs01"]), (2, "msDS-KeyCredentialLink", ["B:828:00"]), (2, "description", ["made-up"]), (1, "member", [BOB])]
    said = [pair for at, edit in enumerate(edits) for pair in (("c", modify(3 + at, FILES, edit)), ("d", modified(3 + at)))]
    summary = _read(tmp_path, _asked([*logon, *said]))
    assert [change.what for change in summary.changes] == ["Attribute written"] * 3 + ["Attribute deleted"] and summary.detections == []


@pytest.mark.parametrize("classes, title, severity", [
    (["top", "person", "user"], "Account created over LDAP", "high"), (["top", "user", "computer"], "Computer added to the domain", "low"),
    (["top", "dnsNode"], "DNS record added to the directory", "warning"), (["top", "nTDSDSA"], "Rogue domain controller added", "high"),
])
def test_an_entry_is_added(tmp_path: Path, classes: list, title: str, severity: str) -> None:
    summary = _read(tmp_path, _asked([*ANN, ("c", add(3, f"CN=new,{BASE}", objectClass=classes, sAMAccountName=["new"])), ("d", added(3))]))
    item = _one(summary)
    assert (item["summary"], item["severity"]) == (title, severity) and str(item["details"]).startswith("new: ")
    assert (summary.changes[0].what, summary.changes[0].outcome) == ("Entry added", "accepted")


# --- searches of attackers ------------------------------------------------------------------------------
@pytest.mark.parametrize("looked_for, said", [
    (every(equal("samAccountType", "805306368"), present("servicePrincipalName")), "accounts with a service name (for Kerberoasting)"),
    (flagged(UAC, 4194304), "accounts without pre-authentication (for AS-REP roasting)"),
    (flagged(UAC, 524288), "accounts that may act for others"),
    (every(equal("objectClass", "user"), contains("description", "pass")), "passwords in descriptions"),
])
def test_weak_spots_are_looked_for(tmp_path: Path, looked_for: bytes, said: str) -> None:
    item = _one(_read(tmp_path, _asked([*ANN, ("c", search(3, BASE, looked_for, ["cn"])), ("d", entry(3, BOB, cn=["bob"]) + done(3))])))
    assert (item["summary"], item["severity"], item["attack"]) == ("Weak spots searched for in the directory", "warning", "T1087.002")
    assert item["details"] == f"{said} as CORP\\ann; 1 entry came back"


def test_all_accounts_listed_or_asked_for(tmp_path: Path) -> None:
    question = ("c", search(3, BASE, every(equal("objectCategory", "person"), equal("objectClass", "user")), ["sAMAccountName"]))
    item = _one(_read(tmp_path, _asked([*ANN, question, ("d", entry(3, BOB, sAMAccountName=["bob"]) + done(3))]), name="got.pcap"))
    assert (item["summary"], item["severity"], item["attack"]) == ("Accounts listed over LDAP", "warning", "T1087.002") and "1 entry for" in str(item["details"])
    item = _one(_read(tmp_path, _asked([*ANN, question, ("d", done(3))]), name="asked.pcap"))
    assert (item["summary"], item["severity"]) == ("Accounts asked for over LDAP", "low") and "nothing came back" in str(item["details"])


def test_names_from_a_list(tmp_path: Path) -> None:
    said = [pair for at, name in enumerate(("POS", "REG", "CASH", "LANE", "STORE", "BOH")) for pair in
            (("c", search(3 + at, BASE, every(equal("objectCategory", "computer"), contains("name", name)), ["cn"])), ("d", done(3 + at)))]
    item = _one(_read(tmp_path, _asked([*ANN, *said])))
    assert (item["summary"], item["severity"], item["attack"]) == ("Names tried in the directory", "high", "T1087.002")
    assert "6 names" in str(item["details"]) and "point of sale" in str(item["details"]) and "0 entries came back" in str(item["details"])
    few = [pair for at, name in enumerate(("ann", "ben", "cat")) for pair in (("c", search(3 + at, BASE, equal("sAMAccountName", name))), ("d", done(3 + at)))]
    assert _read(tmp_path, _asked([*ANN, *few]), name="few.pcap").detections == []


# --- the server's side ------------------------------------------------------------------------------------
def test_requests_that_are_no_ldap(tmp_path: Path) -> None:
    broken = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x09\x03\x04\x00\x80\x00"
    item = _one(_read(tmp_path, *[_asked([("c", broken)], sport=40_000 + at, at=T0 + 10 * at) for at in range(12)]))
    assert (item["summary"], item["severity"], item["attack"], item["src"]) == ("Malformed LDAP requests", "high", "T1210", CLIENT)
    assert "12 requests" in str(item["details"])


def test_a_java_object_from_a_foreign_server(tmp_path: Path) -> None:
    answer = entry(2, "cn=a", javaClassName=["x"], javaCodeBase=["http://203.0.113.9/"], javaFactory=["Made"]) + done(2)
    item = _one(_read(tmp_path, tcp(1389, [("c", bind(1, "", "")), ("d", bound(1)), ("c", search(2, "cn=a", present("objectClass"), (), 0)), ("d", answer)], device=PUBLIC)))
    assert (item["summary"], item["severity"], item["attack"], item["src"], item["dst"]) == ("Java object handed out by an LDAP server", "high", "T1203", PUBLIC, CLIENT)
    assert "http://203.0.113.9/" in str(item["details"])


def test_a_directory_open_to_everybody_and_to_the_internet(tmp_path: Path) -> None:
    said = [("c", bind(1, "", "")), ("d", bound(1)), ("c", search(2, BASE, equal("cn", "bob"))), ("d", entry(2, BOB, cn=["bob"]) + done(2))]
    item = _one(_read(tmp_path, _asked(said), name="inside.pcap"))
    assert (item["summary"], item["severity"], item["src"], item["dst"]) == ("Directory open without a logon", "low", CLIENT, DEVICE)
    item = _one(_read(tmp_path, _asked(said, client=PUBLIC), name="outside.pcap"))
    assert (item["summary"], item["severity"], item["src"]) == ("Directory answers the internet", "warning", PUBLIC)


def test_a_capture_that_begins_in_the_middle_does_not_say_nobody_logged_on(tmp_path: Path) -> None:
    said = [("c", search(2, BASE, equal("cn", "bob"))), ("d", entry(2, BOB, cn=["bob"]) + done(2))]
    assert _read(tmp_path, _asked(said, opened=False)).detections == []


# --- limits and the look -------------------------------------------------------------------------------------
def test_a_limit_that_was_reached_is_told(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ldap, "MAX_ROWS", 1)
    said = [pair for at in range(3) for pair in (("c", search(3 + at, BASE, equal("cn", f"n{at}"))), ("d", done(3 + at)))]
    summary = _read(tmp_path, _asked([*ANN, *said]))
    assert len(summary.searches) == 1 and any("2 searches and changes not listed" in error and "PCAPPER_MAX_LDAP_ROWS" in error for error in summary.errors)


def test_the_report(tmp_path: Path) -> None:
    said = [*ANN, ("c", search(3, BASE, equal("sAMAccountName", "bob"), ["cn"])), ("d", entry(3, BOB, sAMAccountName=["bob"]) + done(3)), ("c", search(4, BOB, present("objectClass"), (), 0)),
            ("d", done(4)), ("c", modify(5, BOB, (2, "msDS-KeyCredentialLink", ["B:828:00"]))), ("d", modified(5)), ("c", bind(6, BOB, "made-up")), ("d", bound(6))]
    summary = _read(tmp_path, _asked(said, client=OTHER))
    text = render_ldap_summary(summary)
    for part in ("CORP\\ann", "(sAMAccountName=bob)", "corp.example", "Changes to the directory", "Shadow credentials added", "1 read of single entries", f"--hostdetails -ip {OTHER}", "--creds", "--ntlm"):
        assert part in text, part
    assert "made-up" not in text and max(map(len, text.splitlines())) <= 120 and "Messages" not in text
    set_verbose_output(True)
    verbose = render_ldap_summary(summary)
    assert "(objectClass=*)" in verbose and BASE in verbose and "SearchRequest" in verbose and "made-up" not in verbose
