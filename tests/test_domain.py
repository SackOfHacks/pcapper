"""--domain: the Active Directory domains of a capture, put together from what the
reports on Kerberos, NTLM, LDAP, DNS, NetBIOS, RPC and SMB each know: names,
controllers with what they answer for, accounts, computers, policies fetched.
What is wrong with it is told in those reports; this one says where."""

from __future__ import annotations

from pathlib import Path

import pytest
from auth_talk import (
    RC4, ap_req, as_rep, as_req, bound, done, entry, krb_error, ntlm_challenge, ntlm_offer, ntlm_proof, sasl_bind, search, spnego, tgs_rep, tgs_req,
    ticket,
)
from dns_talk import SRV, A, message
from ot_talk import CLIENT, DEVICE, OTHER, T0, save, tcp, udp
from smb_talk import created, logon, logon_reply, mount, mount_reply, negotiated, read, returned, smb2

from pcapper.domain import _dc_locator_domain, _dn_domain, analyze_domain, roles_of, split_account
from pcapper.reporting import render_domain_summary, set_verbose_output
from pcapper.rollup import merge_generic_rollup_summaries

DC, REALM, SERVER = DEVICE, "corp.example", "10.0.0.7"
_FILE = b"\x07" * 16


def _domain(folder: Path, *talks: list, name: str = "talk.pcap"):
    return analyze_domain(save(folder, *talks, name=name), show_status=False)


def _kerberos(user: str = "bob", *, granted: bool = True, client: str = CLIENT, sport: int = 40_000, at: float = T0) -> list:
    return udp(88, [("c", as_req(user, sealed_with=18)), ("d", as_rep(user) if granted else krb_error(24))], client=client, device=DC, sport=sport,
               at=at)


def _framed(data: bytes) -> bytes:
    return b"\0" + len(data).to_bytes(3, "big") + data


def _ntlm(status: int = 0, *, server: str = SERVER, sport: int = 41_000, at: float = T0 + 100, **names: str) -> list:
    said = [("c", smb2(1, bytes(24) + ntlm_offer(), session=0)), ("d", smb2(1, bytes(8) + ntlm_challenge(**names), reply=True, status=0xC0000016)),
            ("c", smb2(1, bytes(24) + ntlm_proof("ann"))), ("d", logon_reply(status))]
    return tcp(445, [(side, _framed(data)) for side, data in said], device=server, sport=sport, at=at)


def _policy(at: float = T0 + 200) -> list:
    path = "corp.example\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini"
    said = [("d", negotiated()), ("c", logon("bob", domain="CORP")), ("d", logon_reply()), ("c", mount("\\\\dc01\\SYSVOL")), ("d", mount_reply()),
            ("c", smb2(5, _create(path), mid=4, tree=5)), ("d", created(_FILE, size=10)), ("c", read(_FILE, 10)), ("d", returned(b"[General]\r"))]
    return tcp(445, [(side, _framed(data)) for side, data in said], device=DC, sport=41_500, at=at)


def _create(name: str) -> bytes:
    from smb_talk import create

    return create(name)[64:]


# ---- names ----


def test_the_domain_that_a_lookup_for_a_controller_names() -> None:
    assert {_dc_locator_domain(name) for name in (
        "_ldap._tcp.dc._msdcs.corp.example", "_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.corp.example",
        "_ldap._tcp.Default-First-Site-Name._sites.corp.example",
        "_kerberos._tcp.corp.example", "_ldap._tcp.DomainDnsZones.corp.example")} == {"corp.example"}
    assert _dc_locator_domain("www.microsoft.com") == ""


def test_the_domain_that_a_directory_name_names() -> None:
    assert _dn_domain("CN=Users,DC=corp,DC=example") == _dn_domain("DC=ForestDnsZones,DC=corp,DC=example") == "corp.example"
    assert _dn_domain("CN=Schema,CN=Configuration") == ""


@pytest.mark.parametrize("text, parts", [("bob@CORP.EXAMPLE", ("bob", "CORP.EXAMPLE")), ("CORP\\bob", ("bob", "CORP")), ("bob", ("bob", ""))])
def test_the_parts_of_an_account(text: str, parts: tuple[str, str]) -> None:
    assert split_account(text) == parts


# ---- what each protocol adds ----


def test_kerberos_names_the_domain_its_controller_and_who_logged_on(tmp_path) -> None:
    summary = _domain(tmp_path, _kerberos(), _kerberos("ann", granted=False, client=OTHER, sport=40_001, at=T0 + 10),
                      _kerberos("ws01$", sport=40_002, at=T0 + 20))
    domain, = summary.domains
    assert (domain.name, domain.named_by, domain.controllers) == (REALM, {"Kerberos"}, {DC})
    controller, = summary.controllers
    assert (controller.address, roles_of(controller), controller.domains, controller.clients) == (DC, ["logons"], {REALM}, {CLIENT, OTHER})
    assert {(row.name, row.domain, row.accepted_count, row.refused_count, tuple(row.hosts)) for row in summary.accounts} == {
        ("bob", REALM, 1, 0, (CLIENT,)), ("ann", REALM, 0, 1, (OTHER,)), ("ws01$", REALM, 1, 0, (CLIENT,))}
    computer, = summary.computers
    assert (computer.name, computer.addresses, computer.accounts) == ("WS01", {CLIENT}, {"bob"})
    text = render_domain_summary(summary)
    assert "corp.example" in text and "1 refused" in text and "ws01$" not in text  # a computer's own account: -v


@pytest.mark.parametrize("code, domains", [(0, [REALM]), (49, [])])
def test_a_ticket_names_the_domain_without_its_controller(tmp_path, code: int, domains: list) -> None:
    shown = ap_req(ticket("ldap/dc01.corp.example"))
    talk = tcp(389, [("c", sasl_bind(1, "GSS-SPNEGO", spnego(shown))), ("d", bound(1, code))], device=DC)
    assert [domain.name for domain in _domain(tmp_path, talk).domains] == domains


def test_ntlm_adds_a_member_server_and_the_short_name(tmp_path) -> None:
    summary = _domain(tmp_path, _kerberos(), _ntlm())
    domain, = summary.domains
    assert (domain.name, domain.short_names) == (REALM, {"CORP"})
    assert {(row.name, tuple(row.addresses)) for row in summary.computers} >= {("FS01", (SERVER,))}
    ann, = [row for row in summary.accounts if row.name == "ann"]
    assert (ann.domain, dict(ann.ways), ann.accepted_count, ann.servers) == (REALM, {"NTLM to SMB": 1}, 1, {SERVER})


def test_a_server_of_its_own_is_no_domain(tmp_path) -> None:
    """A server in no domain names itself as the domain of its accounts."""
    summary = _domain(tmp_path, _ntlm(name="NAS", domain="NAS", dns="nas"))
    assert (summary.domains, summary.controllers) == ([], [])
    assert "no Active Directory domain in this capture" in render_domain_summary(summary)


def test_dns_names_the_domain_and_the_first_controller(tmp_path) -> None:
    def asked(number: int, name: str, kind: int, value: object, at: float) -> list:
        return udp(53, [("c", message(number, [(name, kind)])), ("d", message(number, [(name, kind)], [(name, kind, value)], reply=True))],
                   device=DC, sport=42_000 + number, at=at)

    srv = b"\0\0\0\x64\x01\x85" + b"\x04dc01\x04corp\x07example\0"
    summary = _domain(tmp_path, asked(1, "_ldap._tcp.dc._msdcs.corp.example", SRV, srv, T0),
                      asked(2, "_ldap._tcp.pdc._msdcs.corp.example", A, DC, T0 + 5), _kerberos(at=T0 + 9))
    assert [(domain.name, domain.named_by) for domain in summary.domains] == [(REALM, {"DNS", "Kerberos"})]
    controller, = summary.controllers
    assert roles_of(controller) == ["logons", "DNS", "PDC emulator"]


def test_a_directory_search_names_the_domain(tmp_path) -> None:
    base = "DC=corp,DC=example"
    talk = tcp(389, [("c", sasl_bind(1, "GSS-SPNEGO", ntlm_offer())), ("d", bound(1, 14) + ntlm_challenge(name="DC01", dns="dc01.corp.example")),
                     ("c", sasl_bind(2, "GSS-SPNEGO", ntlm_proof("ann"))), ("d", bound(2)), ("c", search(3, base, b"\x87\x0bobjectClass")),
                     ("d", done(3))], device=DC)
    summary = _domain(tmp_path, talk)
    assert [domain.name for domain in summary.domains] == [REALM]
    controller, = summary.controllers
    assert (controller.address, roles_of(controller), summary.domains[0].controllers) == (DC, ["directory"], {DC})
    assert [row.name for row in summary.accounts] == ["ann"]


def test_other_directories_are_no_domain(tmp_path) -> None:
    """OpenLDAP names its entries alike; only what is asked tells them apart."""
    def asked(*attributes: str, found: bool = True) -> list:
        back = entry(1, "CN=bob,DC=corp,DC=example", cn=["bob"]) if found else b""
        return tcp(389, [("c", search(1, "DC=corp,DC=example", b"\x87\x0bobjectClass", attributes)), ("d", back + done(1))], device=DC)

    assert _domain(tmp_path, asked("cn", "uid")).domains == []
    active = _domain(tmp_path, asked("cn", "sAMAccountName"), name="ad.pcap")
    assert [(domain.name, domain.controllers) for domain in active.domains] == [(REALM, {DC})] and roles_of(active.controllers[0]) == ["directory"]
    nothing = _domain(tmp_path, asked("cn", "sAMAccountName", found=False), name="nothing.pcap")
    assert [domain.name for domain in nothing.domains] == [REALM] and nothing.controllers == []


def test_a_domain_that_dns_does_not_know(tmp_path) -> None:
    question = [("_ldap._tcp.dc._msdcs.corp.example", SRV)]
    talk = udp(53, [("c", message(1, question)), ("d", message(1, question, reply=True, result=3))], device=DC, sport=42_001)
    summary = _domain(tmp_path, talk)
    domain, = summary.domains
    assert (domain.name, domain.named_by, domain.sought_by, summary.controllers) == (REALM, set(), {CLIENT}, [])
    text = render_domain_summary(summary)
    assert "corp.example looked for in vain" in text and f"asked for in vain by {CLIENT}" in text
    (found,) = _domain(tmp_path, talk, _kerberos(at=T0 + 60), name="found.pcap").domains
    assert (found.name, found.named_by, found.sought_by) == (REALM, {"Kerberos"}, set())


def test_policies_fetched_from_a_controller(tmp_path) -> None:
    summary = _domain(tmp_path, _kerberos(), _policy())
    assert roles_of(summary.controllers[0]) == ["logons", "policies"]
    policy, share = summary.fetched
    assert (policy.kind, policy.what.partition(" {")[0], policy.clients, policy.files) == ("policy", "Default Domain Policy", {CLIENT}, {"gpt.ini"})
    assert (share.kind, share.what, share.connect_count) == ("share", "SYSVOL", 1)
    assert "Default Domain Policy" in render_domain_summary(summary)


# ---- the report as a whole ----


def test_what_is_wrong_is_told_elsewhere_and_named(tmp_path) -> None:
    """Tickets with RC4 for many services, as Kerberoasting asks for them."""
    said = [("c", as_req("bob", sealed_with=18)), ("d", as_rep("bob"))]
    for n in range(1, 13):
        service = f"MSSQLSvc/db{n:02}.corp.example:1433"
        said += [("c", tgs_req(service, ticket(), etypes=(RC4,), nonce=n)), ("d", tgs_rep("bob", ticket(service, RC4, mark=50 + n)))]
    summary = _domain(tmp_path, udp(88, said, device=DC))
    assert list(summary.elsewhere) == ["Kerberos --kerberos"]
    text = render_domain_summary(summary)
    assert "1 finding in 1 report on its protocols" in text
    first = text.partition("Next ")[2].splitlines()[1]
    assert "--kerberos" in first and "1 high" in first


def test_captures_add_up(tmp_path) -> None:
    parts = [_domain(tmp_path, _kerberos(), name="one.pcap"), _domain(tmp_path, _kerberos(at=T0 + 900), _ntlm(at=T0 + 950), name="two.pcap")]
    merged = merge_generic_rollup_summaries(parts)
    domain, = merged.domains
    assert (domain.name, domain.controllers) == (REALM, {DC})
    bob, = [row for row in merged.accounts if row.name == "bob"]
    assert (bob.accepted_count, bob.first_seen, bob.last_seen) == (2, T0, T0 + 900)
    assert len(merged.controllers) == 1


def test_verbose_lists_the_computers_accounts(tmp_path) -> None:
    summary = _domain(tmp_path, _kerberos(), _kerberos("ws01$", sport=40_002, at=T0 + 20))
    set_verbose_output(True)
    try:
        text = render_domain_summary(summary)
    finally:
        set_verbose_output(False)
    assert "ws01$" in text and "Known from".upper() in text
