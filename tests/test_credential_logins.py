"""--creds: who logged on where, with what, and what the server said to it.

Each test builds the smallest capture of one case the review found wrong or
missing: a login whose body travels in a packet of its own, mail mechanisms
that send no password, a server's answer that was never read, and texts that
look like a login and are none.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from collections import Counter
from pathlib import Path
from urllib.parse import quote

import ot_talk
import pytest
from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap  # type: ignore

from pcapper.creds import CredentialHit, analyze_creds, findings_of, is_privileged, logins_of, merge_creds_summaries, token_name

CLIENT, SERVER, PUBLIC = "10.0.0.5", "10.0.0.10", "93.184.216.34"


def _tcp(messages, dport, sport=50000, client=CLIENT, server=SERVER):
    """A TCP conversation: ("c"|"s", bytes) messages with running sequence numbers."""
    packets, sent = [], {"c": 1000, "s": 5000}
    for side, data in messages:
        ends = (client, server, sport, dport) if side == "c" else (server, client, dport, sport)
        packets.append(Ether() / IP(src=ends[0], dst=ends[1]) / TCP(sport=ends[2], dport=ends[3], flags="PA", seq=sent[side]) / Raw(data))
        sent[side] += len(data)
    return packets


def _summary(tmp_path: Path, packets, name="capture"):
    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000.0 + index * 0.01
    path = tmp_path / f"{name}.pcap"
    wrpcap(str(path), packets)
    return analyze_creds(path, show_status=False)


def _logins(summary):
    return {(login.account, login.secret, "/".join(sorted(login.outcomes))) for login in logins_of(summary.hits)}


def _b64(text) -> str:
    return base64.b64encode(text if isinstance(text, bytes) else text.encode()).decode()


# --- HTTP ------------------------------------------------------------------------
def test_a_login_is_read_from_the_whole_request(tmp_path) -> None:
    """The body of a form often has a segment of its own, and a long URL is
    cut anywhere: read packet by packet, both logins were missed."""
    form = [("c", b"POST /login HTTP/1.1\r\nHost: plc\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 34\r\n\r\n"),
            ("c", b"username=carol&password=Winter2026"), ("s", b"HTTP/1.1 302 Found\r\nLocation: /home\r\nContent-Length: 0\r\n\r\n")]
    split = [("c", b"GET /login.cgi?user=ali"), ("c", b"ce&password=Secret99 HTTP/1.1\r\nHost: plc\r\n\r\n"),
             ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]
    body = b'{"username": "dave", "password": "Json4711", "remember": true}'
    as_json = [("c", b"POST /api/session HTTP/1.1\r\nHost: plc\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body)),
               ("c", body), ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]
    summary = _summary(tmp_path, _tcp(form, 80) + _tcp(split, 80, 50001) + _tcp(as_json, 80, 50002))
    assert _logins(summary) == {("carol", "Winter2026", "HTTP 302"), ("alice", "Secret99", "HTTP 200"), ("dave", "Json4711", "HTTP 200")}


def test_basic_logons_that_were_asked_for_are_accepted_or_refused(tmp_path) -> None:
    """A page that answers 200 to a logon it never asked for says nothing
    about the password; after a 401 it does."""
    def ask(password=""):
        logon = f"Authorization: Basic {_b64('erin:' + password)}\r\n" if password else ""
        return ("c", f"GET /admin HTTP/1.1\r\nHost: plc\r\n{logon}\r\n".encode())

    refused = ("s", b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n")
    welcome = ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    summary = _summary(tmp_path, _tcp([ask(), refused, ask("wrong1"), refused, ask("right2"), welcome], 80))
    assert _logins(summary) == {("erin", "wrong1", "failed"), ("erin", "right2", "ok")}
    assert _logins(_summary(tmp_path, _tcp([ask("right2"), welcome], 80), "unasked")) == {("erin", "right2", "HTTP 200")}


@pytest.mark.parametrize("charset", ["utf-8", "latin-1"])
def test_accented_logins_keep_their_letters(tmp_path, charset) -> None:
    """A Latin-1 logon lost the letter, a UTF-8 form showed two for it."""
    word = "Se\u00f1al77"
    asked = b"GET / HTTP/1.1\r\nHost: plc\r\nAuthorization: Basic " + base64.b64encode(f"ana:{word}".encode(charset)) + b"\r\n\r\n"
    form = ("username=ben&password=" + quote(word, encoding=charset)).encode()
    posted = (b"POST /login HTTP/1.1\r\nHost: plc\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n" % len(form)) + form
    summary = _summary(tmp_path, _tcp([("c", asked)], 80) + _tcp([("c", posted)], 80, 50001), charset)
    assert _logins(summary) == {("ana", word, ""), ("ben", word, "")}


def _ntlm(kind: int, user="", domain="", challenge=b"") -> bytes:
    if kind == 2:
        return b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", 0, 0, 56) + struct.pack("<I", 1) + challenge + b"\x00" * 24
    fields, data = b"", b""
    for value in (b"\x11" * 24, b"\x22" * 60, domain.encode("utf-16-le"), user.encode("utf-16-le"), "WS01".encode("utf-16-le"), b""):
        fields += struct.pack("<HHI", len(value), len(value), 64 + len(data))
        data += value
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + struct.pack("<I", 1) + data


def test_an_ntlm_logon_over_http_gives_one_hash(tmp_path) -> None:
    """The server's challenge stands in the answer before the logon. One
    logon was three hits: the account twice, and the hash."""
    challenge = bytes(range(8))
    messages = [("c", f"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: NTLM {_b64(_ntlm(1))}\r\n\r\n".encode()),
                ("s", f"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {_b64(_ntlm(2, challenge=challenge))}\r\nContent-Length: 0\r\n\r\n".encode()),
                ("c", f"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: NTLM {_b64(_ntlm(3, 'bob', 'CORP'))}\r\n\r\n".encode()),
                ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]
    hits = _summary(tmp_path, _tcp(messages, 8080)).hits
    assert [(hit.kind, hit.username, hit.outcome) for hit in hits] == [("NetNTLMv2 Hash", "CORP\\bob", "ok")]
    assert hits[0].secret.startswith(f"bob::CORP:{challenge.hex()}:{'22' * 16}:") and "hashcat -m 5600" in hits[0].evidence


@pytest.mark.parametrize("field", ["show_password=false", "forgot_password=1", "has_token=http://a.example/x", "page=world-service-promo", "id=4711"])
def test_fields_about_a_password_are_none(tmp_path, field) -> None:
    request = f"GET /a?{field} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
    assert not _summary(tmp_path, _tcp([("c", request)], 80)).hits


# --- mail --------------------------------------------------------------------------
def test_every_mail_mechanism_with_its_answer(tmp_path) -> None:
    challenge = "<1896.697170952@mail.example>"
    digest = hmac.new(b"tanstaaftanstaaf", challenge.encode(), "md5").hexdigest()
    smtp = [("s", b"220 mail ESMTP\r\n"), ("c", b"EHLO ws01\r\n"), ("s", b"250 AUTH PLAIN LOGIN CRAM-MD5\r\n"),
            ("c", b"AUTH LOGIN\r\n"), ("s", b"334 VXNlcm5hbWU6\r\n"), ("c", f"{_b64('ann')}\r\n".encode()), ("s", b"334 UGFzc3dvcmQ6\r\n"),
            ("c", f"{_b64('Wrong1!')}\r\n".encode()), ("s", b"535 5.7.8 no\r\n"),
            ("c", f"AUTH PLAIN {_b64(chr(0) + 'ann' + chr(0) + 'Right2!')}\r\n".encode()), ("s", b"235 2.7.0 yes\r\n")]
    cram = [("s", b"220 mail ESMTP\r\n"), ("c", b"EHLO ws02\r\n"), ("s", b"250 AUTH CRAM-MD5\r\n"), ("c", b"AUTH CRAM-MD5\r\n"),
            ("s", f"334 {_b64(challenge)}\r\n".encode()), ("c", f"{_b64('tim ' + digest)}\r\n".encode()), ("s", b"235 yes\r\n")]
    pop3 = [("s", b"+OK ready\r\n"), ("c", b"USER bea\r\n"), ("s", b"+OK\r\n"), ("c", b"PASS P0p3pw\r\n"), ("s", b"-ERR no\r\n")]
    apop = hashlib.md5(b"<17.3@pop.example>s3cret").hexdigest()
    pop3_apop = [("s", b"+OK ready <17.3@pop.example>\r\n"), ("c", f"APOP cid {apop}\r\n".encode()), ("s", b"+OK in\r\n")]
    imap = [("s", b"* OK IMAP4 ready\r\n"), ("c", b'a1 LOGIN "dan" "Im4p pw"\r\n'), ("s", b"a1 OK done\r\n")]
    summary = _summary(tmp_path, _tcp(smtp, 25) + _tcp(cram, 587, 50001) + _tcp(pop3, 110, 50002) + _tcp(pop3_apop, 110, 50003)
                       + _tcp(imap, 143, 50004))
    found = {(hit.kind, hit.username, hit.secret, hit.outcome) for hit in summary.hits}
    assert found == {
        ("SMTP AUTH LOGIN", "ann", "Wrong1!", "failed"), ("SMTP AUTH PLAIN", "ann", "Right2!", "ok"),
        ("SMTP AUTH CRAM-MD5 Hash", "tim", f"$cram_md5${_b64(challenge)}${_b64('tim ' + digest)}", "ok"),
        ("POP3 USER/PASS", "bea", "P0p3pw", "failed"), ("POP3 APOP Hash", "cid", f"{apop}:<17.3@pop.example>", "ok"),
        ("IMAP LOGIN", "dan", "Im4p pw", "ok"),
    }


def test_the_cram_md5_line_is_the_one_hashcat_takes(tmp_path) -> None:
    """hashcat's own sample for mode 10200, whose password is "hashcat"."""
    digest = hmac.new(b"hashcat", b"12", "md5").hexdigest()
    assert digest == "b8f0699114b057889223df084f82246f"
    talk = [("s", b"220 mail ESMTP\r\n"), ("c", b"AUTH CRAM-MD5\r\n"), ("s", b"334 MTI=\r\n"), ("c", f"{_b64('user ' + digest)}\r\n".encode())]
    hit = _summary(tmp_path, _tcp(talk, 25)).hits[0]
    assert hit.secret == "$cram_md5$MTI=$dXNlciBiOGYwNjk5MTE0YjA1Nzg4OTIyM2RmMDg0ZjgyMjQ2Zg=="


# --- what is no login ----------------------------------------------------------------
@pytest.mark.parametrize("port, text", [
    (43, b"Registrant Email: hostmaster@example.com\r\nOwner: Example Inc\r\n"),
    (3306, b"\x48\x00\x00\x02\xff\x15\x04#28000Access denied for user (using password: YES)"),
    (44818, b"[users]\r\npassword=\r\ngroup=Administrators\r\n"),
    (4000, b"SESSION:\n---TRANSACTION 421, not started"),
])
def test_texts_that_look_like_a_login(tmp_path, port, text) -> None:
    assert not _summary(tmp_path, _tcp([("s", text)], port)).hits


@pytest.mark.parametrize("text", [
    b"usage: login\r\nPassword: %s\r\n",  # a program's own strings
    b"password=${DB_PASS}\r\n",
    b"Password: ********\r\n",
    b"sudo:    bob : TTY=pts/0 ; PWD=/home/bob ; COMMAND=/bin/ls",  # the working directory
    b"\x17\x9bpIn::L\xc6\xcd?\xe0\x8d\xbb\x8a\xf5\x92F\xf5 ",  # ciphertext
    b"PassWord:\x00\x00\x00hidden\x00\x00cmd.exe\x00",
])
def test_values_that_are_no_password(tmp_path, text) -> None:
    assert not [hit for hit in _summary(tmp_path, _tcp([("c", text)], 4000)).hits if hit.secret]


def test_accented_passwords_are_text(tmp_path) -> None:
    summary = _summary(tmp_path, _tcp([("c", "user=zoe password=Contrase\u00f1a1\r\n".encode("latin-1"))], 4000)
                       + _tcp([("c", "user=yan password=Se\u00f1al\u4f60\r\n".encode())], 4000, 50001))
    assert {hit.username for hit in summary.hits if hit.secret} == {"zoe", "yan"}


@pytest.mark.parametrize("query", [
    "partner_uid=o9JecfYE-vSFC1OCbXDJnra2LQPPRlM1ETKuEF9Onaz1rdb", "partner_user_id=Kmtq_e-N",
    "aol_uid=UPa40a6bc8-23ad-11e7-a166-00163e5e0ce6", "uid=U@axAApRQRwAAGthadIAAAAj", "external_user_id=dummy"])
def test_a_visitor_number_is_no_account(tmp_path, query) -> None:
    """Advertising networks tell each other their numbers for a visitor."""
    request = f"GET /sync?{query} HTTP/1.1\r\nHost: ads.example\r\n\r\n".encode()
    assert not _summary(tmp_path, _tcp([("c", request)], 80)).hits


def test_the_list_of_a_password_recovery_tool_is_named(tmp_path) -> None:
    """Stealers carry such tools and send their output as it is."""
    rule = "=" * 50
    text = (f"{rule}\r\nName              : Bob\r\nApplication       : MS Outlook\r\nServer            : mail.example\r\n"
            f"User              : bob@mail.example\r\nPassword          : Hunter2-7\r\nPassword Strength : Strong\r\n{rule}\r\n")
    found, = _summary(tmp_path, _tcp([("c", text.encode())], 2555, server=PUBLIC)).detections
    assert (found["severity"], found["summary"]) == ("high", "Output of a password recovery tool")
    assert "bob@mail.example" in str(found["details"]) and str(found["attack"]).startswith("T1555")


def test_a_login_written_in_text_names_the_account_beside_the_password(tmp_path) -> None:
    summary = _summary(tmp_path, _tcp([("c", b"set user=operator password=Pump4711\r\n")], 4001))
    assert _logins(summary) == {("operator", "Pump4711", "")}


# --- which protocol, and what the server said -------------------------------------------
def test_an_rdp_cookie_is_rdp_on_any_port(tmp_path) -> None:
    cookie = b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=hello\r\n\x01\x00\x08\x00\x03\x00\x00\x00"
    hit = _summary(tmp_path, _tcp([("c", cookie)], 502)).hits[0]
    assert (hit.protocol, hit.username) == ("RDP", "hello")


def _snmp(community: bytes, pdu: int) -> bytes:
    body = b"\x02\x01\x01\x04" + bytes([len(community)]) + community + bytes([pdu]) + b"\x0b\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x00"
    return b"\x30" + bytes([len(body)]) + body


def test_a_community_is_one_credential_and_an_answer_accepts_it(tmp_path) -> None:
    """A poller sends its community with every request: 51,190 hits in 14
    captures of the review, one per packet and in both directions."""
    packets = []
    for _round in range(5):
        for community in (b"wrong", b"plant7"):
            packets.append(Ether() / IP(src=CLIENT, dst=SERVER) / UDP(sport=50161, dport=161) / Raw(_snmp(community, 0xA0)))
        packets.append(Ether() / IP(src=SERVER, dst=CLIENT) / UDP(sport=161, dport=50161) / Raw(_snmp(b"plant7", 0xA2)))
    summary = _summary(tmp_path, packets)
    assert [(hit.secret, hit.count, hit.outcome) for hit in summary.hits] == [("wrong", 5, ""), ("plant7", 5, "ok")]
    assert summary.matches == 10


def test_mqtt_and_radius_say_whether_a_logon_worked() -> None:
    from pcapper.creds import _auth_outcome

    cases = [(b"\x20\x02\x00\x00", 1883, "ok"), (b"\x20\x02\x00\x04", 1883, "failed"), (b"\x20\x02\x00\x03", 1883, ""),
             (b"\x02\x07" + b"\x00" * 18, 1812, "ok"), (b"\x03\x07" + b"\x00" * 18, 1812, "failed"), (b"\x0b\x07" + b"\x00" * 18, 1812, "")]
    for payload, sport, expected in cases:
        assert _auth_outcome(payload, payload.decode("latin-1"), sport) == expected, (payload[:20], sport)


# --- what it amounts to ----------------------------------------------------------------
def _hit(user, secret, *, kind="FTP Login", outcome="", client=CLIENT, server=SERVER, protocol="FTP", packet=1, evidence="", port=21):
    return CredentialHit(packet, 1_700_000_000.0 + packet, client, server, 50000, port, protocol, kind, user, secret, evidence, outcome)


def _found(*hits):
    return [(item["severity"], item["summary"]) for item in findings_of(logins_of(hits))]


def test_the_grade_follows_the_answer_the_account_and_the_way() -> None:
    assert _found(_hit("bob", "x1y2")) == [("warning", "Password in clear text")]
    assert _found(_hit("bob", "x1y2", outcome="ok")) == [("high", "Working password in clear text")]
    assert _found(_hit("bob", "x1y2", outcome="failed")) == [("warning", "Refused password in clear text")]
    assert _found(_hit("root", "x1y2")) == [("critical", "Privileged password in clear text")]
    assert _found(_hit("root", "x1y2", outcome="failed")) == [("warning", "Refused password in clear text")]
    assert _found(_hit("bob", "x1y2", server=PUBLIC)) == [("critical", "Password in clear text over the internet")]
    assert _found(_hit("root", None)) == [("low", "Account name in clear text")]  # named, no password seen
    assert _found(_hit("anonymous", "guest@example.com", outcome="ok")) == []  # FTP's guest


def test_hashes_and_tokens_are_no_working_passwords() -> None:
    crack = "offline-crackable: hashcat -m "
    v2 = _hit("CORP\\bob", "bob::CORP:1:2:3", kind="NetNTLMv2 Hash", protocol="SMB", evidence=crack + "5600", outcome="ok")
    assert _found(v2) == [("low", "Logon that can be guessed offline")]
    assert _found(_hit("CORP\\administrator", "a::", kind="NetNTLMv2 Hash", protocol="SMB", evidence=crack + "5600")) == [
        ("warning", "Privileged logon, guessable offline")]
    assert _found(_hit("bob", "b::", kind="NetNTLMv2 Hash", protocol="HTTP", evidence=crack + "5600", server=PUBLIC)) == [
        ("high", "NTLM logon sent to a public host")]
    cookie = _hit(None, "a81bc81b-dead-4e5d", kind="HTTP Cookie Token", protocol="HTTP", server=PUBLIC, evidence="Cookie: sessionid=a81b")
    assert _found(cookie) == [("low", "Session identifier in clear text")]  # was CRITICAL
    assert _found(_hit(None, "eyJhbGciOi", kind="HTTP Bearer Token", protocol="HTTP")) == [("warning", "Access token in clear text")]


def test_guessing_and_spraying_on_the_scale_of_all_reports() -> None:
    guesses = [_hit("bob", f"guess{i}", outcome="failed", packet=i + 1) for i in range(10)]
    assert _found(*guesses) == [("high", "FTP password guessing")]
    won = _hit("bob", "Right2!", outcome="ok", packet=20)
    assert _found(*guesses, won) == [("critical", "FTP password guessing, one accepted"), ("high", "Working password in clear text")]
    assert _found(*guesses[:9]) == [("warning", "Refused password in clear text")]
    spray = [_hit(f"user{i}", "Winter2026", outcome="failed", packet=i + 1) for i in range(5)]
    assert _found(*spray) == [("high", "FTP password spraying")]
    assert _found(*(_hit(f"user{i}", f"own{i}", outcome="ok", packet=i + 1) for i in range(6))) == [("high", "Working password in clear text")]


def test_a_program_that_makes_up_its_logons() -> None:
    """Dridex sends its check-ins with a new account and password each time."""
    names = ["X70bKG", "us2A4LSmC8", "JQnv4HZ", "bbeDUjAoPLoVl", "fzEVhDoYF7IX"]

    def basic(user, secret, **more):
        return _hit(user, secret, kind="HTTP Basic Auth", protocol="HTTP", port=80, server=PUBLIC, **more)

    found, = findings_of(logins_of(basic(name, f"pw{index}Zx", packet=index + 1, outcome="HTTP 200") for index, name in enumerate(names)))
    assert (found["severity"], found["summary"]) == ("high", "Program with a new account for each logon")
    assert "5 accounts" in str(found["details"]) and "X70bKG" in str(found["details"])
    # Four people with names of their own at a server that asks are none.
    people = _found(*(basic(name, f"pw{index}Zx", packet=index + 1, outcome="ok") for index, name in enumerate(["anna", "bert", "carla", "dirk"])))
    assert people == [("critical", "Password in clear text over the internet")]


@pytest.mark.parametrize("kind, evidence, name", [
    ("HTTP Cookie Token", "Cookie: Session_id=noauth:139", "cookie Session_id"), ("HTTP URL Token", "apiKey=59bf3dba0c", "apiKey"),
    ("HTTP Header Token", "X-Adp-Token: {enc:5SQ5=", "header X-Adp-Token"), ("Token Field", "Token: NPZQ0mYz=", "Token"),
    ("HTTP Bearer Token", "Authorization: Bearer abc=", "HTTP Bearer Token"), ("SRTP Master Key", "a=crypto:1 AES", "SRTP Master Key")])
def test_a_token_is_called_what_its_sender_called_it(kind, evidence, name) -> None:
    login, = logins_of([_hit("", "value", kind=kind, evidence=evidence, protocol="HTTP", port=80)])
    assert token_name(login) == name


def test_one_password_on_several_servers() -> None:
    hits = [_hit("bob", "Same4all", server=f"10.0.0.{n}", packet=n) for n in (20, 21, 22)]
    assert ("warning", "One password used on several servers") in _found(*hits)
    assert ("warning", "One password used on several servers") not in _found(*hits[:2])


def test_a_login_is_told_once_with_its_account() -> None:
    """An account and a password sent apart are one login; the account is
    not listed again without one, and a repeated login keeps its packets."""
    hits = [_hit("bob", None, kind="X User", packet=3), _hit(None, "Secret1", kind="X Password", packet=5, outcome="ok"),
            _hit("bob", "Secret1", kind="X Password", packet=9, outcome="ok")]
    (login,) = logins_of(hits)
    assert (login.account, login.secret, login.packets, login.outcomes, login.count) == ("bob", "Secret1", {5, 9}, Counter(ok=2), 2)


def test_privileged_by_the_account_itself() -> None:
    for name in ("root", "Administrator", "CORP\\Administrator", "administrator@corp.example", "svc_sql", "adm.jones", "jones-admin",
                 "cn=admin,dc=example,dc=org"):
        assert is_privileged(name), name
    for name in ("bob", "world-service-promo", "admission", "badminton", "uid=rooter,dc=root", "sam"):
        assert not is_privileged(name), name


def test_captures_are_judged_together(tmp_path) -> None:
    """Five guesses in each of two rotated files are ten at one account."""
    parts = []
    for part in range(2):
        talk = [("s", b"220 FTP ready\r\n")]
        for i in range(5):
            talk += [("c", b"USER bob\r\n"), ("s", b"331 go on\r\n"), ("c", f"PASS guess{part}{i}\r\n".encode()), ("s", b"530 no\r\n")]
        parts.append(_summary(tmp_path, _tcp(talk, 21, 50000 + part), f"part{part}"))
    assert [item["summary"] for item in parts[0].detections] == ["Refused password in clear text"]
    merged = merge_creds_summaries(parts)
    assert [item["summary"] for item in merged.detections] == ["FTP password guessing"]
    assert merged.total_packets == sum(part.total_packets for part in parts)


def test_an_ftp_reply_after_a_packet_that_the_capture_lacks(tmp_path) -> None:
    """The server's welcome is missing: what the client acknowledges shows that
    it got it, so the reply to the password isn't held back for it."""
    said = [("d", b"220 ready\r\n"), ("c", b"USER bob\r\n"), ("d", b"331 go on\r\n"), ("c", b"PASS made-up\r\n"), ("d", b"230 in\r\n"),
            ("c", b"USER eve\r\n"), ("d", b"331 go on\r\n"), ("c", b"PASS made-up-2\r\n"), ("d", b"530 no\r\n")]
    packets = [packet for packet in ot_talk.tcp(21, said) if b"331 go on" not in bytes(packet)]
    path = ot_talk.save(tmp_path, packets)
    assert [(login.account, login.accepted, login.refused) for login in logins_of(analyze_creds(path, show_status=False).hits)] == [("bob", True, False), ("eve", False, True)]


def test_what_devices_share_on_purpose() -> None:
    """Routers show each other a key, devices take one community: that is no
    password on several servers, and it doesn't cross the internet."""
    keys = [_hit("", "area-key", kind="OSPF Cleartext Authentication", protocol="OSPF", port=None, client=f"192.0.2.{n}", server="224.0.0.5", packet=n) for n in range(1, 5)]
    assert {row[:2] for row in _found(*keys)} == {("warning", "Routing password in clear text")}
    communities = [_hit("", "plant-read", kind="SNMP Community", protocol="SNMP", port=161, server=f"10.0.0.{n}", outcome="ok", packet=n) for n in range(20, 25)]
    assert [row[1] for row in _found(*communities)] == ["SNMP community in clear text"]
