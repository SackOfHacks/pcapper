"""--email: the messages of SMTP, POP3 and IMAP with their outcome, files and
links; what a message or a dialog proves against its sender."""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile

import pytest
from ot_talk import CLIENT, DEVICE, save, tcp

import pcapper.email as email
from pcapper.email import analyze_email
from pcapper.pcap_cache import iter_packets
from pcapper.reporting import render_email_summary

OUTSIDE = "93.184.216.34"


def _b64(raw: bytes) -> str:
    return base64.encodebytes(raw).decode().replace("\n", "\r\n")


def _mail(*parts: tuple[str, bytes], body: str = "Hello,\r\nsee below.", **headers: str) -> str:
    """A message with files; the headers' names have "_" for "-"."""
    known = {"from": "Ann <ann@example.org>", "to": "bob@example.net", "subject": "Lunch", "date": "Mon, 1 Jan 2024 10:00:00 +0000",
             "message_id": "<1@example.org>", **headers}
    head = "".join(f"{name.replace('_', '-').title()}: {value}\r\n" for name, value in known.items() if value)
    if not parts:
        return f"{head}\r\n{body}\r\n"
    files = "".join(f'--cut\r\nContent-Type: application/octet-stream; name="{name}"\r\nContent-Transfer-Encoding: base64\r\n'
                    f'Content-Disposition: attachment; filename="{name}"\r\n\r\n{_b64(content)}\r\n' for name, content in parts)
    return f'{head}Content-Type: multipart/mixed; boundary="cut"\r\n\r\n--cut\r\nContent-Type: text/plain\r\n\r\n{body}\r\n{files}--cut--\r\n'


def _smtp(text: str = "", *, sender: str = "ann@example.org", to: tuple[str, ...] = ("bob@example.net",), end: str = "250 2.0.0 queued",
          rcpt: str = "250 ok", before: tuple = (), after: tuple = ()) -> list[tuple[str, bytes]]:
    said = [("d", "220 mx.example.net ESMTP"), ("c", "EHLO pc7.example.org"), ("d", "250-mx.example.net\r\n250 SIZE 1000000"), *before,
            ("c", f"MAIL FROM:<{sender}>"), ("d", "250 ok")]
    for one in to:
        said += [("c", f"RCPT TO:<{one}>"), ("d", rcpt)]
    if text:
        said += [("c", "DATA"), ("d", "354 go ahead"), ("c", text.replace("\r\n.", "\r\n..") + "."), ("d", end)]
    said += [*after, ("c", "QUIT"), ("d", "221 bye")]
    return [(side, line.encode() + b"\r\n") for side, line in said]


def _pop3(*said: tuple[str, str]) -> list[tuple[str, bytes]]:
    return [(side, line.encode() + b"\r\n") for side, line in (("d", "+OK ready"), ("c", "USER ann"), ("d", "+OK"), ("c", "PASS made-up"),
                                                               ("d", "+OK"), *said)]


def _run(tmp_path, *talks, **names):
    return analyze_email(save(tmp_path, *talks, **names), show_status=False)


def _titles(summary) -> list[tuple]:
    return [(item["severity"], item["summary"], item["src"], item["dst"], item.get("attack", "")) for item in summary.detections]


def _zip(**files: bytes) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        for name, content in files.items():
            archive.writestr(name.replace("__", "/").replace("_", "."), content)
    return raw.getvalue()


PROGRAM = b"MZ" + bytes(200)


def test_a_mail_with_its_way_files_and_links(tmp_path) -> None:
    received = "from mx1.example.org (mx1.example.org [198.51.100.7]) by mx.example.net with ESMTP; Mon, 1 Jan 2024 10:00:05 +0000\r\n" \
               "Received: from pc7 ([10.0.0.5]) by mx1.example.org with SMTP; Mon, 1 Jan 2024 10:00:01 +0000"
    text = _mail(("list.txt", b"plain words"), body="See http://www.example.org/a.\r\n.dot first", received=received, x_mailer="Mutt",
                 subject="=?utf-8?q?Mittagessen_f=C3=BCr_zwei?=")
    mail, = _run(tmp_path, tcp(25, _smtp(text))).messages
    assert (mail.sender, mail.to, mail.subject, mail.message_id) == ("Ann <ann@example.org>", "bob@example.net", "Mittagessen für zwei",
                                                                     "<1@example.org>")
    assert (mail.envelope_from, mail.recipients, mail.outcome, mail.program, mail.whole) == ("ann@example.org", ["bob@example.net"], "accepted",
        "Mutt", True)
    assert mail.passed == ["pc7 [10.0.0.5]", "mx1.example.org", "mx.example.net"]
    assert mail.links == ["http://www.example.org/a"]
    item, = mail.attachments
    assert (item.name, item.file_type, item.sha256, item.whole) == ("list.txt", "TEXT", hashlib.sha256(b"plain words").hexdigest(), True)
    assert mail.size_bytes == len(text) and mail.packet == 7


@pytest.mark.parametrize("talk, outcome, refused", [
    (_smtp(_mail(), end="554 5.7.1 blocked"), "refused (554 5.7.1 blocked)", []),
    (_smtp(rcpt="550 5.1.1 unknown user"), "refused (550 5.1.1 unknown user)", ["bob@example.net (550 5.1.1 unknown user)"]),
    (_smtp(), "not sent", []),
    ([part for part in _smtp(_mail()) if part[0] == "c"], "no answer captured", []),  # the server's side is missing
])
def test_the_outcome_is_the_servers_word(tmp_path, talk, outcome, refused) -> None:
    mail, = _run(tmp_path, tcp(25, talk)).messages
    assert (mail.outcome, mail.refused) == (outcome, refused)
    assert bool(mail.subject) == (outcome not in ("not sent", "refused (550 5.1.1 unknown user)"))


def test_several_mails_of_a_connection_and_commands_sent_ahead(tmp_path) -> None:
    talk = [("d", b"220 mx ESMTP\r\n"), ("c", b"EHLO a\r\n"), ("d", b"250 PIPELINING\r\n"),
            ("c", b"MAIL FROM:<a@example.org>\r\nRCPT TO:<x@example.net>\r\nRCPT TO:<y@example.net>\r\nDATA\r\n"),
            ("d", b"250 ok\r\n550 no such user\r\n"),
            ("d", b"250 ok\r\n354 go\r\n"), ("c", (_mail(subject="One")
                                                   + ".\r\nMAIL FROM:<b@example.org>\r\nRCPT TO:<z@example.net>\r\nDATA\r\n").encode()),
            ("d", b"250 queued\r\n250 ok\r\n250 ok\r\n354 go\r\n"), ("c", (_mail(subject="Two") + ".\r\nQUIT\r\n").encode()),
            ("d", b"250 queued\r\n221 bye\r\n")]
    summary = _run(tmp_path, tcp(25, talk))
    assert [(mail.envelope_from, mail.subject, mail.recipients, len(mail.refused), mail.outcome) for mail in summary.messages] == [
        ("a@example.org", "One", ["y@example.net"], 1, "accepted"), ("b@example.org", "Two", ["z@example.net"], 0, "accepted")]


def test_chunks_of_rfc3030(tmp_path) -> None:
    text = _mail(subject="In chunks", body="QUIT\r\nMAIL FROM:<nobody@example.org>").encode()
    talk = [("d", b"220 mx ESMTP\r\n"), ("c", b"EHLO a\r\n"), ("d", b"250 CHUNKING\r\n"), ("c", b"MAIL FROM:<a@example.org>\r\n"),
            ("d", b"250 ok\r\n"),
            ("c", b"RCPT TO:<x@example.net>\r\n"), ("d", b"250 ok\r\n"), ("c", b"BDAT 100\r\n" + text[:100]), ("d", b"250 100 bytes\r\n"),
            ("c", b"BDAT %d LAST\r\n" % (len(text) - 100) + text[100:]), ("d", b"250 queued\r\n"), ("c", b"QUIT\r\n"), ("d", b"221 bye\r\n")]
    mail, = _run(tmp_path, tcp(25, talk)).messages
    assert (mail.subject, mail.size_bytes, mail.outcome) == ("In chunks", len(text), "accepted")


def test_mails_read_over_pop3(tmp_path) -> None:
    lines = _mail(subject="Read", body="+OK is no answer here\r\nUSER nobody")
    summary = _run(tmp_path, tcp(110, _pop3(("c", "LIST"), ("d", "+OK 2 messages\r\n1 120\r\n2 300\r\n."), ("c", "RETR 2"),
                                            ("d", f"+OK 300 octets\r\n{lines}."),
                                            ("c", "RETR 3"), ("d", "-ERR no such message"), ("c", "QUIT"), ("d", "+OK bye"))))
    mail, = summary.messages
    assert (mail.fetched, mail.outcome, mail.subject, mail.flow, mail.size_bytes) == (True, "read", "Read", (DEVICE, CLIENT), len(lines))
    logon, = summary.logons
    assert (logon.account, logon.mechanism, logon.outcome) == ("ann", "USER/PASS", "accepted")
    assert "made-up" not in repr(summary) and "made-up" not in render_email_summary(summary)


def test_mails_read_and_stored_over_imap(tmp_path) -> None:
    text, stored, head = _mail(subject="In parts").encode(), _mail(subject="Stored").encode(), b"Subject: Head only\r\nFrom: ann@example.org\r\n\r\n"
    said = [("d", b"* OK IMAP4 ready\r\n"), ("c", b"a1 LOGIN ann made-up\r\n"), ("d", b"a1 OK done\r\n"),
            ("c", b"a2 FETCH 1 BODY[HEADER.FIELDS (SUBJECT FROM)]\r\n"),
            ("d", b"* 1 FETCH (BODY[HEADER.FIELDS (SUBJECT FROM)] {%d}\r\n%s)\r\na2 OK done\r\n" % (len(head), head)),
            ("c", b"a3 FETCH 2 BODY[]<0.60>\r\n"),
            ("d", b"* 2 FETCH (BODY[]<0> {60}\r\n%s)\r\na3 OK done\r\n" % text[:60]), ("c", b"a4 FETCH 2 BODY[]<60.9000>\r\n"),
            ("d", b"* 2 FETCH (BODY[]<60> {%d}\r\n%s)\r\na4 OK done\r\n" % (len(text) - 60, text[60:])),
            ("c", b"a5 APPEND Sent {%d}\r\n" % len(stored)),
            ("d", b"+ go ahead\r\n"), ("c", stored + b"\r\n"), ("d", b"a5 OK stored\r\n")]
    summary = _run(tmp_path, tcp(143, said))
    assert [(mail.subject, mail.fetched, mail.outcome, mail.size_bytes) for mail in summary.messages] == [
        ("Head only", True, "headers read", len(head)), ("In parts", True, "read", len(text)), ("Stored", False, "no answer captured", len(stored))]


@pytest.mark.parametrize("name, content, title, severity", [
    ("invoice.pif", PROGRAM, "Program sent by mail", "high"),
    ("invoice.zip", _zip(invoice_scr=b"x"), "Archive with a program sent by mail", "high"),
    ("invoice.docx", _zip(word__document_xml=b"<w/>", word__vbaProject_bin=b"x"), "Document with a macro sent by mail", "warning"),
    ("note.one", bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3") + bytes(64) + bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
     + (46).to_bytes(8, "little") + bytes(12) + b"<job><script language='x'>words</script></job>", "OneNote file with a script sent by mail", "high"),
    ("run.vbs", b"words", "Script sent by mail", "high"),
])
def test_an_attachment_that_can_run(tmp_path, name, content, title, severity) -> None:
    summary = _run(tmp_path, tcp(25, _smtp(_mail((name, content)))), name="a.pcap")
    assert _titles(summary) == [(severity, title, CLIENT, DEVICE, "T1566.001")]
    assert summary.messages[0].problems == [title]
    refused = _run(tmp_path, tcp(25, _smtp(_mail((name, content)), end="554 no")), name="b.pcap")
    assert [row[:2] for row in _titles(refused)] == [({"high": "warning", "warning": "low"}[severity], f"{title}, refused")]


def test_what_files_tells_is_marked(tmp_path) -> None:
    fetched = _pop3(("c", "RETR 1"), ("d", f"+OK\r\n{_mail(('invoice.pif', PROGRAM))}."))
    item, = _run(tmp_path, tcp(110, fetched, device=OUTSIDE)).detections
    assert (item["src"], item["dst"], item["from"]) == (OUTSIDE, CLIENT, "Files")


def test_harmless_attachments_are_no_finding(tmp_path) -> None:
    files = [("a.pdf", b"%PDF-1.4 x"), ("b.docx", _zip(word__document_xml=b"<w/>")), ("c.zip", _zip(readme_txt=b"x")),
             ("d.jpg", b"\xff\xd8\xff\xe0" + bytes(20))]
    assert not _run(tmp_path, tcp(25, _smtp(_mail(*files)))).detections


@pytest.mark.parametrize("headers, severity", [
    ({"from": '"billing@bank.example.com" <x@evil.example.org>'}, "warning"),
    ({"from": '"billing@bank.example.com" <x@evil.example.org>', "authentication_results": "mx.example.net; spf=fail smtp.mailfrom=a; dmarc=fail"},
     "high"),
    ({"authentication_results": "mx.example.net; dmarc=fail header.from=example.org"}, "warning"),
    ({"authentication_results": "mx.example.net; spf=softfail", "reply_to": "ann@other.example.com"}, "warning"),
    ({"authentication_results": "mx.example.net; spf=softfail; dkim=pass"}, ""),
    ({"reply_to": "list@other.example.com"}, ""),
    ({"from": '"ann@example.org" <ann@mail.example.org>', "authentication_results": "mx.example.net; spf=pass; dkim=none"}, ""),
])
def test_a_forged_sender_needs_proof(tmp_path, headers, severity) -> None:
    summary = _run(tmp_path, tcp(25, _smtp(_mail(**headers))))
    assert _titles(summary) == ([(severity, "Mail with a forged sender", CLIENT, DEVICE, "T1684.002")] if severity else [])


def test_a_host_that_sends_in_bulk(tmp_path) -> None:
    def talks(count: int, **how) -> list:
        return [tcp(25, _smtp(_mail(), sender=f"ann@d{n}.example" if n < 9 else "ann@example.org", end="554 blocked" if n == 2 else "250 ok"),
                    device=f"93.184.216.{n}", sport=41000 + n, at=1.6e9 + 100 * n) for n in range(1, count + 1)]

    item, = _run(tmp_path, *talks(5), name="many.pcap").detections
    assert (item["severity"], item["summary"], item["src"], item["dst"],
            item["attack"]) == ("high", "Mail sent in bulk by a host", CLIENT, "", "T1566")
    assert item["details"].startswith("5 mails under 5 sender domains, 1 refused, to 5 mail servers; it calls itself pc7.example.org")
    assert not _run(tmp_path, *talks(4), name="few.pcap").detections
    takes = tcp(25, _smtp(_mail()), client="10.0.0.77", device=CLIENT, sport=42000)
    assert not _run(tmp_path, *talks(5), takes, name="server.pcap").detections  # a mail server's work


def test_addresses_guessed_at_a_server(tmp_path) -> None:
    def talk(count: int) -> list:
        return tcp(25, _smtp(to=tuple(f"user{n}@example.net" for n in range(count)), rcpt="550 5.1.1 no such user"), client=OUTSIDE)

    assert _titles(_run(tmp_path, talk(10), name="ten.pcap")) == [("warning", "Mail addresses guessed at a server", OUTSIDE, DEVICE, "T1589.002")]
    assert not _run(tmp_path, talk(9), name="nine.pcap").detections


def test_a_server_that_relays_for_strangers(tmp_path) -> None:
    taken = tcp(25, _smtp(_mail()), client=OUTSIDE)
    sent_on = tcp(25, _smtp(_mail()), client=DEVICE, device="93.184.216.99", sport=41000, at=1.6e9 + 60)
    assert _titles(_run(tmp_path, taken, sent_on, name="relay.pcap")) == [("warning", "Mail server relays for strangers", OUTSIDE, DEVICE, "")]
    login = (("c", "AUTH PLAIN " + base64.b64encode(b"\0ann\0made-up").decode()), ("d", "235 ok"))
    known = tcp(25, _smtp(_mail(), before=login), client=OUTSIDE)
    assert not _run(tmp_path, known, sent_on, name="known.pcap").detections
    assert not _run(tmp_path, taken, name="own.pcap").detections


def test_mail_inside_tls_is_counted_but_not_read(tmp_path) -> None:
    hello = b"\x16\x03\x01\x00\x20\x01" + bytes(31)
    start = [("d", b"220 mx ESMTP\r\n"), ("c", b"EHLO a\r\n"), ("d", b"250 STARTTLS\r\n"), ("c", b"STARTTLS\r\n"), ("d", b"220 go\r\n"), ("c", hello)]
    summary = _run(tmp_path, tcp(587, start), tcp(993, [("c", hello), ("d", b"\x16\x03\x03\x00\x05\x02" + bytes(4))], sport=41000))
    assert sorted((row.protocol, row.port, row.tls) for row in summary.connections) == [("IMAP", 993, "from the start"),
        ("SMTP", 587, "after STARTTLS")]
    text = render_email_summary(summary)
    assert "no mail in clear" in text and "2 inside TLS" in text


def test_a_missing_part_is_told(tmp_path) -> None:
    text = _mail(("a.pif", PROGRAM + b"\x01" * 3000))
    talk = tcp(25, [*_smtp(text)[:9], *(("c", text.encode()[at:at + 500]) for at in range(0, len(text), 500)), ("c", b".\r\n"), ("d", b"250 ok\r\n")])
    del talk[14]
    mail, = _run(tmp_path, talk).messages
    assert (mail.whole, mail.subject, mail.outcome, mail.attachments[0].whole) == (False, "Lunch", "accepted", False)


def test_limits_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(email, "_MOST_BYTES", 100)
    monkeypatch.setattr(email, "_MOST_MESSAGES", 1)
    summary = _run(tmp_path, tcp(25, _smtp(_mail())), tcp(25, _smtp(_mail()), sport=41000))
    assert len(summary.messages) == 1 and summary.messages[0].size_bytes == 100
    assert any("PCAPPER_MAX_MAILS" in error for error in summary.errors) and any("PCAPPER_MAX_MAIL_BYTES" in error for error in summary.errors)


def test_a_broken_message_does_not_stop_the_reading(tmp_path) -> None:
    broken = "From: =?no-such-set?q?=FF?= <a@example.org\r\nContent-Type: multipart/mixed; boundary=\"\xff\"\r\nContent-Transfer-Encoding: \xff\r\n\r\n--\xff\r\n"
    summary = _run(tmp_path, tcp(25, _smtp(broken)), tcp(25, _smtp(_mail()), sport=41000))
    assert [mail.subject for mail in summary.messages] == ["", "Lunch"] and not summary.errors


def test_no_mail(tmp_path) -> None:
    summary = _run(tmp_path, tcp(80, [("c", b"GET /MAIL HTTP/1.1\r\nFrom: ann@example.org\r\n\r\n")]),
                   tcp(110, [("c", b"\x16\x03\x01\x00\x05")], sport=41000))
    assert not summary.connections
    assert "no mail (SMTP, POP3 or IMAP) in this capture" in render_email_summary(summary)


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    path = save(tmp_path, tcp(25, _smtp(_mail(("a.pif", PROGRAM)))), tcp(110, _pop3(("c", "RETR 1"), ("d", f"+OK\r\n{_mail()}.")), sport=41000))
    assert analyze_email(path, show_status=False, packets=list(iter_packets(path, show_status=False))) == analyze_email(path, show_status=False)


def test_a_session_that_began_before_the_capture(tmp_path) -> None:
    text = _mail().encode()
    said = [("d", b"* 2 EXISTS\r\n* 1 RECENT\r\n"), ("c", b"12 noop\r\n"), ("d", b"12 OK NOOP completed.\r\n"), ("c", b"13 UID fetch 12 (UID BODY.PEEK[])\r\n"),
            ("d", b"* 2 FETCH (UID 12 BODY[] {%d}\r\n%s)\r\n13 OK done\r\n" % (len(text), text))]
    for begin in range(4):
        summary = analyze_email(save(tmp_path, tcp(143, said[begin:], opened=False), name=f"{begin}.pcap"), show_status=False)
        assert [(mail.protocol, mail.client, mail.subject, mail.fetched) for mail in summary.messages] == [("IMAP", CLIENT, "Lunch", True)], begin


def test_mail_through_a_web_proxy(tmp_path) -> None:
    asked = [("c", b"CONNECT mx.example.net:25 HTTP/1.0\r\n\r\n"), ("d", b"HTTP/1.0 200 Connection established\r\n\r\n")]
    summary = analyze_email(save(tmp_path, tcp(8080, asked + _smtp(_mail()))), show_status=False)
    assert [(mail.client, mail.server, mail.port, mail.subject) for mail in summary.messages] == [(CLIENT, DEVICE, 8080, "Lunch")]
    refused = [asked[0], ("d", b"HTTP/1.0 403 Forbidden\r\n\r\n220 is no greeting of a mail server")]
    assert not analyze_email(save(tmp_path, tcp(8080, refused), name="refused.pcap"), show_status=False).messages
    page = [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n"), *_smtp(_mail())]  # a page about mail
    assert not analyze_email(save(tmp_path, tcp(8080, page), name="page.pcap"), show_status=False).connections
