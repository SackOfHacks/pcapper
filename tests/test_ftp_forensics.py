"""--ftp: logons with their outcome, files with path, size and result, listings,
changes, refusals, and what is an attack: guessed passwords, a third host in
PORT, paths that climb out of the server's directory, backdoors."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, save, tcp
from scapy.all import rdpcap

from pcapper import ftp
from pcapper.ftp import analyze_ftp, listed_entries
from pcapper.ftp_control import FtpSessions, eprt_argument, port_argument
from pcapper.reporting import render_ftp_summary

PUBLIC, FAR = "93.184.216.34", "93.184.216.99"


def _talk(text: str) -> list[tuple[str, bytes]]:
    """Lines of "C: USER bob" and "S: 331 go on", each a segment."""
    said = []
    for line in filter(None, (line.strip() for line in text.strip().splitlines())):
        side, _, rest = line.partition(": ")
        said.append(("c" if side == "C" else "d", rest.encode() + b"\r\n"))
    return said


def _logon(user: str = "bob", answer: str = "230 Logged on") -> str:
    return f"S: 220 Test server\nC: USER {user}\nS: 331 Password please\nC: PASS made-up\nS: {answer}\n"


def _read(tmp_path, *texts: str, more: list | None = None, client: str = CLIENT, device: str = DEVICE):
    talks = [tcp(21, _talk(text), sport=40_000 + n, at=1_600_000_000.0 + 100 * n, client=client, device=device) for n, text in enumerate(texts)]
    return analyze_ftp(save(tmp_path, *talks, *(more or [])), show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item["src"], item["dst"]) for item in summary.detections]


def test_addresses_in_port_and_eprt() -> None:
    assert port_argument("192,0,2,1,7,138") == ("192.0.2.1", 1930)
    assert port_argument("999,0,2,1,7,138") is None and port_argument("192,0,2,1,0,0") is None
    assert eprt_argument("!2!2001:db8::1!1930!") == ("2001:db8::1", 1930)
    assert eprt_argument("|1|2001:db8::1|1930|") is None and eprt_argument("|1|192.0.2.1|0|") is None


def test_a_download_with_its_path_size_and_result(tmp_path) -> None:
    dialog = _logon() + """
        C: CWD reports
        S: 250 "/home/reports" is current directory.
        C: PASV
        S: 227 Entering Passive Mode (10,0,0,9,195,80)
        C: RETR ../plan.txt
        S: 150 Opening data connection
        S: 226 Done
    """
    data = tcp(50000, [("d", b"abc"), ("d", b"defgh")], sport=41_000, at=1_600_000_011.2)
    data.insert(5, data[-1])  # the last segment was captured twice
    summary = _read(tmp_path, dialog, more=[data])
    move, = summary.transfers
    assert (move.direction, move.path, move.size, move.captured, move.result, move.account) == ("download", "/home/plan.txt", 8, 8, "complete", "bob")
    logon, = summary.logons
    assert (logon.account, logon.logon, logon.download_count, logon.download_bytes, logon.session_count) == ("bob", "accepted", 1, 8, 1)
    assert (summary.session_count, summary.data_bytes, summary.detections) == (1, 8, [])
    text = render_ftp_summary(summary)
    assert "/home/plan.txt" in text and "complete" in text and "made-up" not in text
    assert "1 session · 1 client -> 1 server" in text


def test_a_command_lost_in_the_capture_does_not_shift_the_replies(tmp_path) -> None:
    packets = tcp(21, _talk(_logon() + "C: CWD a\nS: 250 ok\nC: RETR lost\nS: 550 no\nC: DELE x\nS: 250 gone\nC: DELE y\nS: 550 kept"))
    lost = [packet for packet in packets if b"RETR" not in bytes(packet)]
    summary = analyze_ftp(save(tmp_path, lost), show_status=False)
    assert [(row.detail, row.outcome) for row in summary.changes] == [("a/x", "accepted"), ("a/y", "refused (550 kept)")]


def test_sizes_that_only_the_server_tells(tmp_path) -> None:
    summary = _read(tmp_path, _logon() + "C: SIZE big.iso\nS: 213 5000000\nC: PASV\nS: 227 (10,0,0,9,195,80)\nC: RETR big.iso\nS: 150 go\nS: 226 done\n"
                    "C: STOR no.txt\nS: 553 Not allowed")
    big, refused = summary.transfers
    assert (big.size, big.captured, big.result) == (5_000_000, 0, "complete")
    assert (refused.result, refused.size, refused.reply) == ("refused", None, "Not allowed")
    text = render_ftp_summary(summary)
    assert "4.77 MB" in text and "nothing" in text and "refused (Not allowed)" in text


def test_listings_are_read_in_every_form() -> None:
    unix = "total 2\r\ndrwxr-xr-x 2 0 0 4096 Jan 01 10:00 pub\r\n-rw-r--r-- 1 0 0 2048 Jan 01  2020 a file.txt\r\nlrwxrwxrwx 1 0 0 3 Jan 01 10:00 l -> pub\r\n"
    assert listed_entries(unix) == ["pub/", "a file.txt (2.00 KB)", "l"]
    assert listed_entries("01-02-20  03:04PM       <DIR>          logs\r\n01-02-2020  03:04PM  2,048 x.log\r\n") == ["logs/", "x.log (2.00 KB)"]
    assert listed_entries("type=cdir;modify=1; .\r\ntype=dir;modify=1; pub\r\ntype=file;size=12; n.txt\r\n") == ["pub/", "n.txt (12 B)"]
    assert listed_entries("one\r\ntwo\r\n") == ["one", "two"]


def test_a_listing_and_the_directory_it_shows(tmp_path) -> None:
    dialog = _logon() + 'C: PWD\nS: 257 "/pub" is current directory\nC: PASV\nS: 227 (10,0,0,9,195,80)\nC: LIST -la old\nS: 150 go\nS: 226 done'
    data = tcp(50000, [("d", b"drwxr-xr-x 2 0 0 4096 Jan 01 10:00 pub\r\n-rw-r--r-- 1 0 0 5 Jan 01 10:00 a.txt\r\n")], sport=41_000, at=1_600_000_011.2)
    listing, = _read(tmp_path, dialog, more=[data]).listings
    assert (listing.directory, listing.entry_count, listing.entries) == ("/pub/old", 2, ["pub/", "a.txt (5 B)"])
    assert _read(tmp_path / "..", dialog).listings[0].entry_count is None


def test_changes_and_refusals(tmp_path) -> None:
    summary = _read(tmp_path, _logon() + "C: MKD /new\nS: 257 made\nC: RNFR /a\nS: 350 go on\nC: RNTO /b\nS: 250 ok\nC: SITE CHMOD 777 /b\nS: 200 ok\n"
                    "C: RMD /old\nS: 550 Not empty\nC: SITE HELP\nS: 500 What?")
    assert [(row.action, row.detail, row.outcome) for row in summary.changes] == [
        ("Directory created", "/new", "accepted"), ("File renamed", "/a -> /b", "accepted"), ("Permissions changed", "/b to 777", "accepted"),
        ("Directory deleted", "/old", "refused (550 Not empty)")]
    assert [(row.command, row.reply) for row in summary.refusals] == [("RMD /old", "550 Not empty"), ("SITE HELP", "500 What?")]
    text = render_ftp_summary(summary)
    assert "Changes on the servers" in text and "Commands refused" in text


@pytest.mark.parametrize(("answers", "severity", "title", "technique"), [
    (["530 No"] * 10, "high", "FTP password guessing", "T1110.001"),
    (["530 No"] * 9 + ["", "230 Yes"], "critical", "FTP password guessing, one accepted", "T1110.001"),
])
def test_guessing(tmp_path, answers, severity, title, technique) -> None:
    dialogs = [_logon("admin", answer).replace("made-up", f"made-up-{n}") for n, answer in enumerate(answers)]
    summary = _read(tmp_path, *dialogs)
    found, = summary.detections
    assert (found["severity"], found["summary"], found["attack"], found["src"], found["dst"]) == (severity, title, technique, CLIENT, DEVICE)
    assert f"{len(answers)} logons with {len(answers)} different passwords as admin" in found["details"] and "made-up" not in str(found)


def test_spraying_stuffing_and_a_job_with_an_old_password(tmp_path) -> None:
    one = _read(tmp_path, *(_logon(f"user{n}", "530 No") for n in range(5)))
    assert _titles(one) == [("high", "FTP password spraying", CLIENT, DEVICE)] and one.detections[0]["attack"] == "T1110.003"
    own = _read(tmp_path / "..", *(_logon(f"user{n}", "530 No").replace("made-up", f"made-up-{n}") for n in range(5)))
    assert _titles(own) == [("high", "FTP credential stuffing", CLIENT, DEVICE)] and own.detections[0]["attack"] == "T1110.004"


def test_the_same_wrong_password_again_and_again_is_no_guessing(tmp_path) -> None:
    summary = _read(tmp_path, *(_logon("job", "530 No") for _ in range(12)))
    assert not summary.detections and summary.logons[0].logon == "refused" and summary.logons[0].session_count == 12


def test_guests(tmp_path) -> None:
    inside = _read(tmp_path, _logon("anonymous"), _logon("ftp") + "C: STOR up.bin\nS: 226 ok")
    assert _titles(inside) == [("warning", "Anonymous FTP logon accepted", CLIENT, DEVICE)]
    assert "2 sessions, 1 file written" in inside.detections[0]["details"]
    assert not _read(tmp_path / "..", _logon("anonymous"), device=PUBLIC).detections  # what a public server is for


@pytest.mark.parametrize(("argument", "answer", "severity"), [
    ("PORT 10,0,0,7,0,22", "200 ok", "high"), ("PORT 10,0,0,7,0,22", "500 Illegal PORT command", "warning"), ("EPRT |1|10.0.0.7|25|", "200 ok", "high"),
])
def test_a_bounce_to_a_third_host(tmp_path, argument, answer, severity) -> None:
    summary = _read(tmp_path, _logon() + f"C: {argument}\nS: {answer}\nC: LIST\nS: 425 Can't connect")
    assert _titles(summary) == [(severity, "FTP bounce to a third host", CLIENT, DEVICE)]
    assert "10.0.0.7:" in summary.detections[0]["details"] and summary.detections[0]["attack"] == "T1046"


def test_no_bounce(tmp_path) -> None:
    own = _logon() + "C: PORT 10,0,0,5,200,1\nS: 200 ok"
    assert not _read(tmp_path, own).detections
    # The client's own address behind a router, seen from either side.
    assert not _read(tmp_path / "..", own, client=PUBLIC).detections
    assert not analyze_ftp(save(tmp_path, tcp(21, _talk(_logon() + "C: PORT 93,184,216,99,200,1\nS: 200 ok"), device=PUBLIC), name="nat.pcap"),
                           show_status=False).detections
    # Two servers that hand a file to each other.
    first = tcp(21, _talk(_logon() + "C: PASV\nS: 227 (10,0,0,9,200,1)"), sport=40_001)
    second = tcp(21, _talk(_logon() + "C: PORT 10,0,0,9,200,1\nS: 200 ok"), sport=40_002, device=OTHER, at=1_600_000_050.0)
    assert not analyze_ftp(save(tmp_path, first, second, name="fxp.pcap"), show_status=False).detections


def test_data_from_another_address_is_told_once(tmp_path) -> None:
    summary = _read(tmp_path, _logon() + "C: PASV\nS: 227 (10,0,0,77,200,1)\nC: PASV\nS: 227 (10,0,0,77,200,2)")
    assert _titles(summary) == [("low", "Data connections sent to another address", CLIENT, DEVICE)]
    assert "10.0.0.77" in summary.detections[0]["details"] and "2 times" in summary.detections[0]["details"]


@pytest.mark.parametrize(("command", "answer", "expected"), [
    ("RETR ../../../../etc/hosts", "226 done", "high"), ("RETR ../../../../etc/hosts", "550 no", "warning"), ("CWD ../..", "250 ok", None),
    ("RETR ../a.txt", "226 done", None),
])
def test_paths_that_climb_out(tmp_path, command, answer, expected) -> None:
    found = [item for item in _read(tmp_path, _logon() + f"C: {command}\nS: {answer}").detections]
    assert [(item["severity"], item["summary"]) for item in found] == ([(expected, "Path traversal over FTP")] if expected else [])


def test_commands_that_run_or_copy_something(tmp_path) -> None:
    ran = _read(tmp_path, _logon() + "C: SITE EXEC id\nS: 200 uid=0")
    assert _titles(ran) == [("high", "SITE EXEC on an FTP server", CLIENT, DEVICE)]
    copy = "C: SITE CPFR /etc/hosts\nS: 350 go on\nC: SITE CPTO /srv/x\nS: 250 Copy successful"
    copied = _read(tmp_path / "..", "S: 220 Test server\n" + copy)
    assert _titles(copied) == [("high", "Files copied on the server without a logon", CLIENT, DEVICE)]
    assert copied.changes[0].detail == "/etc/hosts -> /srv/x"
    assert not analyze_ftp(save(tmp_path, tcp(21, _talk(_logon() + copy)), name="own.pcap"), show_status=False).detections


def test_an_overlong_command(tmp_path) -> None:
    summary = _read(tmp_path, "S: 220 Test server\nC: USER " + "A" * 900 + "\nS: 530 No")
    assert _titles(summary) == [("high", "Overlong FTP command", CLIENT, DEVICE)] and "900 characters" in summary.detections[0]["details"]


def test_the_backdoor_of_vsftpd(tmp_path) -> None:
    knock = "S: 220 (vsFTPd 2.3.4)\nC: USER x:)\nS: 331 Password please\nC: PASS made-up"
    tried = _read(tmp_path, knock)
    assert _titles(tried) == [("high", "Backdoor of vsftpd 2.3.4 tried", CLIENT, DEVICE)]
    shell = tcp(6200, [("c", b"id\n"), ("d", b"uid=0(root)\n")], sport=41_000, at=1_600_000_020.0)
    opened = _read(tmp_path / "..", knock, more=[shell])
    assert _titles(opened) == [("critical", "Backdoor of vsftpd 2.3.4 opened", CLIENT, DEVICE)] and opened.data_bytes == 0


def test_uploads_to_the_internet(tmp_path) -> None:
    upload = "C: PASV\nS: 227 (93,184,216,34,195,80)\nC: STOR {}\nS: 150 go\nS: 226 done"
    data = tcp(50000, [("c", b"x" * 700)], sport=41_000, at=1_600_000_009.2, device=PUBLIC)
    plain = _read(tmp_path, _logon() + upload.format("notes.txt"), more=[data], device=PUBLIC)
    assert _titles(plain) == [("warning", "Files uploaded to a public FTP server", CLIENT, PUBLIC)]
    assert plain.detections[0]["attack"] == "T1048.003" and "1 file, 700 B: notes.txt" in plain.detections[0]["details"]
    loot = _read(tmp_path / "..", _logon() + upload.format("PW_ann-DESK1_2024_01_02_03_04_05.html"), more=[data], device=PUBLIC)
    assert _titles(loot) == [("high", "Stolen data uploaded over FTP", CLIENT, PUBLIC)]
    assert "named as Agent Tesla names passwords" in loot.detections[0]["details"]


def test_a_web_script_on_an_internal_server(tmp_path) -> None:
    summary = _read(tmp_path, _logon() + "C: STOR /www/x.php\nS: 226 ok")
    assert _titles(summary) == [("warning", "Web script uploaded over FTP", CLIENT, DEVICE)] and summary.detections[0]["attack"] == "T1505.003"


def test_tls_ends_what_can_be_read(tmp_path) -> None:
    summary = _read(tmp_path, "S: 220 Test server\nC: AUTH TLS\nS: 234 go on\nC: \x16\x03\x01")
    assert [(row.logon, row.account) for row in summary.logons] == [("encrypted", "")] and summary.servers[0].tls == "used"
    refused = _read(tmp_path / "..", "S: 220 Test server\nC: AUTH TLS\nS: 500 no\n" + _logon())
    assert refused.servers[0].tls == "refused"


def test_port_20_alone_is_no_ftp_session(tmp_path) -> None:
    summary = analyze_ftp(save(tmp_path, tcp(41_000, [("c", b"some data")], sport=20)), show_status=False)
    assert summary.session_count == 0 and "no command for it" in summary.notes[0]
    text = render_ftp_summary(summary)
    assert "no FTP control connection" in text and "Port 20 carried 9 B" in text


def test_connections_beyond_the_limit_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(ftp, "_MAX_CONNECTIONS", 1)
    data = [tcp(20, [("d", b"x")], sport=41_000 + n) for n in range(3)]
    assert "PCAPPER_MAX_FTP_DATA_CONNECTIONS" in analyze_ftp(save(tmp_path, *data), show_status=False).errors[0]


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _read(tmp_path, _logon() + "C: DELE /a\nS: 250 ok")
    path = tmp_path / "talk.pcap"
    assert analyze_ftp(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk


def test_several_captures_as_one(tmp_path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    parts = [analyze_ftp(save(tmp_path, tcp(21, _talk(_logon() + "C: STOR /a\nS: 226 ok"), sport=40_000 + n, at=1_600_000_000.0 + n), name=f"{n}.pcap"),
                         show_status=False)
             for n in range(2)]
    merged = merge_generic_rollup_summaries(parts)
    logon, = merged.logons
    assert (logon.session_count, logon.upload_count, len(merged.transfers), merged.servers[0].session_count) == (2, 2, 2, 2)
    assert "all captures (2)" in render_ftp_summary(merged)


@pytest.mark.parametrize(("lacks", "told"), [
    ("", [("bob", True), ("eve", False)]),
    ("331", [("bob", True), ("eve", False)]),  # both of them
    ("220", [("bob", True), ("eve", False)]),
    ("230", [("bob", None), ("eve", False)]),
    ("530", [("bob", True), ("eve", None)]),
    ("USER eve", [("bob", True), (None, False)]),
])
def test_a_reply_after_a_gap_belongs_to_the_last_command(lacks: str, told: list) -> None:
    """The reply to the password was taken for one to an earlier command, so
    an accepted logon was told as refused."""
    said = ["220 ready", "USER bob", "331 go on", "PASS made-up", "230 in", "USER eve", "331 go on", "PASS made-up-2", "530 no"]
    for acknowledges in (True, False):  # --files has no acknowledgements
        reader, at = FtpSessions(), {True: 100, False: 900}
        for packet, line in enumerate(said, 1):
            server = line[:3].isdecimal()
            ends = ("10.0.0.9", "10.0.0.5", 21, 40_000) if server else ("10.0.0.5", "10.0.0.9", 40_000, 21)
            data = line.encode() + b"\r\n"
            if not lacks or not line.startswith(lacks):
                if acknowledges and reader.waiting:
                    reader.acknowledged(*ends, at[not server])
                reader.feed(*ends, at[server], data, packet=packet)
            at[server] += len(data)
        session, = reader.finish()
        # Without them, what the client said after a gap comes after all that the server said.
        expected = told if acknowledges or lacks != "USER eve" else [("bob", True), (None, None)]
        assert [(login.user, login.accepted) for login in session.logins] == expected, acknowledges
