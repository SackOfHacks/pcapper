"""--syslog: which devices log what, and what their messages prove by their
whole form -- logons, commands, blocked connections, a cleared log."""

from __future__ import annotations

import pytest
from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

from pcapper import syslog as syslog_module
from pcapper import syslog_text
from pcapper.reporting import render_syslog_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.syslog import analyze_syslog
from pcapper.utils import clear_analysis_memo

T0 = 1_700_000_000.0
HOST, COLLECTOR, SOURCE, OUTSIDE = "10.0.0.5", "10.0.0.2", "203.0.113.9", "93.184.216.7"
SSHD = "<86>Oct 11 22:14:15 web01 sshd[812]: "


def _log(text, src: str = HOST, dst: str = COLLECTOR, dport: int = 514, sport: int = 50000):
    return Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=text if isinstance(text, bytes) else text.encode())


def _segment(data: bytes, seq: int, dport: int = 601):
    return Ether() / IP(src=HOST, dst=COLLECTOR) / TCP(sport=40000, dport=dport, seq=seq, flags="PA") / Raw(load=data)


def _analyze(tmp_path, packets, name: str = "log.pcap"):
    for n, pkt in enumerate(packets):
        pkt.time = T0 + n
    path = tmp_path / name
    wrpcap(str(path), packets)
    clear_analysis_memo()
    return analyze_syslog(path, show_status=False)


def _titles(summary):
    return [(row["severity"], row["summary"], row["src"], row["dst"], row.get("attack")) for row in summary.detections]


def _refused(count: int, user: str = "root", first: int = 0):
    return [_log(f"{SSHD}Failed password for {user} from {SOURCE} port {4000 + first + n} ssh2") for n in range(count)]


def test_a_device_with_the_levels_of_its_messages(tmp_path) -> None:
    summary = _analyze(tmp_path, [_log("<34>1 2003-10-11T22:14:15.003Z web01 su 77 ID47 [a@1 b=\"c]\"] disk full"),
                                  _log("<189>Oct 11 22:14:15 web01 cron[4]: tick 5"), _log("<189>Oct 11 22:14:15 web01 cron[4]: tick 6")])
    device = summary.devices[0]
    assert (device.sender, device.collector, dict(device.names), dict(device.programs), dict(device.levels)) == (
        HOST, COLLECTOR, {"web01": 3}, {"su": 1, "cron": 2}, {"critical": 1, "notice": 2})
    assert [(row.level, row.device, row.program, row.example, row.message_count) for row in summary.kinds.values()] == [
        ("critical", "web01", "su", "disk full", 1), ("notice", "web01", "cron", "tick 5", 2)]
    assert (summary.message_count, summary.first_seen, summary.last_seen, summary.detections) == (3, T0, T0 + 2, [])


def test_text_counts_at_a_collector_and_elsewhere_only_with_a_header(tmp_path) -> None:
    summary = _analyze(tmp_path, [_log("no header at all"), _log(bytes(range(128, 200))), _log("<13>Oct 11 22:14:15 web01 app: x", dport=6000),
                                  _log("<13>just a number in front", dport=6000), _log("<html>no log</html>", dport=6000)])
    assert (summary.message_count, summary.other_count, [row.level for row in summary.messages]) == (2, 1, ["none given", "notice"])
    assert "no syslog messages" in render_syslog_summary(_analyze(tmp_path, [_log("<html></html>", dport=80)]))


@pytest.mark.parametrize("text, expected", [
    ("<189>45: rtr1: 000046: *Mar  1 00:01:02.003 UTC: %SYS-5-CONFIG_I: Configured", (5, "Mar  1 00:01:02.003", "rtr1", "SYS-5-CONFIG_I")),
    ("<187>Oct 21 12:55:08 rtr01 Rib: %OSPF-4-OSPF_ADJACENCY_TEARDOWN: NGB 172.16.0.2",
     (3, "Oct 21 12:55:08", "rtr01", "OSPF-4-OSPF_ADJACENCY_TEARDOWN")),
    ("<166>%PIX-6-302014: Teardown TCP connection 1", (6, "", "", "PIX-6-302014")),
    ("<13>Nov 24 10:00:00 robin: Hello", (5, "Nov 24 10:00:00", "", "robin")),
    ("<13>2020-01-02T10:00:00.1+01:00 web01 app: x", (5, "2020-01-02T10:00:00.1+01:00", "web01", "app")),
    ("<134> 02/08/2010:18:34:19 GMT ns PPE-0 : EVENT DEVICEUP 95 :  Device", (6, "02/08/2010:18:34:19", "ns", "PPE-0")),
    ("<999>x", (None, "", "", "")), ("<13>x: y", (5, "", "", ""))])
def test_headers(text, expected) -> None:
    line = syslog_text.read(text)
    assert (line.level, line.logged, line.host, line.program) == expected


def test_refused_logons_name_the_device_the_user_and_the_source(tmp_path) -> None:
    summary = _analyze(tmp_path, _refused(3))
    row = summary.logons[0]
    assert (row.sender, row.device, row.user, row.source, row.way, row.result, row.logon_count) == (
        HOST, "web01", "root", SOURCE, "SSH (password)", "refused", 3)
    assert _titles(summary) == [("low", "Logon refused, by a device's log", SOURCE, HOST, None)]


def test_guessing_and_a_guess_that_was_right(tmp_path) -> None:
    title = "Password guessing, by a device's log"
    assert _titles(_analyze(tmp_path, _refused(12))) == [("high", title, SOURCE, HOST, "T1110.001")]
    summary = _analyze(tmp_path, _refused(12) + [_log(f"{SSHD}Accepted password for root from {SOURCE} port 4999 ssh2")])
    assert _titles(summary) == [("critical", f"{title}, one accepted", SOURCE, HOST, "T1110.001")]
    assert summary.detections[0]["details"] == "web01 refused 12 logons for root by SSH (password), then took root"


def test_an_accepted_logon_from_elsewhere_or_before_proves_nothing(tmp_path) -> None:
    before = [_log(f"{SSHD}Accepted password for root from {SOURCE} port 1 ssh2")]
    elsewhere = [_log(f"{SSHD}Accepted password for root from 10.0.0.77 port 1 ssh2")]
    assert _titles(_analyze(tmp_path, before + _refused(12) + elsewhere))[0][:2] == ("high", "Password guessing, by a device's log")


def test_one_password_for_many_accounts(tmp_path) -> None:
    packets = [pkt for n, user in enumerate(("adm", "bob", "eve", "joe", "sue", "tom")) for pkt in _refused(1, f"invalid user {user}", n)]
    assert _titles(_analyze(tmp_path, packets)) == [("high", "Password spraying, by a device's log", SOURCE, HOST, "T1110.003")]


def test_the_name_of_a_user_cannot_plant_another_source() -> None:
    said = syslog_text.meaning(syslog_text.read(f"{SSHD}Failed password for invalid user x from 10.9.9.9 port 1 ssh2 from {SOURCE} port 22 ssh2"))
    assert (said.source, said.user) == (SOURCE, "x from 10.9.9.9 port 1 ssh2")
    said = syslog_text.meaning(syslog_text.read(
        f"<85>Oct 11 22:14:15 web01 vsftpd: pam_unix(vsftpd:auth): authentication failure; ruser= rhost={SOURCE} user=x rhost=10.9.9.9"))
    assert (said.source, said.user, said.way) == (SOURCE, "x", "vsftpd")


@pytest.mark.parametrize("text", [
    "<13>Oct 11 22:14:15 web01 app: the audit log was cleared of dust",
    "<13>Oct 11 22:14:15 web01 app: failed password reminder sent, useradd nmap c2 beacon",
    "<13>Oct 11 22:14:15 web01 httpd: GET /?q=Failed password for root from 10.0.0.1 port 22 ssh2",
    "<13>Oct 11 22:14:15 web01 kernel: FIREWALL:ALLOWED IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.9 PROTO=TCP SPT=1 DPT=22"])
def test_words_alone_prove_nothing(text) -> None:
    assert syslog_text.meaning(syslog_text.read(text)) is None


@pytest.mark.parametrize("text, expected", [
    ("%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 203.0.113.9] [localport: 22] [Reason: Login Authentication Failed] at 10:00:00",
     ("logon refused", "admin", SOURCE, "SSH")),
    ("%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 203.0.113.9] [localport: 23] at 10:00:00",
     ("logon accepted", "admin", SOURCE, "Telnet")),
    ('%ASA-6-605004: Login denied from 203.0.113.9/4711 to outside:10.0.0.1/https for user "admin"', ("logon refused", "admin", SOURCE, "https")),
    ('%ASA-6-605005: Login permitted from 203.0.113.9/4711 to outside:10.0.0.1/ssh for user "admin"', ("logon accepted", "admin", SOURCE, "ssh")),
    ("%SYS-5-CONFIG_I: Configured from console by admin on vty0 (203.0.113.9)", ("configured", "admin", SOURCE, "")),
    ("%ASA-5-111008: User 'admin' executed the 'show run' command.", ("command", "admin", "", "")),
    ("%SEC-6-IPACCESSLOGP: list 101 denied tcp 203.0.113.9(4711) -> 10.0.0.9(22), 1 packet", ("blocked", "", SOURCE, "TCP 22")),
    ('%ASA-4-106023: Deny tcp src outside:203.0.113.9/4711 dst inside:10.0.0.9/22 by access-group "x"', ("blocked", "", SOURCE, "TCP 22"))])
def test_what_network_devices_say(text, expected) -> None:
    said = syslog_text.meaning(syslog_text.read(f"<189>{text}"))
    assert (said.what, said.user, said.source, said.way) == expected


def test_a_message_repeated_counts_as_often(tmp_path) -> None:
    summary = _analyze(tmp_path, [_log(f"{SSHD}message repeated 11 times: [ Failed password for root from {SOURCE} port 4711 ssh2]")])
    assert summary.logons[0].logon_count == 11 and _titles(summary)[0][0] == "high"


def test_commands_on_the_devices(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        _log("<85>Oct 11 22:14:15 web01 sudo:    admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/ls /root"),
        _log("<85>Oct 11 22:14:16 web01 sudo:    guest : command not allowed ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls"),
        _log(f'<134> 02/08/2010:18:34:19 GMT ns PPE-0 : UI CMD_EXECUTED 94 :  User nsroot - Remote_ip {SOURCE} - Command "show ns ip"'
             ' - Status "Success"')])
    assert [(row.device, row.user, row.source, row.what, row.outcome) for row in summary.acts] == [
        ("web01", "admin", "", "as root: /bin/ls /root", "allowed"), ("web01", "guest", "", "as root: /bin/ls", "refused: command not allowed"),
        ("ns", "nsroot", SOURCE, "show ns ip", "Success")]
    assert summary.detections == [] and "What was done on the devices" in render_syslog_summary(summary)


def test_what_a_firewall_stopped(tmp_path) -> None:
    line = ("<4>Oct 10 07:00:00 gw kernel: [46735.87] UFW BLOCK IN=eth0 OUT= MAC=00 SRC=203.0.113.9 DST=10.0.0.9 LEN=40 TTL=128 PROTO=TCP "
            "SPT=4711 DPT=22 WINDOW=1")
    row = _analyze(tmp_path, [_log(line), _log(line)]).blocks[0]
    assert (row.device, row.source, row.target, row.service, row.block_count) == ("gw", SOURCE, "10.0.0.9", "TCP 22", 2)


def _event(number: int, log: str, text: str, user: str = "CORP\\jdoe") -> str:
    fields = ["MSWinEventLog", "1", log, "812", "Sat Oct 10 07:38:14 2009", str(number), "Security", user, "N/A", "Success Audit", "WS01"]
    return "<13>Oct 10 07:38:14 ws01 " + "\t".join([*fields, "Category", "", text, "9"])


@pytest.mark.parametrize("event, finding", [
    (_event(1102, "Security", "The audit log was cleared."), ("high", "Event log cleared on a device", HOST, "", "T1685.005")),
    (_event(7045, "System", "A service was installed.  Service Name:  updater  Service File Name:  x"),
     ("warning", "Service installed on a device", HOST, "", "T1543.003")),
    ("<86>Oct 11 22:14:15 web01 useradd[9]: new user: name=eve, UID=1002, GID=1002, home=/home/eve",
     ("warning", "Account created on a device", HOST, "", "T1136.001")),
    ("<86>Oct 11 22:14:15 web01 useradd[9]: new user: name=toor, UID=0, GID=0, home=/root",
     ("high", "Account created on a device", HOST, "", "T1136.001"))])
def test_changes_that_a_device_logs(tmp_path, event, finding) -> None:
    summary = _analyze(tmp_path, [_log(event)])
    assert _titles(summary) == [finding] and len(summary.acts) == 1


def test_an_event_of_another_log_with_the_same_number(tmp_path) -> None:
    assert _analyze(tmp_path, [_log(_event(1102, "Application", "x"))]).detections == []


def test_a_logon_that_windows_refused(tmp_path) -> None:
    text = ("An account failed to log on.  Subject:  Account Name:  -  Account For Which Logon Failed:  Account Name:  jdoe  "
            f"Source Network Address:  {SOURCE}  Source Port:  1")
    row = _analyze(tmp_path, [_log(_event(4625, "Security", text))]).logons[0]
    assert (row.user, row.source, row.way, row.result) == ("jdoe", SOURCE, "Windows", "refused")


def test_logs_that_leave_for_the_internet(tmp_path) -> None:
    assert _titles(_analyze(tmp_path, [_log("<13>Oct 11 22:14:15 web01 app: x", dst=OUTSIDE)])) == [
        ("warning", "Syslog sent to the internet", HOST, OUTSIDE, None)]


@pytest.mark.parametrize("dport", [601, 5000])
def test_streams_with_line_ends_or_lengths(tmp_path, dport) -> None:
    lines = b"<13>Oct 11 22:14:15 web01 app: one\n<13>Oct 11 22:14:15 web01 app: two\n"
    counted = b"".join(b"%d %s" % (len(text), text) for text in (b"<13>1 - web01 app - - - three", b"<13>1 - web01 app - - - fo\nur"))
    data = lines + (counted if dport == 601 else b"<13>Oct 11 22:14:15 web01 app: last")
    summary = _analyze(tmp_path, [_segment(data[:50], 1, dport), _segment(data[50:], 51, dport)])
    assert [row.text for row in summary.messages] == ["one", "two"] + (["three", "fo ur"] if dport == 601 else ["last"])


def test_captures_merge_by_device_and_kind(tmp_path) -> None:
    one = _analyze(tmp_path, [_log("<13>Oct 11 22:14:15 web01 app: tick 1")] + _refused(2))
    two = _analyze(tmp_path, [_log("<13>Oct 11 22:14:15 web01 app: tick 2")] + _refused(3), "two.pcap")
    both = merge_generic_rollup_summaries([one, two])
    assert (len(both.devices), both.devices[0].message_count, both.logons[0].logon_count) == (1, 7, 5)
    assert sorted((row.example[:6], row.message_count) for row in both.kinds.values()) == [("Failed", 5), ("tick 1", 2)]
    assert "1 sender -> 1 collector" in render_syslog_summary(both)


def test_the_messages_kept_are_limited_and_all_are_counted(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(syslog_module, "MAX_MESSAGES", 5)
    summary = _analyze(tmp_path, _refused(12))
    assert (len(summary.messages), summary.message_count, summary.logons[0].logon_count) == (5, 12, 12)
    assert "PCAPPER_MAX_SYSLOG_MESSAGES" in summary.errors[0]
