"""--winrm: sessions with their account and outcome, commands that crossed the
wire in clear, OMI servers that take commands without a logon."""

from __future__ import annotations

import base64
import struct

import pytest
from ot_talk import CLIENT, DEVICE, save, tcp
from smb_talk import ntlm3

import pcapper.winrm as winrm
from pcapper import reporting
from pcapper.pcap_cache import iter_packets
from pcapper.reporting import render_winrm_summary
from pcapper.winrm import analyze_winrm

SHELL = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
SCX = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/SCX_OperatingSystem"
SEALED = 'multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"'
PUBLIC = "93.184.216.34"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


ASKS = "Negotiate " + _b64(b"NTLMSSP\0" + struct.pack("<I", 1) + bytes(24))
CHALLENGE = "WWW-Authenticate: Negotiate " + _b64(b"NTLMSSP\0" + struct.pack("<I", 2) + bytes(44)) + "\r\n"
BASIC = "Basic " + _b64(b"ops:made-up")


def _post(auth: str = "", body: str = "", *, kind: str = "application/soap+xml;charset=UTF-8", path: str = "/wsman") -> tuple[str, bytes]:
    head = f"POST {path} HTTP/1.1\r\nContent-Type: {kind}\r\nUser-Agent: Microsoft WinRM Client\r\n" + (f"Authorization: {auth}\r\n" if auth else "")
    return "c", f"{head}Content-Length: {len(body)}\r\n\r\n{body}".encode()


def _answer(body: str = "", code: int = 200, more: str = "", kind: str = "application/soap+xml;charset=UTF-8") -> tuple[str, bytes]:
    return "d", f"HTTP/1.1 {code} \r\n{more}Content-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()


def _soap(resource: str, inside: str) -> str:
    return (f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><w:ResourceURI s:mustUnderstand="true">{resource}'
            f"</w:ResourceURI></s:Header><s:Body>{inside}</s:Body></s:Envelope>")


def _ntlm(user: str, *, accepted: bool = True) -> list[tuple[str, bytes]]:
    """PowerShell's logon and its first sealed message, as Windows sends them."""
    path = "/wsman?PSVersion=5.1.14393.206"
    return [_post(ASKS, path=path), _answer(code=401, more=CHALLENGE), _post("Negotiate " + _b64(ntlm3(user)), "x" * 300, kind=SEALED, path=path),
            _answer("y" * 100, kind=SEALED) if accepted else _answer(code=401)]


def _titles(summary) -> list[tuple]:
    return [(item["severity"], item["summary"], item["src"], item["dst"], item.get("attack", "")) for item in summary.detections]


def _run(tmp_path, *talks, **names):
    return analyze_winrm(save(tmp_path, *talks, **names), show_status=False)


def test_powershell_remoting_is_one_session_and_no_finding(tmp_path) -> None:
    summary = _run(tmp_path, *(tcp(5985, _ntlm("ann"), sport=port, at=1.6e9 + port) for port in (41000, 41001, 41002)))
    row, = summary.sessions
    assert (row.account, row.logon, row.sealed, row.use, row.powershell) == ("LAB\\ann", "NTLM", "SPNEGO", "PowerShell", "5.1.14393.206")
    assert (row.accepted_count, row.refused_count, row.connection_count, row.request_count, row.clear_count) == (3, 0, 3, 6, 0)
    assert (summary.request_count, summary.answer_count) == (6, 6)
    assert not summary.detections
    text = render_winrm_summary(summary)
    assert "OK        no findings" in text and "NTLM accepted" in text and "sealed (SPNEGO)" in text and "PowerShell 5.1.14393.206" in text


def test_refused_logons_are_counted_with_their_account(tmp_path) -> None:
    summary = _run(tmp_path, *(tcp(5985, _ntlm("ann", accepted=port == 41003), sport=port, at=1.6e9 + port) for port in range(41000, 41004)))
    row, = summary.sessions
    assert (row.accepted_count, row.refused_count) == (1, 3)
    assert "NTLM accepted, 3 refused" in render_winrm_summary(summary)


def test_commands_in_clear_with_their_output(tmp_path) -> None:
    run = '<rsp:CommandLine><rsp:Command>ipconfig</rsp:Command><rsp:Arguments>/all &amp; echo</rsp:Arguments></rsp:CommandLine>'
    wrote = _b64("\r\nWindows IP Configuration\r\n".encode())
    summary = _run(tmp_path, tcp(5985, [
        _post(BASIC, _soap(SHELL + "/cmd", "<rsp:Shell/>")), _answer(_soap(SHELL, "")),
        _post(BASIC, _soap(SHELL + "/cmd", run)), _answer(_soap(SHELL,
                                                                "<rsp:CommandResponse><rsp:CommandId>A-1</rsp:CommandId></rsp:CommandResponse>")),
        _post(BASIC, _soap(SHELL + "/cmd", '<rsp:Receive><rsp:DesiredStream CommandId="A-1">stdout stderr</rsp:DesiredStream></rsp:Receive>')),
        _answer(_soap(SHELL, f'<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="A-1">{wrote}</rsp:Stream></rsp:ReceiveResponse>'))]))
    command, = summary.commands
    assert (command.text, command.through, command.account, command.outcome) == ("ipconfig /all & echo", "WinRS", "ops", "accepted")
    assert command.output == "Windows IP Configuration"
    assert _titles(summary) == [("warning", "Commands run over WinRM", CLIENT, DEVICE, "T1021.006"),
                                ("low", "WinRM messages sent in clear", CLIENT, DEVICE, "")]
    assert "made-up" not in render_winrm_summary(summary)


def test_a_pipeline_of_powershell_in_clear(tmp_path) -> None:
    fragment = bytes(21) + struct.pack("<II", 2, 0x21006) + bytes(32) + b'<Obj RefId="0"><S N="Cmd">Get-Process</S><S N="Cmd">Out-Default</S></Obj>'
    body = _soap("http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
                 f"<rsp:CommandLine><rsp:Command></rsp:Command><rsp:Arguments>{_b64(fragment)}</rsp:Arguments></rsp:CommandLine>")
    summary = _run(tmp_path, tcp(5985, [_post(BASIC, body), _answer(_soap(SHELL, ""))]))
    assert [(one.text, one.through) for one in summary.commands] == [("Get-Process | Out-Default", "PowerShell")]


def _omi(auth: str, answer: tuple[str, bytes], opened: bool = True) -> list:
    body = _soap(SCX, f'<p:ExecuteShellCommand_INPUT xmlns:p="{SCX}"><p:command>id</p:command></p:ExecuteShellCommand_INPUT>')
    return tcp(5985, [_post(auth, body), answer], opened=opened)


ROOT = _answer(_soap(SCX, "<p:SCX_OperatingSystem_OUTPUT><p:StdOut>uid=0(root) gid=0(root)&#10;</p:StdOut></p:SCX_OperatingSystem_OUTPUT>"))


@pytest.mark.parametrize("auth, answer, opened, finding", [
    ("", ROOT, True, ("critical", "Command run without a logon", CLIENT, DEVICE, "T1210")),
    ("", _answer(code=401), True, ("high", "Command without a logon refused", CLIENT, DEVICE, "T1210")),
    (BASIC, ROOT, True, ("warning", "Commands run over WinRM", CLIENT, DEVICE, "T1021.006")),
    ("", ROOT, False, ("warning", "Commands run over WinRM", CLIENT, DEVICE, "T1021.006")),  # its logon may have come before the capture
])
def test_an_omi_server_that_asks_for_no_logon(tmp_path, auth, answer, opened, finding) -> None:
    summary = _run(tmp_path, _omi(auth, answer, opened))
    assert _titles(summary)[0] == finding
    if finding[0] == "critical":
        assert "uid=0(root) gid=0(root)" in summary.detections[0]["details"] and "CVE-2021-38647" in summary.detections[0]["details"]


def test_winrm_open_to_the_internet(tmp_path) -> None:
    summary = _run(tmp_path, tcp(5985, _ntlm("ann"), client=PUBLIC), tcp(5985, _ntlm("ann", accepted=False), client="93.184.216.35", sport=41000))
    assert _titles(summary) == [("high", "WinRM logon from the internet", PUBLIC, DEVICE, "T1133"),
                                ("warning", "WinRM answers the internet", "93.184.216.35", DEVICE, "")]


def test_many_servers_are_a_finding_that_ips_tells(tmp_path) -> None:
    def talks(count: int) -> list:
        return [tcp(5985, _ntlm("ann"), device=f"10.0.1.{n}", sport=41000 + n, at=1.6e9 + n) for n in range(1, count + 1)]

    item, = _run(tmp_path, *talks(12), name="many.pcap").detections
    assert (item["severity"], item["summary"], item["src"], item["attack"], item["from"]) == (
        "warning", "WinRM sessions to many servers", CLIENT, "T1021.006", "IP intelligence")
    assert not _run(tmp_path, *talks(11), name="few.pcap").detections


def test_the_answer_to_a_head_has_no_body(tmp_path) -> None:
    head = "c", b"HEAD /wsman HTTP/1.1\r\nHost: x\r\n\r\n"
    size_only = "d", b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 700\r\n\r\n"
    summary = _run(tmp_path, tcp(5985, [_post(BASIC), _answer(code=401), head, size_only, _post(BASIC), _answer()]))
    assert (summary.request_count, summary.answer_count, summary.sessions[0].accepted_count) == (3, 3, 1)


def test_winrm_inside_tls(tmp_path) -> None:
    hello = b"\x16\x03\x01\x00\x20\x01\x00\x00\x1c" + bytes(28)
    summary = _run(tmp_path, tcp(5986, [("c", hello), ("d", b"\x16\x03\x03\x00\x05\x02" + bytes(4))]))
    row, = summary.sessions
    assert (row.sealed, row.port, row.request_count, row.client_bytes) == ("TLS", 5986, 0, len(hello))
    assert "hidden by TLS" in render_winrm_summary(summary)


@pytest.mark.parametrize("talk", [
    tcp(5985, [("c", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ("d", b"HTTP/1.1 404 \r\nContent-Length: 0\r\n\r\n")]),
    tcp(443, [("c", b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")], sport=5986),
    tcp(80, [("c", b"POST /upload?file=wsman HTTP/1.1\r\nContent-Length: 0\r\n\r\n")]),
])
def test_a_port_or_a_word_alone_is_no_winrm(tmp_path, talk) -> None:
    summary = _run(tmp_path, talk)
    assert not summary.sessions
    assert "no WinRM traffic in this capture" in render_winrm_summary(summary)


def test_winrm_is_known_on_any_port_and_exchange_address(tmp_path) -> None:
    exchange = "/PowerShell/?serializationLevel=Full;ExchClientVer=14.3;PSVersion=2.0"
    summary = _run(tmp_path, tcp(80, [_post(BASIC, path=exchange), _answer()]))
    assert [(row.port, row.powershell, row.account) for row in summary.sessions] == [(80, "2.0", "ops")]


def test_a_segment_the_capture_lacks_costs_no_logon(tmp_path) -> None:
    talk = tcp(5985, _ntlm("ann")[:2])
    head, body = _ntlm("ann")[2][1][:900], _ntlm("ann")[2][1][900:]
    whole = tcp(5985, [*_ntlm("ann")[:2], ("c", head), ("c", body[:40]), ("c", body[40:]), _ntlm("ann")[3]])
    del whole[len(talk) + 1]  # a part of the sealed body
    row, = _run(tmp_path, whole).sessions
    assert (row.account, row.accepted_count, row.request_count) == ("LAB\\ann", 1, 2)


def test_limits_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(winrm, "_MOST_CONNECTIONS", 1)
    monkeypatch.setattr(winrm, "_MOST_COMMANDS", 0)
    summary = _run(tmp_path, _omi(BASIC, ROOT), tcp(5985, _ntlm("ann"), sport=41000))
    assert len(summary.sessions) == 1 and not summary.commands
    assert any("PCAPPER_MAX_WINRM_CONNECTIONS" in error for error in summary.errors)
    assert any("PCAPPER_MAX_WINRM_COMMANDS" in error for error in summary.errors)


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    path = save(tmp_path, tcp(5985, _ntlm("ann")), _omi("", ROOT))
    assert analyze_winrm(path, show_status=False, packets=list(iter_packets(path, show_status=False))) == analyze_winrm(path, show_status=False)


def _written(order: str, agent: str = "Microsoft WinRM Client") -> tuple[str, bytes]:
    values = {"User-Agent": agent, "Content-Length": "0"}
    return "c", ("POST /wsman HTTP/1.1\r\n" + "".join(f"{name}: {values.get(name, 'x')}\r\n" for name in order.split(",")) + "\r\n").encode()


@pytest.mark.parametrize("order, library, severity, title", [
    ("Connection,Content-Type,User-Agent,Content-Length,Host", "Windows", "", ""),
    ("Connection,Transfer-Encoding,Content-Type,Authorization,User-Agent,Host", "Windows", "", ""),
    ("Host,User-Agent,Accept-Encoding,Accept,Connection,Content-Type,Content-Length", "Python", "high", "Tool poses as Windows' WinRM client"),
    ("User-Agent,Authorization,Content-Type,Accept,Date,Content-Length,Host", "Ruby", "high", "WinRM client of evil-winrm's kind"),
    ("Host,User-Agent,Content-Type,Content-Length", "Rex", "high", "WinRM client of Metasploit's kind"),
    ("User-Agent,Content-Type,Accept,X-More,Date,Content-Length,Host", "", "", ""),
])
def test_the_order_of_the_headers_shows_whose_client_it_is(tmp_path, order: str, library: str, severity: str, title: str) -> None:
    summary = _run(tmp_path, tcp(5985, [_written(order), _answer()]))
    row, = summary.sessions
    assert row.library == library
    assert [(item["severity"], item["summary"]) for item in summary.detections if item["summary"].startswith(("Tool", "WinRM client"))] == (
        [(severity, title)] if title else [])


def test_a_tool_that_says_what_it_is_weighs_less(tmp_path) -> None:
    ruby, python = "User-Agent,Content-Type,Accept,Date,Content-Length,Host", "Host,User-Agent,Accept-Encoding,Accept,Connection,Content-Type,Content-Length"
    summary = _run(tmp_path, tcp(5985, [_written(ruby, "Ruby WinRM Client"), _answer()]))
    assert [(item["severity"], item["summary"], item["attack"]) for item in summary.detections] == [("warning", "WinRM client of evil-winrm's kind", "T1021.006")]
    reporting.set_verbose_output(True)
    assert "Ruby WinRM Client, written as Ruby does" in render_winrm_summary(summary, verbose=True)
    assert not _run(tmp_path, tcp(5985, [_written(python, "Python WinRM client"), _answer()]), name="python.pcap").detections  # Ansible has it, too
