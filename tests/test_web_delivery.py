"""How a program or a script comes in over the web: from a tunnel or free space
that anybody gets, in an archive, opened like a file on a share, damaged; and
what malware tells of its host."""

from __future__ import annotations

import base64
import io
import zipfile
from pathlib import Path

import pytest
import quic_talk
from dns_talk import Talk
from ot_talk import CLIENT, DEVICE, save, tcp, udp

from pcapper.compromised import analyze_compromised
from pcapper.file_types import disguise, program_flaw, what_runs
from pcapper.files import analyze_files
from pcapper.http import _identity_in, analyze_http
from pcapper.quic import analyze_quic
from pcapper.threats import analyze_threats
from pcapper.tls import analyze_tls
from pcapper.vendor_hosts import TUNNEL_AGENT, TUNNEL_ASKED, TUNNEL_REACHED, anybodys_site, tunnel_finding, tunnel_service
from pcapper.web_attacks import client_of, opens_shares

SERVER, WEBDAV = "93.184.216.34", "Microsoft-WebDAV-MiniRedir/10.0.19045"
TUNNEL = "made-up-name.trycloudflare.com"
BATCH = b"@echo off\r\nrem nothing\r\nset NAME=x\r\necho %NAME%\r\n"


def program(*, magic: bytes = b"PE\0\0", section: int = 512, size: int = 1024) -> bytes:
    """A Windows program with one section that does nothing."""
    head = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + magic + b"\x4c\1\1\0" + bytes(12) + (224).to_bytes(2, "little") + bytes(2)
    head += bytes(36) + (512).to_bytes(4, "little") + bytes(184)
    head += b".text\0\0\0" + bytes(8) + section.to_bytes(4, "little") + (512).to_bytes(4, "little") + bytes(16)
    return head.ljust(size, b"\0")


def archive(**members: bytes) -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as target:
        for name, content in members.items():
            target.writestr(name.replace("__", "."), content)
    return held.getvalue()


def web(path: str, body: bytes, *, host: str = "www.example.com", agent: str = "", more: str = "", kind: str = "application/octet-stream",
        server: str = SERVER, sport: int = 40_000) -> list:
    asks = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n" + (f"User-Agent: {agent}\r\n" if agent else "") + "\r\n"
    answer = f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n{more}Content-Length: {len(body)}\r\n\r\n".encode() + body
    return tcp(80, [("c", asks.encode()), ("d", answer)], device=server, sport=sport)


def said(path: Path, analyze=analyze_files) -> list[tuple[str, str]]:
    return [(str(row["severity"]), str(row["summary"])) for row in analyze(path, show_status=False).detections]


# ---- names that anybody gets


@pytest.mark.parametrize("name, service", [
    (TUNNEL, "Cloudflare Tunnel"), ("Region1.v2.ArgoTunnel.com.", "Cloudflare Tunnel"), ("x.ngrok-free.app", "ngrok"), ("tunnel.us.ngrok.com", "ngrok"),
    ("abc-8080.euw.devtunnels.ms", "Microsoft dev tunnels"), ("bore.pub", "bore"), ("www.ngrok.com", ""), ("ngrok.com", ""), ("docs.serveo.net", ""),
    ("trycloudflare.com.example.com", ""), ("nottrycloudflare.com", ""), ("", ""), ("com", ""),
])
def test_the_service_behind_a_name(name: str, service: str) -> None:
    assert tunnel_service(name) == service == (anybodys_site(name) if service else "")


def test_free_space_for_pages_is_no_tunnel() -> None:
    assert (anybodys_site("a.pages.dev"), tunnel_service("a.pages.dev"), anybodys_site("pages.dev"), anybodys_site("www.example.com")) == (
        "Cloudflare Pages", "", "", "")


def test_who_visits_a_tunnel_and_who_keeps_one_open() -> None:
    assert tunnel_finding([TUNNEL], True, "x")[:2] == ("warning", TUNNEL_REACHED) and tunnel_finding([TUNNEL], False, "x")[0] == "low"
    assert tunnel_finding(["region1.v2.argotunnel.com"], True, "x")[:2] == ("high", TUNNEL_AGENT)
    assert tunnel_finding(["connect.ngrok-agent.com"], False, "x")[:2] == ("warning", TUNNEL_AGENT)


def test_a_tunnel_is_told_once_with_the_connection_to_it(tmp_path: Path) -> None:
    lookup = Talk().lookup(TUNNEL, [SERVER], client=CLIENT).packets
    assert ("warning", TUNNEL_ASKED) in said(save(tmp_path, lookup, name="name.pcap"), analyze_threats)
    both = said(save(tmp_path, lookup, web("/", b"<html>hello</html>", host=TUNNEL, kind="text/html"), name="both.pcap"), analyze_threats)
    assert ("warning", TUNNEL_REACHED) in both and TUNNEL_ASKED not in {title for _severity, title in both}


def test_tls_and_quic_know_a_tunnel_by_the_name_asked_for(tmp_path: Path) -> None:
    greeting = quic_talk.hello("connect.ngrok-agent.com", ["h2"])
    record = b"\x16\x03\x01" + len(greeting).to_bytes(2, "big") + greeting
    assert ("warning", TUNNEL_AGENT) in said(save(tmp_path, tcp(443, [("c", record)], device=SERVER)), analyze_tls)  # no answer: it tried
    talk = udp(7844, [("c", quic_talk.asks("quic.cftunnel.com")), ("d", quic_talk.answers())], device=SERVER)
    assert said(save(tmp_path, talk, name="quic.pcap"), analyze_quic) == [("high", TUNNEL_AGENT)]  # the port is no finding of its own


# ---- files


def test_a_script_from_such_a_place_weighs_more(tmp_path: Path) -> None:
    title = "Script or macro received from a public host"
    for host, severity in ((TUNNEL, "high"), ("a.pages.dev", "high"), ("www.example.com", "warning")):
        path = save(tmp_path, web("/start.bat", BATCH, host=host), name=f"{severity}{len(host)}.pcap")
        assert said(path) == [(severity, title)]
    row, = analyze_files(save(tmp_path, web("/start.bat", BATCH, host=TUNNEL)), show_status=False).detections
    assert "a free name of Cloudflare Tunnel" in row["details"]


def test_a_page_s_own_javascript_is_no_finding_until_it_is_to_be_saved(tmp_path: Path) -> None:
    code = b"var a = 1;\n" * 20
    assert said(save(tmp_path, web("/app.js", code, kind="application/javascript"), name="page.pcap")) == []
    save_it = "Content-Disposition: attachment; filename=\"update.js\"\r\n"
    assert said(save(tmp_path, web("/get", code, kind="application/javascript", more=save_it))) == [
        ("warning", "Script or macro received from a public host")]
    part = "x\r\nAccept: */*\r\nReferer: http://www.example.com/"  # advertisers label their scripts so, against abuse
    assert said(save(tmp_path, web("/ads.js", code, kind="application/javascript", more=save_it, agent=part), name="part.pcap")) == []


@pytest.mark.parametrize("name, members, severity, holds", [
    ("tool.zip", {"setup__exe": program()}, "warning", "setup.exe"), ("letter.zip", {"letter__vbs": b"x = 1"}, "high", "letter.vbs"),
    ("report.pdf", {"setup__exe": program()}, "high", "under a .pdf name"), ("scan.zip", {"scan__pdf": program()}, "high", "scan.pdf (a program in truth)"),
])
def test_an_archive_with_a_program(tmp_path: Path, name: str, members: dict, severity: str, holds: str) -> None:
    row, = analyze_files(save(tmp_path, web(f"/{name}", archive(**members), kind="application/zip")), show_status=False).detections
    assert (row["severity"], row["summary"], row["attack"]) == (severity, "Archive with a program from a public host", "T1105") and holds in row["details"]


def test_an_archive_of_software_is_no_trap(tmp_path: Path) -> None:
    """A website's own code comes with scripts among many files; a program among them is still told."""
    title, many = "Archive with a program from a public host", {f"page{n}__html": b"<html>x</html>" for n in range(9)}
    assert said(save(tmp_path, web("/theme.zip", archive(menu__js=b"var a = 1;", **many), kind="application/zip"), name="theme.pcap")) == []
    path = save(tmp_path, web("/tool.zip", archive(menu__js=b"var a = 1;", setup__exe=program(), **many), kind="application/zip"))
    row, = analyze_files(path, show_status=False).detections
    assert (row["severity"], row["summary"]) == ("warning", title) and "ZIP archive with setup.exe among 11 files" in row["details"]


def test_other_archives_are_no_finding(tmp_path: Path) -> None:
    for name, members in (("photos.zip", {"a__jpg": b"\xff\xd8\xff\xe0" + bytes(90)}), ("tool.nupkg", {"tool__exe": program()}), ("app.jar", {"a__dll": program()})):
        assert [title for _severity, title in said(save(tmp_path, web(f"/{name}", archive(**members), kind="application/zip"), name=name + ".pcap"))
                if title.startswith("Archive")] == []
    assert disguise("letter.pdf", "ZIP/Office") == "a .pdf name" and disguise("letter.docx", "ZIP/Office") is None


def test_a_hostile_archive_ends_nothing() -> None:
    whole = archive(a__exe=program())
    for cut in range(0, len(whole), 7):
        assert isinstance(what_runs(whole[:cut] + b"\xff" + whole[cut:], "ZIP/Office", "x.zip"), str)
    note = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac") + (1 << 40).to_bytes(8, "little") + bytes(12)
    assert what_runs(note * 20_000, "OneNote") == ""


def test_why_a_program_does_not_run() -> None:
    assert program_flaw(program()) == "" and program_flaw(b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"NE" + bytes(90)) == ""
    assert "without the header" in program_flaw(program(magic=b"XX\0\0")) and "damaged" in program_flaw(program(section=5_000)) and program_flaw(b"text") == ""


def test_a_damaged_program_is_said_to_be_so_and_weighs_the_same(tmp_path: Path) -> None:
    """Both that 2,113 captures hold are malware: a loader mends them."""
    for name, body in (("whole", program()), ("damaged", program(magic=b"XX\0\0"))):
        row, = analyze_files(save(tmp_path, web("/a.exe", body), name=f"{name}.pcap"), show_status=False).detections
        assert (row["severity"], row["summary"]) == ("high", "Executable received from a public host")
        assert ("without the header that Windows needs" in row["details"]) == (name == "damaged")


# ---- shares on the web


def test_windows_opens_a_program_on_a_web_server_like_one_on_a_share(tmp_path: Path) -> None:
    path = save(tmp_path, web("/a.dll", program(), agent=WEBDAV))
    assert said(path) == [("high", "Program opened from a WebDAV share")]
    assert ("warning", "Share on a public web server opened") in said(path, analyze_http)
    inside = save(tmp_path, web("/a.dll", program(), agent=WEBDAV, server="10.0.0.9"), name="inside.pcap")
    assert said(inside) == [("warning", "Program opened from a WebDAV share")]
    assert said(save(tmp_path, web("/a.dll", program(), agent="Microsoft-WebDAV-MiniRedir/garbage"), name="other.pcap")) == [
        ("high", "Executable received from a public host")]
    assert opens_shares(WEBDAV) and not opens_shares("curl/8.0") and client_of(WEBDAV) is None


# ---- what malware tells


def test_who_works_there_in_base64(tmp_path: Path) -> None:
    who = "LAB\\WS-014\\ann"
    utf8, utf16 = (base64.b64encode(who.encode(kind)).decode() for kind in ("utf-8", "utf-16-le"))
    assert _identity_in(utf8) == _identity_in(utf16) == _identity_in(utf8.replace("=", "%3D")) == who
    assert [_identity_in(text) for text in ("aGVsbG8gd29ybGQ=", "short", "!!!!", base64.b64encode(b"C:\\Windows\\x").decode())] == ["", "", "", ""]
    title = ("high", "Computer and user name sent in Base64")
    assert title in said(save(tmp_path, web(f"/a?id={utf8}", b"ok", kind="text/plain")), analyze_http)
    assert title not in said(save(tmp_path, web("/a?id=aGVsbG8gd29ybGQgaGVsbG8=", b"ok", kind="text/plain"), name="none.pcap"), analyze_http)


def test_malware_that_names_itself(tmp_path: Path) -> None:
    who = base64.b64encode(b"LAB\\WS-014\\ann").decode()
    summary = analyze_http(save(tmp_path, web(f"/dns/request?ui={who}", b"ok", agent="DNSObserver", kind="text/plain")), show_status=False)
    row, = summary.detections
    assert (row["severity"], row["summary"], row["src"], row["dst"], row["attack"]) == (
        "critical", "RedFlick malware asks for orders", CLIENT, SERVER, "T1071.001") and "LAB\\WS-014\\ann" in row["details"]
    assert not analyze_http(save(tmp_path, web("/", b"ok", agent="DNSObserver2", kind="text/plain"), name="other.pcap"), show_status=False).detections


def test_a_program_fetched_in_ranges_keeps_who_fetched_it(tmp_path: Path) -> None:
    body, said_ = program(), []
    for begin in range(0, len(body), 512):
        part = body[begin : begin + 512]
        said_ += [("c", f"GET /a.dll HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: {WEBDAV}\r\nRange: bytes={begin}-{begin + 511}\r\n\r\n".encode()),
                  ("d", f"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {begin}-{begin + len(part) - 1}/{len(body)}\r\nContent-Length: {len(part)}\r\n\r\n".encode()
                   + part)]
    item, = analyze_files(save(tmp_path, tcp(80, said_, device=SERVER)), show_status=False).artifacts
    assert (item.size_bytes, item.fetched_by, item.flaw) == (len(body), "Windows as from a share", "")


# ---- through a company's proxy, whose address is one of the network

PROXY = "10.0.0.250"


def _by_proxy(path: str, body: bytes, *, host: str = "www.example.com", agent: str = "") -> list:
    return web(f"http://{host}{path}", body, host=host, agent=agent, server=PROXY)


@pytest.mark.parametrize("host, body, name, expected", [
    ("www.example.com", program(), "setup.exe", ("high", "Executable received from a public host")),
    ("www.example.com", program(), "report.pdf", ("critical", "Executable disguised as another file type")),
    ("a.pages.dev", BATCH, "run.bat", ("high", "Script or macro received from a public host")),
    ("files.corp", program(), "setup.exe", ("warning", "Executable moved between internal hosts")),
    ("10.0.0.7", program(), "report.pdf", ("high", "Executable disguised as another file type")),
])
def test_a_proxy_stands_for_the_site_that_it_was_asked_for(tmp_path, host: str, body: bytes, name: str, expected: tuple[str, str]) -> None:
    assert said(save(tmp_path, _by_proxy(f"/{name}", body, host=host))) == [expected]


def test_an_opened_share_behind_a_proxy(tmp_path) -> None:
    path = save(tmp_path, _by_proxy("/made-up.dll", program(), agent=WEBDAV))
    assert said(path) == [("high", "Program opened from a WebDAV share")]
    assert ("warning", "Share on a public web server opened") in said(path, analyze_http)


def test_a_service_for_anybody_is_outside_whatever_address_answers(tmp_path) -> None:
    path = save(tmp_path, web("/run.bat", BATCH, host=TUNNEL, server=DEVICE))
    assert said(path) == [("high", "Script or macro received from a public host")]
    assert ("warning", TUNNEL_REACHED) in said(path, analyze_http)


def test_malware_that_calls_a_host_of_this_network(tmp_path) -> None:
    path = save(tmp_path, web("/dns/request?ui=x", b"ok", host="relay.corp", agent="DNSObserver", server=DEVICE))
    assert ("critical", "RedFlick malware asks for orders") in said(path, analyze_http)


def test_a_proxy_is_not_blamed_for_what_it_passes_on(tmp_path) -> None:
    path = save(tmp_path, _by_proxy("/report.pdf", program()), web(f"http://{TUNNEL}/run.bat", BATCH, host=TUNNEL, server=PROXY, sport=40_001))
    verdict = analyze_compromised(path, show_status=False)
    assert [host.ip for host in verdict.compromised_hosts] == [CLIENT]
    assert not [host for host in verdict.single_signs if host.ip == PROXY]
