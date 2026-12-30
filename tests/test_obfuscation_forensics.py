"""--obfuscation: code behind an encoding in what was transferred, and
connections that open with something else than what their port is for."""

from __future__ import annotations

import base64
import gzip
import io
import zipfile

import pytest
from ot_talk import save, tcp

from pcapper.hidden_text import hidden_in
from pcapper.obfuscation import analyze_obfuscation
from pcapper.reporting import render_obfuscation_summary
from pcapper.tls_wire import spoken_by

HOST, SERVER, OTHER, INSIDE = "10.0.0.5", "93.184.216.34", "151.101.1.69", "10.0.0.9"
VBS = b'Dim box\r\nSet box = CreateObject("Made.Up")\r\nbox.Open "GET", "http://a.example/made-up.bin", False\r\n'
FRAME = b'document.write(\'<iframe src="http://bad.example/in?k=1" width="1"></iframe>\')'
PROGRAM = b"MZ" + bytes(58) + (128).to_bytes(4, "little") + bytes(64) + b"PE\0\0" + bytes(400)
SEALED = bytes(range(128, 256)) * 2


def _zip(name, content=b"made up " * 60):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as box:
        box.writestr(name, content)
    return out.getvalue()


def _served(content, name="page.html", kind="text/html", host="kit.example", at=1_600_000_000.0, server=SERVER, sport=40_000):
    answer = b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n" % (kind.encode(), len(content))
    return tcp(80, [("c", f"GET /{name} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()), ("d", answer + content)], client=HOST, device=server, at=at, sport=sport)


def _page(code):
    return b"<html><body><p>Please wait</p><script>var k = '" + code + b"';</script></body></html>"


def _analyze(tmp_path, *talks, name="talk.pcap"):
    return analyze_obfuscation(save(tmp_path, *talks, name=name), show_status=False)


def _found(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst"), item.get("attack")) for item in summary.detections]


def _hex(data):
    return data.hex().encode()


@pytest.mark.parametrize(("text", "kind", "what", "encoding"), [
    (base64.b64encode(VBS), "Script", "a VBScript", "Base64"),
    (base64.b64encode(_hex(VBS)), "Script", "a VBScript", "hexadecimal in Base64"),
    (base64.encodebytes(PROGRAM), "Executable", "a Windows program", "Base64"),
    (_hex(FRAME), "Page code", "code that loads an <iframe>", "hexadecimal"),
    ("".join(f"\\x{byte:02x}" for byte in FRAME).encode(), "Page code", "code that loads an <iframe>", "hexadecimal"),
    ("".join(f"%{byte:02X}" for byte in FRAME).encode(), "Page code", "code that loads an <iframe>", "percent codes"),
    ("".join(f"\\u{byte:04x}" for byte in FRAME).encode(), "Page code", "code that loads an <iframe>", "character codes"),
    (", ".join(map(str, FRAME)).encode(), "Page code", "code that loads an <iframe>", "character codes"),
    (base64.b64encode(_zip("invoice_pdf.exe")), "File", "a ZIP archive with invoice_pdf.exe", "Base64"),
    (base64.b64encode(_zip("notes.txt")), "File", "a ZIP archive or Office document", "Base64"),
    (base64.b64encode(_zip("word/vbaProject.bin")), "File", "an Office document with a macro", "Base64"),
    (base64.b64encode(gzip.compress(VBS)), "Script", "a VBScript", "GZIP in Base64"),
    (base64.b64encode(VBS.decode().encode("utf-16-le")), "Script", "a VBScript", "Base64"),
])
def test_what_stands_behind_an_encoding(text, kind, what, encoding) -> None:
    (one,) = hidden_in(_page(text))
    assert (one.kind, one.what, one.encoding) == (kind, what, encoding)
    assert one.runs is (kind in ("Executable", "Script") or ".exe" in what or "macro" in what)
    assert one.address == {"Script": "http://a.example/made-up.bin", "Page code": "http://bad.example/in?k=1"}.get(kind, "")


@pytest.mark.parametrize("plain", [
    b"\x89PNG\r\n\x1a\n" + bytes(range(200)), b"\xff\xd8\xff\xe0" + bytes(range(256)), b"wOFF" + bytes(300), b'{"theme": "dark", "items": [1, 2, 3], "next": "/a/b/c"}' * 4,
    b"Just a longer sentence, made up for this test and of no use to anybody.", bytes(64), b"PK\x03\x04 too short",
    b"NTLMSSP\0\x03\0\0\0" + bytes(range(100)),
])
def test_images_fonts_and_settings_are_nothing_hidden(plain) -> None:
    assert not hidden_in(_page(base64.b64encode(plain))) and not hidden_in(_page(_hex(plain)))


def test_namespaces_are_no_address() -> None:
    code = b'<object xmlns:x="http://format.example/x" type="http://www.w3.org/1999/xhtml" data="http://bad.example/a.swf"></object>'
    assert hidden_in(_hex(code))[0].address == "http://bad.example/a.swf"


def test_a_binary_is_not_looked_into() -> None:
    assert not hidden_in(bytes(range(256)) * 20 + base64.b64encode(VBS))


def test_a_script_in_a_page(tmp_path) -> None:
    summary = _analyze(tmp_path, _served(_page(base64.b64encode(VBS))))
    assert _found(summary) == [("high", "Script hidden by encoding", SERVER, HOST, "T1027.013")]
    (finding,) = summary.detections
    assert finding["details"] == "a VBScript as Base64 in page.html of kit.example, with http://a.example/made-up.bin"
    assert finding["packet"] == 5 and finding["evidence"][0].startswith("page.html, packet 5: a VBScript, ")
    (row,) = summary.hidden
    assert (row.src, row.dst, row.host, row.filename, row.kind, row.size_bytes) == (SERVER, HOST, "kit.example", "page.html", "Script", len(VBS))
    assert (summary.file_count, summary.connection_count) == (1, 1)


def test_the_gravest_piece_names_the_finding(tmp_path) -> None:
    page = _page(_hex(FRAME) + b"', b = '" + base64.b64encode(VBS))
    (finding,) = _analyze(tmp_path, _served(page), _served(_page(_hex(FRAME)), "jquery.js", sport=40_001)).detections
    assert (finding["severity"], finding["summary"]) == ("high", "Script hidden by encoding")
    assert finding["details"].startswith("a VBScript as Base64, code that loads an <iframe> as hexadecimal in page.html of kit.example")
    assert finding["details"].endswith("; 1 more file like it") and len(finding["evidence"]) == 3


def test_page_code_and_plain_archives_weigh_less(tmp_path) -> None:
    assert _found(_analyze(tmp_path, _served(_page(_hex(FRAME)), "jquery.js"))) == [("warning", "Page code hidden by encoding", SERVER, HOST, "T1027.013")]
    assert _found(_analyze(tmp_path, _served(_page(base64.b64encode(_zip("a.txt")))), name="b.pcap"))[0][:2] == ("warning", "File hidden by encoding")
    assert _found(_analyze(tmp_path, _served(_page(base64.b64encode(_zip("a.js")))), name="c.pcap"))[0][:2] == ("high", "File hidden by encoding")


def test_a_program_that_is_the_whole_file_is_left_to_files(tmp_path) -> None:
    assert not _analyze(tmp_path, _served(base64.b64encode(PROGRAM * 3), "a.txt", "text/plain")).detections


def test_another_protocol_on_the_web_port(tmp_path) -> None:
    talk = tcp(80, [("c", SEALED), ("d", b"\x01" + SEALED)], client=HOST, device=SERVER)
    summary = _analyze(tmp_path, talk)
    assert _found(summary) == [("warning", "Something other than HTTP on port 80", HOST, SERVER, "T1571")]
    (finding,) = summary.detections
    assert finding["details"] == "no protocol known here; 1 connection, 256 B out, 257 B in"
    assert finding["evidence"] == ["packet 4, from port 40000", "begins with 80 81 82 83 84 85 86 87 88 89 8a 8b", "the answer with 01 80 81 82 83 84 85 86 87 88 89 8a"]
    silent = tcp(80, [("c", SEALED)], client=HOST, device=SERVER)
    assert _found(_analyze(tmp_path, silent, name="b.pcap")) == [("low", "Something other than HTTP on port 80", HOST, SERVER, None)]
    many = [tcp(80, [("c", SEALED), ("d", SEALED)], client=HOST, device=f"93.184.216.{n}", sport=41_000 + n) for n in range(5)]
    (finding,) = _analyze(tmp_path, *many, name="c.pcap").detections
    assert "5 connections to 5 servers" in finding["details"] and len(finding["top_destinations"]) == 5


@pytest.mark.parametrize(("port", "opening", "expected"), [
    (80, b"NICK made\r\nUSER made 0 * :up\r\n", "HTTP"), (80, b"65948|6||", "HTTP"), (25, b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n", "SMTP"),
    (110, SEALED, "POP3"), (8080, SEALED, "HTTP"),
])
def test_what_does_not_belong_on_a_port(tmp_path, port, opening, expected) -> None:
    summary = _analyze(tmp_path, tcp(port, [("c", opening), ("d", b"well\r\n")], client=HOST, device=SERVER))
    assert [item["summary"] for item in summary.detections] == [f"Something other than {expected} on port {port}"]


@pytest.mark.parametrize(("port", "opening"), [
    (80, b"<policy-file-request/>\0"), (80, b"\r\nGET / HTTP/1.1\r\nHost: a.example\r\n\r\n"), (80, b"PROPFIND /dav HTTP/1.1\r\n\r\n"),
    (80, b"Get /count.asp?v=1 HTTP/1.1\r\nHost: a.example\r\n\r\n"),
    (80, b"GET /" + b"a" * 1400), (80, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), (25, b"QUIT\r\n"), (143, b"a1 STARTTLS\r\n"), (443, SEALED), (3306, SEALED),
])
def test_what_does_belong_there_or_is_told_elsewhere(tmp_path, port, opening) -> None:
    summary = _analyze(tmp_path, tcp(port, [("c", opening), ("d", b"well\r\n")], client=HOST, device=SERVER))
    assert not summary.detections and not summary.odd


def test_only_beginnings_and_only_servers_outside(tmp_path) -> None:
    assert not _analyze(tmp_path, tcp(80, [("c", SEALED), ("d", SEALED)], client=HOST, device=SERVER, opened=False)).odd
    assert not _analyze(tmp_path, tcp(80, [("c", SEALED), ("d", SEALED)], client=HOST, device=INSIDE), name="b.pcap").odd


def test_a_port_without_a_protocol_is_only_listed(tmp_path) -> None:
    summary = _analyze(tmp_path, tcp(20640, [("c", SEALED), ("d", SEALED)], client=HOST, device=SERVER))
    assert not summary.detections
    (row,) = summary.odd
    assert (row.client, row.server, row.server_port, row.expected, row.begins[:11], row.client_bytes, row.server_bytes) == (
        HOST, SERVER, 20640, "", "80 81 82 83", 256, 256)


def test_the_first_bytes_of_long_and_new_requests() -> None:
    """The opening of a request whose address goes on in the next segment."""
    assert spoken_by(b"GET /" + b"a" * 600) == "HTTP" and spoken_by(b"POST http://a.example/" + b"b" * 300) == "HTTP to a proxy"
    assert spoken_by(b"Get /a HTTP/1.1\r\n") == "HTTP"
    assert spoken_by(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") == "HTTP/2" and spoken_by(b"GET /" + b"\x01" * 200) == "unknown"
    assert spoken_by(bytes.fromhex("802e0100020015000000100100800200800300800400800500800600400700c0") + bytes(16)) == "TLS"  # SSL 2.0's hello


def test_the_report(tmp_path) -> None:
    text = render_obfuscation_summary(_analyze(tmp_path, _served(_page(base64.b64encode(VBS))),
                                               tcp(80, [("c", SEALED), ("d", SEALED)], client=HOST, device=OTHER, sport=45_000)))
    for piece in ("HIGH      2 findings · hidden code reached a host", "1 hidden piece of code · 1 connection in no known protocol",
                  "looked into 1 file and the beginning of 2 connections to servers outside", "Hidden by encoding", "a VBScript", "In no known protocol",
                  "80 81 82 83 84 85", "--files -ip 10.0.0.5"):
        assert piece in text, piece
    quiet = render_obfuscation_summary(_analyze(tmp_path, _served(b"<html>nothing</html>"), name="b.pcap"))
    assert "no code behind an encoding and no connection in an unknown protocol in this capture" in quiet
