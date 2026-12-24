"""What the 3.7.0 security, performance and portability audit found.

A capture's bytes are the adversary's to choose. Each test here is an input
that hung an analysis, filled memory, wrote where it should not or ended the
run on one platform only.
"""

from __future__ import annotations

import gzip
import http.client
import io
import os
import random
import re
import subprocess
import sys
import threading
import time
import urllib.request
from email.message import Message
from pathlib import Path

import pytest
from scapy.all import IP, TCP, Ether, Raw, wrpcap  # type: ignore

from pcapper import files, ips, lookups, threats, utils
from pcapper.files import _decode_chunked, _local_filename, _parse_http_stream, _unique_output_path
from pcapper.textscan import SuffixedRun, magic_suffixes
from pcapper.webrequests import analyze_webrequests

ROOT = Path(__file__).resolve().parent.parent


def _within(seconds: float, call):  # type: ignore[no-untyped-def]
    """The result of ``call``, or a failure when it is still running."""
    box: list[object] = []
    thread = threading.Thread(target=lambda: box.append(call()), daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), f"still running after {seconds} s"
    assert box, "the call raised"
    return box[0]


class TestChunkedBodies:
    @pytest.mark.parametrize("size", [b"-6", b"+5", b"0x5", b"1_0", b"", b"-0", b"\xb2"])
    def test_a_size_that_is_not_hex_digits_ends_the_body(self, size: bytes) -> None:
        """int(b"-6", 16) moved the cursor back onto its own line, for ever."""
        body, _end = _within(5, lambda: _decode_chunked(size + b"\r\nabcdefgh"))
        assert body == b""

    def test_body_and_the_offset_after_it(self) -> None:
        stream = b"HEAD" + b"5;x=y\r\nhello\r\nA\r\n0123456789\r\n0\r\n\r\nHTTP/1.1 "
        body, end = _decode_chunked(stream, 4)
        assert body == b"hello0123456789"
        assert stream[end:] == b"HTTP/1.1 "

    def test_trailer_fields_belong_to_the_message(self) -> None:
        stream = b"3\r\nabc\r\n0\r\nExpires: 0\r\n\r\nNEXT"
        body, end = _decode_chunked(stream)
        assert (body, stream[end:]) == (b"abc", b"NEXT")

    def test_a_terminator_inside_the_data_does_not_end_it(self) -> None:
        """The end used to be looked up by text: data holding "0\\r\\n\\r\\n"
        cut the body's own tail off as the start of the next message."""
        data = b"x0\r\n\r\nGET /not-a-request HTTP/1.1\r\n\r\n"
        stream = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        stream += b"%x\r\n%s\r\n0\r\n\r\n" % (len(data), data)
        messages = _parse_http_stream(stream)
        assert [m["body"] for m in messages] == [data]

    def test_a_stream_of_such_responses_is_read(self) -> None:
        one = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-6\r\nabc\r\n"
        _within(10, lambda: _parse_http_stream(one * 200))


class TestLinearSearches:
    MATCHER = SuffixedRun(r"[\w\-.()\[\] ]+", r"\.(?:exe|dll|doc|docx|gz)", re.IGNORECASE)

    def test_finds_what_the_regex_finds(self) -> None:
        reference = re.compile(self.MATCHER.pattern, re.IGNORECASE)
        rng = random.Random(370)
        atoms = [".exe", ".EXE", ".doc", ".docx", ".gz", ".", "..", "a", "exe", " ", "\n", "/", "(", "]", "\u00e9"]
        for _ in range(5000):
            text = "".join(rng.choice(atoms) for _ in range(rng.randint(1, 12)))
            assert self.MATCHER.findall(text) == reference.findall(text), repr(text)

    @pytest.mark.parametrize("unit", ["a", "a.", ".", " ", "a.exe", "-"])
    def test_a_megabyte_run_is_quick(self, unit: str) -> None:
        text = unit * (1_000_000 // len(unit)) + "\n.exe"
        _within(20, lambda: self.MATCHER.findall(text))

    def test_smb_records_are_budgeted(self) -> None:
        """64 KB of nothing but magics was half a gigabyte of records."""
        payload = b"\xfeSMB" * 16384
        records = magic_suffixes(payload, (b"\xfeSMB", b"\xffSMB"))
        assert len(records) == 16384
        assert sum(map(len, records)) < 40 * len(payload)

    def test_a_long_smb_stream_is_not_copied_per_record(self) -> None:
        payload = (b"\xfeSMB" + b"\0" * 65_532) * 160  # 10 MB, 160 writes
        records = magic_suffixes(payload, (b"\xfeSMB", b"\xffSMB"))
        assert len(records) == 160
        assert sum(map(len, records)) < 90 * 1024 * 1024

    def test_an_unframed_smb_stream_names_each_file_once(self, tmp_path: Path) -> None:
        def create(name: str) -> bytes:
            raw = name.encode("utf-16le")
            body = bytearray(56)
            body[48:50] = (64 + 56).to_bytes(2, "little")
            body[50:52] = len(raw).to_bytes(2, "little")
            return b"\xfeSMB" + b"\0" * 8 + b"\x05\0" + b"\0" * 50 + bytes(body) + raw

        packets = [
            Ether() / IP(src="10.0.0.5", dst="10.0.0.9")
            / TCP(sport=50000, dport=445, flags="PA", seq=1) / Raw(b"tail" + create("a.docx") + create("b.docx") + create("c.docx"))
        ]
        wrpcap(str(tmp_path / "smb.pcap"), packets)
        found = files.analyze_files(tmp_path / "smb.pcap", show_status=False).artifacts
        names = [a.filename for a in found if a.protocol == "SMB2"]
        assert {n: names.count(n) for n in set(names)}.keys() == {"a.docx", "b.docx", "c.docx"}
        assert names.count("a.docx") == names.count("c.docx")

    def test_ordinary_smb_records_keep_their_whole_rest(self) -> None:
        payload = b"tail\xfeSMBone\xfeSMBtwo\xffSMBold"
        assert magic_suffixes(payload, (b"\xfeSMB", b"\xffSMB")) == [
            b"\xfeSMBone\xfeSMBtwo\xffSMBold", b"\xfeSMBtwo\xffSMBold", b"\xffSMBold",
        ]

    def test_text_scanners_survive_a_run_of_one_character(self) -> None:
        from pcapper import arp, dhcp, email, icmp, netbios, rdp, ssh, syslog, telnet, vnc, winrm

        payload = "a" * 400_000
        for module, name in (
            (arp, "_FILENAME_RE"), (dhcp, "_FILENAME_RE"), (icmp, "_PAYLOAD_FILENAME_RE"),
            (netbios, "_PAYLOAD_FILENAME_RE"), (files, "_PAYLOAD_FILENAME_RE"), (email, "FILE_NAME_RE"),
            (rdp, "FILE_NAME_RE"), (ssh, "FILE_NAME_RE"), (syslog, "FILE_NAME_RE"),
            (telnet, "FILE_NAME_RE"), (vnc, "FILE_NAME_RE"), (winrm, "FILE_NAME_RE"),
        ):
            assert _within(10, lambda m=module, n=name: getattr(m, n).findall(payload)) == []


class TestNamesFromTheWire:
    @pytest.mark.parametrize("given,expected", [
        ("evil.exe:hidden", "evil.exe_hidden"),  # an NTFS alternate data stream
        ('a<b>|c?"*.exe', "a_b__c___.exe"),
        ("x\x1b[31m\n.exe", "x_[31m_.exe"),
        ("invoice\u202egpj.exe", "invoice_gpj.exe"),
        ("con .txt", "_con .txt"),
        ("COM\u00b9.txt", "_COM\u00b9.txt"),
        ("CONOUT$", "_CONOUT$"),
        ("r\u00e9sum\u00e9.pdf", "r\u00e9sum\u00e9.pdf"),
    ])
    def test_a_local_name_is_one_every_system_can_write(self, given: str, expected: str) -> None:
        assert _local_filename(given) == expected

    def test_a_long_name_keeps_its_extension(self, tmp_path: Path) -> None:
        name = _local_filename("\u6587" * 300 + ".docx")
        assert name is not None and name.endswith(".docx")
        assert len(name.encode("utf-8")) <= 240

    def test_the_payload_is_in_the_file_that_is_listed(self, tmp_path: Path) -> None:
        out = files._safe_output_path(tmp_path, "evil.exe:hidden")
        assert out is not None
        out.write_bytes(b"MZ payload")
        assert [(p.name, p.stat().st_size) for p in tmp_path.iterdir()] == [("evil.exe_hidden", 10)]

    def test_artifact_names_carry_no_terminal_escape(self) -> None:
        assert files._normalize_filename("x\x1b]0;owned\x07.exe") == "x_]0;owned_.exe"
        assert files._normalize_filename("ev:il.exe") == "ev_il.exe"

    def test_the_ten_thousandth_copy_replaces_nothing(self, tmp_path: Path, monkeypatch) -> None:
        """Past 9,999 copies every further one was written over the same name."""
        monkeypatch.setitem(files._LAST_NAME_NUMBER, (str(tmp_path), "index.html"), 9_999)
        (tmp_path / "index.html").write_bytes(b"0")
        seen = set()
        for number in range(3):
            path = _unique_output_path(tmp_path, "index.html")
            assert not path.exists()
            path.write_bytes(b"%d" % number)
            seen.add(path.name)
        assert seen == {"index_10000.html", "index_10001.html", "index_10002.html"}


def _conversation(path: Path, segments: list[tuple[bool, bytes]]) -> Path:
    packets, sent = [], {True: 1, False: 1}
    for number, (client, data) in enumerate(segments):
        ends = dict(src="10.0.0.5", dst="93.184.216.34") if client else dict(src="93.184.216.34", dst="10.0.0.5")
        ports = dict(sport=40000, dport=80) if client else dict(sport=80, dport=40000)
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(**ends)
            / TCP(flags="PA", seq=sent[client], ack=sent[not client], **ports) / Raw(data)
        )
        packet.time = 1_700_000_000 + number / 1000
        sent[client] += len(data)
        packets.append(packet)
    wrpcap(str(path), packets)
    return path


def _get(path: str, method: str = "GET") -> bytes:
    return f"{method} {path} HTTP/1.1\r\nHost: www.example.com\r\n\r\n".encode()


class TestWebRequests:
    def _codes(self, capture: Path) -> list[tuple[str, object]]:
        summary = analyze_webrequests(capture, show_status=False)
        assert not summary.errors
        return [(r.uri, r.response_code) for r in summary.requests]

    def test_each_request_has_its_own_response(self, tmp_path: Path) -> None:
        """A response was given to the request after the one it answered."""
        segments = []
        for path, code in (("/admin", 403), ("/login", 200), ("/secret", 404)):
            segments += [(True, _get(path)), (False, b"HTTP/1.1 %d X\r\nContent-Length: 2\r\n\r\nok" % code)]
        capture = _conversation(tmp_path / "a.pcap", segments)
        assert self._codes(capture) == [("/admin", 403), ("/login", 200), ("/secret", 404)]

    def test_pipelined_requests_and_a_request_without_an_answer(self, tmp_path: Path) -> None:
        capture = _conversation(tmp_path / "a.pcap", [
            (True, _get("/1") + _get("/2") + _get("/3")),
            (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n"),
        ])
        assert self._codes(capture) == [("/1", 200), ("/2", 500), ("/3", None)]

    def test_a_head_answer_has_no_body_to_skip(self, tmp_path: Path) -> None:
        capture = _conversation(tmp_path / "a.pcap", [
            (True, _get("/big", "HEAD")), (False, b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n"),
            (True, _get("/next")), (False, b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n"),
        ])
        assert self._codes(capture) == [("/big", 200), ("/next", 404)]

    def test_an_interim_response_answers_nothing(self, tmp_path: Path) -> None:
        capture = _conversation(tmp_path / "a.pcap", [
            (True, b"POST /up HTTP/1.1\r\nHost: x.example.com\r\nContent-Length: 3\r\n\r\n"),
            (False, b"HTTP/1.1 100 Continue\r\n\r\n"), (True, b"abc"),
            (False, b"HTTP/1.1 201 Created\r\nLocation: /new\r\n\r\n"),
        ])
        assert self._codes(capture) == [("/up", 201)]

    def test_a_message_split_anywhere_is_read(self, tmp_path: Path) -> None:
        request = b"POST /form HTTP/1.1\r\nHost: x.example.com\r\nContent-Length: 11\r\n\r\nuser=a&pw=b"
        for step in (1, 7, 40):
            capture = _conversation(
                tmp_path / f"{step}.pcap", [(True, request[i : i + step]) for i in range(0, len(request), step)]
            )
            (entry,) = analyze_webrequests(capture, show_status=False).requests
            assert (entry.uri, entry.host, entry.body) == ("/form", "x.example.com", "user=a&pw=b")

    def test_a_download_costs_what_its_size_does(self) -> None:
        """The buffer was joined and searched from its start for every packet:
        16 MB took 20 s, twice that four times as long."""
        from pcapper.webrequests import _consume_http_responses, _HttpDirection

        stream, segment, searched = _HttpDirection(), "a" * 1400, 0
        text = "HTTP/1.1 200 OK\r\nContent-Length: 14000000\r\n\r\n"
        for _ in range(10_000):
            joined = stream.add(text)
            text = segment
            if joined is not None:
                searched += len(joined)
                _found, rest, need, skip = _consume_http_responses(joined)
                stream.hold(rest, need, skip)
        assert searched < 100_000
        assert stream.size == 0


class TestLookups:
    def test_an_api_key_does_not_follow_a_redirect(self) -> None:
        req = lookups.api_request("https://api.example.com/x", secrets={"x-apikey": "k"}, headers={"Accept": "a"})
        assert req.get_header("X-apikey") == "k"
        onward = urllib.request.HTTPRedirectHandler().redirect_request(
            req, io.BytesIO(), 302, "Found", Message(), "https://elsewhere.example.net/"
        )
        assert onward is not None
        assert onward.get_header("X-apikey") is None
        assert onward.get_header("Accept") == "a"

    @pytest.mark.parametrize("failure", [
        TimeoutError("slow body"), http.client.IncompleteRead(b"{"), ConnectionResetError(),
    ])
    def test_a_failed_read_costs_the_lookup_only(self, monkeypatch, failure: Exception) -> None:
        class Response(io.BytesIO):
            def read(self, *_args):  # type: ignore[no-untyped-def,override]
                raise failure

        monkeypatch.setattr(ips.urllib.request, "urlopen", lambda *a, **k: Response())
        assert ips._fetch_json("https://api.example.com/x", {"Key": "k"}) is None

    @pytest.mark.parametrize("body", [b"[1, 2]", b'"text"', b"<html>", b"null", b"[" * 200_000])
    def test_an_answer_that_is_no_object_is_none(self, monkeypatch, body: bytes) -> None:
        monkeypatch.setattr(ips.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(body))
        assert ips._fetch_json("https://api.example.com/x", {"Key": "k"}) is None

    def test_an_answer_has_a_size_limit(self, monkeypatch) -> None:
        monkeypatch.setattr(lookups, "MAX_RESPONSE_BYTES", 10)
        with pytest.raises(ValueError, match="larger"):
            lookups.read_json(io.BytesIO(b'{"a": "0123456789"}'))

    @pytest.mark.parametrize("payload", [None, [], {"data": None}, {"data": []}, {"data": {"attributes": 3}}])
    def test_virustotal_nonsense_has_no_attributes(self, payload: object) -> None:
        assert lookups.vt_attributes(payload) == {}


class TestPlatforms:
    @pytest.mark.parametrize("encoding", [None, "cp1252", "ascii"])
    def test_a_report_can_be_redirected_to_a_file(self, encoding: str | None) -> None:
        """Windows gives a redirected stdout its ANSI code page."""
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
        env["PYTHONPATH"] = str(ROOT)
        if encoding:
            env["PYTHONIOENCODING"] = encoding
        run = subprocess.run(
            [sys.executable, "-X", "utf8=0", "-W", "ignore", "-m", "pcapper",
             str(ROOT / "tests" / "data" / "dns.pcap"), "--overview", "--dns", "--no-status"],
            capture_output=True, env=env, cwd=ROOT, timeout=180,
        )
        assert run.returncode == 0, run.stderr[-800:]
        assert b"UnicodeEncodeError" not in run.stderr

    def test_modes_are_set_where_chmod_cannot_refuse_links(self, tmp_path: Path, monkeypatch) -> None:
        """glibc before 2.32 raises NotImplementedError, which was swallowed."""
        calls: list[int] = []

        def chmod(_path, mode, **kwargs):  # type: ignore[no-untyped-def]
            if "follow_symlinks" in kwargs:
                raise NotImplementedError
            calls.append(mode)

        monkeypatch.setattr(os, "chmod", chmod)
        monkeypatch.setattr(Path, "chmod", lambda self, mode, **kw: calls.append(mode))
        utils.restrict_permissions(tmp_path)
        assert calls == [0o700]

    def test_windows_modes_raise_no_warning(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(utils, "_HAVE_MODE_BITS", False)
        assert utils.output_path_warnings(tmp_path) == []
        assert utils.executable_path_warnings(Path(sys.executable)) == []

    def test_an_inflated_capture_leaves_room_on_the_disk(self, tmp_path: Path, monkeypatch) -> None:
        source = tmp_path / "bomb.pcap.gz"
        with gzip.open(source, "wb") as handle:
            handle.write((ROOT / "tests" / "data" / "dns.pcap").read_bytes())
        target = tmp_path / "out.pcap"
        threats._inflate_to(source, target)
        assert target.read_bytes() == (ROOT / "tests" / "data" / "dns.pcap").read_bytes()
        usage = type("Usage", (), {"free": 0})()
        monkeypatch.setattr(threats.shutil, "disk_usage", lambda _path: usage)
        with pytest.raises(OSError, match="inflates to more"):
            threats._inflate_to(source, target)

    def test_the_disk_is_checked_again_whatever_a_read_returns(self, tmp_path: Path, monkeypatch) -> None:
        class ShortReads(io.BytesIO):
            def read(self, _size: int = -1) -> bytes:  # type: ignore[override]
                return super().read(999)

        free = iter([1 << 40, 1 << 40, 0])
        usage = type("Usage", (), {"free": property(lambda _self: next(free))})
        monkeypatch.setattr(threats, "open_capture_file", lambda _path: ShortReads(b"x" * 100_000))
        monkeypatch.setattr(threats, "_INFLATE_CHECK_BYTES", 5_000)
        monkeypatch.setattr(threats.shutil, "disk_usage", lambda _path: usage())
        with pytest.raises(OSError, match="inflates to more"):
            threats._inflate_to(tmp_path / "x.gz", tmp_path / "out.pcap")
        assert (tmp_path / "out.pcap").stat().st_size < 15_000


def test_frame_splitters_do_not_copy_the_rest_per_frame() -> None:
    from pcapper.codesys import CODESYS_TCP_MAGIC, _CodesysTCPReassembler
    from pcapper.industrial_helpers import TPKTTCPReassembler

    splitter = TPKTTCPReassembler("S7")
    whole = b"\x03\x00\x00\x07\x02\xf0\x80"
    started = time.perf_counter()
    frames, rest = splitter._complete_frames(b"junk" + b"\x03\x00\x00\x00" * 500_000 + whole * 3 + b"\x03\x00\x00")
    assert frames == [whole] * 3
    assert rest == b"\x03\x00\x00"

    codesys = _CodesysTCPReassembler()
    frame = CODESYS_TCP_MAGIC + (12).to_bytes(4, "little") + b"data"
    bad = CODESYS_TCP_MAGIC + b"\0\0\0\0"
    frames, rest = codesys._complete_frames(b"x" + bad * 200_000 + frame * 2 + frame[:-1])
    assert frames == [frame] * 2
    assert rest == frame[:-1]
    assert time.perf_counter() - started < 20


def test_streams_verbose_renders(capsys, monkeypatch) -> None:
    """--streams -v ended in a TypeError on any capture with a TCP stream."""
    from pcapper import cli

    monkeypatch.setattr(sys, "argv", ["pcapper", str(ROOT / "tests" / "data" / "http.pcap"), "--streams", "-v", "--no-status"])
    cli.main()
    assert "TCP STREAMS" in capsys.readouterr().out


def test_kerberos_reports_its_detections(tmp_path: Path) -> None:
    """A loop variable replaced the client counter: --kerberos ended in a
    TypeError on every capture it had something to say about."""
    from pcapper.kerberos import analyze_kerberos
    from pcapper.reporting.kerberos import render_kerberos_summary

    packets = [
        Ether() / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=41000 + n, dport=88, flags="PA", seq=1)
        / Raw(b"user KDC_ERR_PREAUTH_FAILED AS-REQ user%d@EXAMPLE.COM" % n)
        for n in range(60)
    ]
    wrpcap(str(tmp_path / "krb.pcap"), packets)
    summary = analyze_kerberos(tmp_path / "krb.pcap", show_status=False)
    assert summary.clients == {"10.0.0.5": 60}
    assert summary.detections
    assert "1 client" in render_kerberos_summary(summary, verbose=True)


def test_an_overlong_coap_integer_is_shown_as_bytes() -> None:
    """Python refuses to print an integer of more than 4,300 digits."""
    from pcapper.coap import _decode_option_value

    assert _decode_option_value(6, b"\x01\x00") == "256"
    assert _decode_option_value(6, b"\xff" * 5000) == "ff" * 5000


def test_one_long_cell_does_not_pad_every_row() -> None:
    """A 7 MB capture's CoAP table was 474 MB, nearly all of it spaces."""
    from pcapper.reporting import _style as st

    rows = [["x" * 50_000, "end"]] + [["short", "end"]] * 1000
    lines = st.table(["Option", "Last"], rows, max_rows=None)
    assert sum(map(len, lines)) < 500_000
    assert "x" * 50_000 in lines[1]  # shown whole


def test_flag_and_sip_searches_are_bounded() -> None:
    from pcapper.ctf import FLAG_PATTERNS
    from pcapper.hostname import SIP_URI_HOST_RE

    assert FLAG_PATTERNS[0].findall("x flag{abcd} y") == ["flag{abcd}"]
    _within(20, lambda: [p.findall("flag{" * 40_000) for p in FLAG_PATTERNS])
    _within(20, lambda: SIP_URI_HOST_RE.findall("sip:" * 50_000))


class TestAsn1Layers:
    """scapy rebuilt a dissected ASN.1 layer to give its bytes."""

    def test_a_chain_of_ldap_messages_is_quick_and_ends_no_run(self, tmp_path: Path) -> None:
        from pcapper.ot_commands import analyze_ot_commands

        chain = b"0\x05\x02\x01\x01\x63\x00" * 8000
        wrpcap(str(tmp_path / "l.pcap"), [
            Ether() / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=50000 + n, dport=389, flags="PA") / Raw(unit)
            for n, unit in enumerate((chain, b"0\x00" * 20_000, b"0\x80" * 20_000))
        ])
        _within(60, lambda: analyze_ot_commands(tmp_path / "l.pcap", show_status=False))

    def test_the_bytes_are_the_ones_on_the_wire(self) -> None:
        from scapy.layers.ldap import LDAP  # type: ignore

        from pcapper import pcap_cache

        assert pcap_cache._ASN1_BYTES_INSTALLED
        # Long-form lengths, as Active Directory sends them: re-encoding made
        # them short.
        wire = b"0\x84\x00\x00\x00\x09\x02\x01\x05\x42\x84\x00\x00\x00\x00"
        packet = LDAP(wire)
        assert bytes(packet) == wire
        assert bytes(IP(bytes(IP() / TCP(dport=389) / wire))[TCP].payload) == wire

    def test_a_built_or_changed_layer_is_still_encoded(self) -> None:
        from scapy.layers.ldap import LDAP, LDAP_UnbindRequest  # type: ignore

        built = bytes(LDAP(messageID=3, protocolOp=LDAP_UnbindRequest()))
        assert LDAP(built).messageID.val == 3
        changed = LDAP(built)
        changed.messageID = 7
        assert LDAP(bytes(changed)).messageID.val == 7
