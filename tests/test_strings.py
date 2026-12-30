"""--strings: the readable text of a capture, the rarest first, with the
conversation it is from. It judges nothing: logons are --creds' to tell."""

from __future__ import annotations

import random
from pathlib import Path

from ot_talk import DEVICE, OTHER, save, tcp, udp

from pcapper import strings
from pcapper.reporting import render_strings_summary, set_verbose_output
from pcapper.strings import CODED, MARKUP, WRITTEN, StringsSummary, analyze_strings, clean_link, merge_strings_summaries


def _read(path: Path) -> StringsSummary:
    return analyze_strings(path, show_status=False)


def _values(summary: StringsSummary, kind: str) -> list[str]:
    return [row.value for row in summary.of(kind)]


def test_what_a_text_names_is_told_by_kind(tmp_path: Path) -> None:
    said = (b"Download it from http://update.evil.xyz/a/b.php?id=7, then mail bob.miller@example.com.\n"
            b"It is in C:\\Users\\Public\\run me.exe now, the key in HKCU\\Software\\Run\\Updater and /etc/cron.d/job\n"
            b"ask files01.corp.local about report.docx\n")
    summary = _read(save(tmp_path, tcp(4444, [("c", said)])))
    assert _values(summary, "link") == ["http://update.evil.xyz/a/b.php?id=7"]
    assert _values(summary, "mail") == ["bob.miller@example.com"]
    assert _values(summary, "host") == ["files01.corp.local"]
    assert sorted(_values(summary, "path")) == ["/etc/cron.d/job", "C:\\Users\\Public\\run me.exe", "HKCU\\Software\\Run\\Updater and", "report.docx"]


def test_files_and_folders_by_their_whole_name(tmp_path: Path) -> None:
    said = b"RETR robots.txt\nholiday pictures 2024.zip\n\\Users\\bob\\notes.txt\n\\pard\\sl100\\ql\\qnatural more\nkernel32.dll\n"
    paths = _read(save(tmp_path, tcp(4444, [("c", said)]))).of("path")
    assert [(row.value, row.rank) for row in paths] == [
        ("\\Users\\bob\\notes.txt", WRITTEN), ("holiday pictures 2024.zip", WRITTEN), ("robots.txt", WRITTEN), ("kernel32.dll", MARKUP)]


def test_random_bytes_say_nothing(tmp_path: Path) -> None:
    noise = random.Random(5).randbytes(400_000)
    summary = _read(save(tmp_path, tcp(4444, [("d", noise[at : at + 1400]) for at in range(0, len(noise), 1400)])))
    assert summary.payload_packets == 286 and len(summary.of("text")) <= 4  # of some 100 runs of eight characters


def test_the_rarest_comes_first_and_markup_last(tmp_path: Path) -> None:
    page = [("c", b"GET /index.html HTTP/1.1\r\nHost: intranet.corp.local\r\nAccept-Language: en\r\n\r\n"),
            ("d", b"<html><body>Welcome back</body></html>\n")]
    talks = [tcp(80, page, sport=40_000 + n, device=f"10.0.1.{n + 1}") for n in range(5)]
    summary = _read(save(tmp_path, *talks, tcp(4444, [("c", b"meet me behind the station\n")])))
    texts = summary.of("text")
    assert [row.value for row in texts][:2] == ["meet me behind the station", "GET /index.html HTTP/1.1"]
    assert len(texts[1].pairs) == texts[1].count == 5
    assert [row.rank for row in texts] == sorted(row.rank for row in texts) and texts[-1].rank == MARKUP


def test_names_in_code_are_no_hosts(tmp_path: Path) -> None:
    summary = _read(save(tmp_path,
                         tcp(80, [("d", b"window.top.id = e.target.name; function a(b){return module.link}\nthis is setup.py of project.md\n")])))
    assert not summary.of("host")


def test_links_lose_what_stands_behind_them() -> None:
    assert clean_link("http://ocsp.digicert.com0:") == "http://ocsp.digicert.com"
    assert clean_link("http://crl3.digicert.com/DigiCertGlobalRootCA.crl07") == "http://crl3.digicert.com/DigiCertGlobalRootCA.crl"
    assert clean_link("https://www.digicert.com/CPS0") == "https://www.digicert.com/CPS"
    assert clean_link("http://example.com/api/v20") == "http://example.com/api/v20"
    assert clean_link("http://example.com/wiki/A_(b))") == "http://example.com/wiki/A_(b)"
    assert clean_link("http://10.0.0.9:8080/x") == "http://10.0.0.9:8080/x"
    assert clean_link("http://www.w3.org/1999/xhtml") == ""  # names a vocabulary, nobody opens it


def test_words_and_what_random_bytes_spell() -> None:
    assert all(strings.reads(text) for text in ("whoami /all", "Volume in drive C has no label", "привет мир", "GetProcAddress",
                                                "Verbindung getrennt"))
    assert not any(strings.reads(text) for text in ("x|utyty{}vq#1", "Ivrrt", "FDFFEOECEBFEFEEMEFEBFIEFFDCACABN", "k4;Zp9!q", "D$0H;L$"))
    assert [strings._rank(text) for text in ("see you in hawaii!", "Content-Length: 1024", "if (minutes) {", "BZAYARRABw==", ".rdata")] == [
        WRITTEN, MARKUP, MARKUP, CODED, CODED]


def test_a_coded_name_counts_when_it_comes_again(tmp_path: Path) -> None:
    summary = _read(save(tmp_path,
                         udp(9999, [("c", b"\xff\x01PLC_S71\x00\xff"), ("c", b"\xff\x02PLC_S71\x00\xff"), ("c", b"\xff\x03XQ4_Z88\x00\xff")])))
    assert [(row.value, row.count) for row in summary.of("text")] == [("PLC_S71", 2)]


def test_conversations_without_a_report_of_their_own_lead(tmp_path: Path) -> None:
    summary = _read(save(
        tmp_path, tcp(21, [("d", b"220 Welcome to the file server\r\n"), ("c", b"USER anonymous\r\n")]),
        tcp(4444, [("d", b"Microsoft Windows [Version 10.0.19045]\n"), ("c", b"type C:\\secret.txt\n"), ("d", b"\x00\x01\x02\x03\xff\xfe\xfd\xfc")],
            sport=40_001, device=OTHER)))
    shell = next(row for row in summary.flows if row.port == 4444)
    assert (shell.client, shell.server, shell.string_count, shell.payload_bytes) == ("10.0.0.5", OTHER, 2, 39 + 19 + 8)
    assert shell.samples == ["type C:\\secret.txt", "Microsoft Windows [Version 10.0.19045]"] or shell.samples[0].startswith("Microsoft")
    text = render_strings_summary(summary)
    table = text.split("Conversations in clear text", 1)[1].split("Paths and files", 1)[0]
    assert table.index("10.0.0.6:4444") < table.index("10.0.0.9:21") and "--ftp" in table
    assert "2 conversations in clear text" in text and "Microsoft Windows [Version 10.0.19045]" in table


def test_nothing_is_judged(tmp_path: Path) -> None:
    summary = _read(save(tmp_path, tcp(80, [("c", b"POST /login HTTP/1.1\r\n\r\nuser=bob&password=made-up\r\n")])))
    text = render_strings_summary(summary)
    assert not hasattr(summary, "detections") and "HIGH" not in text and "Findings" not in text and "--creds" in text


def test_a_limit_is_told(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(strings, "MAX_STRINGS", 10)
    said = b"".join(b"line of text number %d\n" % n for n in range(30))
    summary = _read(save(tmp_path, tcp(4444, [("c", said)])))
    assert summary.strings_found == 30 and len(summary.of("text")) == 10
    assert summary.errors == ["More than 10 different strings: 20 later ones are counted, not listed (PCAPPER_MAX_STRINGS)."]


def test_captures_together(tmp_path: Path) -> None:
    one = _read(save(tmp_path, tcp(4444, [("c", b"the same words\n"), ("c", b"only in the first\n")]), name="a.pcap"))
    two = _read(save(tmp_path, tcp(4444, [("c", b"the same words\n")], at=1_600_001_000), name="b.pcap"))
    both = merge_strings_summaries([one, two])
    assert {row.value: (row.count, row.packet) for row in both.of("text")} == {"the same words": (2, 0), "only in the first": (1, 0)}
    assert len(both.flows) == 1 and both.flows[0].string_count == 3 and both.flows[0].payload_bytes == one.flows[0].payload_bytes + 15
    assert one.of("text")[0].packet  # left as it was
    assert "PACKET" not in render_strings_summary(both)


def test_verbose_lists_every_text(tmp_path: Path) -> None:
    summary = _read(save(tmp_path, tcp(4444, [("c", b"".join(b"sentence %d of many\n" % n for n in range(14)))])))
    assert "All text" not in render_strings_summary(summary)
    set_verbose_output(True)
    text = render_strings_summary(summary)
    assert all(f"sentence {n} of many" in text for n in range(14)) and DEVICE in text


def test_a_capture_without_text(tmp_path: Path) -> None:
    text = render_strings_summary(_read(save(tmp_path, tcp(4444, [("c", b"\x00\x01\x02\xff")]))))
    assert "no readable text in this capture" in text
