"""Hostile-capture hardening found by the 2.9.0 security review.

Each test reproduces a reviewer finding on a synthetic capture: a gzip bomb,
oversized BER integers, an unparseable certificate name, terminal escape
injection through renderers that skipped ``display_safe``, and credentials
that ``--redact`` did not hide.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import os
import subprocess
import sys
import zlib
from collections import Counter
from pathlib import Path

import pytest
from scapy.all import Ether, IP, TCP, Raw, wrpcap  # type: ignore

from pcapper import cli
from pcapper.coloring import ANSI_BLACK, PALETTE, orange
from pcapper.files import _normalize_filename, _safe_decompress
from pcapper.goose import analyze_goose
from pcapper.utils import display_safe, redact_sensitive_text, terminal_safe, to_serializable

DATA = Path(__file__).parent / "data"


def test_gzip_bomb_is_capped_without_inflating_everything() -> None:
    bomb = gzip.compress(b"\x00" * (64 * 1024 * 1024))
    out = _safe_decompress(bomb, "gzip", max_output=1024 * 1024)
    assert len(out) == 1024 * 1024
    small = zlib.compress(b"hello world" * 10)
    assert _safe_decompress(small, "deflate") == b"hello world" * 10


def test_oversized_goose_integers_do_not_crash(tmp_path) -> None:
    huge = bytes([0x85, 0x82, 0x07, 0xD0]) + b"\xff" * 2000  # stNum of 2000 bytes
    pdu_body = bytes([0x80, 0x03]) + b"gcb" + huge
    pdu = bytes([0x61, 0x82]) + len(pdu_body).to_bytes(2, "big") + pdu_body
    goose = (0x0001).to_bytes(2, "big") + (8 + len(pdu)).to_bytes(2, "big") + b"\x00" * 4 + pdu
    capture = tmp_path / "goose.pcap"
    wrpcap(str(capture), [Ether(dst="01:0c:cd:01:00:01", type=0x88B8) / Raw(goose)])
    summary = analyze_goose(capture, show_status=False)
    assert summary.goose_packets == 1
    json.dumps(to_serializable(summary))
    assert Counter({2**4000: 1}).most_common()  # patched most_common sort key


def test_terminal_safe_keeps_colours_and_escapes_controls() -> None:
    high = orange("HIGH", enabled=True)
    safe = terminal_safe(f"{high} var=\x1b]0;PWNED\x07 end\x1b[2J")
    assert safe.startswith(f"{high} var=")
    assert "\x1b]" not in safe and "\x07" not in safe and "\x1b[2J" not in safe


def test_terminal_safe_keeps_only_pcappers_own_colours() -> None:
    """Packet text that reaches a renderer unescaped can colour text only the
    way pcapper does: concealed, reverse-video, blinking, 256-colour, 24-bit
    and bare black text (invisible on a dark terminal) are shown escaped."""
    for code in PALETTE - {ANSI_BLACK}:
        assert terminal_safe(f"x{code}y") == f"x{code}y"
    for injected in ("\x1b[8m", "\x1b[7m", "\x1b[5m", "\x1b[38;5;16m",
                     "\x1b[38;2;0;0;0m", "\x1b[40m", "\x1b[1;31m", "\x1b[30m"):
        safe = terminal_safe(f"ioc {injected}evil.example\x1b[0m")
        assert safe == f"ioc \\x1b{injected[1:]}evil.example\x1b[0m"


def test_redaction_covers_ot_evidence_and_common_forms() -> None:
    for text, secret in (
        ("operator 'OP1' password '13330'", "13330"),
        ("user 'Administrator' password '1'", "'1'"),
        ('{"password": "hunter22"}', "hunter22"),
        ("USER bob PASS ftpsecret", "ftpsecret"),
        ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
        ("GET /login?password=hunter22&x=1", "hunter22"),
    ):
        assert secret not in redact_sensitive_text(text), text


def test_export_redacts_secret_fields_and_keys() -> None:
    data = {"secret": "s3cr3t", "password_counts": {"hunter22": 2}, "note": "password=abc12"}
    out = to_serializable(data, redact=True)
    assert "s3cr3t" not in json.dumps(out) and "hunter22" not in json.dumps(out)
    assert "abc12" not in json.dumps(out)
    assert to_serializable(data)["secret"] == "s3cr3t"  # unredacted by default


def test_rendered_report_neutralises_escape_injection(tmp_path, monkeypatch, capfd) -> None:
    body = b"\x00\x00\x01\x00" + b"\x0c\x00%MB\x1b]0;PWN\x07AA" + b"\x01\x00A"
    inst = (0x58).to_bytes(2, "little") + b"\x14\x00" + body
    frame = b"LSIS-XGT\x00\x00\x00\x00\xa0\x33\x00\x00" + len(inst).to_bytes(2, "little") + b"\x03\x00" + inst
    capture = tmp_path / "xgt.pcap"
    wrpcap(str(capture), [Ether() / IP() / TCP(sport=40000, dport=2004) / Raw(frame)])
    monkeypatch.setattr(sys, "argv", ["pcapper", str(capture), "--xgt"])
    assert cli.main() == 0
    out = capfd.readouterr().out
    assert "\x1b]" not in out and "\x07" not in out


def test_what_nobody_sees_is_shown() -> None:
    """Marks that turn the direction of a text make "invoice_exe.pdf" out of a
    program; two names that differ in a character without a width look alike."""
    assert terminal_safe("invoice_\u202efdp.exe") == display_safe("invoice_\u202efdp.exe") == "invoice_\\u202efdp.exe"
    for unseen in "\u00ad\u061c\u200b\u200e\u200f\u2028\u2029\u202a\u202d\u2060\u2066\u2069\ufeff\U000e0041":
        assert unseen not in terminal_safe(f"a{unseen}b") + display_safe(f"a{unseen}b") + _normalize_filename(f"a{unseen}b.exe"), ascii(unseen)
    joined = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \U0001f469\u200d\U0001f4bb"  # Persian, and an emoji of two
    assert terminal_safe(joined) == joined
    assert display_safe("a\nb\x1b", preserve_newlines=False) == "a\\x0ab\\x1b" and display_safe("a\nb\tc") == "a\nb\tc"


# --- a folder of evidence as the current one -----------------------------------------
def _plant(folder: Path, name: str) -> Path:
    planted = folder / (f"{name}.exe" if os.name == "nt" else name)
    planted.write_bytes(b"MZ" if os.name == "nt" else b"#!/bin/sh\n")
    planted.chmod(0o755)
    return planted


def test_a_program_in_the_current_folder_is_never_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows looks there first, and so do shutil.which and scapy. The files
    of a case folder have names that an attacker chose."""
    from pcapper import decryption, suricata, utils

    evidence, installed = tmp_path / "evidence", tmp_path / "installed"
    for folder in (evidence, installed):
        folder.mkdir()
    for name in ("tshark", "suricata", "windump", "tcpdump"):
        _plant(evidence, name)
    monkeypatch.chdir(evidence)
    for variable in ("NoDefaultCurrentDirectoryInExePath", "PCAPPER_TSHARK_BIN", "PCAPPER_SURICATA_BIN"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(installed)]))
    assert [utils.find_program(name) for name in ("tshark", "windump", "tcpdump")] == [None] * 3
    assert decryption._tshark_path() is None and suricata._binary() is None
    real = _plant(installed, "tshark")
    assert Path(str(decryption._tshark_path())).resolve() == real.resolve() and Path(str(decryption._tshark_path())).is_absolute()


@pytest.mark.skipif(os.name != "nt", reason="elsewhere scapy starts tcpdump by the PATH alone")
def test_scapys_own_search_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from scapy.config import conf  # type: ignore

    from pcapper import pcap_cache

    _plant(tmp_path, "windump")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(conf.prog, "tcpdump", "windump.exe")  # what scapy finds there
    with contextlib.suppress(Exception):  # without the filter library nothing can be read
        list(pcap_cache._bpf_filtered(DATA / "http.pcap", "tcp"))
    assert conf.prog.tcpdump != "windump.exe"


def test_modules_of_the_current_folder_are_never_imported(tmp_path: Path) -> None:
    """"python -m pcapper" puts it first in the places that modules come from."""
    for name in ("yaml", "geoip2", "tomllib", "scapy") + (("cryptography", "logging", "heapq") if sys.version_info >= (3, 10) else ()):
        (tmp_path / f"{name}.py").write_text("open('was_here', 'w').close()\n", encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).parent.parent))
    run = subprocess.run([sys.executable, "-m", "pcapper", str(DATA / "http.pcap"), "--http", "--no-status"], cwd=tmp_path, env=env, capture_output=True, timeout=120)
    assert run.returncode == 0 and b"HTTP" in run.stdout and not (tmp_path / "was_here").exists(), run.stderr[-500:]
