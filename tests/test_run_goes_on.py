"""One failing report must not cost the others, and a run ends without a
traceback when it is stopped or when nobody reads its output any more."""

from __future__ import annotations

import errno
import os
import subprocess
import sys
from pathlib import Path

import pytest
from ot_talk import save, tcp, udp
from quic_talk import answers, asks

import pcapper
from pcapper import cli

MIXED = str(Path(__file__).parent / "data" / "mixed.pcap")
MODBUS = str(Path(__file__).parent / "data" / "modbus.pcap")


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *arguments: str) -> tuple[int, str, str]:
    monkeypatch.setattr(pcapper, "_PCAPPER_REAL_STDERR", None)  # pytest's own -q looks like pcapper's
    monkeypatch.setattr("sys.argv", ["pcapper", *arguments, "--no-status"])
    monkeypatch.setenv("NO_COLOR", "1")
    code = cli.main()
    said = capsys.readouterr()
    return code, said.out, said.err


def _breaks(*_args: object, **_how: object) -> None:
    raise ValueError("no such field")


def test_a_report_that_crashes_costs_no_other(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "render_dns_summary", _breaks)
    code, out, err = _run(monkeypatch, capsys, MIXED, "--dns", "--arp", "--http")
    assert code == 1
    assert "ARP · mixed.pcap" in out and "HTTP · mixed.pcap" in out and "DNS · mixed.pcap" not in out
    assert "--dns failed on mixed.pcap: ValueError: no such field (test_run_goes_on.py, line " in err and "Traceback" not in err


def test_nor_the_next_capture_or_the_sum_of_all(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "render_modbus_summary", _breaks)
    code, out, err = _run(monkeypatch, capsys, MODBUS, MIXED, "--modbus", "--arp")
    assert code == 1 and err.count("--modbus failed on") == 2 and "ARP · modbus.pcap" in out and "ARP · mixed.pcap" in out
    code, out, err = _run(monkeypatch, capsys, MODBUS, MIXED, "--modbus", "--arp", "-summarize")
    assert code == 1 and "--modbus failed on all captures together: ValueError" in err and "ARP · " in out


@pytest.mark.parametrize("report", ["--smb", "--tls"])
def test_reports_beside_quic(report: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """--quic in the same run ended it in a TypeError, and told whoever had
    opened a web page that SMB may be hidden in it."""
    web = udp(443, [("c", asks("www.example")), ("d", answers())], device="93.184.216.34")
    capture = str(save(tmp_path, web, tcp(445, [("c", b"\0\0\0\x04\xfeSMB")], sport=50_001)))
    code, out, err = _run(monkeypatch, capsys, capture, "--quic", report)
    assert code == 0 and "www.example" in out and "over-QUIC" not in out and "over QUIC" not in out and not err


def test_an_error_in_a_time_is_no_closed_pipe(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """On Windows both are an "invalid argument"."""
    def old_time(*_args: object, **_how: object) -> None:
        raise OSError(errno.EINVAL, "Invalid argument")

    monkeypatch.setattr("pcapper.reporting.dns.findings_for", old_time)
    code, out, err = _run(monkeypatch, capsys, MIXED, "--dns", "--arp")
    assert code == 1 and "ARP · mixed.pcap" in out and "--dns failed on mixed.pcap: OSError" in err


def test_a_closed_pipe_ends_the_run_quietly(tmp_path: Path) -> None:
    """``pcapper x.pcap --dnsqueries | head`` ended in a traceback."""
    asked = [udp(53, [("c", n.to_bytes(2, "big") + b"\x01\x00\x00\x01\0\0\0\0\0\0\x05n%04d\x07example\0\0\x01\0\x01" % n)], device="10.0.0.53", at=n / 10)
             for n in range(3000)]
    capture = save(tmp_path, *asked)
    root = str(Path(cli.__file__).parents[1])
    run = subprocess.Popen([sys.executable, "-m", "pcapper", str(capture), "--dnsqueries", "-v", "--arp", "--no-status"], cwd=root,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"})
    assert run.stdout is not None and run.stderr is not None
    run.stdout.readline()
    run.stdout.close()
    said = run.stderr.read().decode("utf-8", "replace")
    assert (run.wait(120), said) == (0, "")


def test_reading_a_capture_sends_nothing(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """scapy looks for the hardware address of a frame without one by ARP."""
    from scapy.all import IP, Ether
    from scapy.layers import inet

    asked: list[object] = []
    monkeypatch.setattr(inet, "getmacbyip", lambda address, *_more: asked.append(address))
    bytes(Ether() / IP(dst="10.0.0.9"))
    assert asked == ["10.0.0.9"]  # so scapy does ask
    asked.clear()
    build = cli.analyze_dns
    monkeypatch.setattr(cli, "analyze_dns", lambda *args, **how: (bytes(Ether() / IP(dst="10.0.0.9")), build(*args, **how))[1])
    code, out, _err = _run(monkeypatch, capsys, MIXED, "--dns")
    assert code == 0 and "DNS · " in out and asked == []


def test_ctrl_c_ends_without_a_traceback(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def stopped(*_args: object, **_how: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "analyze_dns", stopped)
    code, _out, err = _run(monkeypatch, capsys, MIXED, "--dns", "--arp")
    assert code == 130 and err.strip() == "Stopped."
