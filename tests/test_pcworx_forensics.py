"""--pcworx and --prconos: controllers of Phoenix Contact identified, started
and stopped. The requests are those of the public tools, byte for byte
(Redpoint pcworx-info and proconos-info, Metasploit phoenix_command)."""

from __future__ import annotations

from ot_talk import CLIENT, DEVICE, OTHER, asked, done, save, tcp, told

from pcapper.pcworx import analyze_pcworx
from pcapper.prconos import analyze_prconos
from pcapper.reporting import render_pcworx_summary, render_prconos_summary

OPEN = b"\1\1\0\x1a\0\0\0\0x\x80\0\3\0\x0cIBETH01N0_M\0"
SETUP = b"\1\5\0\x16\0\1\0\0x\x80\0\7\0\0\0\6\0\4\2\x95\0\0"
INFO = b"\1\6\0\x0e\0\2\0\0\0\0\0\7\4\0"
ADE_START = b"\1\0\2\0\0\0\2\0\1\0\6\0\0\0\0\0\1\0"
ADE_STOP = b"\1\0\2\0\0\0\0\0\1\0\7\0\0\0\0\0"
ADE_STATE = b"\1\0\2\0\0\0\x08\0\3\0\3\0\0\0\0\0\2\0\0\0\2\x40\x0b\x40"
WHO, START, STOP = bytes.fromhex("cc01000b4002000047ee"), bytes.fromhex("cc010004400e00001821"), bytes.fromhex("cc010001400e00004c07")


def _said(function: int, texts: dict[int, bytes], size: int = 200) -> bytes:
    data = bytearray(b"\x81" + bytes((function,)) + size.to_bytes(2, "big") + bytes(size - 4))
    for at, text in texts.items():
        data[at : at + len(text)] = text
    return bytes(data)


def test_who_a_pcworx_controller_is(tmp_path) -> None:
    answer = _said(6, {30: b"ILC 151 ETH", 66: b"3.71", 79: b"Mar  2 2012", 152: b"2700974"})
    said = [("c", OPEN), ("d", _said(1, {17: b"\7"}, 20)), ("c", SETUP), ("d", _said(5, {}, 20)), ("c", INFO), ("d", answer)]
    analysis = analyze_pcworx(save(tmp_path, tcp(1962, said)), show_status=False)
    assert asked(analysis) == {"Open session": ("setup", 1, 0, 0), "Set up communication": ("setup", 1, 0, 0),
                               "Read controller information": ("read", 1, 0, 0)}
    assert [item.detail for item in analysis.artifacts] == ["ILC 151 ETH, 2700974, 3.71 of Mar  2 2012"]
    assert told(analysis) == [("MEDIUM", "PCWorx controllers identified", CLIENT, DEVICE)] and "ILC 151 ETH" in render_pcworx_summary(analysis)


def test_the_cpu_of_an_ilc_stopped_and_started(tmp_path) -> None:
    said = [("c", ADE_STATE), ("d", ADE_STATE), ("c", ADE_STOP), ("d", ADE_STOP), ("c", ADE_START)]  # an answer that repeats the call is no command
    analysis = analyze_pcworx(save(tmp_path, tcp(41100, said)), show_status=False)
    assert done(analysis) == [("Controller stopped", "", "answered"), ("Controller started", "", "no answer captured")]
    assert told(analysis) == [("HIGH", "Controller stopped and started over PCWorx", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0858"
    assert asked(analysis)["Read"] == ("read", 1, 0, 0)


def test_other_traffic_on_these_ports(tmp_path) -> None:
    http = [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")]
    for port in (1962, 41100):
        analysis = analyze_pcworx(save(tmp_path, tcp(port, http), name=f"{port}.pcap"), show_status=False)
        assert not analysis.protocol_packets and not analysis.anomalies


def test_proconos(tmp_path) -> None:
    answer = bytearray(b"\xcc\0\0\x0b\x40\2" + bytes(120))
    for at, text in ((12, b"ProConOS V4.1.0230"), (44, b"ILC 350 PN"), (77, b"LINE4\0BOOT4\0Exist\0")):
        answer[at : at + len(text)] = text
    path = save(tmp_path, tcp(20547, [("c", WHO), ("d", bytes(answer))]))
    analysis = analyze_prconos(path, show_status=False)
    assert [item.detail for item in analysis.artifacts] == ["ProConOS V4.1.0230, ILC 350 PN, LINE4, BOOT4"]
    assert told(analysis) == [("MEDIUM", "ProConOS controllers identified", CLIENT, DEVICE)]
    switched = analyze_prconos(save(tmp_path, tcp(20547, [("c", WHO), ("d", bytes(answer)), ("c", STOP), ("d", STOP), ("c", START), ("d", START)],
                                                  client=OTHER), name="switched.pcap"),
                               show_status=False)
    assert told(switched) == [("HIGH", "Controller stopped and started over ProConOS", OTHER, DEVICE)]
    assert "answered" in render_prconos_summary(switched) and "accepted" not in render_prconos_summary(switched)
    http = analyze_prconos(save(tmp_path, tcp(20547, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")]), name="http.pcap"),
                           show_status=False)
    assert told(http) == [("MEDIUM", "Something other than ProConOS on port 20547", CLIENT, DEVICE)] and not http.protocol_packets
