from __future__ import annotations

from scapy.all import Ether, IP, Raw, UDP, wrpcap

from pcapper.synchrophasor import (
    _iter_c37118_frames,
    _looks_like_c37118,
    analyze_synchrophasor,
)


def _frame(frame_type: int, command: int | None = None, *, size: int | None = None) -> bytes:
    frame_size = size or (18 if command is not None else 16)
    frame = bytearray(frame_size)
    frame[0] = 0xAA
    frame[1] = (frame_type << 4) | 1
    frame[2:4] = frame_size.to_bytes(2, "big")
    frame[4:6] = (7).to_bytes(2, "big")
    if command is not None and frame_size >= 16:
        frame[14:16] = command.to_bytes(2, "big")
    return bytes(frame)


def test_c37118_requires_full_declared_frame() -> None:
    truncated = _frame(4, 1)[:-2]

    assert _looks_like_c37118(truncated) is None
    assert _iter_c37118_frames(truncated) == []


def test_c37118_splits_coalesced_frames() -> None:
    frames = _iter_c37118_frames(_frame(0) + _frame(1))

    assert [(frame_type, len(frame)) for frame_type, frame in frames] == [
        (0, 16),
        (1, 16),
    ]


def test_analyzer_decodes_complete_command_frames(tmp_path) -> None:
    packet = (
        Ether()
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / UDP(sport=4712, dport=4712)
        / Raw(load=_frame(4, 1))
    )
    capture = tmp_path / "c37118_command.pcap"
    wrpcap(str(capture), [packet])

    result = analyze_synchrophasor(capture, show_status=False)

    assert result.synchrophasor_packets == 1
    assert result.commands["Turn OFF data transmission"] == 1
    assert any("data-transmission disabled" in d["summary"] for d in result.detections)


def test_analyzer_ignores_truncated_command_frame(tmp_path) -> None:
    packet = (
        Ether()
        / IP(src="192.0.2.10", dst="192.0.2.20")
        / UDP(sport=4712, dport=4712)
        / Raw(load=_frame(4, 1)[:-2])
    )
    capture = tmp_path / "c37118_truncated.pcap"
    wrpcap(str(capture), [packet])

    result = analyze_synchrophasor(capture, show_status=False)

    assert result.synchrophasor_packets == 0
    assert result.commands == {}


def _stream(tmp_path, name, steps):
    """(src, dst, frame) steps, one UDP datagram each, a second apart."""
    pkts = []
    for i, (src, dst, frame) in enumerate(steps):
        pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=4712, dport=4712) / Raw(load=frame)
        pkt.time = 1_700_000_000 + i
        pkts.append(pkt)
    capture = tmp_path / name
    wrpcap(str(capture), pkts)
    return analyze_synchrophasor(capture, show_status=False)


PDC, PMU, OTHER = "192.0.2.10", "192.0.2.20", "192.0.2.99"


def test_the_streams_own_pdc_turning_it_off_is_routine(tmp_path) -> None:
    # Start-up handshake and teardown: the PDC the data goes to sends OFF.
    result = _stream(tmp_path, "own.pcap", [(PDC, PMU, _frame(4, 1)), (PDC, PMU, _frame(4, 2)),
                                            (PMU, PDC, _frame(0)), (PMU, PDC, _frame(0)), (PDC, PMU, _frame(4, 1))])
    assert not [d for d in result.detections if d["severity"] in ("high", "warning")]


def test_another_host_turning_the_stream_off_is_the_finding(tmp_path) -> None:
    result = _stream(tmp_path, "other.pcap", [(PMU, PDC, _frame(0)), (OTHER, PMU, _frame(4, 1)), (PMU, PDC, _frame(0))])
    (det,) = [d for d in result.detections if d["severity"] in ("high", "warning")]
    assert det["severity"] == "warning" and "turned off by another host, then back on" in det["summary"]
    assert det["src"] == OTHER
