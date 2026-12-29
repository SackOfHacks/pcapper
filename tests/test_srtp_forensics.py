"""--srtp: what was written, loaded or switched at a GE controller."""

from __future__ import annotations

import struct

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, asked, done, save, srtp, tcp, told

from pcapper.reporting import render_srtp_summary
from pcapper.srtp import analyze_srtp

PORT = 18245
OPENED = [("c", bytes(56)), ("d", b"\1".ljust(56, b"\0"))]


def _at(selector: int, first: int, count: int, data: bytes = b"") -> bytes:
    return bytes((selector,)) + struct.pack("<HH", first, count) + data


def _read(folder, said: list, name: str = "talk.pcap", **how):
    return analyze_srtp(save(folder, tcp(PORT, said, **how), name=name), show_status=False)


def test_memory_read_and_written(tmp_path) -> None:
    said = OPENED + [srtp(4, _at(8, 38, 1)), srtp(4, struct.pack("<h", -5), answer=True, state=2), srtp(7, _at(8, 38, 1, b"\x39\0"), number=2),
                     srtp(7, number=2, answer=True, state=2),
                     srtp(4, _at(8, 0, 4), number=3), srtp(4, number=3, answer=True, more=struct.pack("<4h", 1, 2, 3, 4))]
    analysis = _read(tmp_path, said)
    assert done(analysis) == [("Values written", "%R39: 57", "accepted")]
    assert told(analysis) == [("MEDIUM", "Values written over GE SRTP", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0836"
    assert [(row.place, row.min_value, row.last_value, row.write_count) for row in analysis.values] == [("%R39", -5.0, 57.0, 1)]
    assert asked(analysis) == {"Open session": ("setup", 1, 0, 0), "Read system memory": ("read", 2, 0, 0), "Write system memory": ("write", 1, 0, 0)}
    assert [item.detail for item in analysis.artifacts] == ["running"] and analysis.targets == {f"{DEVICE} %R39": 1}
    assert "Values written over GE SRTP" in render_srtp_summary(analysis)


@pytest.mark.parametrize("service, data, action, detail, finding", [
    (0x07, _at(0x48, 496, 1, b"\xff"), "I/O written", "%Q497: 1", ("HIGH", "Inputs or outputs written over GE SRTP")),
    (0x07, _at(0x16, 2, 2, b"\x0f\xf0"), "Values written", "%M17 to %M32: 0f f0", ("MEDIUM", "Values written over GE SRTP")),
    (0x23, b"\1", "Mode changed", "", ("HIGH", "Controller mode changed over GE SRTP")),
    (0x40, b"", "Program downloaded", "", ("HIGH", "Program downloaded over GE SRTP")), (0x24, b"", "Clock set", "",
        ("LOW", "Clock set over GE SRTP")),
    (0x44, _at(0x4C, 9, 1), "Points forced", "%M10", ("HIGH", "Points forced over GE SRTP")),
    (0x39, b"", "Fault table cleared", "", ("MEDIUM", "Fault table cleared over GE SRTP")),
])
def test_what_is_done(tmp_path, service, data, action, detail, finding) -> None:
    analysis = _read(tmp_path, [srtp(service, data), srtp(service, answer=True)])
    assert done(analysis) == [(action, detail, "accepted")] and told(analysis) == [(*finding, CLIENT, DEVICE)]


def test_refused_and_unanswered(tmp_path) -> None:
    analysis = _read(tmp_path, [srtp(0x40), srtp(0x40, answer=True, refused=b"\2\xfe"), srtp(0x3F, number=2)])
    assert told(analysis) == [("MEDIUM", "Program downloaded over GE SRTP refused", CLIENT, DEVICE),
                              ("MEDIUM", "Program uploaded over GE SRTP", CLIENT, DEVICE)]
    assert done(analysis) == [("Program downloaded", "",
                               "refused (insufficient privilege 0xFE)")] and "no answer captured" in analysis.anomalies[1].description


def test_what_is_not_read(tmp_path) -> None:
    analysis = _read(tmp_path, [srtp(0x23, more=bytes(20)), srtp(0x23, answer=True)])
    assert not analysis.anomalies and "1 request between" in analysis.errors[0] and asked(analysis) == {"Request with data behind the header": ("other", 1, 0, 0)}
    strange = _read(tmp_path, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], name="strange.pcap", client=OTHER)
    assert told(strange) == [("MEDIUM", "Something other than GE SRTP on port 18245", OTHER, DEVICE)] and not strange.protocol_packets


def test_the_packet_of_cisa_s_parser(tmp_path) -> None:
    data = bytes.fromhex("0200010000000000000100000000000000010000000000000000010203000"
                         "1c00000000010" "0e0000010104080000010000000000000000" "00")
    analysis = _read(tmp_path, [("c", data)])
    assert len(data) == 56 and asked(analysis) == {"Read system memory": ("read", 1, 0, 1)}
