"""--c1222: who logged on to a smart meter, which tables were written and
which procedures run there, and what the meter answered."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, asked, c1222, done, save, tcp, told, udp

from pcapper.c1222 import analyze_c1222, credentials
from pcapper.creds import analyze_creds
from pcapper.reporting._ot import render_ot_extra_summary
from pcapper.ot_extra import BY_STEP
from pcapper.threats import analyze_threats

PORT = 1153
OPEN = ("LOW", "C12.22 messages without encryption", CLIENT, DEVICE)
LOGON = b"\x50\0\7operator  "
PASSWORD = b"\x51" + b"made-up".ljust(20, b"\0")


def _write(table: int, data: bytes = b"\1\2") -> bytes:
    return b"\x40" + table.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data + b"\0"


def _read(folder, *said: tuple[str, bytes], name: str = "talk.pcap", carrier=tcp):
    return analyze_c1222(save(folder, carrier(PORT, said), name=name), show_status=False)


def test_a_logon_and_what_it_was_for(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", c1222(LOGON, PASSWORD, number=1)), ("d", c1222(b"\0", b"\0", answers=1)), ("c", c1222(_write(52), number=2)),
                     ("d", c1222(b"\0", answers=2)), ("c", c1222(b"\x30\0\5", number=3)), ("d", c1222(b"\0\0\2ok\0", answers=3)))
    assert done(analysis) == [("Tables written", "table 52 (clock)", "accepted")]
    assert told(analysis) == [("MEDIUM", "Meter tables written over C12.22", CLIENT, DEVICE), OPEN]
    assert asked(analysis) == {"Logon": ("setup", 1, 0, 0), "Security": ("setup", 1, 0, 0), "Write table": ("write", 1, 0, 0),
                               "Read table": ("read", 1, 0, 0)}
    assert [(item.src, item.detail) for item in analysis.artifacts] == [(DEVICE, "title 1.3.6.1")]
    assert "table 52 (clock)" in render_ot_extra_summary(BY_STEP["c1222"], analysis)


@pytest.mark.parametrize("service, action, detail, finding", [
    (_write(7, b"\0\0\1"), "Meter restarted", "cold start", ("HIGH", "Meter restarted over C12.22")),
    (_write(7, b"\x15\0\1"), "Load switched", "direct load control", ("HIGH", "Load switched over C12.22")),
    (_write(7, b"\x05\x08\1"), "Procedure run", "manufacturer procedure 5", ("MEDIUM", "Meter procedures run over C12.22")),
    (_write(7, b"\x0a\0\1"), "Clock set", "set date and time", ("LOW", "Meter clock set over C12.22")),
    (_write(42), "Security tables written", "table 42 (security)", ("HIGH", "Security tables written over C12.22")),
    (_write(0x805), "Tables written", "manufacturer table 5", ("MEDIUM", "Meter tables written over C12.22")),
])
def test_what_is_done_to_a_meter(tmp_path, service, action, detail, finding) -> None:
    analysis = _read(tmp_path, ("c", c1222(service)), ("d", c1222(b"\0", answers=1)), carrier=udp)
    assert done(analysis) == [(action, detail, "accepted")] and told(analysis) == [(*finding, CLIENT, DEVICE), OPEN]


def test_refused_silent_and_ciphered(tmp_path) -> None:
    refused = _read(tmp_path, ("c", c1222(_write(13))), ("d", c1222(b"\3", answers=1)))
    assert done(refused) == [("Tables written", "table 13 (demand control)", "refused (insufficient security clearance)")]
    silent = _read(tmp_path, ("c", c1222(_write(13), control=0x82)), name="silent.pcap")
    assert done(silent) == [("Tables written", "table 13 (demand control)", "sent (no answer asked for)")]
    ciphered = _read(tmp_path, ("c", c1222(_write(13), control=0x88)), name="ciphered.pcap")
    assert ciphered.errors == [f"1 C12.22 message between {CLIENT} and {DEVICE} not read: encrypted."] and not ciphered.anomalies and not ciphered.actions


def test_an_answer_with_the_number_of_its_request(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", c1222(LOGON, number=9)), ("d", c1222(b"\0", number=9)))
    assert asked(analysis) == {"Logon": ("setup", 1, 0, 0)}


def test_guessed_passwords(tmp_path) -> None:
    said = [part for n in range(12) for part in (("c", c1222(LOGON, b"\x51" + f"made-up{n}".encode().ljust(20, b"\0"), number=n + 1)),
                                                 ("d", c1222(b"\0", b"\3", answers=n + 1)))]
    path = save(tmp_path, tcp(PORT, said))
    analysis = analyze_c1222(path, show_status=False)
    assert ("HIGH", "C12.22 password guessing", CLIENT, DEVICE) in told(analysis) and "made-up" not in str(analysis.anomalies)
    assert [row["summary"] for row in analyze_threats(path, show_status=False).detections
            if "guessing" in str(row["summary"])] == ["C12.22 password guessing"]


def test_the_logon_is_told_by_the_credentials(tmp_path) -> None:
    assert [found[:3] for found in credentials(c1222(LOGON, PASSWORD))] == [("C12.22 Logon User", "operator", None),
        ("C12.22 Security Password", None, "made-up")]
    assert credentials(c1222(PASSWORD, control=0x88)) == []
    path = save(tmp_path, tcp(PORT, [("c", c1222(LOGON, PASSWORD)), ("d", c1222(b"\0", b"\0", answers=1))]))
    assert {hit.protocol for hit in analyze_creds(path, show_status=False).hits} == {"C12.22"}


def test_what_is_no_c1222(tmp_path) -> None:
    strange = _read(tmp_path, ("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n"))
    assert not strange.anomalies and not strange.protocol_packets  # any client may use that port
    many = analyze_c1222(save(tmp_path, *[tcp(PORT, [("c", c1222(LOGON))], device=device) for device in (DEVICE, OTHER)], name="many.pcap"),
                         show_status=False)
    assert [(row[1], row[3]) for row in told(many)] == [(OPEN[1], "")]  # one finding for all meters
