"""--dlms: who opens an association with a smart meter, which objects are
read, written or acted on there, and what the meter answers."""

from __future__ import annotations

import struct

import pytest
from ot_talk import CLIENT, DEVICE, asked, ber, dlms, dlms_ask, dlms_say, done, save, tcp, told, udp

from pcapper.bsap import ccitt_checksum
from pcapper.creds import analyze_creds
from pcapper.dlms import analyze_dlms, credentials, parse_dlms, read_hdlc
from pcapper.port_heuristics import detect_nonstandard_ports
from pcapper.threats import analyze_threats

PORT = 4059
CLOCK, SWITCH, ENERGY, IMAGE, NAME = "0.0.1.0.0.255", "0.0.96.3.10.255", "1.0.1.8.0.255", "0.0.44.0.0.255", "0.0.42.0.0.255"
OPEN = ("LOW", "DLMS/COSEM without encryption", CLIENT, DEVICE)
CONTEXT = ber(0xA1, ber(6, b"\x60\x85\x74\5\x08\1\1"))
ACCEPTED = ber(0x61, CONTEXT, ber(0xA2, ber(2, b"\0")), ber(0xA3, ber(0xA1, ber(2, b"\0"))))
REJECTED = ber(0x61, CONTEXT, ber(0xA2, ber(2, b"\1")), ber(0xA3, ber(0xA1, ber(2, b"\x0d"))))


def _open(secret: str = "") -> tuple[str, bytes]:
    parts = [ber(0x8B, b"\x60\x85\x74\5\x08\2\1"), ber(0xAC, ber(0x80, secret.encode()))] if secret else []
    return "c", dlms(ber(0x60, CONTEXT, *parts))


def _read(folder, *said: tuple[str, bytes], name: str = "talk.pcap", carrier=tcp):
    return analyze_dlms(save(folder, carrier(PORT, said), name=name), show_status=False)


def test_a_meter_read(tmp_path) -> None:
    said = [_open("made-up"), ("d", dlms(ACCEPTED, answer=True)), dlms_ask(0xC0, 1, NAME, 2), dlms_say(0xC4, b"\0\x09\x07ACM0001")]
    for number, value in enumerate((1_000, 1_250), 2):
        said += [dlms_ask(0xC0, 3, ENERGY, 2, number=number), dlms_say(0xC4, b"\0\6" + struct.pack(">I", value), number=number)]
    analysis = _read(tmp_path, *said)
    assert told(analysis) == [OPEN] and not analysis.actions
    assert asked(analysis) == {"Associate with a password": ("setup", 1, 0, 0), "Get": ("read", 3, 0, 0)}
    assert [(row.place, row.min_value, row.last_value) for row in analysis.values] == [("active energy import 1.0.1.8.0.255 value", 1_000.0, 1_250.0)]
    assert [(item.kind, item.detail) for item in analysis.artifacts] == [("logon", "client 16 with a readable password"), ("device", "ACM0001")]


@pytest.mark.parametrize("ask, action, detail, finding", [
    (dlms_ask(0xC3, 70, SWITCH, 1, b"\1\x0f\0"), "Supply disconnected", f"disconnect control {SWITCH} remote disconnect",
     ("HIGH", "Supply disconnected over DLMS/COSEM")),
    (dlms_ask(0xC3, 18, IMAGE, 4, b"\1\x0f\0"), "Firmware written", f"image transfer {IMAGE} activate", ("HIGH", "Firmware written over DLMS/COSEM")),
    (dlms_ask(0xC3, 7, "1.0.99.1.0.255", 1, b"\1\x0f\0"), "Stored values cleared", "profile 1.0.99.1.0.255 reset",
     ("HIGH", "Stored values cleared over DLMS/COSEM")),
    (dlms_ask(0xC3, 9, "0.0.10.0.0.255", 1, b"\1\x12\0\1"), "Method called", "script table 0.0.10.0.0.255 execute",
     ("MEDIUM", "Methods called over DLMS/COSEM")),
    (dlms_ask(0xC1, 15, "0.0.40.0.0.255", 7, b"\0\x09\x07made-up"), "Security settings changed", "association 0.0.40.0.0.255 secret",
     ("HIGH", "Security settings changed over DLMS/COSEM")),
    (dlms_ask(0xC1, 8, CLOCK, 2, b"\0\x09\x0c\x07\xea\x0c\x1c\1\x0a\0\0\0\0\0\0"), "Clock set", f"clock {CLOCK} time: 2026-12-28 10:00:00",
     ("LOW", "Clock set over DLMS/COSEM")),
    (dlms_ask(0xC1, 71, "0.0.17.0.0.255", 4, b"\0\x12\x13\x88"), "Attributes written", "limiter 0.0.17.0.0.255 normal threshold: 5000",
     ("MEDIUM", "Attributes written over DLMS/COSEM")),
])
def test_what_is_done_to_a_meter(tmp_path, ask, action, detail, finding) -> None:
    analysis = _read(tmp_path, ask, dlms_say(ask[1][8] + 4, b"\0"), carrier=udp)
    assert done(analysis) == [(action, detail, "accepted")] and told(analysis) == [(*finding, CLIENT, DEVICE), OPEN]
    assert "made-up" not in str(analysis)


def test_refused_and_encrypted(tmp_path) -> None:
    refused = _read(tmp_path, dlms_ask(0xC1, 1, "0.0.96.1.0.255", 2, b"\0\x11\5"), dlms_say(0xC5, b"\3"))
    assert done(refused) == [("Attributes written", "data 0.0.96.1.0.255 value: 5", "refused (read-write denied)")]
    sealed = _read(tmp_path, ("c", dlms(b"\xc9" + bytes(30))), ("d", dlms(b"\xcd" + bytes(20), answer=True)), name="sealed.pcap")
    assert sealed.errors == [f"2 messages between {CLIENT} and {DEVICE} not read: encrypted."] and not sealed.anomalies
    assert asked(sealed) == {"Set (encrypted)": ("write", 1, 0, 0)}


def test_guessed_passwords_and_the_logon(tmp_path) -> None:
    said = [part for n in range(12) for part in (_open(f"made-up{n}"), ("d", dlms(REJECTED, answer=True)))]
    path = save(tmp_path, tcp(PORT, said))
    assert told(analyze_dlms(path, show_status=False)) == [("HIGH", "DLMS/COSEM password guessing", CLIENT, DEVICE)]
    assert [row["summary"] for row in analyze_threats(path, show_status=False).detections
            if "guessing" in str(row["summary"])] == ["DLMS/COSEM password guessing"]
    assert [found[2] for found in credentials(_open("made-up")[1])] == ["made-up"] and credentials(_open()[1]) == []
    one = save(tmp_path, tcp(PORT, [_open("made-up"), ("d", dlms(ACCEPTED, answer=True))]), name="one.pcap")
    assert [hit.protocol for hit in analyze_creds(one, show_status=False).hits] == ["DLMS/COSEM"]


def test_what_is_no_dlms(tmp_path) -> None:
    assert parse_dlms(b"\0\1\0\x10\0\1\0\1\xff") is None and parse_dlms(b"\0\1\0\x10\0\1\0\5\xc0") is None
    other = _read(tmp_path, ("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n"))
    assert not other.protocol_packets and not other.anomalies


# ---- the serial framing, as gateways pass it on --------------------------------


def _hdlc(control: int, content: bytes = b"", *, answer: bool = False, more: bool = False) -> bytes:
    """A frame of IEC 62056-46 between client 16 and logical device 1 at station 17."""
    meter, client = b"\2\x23", b"\x21"
    body = (client + meter if answer else meter + client) + bytes((control,))
    size = 2 + len(body) + 2 + (len(content) + 2 if content else 0)
    head = bytes((0xA0 | (8 if more else 0) | size >> 8, size & 0xFF)) + body
    head += (ccitt_checksum(head) ^ 0xFFFF).to_bytes(2, "little")
    if content:
        head += content
        head += (ccitt_checksum(head) ^ 0xFFFF).to_bytes(2, "little")
    return b"\x7e" + head + b"\x7e"


def _in_frame(said: tuple[str, bytes], control: int = 0x10) -> tuple[str, bytes]:
    side, data = said
    return side, _hdlc(control, (b"\xe6\xe6\0" if side == "c" else b"\xe6\xe7\0") + data[8:], answer=side == "d")


LINKED = [("c", _hdlc(0x93)), ("d", _hdlc(0x73, answer=True))]


def test_a_meter_behind_a_gateway(tmp_path) -> None:
    said = [*LINKED, _in_frame(_open("made-up")), _in_frame(("d", dlms(ACCEPTED, answer=True))), _in_frame(dlms_ask(0xC1, 8, CLOCK, 3, b"\0\x10\0\x3c")),
            _in_frame(dlms_say(0xC5, b"\0")), _in_frame(dlms_ask(0xC0, 1, NAME, 2)), _in_frame(dlms_say(0xC4, b"\0\x09\x08GRX36606")), ("c", _hdlc(0x53)),
            ("d", _hdlc(0x73, answer=True))]
    analysis = _read(tmp_path, *said)
    assert asked(analysis) == {"Connect (HDLC)": ("setup", 1, 0, 0), "Associate with a password": ("setup", 1, 0, 0), "Set": ("write", 1, 0, 0),
                               "Get": ("read", 1, 0, 0), "Disconnect (HDLC)": ("setup", 1, 0, 0)}
    assert done(analysis) == [("Attributes written", f"clock {CLOCK} time zone: 60", "accepted")] and not analysis.errors
    assert ("device", "GRX36606") in [(item.kind, item.detail) for item in analysis.artifacts]
    hits = analyze_creds(save(tmp_path, tcp(PORT, said)), show_status=False).hits
    assert [(hit.kind, hit.secret) for hit in hits] == [("DLMS LLS Password", "made-up")]


def test_a_message_in_several_frames(tmp_path) -> None:
    side, whole = dlms_ask(0xC1, 1, "0.0.96.1.0.255", 2, b"\0\x09\x05hello")
    parts = b"\xe6\xe6\0" + whole[8:]
    analysis = _read(tmp_path, (side, _hdlc(0x10, parts[:12], more=True)), (side, _hdlc(0x12, parts[12:])), _in_frame(dlms_say(0xC5, b"\0"), 0x30))
    assert done(analysis) == [("Attributes written", 'data 0.0.96.1.0.255 value: "hello"', "accepted")]


def test_a_frame_whose_checksum_is_wrong(tmp_path) -> None:
    good = _in_frame(dlms_ask(0xC1, 1, "0.0.96.1.0.255", 2, b"\0\x11\5"))[1]
    bad = good[:-3] + bytes((good[-3] ^ 1,)) + good[-2:]
    assert read_hdlc(good) is not None and read_hdlc(bad) is None and not _read(tmp_path, ("c", bad)).actions
    for size in range(len(good)):
        assert read_hdlc(good[:size]) is None


def test_a_gateway_on_a_port_of_its_own(tmp_path) -> None:
    said = [*LINKED, *[part for number in range(1, 8) for part in (_in_frame(dlms_ask(0xC0, 3, ENERGY, 2, number=number)),
                                                                  _in_frame(dlms_say(0xC4, b"\0\6\0\0\1\0", number=number)))]]
    (found,) = [one for one in detect_nonstandard_ports(save(tmp_path, tcp(4060, said))) if one.step == "dlms"]
    assert (found.port, found.label) == (4060, "DLMS/COSEM")
