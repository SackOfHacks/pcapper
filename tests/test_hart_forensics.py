"""--hart: requests to instruments and gateways, with what they answered."""

from __future__ import annotations

import struct

from ot_talk import CLIENT, DEVICE, asked, done, save, tcp, told, udp
from pcapper.hart import analyze_hart
from pcapper.reporting import render_hart_summary

ADDRESS = bytes.fromhex("264e0000d2")


def _pdu(command: int, data: bytes = b"", *, answer: bool = False, code: int = 0, address: bytes = ADDRESS) -> bytes:
    content = bytes((code, 0)) + data if answer else data
    frame = bytes((0x86 if answer else 0x82,)) + address + bytes((command, len(content))) + content
    checksum = 0
    for byte in frame:
        checksum ^= byte
    return frame + bytes((checksum,))


def _message(body: bytes, number: int = 1, *, kind: int = 0, what: int = 3, status: int = 0) -> bytes:
    return struct.pack(">BBBBHH", 1, kind, what, status, number, 8 + len(body)) + body


def _ask(command: int, data: bytes = b"", number: int = 1) -> tuple[str, bytes]:
    return "c", _message(_pdu(command, data), number)


def _answer(command: int, data: bytes = b"", number: int = 1, code: int = 0) -> tuple[str, bytes]:
    return "d", _message(_pdu(command, data, answer=True, code=code), number, kind=1)


def _seen(tmp_path, *said, port: int = 5094):
    return analyze_hart(save(tmp_path, tcp(port, said)), show_status=False)


def test_a_forced_loop_current_is_told_with_its_level(tmp_path) -> None:
    level = struct.pack(">f", 12.0)
    found = _seen(tmp_path, _ask(40, level), _answer(40, level))
    assert told(found) == [("HIGH", "Loop current forced over HART-IP", CLIENT, DEVICE)]
    assert done(found) == [("Loop current forced", "loop current: 12 mA", "accepted")]
    assert found.anomalies[0].attack == "T0831"


def test_leaving_the_fixed_current_is_no_alarm(tmp_path) -> None:
    found = _seen(tmp_path, _ask(40, bytes(4)), _answer(40, bytes(4)))
    assert told(found) == [("LOW", "Forced values released over HART-IP", CLIENT, DEVICE)]


def test_a_refused_write_is_one_grade_lower_and_names_the_reason(tmp_path) -> None:
    data = struct.pack(">Bff", 7, 100.0, 0.0)
    found = _seen(tmp_path, _ask(35, data), _answer(35, code=7))
    assert told(found) == [("LOW", "Settings written over HART-IP refused", CLIENT, DEVICE)]
    assert done(found) == [("Settings written", "range: 0 to 100", "refused (write protected)")]
    assert found.anomalies[0].attack == ""


def test_a_warning_is_no_refusal(tmp_path) -> None:
    found = _seen(tmp_path, _ask(34, struct.pack(">f", 0.3)), _answer(34, struct.pack(">f", 0.4), code=8))
    assert done(found) == [("Settings written", "damping: 0.3", "accepted")]
    assert asked(found)["Write Primary Variable Damping"] == ("write", 1, 0, 0)


def test_reads_are_counted_with_their_answers_and_raise_nothing(tmp_path) -> None:
    found = _seen(tmp_path, _ask(3, number=1), _answer(3, bytes(9), number=1), _ask(9, number=2), _answer(9, bytes(9), number=2, code=14), _ask(48, number=3))
    assert found.anomalies == []
    assert asked(found) == {"Read Dynamic Variables": ("read", 1, 0, 0), "Read Device Variable": ("read", 1, 0, 0),
                            "Read Additional Device Status": ("read", 1, 0, 1)}


def test_restart_lock_and_device_specific_commands(tmp_path) -> None:
    found = _seen(tmp_path, _ask(42, number=1), _answer(42, number=1), _ask(71, b"\x02", number=2), _answer(71, b"\x02", number=2),
                  _ask(71, b"\x00", number=3), _answer(71, b"\x00", number=3), _ask(130, b"\x01", number=4), _answer(130, number=4))
    assert told(found) == [("HIGH", "Device restarted over HART-IP", CLIENT, DEVICE), ("LOW", "Device locked for others over HART-IP", CLIENT, DEVICE)]
    assert [act[0] for act in done(found)] == ["Device restarted", "Device locked", "Device unlocked"]
    assert asked(found)["Device-specific command 130"] == ("other", 1, 0, 0)
    text = render_hart_summary(found)
    assert "1 whose effect is not known" in text and "not known" in text


def test_the_command_for_an_instrument_behind_a_gateway_is_named(tmp_path) -> None:
    behind = bytes.fromhex("1151000042")
    inner = _pdu(79, bytes((0, 1, 0)) + struct.pack(">f", 35.5) + b"\0", address=behind)[:-1]
    back = _pdu(79, bytes(8), answer=True, code=16, address=behind)[:-1]
    found = _seen(tmp_path, _ask(77, b"\x00\x01\x05" + inner), _answer(77, b"\x00\x01" + back))
    assert asked(found) == {"Send Command to Sub-Device: Write Device Variable": ("control", 1, 1, 0)}
    assert done(found) == [("Variable forced", "sub-device 000042, variable 0: 35.5", "refused (access restricted)")]


def test_several_commands_in_one_direct_message(tmp_path) -> None:
    ask = _message(b"\0\0" + struct.pack(">HB", 1, 0) + struct.pack(">HB", 42, 0), what=4)
    answer = _message(b"\0\0" + struct.pack(">HBB", 1, 6, 0) + bytes(5) + struct.pack(">HBB", 42, 1, 64), kind=1, what=4)
    found = _seen(tmp_path, ("c", ask), ("d", answer))
    assert asked(found) == {"Read Primary Variable": ("read", 1, 0, 0), "Perform Device Reset": ("control", 1, 1, 0)}


def test_the_server_may_refuse_the_whole_message(tmp_path) -> None:
    found = _seen(tmp_path, _ask(42), ("d", _message(b"", kind=15, status=16)))
    assert done(found) == [("Device restarted", "", "refused (access restricted)")]


def test_a_device_is_named_by_its_identity_and_tag(tmp_path) -> None:
    identity = bytes.fromhex("fe264e050704010e0c0000d205020002d00026002684")
    found = _seen(tmp_path, _ask(0, number=1), _answer(0, identity, number=1), _ask(20, number=2), _answer(20, b"FT-101".ljust(32, b"\0"), number=2))
    assert [(row.kind, row.detail, row.src) for row in found.artifacts] == [
        ("device", "FT-101: Rosemount WirelessHART gateway, type 0x264E revision 4, HART 7, ID 0000d2", DEVICE)]


def test_packed_tags(tmp_path) -> None:
    # "PT-100  " in six bits a character
    codes = [ord(char) & 0x3F for char in "PT-100  "]
    packed = sum(code << 42 - 6 * index for index, code in enumerate(codes)).to_bytes(6, "big")
    found = _seen(tmp_path, _ask(13), _answer(13, packed + bytes(15)))
    assert [row.detail for row in found.artifacts] == ["PT-100: ID 0000d2"]


def test_answers_from_the_handover_port_belong_to_the_request(tmp_path) -> None:
    path = save(tmp_path, udp(5094, [("c", _message(b"\x01" + bytes(4), what=0)), ("d", _message(b"\x01" + bytes(4), kind=1, what=0))], answers_from=5095))
    found = analyze_hart(path, show_status=False)
    assert asked(found) == {"Session Initiate": ("setup", 1, 0, 0)}
    assert (found.requests, found.responses) == (1, 1)


def test_probing_for_commands(tmp_path) -> None:
    said = []
    for command in range(100, 110):
        said += [_ask(command, number=command), _answer(command, number=command, code=64)]
    found = _seen(tmp_path, *said)
    assert told(found) == [("MEDIUM", "HART-IP commands tried in vain", CLIENT, DEVICE)]
    assert found.anomalies[0].attack == "T0888"


def test_other_traffic_on_the_port(tmp_path) -> None:
    broken = _seen(tmp_path, ("c", b"\x01\x00\x03\x00\x00\x01\x00\x02"), ("c", b"\x07" * 20))
    assert told(broken) == [("LOW", "Malformed HART-IP messages", CLIENT, DEVICE)]
    hello = bytes.fromhex("160301003a010000360303") + bytes(51)
    secured = analyze_hart(save(tmp_path, tcp(5094, [("c", hello), ("d", hello)]), name="tls.pcap"), show_status=False)
    assert secured.anomalies == []  # version 2 runs over TLS on the same port
