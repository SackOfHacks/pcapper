"""--cip: what was asked of which object of a controller, what came back, and
what of it changed the controller. The labelled Quickdraw captures (program
download, firmware, clock, network settings ...) read as their names say; the
cases here are made up after them."""

from __future__ import annotations

import struct

import pytest
from ot_talk import (
    CLIENT,
    DEVICE,
    asked,
    cip_answer,
    cip_ask,
    cip_bundle,
    cip_path,
    cip_request,
    cip_say,
    cip_tag,
    done,
    enip,
    enip_items,
    pccc_ask,
    pccc_say,
    save,
    tcp,
    told,
)

from pcapper import cip_names as names
from pcapper import pccc_wire
from pcapper.cip import analyze_cip
from pcapper.reporting import render_cip_summary
from pcapper.threats import analyze_threats

IDENTITY, CONNECTION_MANAGER, TCP_IP, MODE, LOCK, FIRMWARE, CLOCK = 0x01, 0x06, 0xF5, 0x8E, 0x74, 0xA1, 0x8B
WRITE_TAG, READ_TAG, SET, SET_LIST, RESET, CREATE = 0x4D, 0x4C, 0x10, 0x04, 0x05, 0x08
_72 = b"\xc4\0\1\0" + (72).to_bytes(4, "little")  # one DINT


def _read(folder, *said, name: str = "talk.pcap", port: int = 44818):
    return analyze_cip(save(folder, tcp(port, said), name=name), show_status=False)


def _do(service: int, path: bytes, data: bytes = b"", answer: bytes = b"", *, number: int = 1, slot: int = -1, status: int = 0):
    return cip_ask(service, path, data, number=number, slot=slot), cip_say(service, answer, status=status, number=number)


# ---- tags ----


def test_a_tag_is_written_with_its_value(tmp_path) -> None:
    analysis = _read(tmp_path, *_do(WRITE_TAG, cip_tag("Pump", "Speed"), _72))
    assert done(analysis) == [("Tags written", "Pump.Speed: 72", "accepted")]
    assert told(analysis) == [("MEDIUM", "Values written to controller tags", CLIENT, DEVICE)]
    assert [(row.place, row.new) for row in analysis.value_writes] == [("Pump.Speed", 72)]
    refused = _read(tmp_path, *_do(WRITE_TAG, cip_tag("Pump"), _72, status=5), name="refused.pcap")
    assert done(refused) == [("Tags written", "Pump: 72", "refused (Path destination unknown)")]
    assert told(refused) == [("LOW", "Values written to controller tags refused", CLIENT, DEVICE)]


def test_reading_says_nothing(tmp_path) -> None:
    analysis = _read(tmp_path, *[part for n in range(1, 30) for part in _do(READ_TAG, cip_tag("Pump"), b"\1\0", _72[:2] + _72[4:], number=n)])
    assert asked(analysis) == {"Read_Tag": ("read", 29, 0, 0)} and not analysis.actions and not analysis.anomalies


def test_the_parts_of_a_bundle_have_answers_of_their_own(tmp_path) -> None:
    parts = [cip_request(WRITE_TAG, cip_tag(tag), _72) for tag in ("A", "B")]
    answers = cip_bundle(cip_answer(WRITE_TAG), cip_answer(WRITE_TAG, status=5))
    analysis = _read(tmp_path, *_do(0x0A, cip_path(2), cip_bundle(*parts), answers, status=0x1E))
    assert asked(analysis) == {"Write_Tag": ("write", 2, 1, 0)}
    assert done(analysis) == [("Tags written", "A: 72, B: 72", "1 accepted, 1 refused (Path destination unknown)")]


# ---- messages in segments ----


def test_messages_joined_and_split(tmp_path) -> None:
    (_c, first), (_d, answer) = _do(WRITE_TAG, cip_tag("A"), _72)
    (_c, second), (_d, later) = _do(WRITE_TAG, cip_tag("B"), _72, number=2)
    whole = first + second
    analysis = _read(tmp_path, ("c", whole[:70]), ("c", whole[70:]), ("d", later), ("d", answer))  # answered the other way round
    assert asked(analysis) == {"Write_Tag": ("write", 2, 0, 0)}


def test_a_lost_segment_costs_only_its_own_messages(tmp_path) -> None:
    talk = tcp(44818, [*_do(WRITE_TAG, cip_tag("A"), _72), *_do(WRITE_TAG, cip_tag("B"), _72, number=2), *_do(WRITE_TAG, cip_tag("C"), _72, number=3)])
    del talk[5]  # the request about B
    analysis = analyze_cip(save(tmp_path, talk), show_status=False)
    assert asked(analysis) == {"Write_Tag": ("write", 2, 0, 0)} and analysis.lone_answers == 1


def test_an_answer_that_was_not_captured(tmp_path) -> None:
    analysis = _read(tmp_path, cip_ask(WRITE_TAG, cip_tag("Pump"), _72))
    assert (analysis.unanswered, done(analysis)) == (1, [("Tags written", "Pump: 72", "no answer captured")])
    lone = _read(tmp_path, cip_say(WRITE_TAG), name="lone.pcap")
    assert not lone.operations and lone.lone_answers == 1


def test_a_request_to_a_module_in_another_slot(tmp_path) -> None:
    analysis = _read(tmp_path, *_do(0x06, cip_path(MODE), slot=2))
    assert done(analysis) == [("Set to run mode", "slot 2", "accepted")]
    unreachable = _read(tmp_path, cip_ask(0x06, cip_path(MODE), slot=7), cip_say(0x52, status=1, extended=0x0312), name="none.pcap")
    ((_what, _detail, outcome),) = done(unreachable)
    assert outcome.startswith("refused (")  # by the module in between


# ---- what changes a controller ----


@pytest.mark.parametrize("service, path, data, finding, change", [
    (0x07, cip_path(MODE), b"", ("HIGH", "Controller switched to program mode"), ("Set to program mode", "")),
    (0x06, cip_path(MODE), b"", ("HIGH", "Controller switched to run mode"), ("Set to run mode", "")),
    (RESET, cip_path(IDENTITY), b"\0", ("HIGH", "Device restarted over CIP"), ("Device restarted", "")),
    (RESET, cip_path(IDENTITY), b"\1", ("CRITICAL", "Device reset to factory settings"),
     ("Reset to factory settings", "address and configuration are lost")),
    (RESET, cip_path(IDENTITY), b"\2", ("CRITICAL", "Device reset to factory settings"),
     ("Reset to factory settings", "configuration is lost, the address kept")),
    (SET_LIST, cip_path(CLOCK), b"\1\0\6\0" + (1_600_000_000_000_000).to_bytes(8, "little"), ("LOW", "Controller clock set over CIP"),
     ("Clock set", "clock set to 2020-09-13T12:26:40Z")),
    (SET, cip_path(TCP_IP, 1, 5), bytes((9, 1, 168, 192, 0, 255, 255, 255, 1, 1, 168, 192)) + bytes(10), ("HIGH", "Network settings changed over CIP"),
     ("Network settings changed", "address 192.168.1.9, mask 255.255.255.0, gateway 192.168.1.1")),
])
def test_what_a_request_does_to_the_device(tmp_path, service, path, data, finding, change) -> None:
    analysis = _read(tmp_path, *_do(service, path, data))
    assert told(analysis) == [(*finding, CLIENT, DEVICE)] and done(analysis) == [(*change, "accepted")]
    refused = _read(tmp_path, *_do(service, path, data, status=0x0F), name="refused.pcap")
    ((grade, title, _src, _dst),) = told(refused)
    assert grade == {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "LOW": "LOW"}[finding[0]] and title == f"{finding[1]} refused"
    assert not refused.anomalies[0].attack


def test_a_file_belongs_to_the_files_report(tmp_path) -> None:
    analysis = _read(tmp_path, *_do(0x50, cip_path(0x37, 200), b"\0data"))
    assert [(row.title, row.told_by) for row in analysis.anomalies] == [("File written to a device over CIP", "Files")]


def test_a_lock_that_the_user_asked_for(tmp_path) -> None:
    held = _read(tmp_path, *_do(0x4B, cip_path(LOCK), b"\1"), *_do(0x4C, cip_path(LOCK), number=2))
    assert done(held) == [("Controller locked", "", "accepted"), ("Controller unlocked", "", "accepted")]
    assert told(held) == [("LOW", "Controller locked for others", CLIENT, DEVICE)]
    # The software locks for a moment around each edit of its own.
    own = _read(tmp_path, *_do(0x4B, cip_path(LOCK), b"\0"), *_do(0x4C, cip_path(LOCK), number=2), name="own.pcap")
    assert not own.actions and not own.anomalies


def _download() -> list:
    """Program mode, a project with a program, a routine and a tag, run mode."""
    def named(name: str) -> bytes:
        return b"\1\0\1\0" + len(name).to_bytes(2, "little") + name.encode()

    steps = [(0x07, cip_path(MODE), b""), (CREATE, cip_path(names.PROGRAM), bytes(4)), (CREATE, cip_path(names.ROUTINE), bytes(4)),
             (SET_LIST, cip_path(names.SYMBOL, 5), named("Pump")), (0x06, cip_path(MODE), b"")]
    return [part for number, step in enumerate(steps, 1) for part in _do(*step, number=number)]


def test_a_program_download_is_one_act(tmp_path) -> None:
    analysis = _read(tmp_path, *_download())
    assert told(analysis) == [("HIGH", "Program downloaded to a controller", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0843"
    ((what, detail, outcome),) = done(analysis)
    assert (what, outcome) == ("Program downloaded", "accepted")
    for piece in ("1 program", "1 routine", "stopped for 8.0 s"):
        assert piece in detail


def test_a_firmware_update(tmp_path) -> None:
    blocks = [_do(0x4D, cip_path(FIRMWARE), bytes(100), number=n) for n in range(2, 5)]
    start, restart = _do(0x4B, cip_path(FIRMWARE), (300).to_bytes(4, "little")), _do(RESET, cip_path(IDENTITY), b"\0", number=9)
    whole = _read(tmp_path, *start, *[part for block in blocks for part in block], *restart)
    assert told(whole) == [("HIGH", "Firmware written to a device", CLIENT, DEVICE)]  # the restart belongs to it
    assert done(whole) == [("Firmware written", "300 B in 3 blocks, then restarted", "accepted")]
    broken = _read(tmp_path, *start, *blocks[0], name="broken.pcap")
    assert done(broken) == [("Firmware written", "300 B in 1 block, not complete", "accepted")]


def test_services_tried_in_vain(tmp_path) -> None:
    probing = _read(tmp_path, *[part for n in range(1, 14) for part in _do(0x0E, cip_path(0x99 + n), status=5, number=n)])
    assert told(probing) == [("MEDIUM", "CIP services tried in vain", CLIENT, DEVICE)] and probing.anomalies[0].attack == "T0888"
    # One that is refused again and again is a setting gone wrong.
    same = _read(tmp_path, *[part for n in range(1, 60) for part in _do(0x0E, cip_path(0x99), status=5, number=n)], name="same.pcap")
    assert not same.anomalies


# ---- PCCC, the commands of older controllers ----


def test_pccc_commands(tmp_path) -> None:
    mode = _read(tmp_path, pccc_ask(0x80, b"\6"), pccc_say())
    assert told(mode) == [("HIGH", "Controller switched to run mode", CLIENT, DEVICE)]
    refused = _read(tmp_path, pccc_ask(0x80, b"\6"), pccc_say(status=0x10), name="refused.pcap")  # CIP says yes, the command no
    assert done(refused) == [("Set to run mode", "", "refused (Illegal command or format)")]
    word = _read(tmp_path, pccc_ask(0xAA, bytes((2, 7, 0x89, 0, 0)) + b"\x2a\0"), pccc_say(), name="word.pcap")
    assert done(word) == [("Tags written", "N7:0: 42", "accepted")]
    number = _read(tmp_path, pccc_ask(0xAA, bytes((4, 8, 0x8A, 3, 0)) + struct.pack("<f", 12.5)), pccc_say(), name="number.pcap")
    assert done(number) == [("Tags written", "F8:3: 12.5", "accepted")]
    forced = _read(tmp_path, pccc_ask(0xAA, bytes((2, 1, 0xA2, 0, 0)) + b"\1\0"), pccc_say(), name="forced.pcap")
    assert told(forced) == [("HIGH", "Inputs or outputs forced over PCCC", CLIENT, DEVICE)] and "input I1:0" in done(forced)[0][1]


def test_pccc_names_and_kinds() -> None:
    assert pccc_wire.kind_of("Logical write, three address fields") == "write"
    assert pccc_wire.kind_of("Logical read, three address fields") == "read"
    assert pccc_wire.kind_of("Change CPU mode") == "control"
    unknown = pccc_wire.read(bytes((0x0F, 0, 1, 0, 0x99)))
    assert unknown is not None and unknown.name == "Function 0x0F/0x99"


# ---- names ----


def test_names_and_paths() -> None:
    # As in Wireshark's tables.
    assert names.CLASSES[0xF5] == "TCP/IP Interface" and names.CLASSES[0x01] == "Identity"
    assert names.service_name(0x0E, 0x01, True) == "Get_Attribute_Single" and names.service_name(0x10, 0x01, True) == "Set_Attribute_Single"
    assert names.service_kind(0x4F, 0x99, True) == "other" and names.service_kind(0x0E, 0x99, True) == "read"


# ---- the reports ----


def test_zeros_on_another_port_are_no_messages(tmp_path) -> None:
    assert not _read(tmp_path, ("c", bytes(200)), ("d", bytes(200)), port=5555).operations


def test_bare_acknowledgements_and_session_messages_ask_for_nothing(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", enip(0x65, b"\1\0\0\0", session=0)), ("d", enip(0x65, b"\1\0\0\0")), ("c", enip(0x66)))
    assert not analysis.requests and not analysis.operations


def test_io_data_is_no_request(tmp_path) -> None:
    from ot_talk import udp

    data = enip_items((0x8002, bytes(8)), (0xB1, b"\1\0" + bytes(10)))[6:]
    analysis = analyze_cip(save(tmp_path, udp(2222, [("c", data), ("d", data)] * 5, answers_from=2222, sport=2222)), show_status=False)
    assert not analysis.operations and sum(row.packets for row in analysis.io_flows) == 10


def test_the_report_and_the_threats(tmp_path) -> None:
    path = save(tmp_path, tcp(44818, [*_do(0x07, cip_path(MODE)), *_do(WRITE_TAG, cip_tag("Pump"), _72, number=2)]))
    text = render_cip_summary(analyze_cip(path, show_status=False))
    for piece in ("Controller switched to program mode", "Values written to controller tags", "Set to program mode", "Pump: 72"):
        assert piece in text
    rows = [row for row in analyze_threats(path, show_status=False).detections if row["source"] in ("CIP", "EtherNet/IP")]
    assert sorted(row["summary"] for row in rows) == ["Controller switched to program mode", "Values written to controller tags"]
