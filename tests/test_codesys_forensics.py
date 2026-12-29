"""--codesys: what was done to the programs and files of a CODESYS runtime,
who logged on, and what a device says of itself."""

from __future__ import annotations

import struct

import pytest
from ot_talk import (
    CLIENT,
    DEVICE,
    OTHER,
    T0,
    asked,
    cds,
    cds_ask,
    cds_blocks,
    cds_logon,
    cds_name,
    cds_say,
    cds_service,
    cds_tag,
    done,
    save,
    tcp,
    told,
    udp,
)

from pcapper.codesys import analyze_codesys
from pcapper.codesys_wire import size, tags
from pcapper.port_heuristics import detect_nonstandard_ports
from pcapper.reporting import render_codesys_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.threats import analyze_threats

PORT, APP, FILES = 11740, 2, 8
PROGRAM = cds_tag(1, b"Application\0")
ASK_NAME = struct.pack("<HHI", 0xC202, 0x400, 5)


def _read(folder, *conversations: list, name: str = "talk.pcap"):
    return analyze_codesys(save(folder, *conversations, name=name), show_status=False)


def _both(group: int, command: int, *content: bytes) -> list[tuple[str, bytes]]:
    return [cds_ask(group, command, *content), cds_say(group, command)]


def test_who_a_device_is(tmp_path) -> None:
    answer = cds_name("LINE-4", "CODESYS Control Win V3", "3S - Smart Software Solutions GmbH", serial="made-up", number=5)
    ask, say = cds(3, ASK_NAME, framed=False), cds(4, answer, framed=False)
    analysis = _read(tmp_path, udp(1740, [("c", ask), ("d", say)], sport=1740))
    assert [item.detail
            for item in analysis.artifacts] == ["LINE-4, CODESYS Control Win V3, 3S - Smart Software Solutions GmbH, 3.5.14.20, serial made-up"]
    assert told(analysis) == [("MEDIUM", "CODESYS devices identified", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0888"
    assert asked(analysis) == {"Resolve name": ("read", 1, 0, 0)}
    everybody = udp(1740, [("c", ask)], sport=1740, device="10.0.0.255") + udp(1740, [("c", say)], client=DEVICE, device=CLIENT, sport=1740, at=T0
        + 0.5)
    around = _read(tmp_path, everybody, name="around.pcap")
    assert asked(around) == {"Resolve name": ("read", 1, 0, 0)} and [item.src for item in around.artifacts] == [DEVICE]


def test_a_program_that_is_loaded_and_started(tmp_path) -> None:
    code = cds_tag(2, bytes(1_500))
    said = cds_logon("engineer") + _both(APP, 1, PROGRAM) + _both(APP, 17, PROGRAM) + _both(APP, 5, PROGRAM, code) + _both(APP, 5, PROGRAM,
        code) + _both(
        APP, 35, PROGRAM) + _both(APP, 16, PROGRAM)
    analysis = _read(tmp_path, tcp(PORT, said))
    assert done(analysis) == [("Controller stopped", "Application", "answered"), ("Program downloaded", "Application, 3,000 bytes", "2 answered"),
                              ("Boot project created", "Application", "answered"), ("Controller started", "Application", "answered")]
    assert told(analysis) == [("HIGH", "Program downloaded over CODESYS", CLIENT, DEVICE),
                              ("HIGH", "Controller stopped and started over CODESYS", CLIENT, DEVICE)]
    assert [finding.attack for finding in analysis.anomalies] == ["T0843", "T0858"] and "accepted" not in analysis.anomalies[0].description
    (row,) = [row for row in analysis.logons if row.at == "device"]
    assert (row.client, row.device, row.user, row.attempt_count, row.refused_count, row.unanswered_count) == (CLIENT, DEVICE, "engineer", 1, 0, 0)
    assert asked(analysis)["CmpApp: Download"] == ("control", 2, 0, 0)
    text = render_codesys_summary(analysis)
    assert "engineer" in text and "Program downloaded over CODESYS" in text


@pytest.mark.parametrize("group, command, content, action, detail, finding", [
    (APP, 6, PROGRAM, "Program changed online", "Application", ("HIGH", "Program changed online over CODESYS")),
    (APP, 18, PROGRAM, "Program reset", "Application", ("HIGH", "Program reset over CODESYS")),
    (APP, 4, PROGRAM, "Program deleted", "Application", ("HIGH", "Program deleted over CODESYS")),
    (1, 4, b"", "Device erased", "", ("HIGH", "Device erased over CODESYS")),
    (1, 6, cds_tag(1, b"\2\0"), "Mode changed", "", ("HIGH", "Operating mode set over CODESYS")),
    (FILES, 3, cds_tag(0x81, cds_tag(1, b"PlcLogic/Application.app\0")), "File written", "PlcLogic/Application.app",
     ("HIGH", "File written over CODESYS")),
    (FILES, 14, cds_tag(1, b"cert.pem"), "File deleted", "cert.pem", ("HIGH", "File deleted over CODESYS")),
    (FILES, 15, cds_tag(1, b"a.app") + cds_tag(2, b"b.app"), "File renamed", "a.app -> b.app", ("MEDIUM", "File renamed over CODESYS")),
    (0x11, 1, cds_tag(1, b"x" * 90), "Shell command run", "x" * 60 + "…", ("HIGH", "Shell command run over CODESYS")),
    (0x1B, 2, cds_tag(1, b"\1\2\3\4"), "Values written", "", ("MEDIUM", "Values written over CODESYS")),
    (0x22, 3, b"", "Certificates changed", "", ("HIGH", "Certificates changed over CODESYS")),
])
def test_what_is_done_to_a_controller(tmp_path, group, command, content, action, detail, finding) -> None:
    analysis = _read(tmp_path, tcp(PORT, _both(group, command, content)))
    assert done(analysis) == [(action, detail, "answered")] and told(analysis) == [(*finding, CLIENT, DEVICE)] and analysis.anomalies[0].attack


def test_what_only_reads_and_what_nobody_explained(tmp_path) -> None:
    said = _both(APP, 53, PROGRAM) + _both(FILES, 5, cds_tag(1, b"log.csv")) + _both(1, 1) + _both(0x0C, 3, cds_tag(1, b"made-up")) + _both(0x30, 9)
    analysis = _read(tmp_path, tcp(PORT, said))
    assert not analysis.actions and sorted(told(analysis)) == [("MEDIUM", "File read over CODESYS", CLIENT, DEVICE),
        ("MEDIUM", "Program uploaded over CODESYS", CLIENT, DEVICE)]
    kinds = {name: row[0] for name, row in asked(analysis).items()}
    assert kinds == {"CmpApp: Read application content": "read", "CmpFileTransfer: Open to read": "read", "CmpDevice: Info": "read",
                     "CmpUserMgr: command 3": "other", "Component 0x30: command 9": "other"}
    assert "made-up" not in render_codesys_summary(analysis)  # what is said about users is not shown


def test_logons_that_are_refused(tmp_path) -> None:
    once = _read(tmp_path, tcp(PORT, cds_logon("admin", refused=b"\0\x19")))
    assert told(once) == [("LOW", "CODESYS password refused", CLIENT, DEVICE)] and once.logons[0].refused_count == 1
    assert "status 0x0019" in once.anomalies[0].description
    often = _read(tmp_path, tcp(PORT, [part for _ in range(12) for part in cds_logon("admin", refused=b"\0\x19")]), name="often.pcap")
    assert told(often) == [("MEDIUM", "CODESYS password refused many times", CLIENT, DEVICE)] and often.anomalies[0].attack == "T1110"


def test_encrypted_requests(tmp_path) -> None:
    said = [cds_ask(APP, 17, PROGRAM, sealed=True), cds_say(APP, 17, sealed=True), cds_ask(1, 2, PROGRAM, sealed=True), cds_say(1, 2, sealed=True)]
    analysis = _read(tmp_path, tcp(PORT, said))
    assert done(analysis) == [("Controller stopped", "", "answered")]  # what it is stands in the clear
    assert analysis.errors == [f"2 requests between {CLIENT} and {DEVICE} not read: encrypted."] and [row.user
        for row in analysis.logons] == ["not visible"]


def test_a_channel_that_is_refused_and_one_that_breaks(tmp_path) -> None:
    opened = ("c", cds(0x40, struct.pack("<BBHIII", 0xC3, 0, 0x101, 0, 77, 1_000)))
    refused = ("d", cds(0x40, struct.pack("<BBHIIHHI", 0x83, 0, 0x101, 0, 77, 5, 0, 0)))
    broken = ("d", cds(0x40, struct.pack("<BBHIHH", 0x84, 0, 0x101, 0, 1, 0x182)))
    analysis = _read(tmp_path, tcp(PORT, [opened, refused, cds_ask(APP, 16, PROGRAM), broken]))
    assert asked(analysis) == {"Open channel": ("setup", 1, 1, 0), "CmpApp: Start": ("control", 1, 1, 0)}
    assert done(analysis) == [("Controller started", "Application", "refused (timeout)")]


def test_blocks_in_any_order_and_a_request_without_its_beginning(tmp_path) -> None:
    blocks = cds_blocks(cds_service(APP, 5, PROGRAM, cds_tag(2, bytes(2_000))), asks=True)
    said = [("c", blocks[0]), ("c", blocks[2]), ("c", blocks[1]), ("c", blocks[1]), *(("c", block) for block in blocks[3:])]
    whole = _read(tmp_path, tcp(PORT, said))
    assert done(whole) == [("Program downloaded", "Application, 2,000 bytes", "no answer captured")]
    late = _read(tmp_path, tcp(PORT, said[1:]), name="late.pcap")
    assert not late.actions and late.commands["Block without its beginning"] == len(said) - 1


def test_a_frame_over_several_segments(tmp_path) -> None:
    _side, data = cds_ask(APP, 17, PROGRAM)
    analysis = _read(tmp_path, tcp(PORT, [("c", data[:3]), ("c", data[3:30]), ("c", data[30:]), cds_say(APP, 17)]))
    assert done(analysis) == [("Controller stopped", "Application", "answered")]


def test_version_2(tmp_path) -> None:
    reply = bytearray(b"\xbb\xbb" + bytes(158))
    for place, word in ((64, b"Windows"), (96, b"CE"), (128, b"CoDeSys SP RTE")):
        reply[place : place + len(word)] = word
    who = [("c", bytes.fromhex("bbbb0100000001")), ("d", bytes(reply))]
    analysis = _read(tmp_path, tcp(1200, who))
    assert told(analysis) == [("MEDIUM", "CODESYS devices identified", CLIENT, DEVICE)]
    assert [item.detail for item in analysis.artifacts] == ["CoDeSys SP RTE, Windows CE"] and asked(analysis) == {"Identify (version 2)": ("read", 1,
        0, 0)}
    more = _read(tmp_path, tcp(2455, [("c", b"\xbb\xbb\1\2\3"), ("d", b"\xbb\xbb\4\5\6")]), name="more.pcap")
    assert more.errors == [f"2 messages between {CLIENT} and {DEVICE} not read: of CODESYS version 2 only the identification is public."] and not more.anomalies


def test_ports_prove_nothing(tmp_path) -> None:
    other = [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\nplease stop the download")]
    shared = _read(tmp_path, tcp(2455, other))
    assert not shared.protocol_packets and not shared.anomalies and not shared.commands
    home = _read(tmp_path, tcp(PORT, other), name="home.pcap")
    assert told(home) == [("MEDIUM", "Something other than CODESYS on port 11740", CLIENT, DEVICE)] and not home.protocol_packets


def test_another_port(tmp_path) -> None:
    path = save(tmp_path, tcp(9_999, _both(APP, 17) * 3))
    assert not analyze_codesys(path, show_status=False).protocol_packets
    assert [(found.step, found.port) for found in detect_nonstandard_ports(path)] == [("codesys", 9_999)]


def test_the_framing() -> None:
    assert size(b"\0\1") is None and size(b"\x00\x01\x17\xe8\x03\0\0\0") == 0 and size(b"GET") == 0
    assert tags(cds_tag(0x81, cds_tag(1, b"a"), cds_tag(0x85, cds_tag(2, b"b"))) + b"\x05\x09x") == [(1, b"a"), (2, b"b"), (5, b"x")]


def test_merged_and_among_the_threats(tmp_path) -> None:
    said = cds_logon("engineer") + _both(APP, 17, PROGRAM)
    path = save(tmp_path, tcp(PORT, said), name="first.pcap")
    rows = [row for row in analyze_threats(path, show_status=False).detections if row["source"] == "CODESYS"]
    assert [(row["severity"], row["summary"], row["src"], row["dst"]) for row in rows] == [("high", "Controller stopped over CODESYS", CLIENT,
        DEVICE)]
    merged = merge_generic_rollup_summaries([analyze_codesys(path, show_status=False), _read(tmp_path, tcp(PORT, said, client=OTHER),
        name="second.pcap")])
    assert [(row.client, row.attempt_count) for row in merged.logons] == [(CLIENT, 1), (OTHER, 1)]
