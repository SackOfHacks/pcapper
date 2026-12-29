"""--powerlink: the nodes of a machine and their state, what is ordered and
written there, and a second managing node."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, CLIENT_MAC, DEVICE, DEVICE_MAC, OTHER_MAC, T0, asked, done, epl, epl_object, ether, save, told, udp

from pcapper.ot_extra import BY_STEP
from pcapper.powerlink import analyze_powerlink
from pcapper.reporting._ot import render_ot_extra_summary

KIND, EVERYBODY = 0x88AB, 255
CYCLE = [("*", epl(1, EVERYBODY, 240)), ("c", epl(3, 17, 240, bytes(8))), ("d", epl(4, EVERYBODY, 17, b"\xfd" + bytes(8))),
         ("*", epl(5, EVERYBODY, 240, b"\xfd\0\0\1\x11"))]


def _read(folder, *conversations: list, name: str = "talk.pcap"):
    return analyze_powerlink(save(folder, *conversations, name=name), show_status=False)


def _command(number: int, to: int = 17) -> tuple[str, bytes]:
    return "c", epl(6, to, 240, bytes((4, number)))


def test_the_nodes_of_a_machine(tmp_path) -> None:
    identity = bytearray(b"\1\0\0\x1d" + bytes(107))
    identity[27:35], identity[79:84] = b"\x6c\0\0\1\x37\x1e\0\0", b"AXIS1"
    analysis = _read(tmp_path, ether(KIND, CYCLE * 3 + [("d", epl(6, EVERYBODY, 17, bytes(identity)))]))
    assert [(row.node, row.address, row.role, row.identity, dict(row.states)) for row in analysis.nodes] == [
        ("17", DEVICE_MAC, "controlled node", "AXIS1, vendor 0x0100006C product 0x1E37", {"operational": 3, "pre-operational 1": 1}),
        ("240", CLIENT_MAC, "managing node", "", {"operational": 3})]
    assert not analysis.anomalies and analysis.protocol_packets == 13
    assert "AXIS1" in render_ot_extra_summary(BY_STEP["powerlink"], analysis)


@pytest.mark.parametrize("number, action, detail, finding", [
    (0x22, "Node stopped", "node 17", "Node stopped over POWERLINK"), (0x28, "Node restarted", "node 17", "Node restarted over POWERLINK"),
    (0x2B, "Node restarted", "node 17: software reset", "Node restarted over POWERLINK"),
])
def test_what_is_ordered(tmp_path, number, action, detail, finding) -> None:
    analysis = _read(tmp_path, ether(KIND, [_command(number)]))
    assert done(analysis) == [(action, detail, "sent (no answer asked for)")] and told(analysis) == [("HIGH", finding, CLIENT_MAC, DEVICE_MAC)]
    started = _read(tmp_path, ether(KIND, [_command(0x21), _command(0x41, EVERYBODY)]), name="started.pcap")
    assert done(started) == [("Node started", "node 17, several nodes", "2 sent (no answer asked for)")] and not started.anomalies


def test_objects_over_ip(tmp_path) -> None:
    said = [("c", epl(6, 17, 240, b"\5" + bytes(12))), ("c", epl_object(1, b"\x06\x10\0\0\xe8\3\0\0")),
            ("d", epl_object(1, to=240, by=17, answer=True)),
            ("c", epl_object(1, b"\0\x10\0\0\1", number=2)), ("d", epl_object(0, b"\2\0\1\6", number=2, to=240, by=17, answer=True, refused=True)),
            ("c", epl_object(2, b"\0\x10\0\0", number=3)), ("d", epl_object(2, b"\x91\1\0\0", number=3, to=240, by=17, answer=True))]
    analysis = _read(tmp_path, udp(3819, said, sport=3819))
    assert done(analysis)[0][:2] == ("Object written",
                                     "node 17 object 0x1006/0: e8 03 00 00, node 17 object 0x1000/0: 01") and "1 accepted, 1 refused" in done(analysis)[0][2]
    assert told(analysis) == [("MEDIUM", "Objects written over POWERLINK", CLIENT, DEVICE)] and asked(analysis)["Read object"] == ("read", 1, 0, 0)


def test_nodes_that_only_the_addresses_name(tmp_path) -> None:
    said = [("c", epl_object(2, b"\0\x10\0\0", to=0, by=0)), ("d", epl_object(2, b"\x91\1\0\0", to=0, by=0, answer=True))]
    analysis = _read(tmp_path, udp(3819, said, sport=2000))
    assert asked(analysis) == {"Read object": ("read", 1, 0, 0)} and [(row.node, row.address) for row in analysis.nodes] == [("5", CLIENT),
        ("9", DEVICE)]
    opened = _read(tmp_path, udp(3819, [("c", epl(6, 0, 0, b"\5\0\1\0\0")), ("d", epl(6, 0, 0, b"\5\1\1\0\0")), *said], sport=2000),
                   name="opened.pcap")
    assert [(row.client, row.packets) for row in opened.flows] == [(CLIENT, 4)]


def test_a_second_managing_node(tmp_path) -> None:
    analysis = _read(tmp_path, ether(KIND, CYCLE * 3), ether(KIND, CYCLE[:1] * 2, client=OTHER_MAC, at=T0 + 5.5))
    assert told(analysis) == [("HIGH", "Second managing node over POWERLINK", OTHER_MAC, CLIENT_MAC)] and analysis.anomalies[0].attack == "T0848"


def test_version_1(tmp_path) -> None:
    analysis = _read(tmp_path, ether(0x3E3F, [("*", b"\1\xff\xf0")] * 3))
    assert analysis.errors == ["3 frames of POWERLINK version 1 not read."] and analysis.protocol_packets == 3 and not analysis.anomalies
