"""--goose: who publishes what, how the states change, and messages that the
publisher didn't send."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, CLIENT_MAC, GOOSE_GROUP, OTHER_MAC, T0, ber, ether, goose, rgoose, save, told, udp

from pcapper import goose as module
from pcapper.goose import analyze_goose, parse_rgoose
from pcapper.reporting.goose import render_goose_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.threats import analyze_threats

ON, OFF = ber(0x83, b"\1"), ber(0x83, b"\0")
FORGED = ("HIGH", "GOOSE messages forged", CLIENT_MAC, GOOSE_GROUP)


def _said(*messages: bytes, **how) -> list:
    return ether(0x88B8, [("*", message) for message in messages], **{"group": GOOSE_GROUP, **how})


def _read(folder, *conversations: list, name: str = "talk.pcap"):
    return analyze_goose(save(folder, *conversations, name=name), show_status=False)


def test_states_and_what_changed(tmp_path) -> None:
    analysis = _read(tmp_path, _said(goose(1, 7, OFF, ber(0x85, b"\5")), goose(1, 8, OFF, ber(0x85, b"\5")), goose(2, 0, ON, ber(0x85, b"\7")),
                                     goose(2, 1, ON, ber(0x85, b"\7")), goose(2, 4, ON, ber(0x85, b"\7")), vlan=True))
    (row,) = analysis.publishers
    assert (row.control_block, row.publisher, row.group, row.app_id, row.frames, row.missing_count) == ("IED1/LLN0$GO$gcb1", CLIENT_MAC, GOOSE_GROUP,
        "0x0001", 5, 2)
    assert (row.min_state, row.max_state, row.change_count, row.values) == (1, 2, 1, ["on", "7"])
    assert [(change.state, change.what, change.packet) for change in analysis.changes] == [("2", "entry 1: off -> on, entry 2: 5 -> 7", 3)]
    assert not analysis.anomalies and not analysis.errors


@pytest.mark.parametrize("strange, title, text", [
    ([goose(2, 0, ON)], "forged", "1 message in state 2 (entry 1: off -> on), while the publisher went on with state 1"),
    ([goose(2, 0, ON), goose(2, 1, ON)], "forged", "2 messages in state 2"),
    ([goose(9_999, 6, OFF)], "forged", "1 message in state 9,999 (the same values)"),
    ([goose(1, 0)], "replayed", "1 message in state 1"),
])
def test_messages_that_the_publisher_did_not_send(tmp_path, strange, title, text) -> None:
    """The publisher goes on with its own numbers, so the others aren't its."""
    analysis = _read(tmp_path, _said(goose(1, 0), goose(1, 1), goose(1, 2), *strange, goose(1, 3), goose(1, 4)))
    (finding,) = analysis.anomalies
    assert (finding.severity, finding.title, finding.src, finding.dst, finding.attack) == ("HIGH", f"GOOSE messages {title}", CLIENT_MAC, GOOSE_GROUP,
        "T1692.002")
    assert text in finding.description and finding.ts == T0 + 3 and finding.evidence[0].startswith("packet 4: state ")
    assert not analysis.changes and analysis.publishers[0].max_state == 1


def test_forged_messages_in_between_all_the_time(tmp_path) -> None:
    said = [message for number in range(5) for message in (goose(1, number), goose(5, number, ON))]
    (finding,) = _read(tmp_path, _said(*said, goose(1, 5))).anomalies
    assert finding.description.startswith("IED1/LLN0$GO$gcb1: 5 messages in state 5 (entry 1: off -> on)")


def test_a_number_used_twice_and_a_value_taken_back(tmp_path) -> None:
    twice = _read(tmp_path, _said(goose(1, 0), goose(1, 1), goose(1, 1, ON), goose(1, 2), goose(1, 3)))
    assert told(twice) == [FORGED] and "used twice" in twice.anomalies[0].description
    back = _read(tmp_path, _said(goose(1, 0), goose(1, 1), goose(1, 2, ON), goose(1, 3), goose(1, 4)), name="back.pcap")
    assert told(back) == [FORGED] and "taken back" in back.anomalies[0].description


def test_values_without_a_new_state(tmp_path) -> None:
    stays = _read(tmp_path, _said(goose(1, 0), goose(1, 1), goose(1, 2, ON), goose(1, 3, ON), goose(1, 4, ON)))
    assert told(stays) == [("MEDIUM", "GOOSE values changed without a new state", CLIENT_MAC, GOOSE_GROUP)]
    early = _read(tmp_path, _said(goose(1, 0), goose(1, 1, ON), goose(2, 0, ON), goose(2, 1, ON)), name="early.pcap")
    assert not early.anomalies  # one message before its state: untidy, no more
    measured = _read(tmp_path, _said(*[goose(1, number, ber(0x85, bytes((number,)))) for number in range(9)]), name="measured.pcap")
    assert not measured.anomalies


def test_a_second_sender_and_a_flood(tmp_path) -> None:
    analysis = _read(tmp_path, _said(*[goose(1, number) for number in range(6)]), _said(goose(3, 0, ON), client=OTHER_MAC, at=T0 + 2.5))
    assert told(analysis) == [("HIGH", "Second sender of a GOOSE control block", OTHER_MAC, GOOSE_GROUP)]
    assert "the publisher" not in analysis.anomalies[0].description and CLIENT_MAC in analysis.anomalies[0].description
    flood = _read(tmp_path, _said(goose(1, 0), goose(1, 1), at=T0), _said(*[goose(0, number) for number in range(1_200)], at=T0 + 0.5, every=0.001),
                  _said(goose(1, 2), at=T0 + 1.1), name="flood.pcap")
    (finding,) = flood.anomalies
    assert (finding.title, finding.attack) == ("GOOSE flood",
                                               "T0814") and "1,200 messages within 1.2 s, while the publisher went on with state 1" in finding.description


def test_other_blocks_are_other_publishers_business(tmp_path) -> None:
    """Another APPID or control block has numbers of its own."""
    analysis = _read(tmp_path, _said(goose(5, 0), goose(5, 1)), _said(goose(1, 0, app_id=2), goose(1, 0, block="IED1/LLN0$GO$gcb2"), client=OTHER_MAC,
        at=T0 + 0.5))
    assert len(analysis.publishers) == 3 and not analysis.anomalies


def test_a_restart_a_new_configuration_and_a_test(tmp_path) -> None:
    restart = _read(tmp_path, _said(goose(7, 41), goose(7, 42), goose(1, 0), goose(1, 1), goose(1, 2)))
    (finding,) = restart.anomalies
    assert (finding.severity, finding.title, finding.src, finding.dst, finding.attack) == ("MEDIUM", "GOOSE publisher restarted", "", CLIENT_MAC, "")
    assert finding.description == "IED1/LLN0$GO$gcb1: state 1, number 0 after state 7, number 42"
    changed = _read(tmp_path, _said(goose(1, 0), goose(1, 1), goose(2, 0, revision=2), goose(2, 1, revision=2)), name="changed.pcap")
    assert told(changed) == [("MEDIUM", "GOOSE configuration changed", "", CLIENT_MAC)]
    tested = _read(tmp_path, _said(goose(1, 0), goose(1, 1)), _said(goose(1, 0, ON, simulated=True), client=OTHER_MAC, at=T0 + 0.5),
                   name="tested.pcap")
    assert told(tested) == [("MEDIUM", "Simulated GOOSE messages", OTHER_MAC, GOOSE_GROUP)]
    unready = _read(tmp_path, _said(goose(1, 0, uncommissioned=True)), name="unready.pcap")
    assert told(unready) == [("LOW", "GOOSE control block not commissioned", "", CLIENT_MAC)]


def test_what_is_no_attack(tmp_path) -> None:
    messages = [goose(1, number) for number in range(4)]
    copies = _said(*[message for message in messages for _ in range(2)], every=0.01)  # captured on two ports
    assert not _read(tmp_path, copies).anomalies
    silent = _read(tmp_path, _said(goose(1, 0), goose(1, 1)), _said(goose(700, 12), goose(700, 13), at=T0 + 3_600), name="silent.pcap")
    assert not silent.anomalies and silent.changes[0].state == "700"  # nobody looked for an hour


def test_messages_cut_short_or_damaged(tmp_path) -> None:
    whole = goose(1, 0)
    huge = goose(1, 0).replace(b"\x85\x04" + bytes(3) + b"\1", b"\x85\x04\xff\xff\xff\xff")
    analysis = _read(tmp_path, _said(whole[:40], b"\0\1\0\x04", bytes(46), huge))
    assert analysis.goose_packets == 4 and "3 GOOSE messages not read" in analysis.errors[0]
    assert analysis.publishers[0].max_state == 0xFFFFFFFF


def _routed(*datagrams: bytes, port: int = 102, **how) -> list:
    return udp(port, [("c", datagram) for datagram in datagrams], device="232.0.2.3", **how)


def _pdu(*args, **how) -> bytes:
    return goose(*args, **how)[8:]


def test_the_routed_form(tmp_path) -> None:
    session = parse_rgoose(rgoose(98, _pdu(11, 98)))
    assert session is not None and (session.session_id, session.spdu_number, session.key_id, len(session.signature)) == (0xA1, 98, 7, 16)
    assert parse_rgoose(b"\x01\x40\xa1" + bytes(40)) is None
    analysis = _read(tmp_path, _routed(*[rgoose(number, _pdu(11, number), own_length=number % 2 == 0) for number in range(5)]))
    assert (analysis.goose_packets, analysis.publishers[0].marks, analysis.publishers[0].publisher) == (5, "routed", CLIENT)
    (row,) = analysis.routed
    assert (row.group, row.port, row.messages, row.signed_count, row.key_ids) == ("232.0.2.3", "UDP 102", 5, 5, ["7"]) and not analysis.anomalies


def test_a_frame_inside_and_encrypted_ones(tmp_path) -> None:
    frame = bytes(6) + bytes.fromhex(OTHER_MAC.replace(":", "")) + b"\x81\0\0\1\x88\xb8" + goose(1, 0)
    analysis = _read(tmp_path, _routed(rgoose(1, frame, kind=0x83), rgoose(2, b"\x60\0", kind=0x82)), name="tunnel.pcap")
    assert [row.publisher for row in analysis.publishers] == [f"{CLIENT} ({OTHER_MAC})"] and analysis.routed[0].sv_count == 1
    sealed = bytearray(rgoose(3, _pdu(1, 0), vector=b"\1" * 12))
    sealed[43] ^= 0x55  # the first tag: encrypted, it is none
    assert _read(tmp_path, _routed(bytes(sealed)), name="sealed.pcap").routed[0].encrypted_count == 1


def test_routed_messages_again_out_of_order_and_unsigned(tmp_path) -> None:
    order = _read(tmp_path, _routed(*[rgoose(number, _pdu(16, number)) for number in (150, 152, 151, 153)]))
    assert not order.anomalies
    again = _read(tmp_path, _routed(rgoose(150, _pdu(16, 150)), rgoose(151, _pdu(17, 0, ON)), rgoose(150, _pdu(16, 150))), name="again.pcap")
    assert told(again) == [("HIGH", "R-GOOSE messages replayed", CLIENT, "232.0.2.3")]
    unsigned = _read(tmp_path, _routed(rgoose(1, _pdu(1, 0), signed=False), rgoose(2, _pdu(1, 1))), name="unsigned.pcap")
    assert told(unsigned) == [("LOW", "R-GOOSE without a signature", CLIENT, "232.0.2.3")] and "1 of 2 messages" in unsigned.anomalies[0].description


def test_routed_to_a_public_address_and_another_port(tmp_path) -> None:
    analysis = _read(tmp_path, udp(8694, [("c", rgoose(1, _pdu(1, 0)))], device="93.184.216.34"))
    assert [row[:2] for row in told(analysis)] == [("HIGH", "R-GOOSE exposure to a public IP"), ("MEDIUM", "R-GOOSE on an unusual port")]


def test_more_changes_than_are_kept(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(module, "_MOST_CHANGES", 2)
    analysis = _read(tmp_path, _said(*[goose(state, 0, (OFF, ON)[state % 2]) for state in range(1, 6)]))
    assert len(analysis.changes) == 2 and "PCAPPER_MAX_GOOSE_CHANGES" in analysis.errors[0]


def test_the_report_alone_and_merged(tmp_path) -> None:
    said = [goose(1, 0), goose(1, 1), goose(9_999, 0, ON), goose(1, 2)]
    path = save(tmp_path, _said(*said), name="first.pcap")
    first, second = analyze_goose(path, show_status=False), _read(tmp_path, _said(goose(1, 3), goose(2, 0, ON), at=T0 + 10), name="second.pcap")
    text = render_goose_summary(first)
    for piece in ("GOOSE messages forged", "T1692.002", "1 publisher -> 1 group", "IED1/LLN0$GO$gcb1"):
        assert piece in text
    merged = merge_generic_rollup_summaries([first, second])
    assert [(row.frames, row.min_state, row.max_state) for row in merged.publishers] == [(6, 1, 2)] and len(merged.changes) == 1
    assert "6 GOOSE messages" in render_goose_summary(merged)
    rows = [row for row in analyze_threats(path, show_status=False).detections if row["source"] == "GOOSE"]
    assert [(row["severity"], row["src"]) for row in rows] == [("high", CLIENT_MAC)]


# ---- floods and numbers that are too high ---------------------------------------


def test_one_message_sent_over_and_over(tmp_path) -> None:
    """A switch may copy each message, and a second network; a flood is another matter."""
    many = _read(tmp_path, _said(goose(1, 0), *[goose(1, 1)] * 5_000, every=0.0002))
    (finding,) = many.anomalies
    assert (finding.severity, finding.title, finding.attack) == ("HIGH", "GOOSE flood", "T0814") and "5,001 times the same 2 messages within" in finding.description
    (row,) = many.publishers
    assert (row.frames, row.copy_count) == (2, 4_999)
    twice = [message for number in range(600) for message in (goose(1, number),) * 2]
    assert not _read(tmp_path, _said(*twice, every=0.0005), name="twice.pcap").anomalies


def test_a_number_far_ahead_that_nobody_goes_on_from(tmp_path) -> None:
    """The devices then ignore the publisher's own messages: theirs are older."""
    analysis = _read(tmp_path, _said(goose(1, 7), goose(1, 8), goose(1, 9_999), goose(1, 9), goose(1, 10), goose(1, 11)))
    (finding,) = analysis.anomalies
    assert (finding.severity, finding.title, finding.src, finding.dst, finding.attack) == ("HIGH", "GOOSE messages forged", CLIENT_MAC, GOOSE_GROUP, "T1692.002")
    assert "1 message with number 9,999 in state 1, while the publisher went on with its own" in finding.description
    # Without the publisher's own messages behind it it's a gap in the capture.
    gap = _read(tmp_path, _said(goose(1, 7), goose(1, 8), goose(1, 9_999), goose(1, 10_000)), name="gap.pcap")
    assert not gap.anomalies and gap.publishers[0].missing_count == 9_990


def test_a_publisher_that_does_not_number_its_messages(tmp_path) -> None:
    analysis = _read(tmp_path, _said(*[goose(1, 5, ON if number % 2 else OFF) for number in range(60)]))
    assert [(row.severity, row.title) for row in analysis.anomalies] == [("LOW", "GOOSE messages not numbered")]
