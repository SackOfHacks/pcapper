"""--ethercat: the slaves of a network, what their master had them do, and what
came of it. The one real capture holds two networks; every datagram in it reads
as in Wireshark. The rest is made up, frame by frame as at a master's port."""

from __future__ import annotations

import struct

import pytest
from ot_talk import (
    CLIENT,
    DEVICE,
    EC_MASTER,
    T0,
    Ring,
    asked,
    done,
    ec_foe,
    ec_mail,
    ec_part,
    ec_sdo,
    ecat,
    ether,
    save,
    tcp,
    told,
    udp,
)

from pcapper import ethercat_wire as wire
from pcapper import rollup
from pcapper.ethercat import analyze_ethercat
from pcapper.ot_acts import OtOperation, Tally
from pcapper.ot_commands import analyze_ot_commands
from pcapper.pcap_cache import iter_packets
from pcapper.reporting import render_ethercat_summary
from pcapper.threats import analyze_threats

INIT, PREOP, BOOT, SAFEOP, OP = 1, 2, 3, 4, 8
S1, S2 = 0x1001, 0x1002
ONE, BOTH = "slave 0x1001", "all 2 slaves"


def _read(folder, *rings, name="talk.pcap"):
    return analyze_ethercat(save(folder, *[ring.packets if isinstance(ring, Ring) else ring for ring in rings], name=name), show_status=False)


def _running(slaves: int = 2, **ring) -> Ring:
    """A network in operation: addresses given, mailboxes set up, all in OP."""
    ring = Ring(slaves, **ring).status(0, INIT).address(*(S1 + place for place in range(slaves)))  # who is there is the first question
    for place in range(slaves):
        ring.boxes(S1 + place)
    return ring.status(0, OP)


def _up(ring: Ring, station: int, *states: int) -> Ring:
    for state in states:
        ring.order(station, state).status(station, state)
    return ring


# ---- frames ----


def test_a_frame_holds_datagrams_up_to_its_own_length() -> None:
    first, second = ec_part(5, S1, 0x0120, b"\x02\x00", 1), ec_part(12, 0x1000, 0x0001, b"\xaa\xbb\xcc", 3)
    kind, datagrams, whole = wire.read_frame(ecat(first, second) + bytes(20))
    assert (kind, whole) == (1, True)
    assert [(one.name, one.data, one.counter) for one in datagrams] == [("FPWR AL control", b"\x02\x00", 1), ("LRW process data", b"\xaa\xbb\xcc", 3)]
    assert datagrams[1].logical == 0x00011000
    assert datagrams[0].part(wire.STATE_CONTROL) == b"\x02" and datagrams[0].part(wire.STATE) == b""


def test_what_the_frame_lacks_is_not_made_up() -> None:
    frame = ecat(ec_part(7, 0, 0x0130, b"\0\0", 2), ec_part(5, S1, 0x0120, b"\x02\x00", 1))
    assert [len(wire.read_frame(frame[:size])[1]) for size in (len(frame), len(frame) - 1, 16, 15, 3, 1)] == [2, 1, 1, 0, 0, 0]
    assert wire.read_frame(frame[:-1])[2] is False
    assert wire.read_frame(b"\x01\x00" + frame[2:]) == (0, [], False)  # no kind of frame
    assert wire.read_frame(ecat(ec_part(99, 0, 0, b"\0\0")))[0] == 0  # no command


def test_a_cut_frame_is_read_as_far_as_it_goes_and_said(tmp_path) -> None:
    frame = ecat(ec_part(7, 0, 0x0130, b"\0\0", 0), ec_part(5, S1, 0x0800, bytes(64), 0))
    analysis = _read(tmp_path, ether(0x88A4, [("c", frame[:40])]))
    assert analysis.errors == ["1 EtherCAT frame not complete in the capture: read as far as they go."]
    assert asked(analysis) == {"Read registers": ("read", 1, 0, 1)}


# ---- who is who ----


def test_a_frame_that_comes_back_is_the_answer_and_no_other_host(tmp_path) -> None:
    analysis = _read(tmp_path, _running())
    assert dict(analysis.client_ips) == {EC_MASTER: 12}
    assert dict(analysis.server_ips) == {ONE: 12, "slave 0x1002": 12}
    assert (analysis.requests, analysis.responses, analysis.protocol_packets) == (6, 6, 12)
    assert [(row.client, row.server, row.packets) for row in analysis.flows] == [(EC_MASTER, "2 slaves", 12)]
    assert [(row.slave, row.position, row.state) for row in analysis.slaves] == [(ONE, 1, "OP"), ("slave 0x1002", 2, "OP")]
    assert not analysis.anomalies


def test_a_master_with_the_slaves_mark_in_its_own_address(tmp_path) -> None:
    analysis = _read(tmp_path, _running(master="02:00:00:00:00:05"))
    assert dict(analysis.client_ips) == {"02:00:00:00:00:05": 12}
    assert [row.position for row in analysis.slaves] == [1, 2]


def test_a_capture_inside_the_ring_sees_each_frame_behind_two_slaves(tmp_path) -> None:
    # Taken between slaves 2 and 3 and behind slave 3, on the way of the frame: both times it bears the mark.
    ring, marked = Ring(3), []
    for number, (state, counts) in enumerate((((8, (0, 0)),) * 12) + ((PREOP, (0, 1)), (SAFEOP, (0, 1)))):
        order = (5, 0x1003, 0x0120, bytes((state, 0))) if number >= 12 else None
        for seen, (passed, counter) in enumerate(zip((2, 3), counts)):
            parts = [ec_part(7, passed, 0x0130, b"\x08\0", passed)]
            if order:
                parts.append(ec_part(*order, counter))
            marked.append((number * 0.001 + seen * 0.00001, ecat(*parts)))
    for at, payload in marked:
        ring.frame(payload, True, T0 + at)
    analysis = _read(tmp_path, ring)
    assert (analysis.requests, [row.slave for row in analysis.slaves], analysis.flows[0].server) == (14, ["slave 0x1003"], "3 slaves")
    assert asked(analysis)["Change state"] == ("control", 2, 0, 2)  # taken, but the slave never says that it is there


def test_two_frames_on_their_way_at_once_are_told_apart(tmp_path) -> None:
    ring = Ring(2)
    for index in range(20):
        first, second = (ecat(ec_part(7, 0, 0x0130, b"\0\0")), ecat(ec_part(4, S1, 0x0130, bytes(6))))
        back = ecat(ec_part(7, 2, 0x0130, b"\x08\0", 2)), ecat(ec_part(4, S1, 0x0130, b"\x08\0\0\0\0\0", 1))
        at = T0 + index * 0.01
        for offset, payload, marked in ((0, first, False), (0.00001, second, False), (0.00002, back[0], True), (0.00003, back[1], True)):
            ring.frame(payload, marked, at + offset)
    analysis = _read(tmp_path, ring)
    assert (analysis.requests, analysis.responses) == (40, 40)
    assert asked(analysis) == {"Read registers": ("read", 40, 0, 0)}


def test_acts_by_the_place_in_the_ring_name_the_slave_once_its_address_is_known(tmp_path) -> None:
    ring = Ring(2).send((2, 0xFFFF, 0x0120, b"\x02\0"))  # the second slave, before it has an address
    analysis = _read(tmp_path, _up(ring.address(S1, S2), S2, PREOP))
    assert [(row.src, row.dst) for row in analysis.actions] == [(EC_MASTER, "slave 0x1002")]
    assert [row.slave for row in analysis.slaves] == [ONE, "slave 0x1002"]


def test_a_slave_that_was_never_given_an_address_goes_by_its_place(tmp_path) -> None:
    analysis = _read(tmp_path, Ring(2).send((2, 0xFFFF, 0x0120, b"\x02\0")).send((1, 0xFFFF, 0x0130, bytes(2), b"\x02\0")))
    assert [row.dst for row in analysis.actions] == ["slave 2"]


def test_the_address_a_slave_reports_is_its_own_too(tmp_path) -> None:
    ring = Ring(2).send((1, 0xFFFF, 0x0010, bytes(2), S2.to_bytes(2, "little"))).order(S2, PREOP)
    assert [(row.slave, row.position) for row in _read(tmp_path, ring).slaves] == [("slave 0x1002", 2)]


def test_two_masters_at_the_same_time(tmp_path) -> None:
    other = "00:00:00:00:00:06"
    analysis = _read(tmp_path, _running(), _running(at=T0 + 0.005, master=other))
    assert told(analysis) == [("MEDIUM", "Several EtherCAT masters at the same time", other, "")]
    assert analysis.anomalies[0].attack == "T0848" and EC_MASTER in analysis.anomalies[0].description
    assert dict(analysis.server_ips) == {ONE: 12, "slave 0x1002": 12, f"{ONE} of {other}": 12, f"slave 0x1002 of {other}": 12}


def test_two_networks_one_after_the_other_are_no_two_masters(tmp_path) -> None:
    assert not _read(tmp_path, _running(), _running(at=T0 + 60, master="00:00:00:00:00:06")).anomalies


def test_the_two_addresses_of_soem_are_one_master(tmp_path) -> None:
    analysis = _read(tmp_path, _running(master="01:01:01:01:01:01"), _running(at=T0 + 0.005, master="04:04:04:04:04:04"))
    assert list(analysis.client_ips) == ["01:01:01:01:01:01"] and not analysis.anomalies
    assert [(row.kind, row.detail) for row in analysis.artifacts] == [("software", "EtherCAT master SOEM, by the address that it sends from")]


def test_frames_with_a_vlan_tag_are_read_too(tmp_path) -> None:
    assert _read(tmp_path, _running(vlan=True)).protocol_packets == 12


# ---- states ----


def test_a_start_is_listed_and_raises_nothing(tmp_path) -> None:
    ring = Ring(2).address(S1, S2).status(0, INIT)
    for state in (PREOP, SAFEOP, OP):
        ring.order(S1, state).order(S2, state).status(S1, state).status(S2, state)
    analysis = _read(tmp_path, ring)
    assert done(analysis) == [("State changed", "PREOP -> SAFEOP -> OP", "accepted")]
    assert (analysis.actions[0].dst, analysis.actions[0].packet) == (BOTH, 7)
    assert not analysis.anomalies


def test_slaves_taken_out_of_operation_and_back(tmp_path) -> None:
    ring = _running().order(0, INIT).status(0, INIT)
    ring.at += 2
    for state in (PREOP, SAFEOP, OP):
        ring.order(0, state).status(0, state)
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("MEDIUM", "Slaves taken out of operation over EtherCAT", EC_MASTER, BOTH)]
    assert analysis.anomalies[0].attack == "T0858"
    assert analysis.anomalies[0].description == "INIT; back in operation after 2.1 s; accepted"
    assert done(analysis) == [("State changed", "INIT -> PREOP -> SAFEOP -> OP", "accepted")]


def test_a_slave_that_stays_out_of_operation(tmp_path) -> None:
    analysis = _read(tmp_path, _up(_running(), S1, SAFEOP))
    assert told(analysis) == [("MEDIUM", "Slaves taken out of operation over EtherCAT", EC_MASTER, ONE)]
    assert analysis.anomalies[0].description == "SAFEOP; not back in operation in this capture; accepted"


def test_an_order_repeated_until_the_slave_reads_it_is_one(tmp_path) -> None:
    ring = _up(Ring(2).address(S1, S2), S1, INIT)
    for _try in range(6):  # no slave takes it: the one before was not read yet
        ring.order(S1, PREOP, counter=0).status(S1, INIT)
    analysis = _read(tmp_path, _up(ring, S1, PREOP, SAFEOP))
    assert done(analysis) == [("State changed", "INIT -> PREOP -> SAFEOP", "accepted")]
    assert asked(analysis)["Change state"] == ("control", 3, 0, 0)


def test_an_order_that_no_slave_takes(tmp_path) -> None:
    analysis = _read(tmp_path, _up(_running(), S1, OP).order(0x1009, PREOP, counter=0))
    assert done(analysis) == [("State changed", "OP", "accepted")]  # there is no slave 0x1009
    analysis = _read(tmp_path, _up(_running(), S1, OP).order(S1, PREOP, counter=0), name="taken.pcap")
    assert done(analysis)[-1] == ("State changed", "PREOP", "refused (no slave took it)")
    assert told(analysis) == [("LOW", "Slaves taken out of operation over EtherCAT refused", EC_MASTER, ONE)]


def test_a_state_from_before_the_order_is_no_answer_to_it(tmp_path) -> None:
    ring = _running().status(S1, 0x14, 0x1B)  # in SAFEOP with an error
    for back in (False, True):  # order and status in one frame: what the slave says there is older than the order
        ring.frame(ecat(ec_part(5, S1, 0x0120, b"\x18\0", back), ec_part(4, S1, 0x0130, b"\x14\0\0\0\x1b\0" if back else bytes(6), back)), back)
    analysis = _read(tmp_path, ring.status(S1, OP))
    assert ("State changed", "OP", "accepted") in done(analysis)


def test_a_simple_slave_shows_the_order_as_it_was_written(tmp_path) -> None:
    # Without a processor of its own a slave copies AL control to AL status, the bit that acknowledges errors included.
    analysis = _read(tmp_path, Ring(2).address(S1, S2).order(S1, 0x11).status(S1, 0x11).order(S1, 0x12).status(S1, 0x12))
    assert done(analysis) == [("State changed", "INIT -> PREOP", "accepted")] and not analysis.anomalies


def test_a_state_change_that_the_slave_refuses(tmp_path) -> None:
    analysis = _read(tmp_path, _up(Ring(2).address(S1, S2), S1, PREOP).order(S1, SAFEOP).status(S1, PREOP | 0x10, 0x17))
    assert told(analysis) == [("LOW", "State change refused over EtherCAT", EC_MASTER, ONE)]
    assert analysis.anomalies[0].description == "SAFEOP: invalid SyncManager configuration"
    assert done(analysis) == [("State changed", "PREOP -> SAFEOP", "1 accepted, 1 refused (invalid SyncManager configuration)")]


def test_the_states_of_all_slaves_together_accuse_none(tmp_path) -> None:
    # One in SAFEOP with an error (0x14), the others in OP (0x08): the bits lie over one another, 0x1C.
    ring = _up(_running(3), S1, OP).status(0, 0x1C)
    analysis = _read(tmp_path, ring)
    assert [row.state for row in analysis.slaves] == ["OP"] * 3 and not analysis.anomalies


def test_a_slave_that_leaves_operation_by_itself(tmp_path) -> None:
    ring = _running()
    ring.send((4, S1, 0x0130, bytes(6), b"\x14\0\0\0\x1b\0"))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("MEDIUM", "Slave left operation by itself", EC_MASTER, ONE)]
    assert analysis.anomalies[0].description == "SAFEOP (SyncManager watchdog)" and not analysis.anomalies[0].attack
    assert [row.state for row in analysis.slaves] == ["SAFEOP (SyncManager watchdog)", "OP"]


def test_the_state_for_firmware_updates(tmp_path) -> None:
    analysis = _read(tmp_path, _up(_running(), S1, INIT, BOOT))
    assert told(analysis) == [("HIGH", "Firmware update mode set over EtherCAT", EC_MASTER, ONE)]
    assert analysis.anomalies[0].attack == "T0800"


# ---- the EEPROM ----


def _word(ring: Ring, station: int, at: int, *words: int) -> Ring:
    """The master reads words of the EEPROM, two at a time."""
    for step in range(0, len(words), 2):
        pair = struct.pack("<HH", *words[step:step + 2], *([0] * (2 - len(words[step:step + 2]))))
        ring.send((5, station, 0x0502, b"\x00\x01" + (at + step).to_bytes(4, "little")))
        ring.send((4, station, 0x0502, bytes(10), b"\0\0" + (at + step).to_bytes(4, "little") + pair))
    return ring


def test_what_the_eeprom_says_of_a_slave(tmp_path) -> None:
    ring = _word(_running(), S1, 0x08, 0x0539, 0, 0x4321, 0x8765, 3, 0, 77, 0)
    _word(ring, S1, 0x1C, 0x0C, 0)
    name = b"\x02\x08Axis 7-B\x04Test\0"
    _word(ring, S1, 0x40, 10, len(name) // 2, *struct.unpack(f"<{len(name) // 2}H", name), 0xFFFF)
    analysis = _read(tmp_path, ring)
    row = analysis.slaves[0]
    assert (row.name, row.vendor, row.product, row.revision, row.serial, row.protocols) == (
        "Axis 7-B", "0x00000539", "0x87654321", "0x00000003", "77", "CoE, FoE")
    assert asked(analysis)["Read EEPROM"] == ("read", 11, 0, 0) and not analysis.anomalies


def test_beckhoffs_terminals_are_known_by_their_product_codes(tmp_path) -> None:
    ring = _word(_word(_running(), S1, 0x08, 2, 0, 0x2C52, 1100), S2, 0x08, 2, 0, 0x3052, 2004)
    assert [(row.name, row.vendor) for row in _read(tmp_path, ring).slaves] == [("EK1100", "Beckhoff"), ("EL2004", "Beckhoff")]
    ring = _word(_running(), S1, 0x08, 2, 0)  # the capture ends before the product code
    assert [(row.name, row.vendor) for row in _read(tmp_path, ring, name="vendor.pcap").slaves] == [("", "Beckhoff"), ("", "")]


def test_words_written_to_the_eeprom(tmp_path) -> None:
    ring = _running()
    for at, word in ((4, 0x1234), (5, 0x5678)):
        ring.send((5, S1, 0x0508, word.to_bytes(2, "little")))
        ring.send((5, S1, 0x0502, b"\x01\x02" + at.to_bytes(4, "little"))).send((4, S1, 0x0502, bytes(2), b"\0\x80"))  # busy
        ring.send((4, S1, 0x0502, bytes(2), b"\0\0"))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("HIGH", "EEPROM written over EtherCAT", EC_MASTER, ONE)]
    assert done(analysis) == [("EEPROM written", "2 words, 0x0004-0x0005", "2 accepted")]


@pytest.mark.parametrize("status, why", [(0x2000, "not acknowledged"), (0x4000, "not enabled")])
def test_a_word_that_the_eeprom_does_not_take(tmp_path, status, why) -> None:
    ring = _running().send((5, S1, 0x0508, b"\x34\x12")).send((5, S1, 0x0502, b"\x01\x02\x04\0\0\0"))
    analysis = _read(tmp_path, ring.send((4, S1, 0x0502, bytes(2), status.to_bytes(2, "little"))))
    assert told(analysis) == [("MEDIUM", "EEPROM written over EtherCAT refused", EC_MASTER, ONE)]
    assert done(analysis) == [("EEPROM written", "word 0x0004: 0x1234", f"refused ({why})")]


# ---- mailboxes ----


def test_settings_of_a_slave_in_operation(tmp_path) -> None:
    ring = _running().post(S1, ec_sdo(0x2B, 0x8010, 1, b"\xe8\x03\0\0")).fetch(S1, ec_sdo(0x60, 0x8010, 1, bytes(4), answer=True))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("MEDIUM", "Settings written over EtherCAT", EC_MASTER, ONE)]
    assert done(analysis) == [("Settings written", "0x8010:01: 0x03E8", "accepted")]
    assert asked(analysis)["Write object (CoE)"] == ("write", 1, 0, 0)
    assert analysis.commands["FPWR mailbox"] == analysis.commands["FPRD mailbox"] == 1


def test_settings_at_the_start_are_only_listed(tmp_path) -> None:
    ring = _up(Ring(2).address(S1, S2).boxes(S1), S1, INIT, PREOP)
    ring.post(S1, ec_sdo(0x2F, 0x1C12, 0, bytes(4))).fetch(S1, ec_sdo(0x60, 0x1C12, 0, answer=True))  # some answer without the four last bytes
    analysis = _read(tmp_path, _up(ring, S1, SAFEOP, OP))
    assert ("Settings written", "0x1C12:00 (RxPDO assignment): 0x00", "accepted") in done(analysis) and not analysis.anomalies


def test_all_subindexes_at_once(tmp_path) -> None:
    ring = _running().post(S1, ec_sdo(0x31, 0x1C13, 0, b"\x06\0\0\0" + b"\x02\0\x00\x1a\x01\x1a"))
    analysis = _read(tmp_path, ring.fetch(S1, ec_sdo(0x70, 0x1C13, 0, bytes(4), answer=True)))
    assert done(analysis) == [("Settings written", "0x1C13 (TxPDO assignment): 0x1A00 0x1A01", "accepted")]


def test_a_value_longer_than_the_mailbox(tmp_path) -> None:
    ring = _running().post(S1, ec_sdo(0x21, 0x8020, 1, (200).to_bytes(4, "little") + b"x" * 110)).fetch(S1, ec_sdo(0x60, 0x8020, 1, bytes(4), answer=True))
    ring.post(S1, ec_mail(3, b"\0\x20" + b"\x01" + b"y" * 90, 2)).fetch(S1, ec_mail(3, b"\0\x30" + b"\x20" + bytes(7), 2))
    analysis = _read(tmp_path, ring)
    assert done(analysis) == [("Settings written", "0x8020:01: 200 bytes", "accepted")]
    assert asked(analysis)["Write object (CoE)"] == ("write", 1, 0, 0)


def test_a_setting_that_the_slave_refuses(tmp_path) -> None:
    ring = _running().post(S1, ec_sdo(0x2B, 0x8010, 1, b"\x01\0\0\0")).fetch(S1, ec_sdo(0x80, 0x8010, 1, (0x06010002).to_bytes(4, "little"), answer=True))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("LOW", "Settings written over EtherCAT refused", EC_MASTER, ONE)]
    assert done(analysis) == [("Settings written", "0x8010:01: 0x0001", "refused (read only)")]


def test_the_factory_settings(tmp_path) -> None:
    ring = _running().post(S1, ec_sdo(0x23, 0x1011, 1, b"load")).fetch(S1, ec_sdo(0x60, 0x1011, 1, bytes(4), answer=True))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("CRITICAL", "Device reset to factory settings", EC_MASTER, ONE)]
    assert analysis.anomalies[0].attack == "T0816"


def test_objects_that_are_read_name_the_slave(tmp_path) -> None:
    ring = _running()
    ring.post(S1, ec_sdo(0x40, 0x1008, 0, bytes(4))).fetch(S1, ec_sdo(0x43 & ~2, 0x1008, 0, (6).to_bytes(4, "little") + b"EL6695", answer=True))
    ring.post(S1, ec_sdo(0x40, 0x1018, 1, bytes(4), number=2)).fetch(S1, ec_sdo(0x43, 0x1018, 1, b"\x02\0\0\0", answer=True, number=2))
    analysis = _read(tmp_path, ring)
    assert (analysis.slaves[0].name, analysis.slaves[0].vendor) == ("EL6695", "Beckhoff")
    assert asked(analysis)["Read object (CoE)"] == ("read", 2, 0, 0) and not analysis.actions


def test_objects_tried_in_vain(tmp_path) -> None:
    ring = _running()
    for number in range(12):
        ring.post(S1, ec_sdo(0x40, 0x2000 + number, 0, bytes(4), number=number % 7 + 1))
        ring.fetch(S1, ec_sdo(0x80, 0x2000 + number, 0, (0x06020000).to_bytes(4, "little"), answer=True, number=number % 7 + 1))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("LOW", "EtherCAT objects tried in vain", EC_MASTER, ONE)]
    assert asked(analysis)["Read object (CoE)"] == ("read", 12, 12, 0)


def test_a_mailbox_read_in_parts(tmp_path) -> None:
    answer = ec_sdo(0x43, 0x6000, 1, b"\x2a\0\0\0", answer=True).ljust(128, b"\0")
    ring = _running().post(S1, ec_sdo(0x40, 0x6000, 1, bytes(4)))
    ring.send((4, S1, 0x1200, bytes(6), answer[:6])).send((4, S1, 0x1206, bytes(10), answer[6:16])).send((4, S1, 0x127F, bytes(1), answer[127:]))
    analysis = _read(tmp_path, ring)
    assert asked(analysis)["Read object (CoE)"] == ("read", 1, 0, 0)
    assert analysis.commands["Read object (CoE) (answer)"] == 1


def test_the_same_message_read_again_counts_once(tmp_path) -> None:
    ring = _running().post(S1, ec_sdo(0x2B, 0x8010, 1, b"\x01\0\0\0"))
    for _again in range(3):  # the answer to the read was lost on its way
        ring.fetch(S1, ec_sdo(0x60, 0x8010, 1, bytes(4), answer=True))
    analysis = _read(tmp_path, ring)
    assert analysis.commands["Write object (CoE) (answer)"] == 1 and done(analysis)[0][2] == "accepted"


def test_a_mailbox_that_stays_full(tmp_path) -> None:
    analysis = _read(tmp_path, _running().post(S1, ec_sdo(0x2B, 0x8010, 1, b"\x01\0\0\0"), counter=0))
    assert done(analysis) == [("Settings written", "0x8010:01: 0x0001", "refused (mailbox full)")]
    ring = _running().post(S1, ec_sdo(0x2B, 0x8010, 1, b"\x01\0\0\0"), counter=0).post(S1, ec_sdo(0x2B, 0x8010, 1, b"\x01\0\0\0"))
    analysis = _read(tmp_path, ring.fetch(S1, ec_sdo(0x60, 0x8010, 1, bytes(4), answer=True)), name="again.pcap")
    assert done(analysis) == [("Settings written", "0x8010:01: 0x0001", "accepted")]  # sent again, and taken


def test_a_mailbox_error_answers_the_last_message(tmp_path) -> None:
    ring = _running().post(S1, ec_foe(2, 0, b"param.bin")).fetch(S1, ec_mail(0, b"\x01\0\x02\0"))
    assert done(_read(tmp_path, ring))[0][0] == "File written"
    ring = _running().post(S1, ec_sdo(0x40, 0x1008, 0, bytes(4))).fetch(S1, ec_mail(0, b"\x01\0\x02\0"))
    analysis = _read(tmp_path, ring, name="sdo.pcap")
    assert [dict(row.refusals) for row in analysis.operations if row.name == "Read object (CoE)"] == [{"protocol not supported": 1}]


def test_a_firmware_file(tmp_path) -> None:
    ring = _up(_running(), S1, INIT, BOOT).boxes(S1).post(S1, ec_foe(2, 0, b"drive_v2.efw")).fetch(S1, ec_foe(4, 0))
    for number, size in enumerate((116, 116, 30), 1):
        ring.post(S1, ec_foe(3, number, b"F" * size, number % 7 + 1)).fetch(S1, ec_foe(4, number, b"", number % 7 + 1))
    analysis = _read(tmp_path, ring)
    assert ("HIGH", "Firmware written over EtherCAT", EC_MASTER, ONE) in told(analysis)
    assert ("Firmware written", '"drive_v2.efw", 262 bytes', "accepted") in done(analysis)
    assert asked(analysis)["Write file (FoE)"] == ("write", 1, 0, 0)


def test_files_read_and_refused(tmp_path) -> None:
    ring = _running().post(S1, ec_foe(1, 0, b"log.txt")).fetch(S1, ec_foe(3, 1, b"started", 2)).post(S1, ec_foe(4, 1, b"", 2))
    ring.post(S1, ec_foe(2, 0, b"boot.bin", 3)).fetch(S1, ec_foe(5, 0x8002, b"locked", 3))
    analysis = _read(tmp_path, ring)
    assert sorted(told(analysis)) == [
        ("MEDIUM", "File read over EtherCAT", EC_MASTER, ONE), ("MEDIUM", "File written over EtherCAT refused", EC_MASTER, ONE)]
    assert done(analysis) == [("File written", '"boot.bin"', "refused (access denied: locked)")]  # a file that is read changes nothing


def test_a_transfer_that_breaks_off(tmp_path) -> None:
    ring = _running().post(S1, ec_foe(2, 0, b"boot.bin")).fetch(S1, ec_foe(4, 0)).post(S1, ec_foe(3, 1, b"F" * 116, 2))
    assert done(_read(tmp_path, ring)) == [("File written", '"boot.bin", 116 bytes, not complete', "accepted")]


def test_parameters_of_a_drive(tmp_path) -> None:
    ring = _running().post(S1, ec_mail(5, bytes((3, 0x40)) + (104).to_bytes(2, "little") + b"\x64\0"))
    ring.fetch(S1, ec_mail(5, bytes((4, 0x40)) + (104).to_bytes(2, "little")))
    ring.post(S1, ec_mail(5, bytes((3, 0x40)) + (0x8000 | 12).to_bytes(2, "little") + b"\x01\0", 2))
    ring.fetch(S1, ec_mail(5, bytes((4 | 0x10, 0x40)) + (0x8000 | 12).to_bytes(2, "little") + b"\x04\x70", 2))
    analysis = _read(tmp_path, ring)
    assert asked(analysis)["Write drive parameter (SoE)"] == ("write", 2, 1, 0)
    assert done(analysis) == [("Settings written", "S-0-0104: 0x0064, P-0-0012: 0x0001", "1 accepted, 1 refused (read only)")]


def test_an_address_for_the_ethernet_port_of_a_slave(tmp_path) -> None:
    body = bytes((2, 1, 0, 0)) + bytes((0b1110, 0, 0, 0)) + bytes((5, 1, 168, 192)) + bytes((0, 255, 255, 255)) + bytes((1, 1, 168, 192))
    ring = _running().post(S1, ec_mail(2, body)).fetch(S1, ec_mail(2, bytes((3, 1, 0, 0))))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("HIGH", "Network settings changed over EtherCAT", EC_MASTER, ONE)]
    assert done(analysis) == [("Network settings changed", "192.168.1.5/255.255.255.0, gateway 192.168.1.1", "accepted")]
    ring = _up(Ring(2).address(S1, S2).boxes(S1), S1, PREOP).post(S1, ec_mail(2, body)).fetch(S1, ec_mail(2, bytes((3, 1, 1, 2))))
    analysis = _read(tmp_path, ring, name="start.pcap")
    assert done(analysis)[-1] == ("Address assigned", "192.168.1.5/255.255.255.0, gateway 192.168.1.1", "refused (no IP support)")
    assert not analysis.anomalies


def test_ethernet_frames_inside_are_counted_and_said(tmp_path) -> None:
    ring = _running().post(S1, ec_mail(2, bytes((0, 1, 0, 0)) + bytes(60)))
    analysis = _read(tmp_path, ring)
    assert asked(analysis)["Ethernet frame (EoE)"] == ("other", 1, 0, 0)  # nobody answers one, unless the slave can't take it
    assert analysis.errors == ["1 Ethernet frame carried in EtherCAT mailboxes not read."]


def _ams(command: int, body: bytes, answer: bool = False, invoke: int = 1) -> bytes:
    ends = bytes(8) + bytes(8)
    return ends + struct.pack("<HHIII", command, 5 if answer else 4, len(body), 0, invoke) + body


def test_ads_inside(tmp_path) -> None:
    write = _ams(3, struct.pack("<III", 0xF302, 0x80100000, 2) + b"\x01\0")
    ring = _running().post(S1, ec_mail(1, write)).fetch(S1, ec_mail(1, _ams(3, bytes(4), True)))
    ring.post(S1, ec_mail(1, _ams(3, struct.pack("<III", 1, 3, 2) + b"\x05\0", invoke=2), 2))
    ring.fetch(S1, ec_mail(1, _ams(3, struct.pack("<III", 1, 3, 2) + b"\x05\0", True, 2), 2))  # some just send the request back
    analysis = _read(tmp_path, ring)
    assert asked(analysis)["Write (AoE)"] == ("write", 2, 0, 0)
    assert told(analysis) == [("MEDIUM", "Settings written over EtherCAT", EC_MASTER, ONE)]


def test_process_data_holds_no_mailbox(tmp_path) -> None:
    ring = _running()
    for number in range(20):  # what looks like a CoE message, at an address where no mailbox is
        ring.send((5, S1, 0x1800, ec_sdo(0x23, 0x1011, 1, b"load", number=number % 7 + 1)), (12, 0, 0x100, b"\x11\x22", None, 3))
    analysis = _read(tmp_path, ring)
    assert not analysis.actions and not analysis.anomalies
    assert {(row.command, row.address, row.frames) for row in analysis.cyclic} == {
        ("FPWR", f"{ONE} 0x1800", 20), ("LRW", "0x01000000", 20)}


# ---- cyclic data, ports, resets ----


def test_cyclic_data_raises_nothing(tmp_path) -> None:
    ring = _running()
    for number in range(100):
        ring.send((12, 0, 0x100, bytes((number, 0, 0, 0)), None, 3), wait=0.001)
    analysis = _read(tmp_path, ring)
    (row,) = analysis.cyclic
    assert (row.command, row.address, row.size, row.frames, row.max_counter, row.low_count) == ("LRW", "0x01000000", "4 bytes", 100, 3, 0)
    assert not analysis.anomalies and not analysis.actions


def test_a_working_counter_that_falls(tmp_path) -> None:
    ring = _running()
    for number in range(100):
        ring.send((12, 0, 0x100, bytes(4), None, 3 if number < 80 else 0 if number > 95 else 1), wait=0.001)
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("MEDIUM", "Cyclic data missed by slaves", EC_MASTER, BOTH)]
    assert analysis.anomalies[0].description == "LRW 0x01000000: 20 of 100 frames reached fewer slaves than before, 4 none"


def test_more_slaves_that_join_are_no_fall(tmp_path) -> None:
    ring = _running()
    for number in range(100):
        ring.send((12, 0, 0x100, bytes(4), None, 1 if number < 30 else 3), wait=0.001)
    analysis = _read(tmp_path, ring)
    assert (analysis.cyclic[0].max_counter, analysis.cyclic[0].low_count) == (3, 0) and not analysis.anomalies


def test_ports_closed_in_operation(tmp_path) -> None:
    analysis = _read(tmp_path, _running().send((5, S1, 0x0101, b"\x0c")))
    assert told(analysis) == [("MEDIUM", "Slave ports closed over EtherCAT", EC_MASTER, ONE)]
    assert done(analysis) == [("Ports closed", "port 1", "accepted")]
    ring = Ring(2).address(S1, S2).send((8, 0, 0x0101, b"\xfc")).send((8, 0, 0x0300, bytes(8)))
    assert not _read(tmp_path, ring, name="start.pcap").actions  # a master at its start closes loops and clears counters


def test_a_slave_restarted_by_its_reset_register(tmp_path) -> None:
    ring = _running()
    for letter in b"RES":
        ring.send((5, S1, 0x0040, bytes((letter,))))
    analysis = _read(tmp_path, ring)
    assert told(analysis) == [("HIGH", "Device restarted over EtherCAT", EC_MASTER, ONE)]
    ring = _running().send((5, S1, 0x0040, b"R")).send((5, S1, 0x0040, b"S"))
    assert not _read(tmp_path, ring, name="half.pcap").anomalies


def test_a_capture_without_the_returning_frames(tmp_path) -> None:
    ring = Ring(2)
    for station in (S1, S2):
        for state in (PREOP, SAFEOP):
            ring.send((5, station, 0x0120, bytes((state, 0))), back=False)
    analysis = _read(tmp_path, ring)
    assert done(analysis) == [("State changed", "PREOP -> SAFEOP", "no answer captured")]
    assert [row.slave for row in analysis.slaves] == [ONE, "slave 0x1002"]


# ---- through an IP network ----


@pytest.mark.parametrize("transport", [udp, tcp])
def test_the_port_for_ethercat(tmp_path, transport) -> None:
    said = []
    for state in (PREOP, SAFEOP):
        said += [("c", ecat(ec_part(5, S1, 0x0120, bytes((state, 0))))), ("d", ecat(ec_part(5, S1, 0x0120, bytes((state, 0)), 1)))]
        said += [("c", ecat(ec_part(4, S1, 0x0130, bytes(6)))), ("d", ecat(ec_part(4, S1, 0x0130, bytes((state, 0, 0, 0, 0, 0)), 1)))]
    packets = transport(34980, said)
    for number, packet in enumerate(packets):
        packet.time = T0 + number // 2 + (number % 2) * 0.001
    analysis = _read(tmp_path, packets)
    assert done(analysis) == [("State changed", "PREOP -> SAFEOP", "accepted")]
    assert dict(analysis.client_ips) == {CLIENT: 8}


def test_mailbox_messages_by_way_of_the_master(tmp_path) -> None:
    def gateway(mail: bytes) -> bytes:
        return ecat(mail[:2] + S1.to_bytes(2, "little") + mail[4:], kind=5)

    said = [("c", gateway(ec_sdo(0x2B, 0x8010, 1, b"\xe8\x03\0\0"))), ("d", gateway(ec_sdo(0x60, 0x8010, 1, bytes(4), answer=True)))]
    analysis = _read(tmp_path, udp(34980, said))
    assert told(analysis) == [("MEDIUM", "Settings written over EtherCAT", CLIENT, DEVICE)]
    assert done(analysis) == [("Settings written", f"{ONE} 0x8010:01: 0x03E8", "accepted")]
    assert [row.slave for row in analysis.slaves] == [f"{ONE} at {DEVICE}"]
    assert dict(analysis.server_ips) == {DEVICE: 2}


def test_other_traffic_on_the_port_is_no_ethercat(tmp_path) -> None:
    analysis = _read(tmp_path, udp(34980, [("c", b"hello there, this is something else"), ("d", b"and so is this")]))
    assert not analysis.protocol_packets and not analysis.slaves


# ---- the reports ----


def test_the_report(tmp_path) -> None:
    text = render_ethercat_summary(_read(tmp_path, _up(_running(), S1, INIT, PREOP, SAFEOP, OP)))
    for piece in ("Slaves taken out of operation over EtherCAT", "INIT -> PREOP -> SAFEOP -> OP", "SLAVE", "PLACE", "1 client -> 2 devices"):
        assert piece in text
    assert "--timeline" not in text and "MASTER" not in text  # nobody has an IP address; there is one master
    assert "no EtherCAT traffic" in render_ethercat_summary(_read(tmp_path, udp(34980, [("c", b"x")]), name="none.pcap"))


def test_the_next_step_names_the_only_client(tmp_path) -> None:
    said = [("c", ecat(ec_part(5, S1, 0x0120, b"\x02\0"))), ("d", ecat(ec_part(5, S1, 0x0120, b"\x02\0", 1)))]
    assert f"--timeline -ip {CLIENT}" in render_ethercat_summary(_read(tmp_path, udp(34980, said)))


def test_two_captures_in_one_report(tmp_path) -> None:
    first = _read(tmp_path, _running(), name="a.pcap")
    second = _read(tmp_path, _up(_running(at=T0 + 60), S1, SAFEOP), name="b.pcap")
    merged = rollup.merge_generic_rollup_summaries([first, second])
    assert merged.protocol_packets == first.protocol_packets + second.protocol_packets
    assert "Slaves taken out of operation" in render_ethercat_summary(merged)


def test_the_finding_stands_once_among_the_threats(tmp_path) -> None:
    path = save(tmp_path, _up(_running(), S1, SAFEOP).packets)
    rows = [row for row in analyze_threats(path, show_status=False).detections if "EtherCAT" in row["summary"]]
    assert [(row["summary"], row["severity"]) for row in rows] == [("Slaves taken out of operation over EtherCAT", "warning")]
    commands = analyze_ot_commands(path, show_status=False)
    assert [(row.protocol, row.action) for row in commands.actions] == [("EtherCAT", "State changed")]


def test_scapys_own_layer_says_nothing_about_padded_frames(tmp_path, capfd, caplog) -> None:
    path = save(tmp_path, _running().packets)
    light = [bytes(pkt.lite_ether(0x88A4)[2]) for pkt in iter_packets(path, lite=True, show_status=False)]
    whole = [packet.payload.original for packet in iter_packets(path, show_status=False)]
    assert light == whole and all(len(payload) >= 46 for payload in light)  # with the padding
    captured = capfd.readouterr()
    assert "DLPDU" not in captured.out + captured.err + caplog.text


def test_requests_of_one_kind_counted_at_once() -> None:
    row, tally = OtOperation("Read registers", "read"), Tally()
    tally.add((3, 5.0), "").add((4, 6.0), "no slave took it").add((5, 7.0), None)
    row.join("a", "b", tally)
    row.join("a", "c", Tally().add((9, 1.0), ""))
    assert (row.request_count, row.refused_count, row.unanswered_count) == (4, 1, 1)
    assert dict(row.flows) == {"a -> b": 3, "a -> c": 1} and dict(row.refusals) == {"no slave took it": 1}
