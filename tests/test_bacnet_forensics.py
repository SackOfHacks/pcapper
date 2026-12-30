"""BACnet/IP: what controllers were told to do and what they said to it, who is
behind which router, passwords that were tried, and files."""

from __future__ import annotations

import pytest

from ot_talk import (
    CLIENT, DEVICE, OTHER, asked, bac, bac_ask, bac_id, bac_item, bac_link, bac_refuse, bac_say, bac_tell, done, real, recorded, save, told, udp,
)
from pcapper.bacnet import analyze_bacnet
from pcapper.bacnet_names import vendor_name
from pcapper.control_loop import analyze_control_loop
from pcapper.creds import analyze_creds
from pcapper.ot_commands import analyze_ot_commands
from pcapper.ot_file_transfers import extract_ot_file_transfers
from pcapper.reporting import render_bacnet_summary

PORT = 47808
WRITE, WRITES, READ, READS = 15, 16, 12, 14
OUTPUT, INPUT = bac_id(1, 3, 0), bac_id(0, 2, 0)
AIR = (5, b"\x0c")  # station 12 of network 5


def read(folder, *said, name="talk.pcap", **how):
    return analyze_bacnet(save(folder, udp(PORT, said, sport=PORT, **how), name=name), show_status=False)


def words(text: str) -> bytes:
    """A character string."""
    raw = b"\0" + text.encode()
    return b"\x75" + bytes((len(raw),)) + raw


# -- what is done to a device ----------------------------------------------------


@pytest.mark.parametrize("said, grade, title, technique, action, detail", [
    (bac_ask(WRITE, OUTPUT + bac_item(real(72.5), priority=8)),
     "MEDIUM", "Values written over BACnet", "T0836", "Values written", "analog-output 3: 72.5 (priority 8)"),
    (bac_ask(WRITE, OUTPUT + bac_item(b"\0", priority=8)),
     "MEDIUM", "Values written over BACnet", "T0836", "Values written", "analog-output 3: released (priority 8)"),
    (bac_ask(WRITE, bac_id(4, 1, 0) + bac_item(b"\x91\x01")),
     "MEDIUM", "Values written over BACnet", "T0836", "Values written", "binary-output 1: active"),
    (bac_ask(WRITE, OUTPUT + bac_item(real(5), 87, index=8)),
     "MEDIUM", "Values written over BACnet", "T0836", "Values written", "analog-output 3 priority-array[8]: 5"),
    (bac_ask(WRITE, INPUT + bac_item(b"\x11", 81)),
     "HIGH", "Points taken out of service over BACnet", "T0832", "Taken out of service", "analog-input 2 out-of-service: true"),
    (bac_ask(WRITE, INPUT + bac_item(real(90), 45)),
     "MEDIUM", "Alarm settings changed over BACnet", "T0838", "Alarm settings changed", "analog-input 2 high-limit: 90"),
    (bac_ask(WRITE, bac_id(21, 1, 0) + bac_item(b"\x91\x00", 160)),
     "HIGH", "Life safety settings written over BACnet", "T0838", "Life safety settings written", "life-safety-point 1 mode: 0"),
    (bac_ask(WRITE, bac_id(16, 1, 0) + bac_item(b"\x91\x03", 90)),
     "HIGH", "Program stopped over BACnet", "T0881", "Program stopped", "program 1 program-change: halt"),
    (bac_ask(WRITE, bac_id(16, 1, 0) + bac_item(b"\x91\x02", 90)),
     "MEDIUM", "Program started over BACnet", "T0858", "Program started", "program 1 program-change: run"),
    (bac_ask(8, bac_id(15, 1, 0) + bac_item(b"\x21\x05", 102)),
     "MEDIUM", "Alarm settings changed over BACnet", "T0838", "Alarm settings changed", "notification-class 1 recipient-list: added 5"),
    (bac_ask(10, b"\x0e" + bac_id(2, 9, 1) + b"\x0f"),
     "MEDIUM", "Objects created over BACnet", "T0836", "Object created", "analog-value 9"),
    (bac_ask(11, bac_id(2, 9)),
     "HIGH", "Objects deleted over BACnet", "T0809", "Object deleted", "analog-value 9"),
    (bac_ask(17, b"\x09\x05\x19\x01"),
     "HIGH", "Device silenced over BACnet", "T0814", "Device silenced", "no messages at all for 5m"),
    (bac_ask(17, b"\x19\x02"),
     "HIGH", "Device silenced over BACnet", "T0814", "Device silenced", "no messages of its own until told otherwise"),
    (bac_ask(20, b"\x09\x00"),
     "HIGH", "Device restarted over BACnet", "T0816", "Device restarted", "cold start"),
    (bac_ask(20, b"\x09\x04"),
     "HIGH", "Configuration restored over BACnet", "T0843", "Configuration restored", ""),
    (bac_ask(20, b"\x09\x07"),
     "MEDIUM", "Changed settings activated over BACnet", "T0836", "Changed settings activated", ""),
    (bac_ask(27, b"\x09\x01\x1d\x05\x00Jane\x29\x01" + bac_id(21, 4, 3)),
     "HIGH", "Life safety operation over BACnet", "T0878", "Life safety operation", 'life-safety-point 4: silence by "Jane"'),
])
def test_what_a_request_does(tmp_path, said, grade, title, technique, action, detail) -> None:
    service = said[1][9]
    found = read(tmp_path, said, bac_say(service))
    (row,) = found.anomalies
    assert (row.severity, row.title, row.attack, row.src, row.dst) == (grade, title, technique, CLIENT, DEVICE)
    assert done(found) == [(action, detail, "accepted")]
    lower = {"HIGH": "MEDIUM", "MEDIUM": "LOW"}[grade]
    refused = read(tmp_path, said, bac_refuse(service, 2, 40), name="refused.pcap")
    assert [(row.severity, row.title, row.attack) for row in refused.anomalies] == [(lower, f"{title} refused", "")]
    assert done(refused) == [(action, detail, "refused (write access denied)")]


@pytest.mark.parametrize("said, action, detail", [
    (bac_ask(WRITE, INPUT + bac_item(b"\x10", 81)), "Put back in service", "analog-input 2 out-of-service: false"),
    (bac_ask(17, b"\x19\x00"), "Device allowed to speak", ""),
    (bac_ask(0, b"\x09\x01" + bac_id(0, 2, 1) + b"\x29\x03\x3e\x19\x01\x3f\x4d\x05\x00Jane\x5e\x19\x01\x5f"),
     "Alarm acknowledged", 'analog-input 2: by "Jane"'),
])
def test_what_is_only_listed(tmp_path, said, action, detail) -> None:
    found = read(tmp_path, said, bac_say(said[1][9]))
    assert not found.anomalies and done(found) == [(action, detail, "accepted")]


def test_a_backup_reads_the_configuration_out(tmp_path) -> None:
    found = read(tmp_path, bac_ask(20, b"\x09\x02"), bac_say(20))
    assert told(found) == [("MEDIUM", "Configuration backup over BACnet", CLIENT, DEVICE)] and done(found) == []


def test_several_writes_of_which_one_is_refused(tmp_path) -> None:
    """The device carries out those before it, and none behind it."""
    def item(instance, value):
        return bac_id(2, instance, 0) + b"\x1e\x09\x55\x2e" + value + b"\x2f\x1f"

    said = bac_ask(WRITES, item(7, real(1.5)) + item(8, real(2.5)) + item(9, real(3.5)))
    failed = "d", bac(b"\x50\x01\x10\x0e\x91\x02\x91\x28\x0f\x1e" + bac_id(2, 8, 0) + b"\x19\x55\x1f")
    found = read(tmp_path, said, failed)
    assert asked(found) == {"WritePropertyMultiple": ("write", 1, 1, 0)}
    assert done(found) == [("Values written", "analog-value 7: 1.5, analog-value 8: 2.5, analog-value 9: 3.5",
                            "1 accepted, 2 refused (write access denied, not carried out)")]
    assert [(row.place, row.last_value) for row in found.values] == [("analog-value 7", 1.5)]
    assert found.targets == {f"{DEVICE} analog-value {n}": 1 for n in (7, 8, 9)}


def test_requests_that_nobody_answers(tmp_path) -> None:
    clock = bac_tell("c", 6, b"\xa4\x78\x0c\x1c\x01\xb4\x0c\x1e\x05\x00", link=0x0B)
    group = bac_tell("c", 10, b"\x09\x05\x19\x08\x2e\x09\x01" + real(5) + b"\x2f", link=0x0B)
    given = bac_tell("c", 14, b"\x21\x05" + words("M1") + words("S1") + bac_id(8, 501))
    found = read(tmp_path, clock, group, given)
    assert sorted(told(found)) == [
        ("HIGH", "Network settings changed over BACnet", CLIENT, DEVICE), ("LOW", "Clock set over BACnet", CLIENT, DEVICE),
        ("MEDIUM", "Values written over BACnet", CLIENT, DEVICE)]
    assert done(found) == [("Clock set", "2020-12-28 12:30:05", "sent (no answer asked for)"),
                           ("Values written", "group 5", "sent (no answer asked for)"),
                           ("Network settings changed", "device number: 501", "sent (no answer asked for)")]


def test_an_answer_is_no_request(tmp_path) -> None:
    found = read(tmp_path, bac_say(WRITE), bac_say(17))
    assert not found.anomalies and not found.actions and not found.operations
    assert found.commands == {"WriteProperty (answer)": 1, "DeviceCommunicationControl (answer)": 1}


def test_an_unknown_effect_is_said_to_be_unknown(tmp_path) -> None:
    found = read(tmp_path, bac_ask(18, b"\x09\x05\x19\x02"), ("d", bac(b"\x60\x01\x09")))
    assert asked(found) == {f"ConfirmedPrivateTransfer: {vendor_name(5)} service 2": ("other", 1, 1, 0)}
    assert found.operations[0].refusals == {"unrecognized service": 1}
    assert "whose effect is not known" in render_bacnet_summary(found)


# -- the network itself -----------------------------------------------------------


@pytest.mark.parametrize("said, title, action, detail", [
    (bac_link(5, b"\x02\x58"), "Foreign device registered over BACnet", "Foreign device registered", "for 10m"),
    (bac_link(1, bytes.fromhex("0a000001bac0ffffffff0a000101bac0ffffffff")), "Network settings changed over BACnet",
     "Network settings changed", "broadcast distribution table: 10.0.0.1 10.0.1.1"),
    (bac_link(8, bytes.fromhex("0a000006bac0")), "Network settings changed over BACnet", "Network settings changed",
     "foreign device removed: 10.0.0.6:47808"),
])
def test_requests_of_the_link_layer(tmp_path, said, title, action, detail) -> None:
    accepted = read(tmp_path, ("c", said), ("d", bac_link(0, b"\0\0")))
    assert [row.title for row in accepted.anomalies] == [title] and done(accepted) == [(action, detail, "accepted")]
    refusal = {1: 0x10, 5: 0x30, 8: 0x50}[said[1]]
    refused = read(tmp_path, ("c", said), ("d", bac_link(0, bytes((0, refusal)))), name="refused.pcap")
    assert [row.title for row in refused.anomalies] == [f"{title} refused"] and done(refused) == [(action, detail, "refused (NAK)")]


def test_a_routing_table_written_and_read(tmp_path) -> None:
    def table(*entries):
        return bac_link(0x0A, bytes((1, 0x80, 6, len(entries))) + b"".join(net.to_bytes(2, "big") + b"\1\0" for net in entries))

    found = read(tmp_path, ("c", table(5, 7)), ("d", bac_link(0x0A, b"\1\x80\7\0")), ("c", table()))
    assert done(found) == [("Network settings changed", "routing table: net 5 7", "accepted")]
    assert asked(found)["Initialize-Routing-Table"][1:] == (2, 0, 1)


def test_a_device_behind_a_router(tmp_path) -> None:
    write = OUTPUT + bac_item(real(72.5))
    found = read(tmp_path, bac_ask(WRITE, write, to=AIR), bac_say(WRITE, number=1, sender=AIR), bac_ask(WRITE, write, 2),
                 bac_ask(WRITE, write, 3, to=AIR, sender=(7, bytes.fromhex("0a000001bac0"))), bac_refuse(WRITE, 2, 40, 3, sender=AIR))
    assert done(found) == [("Values written", "net 5/12 analog-output 3: 72.5, analog-output 3: 72.5",
                            "1 accepted, 1 refused (write access denied), 1 unanswered")]
    assert {row.place for row in found.values} == {"net 5/12 analog-output 3", "analog-output 3"}


def test_a_broadcast_from_the_internet_that_is_passed_on(tmp_path) -> None:
    inside = read(tmp_path, bac_tell("c", 8, origin=bytes((10, 0, 7, 1, 0xBA, 0xC0))))
    assert not inside.anomalies
    found = read(tmp_path, bac_tell("c", 8, origin=bytes((93, 184, 216, 34, 0xBA, 0xC0))), name="public.pcap")
    assert [(row.severity, row.title, row.attack, row.src, row.dst) for row in found.anomalies] == [
        ("HIGH", "Broadcasts from the internet passed on", "T0883", "93.184.216.34", CLIENT)]


# -- messages in parts, and broken ones ---------------------------------------------


def test_a_request_and_an_answer_in_segments(tmp_path) -> None:
    write = OUTPUT + bac_item(real(72.5))
    parts = [("c", bac(bytes((0x0C, 5, 9, 0, 2, WRITE)) + write[:9], asks=True)), ("d", bac(b"\x40\x09\x00\x02")),
             ("c", bac(bytes((0x08, 5, 9, 1, 2, WRITE)) + write[9:], asks=True)), bac_say(WRITE, number=9)]
    found = read(tmp_path, *parts)
    assert done(found) == [("Values written", "analog-output 3: 72.5", "accepted")]
    assert found.actions[0].packet == 1 and found.commands["Segment-ACK"] == 1
    said = INPUT + bac_item(real(21.5))
    found = read(tmp_path, bac_ask(READ, INPUT + b"\x19\x55"), ("d", bac(bytes((0x3C, 1, 0, 2, READ)) + said[:8])),
                 ("d", bac(bytes((0x38, 1, 1, 2, READ)) + said[8:])), name="answer.pcap")
    assert asked(found) == {"ReadProperty": ("read", 1, 0, 0)} and not found.anomalies


@pytest.mark.parametrize("length", [10, 60_000])
def test_a_length_field_that_is_wrong(tmp_path, length) -> None:
    """There are routers that leave their own header out of it; the datagram
    says where the message ends."""
    found = read(tmp_path, bac_ask(WRITE, OUTPUT + bac_item(real(72.5)), length=length), bac_say(WRITE))
    assert done(found) == [("Values written", "analog-output 3: 72.5", "accepted")]
    assert ("LOW", "Malformed BACnet messages", CLIENT, DEVICE) in told(found)


def test_what_cannot_be_read(tmp_path) -> None:
    broken = [b"\x81\x0a\x00", bac_link(0x0A, b"\2\0\x10\x08"), bac_link(0x0A, b"\1\x08\0\5"), b"\x81\x77\0\4"]
    found = read(tmp_path, bac_tell("c", 8), *(("c", one) for one in broken))
    assert told(found) == [("LOW", "Malformed BACnet messages", CLIENT, DEVICE)]
    assert asked(found) == {"Who-Is": ("read", 1, 0, 0)}


def test_a_datagram_that_the_capture_cut_is_not_read(tmp_path) -> None:
    packets = udp(PORT, [bac_tell("c", 8), bac_ask(WRITE, OUTPUT + bac_item(real(72.5)))], sport=PORT)
    whole = bytes(packets[1])
    path = save(tmp_path, packets)
    raw = path.read_bytes()
    at = raw.rindex(whole)
    path.write_bytes(raw[:at - 8] + (len(whole) - 6).to_bytes(4, "little") + raw[at - 4:at] + whole[:-6])
    found = analyze_bacnet(path, show_status=False)
    assert asked(found) == {"Who-Is": ("read", 1, 0, 0)} and not found.actions and not found.anomalies


# -- who is who -----------------------------------------------------------------


def test_what_devices_say_of_themselves(tmp_path) -> None:
    facts = b"\x1e" + b"".join(b"\x29" + bytes((prop,)) + b"\x4e" + words(text) + b"\x4f" for prop, text in (
        (77, "AHU-1"), (121, "ACME Controls"), (70, "Vector 7"), (44, "2.1"))) + b"\x1f"
    found = read(
        tmp_path, bac_tell("c", 8, link=0x0B),
        bac_tell("d", 0, bac_id(8, 500) + b"\x22\x05\xc4\x91\x03\x21\x05", link=0x0B),
        bac_tell("d", 0, bac_id(8, 612) + b"\x22\x05\xc4\x91\x03\x21\x05", link=0x0B, sender=AIR),
        bac_ask(READS, bac_id(8, 500, 0) + b"\x1e\x09\x4d\x09\x79\x1f"), bac_say(READS, bac_id(8, 500, 0) + facts))
    assert [(row.detail, row.src) for row in found.artifacts if row.kind == "device"] == [
        ('device 500, "AHU-1", ACME Controls, Vector 7, firmware 2.1', DEVICE), (f"net 5/12: device 612, {vendor_name(5)}", DEVICE)]
    assert not found.anomalies and "Vector 7" in render_bacnet_summary(found)


def test_makers_come_from_the_register() -> None:
    assert (vendor_name(5), vendor_name(0)) == ("Johnson Controls", "ASHRAE") and vendor_name(65_000) == "vendor 65000"


def test_a_client_that_only_asks_who_is_there(tmp_path) -> None:
    """4194303 stands for whatever number the device has."""
    ask = bac_id(8, 0x3FFFFF, 0) + b"\x19\x4d"
    only = read(tmp_path, bac_ask(READ, ask), bac_say(READ, bac_id(8, 0x3FFFFF, 0) + bac_item(words("AHU-1"), 77)))
    assert [(row.severity, row.title, row.attack) for row in only.anomalies] == [("MEDIUM", "BACnet devices identified", "T0888")]
    assert [row.detail for row in only.artifacts] == ['"AHU-1"']
    works = read(tmp_path, bac_ask(READ, ask), bac_ask(READ, INPUT + b"\x19\x55", 2), name="works.pcap")
    assert [(row.severity, row.title, row.attack) for row in works.anomalies] == [("LOW", "BACnet devices identified", "")]


def test_an_alarm_and_a_message(tmp_path) -> None:
    alarm = b"\x09\x01" + bac_id(8, 500, 1) + bac_id(0, 2, 2) + b"\x69\x05\x89\x00\xb9\x03"
    found = read(tmp_path, bac_tell("d", 3, alarm), bac_tell("c", 5, bac_id(8, 1, 0) + b"\x29\x00\x3d\x06\x00Hello"))
    assert [(row.kind, row.detail, row.src) for row in found.artifacts] == [
        ("alarm", "analog-input 2: high limit", DEVICE), ("message", "Hello", CLIENT)]


def test_values_that_devices_report_and_clients_write(tmp_path) -> None:
    def news(value):
        return bac_tell("d", 2, b"\x09\x01" + bac_id(8, 500, 1) + bac_id(1, 3, 2) + b"\x39\x3c\x4e\x09\x55\x2e" + real(value) + b"\x2f\x4f")

    path = save(tmp_path, udp(PORT, [*(news(20 + step % 3) for step in range(12)), bac_ask(WRITE, OUTPUT + bac_item(real(5_000))), bac_say(WRITE)],
                              sport=PORT))
    summary = analyze_control_loop(path, show_status=False)
    assert [(row.protocol, row.place, row.min_value, row.max_value, row.last_value) for row in summary.values] == [
        ("BACnet", "analog-output 3", 20, 5_000, 5_000)]
    assert [(row.severity, row.title) for row in summary.anomalies] == [("MEDIUM", "Value written far outside its range")]
    assert [row.action for row in analyze_ot_commands(path, show_status=False).actions] == ["Values written"]


# -- passwords and files --------------------------------------------------------


def _restart(password: str, number: int) -> tuple[str, bytes]:
    text = b"\0" + password.encode()
    return bac_ask(20, b"\x09\x01\x1d" + bytes((len(text),)) + text, number)


def test_passwords_are_guessed_or_not(tmp_path) -> None:
    wrong = [message for number in range(12) for message in (_restart(f"guess{number}", number), bac_refuse(20, 4, 26, number))]
    found = read(tmp_path, *wrong)
    assert ("HIGH", "BACnet password guessing", CLIENT, DEVICE) in told(found) and "guess0" not in repr(found)
    found = read(tmp_path, *wrong, _restart("open", 50), bac_say(20, number=50), name="in.pcap")
    assert ("CRITICAL", "BACnet password guessing, one accepted", CLIENT, DEVICE) in told(found)
    same = [message for number in range(30) for message in (_restart("old", number), bac_refuse(20, 4, 26, number))]
    path = save(tmp_path, udp(PORT, same, sport=PORT), name="job.pcap")
    found = analyze_bacnet(path, show_status=False)
    assert ("LOW", "BACnet password refused", CLIENT, DEVICE) in told(found) and "always the same password" in repr(found.anomalies)
    assert "--creds" in render_bacnet_summary(found)
    assert [(hit.protocol, hit.secret) for hit in analyze_creds(path, show_status=False).hits] == [("BACnet", "old")]


def _transfers(*said, port=PORT, **how):
    datagrams = [(packet["IP"].src, packet["IP"].dst, packet["UDP"].sport, packet["UDP"].dport, packet["Raw"].load, number)
                 for number, packet in enumerate(udp(port, said, **how), 1)]
    found, errors = extract_ot_file_transfers({}, datagrams)
    assert not errors
    return [(row.operation, row.src_ip, row.payload, row.detail.partition("; packets")[0], row.refused) for row in found]


def _octets(data: bytes) -> bytes:
    return bytes((0x65, len(data))) + data


def _write(start: int, data: bytes, number: int, **around) -> tuple[str, bytes]:
    return bac_ask(7, bac_id(10, 2) + b"\x0e\x32" + start.to_bytes(2, "big", signed=True) + _octets(data) + b"\x0f", number, **around)


def _wrote(start: int, number: int, **around) -> tuple[str, bytes]:
    return bac_say(7, b"\x0a" + start.to_bytes(2, "big"), number, **around)


def test_a_file_request_belongs_to_the_files(tmp_path) -> None:
    found = read(tmp_path, _write(0, b"program", 1), _wrote(0, 1))
    assert [(row.severity, row.title, row.told_by) for row in found.anomalies] == [("HIGH", "File written over BACnet", "Files")]
    assert done(found) == [("File written", "file 2", "accepted")]


def test_a_file_that_is_written_in_pieces() -> None:
    whole = b"A" * 40 + b"B" * 20
    assert _transfers(_write(0, whole[:40], 1), _wrote(0, 1), _write(40, whole[40:], 2), _wrote(40, 2)) == [
        ("write", CLIENT, whole, "BACnet file write, file 2; 2 requests, 60 B carved", False)]
    # Sent again, as the answer came late; and at the end, which the device names.
    assert _transfers(_write(0, whole[:40], 1), _write(0, whole[:40], 1), _wrote(0, 1), _wrote(0, 1), _write(-1, whole[40:], 2), _wrote(40, 2)) == [
        ("write", CLIENT, whole, "BACnet file write, file 2; 2 requests, 60 B carved", False)]
    # What is written later replaces what was there.
    assert _transfers(_write(0, whole[:40], 1), _wrote(0, 1), _write(10, b"xx", 2), _wrote(10, 2))[0][2] == b"A" * 10 + b"xx" + b"A" * 28
    # The file is written again: another transfer.
    assert [row[2] for row in _transfers(_write(0, b"one", 1), _wrote(0, 1), _write(0, b"two", 2), _wrote(0, 2))] == [b"one", b"two"]


def test_a_file_behind_a_router_on_another_port_and_with_a_wrong_length() -> None:
    said = [_write(0, b"one", 1, to=AIR), _write(0, b"two", 1, to=(5, b"\x0d")), _wrote(0, 1, sender=(5, b"\x0d")), _wrote(0, 1, sender=AIR)]
    expected = [("write", CLIENT, b"one", "BACnet file write, file 2 of net 5/12; 1 request, 3 B carved", False),
                ("write", CLIENT, b"two", "BACnet file write, file 2 of net 5/13; 1 request, 3 B carved", False)]
    assert _transfers(*said) == expected == _transfers(*said, port=47_812)
    assert _transfers(_write(0, b"one", 1, length=9), _wrote(0, 1))[0][2] == b"one"


def test_a_file_that_is_not_whole() -> None:
    refused = _transfers(_write(0, b"one", 1), bac_refuse(7, 5, 5, 1))
    assert [row[2:] for row in refused] == [(None, "[not carved] BACnet file write, file 2; refused (file access denied)", True)]
    # Refused once, then accepted: the file is there.
    assert _transfers(_write(0, b"one", 1), bac_refuse(7, 0, 3, 1), _write(0, b"one", 2), _wrote(0, 2))[0][2:] == (
        b"one", "BACnet file write, file 2; 2 requests, 3 B carved", False)
    assert _transfers(_write(0, b"one", 1), _write(9, b"two", 2))[0][3].endswith("does not run contiguously from the start of the file")
    assert _transfers(_write(-1, b"more", 1))[0][3].endswith("appended to a file whose content was not captured")


def test_a_client_is_no_device_of_another(tmp_path) -> None:
    """Two workstations and one controller: each act has its own client."""
    write = bac_ask(WRITE, OUTPUT + bac_item(real(1)))
    path = save(tmp_path, udp(PORT, [write, bac_say(WRITE)], sport=PORT), udp(PORT, [write], sport=PORT, client=OTHER, at=1.6e9 + 60))
    found = analyze_bacnet(path, show_status=False)
    assert sorted(told(found)) == [("MEDIUM", "Values written over BACnet", CLIENT, DEVICE), ("MEDIUM", "Values written over BACnet", OTHER, DEVICE)]
    assert (set(found.client_ips), set(found.server_ips)) == ({CLIENT, OTHER}, {DEVICE})


# -- BACnet without IP -----------------------------------------------------------


def _bare(said: tuple[str, bytes]) -> bytes:
    """The message without the link layer of BACnet/IP."""
    return said[1][4:]


def _serial(unit: bytes, to: int, by: int, kind: int = 5) -> bytes:
    return b"\x55\xff" + bytes((kind, to, by)) + len(unit).to_bytes(2, "big") + b"\0" + unit + b"\0\0"


def _llc(unit: bytes, head: bytes = b"\x82\x82\x03") -> bytes:
    data = head + unit
    return bytes.fromhex("020000000009020000000005") + len(data).to_bytes(2, "big") + data.ljust(46, b"\0")


@pytest.mark.parametrize("linktype, wrap, ends", [
    (1, _llc, ("02:00:00:00:00:05", "02:00:00:00:00:09")), (165, lambda unit: _serial(unit, 9, 5), ("MS/TP 5", "MS/TP 9")),
    (129, lambda unit: b"\5\x09\0\0\xcd\x82\x82\x03" + unit, ("ARCNET 5", "ARCNET 9")),
    (7, lambda unit: b"\5\x09\xcd\x82\x82\x03" + unit, ("ARCNET 5", "ARCNET 9")),
    (1, lambda unit: _llc(b"\0" + _serial(unit, 9, 5), b"\xaa\xaa\x03\0\x10\x90\0\1"), ("MS/TP 5", "MS/TP 9")),
])
def test_a_command_on_another_wire(tmp_path, linktype, wrap, ends) -> None:
    ask = wrap(_bare(bac_ask(WRITE, bac_id(4, 1, 0) + bac_item(b"\x91\x01"))))
    analysis = analyze_bacnet(recorded(tmp_path / "a.pcap", linktype, ask, b"\x55\xff\0\5\x09\0\0\0", b"any other frame"), show_status=False)
    assert analysis.protocol_packets == 1 and told(analysis) == [("MEDIUM", "Values written over BACnet", *ends)]
    assert done(analysis) == [("Values written", "binary-output 1: active", "no answer captured")]
