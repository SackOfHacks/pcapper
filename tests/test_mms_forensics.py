"""MMS: commands and settings with what the device said to them, programs,
files, logons, and what the devices say about themselves."""

from __future__ import annotations

import pytest
from ot_talk import (
    CLIENT,
    DEVICE,
    OTHER,
    asked,
    ber,
    done,
    mms,
    mms_ask,
    mms_got,
    mms_names,
    mms_read,
    mms_refuse,
    mms_report,
    mms_say,
    mms_write,
    mms_written,
    osi,
    save,
    tcp,
    told,
)

from pcapper.iccp import analyze_iccp
from pcapper.mms import acse_password, analyze_mms
from pcapper.reporting import render_mms_summary

ON, OFF = ber(0x83, b"\x01"), ber(0x83, b"\x00")


def order(value: bytes, test: bool = False, sender: int = 3) -> bytes:
    """The structure that "Oper" and "SBOw" take."""
    origin = ber(0xA2, ber(0x85, bytes((sender,))), ber(0x89, b"HMI-1"))
    return ber(0xA2, value, origin, ber(0x86, b"\x01"), ber(0x91, bytes(8)), ON if test else OFF, ber(0x84, b"\x06\xc0"))


def why_not(cause: int) -> bytes:
    """The value of LastApplError."""
    return ber(0xA2, ber(0x8A, b"LD0/XCBR1$CO$Pos$Oper"), ber(0x85, b"\x01"), ber(0xA2, ber(0x85, b"\x03"), ber(0x89, b"HMI-1")),
               ber(0x86, b"\x01"), ber(0x85, bytes((cause,))))


def read(tmp_path, *said, port: int = 102, **kwargs):
    return analyze_mms(save(tmp_path, tcp(port, said, **kwargs)), show_status=False)


def test_a_breaker_is_switched(tmp_path) -> None:
    result = read(tmp_path, mms_write(1, ("LD0/XCBR1$CO$Pos$Oper", order(ON))), mms_written(1, -1))
    assert done(result) == [("Point switched", "LD0/XCBR1.Pos: on", "accepted")]
    assert told(result) == [("MEDIUM", "Points switched over MMS", CLIENT, DEVICE)]
    assert result.anomalies[0].attack == "T1692.001"
    assert asked(result) == {"Operate": ("control", 1, 0, 0)}
    assert result.targets == {f"{DEVICE} LD0/XCBR1.Pos": 1}
    assert [(row.kind, row.detail) for row in result.artifacts] == [("commands given as", 'remote control, "HMI-1"')]


def test_a_refused_command_says_why(tmp_path) -> None:
    result = read(tmp_path, mms_write(1, ("LD0/XCBR1$CO$Pos$Oper", order(ON))),
                  mms_report(mms_names("LastApplError"), why_not(10)), mms_written(1, 3))
    assert done(result) == [("Point switched", "LD0/XCBR1.Pos: on", "refused (blocked by interlocking)")]
    assert told(result) == [("LOW", "Points switched over MMS refused", CLIENT, DEVICE)]
    assert not result.anomalies[0].attack


def test_an_accepted_command_can_still_be_aborted(tmp_path) -> None:
    ended = mms_report(mms_names("LastApplError", "LD0/XCBR1$CO$Pos$Oper"), why_not(16), order(ON))
    result = read(tmp_path, mms_write(1, ("LD0/XCBR1$CO$Pos$Oper", order(ON))), mms_written(1, -1), ended)
    assert done(result) == [("Point switched", "LD0/XCBR1.Pos: on", "refused (time limit over)")]
    well = mms_report(mms_names("LD0/XCBR1$CO$Pos$Oper"), order(ON))
    result = read(tmp_path, mms_write(1, ("LD0/XCBR1$CO$Pos$Oper", order(ON))), mms_written(1, -1), well)
    assert done(result) == [("Point switched", "LD0/XCBR1.Pos: on", "accepted")]


def test_a_select_changes_nothing(tmp_path) -> None:
    armed = mms_read(1, "LD0/XCBR1$CO$Pos$SBO"), mms_got(1, ber(0x8A, b"LD0/XCBR1$CO$Pos$SBO"))
    result = read(tmp_path, *armed, mms_write(2, ("LD0/XCBR1$CO$Pos$Oper", order(OFF))), mms_written(2, -1))
    assert done(result) == [("Point switched", "LD0/XCBR1.Pos: off", "accepted")]
    assert asked(result)["Select"] == ("setup", 1, 0, 0)
    result = read(tmp_path, *armed)
    assert told(result) == [("LOW", "Points armed, not switched, over MMS", CLIENT, DEVICE)]
    result = read(tmp_path, mms_read(1, "LD0/XCBR1$CO$Pos$SBO"), mms_got(1, ber(0x8A)))
    assert asked(result)["Select"] == ("setup", 1, 1, 0) and done(result)[0][2] == "refused (not selected)"
    result = read(tmp_path, mms_write(1, ("LD0/XCBR1$CO$Pos$SBOw", order(ON))), mms_written(1, -1))
    assert asked(result) == {"Select with value": ("setup", 1, 0, 0)} and done(result) == [("Points armed", "LD0/XCBR1.Pos", "accepted")]


@pytest.mark.parametrize("name,value,act,detail,finding", [
    ("LD0/GGIO1$CO$AnOut1$Oper", order(ber(0xA2, ber(0x87, b"\x08\x41\x48\x00\x00"))), "Setpoint written", "LD0/GGIO1.AnOut1: 12.5",
     ("MEDIUM", "Setpoints written over MMS")),
    ("LD0/XCBR1$CO$Pos$Oper", order(ON, test=True), "Point switched", "LD0/XCBR1.Pos: on (test)", ("MEDIUM", "Points switched over MMS")),
    ("LD0/XCBR1$CO$Pos$Oper$ctlVal", ON, "Point switched", "LD0/XCBR1.Pos: on", ("MEDIUM", "Points switched over MMS")),
    ("LD0/LLN0$CO$Mod$Oper", order(ber(0x85, b"\x03")), "Mode changed", "LD0/LLN0.Mod: test", ("HIGH", "Device mode changed over MMS")),
    ("LD0/PTOC1$SE$StrVal$setMag$f", ber(0x87, b"\x08\x40\x00\x00\x00"), "Settings written", "LD0/PTOC1.StrVal.setMag.f: 2",
     ("MEDIUM", "Settings written over MMS")),
    ("LD0/LLN0$SP$SGCB$ActSG", ber(0x86, b"\x02"), "Settings written", "LD0/LLN0.SGCB.ActSG: 2", ("MEDIUM", "Settings written over MMS")),
    ("LD0/MMXU1$SV$TotW$subEna", ON, "Values substituted or blocked", "LD0/MMXU1.TotW.subEna: on",
     ("HIGH", "Values substituted or blocked over MMS")),
    ("LD0/LLN0$GO$gcb01$GoEna", OFF, "GOOSE messages stopped", "LD0/LLN0.gcb01", ("HIGH", "GOOSE messages stopped over MMS")),
    ("mu", ber(0x85, b"\x00"), "Values written", "mu: 0", ("MEDIUM", "Values written over MMS")),
    ("PLC/Tank", ber(0xA2, ber(0x86, b"\x07"), ber(0x8A, b"full")), "Values written", 'PLC/Tank: (7 "full")',
     ("MEDIUM", "Values written over MMS")),
])
def test_what_a_write_goes_to(tmp_path, name, value, act, detail, finding) -> None:
    result = read(tmp_path, mms_write(1, (name, value)), mms_written(1, -1))
    assert done(result) == [(act, detail, "accepted")]
    assert told(result) == [(*finding, CLIENT, DEVICE)]


def test_control_blocks_are_the_clients_own_business(tmp_path) -> None:
    result = read(tmp_path, mms_write(1, ("LD0/LLN0$BR$brcb01$RptEna", ON), ("LD0/LLN0$BR$brcb01$GI", ON)), mms_written(1, -1, -1),
                  mms_write(2, ("LD0/LLN0$GO$gcb01$GoEna", ON)), mms_written(2, -1))
    assert asked(result) == {"Write control block": ("setup", 2, 0, 0)}
    assert not result.anomalies and not result.actions


def test_each_variable_of_a_write_has_its_answer(tmp_path) -> None:
    result = read(tmp_path, mms_write(1, ("LD0/A$SP$x", ber(0x85, b"\x05")), ("LD0/B$SP$y", ber(0x85, b"\x06"))), mms_written(1, -1, 3))
    assert done(result) == [("Settings written", "LD0/A.x: 5, LD0/B.y: 6", "1 accepted, 1 refused (object access denied)")]
    assert asked(result) == {"Write": ("write", 1, 1, 0)}


def test_a_refusal_and_a_missing_answer(tmp_path) -> None:
    result = read(tmp_path, mms_write(1, ("a", ON)), mms_refuse(1), mms_write(2, ("b", ON)))
    assert asked(result) == {"Write": ("write", 2, 1, 1)}
    assert done(result) == [("Values written", "a: on, b: on", "1 refused (object access denied), 1 unanswered")]


def test_programs_and_files(tmp_path) -> None:
    file = ber(0x19, b"/COMTRADE/1.cfg")
    result = read(
        tmp_path, mms_ask(1, ber(0xBF29, ber(0x80, b"App"))), mms_say(1, ber(0x9F29)),  # Stop
        mms_ask(2, ber(0x9F24, b"Logic")), mms_say(2, ber(0x9F24)),  # DeleteDomain
        mms_ask(3, ber(0xBA, ber(0x80, b"Logic"), ber(0xA1), ber(0x82, b"\x00"))), mms_say(3, ber(0x9A)),
        mms_ask(4, ber(0xBF4C, file)), mms_refuse(4, 11, 7),
        mms_ask(5, ber(0xBF48, ber(0xA0, file), ber(0x81, b"\x00"))), mms_say(5, ber(0xBF48, ber(0x80, b"\x05"))))
    assert told(result) == [
        ("HIGH", "Program stopped over MMS", CLIENT, DEVICE), ("HIGH", "Program deleted over MMS", CLIENT, DEVICE),
        ("HIGH", "Program downloaded over MMS", CLIENT, DEVICE), ("MEDIUM", "File deleted over MMS refused", CLIENT, DEVICE),
        ("MEDIUM", "File read over MMS", CLIENT, DEVICE)]
    assert [row.told_by for row in result.anomalies] == ["", "", "", "Files", "Files"]
    assert done(result) == [("Program stopped", "App", "accepted"), ("Domain deleted", "Logic", "accepted"),
                            ("Domain downloaded", "Logic", "accepted"), ("File deleted", "/COMTRADE/1.cfg", "refused (file non-existent)")]


def association(password: str = "", refused: int = 0) -> tuple[tuple[str, bytes], tuple[str, bytes]]:
    """A connection of the session layer with ACSE in it, and its answer."""
    def session(kind: int, apdu: bytes) -> bytes:
        user = ber(0x31, ber(0xA2, ber(0x61, ber(0x30, ber(0x02, b"\x01"), ber(0xA0, apdu)))))
        parameter = bytes((0xC1, len(user))) + user
        return osi(bytes((kind, len(parameter))) + parameter)

    initiate = ber(0xBE, ber(0x28, ber(0x02, b"\x03"), ber(0xA0, ber(0xA8, ber(0x81, b"\x05")))))
    secret = ber(0x8B, b"\x52\x03\x01") + ber(0xAC, ber(0x80, password.encode())) if password else b""
    result = ber(0xA2, ber(0x02, b"\x01" if refused else b"\x00")) + ber(0xA3, ber(0xA1, ber(0x02, bytes((refused,)))))
    return ("c", session(0x0D, ber(0x60, secret, initiate))), ("d", session(0x0E, ber(0x61, result)))


def test_logons(tmp_path) -> None:
    result = read(tmp_path, *association("open-sesame"))
    assert asked(result) == {"Initiate": ("setup", 1, 0, 0)} and not result.anomalies
    assert [(row.kind, row.src, row.dst) for row in result.artifacts] == [("logon", CLIENT, DEVICE)]
    assert "open-sesame" not in str(result)
    assert acse_password(association("open-sesame")[0][1]) == "open-sesame"
    result = read(tmp_path, *association("wrong", refused=13))
    assert told(result) == [("LOW", "MMS password refused", CLIENT, DEVICE)]
    tries = [tcp(102, association(f"try{number}", refused=0 if number == 11 else 13), sport=41_000 + number, at=1.6e9 + 20 * number)
             for number in range(12)]
    result = analyze_mms(save(tmp_path, *tries), show_status=False)
    assert told(result) == [("CRITICAL", "MMS password guessing, one accepted", CLIENT, DEVICE)]


def test_what_a_device_says_it_is(tmp_path) -> None:
    result = read(
        tmp_path, mms_ask(1, ber(0x82)), mms_say(1, ber(0xA2, ber(0x80, b"ACME"), ber(0x81, b"Relay 7"), ber(0x82, b"2.1"))),
        mms_ask(2, ber(0xA1, ber(0xA0, ber(0x80, b"\x09")), ber(0xA1, ber(0x80)))),
        mms_say(2, ber(0xA1, ber(0xA0, ber(0x1A, b"LD0"), ber(0x1A, b"LD1")))),
        mms_report(ber(0xA1, ber(0x80, b"RPT")), ber(0x8A, b"LD2/LLN0$rcb01")))
    assert [(row.kind, row.detail, row.src) for row in result.artifacts] == [("device", "ACME Relay 7 2.1, domains LD0, LD1, LD2", DEVICE)]
    assert "ACME Relay 7 2.1" in render_mms_summary(result)


def test_messages_over_segments_and_several_in_one(tmp_path) -> None:
    first, second = mms_write(1, ("a", ON))[1], mms_write(2, ("b", ON))[1]
    result = read(tmp_path, ("c", first[:20]), ("c", first[20:] + second))
    assert asked(result)["Write"][1] == 2
    unit = first[7:]
    result = read(tmp_path, ("c", osi(unit[:15], last=False)), ("c", osi(unit[15:])))
    assert done(result) == [("Values written", "a: on", "no answer captured")]
    assert result.actions[0].packet == 4  # the packet that the message begins in


def test_messages_without_the_layers_between(tmp_path) -> None:
    write = ber(0xA0, ber(0x02, b"\x01"), ber(0xA5, mms_names("a"), ber(0xA0, ON)))
    result = read(tmp_path, ("c", osi(write)), ("d", osi(ber(0xA1, ber(0x02, b"\x01"), ber(0xA5, ber(0x81))))), ("c", osi(b"\x8b\x00")))
    assert asked(result) == {"Conclude": ("setup", 1, 0, 1), "Write": ("write", 1, 0, 0)}
    assert result.commands == {"Write": 1, "Write (answer)": 1, "Conclude": 1}


def test_an_answer_is_no_request(tmp_path) -> None:
    result = read(tmp_path, mms_written(1, -1), mms_got(2, ON))
    assert not result.operations and not result.actions and result.commands["Write (answer)"] == 1


def test_either_end_may_ask(tmp_path) -> None:
    result = read(tmp_path, mms_write(1, ("a", ON), side="d"), mms_written(1, -1, side="c"), mms_write(1, ("b", ON)), mms_written(1, -1))
    assert [(row.src, row.dst, row.detail) for row in result.actions] == [(DEVICE, CLIENT, "a: on"), (CLIENT, DEVICE, "b: on")]


def test_names_that_do_not_exist(tmp_path) -> None:
    said = []
    for number in range(1, 13):
        said += [mms_read(number, f"LD0/GUESS{number}$ST$x"), mms_got(number, ber(0x80, b"\x0a"))]
    result = read(tmp_path, *said)
    assert told(result) == [("MEDIUM", "MMS addresses tried in vain", CLIENT, DEVICE)]
    assert "LD0/GUESS1.x" in result.anomalies[0].description
    assert not read(tmp_path, *said[:6]).anomalies


def test_many_points_are_more_than_an_operator_switches(tmp_path) -> None:
    said = []
    for number in range(1, 22):
        said += [mms_write(number, (f"LD0/XCBR{number}$CO$Pos$Oper", order(OFF))), mms_written(number, -1)]
    assert told(read(tmp_path, *said)) == [("HIGH", "Many points switched over MMS", CLIENT, DEVICE)]


def test_only_mms_connections_count(tmp_path) -> None:
    s7 = bytes.fromhex("0300001902f080" "3201000000010008000000" "00" "f0000001000101e0")
    iccp = mms_read(1, "BELLEVUE/Bilateral_Table_ID")
    path = save(tmp_path, tcp(102, [("c", s7)], sport=40_001), tcp(102, [iccp], sport=40_002, client=OTHER),
                tcp(102, [mms_write(1, ("a", ON))], sport=40_003))
    result = analyze_mms(path, show_status=False)
    assert [(row.client, row.packets) for row in result.flows] == [(CLIENT, 1)] and asked(result) == {"Write": ("write", 1, 0, 1)}
    assert [(row.client, row.packets) for row in analyze_iccp(path, show_status=False).flows] == [(OTHER, 1)]


def test_damaged_messages_are_told_apart(tmp_path) -> None:
    result = read(tmp_path, mms_write(1, ("a", ON)), ("c", mms(b"\xa0\x03\x80\x01\x01")), ("d", bytes.fromhex("0300000d000f80a1060201009f2900")))
    assert result.commands["Damaged message"] == 1
    assert ("LOW", "Malformed MMS messages", CLIENT, DEVICE) in told(result)


def test_the_report(tmp_path) -> None:
    text = render_mms_summary(read(tmp_path, *association("pw"), mms_write(1, ("LD0/XCBR1$CO$Pos$Oper", order(ON))), mms_written(1, -1)))
    assert "MMS · talk.pcap" in text and "Points switched over MMS" in text
    assert "LD0/XCBR1.Pos: on" in text and "--creds" in text
