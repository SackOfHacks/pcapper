"""ICCP (TASE.2): commands to a control centre's points, tags, transfer sets,
and what each end says about itself."""

from __future__ import annotations

from ot_talk import CLIENT, DEVICE, asked, ber, done, mms_got, mms_read, mms_write, mms_written, save, tcp, told

from pcapper.iccp import analyze_iccp
from pcapper.mms import analyze_mms
from pcapper.reporting import render_iccp_summary

HELLO = (mms_read(1, "EAST/Bilateral_Table_ID", "TASE2_Version", "Supported_Features"),
         mms_got(1, ber(0x8A, b"1.0"), ber(0xA2, ber(0x85, b"\x07\xcc"), ber(0x85, b"\x08")), ber(0x84, b"\x03\xfb\x00")))


def read(tmp_path, *said):
    return analyze_iccp(save(tmp_path, tcp(102, [*HELLO, *said])), show_status=False)


def test_a_device_is_selected_and_commanded(tmp_path) -> None:
    select = mms_read(2, "EAST/BRK1_SBO"), mms_got(2, ber(0x85, b"\x05"))
    result = read(tmp_path, *select, mms_write(3, ("EAST/BRK1", ber(0x85, b"\x01"))), mms_written(3, -1))
    assert done(result) == [("Point commanded", "EAST/BRK1: 1", "accepted")]
    assert told(result) == [("MEDIUM", "Points commanded over ICCP", CLIENT, DEVICE)]
    assert result.anomalies[0].attack == "T1692.001"
    assert asked(result) == {"Read": ("read", 1, 0, 0), "Select": ("setup", 1, 0, 0), "Command": ("control", 1, 0, 0)}
    assert told(read(tmp_path, *select)) == [("LOW", "Points armed, not switched, over ICCP", CLIENT, DEVICE)]


def test_a_real_setpoint_and_a_refusal(tmp_path) -> None:
    result = read(tmp_path, mms_write(2, ("EAST/GEN2_SP", ber(0x87, b"\x08\x42\xc8\x00\x00"))), mms_written(2, 3))
    assert done(result) == [("Point commanded", "EAST/GEN2_SP: 100", "refused (object access denied)")]
    assert told(result) == [("LOW", "Points commanded over ICCP refused", CLIENT, DEVICE)]


def test_a_tag(tmp_path) -> None:
    result = read(tmp_path, mms_write(2, ("EAST/BRK1_TAG", ber(0xA2, ber(0x84, b"\x05\x40"), ber(0x8A, b"men at work")))), mms_written(2, -1))
    assert done(result) == [("Point tagged", 'EAST/BRK1: tag 1, "men at work"', "accepted")]
    assert told(result) == [("LOW", "Points tagged over ICCP", CLIENT, DEVICE)]


def test_a_transfer_set_is_no_change(tmp_path) -> None:
    data_set = ber(0xA2, ber(0x86, b"\x01"), ber(0x8A, b"EAST"), ber(0x8A, b"STATUS_IN"))
    numbers, flags = [ber(0x85, b"\x00")] * 5, [ber(0x83, b"\x00")] * 3
    transfer_set = ber(0xA2, data_set, *numbers, ber(0x84, b"\x03\x20"), *flags, ber(0x83, b"\x01"), ber(0x85, b"\x00"))
    result = read(tmp_path, mms_write(2, ("EAST/TS0", transfer_set)), mms_written(2, -1),
                  mms_write(3, ("EAST/IM_Transfer_Set", ber(0x83, b"\x01"))), mms_written(3, -1))
    assert asked(result)["Write transfer set"] == ("setup", 2, 0, 0)
    assert not result.anomalies and not result.actions


def test_what_each_end_says_it_is(tmp_path) -> None:
    result = read(tmp_path, mms_read(1, "WEST/Next_DSTransfer_Set", side="d"), mms_got(1, ber(0xA2), side="c"))
    assert {(row.src, row.detail) for row in result.artifacts} == {
        (DEVICE, 'bilateral table "1.0", TASE.2 version 1996.8, domain EAST'), (CLIENT, "domain WEST")}
    assert "domain EAST" in render_iccp_summary(result)


def test_an_iccp_connection_is_no_other_mms(tmp_path) -> None:
    path = save(tmp_path, tcp(102, [*HELLO, mms_write(2, ("EAST/BRK1", ber(0x85, b"\x01")))]))
    result = analyze_mms(path, show_status=False)
    assert not result.protocol_packets and not result.operations and not result.anomalies


def test_other_traffic_on_the_port_is_not_iccp(tmp_path) -> None:
    path = save(tmp_path, tcp(102, [("c", b"\x03\x00\x00\x07\x02\xf0\x80")]), tcp(102, [mms_write(1, ("TASE", b"\xa5\x00"))], sport=40_001))
    result = analyze_iccp(path, show_status=False)
    assert not result.protocol_packets and not result.anomalies
