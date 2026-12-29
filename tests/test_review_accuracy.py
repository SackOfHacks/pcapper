"""What the reports claim, held to what is on the wire: names, counts and
verdicts a hand review of real captures found wrong."""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from pcapper import cip_names
from pcapper.creds import credential_material
from pcapper.industrial_helpers import tpkt_carries
from pcapper.mms import analyze_mms
from pcapper.openvpn import is_openvpn_tcp_control
from pcapper.ot_commands import analyze_ot_commands
from pcapper.port_heuristics import _modbus_frame
from pcapper.reporting import _style as st
from pcapper.s7 import analyze_s7
from pcapper.wlan import _eapol_message

A, B = "10.0.0.5", "10.0.0.9"
DATA = Path(__file__).parent / "data"


def _seg(src, dst, sport, dport, flags="PA", seq=1, ack=1, data=b""):
    return Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / Raw(data)


def _save(tmp_path, name, packets):
    path = tmp_path / name
    for i, pkt in enumerate(packets):
        pkt.time = 1_600_000_000 + i / 10
    wrpcap(str(path), packets)
    return path


# -- CIP ---------------------------------------------------------------------
def test_a_cip_service_is_named_by_the_object_it_addresses() -> None:
    assert cip_names.service_name(0x4E, 0x06) == "Forward_Close" and cip_names.service_name(0x4E, None) == "Read_Modify_Write_Tag"
    assert cip_names.service_name(0x4B, 0x67) == "Execute_PCCC" and cip_names.service_name(0x07, 0x8E) == cip_names.service_name(0x07, 0x01) == "Stop"
    assert cip_names.service_kind(0x4D, None) == "write" and cip_names.service_kind(0x4D, 0x6C) != "write"


# -- S7 ----------------------------------------------------------------------
# -- tcp/102: S7 and MMS share it --------------------------------------------
S7_CONNECT = bytes.fromhex("0300001611e00000000100c1020100c2020102c0010a")
S7_STOP = bytes.fromhex("0300002102f0803201000001000010000029000000000009505f50524f4752414d")
MMS_CONNECT = bytes.fromhex("0300001611e00000000200c1020001c2020001c0010a")
MMS_WRITE = bytes.fromhex("0300000f02f080" "a006020101a50100")


def _port_102(tmp_path):
    return _save(tmp_path, "p102.pcap", [
        _seg(A, B, 50000, 102, data=S7_CONNECT), _seg(A, B, 50001, 102, data=MMS_CONNECT),
        _seg(A, B, 50000, 102, seq=1 + len(S7_CONNECT), data=S7_STOP),
        _seg(A, B, 50001, 102, seq=1 + len(MMS_CONNECT), data=MMS_WRITE),
        _seg(A, B, 50002, 102, "A", 7, data=b"\x00")])  # a keep-alive


def test_a_connection_on_port_102_is_s7_or_mms_not_both(tmp_path) -> None:
    path = _port_102(tmp_path)
    s7, mms = analyze_s7(path, show_status=False), analyze_mms(path, show_status=False)
    assert [act.action for act in s7.actions] == ["Controller stopped"] and s7.protocol_packets == 3
    assert list(mms.client_ips) == [A] and mms.protocol_packets == 2 and not mms.actions
    assert not s7.errors


@pytest.mark.parametrize("payload,carries", [
    (S7_STOP, "S7"), (S7_CONNECT, ""), (MMS_WRITE, "OSI"), (b"GET / HTTP/1.1\r\n", ""),
    (bytes.fromhex("0300001a02f080" "7201000b" "3100000542000000020000000000000000"), "S7"),
    (bytes.fromhex("0300000d02f080" "010001006100"), "OSI"), (bytes.fromhex("0300000d02f080" "0a77aabbccdd"), ""),
])
def test_what_a_tpkt_connection_carries(payload, carries) -> None:
    assert tpkt_carries(payload) == carries


def test_fast_ot_commands_reads_what_the_full_report_reads(tmp_path) -> None:
    for path in (_port_102(tmp_path), DATA / "modbus.pcap", DATA / "mixed.pcap"):
        full = analyze_ot_commands(path, show_status=False)
        fast = analyze_ot_commands(path, show_status=False, fast=True)
        assert fast.fast_mode and fast.actions == full.actions and fast.command_counts == full.command_counts


def _udp(src, dst, data):
    from scapy.layers.inet import UDP

    return Ether() / IP(src=src, dst=dst) / UDP(sport=47808, dport=47808) / Raw(bytes.fromhex(data))


# -- who, where, what kind of text -------------------------------------------
def test_analyzer_records_become_one_flow_column() -> None:
    lines = st.records([{"src": A, "sport": 1234, "dst": B, "dport": 80, "dscp": 46, "packets": 12345}])
    assert "FLOW" in lines[0] and "DSCP" in lines[0]
    assert f"{A}:1234 -> {B}:80" in lines[1] and "12,345" in lines[1]


# -- protocol guesses --------------------------------------------------------
def test_active_directory_ldap_is_not_modbus() -> None:
    assert not _modbus_frame(bytes.fromhex("3084000000100201016684000000070401000a01000400"), len(bytes.fromhex("3084000000100201016684000000070401000a01000400")))
    assert _modbus_frame(bytes.fromhex("000100000006010300000001"), len(bytes.fromhex("000100000006010300000001")))


def test_openvpn_over_tcp_needs_whole_frames() -> None:
    assert not is_openvpn_tcp_control(b"\x00\x0e\x38" + b"\x01" * 60)


# -- credentials and indicators ----------------------------------------------
def test_credential_material() -> None:
    hit = lambda kind, secret=None, evidence="": SimpleNamespace(kind=kind, secret=secret, evidence=evidence)  # noqa: E731
    assert credential_material(hit("NTLM Challenge Response", "ab")) == "offline-guessable"
    assert credential_material(hit("NTLM Authenticate User")) == "account name"
    assert credential_material(hit("HTTP Basic", "pw")) == "cleartext"


# -- Wi-Fi -------------------------------------------------------------------
@pytest.mark.parametrize("info,nonce,message", [(0x008A, 1, 1), (0x010A, 1, 2), (0x13CA, 1, 3), (0x030A, 0, 4), (0x1382, 1, 0)])
def test_eapol_messages(info, nonce, message) -> None:
    frame = b"\x02\x03\x00\x5f\x02" + struct.pack(">HH", info, 16) + bytes(8) + bytes([nonce]) * 32 + bytes(50)
    assert _eapol_message(frame) == message


# -- the style helpers -------------------------------------------------------
@pytest.fixture
def default_view():
    st.set_verbose(False) if hasattr(st, "set_verbose") else None


def test_escape_bytes_in_packet_text_do_not_break_the_cut(default_view) -> None:
    assert st.visible_len(st.cut("\x1b" * 5 + "a" * 300, 40)) <= 40
    line = st.table(["Body"], [["\x14\x95" * 200]], widths=(60,))[1]
    assert "\x14" not in line and st.visible_len(line) <= 70


def test_nested_values_are_written_as_text() -> None:
    for text in (st.plain({"a": 1, "b": [1, 2]}), st.plain(b"abc")):
        assert "{" not in text and "b'" not in text


def test_a_dropped_date_moves_to_the_section_title(default_view) -> None:
    rows = [[f"2020-07-19T13:14:4{i}Z", "x" * 60, "y" * 60] for i in range(3)]
    rep = st.Report("Demo", "demo.pcap")
    rep.section("Files", st.table(["Time", "One", "Two"], rows) + ["  note"])
    text = rep.render()
    assert "Files · 2020-07-19" in text and "13:14:41Z" in text and "2020-07-19T13" not in text
    rows[0][0] = "2020-07-18T13:14:40Z"  # two days: every row keeps its own
    assert getattr(st.table(["Time", "One", "Two"], rows), "day", "") == ""
