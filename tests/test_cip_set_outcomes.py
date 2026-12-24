"""CIP attribute writes are graded by what they changed and what the device
answered; class tables follow Wireshark's (tshark -G values) and pycomm3's.

On the Quickdraw "Change Port Configuration" capture a Set_Attribute_Single
to Ethernet Link attribute 6 was accepted, and on "Change Date" a
Set_Attribute_List to Wall Clock Time (class 0x8B, pycomm3's set_plc_time).
--enip read "no writes" over its own "2 writes"."""

from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap

from pcapper.cip import (
    CIP_CLASS_NAMES,
    CIP_SAFETY_CLASS_IDS,
    CIP_SECURITY_CLASS_IDS,
    CipSetLedger,
    analyze_cip,
)
from pcapper.enip import analyze_enip

EWS, PLC = "192.168.10.105", "192.168.10.121"


def test_class_tables_match_wireshark() -> None:
    assert CIP_CLASS_NAMES[0x0E] == "Presence Sensing" and CIP_CLASS_NAMES[0x0F] == "Parameter"
    assert CIP_CLASS_NAMES[0xF5] == "TCP/IP Interface" and CIP_CLASS_NAMES[0xF6] == "Ethernet Link"
    assert CIP_CLASS_NAMES[0x8B].startswith("Wall Clock Time") and 0x0C not in CIP_CLASS_NAMES
    # 0x43/0x44 are Time Sync and Modbus, not safety; 0x64 is vendor space.
    assert 0x43 not in CIP_SAFETY_CLASS_IDS and {0x39, 0x3A} <= CIP_SAFETY_CLASS_IDS
    assert 0x64 not in CIP_SECURITY_CLASS_IDS and 0x5D in CIP_SECURITY_CLASS_IDS


def test_ledger_grades_by_the_reply() -> None:
    ledger = CipSetLedger()
    ledger.observe(0x10, True, 0xF6, 1, 6, None, None, EWS, PLC, 1.0)
    ledger.observe(0x90, False, None, None, None, 0x00, None, PLC, EWS, 1.1)
    ledger.observe(0x04, True, 0x8B, 1, None, None, None, EWS, PLC, 2.0)
    ledger.observe(0x84, False, None, None, None, 0x0E, "Attribute not settable", PLC, EWS, 2.1)
    by_title = {a.title: a for a in ledger.anomalies()}
    net = by_title["CIP network interface reconfigured"]
    assert net.severity == "HIGH" and "Ethernet Link (class 0xF6) instance 1 attribute 6: 1 accepted" in net.description
    clock = by_title["CIP controller clock set refused"]
    assert clock.severity == "LOW" and "1 refused (Attribute not settable)" in clock.description and not clock.attack


def _encap(cip: bytes) -> bytes:
    """ENIP SendRRData (0x6F) carrying one unconnected CIP message."""
    cpf = b"\x00" * 4 + b"\x00\x00" + (2).to_bytes(2, "little") + b"\x00\x00\x00\x00" \
        + (0x00B2).to_bytes(2, "little") + len(cip).to_bytes(2, "little") + cip
    return (0x006F).to_bytes(2, "little") + len(cpf).to_bytes(2, "little") + b"\x00" * 20 + cpf


def test_both_analyzers_report_the_accepted_port_change(tmp_path: Path) -> None:
    request = _encap(bytes([0x10, 0x03, 0x20, 0xF6, 0x24, 0x01, 0x30, 0x06]) + b"\x02\x00")
    reply = _encap(bytes([0x90, 0x00, 0x00, 0x00]))
    pkts = [Ether() / IP(src=EWS, dst=PLC) / TCP(sport=50000, dport=44818, flags="PA", seq=100) / Raw(request),
            Ether() / IP(src=PLC, dst=EWS) / TCP(sport=44818, dport=50000, flags="PA", seq=900) / Raw(reply)]
    for i, pkt in enumerate(pkts):
        pkt.time = 1_700_000_000 + i
    path = tmp_path / "enip_set.pcap"
    wrpcap(str(path), pkts)
    for analysis in (analyze_enip(path, show_status=False), analyze_cip(path, show_status=False)):
        (finding,) = [a for a in analysis.anomalies if a.title == "CIP network interface reconfigured"]
        assert finding.severity == "HIGH" and "1 accepted" in finding.description
