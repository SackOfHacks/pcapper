"""What ``--creds``, ``--overview`` and a flag of its own make of the protocols
that :mod:`pcapper.ot_extra` lists."""

from __future__ import annotations

import sys

from ot_talk import roc
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap  # type: ignore

from pcapper import cli
from pcapper.overview import analyze_overview

A, B = "192.168.21.220", "192.168.21.250"


def _udp(path, frames, sport=40000, dport=3671):
    pkts = []
    for i, (reply, data) in enumerate(frames):
        s, d, sp, dp = (B, A, dport, sport) if reply else (A, B, sport, dport)
        pkt = Ether() / IP(src=s, dst=d) / UDP(sport=sp, dport=dp) / Raw(data)
        pkt.time = 1_700_000_000 + i * 0.01
        pkts.append(pkt)
    wrpcap(str(path), pkts)


def _tcp(path, frames, dport, sport=50000):
    pkts, cseq, sseq = [], 1, 1
    for i, (reply, data) in enumerate(frames):
        if reply:
            pkt = Ether() / IP(src=B, dst=A) / TCP(sport=dport, dport=sport, seq=sseq, flags="PA") / Raw(data)
            sseq += len(data)
        else:
            pkt = Ether() / IP(src=A, dst=B) / TCP(sport=sport, dport=dport, seq=cseq, flags="PA") / Raw(data)
            cseq += len(data)
        pkt.time = 1_700_000_000 + i * 0.01
        pkts.append(pkt)
    wrpcap(str(path), pkts)


# --- Beckhoff ADS -------------------------------------------------------------------------


def _ads_addroute() -> bytes:
    def tag(tid, value):
        return tid.to_bytes(2, "little") + len(value).to_bytes(2, "little") + value
    tags = tag(12, b"EWS-PC\x00") + tag(7, bytes([192, 168, 1, 99, 1, 1])) + tag(13, b"Administrator\x00") + tag(2, b"1\x00")
    return b"\x03\x66\x14\x71" + b"\x00" * 4 + (6).to_bytes(4, "little") + bytes([192, 168, 1, 99, 1, 1]) + (10000).to_bytes(2, "little") + (4).to_bytes(4, "little") + tags


# --- DLMS/COSEM ----------------------------------------------------------------------------


def _dlms(apdu: bytes) -> bytes:
    return b"\x00\x01\x00\x10\x00\x01" + len(apdu).to_bytes(2, "big") + apdu


# --- ANSI C12.22 ------------------------------------------------------------------------------


def _c1222(service: bytes, control: int = 0x80) -> bytes:
    epsem = bytes([control, len(service)]) + service
    user = bytes([0x28, len(epsem) + 2, 0x81, len(epsem)]) + epsem
    body = bytes([0xBE, len(user)]) + user
    return bytes([0x60, len(body)]) + body


# --- --creds reports the logons these analyzers recover ----------------------------------


def test_creds_reports_the_ot_logons(tmp_path) -> None:
    """--overview listed a TwinCAT AddRoute's Windows logon as a HIGH finding
    while --creds reported no cleartext credentials. --creds now recovers the
    ADS, C12.22, DLMS and ROC Plus logons with the analyzers' own parsers, on
    any port the analyzers match: the ROC Plus login is on a moved port, behind
    another frame in the same segment."""
    from pcapper.creds import analyze_creds

    login = roc(17, b"OP1" + (13330).to_bytes(2, "little") + b"\x01")
    captures = {
        "ads": (_udp, [(False, _ads_addroute())], {"dport": 48899}),
        "roc": (_tcp, [(False, roc(6, b"\x00" * 10) + login)], {"dport": 12345}),
        "dlms": (_tcp, [(False, _dlms(bytes([0x60, 0x0C, 0xAC, 0x0A, 0x80, 0x08]) + b"12345678"))], {"dport": 4059}),
        "c1222": (_tcp, [(False, _c1222(b"\x50" + (7).to_bytes(2, "big") + b"meteruser\x00")),
                         (False, _c1222(b"\x51" + b"password1234".ljust(20, b"\x00")))], {"dport": 1153}),
    }
    expected = {
        "ads": [("ADS/AMS", "ADS AddRoute Credential", "Administrator", "1")],
        "roc": [("ROC Plus", "ROC Plus Login Credential", "OP1", "13330")],
        "dlms": [("DLMS/COSEM", "DLMS LLS Password", None, "12345678")],
        "c1222": [("C12.22", "C12.22 Logon User", "meteruser", None),
                  ("C12.22", "C12.22 Security Password", None, "password1234")],
    }
    for name, (write, frames, ports) in captures.items():
        capture = tmp_path / f"{name}.pcap"
        write(capture, frames, **ports)
        hits = analyze_creds(capture, show_status=False).hits
        assert [(h.protocol, h.kind, h.username, h.secret) for h in hits] == expected[name], name


# --- wiring ----------------------------------------------------------------------------------------


def test_flag_and_overview_wiring(tmp_path, monkeypatch, capfd) -> None:
    capture = tmp_path / "roc.pcap"
    _udp(capture, [(False, roc(17, b"OP1\x12\x34\x01")), (True, roc(17, b""))] * 2, dport=4000)
    monkeypatch.setattr(sys, "argv", ["pcapper", str(capture), "--rocplus"])
    assert cli.main() == 0
    assert "ROC PLUS · roc.pcap" in capfd.readouterr().out
    overview = analyze_overview(capture, show_status=False)
    assert "ROC Plus" in overview.ot_protocols
