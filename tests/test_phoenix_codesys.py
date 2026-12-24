"""PC WORX, ProConOS and CODESYS frames as the public tools send them.

* Metasploit phoenix_command: ILC 15x/17x START/STOP over ADE Remoting on
  TCP 41100 (ILC 39x use ProConOS on 20547).
* Redpoint proconos-info: the read-project probe returns names and a
  "Project Source Code: Exist" status -- fingerprinting, not logic.
* Redpoint codesys-v2-discover: the V2 device-info request on TCP 1200,
  and the reply's OS name, OS type and product at offsets 64, 96 and 128.
"""

from __future__ import annotations

from scapy.all import IP, TCP, Ether, Raw, wrpcap

from pcapper.codesys import analyze_codesys
from pcapper.pcworx import analyze_pcworx
from pcapper.prconos import _detect_anomalies as proconos_anomalies
from pcapper.prconos import _parse_commands as proconos_commands

EWS, PLC = "10.20.0.5", "10.20.0.50"
# phoenix_command.rb, verbatim
ADE_START = b"\x01\x00\x02\x00\x00\x00\x02\x00\x01\x00\x06\x00\x00\x00\x00\x00\x01\x00"
ADE_STOP = b"\x01\x00\x02\x00\x00\x00\x00\x00\x01\x00\x07\x00\x00\x00\x00\x00"
ADE_STATE = b"\x01\x00\x02\x00\x00\x00\x08\x00\x03\x00\x03\x00\x00\x00\x00\x00\x02\x00\x00\x00\x02\x40\x0b\x40"


def _capture(tmp_path, segments: list[tuple[bool, int, bytes]]):
    """(to the PLC?, PLC port, payload) segments, sequence numbers advancing."""
    pkts, seq = [], {True: 1000, False: 9000}
    for i, (to_plc, port, data) in enumerate(segments):
        ends = (EWS, PLC, 50000, port) if to_plc else (PLC, EWS, port, 50000)
        pkt = Ether() / IP(src=ends[0], dst=ends[1]) / TCP(sport=ends[2], dport=ends[3], flags="PA",
                                                          seq=seq[to_plc]) / Raw(data)
        seq[to_plc] += len(data)
        pkt.time = 1_700_000_000 + i
        pkts.append(pkt)
    path = tmp_path / "ot.pcap"
    wrpcap(str(path), pkts)
    return path


def test_pcworx_cpu_stop_and_start_on_41100(tmp_path) -> None:
    path = _capture(tmp_path, [(True, 41100, ADE_STATE), (True, 41100, ADE_STOP), (True, 41100, ADE_START),
                               (False, 41100, ADE_STOP)])  # a reply echoing the call is not a command
    result = analyze_pcworx(path, show_status=False)
    assert result.commands["ADE: Stop CPU"] == 2 and result.commands["ADE: Start CPU (cold)"] == 1
    assert result.commands["ADE: Read"] == 1
    stops = [a for a in result.anomalies if a.title == "PCWorx CPU Start/Stop"]
    assert {a.severity for a in stops} == {"HIGH"} and all(a.dst == PLC for a in stops)
    assert {a.description.split(" sent")[0] for a in stops} == {"Stop CPU", "Start CPU (cold)"}


def test_proconos_project_read_is_fingerprinting_not_logic_upload() -> None:
    probe = bytes.fromhex("cc01000b4002000047ee")
    (anomaly,) = proconos_anomalies(probe, EWS, PLC, 1.0, proconos_commands(probe))
    assert (anomaly.severity, anomaly.title) == ("MEDIUM", "ProConOS Project Information Read")
    assert anomaly.attack == "T0888 Remote System Information Discovery"


def test_codesys_v2_device_info_on_1200(tmp_path) -> None:
    reply = bytearray(b"\xbb\xbb" + b"\x00" * 158)
    for offset, text in ((64, b"Windows"), (96, b"CE"), (128, b"CoDeSys SP RTE")):
        reply[offset:offset + len(text)] = text
    path = _capture(tmp_path, [(True, 1200, bytes.fromhex("bbbb0100000001")), (False, 1200, bytes(reply))])
    result = analyze_codesys(path, show_status=False)
    assert result.commands["CODESYS V2 Device Info Request"] == 1
    assert result.commands["CODESYS V2 Device Info Reply"] == 1
    assert any(a.kind == "codesys_v2_device" and a.detail == "Windows CE / CoDeSys SP RTE" for a in result.artifacts)
    (ident,) = [a for a in result.anomalies if a.title == "CODESYS V2 Device Identification"]
    assert ident.severity == "MEDIUM" and ident.src == EWS


def test_codesys_keywords_in_unframed_bytes_raise_no_high_finding(tmp_path) -> None:
    path = _capture(tmp_path, [(True, 2455, b"please stop the download and reset")])
    result = analyze_codesys(path, show_status=False)
    assert result.commands["CODESYS Stop"] == 1  # still a label in the Commands table
    assert not [a for a in result.anomalies if a.severity == "HIGH"]
