"""--threats, --mitre, --ot-commands, --compromised, --tcp and each protocol's
own report say the same about the same traffic: the same findings, graded
alike, told once."""

from __future__ import annotations


import pytest
from ot_talk import (
    bac_ask,
    bac_id,
    bac_item,
    bac_say,
    ber,
    bsap,
    c1222,
    cds_ask,
    cds_logon,
    cds_say,
    cds_tag,
    cip_ask,
    cip_path,
    cip_say,
    cip_tag,
    coap,
    dcp,
    df1,
    dlms_ask,
    dlms_say,
    dnp3_ask,
    dnp3_say,
    epl,
    ether,
    fins,
    iec104,
    knx,
    knx_bus,
    knx_tunnel,
    lon,
    mms_got,
    mms_read,
    mms_write,
    mms_written,
    mqtt_connect,
    mqtt_connected,
    mqtt_publish,
    pccc_ask,
    pccc_say,
    real,
    roc,
    save,
    slmp,
    srtp,
    tcp,
    ua_ask,
    ua_open,
    ua_results,
    ua_say,
    ua_write,
    udp,
    umas,
    xgt,
)
from opc_talk import one_client
from scapy.all import IP, TCP, UDP, Dot1Q, Ether, Raw, wrpcap  # type: ignore

from pcapper import sharedpass, utils
from pcapper.beacon import analyze_beacons
from pcapper.compromised import analyze_compromised
from pcapper.creds import CredentialHit, findings_of, logins_of
from pcapper.mitre import analyze_mitre
from pcapper.ot_commands import analyze_ot_commands
from pcapper.rocplus import crc16_modbus
from pcapper.tcp import analyze_tcp
from pcapper.threats import analyze_threats, sources

EWS, PLC = "192.168.21.220", "192.168.21.250"
T0 = 1_700_000_000.0


def _write(path, pkts, step: float | None = 0.5):
    """Write ``pkts`` (stamped ``step`` seconds apart unless None: their own
    times) and start from an empty analysis memo."""
    if step is not None:
        for index, pkt in enumerate(pkts):
            pkt.time = T0 + index * step
    wrpcap(str(path), pkts)
    utils.clear_analysis_memo()
    return path


# --- Beckhoff ADS/AMS ------------------------------------------------------------


def _ads_tag(tag: int, value: bytes) -> bytes:
    return tag.to_bytes(2, "little") + len(value).to_bytes(2, "little") + value


def _ads_udp(service: int, tags: list[bytes], response: bool = False) -> bytes:
    service |= 0x80000000 if response else 0
    return (b"\x03\x66\x14\x71" + b"\x00" * 4 + service.to_bytes(4, "little")
            + bytes([192, 168, 1, 99, 1, 1]) + (10000).to_bytes(2, "little")
            + len(tags).to_bytes(4, "little") + b"".join(tags))


def _ams(command: int, data: bytes, response: bool = False) -> bytes:
    target = bytes([5, 1, 2, 3, 1, 1]) + (851).to_bytes(2, "little")
    source = bytes([192, 168, 1, 99, 1, 1]) + (32905).to_bytes(2, "little")
    if response:
        target, source = source, target
    header = (target + source + command.to_bytes(2, "little") + (5 if response else 4).to_bytes(2, "little")
              + len(data).to_bytes(4, "little") + (0).to_bytes(4, "little") + (7).to_bytes(4, "little"))
    return b"\x00\x00" + (len(header) + len(data)).to_bytes(4, "little") + header + data


SYMBOL_HANDLE = (9, (0xF003).to_bytes(4, "little") + (0).to_bytes(4, "little") + (4).to_bytes(4, "little")
                 + (12).to_bytes(4, "little") + b"MAIN.bValve\x00")
DELETE_NOTIFICATION = (7, (0x2A).to_bytes(4, "little"))
MEMORY_WRITE = (3, (0x4020).to_bytes(4, "little") + (0).to_bytes(4, "little") + (4).to_bytes(4, "little")
                + b"\x01\x00\x00\x00")
PLC_STOP = (5, (6).to_bytes(2, "little") + (0).to_bytes(2, "little") + (0).to_bytes(4, "little"))


def _ads_capture(tmp_path, requests, *, addroute: bool = True, name: str = "ads.pcap"):
    """An engineering station registering an ADS route (its target's Windows
    credentials in clear) and sending AMS requests, each answered."""
    pkts = []
    if addroute:
        route = _ads_udp(6, [_ads_tag(12, b"EWS-PC\x00"), _ads_tag(7, bytes([192, 168, 1, 99, 1, 1])),
                             _ads_tag(13, b"Administrator\x00"), _ads_tag(2, b"Secr3t!\x00")])
        pkts.append(Ether() / IP(src=EWS, dst=PLC) / UDP(sport=50001, dport=48899) / Raw(route))
        pkts.append(Ether() / IP(src=PLC, dst=EWS) / UDP(sport=48899, dport=50001)
                    / Raw(_ads_udp(6, [_ads_tag(5, b"CX-PLC\x00")], response=True)))
    cseq, sseq = 1000, 5000
    for command, data in requests:
        request = _ams(command, data)
        pkts.append(Ether() / IP(src=EWS, dst=PLC) / TCP(sport=50123, dport=48898, flags="PA", seq=cseq, ack=sseq)
                    / Raw(request))
        cseq += len(request)
        reply = _ams(command, b"\x00\x00\x00\x00", response=True)
        pkts.append(Ether() / IP(src=PLC, dst=EWS) / TCP(sport=48898, dport=50123, flags="PA", seq=sseq, ack=cseq)
                    / Raw(reply))
        sseq += len(reply)
    return _write(tmp_path / name, pkts)


# --- one change, five reports ------------------------------------------------------


def _output(index: int, code: int = 3) -> bytes:
    """A DNP3 control relay output block."""
    return bytes((12, 1, 0x28, 1, 0, index, 0, code, 1)) + bytes(8) + b"\0"


def _mbap(pdu: bytes) -> bytes:
    return b"\0\1\0\0" + (len(pdu) + 1).to_bytes(2, "big") + b"\1" + pdu


_DM100 = b"\x82\x00\x64\x00\x00\x01"
_WRITE_COIL = _mbap(b"\5\0\3\xff\0")
_KNX_WRITE = knx_bus(0x11, 0x080, "1/2/3", small=1)
_RAIL_ORDER = b"\xfc\7\0\x5a"
_ORDERS = {
    "Modbus": tcp(502, [("c", _WRITE_COIL), ("d", _WRITE_COIL)]),
    "DNP3": tcp(20000, [dnp3_ask(1, 5, _output(7)), dnp3_say(1, _output(7))]),
    "IEC-104": tcp(2404, [("c", iec104(45, 6, (7, b"\1"))), ("d", iec104(45, 7, (7, b"\1")))]),
    "FINS": udp(9600, [fins(0x0102, _DM100 + b"\0\7"), fins(0x0102, end=0)]),
    "CIP": tcp(44818, [cip_ask(7, cip_path(0x8E)), cip_say(7), cip_ask(0x4D, cip_tag("Pump"), b"\xc4\0\1\0" + bytes(4), number=2),
                       cip_say(0x4D, number=2)]),
    "MMS": tcp(102, [mms_write(1, ("LD0/GGIO1$SP$Speed$setVal", b"\x85\1\7")), mms_written(1, -1)]),
    "OPC UA": tcp(4840, [*ua_open(), ua_ask("Write", ua_write(("ns=2;s=Speed", 72.5))), ua_say("Write", ua_results(0))]),
    "BACnet": udp(47808, [bac_ask(15, bac_id(1, 3, 0) + bac_item(real(72.5), priority=8)), bac_say(15)], sport=47808),
    "Modicon UMAS": tcp(502, [("c", umas(0x41, b"\xff\0")), ("d", umas(0xFE))]),
    "PROFINET": ether(0x8892, [("c", dcp(4, (2, 2, b"\0\1pump-7"))), ("d", dcp(4, (5, 4, b"\2\2\0"), answer=True))]),
    "MELSEC": tcp(5007, [slmp(0x1401, b"\x64\0\0\xa8\1\0\7\0"), slmp(0, end=0)]),
    "CODESYS": tcp(11740, [*cds_logon("engineer"), cds_ask(2, 17, cds_tag(1, b"Application\0")), cds_say(2, 17)]),
    "GE SRTP": tcp(18245, [("c", bytes(56)), ("d", b"\1".ljust(56, b"\0")), srtp(0x40), srtp(0x40, answer=True)]),
    "PCWorx": tcp(41100, [("c", b"\1\0\2\0\0\0\0\0\1\0\7\0\0\0\0\0"), ("d", b"\1\0\2\0\0\0\0\0\1\0\7\0\0\0\0\0")]),
    "ProConOS": tcp(20547, [(side, bytes.fromhex("cc010001400e00004c07")) for side in "cd"]),
    "DF1": tcp(2001, [("c", df1(0xAA, bytes((4, 7, 0x89, 0, 0)) + b"\5\0\6\0")), ("d", df1(0, command=0x4F, to=0, by=1))]),
    "OPC Classic": [packet for conversation in one_client() for packet in conversation],
    "MQTT": tcp(1883, [mqtt_connect(), mqtt_connected(), mqtt_publish("spBv1.0/plant/DCMD/edge1/pump7", b"\x08\5\x12\7\x0a\3Run\x70\1")]),
    "CoAP": udp(5683, [("c", coap(0.03, "/light", b"on")), ("d", coap(2.04, kind=2))]),
    "C12.22": tcp(1153, [("c", c1222(b"\x40\0\x34\0\1\7\0", number=2)), ("d", c1222(b"\0", answers=2))]),
    "DLMS/COSEM": udp(4059, [dlms_ask(0xC3, 70, "0.0.96.3.10.255", 1, b"\1\x0f\0"), dlms_say(0xC7, b"\0")]),
    "KNXnet/IP": udp(3671, [("c", knx_tunnel(_KNX_WRITE)), ("d", knx(0x0421, b"\4\1\0\0")),
                            ("d", knx_tunnel(knx_bus(0x2E, 0x080, "1/2/3", small=1)))]),
    "LonTalk": udp(1628, [("c", lon(1, 0, 7, b"\x6c\2")), ("d", lon(1, 2, 7, b"\x2c", by=41, to=42))]),
    "POWERLINK": ether(0x88AB, [("c", epl(6, 17, 240, b"\4\x28"))]),
    "ROC Plus": udp(4000, [("c", roc(181, b"\1\x5b\0\x1a\1")), ("d", roc(181, to=b"\1\0", by=b"\1\2"))]),
    "XGT FEnet": tcp(2004, [xgt(0x58, b"%PW0", b"\1\0"), xgt(0x59)]),
    "BSAP": udp(1234, [bsap(b"\x84\x0f\1Pump.\0\x09"), bsap(b"\0", answer=True)], sport=1234),
    "Genisys": tcp(10001, [("c", _RAIL_ORDER + crc16_modbus(_RAIL_ORDER).to_bytes(2, "little") + b"\xf6"), ("d", b"\xf1\7\xf6")]),
    "Crimson V3": tcp(789, [("c", bytes.fromhex("000e01021200000000000004") + b"data"), ("d", bytes.fromhex("000401020100"))]),
    # One protocol within another: the upper one tells it, alone.
    "CIP (PCCC)": tcp(44818, [pccc_ask(0x80, b"\6"), pccc_say()]),
    "ICCP/TASE.2": tcp(102, [mms_read(1, "EAST/Bilateral_Table_ID", "TASE2_Version", "Supported_Features"),
                             mms_got(1, b"\x8a\1A", ber(0xA2, b"\x85\2\7\xcc", b"\x85\1\x08"), b"\x84\3\4\xf0\0"),
                             mms_write(2, ("EAST/GEN2_SP", b"\x87\5\x08\x42\xc8\0\0")), mms_written(2, -1)]),
}


@pytest.mark.parametrize("case", _ORDERS)
def test_every_report_tells_a_change_alike(tmp_path, case: str) -> None:
    path, name = save(tmp_path, _ORDERS[case]), case.partition(" (")[0]
    (source,) = [item for item in sources() if item.name == name]
    own = source.analyze(path, show_status=False)

    def graded(anomalies) -> list[tuple[object, ...]]:
        return sorted((row.severity.lower().replace("medium", "warning"), row.title, row.src, row.dst) for row in anomalies)

    findings, changes = graded(own.anomalies), graded(row for row in own.anomalies if row.attack)  # type: ignore[attr-defined]
    assert changes and own.actions  # type: ignore[attr-defined]

    def rows(detections, protocol: str = name) -> list[tuple[object, ...]]:
        return sorted((row["severity"], row["summary"], row["src"], row["dst"]) for row in detections if row["source"] == protocol)

    threats, commands = analyze_threats(path, show_status=False), analyze_ot_commands(path, show_status=False)
    assert len(threats.detections) == len(findings)
    assert rows(threats.detections) == findings and rows(commands.detections) == changes  # a weakness is no command
    assert [(row.action, row.detail, row.outcome) for row in commands.actions] == [
        (row.action, row.detail, row.outcome) for row in own.actions]  # type: ignore[attr-defined]
    techniques = {str(row["attack"]).split()[0] for row in threats.detections if row.get("attack")}
    assert techniques and techniques == {use.technique_id for use in analyze_mitre(path, show_status=False).uses}
    # Somebody at work on a controller isn't a compromised host.
    assert not analyze_compromised(path, show_status=False).compromised_hosts


def test_a_route_with_a_windows_logon(tmp_path) -> None:
    """Reading a symbol's handle and forgetting a notification change nothing."""
    capture = _ads_capture(tmp_path, [SYMBOL_HANDLE, DELETE_NOTIFICATION])
    (row,) = [row for row in analyze_threats(capture, show_status=False).detections if row["source"] == "ADS/AMS"]
    assert (row["severity"], row["summary"], row["attack"]) == ("high", "Route added to a TwinCAT device", "T0859")
    assert row["details"] == "EWS-PC, logon of 'Administrator' in clear; accepted"
    commands = analyze_ot_commands(capture, show_status=False)
    assert dict(commands.command_counts) == {"ADS/AMS:AddRoute": 1} and [row["severity"] for row in commands.detections] == ["high"]
    (use,) = [use for use in analyze_mitre(capture, show_status=False).uses if use.technique_id == "T0859"]
    assert use.tactics == ("Persistence", "Lateral Movement")


def test_a_stop_and_a_write_over_ads(tmp_path) -> None:
    capture = _ads_capture(tmp_path, [MEMORY_WRITE, PLC_STOP], addroute=False, name="ads_stop.pcap")
    expected = [("high", "Controller stopped over ADS"), ("warning", "Values written over ADS")]
    for report in (analyze_threats, analyze_ot_commands):
        assert [(row["severity"], row["summary"]) for row in report(capture, show_status=False).detections] == expected


# --- logons ----------------------------------------------------------------------------


def _ftp_root_capture(tmp_path):
    client, server = "10.10.5.20", "10.10.5.5"
    pkts, cseq, sseq = [], 1000, 9000
    for from_client, data in ((False, b"220 ProFTPD Server ready\r\n"), (True, b"USER root\r\n"),
                              (False, b"331 Password required for root\r\n"), (True, b"PASS Toor2024!\r\n"),
                              (False, b"230 User root logged in\r\n"), (True, b"QUIT\r\n")):
        if from_client:
            pkts.append(Ether() / IP(src=client, dst=server) / TCP(sport=51515, dport=21, flags="PA", seq=cseq, ack=sseq)
                        / Raw(data))
            cseq += len(data)
        else:
            pkts.append(Ether() / IP(src=server, dst=client) / TCP(sport=21, dport=51515, flags="PA", seq=sseq, ack=cseq)
                        / Raw(data))
            sseq += len(data)
    return _write(tmp_path / "ftp_root.pcap", pkts, step=0.3)


def test_ftp_root_login_is_a_critical_exposure(tmp_path) -> None:
    capture = _ftp_root_capture(tmp_path)
    (creds,) = analyze_threats(capture, show_status=False).detections
    assert (creds["severity"], creds["summary"]) == ("critical", "Privileged password in clear text")
    assert str(creds["details"]).startswith("root by FTP")
    assert [(use.technique_id, use.findings[0].source) for use in analyze_mitre(capture, show_status=False).uses] == [("T1040", "Credentials")]


# --- B1: analyzers --threats never ran ---------------------------------------------


def test_vlan_hopping_reaches_threats_without_dissecting_the_capture(tmp_path) -> None:
    """The VLAN analysis never ran under --threats (nor --overview): a HIGH
    double-tagging finding gave zero threat detections. It now runs over the
    tagged frames the threat pass collects, and the pass still reads only
    lightweight records."""
    pkts = [
        Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff") / Dot1Q(vlan=1) / Dot1Q(vlan=20)
        / IP(src="10.1.1.66", dst="10.20.0.5") / UDP(sport=40000 + i, dport=161) / Raw(b"\x30\x00")
        for i in range(8)
    ]
    capture = _write(tmp_path / "vlan.pcap", pkts, step=0.2)
    vlan = [d for d in analyze_threats(capture, show_status=False).detections if d["source"] == "VLAN"]
    assert [(row["severity"], row["summary"]) for row in vlan] == [("high", "VLAN hopping by a double tag")]
    reads = sharedpass.discover(capture, [(analyze_threats, (), {})]).reads
    assert reads and "packets" not in reads


def test_protocol_analyses_find_the_same_from_disk_and_memory(tmp_path, monkeypatch) -> None:
    """Read from disk, the VLAN, SSDP, NTP and TeamViewer analyses run over the
    packets the threat pass kept (each a superset of what the analyzer
    accepts); held in memory, over the whole capture. Same report."""
    from pcapper import pcap_cache

    monkeypatch.setenv("PCAPPER_CACHE_ENABLED", "0")
    scanner = "10.0.0.7"
    search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n"
    pkts = [Ether() / IP(src=scanner, dst="239.255.255.250") / UDP(sport=50000 + i, dport=1900) / Raw(search) for i in range(45)]
    pkts += [Ether() / IP(src="93.184.216.34", dst="10.0.0.9") / UDP(sport=50000, dport=1900) / Raw(search)]
    pkts += [Ether() / IP(src=scanner, dst="10.0.0.9") / UDP(sport=40123, dport=123) / Raw(bytes([0x17, 0, 3, 0x2A]) + b"\x00" * 4)
             for _ in range(3)]
    pkts += [Ether() / IP(src=scanner, dst="10.0.0.20") / TCP(sport=50555, dport=5938, flags="PA", seq=1) / Raw(b"\x17\x24\x10\x04")]
    pkts += [Ether() / Dot1Q(vlan=1) / Dot1Q(vlan=30) / IP(src=scanner, dst="10.30.0.5") / UDP(sport=40000, dport=161) / Raw(b"\x30\x00")]
    capture = _write(tmp_path / "protocols.pcap", pkts, step=0.1)
    pcap_cache._PACKET_CACHE.clear()
    from_disk = analyze_threats(capture, show_status=False)
    packets, meta = pcap_cache.load_packets(capture, show_status=False)
    utils.clear_analysis_memo()
    in_memory = analyze_threats(capture, show_status=False, packets=packets, meta=meta)
    assert repr(from_disk) == repr(in_memory)
    summaries = {(d["source"], d["summary"]) for d in from_disk.detections}
    assert {("NTP", "Monlist asked for"), ("VLAN", "VLAN hopping by a double tag")} <= summaries and "SSDP" in {source for source, _ in summaries}


# --- B2: credential grading ---------------------------------------------------------


def _hit(user: str | None, secret: str | None, *, dst: str = "10.0.0.5", kind: str = "FTP Login", pkt: int = 1):
    return CredentialHit(packet_number=pkt, ts=None, src_ip="10.0.0.9", dst_ip=dst, src_port=50000, dst_port=21,
                         protocol="FTP", kind=kind, username=user, secret=secret, evidence=f"{kind} line")


def test_credentials_are_graded_by_risk_not_count() -> None:
    def worst(*hits: CredentialHit) -> object:
        return findings_of(logins_of(hits))[0]["severity"]

    assert worst(*(_hit("bob", "pw12", pkt=i) for i in range(25))) == "warning"
    assert worst(_hit("Administrator", "Secr3t!")) == "critical"
    assert worst(_hit("bob", "pw12", dst="93.184.216.34")) == "critical"
    assert worst(_hit("bob", "aa:bb", kind="NetNTLMv2 Hash")) == "low"


# --- B3/B4: OT polling ----------------------------------------------------------------


def _modbus(response: bool, tid: int) -> bytes:
    pdu = bytes([3, 4, 0, 1, 0, 2]) if response else bytes([3, 0, 0, 0, 2])
    return tid.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu


def _polling_capture(tmp_path):
    """Two HMIs polling a PLC every 5 s: one over ADS (ReadState), one over
    Modbus (Read Holding Registers). Identical cadence, identical role."""
    pkts = []

    def session(client, server, sport, dport, maker, offset):
        cseq, sseq = 1000, 7000
        for i in range(40):
            request, reply = maker(False, i + 1), maker(True, i + 1)
            req = Ether() / IP(src=client, dst=server) / TCP(sport=sport, dport=dport, flags="PA", seq=cseq, ack=sseq) / Raw(request)
            req.time = T0 + offset + i * 5.0
            rsp = Ether() / IP(src=server, dst=client) / TCP(sport=dport, dport=sport, flags="PA", seq=sseq, ack=cseq + len(request)) / Raw(reply)
            rsp.time = req.time + 0.004
            cseq += len(request)
            sseq += len(reply)
            pkts.extend([req, rsp])

    session("10.20.0.10", "10.20.0.50", 50200, 48898,
            lambda reply, _i: _ams(4, b"\x00\x00\x00\x00\x05\x00\x00\x00" if reply else b"", response=reply), 1.0)
    session("10.20.0.11", "10.20.0.51", 50300, 502, _modbus, 1.5)
    pkts.sort(key=lambda p: float(p.time))
    return _write(tmp_path / "polling.pcap", pkts, step=None)


def test_ads_polling_is_baseline_like_modbus_polling(tmp_path) -> None:
    """ADS polling every 5 s was HIGH beaconing in --compromised and --tcp
    (its port missing from the OT table) while identical Modbus polling was
    baseline."""
    capture = _polling_capture(tmp_path)
    beacons = analyze_beacons(capture, show_status=False)
    assert {b.port: b.expected for b in beacons.beacons} == {48898: "ADS/AMS polling", 502: "Modbus polling"}
    assert beacons.detections == [] and analyze_tcp(capture, show_status=False).detections == []
    assert not analyze_threats(capture, show_status=False).detections
    assert not analyze_mitre(capture, show_status=False).uses
    compromised = analyze_compromised(capture, show_status=False)
    assert compromised.compromised_hosts == compromised.single_signs == []


# --- C1/C2/C3: one classification and one grade for OT commands -------------------


# --- C4/C5: protocols --ot-commands left out ------------------------------------------
