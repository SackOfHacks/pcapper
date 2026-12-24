"""The triage rollups say what happened, not what a heuristic's keyword said.

On a Hancitor capture --mitre led with "Impact: Network Denial of Service"
and listed "Active Scanning" and "Exfiltration", all false:
- the victim retrying a dead C2 on port 80 363 times in 17 minutes was a
  HIGH "connection probing" and a "SYN flood";
- 600-byte C2 check-in POSTs were "upload/exfil indicators";
- every HTTP finding carried the capture's busiest hosts as evidence, so an
  Adobe updater and an OCSP responder got the C2 role.
"""

from __future__ import annotations

import pytest

pytest.importorskip("scapy")

from scapy.all import IP, TCP, Ether, wrpcap  # noqa: E402

from pcapper.tcp import analyze_tcp  # noqa: E402
from pcapper.utils import clear_analysis_memo  # noqa: E402


def _syns(tmp_path, count: int, spacing: float, sources: int = 1):
    packets = []
    for k in range(count):
        src = f"10.0.0.{101 + (k % sources)}"
        pkt = Ether() / IP(src=src, dst="92.62.115.177") / TCP(sport=40000 + k % 20000, dport=80, flags="S", seq=k)
        pkt.time = 1_700_000_000 + k * spacing
        packets.append(pkt)
    path = tmp_path / "syns.pcap"
    wrpcap(str(path), packets)
    clear_analysis_memo()
    return analyze_tcp(path, show_status=False)


def _summaries(summary) -> dict[str, dict]:
    return {str(d.get("summary")): d for d in summary.detections}


def test_a_dead_service_retried_is_not_probing_or_a_flood(tmp_path) -> None:
    found = _summaries(_syns(tmp_path, 363, 2.8))  # 363 SYNs over 17 minutes
    assert "Connections retried to a closed or silent service" in found
    retried = found["Connections retried to a closed or silent service"]
    assert retried["severity"] == "warning" and "10.0.0.101 -> 92.62.115.177:80" in retried["details"]
    assert "Potential TCP SYN flood" not in found
    assert not any("probing" in name for name in found)


def test_a_flood_is_a_rate_or_many_sources(tmp_path) -> None:
    found = _summaries(_syns(tmp_path, 400, 0.001))  # 400 SYNs in under half a second
    assert found["Potential TCP SYN flood"]["severity"] == "high"
    distributed = _summaries(_syns(tmp_path, 400, 2.0, sources=40))
    assert "Potential TCP SYN flood" in distributed


def test_timeline_tags_say_what_the_event_says() -> None:
    """Every ARP was "Recon", SMB/RPC "Lateral", DNS "Discovery", and "c2"
    inside a MAC address made an ARP reply "C2"."""
    from pcapper.reporting.timeline import _event_tags
    from pcapper.timeline import TimelineEvent

    def tags(category: str, summary: str, details: str) -> list[str]:
        return _event_tags(TimelineEvent(ts=0.0, category=category, summary=summary, details=details))

    assert tags("ARP", "ARP reply", "10.0.0.2 -> 10.0.0.101 | src-mac a4:1f:72:c2:09:6a") == []
    assert tags("RPC", "RPC bind", "10.0.0.101 -> 10.0.0.2:135") == []
    assert tags("SMB", "SMB connection", "10.0.0.101 -> 10.0.0.2:445") == []
    assert tags("MS Domain", "Domain service discovery", "queried _ldap._tcp.dc._msdcs.corp.example") == []
    assert tags("HTTP", "HTTP POST", "10.0.0.101 -> 95.47.161.162:80 POST /8/forum.php") == []
    assert "Execution" in tags("Command", "Remote command", "powershell -nop -enc SQBFAFgA")
    assert "Lateral" in tags("SMB", "SMB tree connect", r"\\10.0.0.5\ADMIN$")
    assert "Payload" in tags("File Transfer", "File artifact", "HTTP 6huy67tgk.exe (EXE/DLL)")


def test_a_kerberos_rpc_bind_is_not_openvpn() -> None:
    """05 00 0b ... reads as a 1,280-byte OpenVPN frame with opcode 1
    (CLIENT_HARD_RESET_V1) once the bind carries a Kerberos ticket."""
    from pcapper.openvpn import openvpn_tcp_session_start

    bind = bytes([5, 0, 11, 3, 0x10, 0, 0, 0]) + b"\x00" * 1400
    assert not openvpn_tcp_session_start(bind)
    reset = (14).to_bytes(2, "big") + bytes([0x38]) + b"\x01" * 13  # HARD_RESET_CLIENT_V2
    assert openvpn_tcp_session_start(reset)


def test_stream_numbers_are_wiresharks(tmp_path) -> None:
    """Wireshark's tcp.stream, not a digest: numbered in order of first
    packet, a SYN after a reset (or with a new ISN) starting a new number --
    the DC refusing 443 and the client retrying from one port is several
    streams. Checked against tshark on a Hancitor capture: 529 of 529."""
    from pcapper.streams import analyze_streams

    a, b = "10.0.0.101", "10.0.0.2"
    frames = [
        Ether() / IP(src=a, dst="93.184.216.34") / TCP(sport=50000, dport=80, flags="S", seq=100),
        Ether() / IP(src="93.184.216.34", dst=a) / TCP(sport=80, dport=50000, flags="SA", seq=900, ack=101),
    ]
    for _ in range(3):  # refused, retried from the same port with the same ISN
        frames.append(Ether() / IP(src=a, dst=b) / TCP(sport=50001, dport=443, flags="S", seq=555))
        frames.append(Ether() / IP(src=b, dst=a) / TCP(sport=443, dport=50001, flags="RA", seq=0, ack=556))
    frames.append(Ether() / IP(src=a, dst="93.184.216.34") / TCP(sport=50002, dport=80, flags="S", seq=700))
    for k, frame in enumerate(frames):
        frame.time = 1_700_000_000 + k
    path = tmp_path / "streams.pcap"
    wrpcap(str(path), frames)
    clear_analysis_memo()
    by_port = {r.client_port: r.tcp_streams for r in analyze_streams(path, show_status=False).streams}
    assert by_port == {50000: [0], 50001: [1, 2, 3], 50002: [4]}


def test_a_mac_claiming_the_gateway_and_a_host_is_poisoning(tmp_path) -> None:
    """The classic poisoning capture: the attacker answers for the gateway
    with the MAC it also uses for its own address -- one MAC, two IPs, so
    neither "one IP, two MACs" nor "one MAC, eight IPs" fired."""
    from scapy.all import ARP

    from pcapper.arp import analyze_arp

    attacker, victim = "00:25:b3:bf:91:ee", "00:21:70:c0:56:f0"
    frames = [
        Ether(src=victim, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=victim, psrc="172.16.0.107", pdst="172.16.0.1"),
        Ether(src=attacker, dst=victim) / ARP(op=2, hwsrc=attacker, psrc="172.16.0.1", hwdst=victim, pdst="172.16.0.107"),
        Ether(src=attacker, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=attacker, psrc="172.16.0.105", pdst="172.16.0.1"),
    ]
    for k, frame in enumerate(frames):
        frame.time = 1_700_000_000 + k
    path = tmp_path / "poison.pcap"
    wrpcap(str(path), frames)
    clear_analysis_memo()
    summary = analyze_arp(path, show_status=False)
    hits = [a for a in summary.anomalies if "Gateway claimed" in a.title]
    assert summary.gateway_ip == "172.16.0.1"
    assert hits and hits[0].severity == "HIGH" and hits[0].src == attacker


def test_snmp_writes_carry_their_oid_value_and_result(tmp_path) -> None:
    """"5 SetRequest PDU(s) detected" said nothing of what was written or
    whether the agent took it; a write to Cisco's config-copy table is the
    device's configuration leaving (T1602.002)."""
    from scapy.all import UDP
    from scapy.asn1.asn1 import ASN1_INTEGER, ASN1_OID
    from scapy.layers.snmp import SNMP, SNMPresponse, SNMPset, SNMPvarbind

    from pcapper.snmp import analyze_snmp

    oid = "1.3.6.1.4.1.9.9.96.1.1.1.1.2.111"
    request = (Ether() / IP(src="10.0.0.9", dst="10.0.0.1") / UDP(sport=50000, dport=161)
               / SNMP(version=0, community="private",
                      PDU=SNMPset(id=7, varbindlist=[SNMPvarbind(oid=ASN1_OID(oid), value=ASN1_INTEGER(1))])))
    response = (Ether() / IP(src="10.0.0.1", dst="10.0.0.9") / UDP(sport=161, dport=50000)
                / SNMP(version=0, community="private",
                       PDU=SNMPresponse(id=7, error=0, varbindlist=[SNMPvarbind(oid=ASN1_OID(oid), value=ASN1_INTEGER(1))])))
    request.time, response.time = 1_700_000_000, 1_700_000_000.01
    path = tmp_path / "snmpset.pcap"
    wrpcap(str(path), [request, response])
    clear_analysis_memo()
    summary = analyze_snmp(path, show_status=False)
    assert [(r["manager"], r["agent"], r["varbinds"][0][0], r["result"]) for r in summary.set_records] == [
        ("10.0.0.9", "10.0.0.1", oid, "noError")]
    found = {d["summary"]: d for d in summary.detections}
    assert found["SNMP configuration copy requested"]["severity"] == "high"
    assert found["Default SNMP community string detected"]["severity"] == "high"  # it wrote
