"""False positives found reviewing -summarize output on real captures."""

from __future__ import annotations

from scapy.layers.l2 import ARP, Ether

from pcapper.arp import analyze_arp
from pcapper.reporting import _style as st
from test_review_batches import T0, _write


def test_arp_probes_are_not_an_ip_conflict(tmp_path) -> None:
    """RFC 5227 probes come from 0.0.0.0: two devices probing made 0.0.0.0
    a HIGH "ARP IP/MAC conflict" and a suspected compromise victim."""
    packets = []
    for i, mac in enumerate(("00:00:bc:d1:3e:f5", "00:1d:9c:ca:53:0b")):
        pkt = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc="0.0.0.0", pdst=f"192.168.10.{20 + i}")
        pkt.time = T0 + i
        packets.append(pkt)
    summary = analyze_arp(_write(tmp_path, "probes.pcap", packets), show_status=False)
    assert summary.arp_probes == 2
    assert not summary.detections and not summary.contested


def test_two_way_finding_is_not_a_self_flow() -> None:
    both = [("192.168.198.1", 3), ("192.168.198.129", 3)]
    f = st.finding({"severity": "medium", "summary": "x", "top_sources": both, "top_destinations": both})
    assert st._flow_text(f) == "192.168.198.1 -> 192.168.198.129"


def _dhcp_discover(mac: str, index: int, **options):
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.inet import IP, UDP

    raw_mac = bytes.fromhex(mac.replace(":", ""))
    opts = [("message-type", "discover"), *options.items(), "end"]
    pkt = (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255")
           / UDP(sport=68, dport=67) / BOOTP(chaddr=raw_mac, xid=0x1000 + index) / DHCP(options=opts))
    pkt.time = T0 + index
    return pkt


def test_dhcp_client_identifier_is_not_exfiltration(tmp_path) -> None:
    """CipSession: a client resending its DUID / client identifier was a HIGH
    "Potential DHCP option exfiltration" (binary identifiers have high entropy)."""
    from pcapper.dhcp import analyze_dhcp

    mac = "ec:f4:bb:1f:01:09"
    duid = bytes.fromhex("ff1f0109000100011c9cdd8decf4bb1f0109")  # RFC 4361: IAID + DUID-LLT
    quiet = [_dhcp_discover(mac, i, client_id=duid) for i in range(4)]
    summary = analyze_dhcp(_write(tmp_path, "duid.pcap", quiet), show_status=False)
    assert not summary.detections

    smuggled = [_dhcp_discover(mac, i, hostname=f"q{i}Zx9Lk2Vb7Np4Rt6Yw8Ms3Hd5Jf1Gc0") for i in range(4)]
    summary = analyze_dhcp(_write(tmp_path, "hosts.pcap", smuggled), show_status=False)
    assert [d["summary"] for d in summary.detections] == ["Data hidden in DHCP options"]
