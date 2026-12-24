"""--mac / --ip: the IP<->MAC observations as a segment's inventory, not one
row per (address, MAC, method) -- on a real capture that was every internet
address twice, all on the router's MAC."""

from __future__ import annotations

from pathlib import Path

from pcapper.ipmac import IpLookupSummary, IpMacAssociation, MacLookupSummary, l2_inventory
from pcapper.reporting import render_ip_lookup_summary, render_mac_lookup_summary

HOST, GW, EVIL = "00:11:22:33:44:55", "20:e5:2a:b6:93:f1", "00:25:b3:bf:91:ee"


def _a(ip: str, mac: str, method: str, count: int = 1) -> IpMacAssociation:
    return IpMacAssociation(ip=ip, mac=mac, discovery_method=method, count=count)


_LAN = [
    _a("10.0.0.5", HOST, "Ethernet src", 50), _a("10.0.0.5", HOST, "Ethernet dst", 40),
    _a("10.0.0.5", HOST, "ARP sender", 2), _a("10.0.0.1", GW, "ARP sender", 2),
    _a("8.8.8.8", GW, "Ethernet dst", 20), _a("1.1.1.1", GW, "Ethernet src", 9),
    _a("93.184.216.34", GW, "Ethernet dst", 30),
    _a("224.0.0.251", "01:00:5e:00:00:fb", "Ethernet dst", 7),  # mDNS: a derived mapping
    _a("10.0.0.255", "ff:ff:ff:ff:ff:ff", "Ethernet dst", 3),  # broadcast
]


def test_the_router_is_one_gateway_not_a_row_per_internet_address() -> None:
    inv = l2_inventory(_LAN)
    (gw,) = inv.gateways
    assert (gw.mac, gw.own_ips) == (GW, ("10.0.0.1",))
    assert [ip for ip, _ in gw.fronted] == ["93.184.216.34", "8.8.8.8", "1.1.1.1"]  # busiest first
    pairs = {(p.ip, p.mac, p.methods, p.frames) for p in inv.hosts}
    # ARP and Ethernet sightings of one pair fold into one row.
    assert pairs == {("10.0.0.5", HOST, ("ARP", "Ethernet"), 92), ("10.0.0.1", GW, ("ARP",), 2)}
    assert not inv.conflicts and not inv.multi_claims


def test_a_poisoner_claiming_the_gateway_is_flagged() -> None:
    inv = l2_inventory(_LAN + [_a("10.0.0.1", EVIL, "ARP sender", 40), _a("10.0.0.66", EVIL, "ARP sender", 3)])
    assert inv.conflicts == {"10.0.0.1": sorted([GW, EVIL])}
    assert inv.multi_claims == {EVIL: ["10.0.0.1", "10.0.0.66"]}


def test_renderers_summarise_and_point_at_arp() -> None:
    assoc = _LAN + [_a("10.0.0.1", EVIL, "ARP sender", 40), _a("10.0.0.66", EVIL, "ARP sender", 3)]
    text = render_mac_lookup_summary(MacLookupSummary(Path("lan.pcap"), "", 200, len(assoc), assoc, []))
    assert "3 addresses behind the gateways" in text
    assert "claimed by two MACs" in text and "answering ARP for several addresses" in text
    assert "--arp" in text and "8.8.8.8" not in text  # the internet addresses are --ip -mac's
    text = render_ip_lookup_summary(IpLookupSummary(Path("lan.pcap"), GW, 200, 4, _LAN, {"8.8.8.8": ["dns.google"]}, []))
    assert "a gateway fronting 3 addresses" in text and "dns.google" in text
