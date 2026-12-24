"""--dns says what is suspicious, not what DNS does every day: a CDN's answer
rotation is not fast flux, multicast name discovery is not a finding, and a
host answering other hosts' LLMNR names is poisoning (where merely asking is
an exposure)."""

from __future__ import annotations

from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, Ether

from pcapper.dns import analyze_dns


def _wire(pkt, when: float):
    """The packet as a capture delivers it: dissected from its bytes (an
    unbuilt scapy packet has no qdcount), at ``when``."""
    out = Ether(bytes(pkt))
    out.time = when
    return out


def _answers(qname: str, addresses: list[str], ttl: int) -> list:
    packets = []
    for n, address in enumerate(addresses):
        packets.append(_wire(Ether() / IP(src="10.0.0.2", dst="10.0.0.5") / UDP(sport=53, dport=50000 + n)
                             / DNS(id=n + 1, qr=1, qd=DNSQR(qname=qname),
                                   an=DNSRR(rrname=qname, type="A", ttl=ttl, rdata=address)), 1_700_000_000 + n))
    return packets


def _types(summary) -> dict[str, dict]:
    return {str(d.get("type")): d for d in summary.detections}


def test_a_cdn_rotation_is_not_fast_flux(tmp_path) -> None:
    akamai = [f"23.{64 + n % 4}.{n}.10" for n in range(12)]  # Akamai space, akamaiedge.net
    summary = analyze_dns(tmp_path / "cdn.pcap", packets=_answers("e1234.dscb.akamaiedge.net.", akamai, ttl=20),
                          show_status=False)
    assert "dns_fast_flux" not in _types(summary) and "dns_answer_rotation" not in _types(summary)


def test_many_short_lived_addresses_outside_the_cdns_are_fast_flux(tmp_path) -> None:
    addresses = [f"{198 + n % 3}.{51 + n}.{100 + n}.{n + 1}" for n in range(12)]
    summary = analyze_dns(tmp_path / "flux.pcap", packets=_answers("login.flux-example.biz.", addresses, ttl=60),
                          show_status=False)
    flux = _types(summary)["dns_fast_flux"]
    assert flux["severity"] == "warning" and flux["attack"].startswith("T1568.001")


def test_round_robin_on_long_ttls_is_not_fast_flux(tmp_path) -> None:
    addresses = [f"{198 + n % 3}.{51 + n}.{100 + n}.{n + 1}" for n in range(12)]
    summary = analyze_dns(tmp_path / "rr.pcap", packets=_answers("www.example-rr.org.", addresses, ttl=3600),
                          show_status=False)
    assert "dns_fast_flux" not in _types(summary)
    assert _types(summary)["dns_answer_rotation"]["severity"] == "info"


def _llmnr_query(victim: str, name: str, n: int):
    return _wire(Ether() / IP(src=victim, dst="224.0.0.252") / UDP(sport=51000 + n, dport=5355)
                 / DNS(id=n + 1, qr=0, qd=DNSQR(qname=name)), 1_700_000_100 + 2 * n)


def _llmnr_answer(responder: str, victim: str, name: str, n: int):
    return _wire(Ether() / IP(src=responder, dst=victim) / UDP(sport=5355, dport=51000 + n)
                 / DNS(id=n + 1, qr=1, aa=1, qd=DNSQR(qname=name),
                       an=DNSRR(rrname=name, type="A", ttl=30, rdata=responder)), 1_700_000_101 + 2 * n)


def test_a_host_answering_other_hosts_llmnr_names_is_poisoning(tmp_path) -> None:
    names = ["fileshar.", "wpad.", "printsrv01."]
    packets = []
    for n, name in enumerate(names):
        packets += [_llmnr_query("10.0.0.5", name, n), _llmnr_answer("10.0.0.66", "10.0.0.5", name, n)]
    summary = analyze_dns(tmp_path / "responder.pcap", packets=packets, show_status=False)
    poison = _types(summary)["llmnr_poisoning"]
    assert poison["severity"] == "high" and poison["attack"].startswith("T1557.001")
    assert poison["top_sources"][0][0] == "10.0.0.66" and "wpad" in poison["details"]
    assert "llmnr_present" not in _types(summary)
    assert dict(summary.llmnr_server_counts) == {"10.0.0.66": 3}  # the multicast group answers nothing


def test_asking_llmnr_is_an_exposure_not_an_attack(tmp_path) -> None:
    packets = [_llmnr_query("10.0.0.5", "fileshar.", 0), _llmnr_query("10.0.0.5", "wpad.", 1)]
    summary = analyze_dns(tmp_path / "ask.pcap", packets=packets, show_status=False)
    exposure = _types(summary)["llmnr_present"]
    assert exposure["severity"] == "info" and "fileshar" in exposure["details"]
    assert "llmnr_poisoning" not in _types(summary)


def test_an_mdns_any_probe_is_service_discovery(tmp_path) -> None:
    pkt = _wire(Ether() / IP(src="10.0.0.5", dst="224.0.0.251") / UDP(sport=5353, dport=5353)
                / DNS(id=0, qr=0, qd=DNSQR(qname="desktop-x.local.", qtype="ALL")), 1_700_000_000)
    summary = analyze_dns(tmp_path / "mdns.pcap", packets=[pkt], show_status=False)
    assert "mdns_unusual_qtypes" not in _types(summary)
