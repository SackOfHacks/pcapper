"""--ssdp: UPnP devices and who looks for them, a host that poses as any device
(evil-ssdp), devices that answer the internet, overlong searches."""

from __future__ import annotations

import pytest
from scapy.all import IP, UDP, Ether, Raw, rdpcap, wrpcap

from pcapper.reporting import render_ssdp_summary
from pcapper.ssdp import analyze_ssdp

T0 = 1_700_000_000.0
GROUP, CLIENT, ROUTER, EVIL = "239.255.255.250", "10.0.0.5", "10.0.0.1", "10.0.0.66"
GATEWAY = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"


def _packet(src: str, dst: str, text: str, sport: int = 1900, dport: int = 1900):
    return Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=text.replace("\n", "\r\n").encode())


def _search(target: str, src: str = CLIENT, dst: str = GROUP, more: str = ""):
    return _packet(src, dst, f'M-SEARCH * HTTP/1.1\nHOST: 239.255.255.250:1900\nMAN: "ssdp:discover"\nMX: 1\nST: {target}\n{more}\n', sport=50000)


def _answer(src: str, target: str, usn: str, *, server: str = "Linux UPnP/1.0 miniupnpd/2.1", location: str = "http://10.0.0.1:5000/rootDesc.xml",
            dst: str = CLIENT, sport: int = 1900):
    return _packet(src, dst, f"HTTP/1.1 200 OK\nCACHE-CONTROL: max-age=120\nST: {target}\nUSN: {usn}\nEXT:\nSERVER: {server}\nLOCATION: {location}\n\n",
                   sport=sport, dport=50000)


def _notify(src: str, target: str, usn: str, location: str = "http://10.0.0.1:5000/rootDesc.xml"):
    return _packet(src, GROUP, f"NOTIFY * HTTP/1.1\nHOST: 239.255.255.250:1900\nNT: {target}\nNTS: ssdp:alive\nUSN: {usn}\nSERVER: miniupnpd/2.1\n"
                               f"LOCATION: {location}\n\n")


def _analyze(tmp_path, packets):
    for n, pkt in enumerate(packets):
        pkt.time = T0 + n
    path = tmp_path / "ssdp.pcap"
    wrpcap(str(path), packets)
    return analyze_ssdp(path, show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst")) for item in summary.detections]


def test_ssdp_port_alone_does_not_count_arbitrary_datagrams(tmp_path) -> None:
    summary = _analyze(tmp_path, [_packet(CLIENT, ROUTER, "not an SSDP message"), _packet(ROUTER, CLIENT, "HTTP/1.1 200 OK\nContent-Length: 0\n\n")])
    assert summary.ssdp_packets == 0
    assert "no SSDP traffic" in render_ssdp_summary(summary)


def test_http_1_0_ssdp_response_is_classified(tmp_path) -> None:
    summary = _analyze(tmp_path, [_packet(ROUTER, CLIENT, "HTTP/1.0 200 OK\nUSN: uuid:device-1\nST: upnp:rootdevice\n\n", sport=50000, dport=50000)])
    assert (summary.ssdp_packets, summary.response_count) == (1, 1)


def test_devices_and_searches(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        _search(GATEWAY, more="USER-AGENT: Google Chrome/85.0 Windows\n"), _answer(ROUTER, GATEWAY, f"uuid:aa-1::{GATEWAY}", sport=49200),
        _notify(ROUTER, "urn:schemas-upnp-org:service:WANIPConnection:1", "uuid:AA-1::urn:schemas-upnp-org:service:WANIPConnection:1"),
        _search("ssdp:all"), _search("uuid:aa-1"), _answer(ROUTER, "uuid:aa-1", "uuid:aa-1"),
    ])
    router, = summary.devices
    assert (router.address, dict(router.kinds), dict(router.services)) == (ROUTER, {"InternetGatewayDevice": 1}, {"WANIPConnection": 1})
    assert (router.uuids, router.announcement_count, router.answer_count) == ({"aa-1"}, 1, 2)
    client, = summary.searchers
    assert dict(client.wanted) == {"InternetGatewayDevice": 1, "everything": 1, "one device by its number": 1}
    assert (dict(client.programs), client.search_count, client.answer_count) == ({"Google Chrome/85.0 Windows": 1}, 3, 2)
    assert not summary.detections
    text = render_ssdp_summary(summary)
    assert "1 UPnP device · 1 host searched · 3 searches, 2 answers, 1 announcement" in text


@pytest.mark.parametrize("answer", [
    _answer(EVIL, "upnp:rootdevice", "uuid:1f-2::upnp:rootdevice", server="UPnP/1.0", location="http://10.0.0.66:8888/ssdp/device-desc.xml"),
    _answer(EVIL, "uuid:9c-4", "uuid:1f-2::uuid:9c-4", location="http://10.0.0.66/x.xml"),  # one device answers for another
])
def test_a_host_that_poses_as_any_device(tmp_path, answer) -> None:
    summary = _analyze(tmp_path, [_search("uuid:9c-4"), answer])
    assert _titles(summary) == [("high", "Host poses as any UPnP device", EVIL, CLIENT)]
    assert summary.detections[0]["attack"] == "T1557"


def test_searches_from_the_internet(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        _search("ssdp:all", src="93.184.216.34", dst=ROUTER), _answer(ROUTER, GATEWAY, f"uuid:aa-1::{GATEWAY}", dst="93.184.216.34"),
        _search("ssdp:all", src="93.184.216.34", dst="10.0.0.9"),
    ])
    assert _titles(summary) == [("warning", "UPnP device answers the internet", "93.184.216.34", ROUTER),
                                ("low", "UPnP search from the internet", "93.184.216.34", "10.0.0.9")]


def test_an_overlong_search_and_a_description_on_the_internet(tmp_path) -> None:
    summary = _analyze(tmp_path, [_search("uuid:schemas:device:" + "A" * 400 + ":end", dst=ROUTER),
                                  _notify("10.0.0.7", GATEWAY, f"uuid:b::{GATEWAY}", "http://93.184.216.34/desc.xml"),
                                  _notify("10.0.0.8", GATEWAY, f"uuid:c::{GATEWAY}", "http://192.168.137.1:2869/desc.xml")])  # its other network card
    assert _titles(summary) == [("high", "Overlong search sent to a UPnP device", CLIENT, ROUTER),
                                ("warning", "UPnP device described on the internet", "10.0.0.7", "93.184.216.34")]
    assert "CVE-2012-5958" in summary.detections[0]["details"]


def test_many_searches_are_no_flood(tmp_path) -> None:
    assert not _analyze(tmp_path, [_search("ssdp:all") for _ in range(80)]).detections


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _analyze(tmp_path, [_search(GATEWAY), _answer(ROUTER, GATEWAY, f"uuid:aa-1::{GATEWAY}")])
    path = tmp_path / "ssdp.pcap"
    assert analyze_ssdp(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk
