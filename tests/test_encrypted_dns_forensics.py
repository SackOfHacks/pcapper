"""--encrypted-dns: who asks which resolver over HTTPS, TLS or QUIC, and past
which name server of the network."""

from __future__ import annotations

import pytest
from dns_talk import A, message
from make_fixtures import _client_hello
from ot_talk import save, tcp, udp
from quic_talk import answers, asks

from pcapper.encrypted_dns import analyze_encrypted_dns, is_dns_request
from pcapper.reporting import render_encrypted_dns_summary

HOST, RESOLVER, OUTSIDE, SERVER = "10.0.0.5", "10.0.0.53", "1.1.1.1", "93.184.216.34"
RECORD = b"\x17\x03\x03\x01\x40" + bytes(range(256)) + bytes(64)


def _analyze(tmp_path, *talks, name="edns.pcap"):
    return analyze_encrypted_dns(save(tmp_path, *talks, name=name), show_status=False)


def _tls(name, port=443, server=SERVER, alpn=(), sport=41_000):
    hello = _client_hello(sni=name, alpn=list(alpn), ciphers=[0x1301, 0xC02F], versions=[0x0304, 0x0303], seed=3)
    answer = b"\x16\x03\x03\x00\x2a\x02\x00\x00\x26\x03\x03" + bytes(range(32)) + b"\x00\xc0\x2f\x00"
    return tcp(port, [("c", hello), ("d", answer), ("c", RECORD), ("d", RECORD), ("c", RECORD), ("d", RECORD)], client=HOST, device=server, sport=sport)


def _own_lookup():
    return udp(53, [("c", message(7, [("www.example.org", A)])), ("d", message(7, [("www.example.org", A)], [("www.example.org", A, SERVER)], reply=True))],
               client=HOST, device=RESOLVER, at=1_599_999_000.0)


@pytest.mark.parametrize(("talk", "way", "owner"), [
    (_tls("cloudflare-dns.com"), "HTTPS", "Cloudflare"), (_tls("mozilla.cloudflare-dns.com"), "HTTPS", "Cloudflare"),
    (_tls(None, server=OUTSIDE), "HTTPS", "Cloudflare"), (_tls("dns.made-up.example", 853), "TLS", ""), (_tls("ns.example", alpn=["dot"]), "TLS", ""),
    (udp(853, [("c", asks("dns.example", ["doq"])), ("d", answers())], client=HOST, device=SERVER), "QUIC", ""),
    (udp(443, [("c", asks("dns.google")), ("d", answers())], client=HOST, device="8.8.8.8"), "HTTP/3", "Google"),
])
def test_ways_to_ask(tmp_path, talk, way, owner) -> None:
    summary = _analyze(tmp_path, talk)
    (row,) = summary.resolvers
    assert (row.client, row.way, row.owner, row.connection_count, row.answered_count) == (HOST, way, owner, 1, 1)
    assert summary.clients == {HOST: 1} and not summary.detections  # past nothing: the host asks no other server


@pytest.mark.parametrize("talk", [
    _tls("www.example.org"), _tls("notcloudflare-dns.com"), udp(443, [("c", asks("www.example.org")), ("d", answers())], client=HOST, device=SERVER),
])
def test_ordinary_connections_are_no_lookups(tmp_path, talk) -> None:
    summary = _analyze(tmp_path, talk)
    assert not summary.resolvers and "no encrypted DNS in this capture" in render_encrypted_dns_summary(summary)


def test_past_the_networks_name_server(tmp_path) -> None:
    summary = _analyze(tmp_path, _own_lookup(), _tls("cloudflare-dns.com"), _tls("cloudflare-dns.com", sport=41_001))
    (finding,) = summary.detections
    assert (finding["severity"], finding["summary"], finding["src"], finding["dst"]) == ("low", "Encrypted DNS past the network's name server", HOST, SERVER)
    assert "attack" not in finding and finding["packet"] == 9  # behind the lookup and two handshakes; browsers do it by themselves
    assert finding["details"].startswith("cloudflare-dns.com over HTTPS, 2 connections, ") and f"{RESOLVER} and its logs don't see" in finding["details"]
    assert summary.own_servers == {HOST: RESOLVER}
    text = render_encrypted_dns_summary(summary)
    for piece in ("LOW       1 finding", "cloudflare-dns.com", "HTTPS", "Cloudflare", RESOLVER):
        assert piece in text, piece


def test_a_resolver_inside_is_no_way_past(tmp_path) -> None:
    summary = _analyze(tmp_path, _own_lookup(), _tls("dns.corp", 853, server="10.0.0.54"))
    assert len(summary.resolvers) == 1 and not summary.detections


def test_a_connection_without_an_answer_is_no_way_past(tmp_path) -> None:
    summary = _analyze(tmp_path, _own_lookup(), _tls("cloudflare-dns.com")[:4])
    assert summary.resolvers[0].answered_count == 0 and not summary.detections


@pytest.mark.parametrize(("request_line", "carries"), [
    (b"GET /dns-query?dns=AAABAAAB HTTP/1.1\r\nHost: a.example\r\n\r\n", True), (b"POST /q HTTP/1.1\r\nContent-Type: application/dns-message\r\n\r\n", True),
    (b"GET /resolve?name=a.example&type=1 HTTP/1.1\r\n\r\n", True), (b"GET /resolve?id=1 HTTP/1.1\r\n\r\n", False),
    (b"GET /article/dns-query HTTP/1.1\r\nHost: a.example\r\n\r\n", False), (b"dns-query", False),
    (b"GET /resolver-status?name=a HTTP/1.1\r\n\r\n", False), (b'POST /tickets HTTP/1.1\r\n\r\n{"path": "/resolve?name=a"}', False),
])
def test_requests_in_clear_text(tmp_path, request_line, carries) -> None:
    assert is_dns_request(request_line) is carries
    summary = _analyze(tmp_path, tcp(8080, [("c", request_line), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], client=HOST, device=SERVER))
    assert [row.way for row in summary.resolvers] == (["HTTP"] if carries else [])
