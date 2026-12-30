"""Beacons: which series of events keep a schedule, who checks in with whom,
what that is worth, and that every report tells the same."""

from __future__ import annotations

import random
from pathlib import Path

import pytest
from make_fixtures import _client_hello
from scapy.layers.dns import DNS, DNSQR, DNSRR  # type: ignore
from scapy.layers.inet import IP, UDP  # type: ignore
from scapy.layers.l2 import Ether  # type: ignore
from test_review_batches import T0, _tcp, _udp, _write
from test_review_pass3 import _at, _connection, _hmi_polling, _reconnecting_c2

from pcapper import beacon, utils
from pcapper.beacon import analyze_beacons, merge_beacon_summaries
from pcapper.cadence import cadence
from pcapper.dns import analyze_dns
from pcapper.http import analyze_http
from pcapper.malware import analyze_malware
from pcapper.reporting import render_beacon_summary
from pcapper.threats import analyze_threats
from pcapper.tls import analyze_tls

HOST, PEER, RESOLVER = "10.0.0.9", "10.0.0.5", "10.0.0.1"
PUBLIC, OTHER = "93.184.216.34", "8.8.4.4"


@pytest.fixture(autouse=True)
def _fresh():
    utils.clear_analysis_memo()
    yield
    utils.clear_analysis_memo()


# -- regularity ----------------------------------------------------------------
def _every(period: float, times: int, start: float = 0.0) -> list[float]:
    return [start + i * period for i in range(times)]


def test_a_steady_series_is_a_schedule() -> None:
    found = cadence(_every(60, 12))
    assert found and (found.count, found.interval, found.span, found.regular) == (12, 60, 660, 11)
    assert found.jitter == 0


@pytest.mark.parametrize("name,times,interval", [
    ("starts irregularly", [0, 7, 9, 40] + _every(60, 10, 100), 60),
    ("two connections each", sorted(_every(60, 10) + _every(60, 10, 0.8)), 60),
    ("skips a turn", [t for i, t in enumerate(_every(60, 14)) if i not in (3, 9)], 60),
    ("asleep at night", _every(900, 30) + _every(900, 30, 30 * 900 + 50_000), 900),
])
def test_what_a_schedule_survives(name: str, times: list[float], interval: float) -> None:
    found = cadence(times)
    assert found and found.interval == pytest.approx(interval, rel=0.02), name


def test_intervals_spread_on_purpose_are_seen_through() -> None:
    rng = random.Random(4)
    at, times = 0.0, []
    for _ in range(60):
        times.append(at)
        at += 60 * rng.uniform(0.8, 1.2)
    found = cadence(times)
    assert found and found.interval == pytest.approx(60, rel=0.1) and 0.1 < found.jitter <= 0.25


@pytest.mark.parametrize("name,times", [
    ("nothing", []), ("two events", [0, 2400]), ("four", _every(60, 4)), ("polling", _every(0.5, 200)), ("too short", _every(5, 8)),
    ("a few now, a few an hour later", _every(20, 4) + _every(20, 4, 3600)),
])
def test_what_shows_no_schedule(name: str, times: list[float]) -> None:
    assert cadence(times) is None, name


def test_random_series_keep_no_schedule() -> None:
    rng = random.Random(11)
    steps = {
        "poisson": lambda: rng.expovariate(1 / 20), "lognormal": lambda: rng.lognormvariate(2, 1.5),
        "typing": lambda: rng.choice([rng.uniform(0.1, 0.6)] * 6 + [rng.lognormvariate(1.5, 1.2)]),
    }
    seen = 0
    for step in steps.values():
        for length in (6, 20, 60, 200) * 40:
            at, times = 0.0, []
            for _ in range(length):
                at += step()
                times.append(at)
            seen += cadence(times) is not None
    assert seen <= 1  # of 480


# -- captures --------------------------------------------------------------------
def _checkins(server: str = PUBLIC, port: int = 80, request: bytes = b"GET /ca HTTP/1.1\r\nHost: c2.example.org\r\n\r\n", *, client: str = HOST,
              times: int = 10, gap: float = 60.0, start: float = T0, answer: bytes = b"HTTP/1.1 200 OK\r\n\r\nok", sport: int = 50000) -> list:
    return [pkt for i in range(times) for pkt in _connection(client, server, sport + i, port, request, answer, start + i * gap)]


def _refused(server: str = PUBLIC, port: int = 443, times: int = 10, gap: float = 30.0) -> list:
    """Attempts of three SYNs each, all of them answered with a reset."""
    out = []
    for i in range(times):
        for wait in (0, 0.5, 1.5):
            out += [_at(_tcp(HOST, server, 50000 + i, port, seq=900 + i, flags="S"), T0 + i * gap + wait),
                    _at(_tcp(server, HOST, port, 50000 + i, seq=0, flags="RA"), T0 + i * gap + wait + 0.1)]
    return out


def _dns(name: str, at: float, *, answer: str = "", rcode: int = 0, kind: int = 1, txid: int = 7) -> list:
    query = Ether() / IP(src=HOST, dst=RESOLVER) / UDP(sport=53000, dport=53) / DNS(id=txid, rd=1, qd=[DNSQR(qname=name, qtype=kind)])
    records = [DNSRR(rrname=name, type=kind, rdata=answer)] if answer else []
    reply = (Ether() / IP(src=RESOLVER, dst=HOST) / UDP(sport=53, dport=53000)
             / DNS(id=txid, qr=1, rd=1, ra=1, rcode=rcode, qd=[DNSQR(qname=name, qtype=kind)], an=records))
    return [_at(query, at), _at(reply, at + 0.01)]


def _hello(name: str | None) -> bytes:
    return _client_hello(sni=name, alpn=[], ciphers=[0x1301, 0xC02F], versions=[0x0304, 0x0303], seed=3)


def _found(tmp_path: Path, packets: list, name: str = "case.pcap") -> beacon.BeaconSummary:
    return analyze_beacons(_write(tmp_path, name, sorted(packets, key=lambda pkt: float(pkt.time))), show_status=False)


def _graded(summary: beacon.BeaconSummary) -> list[tuple[str, str]]:
    return [(str(f["severity"]), str(f["summary"])) for f in summary.detections]


def test_a_new_connection_for_every_check_in(tmp_path) -> None:
    summary = analyze_beacons(_reconnecting_c2(tmp_path), show_status=False)
    (one,) = summary.beacons
    assert (one.client, one.server, one.port, one.count, one.basis, one.interval) == ("192.168.10.50", PUBLIC, 80, 12, "connection", 300)
    assert (one.severity, one.what, one.names) == ("high", "HTTP POST /gate.php", ["c2.example"])
    (finding,) = summary.detections
    assert finding["attack"] == "T1071.001" and (finding["src"], finding["dst"]) == ("192.168.10.50", PUBLIC)
    assert finding["details"] == ("every 300.0 s, 12 times in 55m: HTTP POST /gate.php on TCP/80, c2.example; "
                                  "it posts to the same page every time")


def test_requests_inside_one_open_connection(tmp_path) -> None:
    packets = [_at(_tcp(HOST, PUBLIC, 51000, 8443, seq=1000, flags="S"), T0), _at(_tcp(PUBLIC, HOST, 8443, 51000, seq=5000, flags="SA"), T0 + 0.01)]
    for i in range(25):
        packets += [_at(_tcp(HOST, PUBLIC, 51000, 8443, b"\x17\x03\x03\x00\x20" + b"h" * 32, seq=1001 + 37 * i), T0 + 1 + 60 * i),
                    _at(_tcp(PUBLIC, HOST, 8443, 51000, b"\x17\x03\x03\x00\x10" + b"a" * 16, seq=5001 + 21 * i), T0 + 1.05 + 60 * i)]
    (one,) = _found(tmp_path, packets).beacons
    assert (one.basis, one.count, one.connections, one.severity) == ("request", 25, 1, "low")


def test_people_keep_no_schedule(tmp_path) -> None:
    rng = random.Random(3)
    keys, at, seq = [_at(_tcp(HOST, PUBLIC, 51001, 22, seq=1000, flags="S"), T0)], T0 + 1, 1001
    for _ in range(60):
        size = rng.randint(1, 400)
        keys.append(_at(_tcp(HOST, PUBLIC, 51001, 22, b"k" * size, seq=seq), at))
        seq, at = seq + size, at + rng.lognormvariate(1, 1.6)
    assert _found(tmp_path, keys, "typing.pcap").beacons == []
    pages, at = [], T0
    for i in range(40):
        pages += _connection(HOST, PUBLIC, 50000 + i, 443, _hello("cdn.example.org"), b"\x16\x03\x03\x00\x02ok", at)
        at += rng.lognormvariate(2.5, 1.4)
    assert _found(tmp_path, pages, "browsing.pcap").beacons == []


def test_two_connections_are_no_beacon(tmp_path) -> None:
    summary = _found(tmp_path, _checkins(times=2, gap=2400))
    assert summary.beacons == [] and summary.detections == []


def test_the_client_is_who_opens_the_connection(tmp_path) -> None:
    """Whatever the order of the addresses and ports."""
    (one,) = _found(tmp_path, _checkins(PEER, 61234, b"hello, any orders?", client=HOST, answer=b"no")).beacons
    assert (one.client, one.server, one.port) == (HOST, PEER, 61234)
    assert (one.severity, one.title) == ("warning", "Regular check-ins on an unusual port")


def test_an_agent_that_reports_to_its_server(tmp_path) -> None:
    """Zabbix has a port of its own: inside the network that's a service, outside it isn't."""
    inside = _found(tmp_path, _checkins(PEER, 10051, b"ZBXD\1", client=HOST, answer=b"ZBXD\1"))
    assert inside.detections == []
    outside = _found(tmp_path, _checkins(PUBLIC, 10051, b"ZBXD\1", client=HOST, answer=b"ZBXD\1"), "outside.pcap")
    assert [item["severity"] in ("warning", "high") for item in outside.detections] == [True]


def test_a_server_that_takes_no_connection(tmp_path) -> None:
    """A repeated SYN is the same attempt."""
    summary = _found(tmp_path, _refused())
    (one,) = summary.beacons
    assert (one.count, one.what, one.interval) == (10, "refused", 30)
    assert _graded(summary) == [("high", "Regular attempts to reach a public host")]
    named = _found(tmp_path, _dns("gone.example.org", T0 - 1, answer=PUBLIC) + _refused(), "named.pcap")
    assert named.beacons[0].names == ["gone.example.org"] and named.beacons[0].severity == "warning"


@pytest.mark.parametrize("name,hello,severity", [("", None, "high"), ("c2.example.org", "c2.example.org", "warning")])
def test_a_tls_server_goes_by_the_name_in_the_hello(tmp_path, name, hello, severity) -> None:
    (one,) = _found(tmp_path, _checkins(port=443, request=_hello(hello), answer=b"\x16\x03\x03\x00\x02ok")).beacons
    assert (one.what, one.names, one.severity) == ("TLS", [name] if name else [], severity)


def test_a_hello_split_over_two_segments(tmp_path) -> None:
    hello, packets = _hello("c2.example.org"), []
    for i in range(8):
        at = T0 + 60 * i
        packets += [_at(_tcp(HOST, PUBLIC, 50000 + i, 443, seq=100, flags="S"), at), _at(_tcp(PUBLIC, HOST, 443, 50000 + i, seq=9, flags="SA"), at + 0.01),
                    _at(_tcp(HOST, PUBLIC, 50000 + i, 443, hello[:60], seq=101), at + 0.02),
                    _at(_tcp(HOST, PUBLIC, 50000 + i, 443, hello[60:], seq=161), at + 0.03)]
    (one,) = _found(tmp_path, packets).beacons
    assert (one.count, one.names) == (8, ["c2.example.org"])


def test_the_same_page_on_many_hosts_is_one_finding(tmp_path) -> None:
    """FormBook asks a list of hosts for one page, most of them decoys."""
    packets = []
    for i in range(6):
        request = f"GET /n8ba/?x=1 HTTP/1.1\r\nHost: www.shop{i}.example.org\r\n\r\n".encode()
        packets += _checkins(f"93.184.{i}.34", request=request, gap=84, start=T0 + 7 * i, sport=50000 + 100 * i)
    summary = _found(tmp_path, packets)
    assert len(summary.beacons) == 6
    (finding,) = summary.detections
    assert finding["severity"] == "high" and "it asks 6 hosts for the same page" in str(finding["details"])
    assert len(finding["top_destinations"]) == 6 and "dst" not in finding  # type: ignore[arg-type]


def test_a_page_that_reloads_itself(tmp_path) -> None:
    """Its parts come from several hosts of the site, at the same moments."""
    parts = [(f"93.184.{i}.34", f"GET /{name} HTTP/1.1\r\nHost: {host}.example.org\r\n\r\n".encode())
             for i, (host, name) in enumerate((("www", "scores"), ("img", "logo.gif")))]
    page = [_checkins(server, request=request, start=T0 + i, sport=50_000 + 100 * i) for i, (server, request) in enumerate(parts)]
    together = _found(tmp_path, page[0] + page[1])
    assert [one.severity for one in together.beacons] == ["low", "low"] and "page that reloads itself" in together.beacons[0].reasons[0]
    assert [severity for severity, _title in _graded(_found(tmp_path, page[0], "alone.pcap"))] == ["warning"]


@pytest.mark.parametrize("client,server,port,severity,expected", [
    (HOST, PEER, 502, "info", "Modbus polling"), (HOST, PUBLIC, 502, "high", ""), (PUBLIC, HOST, 502, "high", ""),
    ("141.81.0.10", "141.81.0.86", 502, "info", "Modbus polling"),  # public addresses inside one plant
    (HOST, PEER, 445, "info", "service inside the network"), (HOST, "127.0.0.1", 9999, "info", "inside one host"),
    (HOST, PUBLIC, 5222, "info", "chat or push service"), (HOST, PUBLIC, 5985, "high", ""), (HOST, PEER, 22, "warning", ""),
    (PUBLIC, HOST, 443, "low", ""), (PUBLIC, HOST, 8009, "warning", ""),
])
def test_where_it_goes_decides_what_it_is_worth(tmp_path, client, server, port, severity, expected) -> None:
    request = b"SSH-2.0-x\r\n" if port == 22 else bytes.fromhex("000100000006010300000002")
    (one,) = _found(tmp_path, _checkins(server, port, request, client=client, answer=b"\0\1\0\0\0\5\1\3\2\0\1")).beacons
    assert (one.severity, one.expected) == (severity, expected), one


def test_an_update_service_is_expected(tmp_path) -> None:
    request = b"GET /check HTTP/1.1\r\nHost: ctldl.windowsupdate.com\r\n\r\n"
    summary = _found(tmp_path, _checkins(request=request))
    assert summary.beacons[0].expected == "software vendor or cloud service" and summary.detections == []


def test_an_address_of_apple_needs_no_name(tmp_path) -> None:
    summary = _found(tmp_path, _checkins("17.248.242.50", 443, b"made-up bytes"))
    assert summary.beacons[0].expected == "software vendor or cloud service" and summary.detections == []
    assert _found(tmp_path, _checkins("45.125.66.32", 443, b"made-up bytes"), name="other.pcap").detections


def test_a_plant_management_product_is_low_unless_strict(tmp_path) -> None:
    request = b"POST /AssetCentre/AosService.svc HTTP/1.1\r\nHost: assets.example\r\nContent-Length: 2\r\n\r\nhi"
    path = _write(tmp_path, "aos.pcap", _checkins(request=request))
    assert _graded(analyze_beacons(path, show_status=False)) == [("low", "Regular check-ins of a management product")]
    beacon.set_strict(True)
    try:
        utils.clear_analysis_memo()
        assert _graded(analyze_beacons(path, show_status=False)) == [("high", "Regular HTTP check-ins with a public host")]
    finally:
        beacon.set_strict(False)


def test_datagrams_on_a_schedule(tmp_path) -> None:
    """One side of the talk is counted; a clock is set by design."""
    talk = [_at(_udp(*ends, b"x" * 20), T0 + 30 * i + late) for i in range(20)
            for ends, late in (((HOST, PUBLIC, 40000, 10000), 0), ((PUBLIC, HOST, 10000, 40000), 0.05))]
    clock = [_at(_udp(*ends, b"\x1b" + b"\0" * 47), T0 + 64 * i + late) for i in range(9)
             for ends, late in (((HOST, OTHER, 123, 123), 0), ((OTHER, HOST, 123, 123), 0.05))]
    by_server = {b.server: b for b in _found(tmp_path, talk + clock).beacons}
    assert (by_server[PUBLIC].count, by_server[PUBLIC].severity) == (20, "warning")
    assert (by_server[OTHER].count, by_server[OTHER].expected) == (9, "clock")


def test_names_looked_up_on_a_schedule(tmp_path) -> None:
    steady = [p for i in range(10) for p in _dns("status.example.org", T0 + 60 * i, answer=PUBLIC)]
    missing = [p for i in range(10) for p in _dns("gone.example.net", T0 + 1 + 45 * i, rcode=3)]
    tunnel = [p for i in range(12) for p in _dns(f"{i:02x}a9f3.t.example.com", T0 + 2 + 50 * i, answer="b64", kind=16)]
    found = {f["summary"]: f for f in _found(tmp_path, steady + missing + tunnel).detections}
    assert {title: f["severity"] for title, f in found.items()} == {
        "Name looked up on a schedule": "low", "Regular lookups of a missing name": "warning",
        "Regular lookups of ever new names": "high",
    }
    assert "it asks for TXT records" in str(found["Regular lookups of ever new names"]["details"])


def test_connections_beyond_the_cap_are_reported(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(beacon, "MAX_TRACKED_CONNECTIONS", 5)
    summary = analyze_beacons(_reconnecting_c2(tmp_path), show_status=False)
    (error,) = summary.errors
    assert error.startswith("More than 5 connections: ") and "PCAPPER_MAX_BEACON_CONNECTIONS" in error
    assert all(b.count <= 5 for b in summary.beacons)


def test_one_schedule_over_two_captures(tmp_path) -> None:
    first = _found(tmp_path, _checkins(times=8), "first.pcap")
    second = _found(tmp_path, _checkins(times=8, start=T0 + 3600), "second.pcap")
    merged = merge_beacon_summaries([first, second])
    (one,) = merged.beacons
    assert (one.count, one.regular, one.interval) == (16, 14, 60) and one.last_seen == T0 + 3600 + 7 * 60
    assert len(merged.detections) == 1 and merged.total_packets == first.total_packets + second.total_packets


# -- the other reports -------------------------------------------------------------
def test_every_report_tells_the_same_beacon_once(tmp_path) -> None:
    path = _reconnecting_c2(tmp_path)
    (own,) = analyze_beacons(path, show_status=False).detections
    for analyze in (analyze_http, analyze_malware):
        taken = [d for d in analyze(path, show_status=False).detections if d.get("from") == "Beacon"]
        assert [(d["severity"], d["summary"], d["details"]) for d in taken] == [(own["severity"], own["summary"], own["details"])], analyze
    told = [d for d in analyze_threats(path, show_status=False).detections if d["summary"] == own["summary"]]
    assert [d["source"] for d in told] == ["Beacons"]


def test_tls_and_dns_reports_take_theirs(tmp_path) -> None:
    tls = _write(tmp_path, "tls.pcap", _checkins(port=443, request=_hello(None), answer=b"\x16\x03\x03\x00\x02ok"))
    assert [d["summary"] for d in analyze_tls(tls, show_status=False).detections if d.get("from")] == ["Regular TLS check-ins with a public host"]
    dns = _write(tmp_path, "dns.pcap", [p for i in range(10) for p in _dns("gone.example.net", T0 + 45 * i, rcode=3)])
    assert [d["summary"] for d in analyze_dns(dns, show_status=False).detections if d.get("from")] == [
        "Regular lookups of a missing name"]


def test_the_report(tmp_path) -> None:
    text = render_beacon_summary(analyze_beacons(_reconnecting_c2(tmp_path), show_status=False))
    assert "1 finding · check-ins like those of an implant: investigate" in text
    assert "192.168.10.50 -> 93.184.216.34:80  c2.example  HTTP POST /gate.php  300.0 s" in text
    polling = render_beacon_summary(analyze_beacons(_hmi_polling(tmp_path), show_status=False))
    assert "Expected ──" in polling and "Modbus polling" in polling and "Findings ──" not in polling


@pytest.mark.parametrize("request_line, what, name", [
    (b"GET / HTTP/1.\nHost: www.example.org\n\n", "HTTP GET /", "www.example.org"),
    (b"CONNECT / HTTP/1.1\r\nHost: www.example.org\r\n\r\n", "HTTP CONNECT", ""),
    (b"CONNECT www.example.org:443 HTTP/1.1\r\n\r\n", "HTTP CONNECT", "www.example.org"),
    (b"GET /a HTTP/1.1\n\n", "HTTP GET /a", ""),
])
def test_requests_of_sloppy_programs(request_line: bytes, what: str, name: str) -> None:
    assert beacon._http_request(request_line) == (what, name)


def test_a_time_server_asked_in_vain_is_low(tmp_path) -> None:
    asks = [_at(Ether() / IP(src=HOST, dst=PUBLIC) / UDP(sport=123, dport=123) / (b"\x23" + bytes(47)), T0 + n * 64) for n in range(10)]
    assert _graded(_found(tmp_path, asks)) == [("low", "Time server on the internet asked in vain")]
