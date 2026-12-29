"""--ioc: the user's own list held against a capture. Every kind of indicator is
found where it can be seen, with the host that had to do with it, and what the
list holds that is none is said."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, T0, save, tcp, udp
from scapy.all import ICMP, IP, UDP, Ether

from pcapper.ioc import IocSummary, analyze_iocs, indicator_of, read_list
from pcapper.reporting import render_ioc_summary, set_verbose_output

OUTSIDE = "93.184.216.34"


def _read(capture: Path, *listed: object, name: str = "list.txt") -> IocSummary:
    path = capture.parent / f"{len(list(capture.parent.iterdir()))}-{name}"  # results are remembered by name
    path.write_text(json.dumps(listed) if name.endswith(".json") else "\n".join(map(str, listed)), encoding="utf-8")
    return analyze_iocs(capture, path, show_status=False)


def _rows(summary: IocSummary) -> list[tuple]:
    return [(row.indicator, row.kind, row.how, row.host, row.count, row.answered) for row in summary.sightings]


def _titles(summary: IocSummary) -> list[tuple]:
    return [(row["severity"], row["summary"], row["src"], row["dst"]) for row in summary.detections]


def _dns(name: str, address: str = "", number: int = 7) -> bytes:
    packed = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
    head = struct.pack(">6H", number, 0x8180 if address else 0x0100, 1, 1 if address else 0, 0, 0) + packed + struct.pack(">2H", 1, 1)
    return head + (b"\xc0\x0c" + struct.pack(">2HIH", 1, 1, 60, 4) + bytes(map(int, address.split("."))) if address else b"")


def _get(host: str, path: str, body: bytes = b"ok") -> list[tuple[str, bytes]]:
    return [("c", f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()),
            ("d", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)]


@pytest.mark.parametrize(("text", "value", "kind"), [
    ("1.2.3[.]4", "1.2.3.4", "address"), ("2001:DB8::0:1", "2001:db8::1", "address"), ("1.2.3.4:8443", "1.2.3.4", "address"),
    ("10.9.0.0/16", "10.9.0.0/16", "network"), ("1.2.3.4/32", "1.2.3.4", "address"), ("Evil[.]Example.COM", "evil.example.com", "domain"),
    ("*.evil.xyz", "evil.xyz", "domain"), ("hxxps://evil[.]xyz/a?b=1", "https://evil.xyz/a?b=1", "link"),
    ("evil.xyz/gate.php", "evil.xyz/gate.php", "link"),
    ("D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e", "file hash"), ("a" * 64, "a" * 64, "file hash"),
    ("bob[@]evil.xyz", "bob@evil.xyz", "mail address"), ("t13d1516h2_8daaf6152771_b186095e22b6", "t13d1516h2_8daaf6152771_b186095e22b6",
                                                         "TLS fingerprint"),
])
def test_what_an_entry_stands_for(text: str, value: str, kind: str) -> None:
    found = indicator_of(text)
    assert found is not None and (found.value, found.kind) == (value, kind)


def test_what_is_no_indicator_is_said(tmp_path: Path) -> None:
    path = tmp_path / "list.txt"
    path.write_text("# our list\n1.2.3.4  # known since May\n\nmalware.exe family, x\nCVE-2021-44228\nHKLM\\Run\\x\n10.0.0.300\nevil.xyz, C2, high\n",
                    encoding="utf-8")
    errors: list[str] = []
    assert [item.value for item in read_list(path, errors)] == ["1.2.3.4", "evil.xyz"]
    assert errors == ["4 entries of the list not understood, no indicator that a capture can show: "
                      "malware.exe family, x, CVE-2021-44228, HKLM\\Run\\x, 10.0.0.300."]


def test_forms_of_json(tmp_path: Path) -> None:
    own = {"indicators": [{"value": "1.2.3.4", "source": "team", "confidence": 0.8, "tags": "c2, rat", "mitre": ["TA0011", "T1071.001", "T9999"]}]}
    stix = {"type": "bundle",
            "objects": [{"type": "indicator", "name": "feed", "pattern": "[domain-name:value = 'evil.xyz' OR ipv4-addr:value = '1.2.3.5']"}]}
    misp = {"Event": {"Attribute": [{"type": "ja3-fingerprint-md5", "value": "a" * 32}, {"type": "md5", "value": "b" * 32}]}}
    found = []
    for data in (own, stix, misp, ["evil.example"]):
        path, errors = tmp_path / "list.json", []
        path.write_text(json.dumps(data), encoding="utf-8")
        found += read_list(path, errors)
        assert not errors
    assert [(item.value, item.kind) for item in found] == [
        ("1.2.3.4", "address"), ("evil.xyz", "domain"), ("1.2.3.5", "address"), ("a" * 32, "TLS fingerprint"), ("b" * 32, "file hash"),
        ("evil.example", "domain")]
    assert (found[0].source, found[0].confidence, found[0].tags, found[0].attack, found[1].source) == ("team", 80.0, ["c2", "rat"], "T1071.001",
        "feed")


def test_an_address_that_answered(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(443, [("c", b"hello"), ("d", b"welcome")], device=OUTSIDE), udp(9, [("c", b"x")], client=OTHER, device=OUTSIDE,
                                                                                                 at=T0 + 50))
    summary = _read(capture, OUTSIDE, "8.8.8.8")
    assert _rows(summary) == [(OUTSIDE, "address", "contacted", CLIENT, 5, True), (OUTSIDE, "address", "contacted", OTHER, 1, False)]
    assert _titles(summary) == [("high", "Listed address contacted", CLIENT, OUTSIDE), ("warning", "Listed address contacted, no answer", OTHER,
                                                                                        OUTSIDE)]
    assert summary.detections[0]["details"] == f"{OUTSIDE}: 5 packets on port 443" and summary.detections[0]["packet"] == 1
    text = render_ioc_summary(summary)
    assert "1 of 2 indicators seen" in text and "the list: 2 addresses" in text and f"--hostdetails -ip {CLIENT}" in text
    set_verbose_output(True)
    assert "8.8.8.8" in render_ioc_summary(summary).split("Not seen", 1)[1]


def test_a_refusal_is_no_answer(tmp_path: Path) -> None:
    packets = tcp(443, [], device=OUTSIDE)[:1]
    refusal = packets[0].copy()
    refusal[IP].src, refusal[IP].dst, refusal["TCP"].sport, refusal["TCP"].dport, refusal["TCP"].flags = OUTSIDE, CLIENT, 443, 40_000, "RA"
    refusal.time = T0 + 1
    probe = udp(161, [("c", b"ask")], device=OUTSIDE, sport=41_000, at=T0 + 2)
    error = Ether(src="02:00:00:00:00:09", dst="02:00:00:00:00:05") / IP(src=OUTSIDE, dst=CLIENT) / ICMP(type=3, code=3) / IP(
        src=CLIENT, dst=OUTSIDE) / UDP(sport=41_000, dport=161)
    error.time = T0 + 3
    assert _titles(_read(save(tmp_path, packets, [refusal], probe, [error]), OUTSIDE)) == [
        ("warning", "Listed address contacted, no answer", CLIENT, OUTSIDE)]


def test_an_address_that_came_in(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(22, [("c", b"SSH-2.0-x\r\n"), ("d", b"SSH-2.0-y\r\n")], client=OUTSIDE, device=DEVICE))
    summary = _read(capture, "93.184.0.0/16")
    assert _titles(summary) == [("high", "Connection from a listed address", OUTSIDE, DEVICE)]
    assert summary.detections[0]["details"] == f"93.184.0.0/16 ({OUTSIDE}): 5 packets on port 22"


def test_the_port_of_an_entry_counts(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(443, [("c", b"hello"), ("d", b"x")], device=OUTSIDE))
    assert not _read(capture, f"{OUTSIDE}:8443").sightings and _read(capture, f"{OUTSIDE}:443").sightings


def test_a_domain_and_its_subdomains(tmp_path: Path) -> None:
    capture = save(
        tmp_path, udp(53, [("c", _dns("www.evil.xyz")), ("d", _dns("www.evil.xyz", OUTSIDE)), ("c", _dns("notevil.xyz", number=8))], sport=50_000),
        tcp(80, _get("www.evil.xyz", "/a"), sport=50_001, device=OUTSIDE), udp(53, [("c", _dns("evil.xyz"))], sport=50_002, client=OTHER))
    summary = _read(capture, "evil.xyz")
    assert _rows(summary) == [
        ("evil.xyz", "domain", "looked up", CLIENT, 1, True), ("evil.xyz", "domain", "looked up", OTHER, 1, False),
        ("evil.xyz", "domain", "contacted", CLIENT, 1, True)]
    # Who went on to contact it is told so, not of the lookup as well.
    assert _titles(summary) == [("high", "Listed domain contacted", CLIENT, OUTSIDE), ("warning", "Listed domain looked up", OTHER, DEVICE)]
    assert summary.detections[0]["details"] == "evil.xyz (www.evil.xyz): 1 request"


def test_a_listed_address_that_a_name_leads_to(tmp_path: Path) -> None:
    capture = save(tmp_path, udp(53, [("c", _dns("innocent.example")), ("d", _dns("innocent.example", OUTSIDE))], sport=50_000))
    assert _titles(_read(capture, OUTSIDE)) == [("warning", "Listed address in a DNS answer", CLIENT, DEVICE)]


def test_a_link(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(80, _get("evil.xyz", "/Gate.php?id=1") + _get("evil.xyz", "/other") + _get("page.example", "/",
        b"see http://evil.xyz/gate.php?id=1 !")))
    summary = _read(capture, "hxxp://evil[.]xyz/gate.php")
    assert [row[2:] for row in _rows(summary)] == [("opened", CLIENT, 1, True), ("in a text", CLIENT, 1, None)]
    assert _titles(summary) == [("high", "Listed link opened", CLIENT, DEVICE), ("low", "Listed link in a text", CLIENT, DEVICE)]


def test_hashes_of_a_carried_file(tmp_path: Path) -> None:
    body = b"%PDF-1.4 a made-up file\n%%EOF"
    capture = save(tmp_path, tcp(80, _get("files.example", "/report.pdf", body)))
    for make in (hashlib.md5, hashlib.sha1, hashlib.sha256):
        summary = _read(capture, make(body).hexdigest().upper())
        assert _titles(summary) == [("high", "Listed file carried", CLIENT, DEVICE)], make
        assert "report.pdf" in str(summary.detections[0]["details"])


def test_a_mail_address(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(25, [("c", b"MAIL FROM:<Bob@evil.xyz>\r\n"), ("d", b"250 ok\r\n"), ("c", b"RCPT TO:<ann@example.com>\r\n")]))
    summary = _read(capture, "bob@evil.xyz")
    assert _titles(summary) == [("warning", "Listed mail address seen", CLIENT, DEVICE)]


def test_a_tls_client_and_the_name_it_asks_for(pcap, tmp_path: Path) -> None:
    from pcapper.tls_wire import analyze_tls_sessions

    capture = tmp_path / "tls.pcap"
    capture.write_bytes(pcap("tls.pcap").read_bytes())
    session = next(row for row in analyze_tls_sessions(capture, show_status=False).sessions if row.hello and row.hello.name)
    for entry in (session.hello.ja3, session.hello.ja4):
        summary = _read(capture, entry)
        assert ("warning", "Listed TLS client seen", session.client, session.server) in _titles(summary)
    summary = _read(capture, session.hello.name, f"https://{session.hello.name}/x")
    assert {row.how for row in summary.sightings} == {"contacted", "host contacted"}


def test_what_the_list_says_goes_with_the_finding(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(443, [("c", b"hello"), ("d", b"x")], device=OUTSIDE))
    (found,) = _read(capture, {"value": OUTSIDE, "source": "team", "confidence": 70, "tags": ["c2"], "mitre": "T1071.001"},
                     name="list.json").detections
    assert found["details"] == f"{OUTSIDE}: 5 packets on port 443; the list says: source team; 70% sure; c2" and found["attack"] == "T1071.001"


def test_nothing_of_the_list_seen(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(80, _get("page.example", "/") + [("c", base64.b64encode(b"evil.xyz") + b"\n")]))
    text = render_ioc_summary(_read(capture, "evil.xyz"))
    assert "none of the listed indicators seen" in text and "0 of 1 indicator seen" in text
    assert "no indicators to look for" in render_ioc_summary(_read(capture, "# nothing yet"))
