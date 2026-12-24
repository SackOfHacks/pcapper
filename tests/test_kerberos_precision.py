"""--kerberos judges what the KDC issued, not what a client offered or how
fast it asked: RC4/DES service tickets for several SPNs are Kerberoasting; a
logon's burst of AES ticket requests is not a spray."""

from __future__ import annotations

from scapy.all import IP, UDP, Ether, Raw

from pcapper.kerberos import _krb_ticket_info, analyze_kerberos


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    length = bytes([n]) if n < 0x80 else (b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + n.to_bytes(2, "big"))
    return bytes([tag]) + length + body


def _int(value: int) -> bytes:
    return _tlv(0x02, value.to_bytes(1 if value < 0x80 else 2, "big"))


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _ctx(n: int, body: bytes) -> bytes:
    return _tlv(0xA0 + n, body)


def _principal(name_type: int, *parts: str) -> bytes:
    return _seq(_ctx(0, _int(name_type)), _ctx(1, _seq(*[_tlv(0x1B, p.encode()) for p in parts])))


def _tgs_rep(realm: str, client: str, service: tuple[str, ...], etype: int) -> bytes:
    enc = _seq(_ctx(0, _int(etype)), _ctx(1, _int(2)), _ctx(2, _tlv(0x04, b"\x00" * 48)))
    ticket = _tlv(0x61, _seq(_ctx(0, _int(5)), _ctx(1, _tlv(0x1B, realm.encode())),
                             _ctx(2, _principal(2, *service)), _ctx(3, enc)))
    return _tlv(0x6D, _seq(_ctx(0, _int(5)), _ctx(1, _int(13)), _ctx(3, _tlv(0x1B, realm.encode())),
                           _ctx(4, _principal(1, client)), _ctx(5, ticket),
                           _ctx(6, _seq(_ctx(0, _int(etype)), _ctx(2, _tlv(0x04, b"\x00" * 32))))))


def _replies(services: list[tuple[str, ...]], etype: int) -> list:
    packets = []
    for n, service in enumerate(services):
        pkt = Ether(bytes(Ether() / IP(src="10.0.0.2", dst="10.0.0.66") / UDP(sport=88, dport=50000 + n)
                          / Raw(load=_tgs_rep("CORP.LOCAL", "jdoe", service, etype))))
        pkt.time = 1_700_000_000 + n
        packets.append(pkt)
    return packets


SPNS = [("MSSQLSvc", "db01.corp.local:1433"), ("HTTP", "web01.corp.local"), ("CIFS", "files01.corp.local")]


def test_the_ticket_reader_finds_the_issued_etype_and_service() -> None:
    assert _krb_ticket_info(_tgs_rep("CORP.LOCAL", "jdoe", SPNS[0], 23)) == (23, "MSSQLSvc/db01.corp.local:1433")
    assert _krb_ticket_info(b"\x61\x03\x02\x01\x05") is None  # a stray 0x61 is not a Ticket


def test_rc4_service_tickets_for_several_spns_are_kerberoasting(tmp_path) -> None:
    result = analyze_kerberos(tmp_path / "roast.pcap", packets=_replies(SPNS, 23), show_status=False)
    assert dict(result.ticket_etype_counts) == {23: 3}
    roast = next(d for d in result.detections if d["summary"].startswith("Kerberoasting: RC4/DES"))
    assert roast["severity"] == "high" and roast["attack"].startswith("T1558.003")
    assert roast["top_sources"] == [("10.0.0.66", 3)] and "MSSQLSvc/db01.corp.local:1433" in roast["details"]


def test_aes_service_tickets_are_not_a_finding(tmp_path) -> None:
    result = analyze_kerberos(tmp_path / "aes.pcap", packets=_replies(SPNS, 18), show_status=False)
    assert dict(result.ticket_etype_counts) == {18: 3}
    assert not any("RC4/DES" in d["summary"] for d in result.detections)


def _tgs_req(n: int):
    pkt = Ether(bytes(Ether() / IP(src="10.0.0.66", dst="10.0.0.2") / UDP(sport=50000 + n, dport=88)
                      / Raw(load=_tlv(0x6C, _seq(_ctx(1, _int(5)), _ctx(2, _int(12)))))))
    pkt.time = 1_700_000_000 + n
    return pkt


def test_a_burst_of_requests_without_failures_is_not_a_spray(tmp_path) -> None:
    services = [("HOST", f"srv{n:02d}.corp.local") for n in range(25)]  # a logon's minute of tickets
    packets = [_tgs_req(n) for n in range(25)] + _replies(services, 18)
    result = analyze_kerberos(tmp_path / "logon.pcap", packets=packets, show_status=False)
    assert result.request_types["TGS-REQ"] == 25  # the burst is there ...
    titles = [d["summary"] for d in result.detections]
    assert not any("spray" in t.lower() or "brute-force" in t.lower() for t in titles), titles  # ... and is a logon
