"""--wlan: networks and how they are protected, logons with their outcome, the
handshake lines for hashcat, and forged frames against ordinary ones."""

from __future__ import annotations

import hashlib
import hmac
import struct

import pytest
from scapy.all import ARP, LLC, SNAP, Dot11, Dot11FCS, RadioTap, Raw, rdpcap, wrpcap

from pcapper.reporting import render_wlan_summary
from pcapper.wlan import analyze_wlan

T0 = 1_700_000_000.0
POINT, PHONE, OTHER, ALL = "02:00:00:00:00:02", "02:00:00:00:00:05", "02:00:00:00:00:07", "ff:ff:ff:ff:ff:ff"
EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


def _raw(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


def _element(number: int, info: bytes) -> bytes:
    return bytes([number, len(info)]) + info


def _rsn(keys: int) -> bytes:
    return _element(48, bytes.fromhex(f"0100000fac040100000fac040100000fac{keys:02x}0000"))


WPA1 = _element(221, bytes.fromhex("0050f2010100" + "0050f2020100" + "0050f2020100" + "0050f202"))


def _frame(ts, kind, subtype, to, by, bssid, body=b"", flags=0, signal=None, number=None):
    head = RadioTap() if signal is None else RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
    pkt = head / Dot11(type=kind, subtype=subtype, addr1=to, addr2=by, addr3=bssid, FCfield=flags, SC=(int(ts * 100) if number is None else number) % 4096 << 4)
    pkt = pkt / Raw(load=body) if body else pkt
    pkt.time = T0 + ts
    return pkt


def _beacon(ts, bssid, name=b"home", extra=b"", privacy=True, clock=None, subtype=8, to=ALL, **more):
    clock = int((1000 + ts) * 1e6) if clock is None else clock
    body = struct.pack("<QHH", clock, 100, 0x0011 if privacy else 0x0001) + _element(0, name) + _element(3, b"\x06") + extra
    return _frame(ts, 0, subtype, to, bssid, bssid, body, **more)


def _data(ts, body, *, to_net=True, device=PHONE, bssid=POINT, sealed=False, far=ALL, **more):
    flags = (1 if to_net else 2) | (0x40 if sealed else 0)
    return _frame(ts, 2, 0, bssid if to_net else device, device if to_net else bssid, far, body, flags, **more)


def _key(info: int, counter: int, nonce: bytes, mic: bytes = bytes(16), data: bytes = b"") -> bytes:
    body = struct.pack(">BHHQ", 2, info, 16, counter) + nonce + bytes(32) + mic + struct.pack(">H", len(data)) + data
    return struct.pack(">BBH", 2, 3, len(body)) + body


def _handshake(ts, word="correct horse", name=b"home", upto=4, device=PHONE, counter=1, pmkid=False):
    """The four messages, sealed as IEEE 802.11 has it, from a password."""
    offer, answer = bytes(range(32)), bytes(range(100, 132))
    pmk = hashlib.pbkdf2_hmac("sha1", word.encode(), name, 4096, 32)
    ap, sta = _raw(POINT), _raw(device)
    seed = b"Pairwise key expansion\0" + min(ap, sta) + max(ap, sta) + min(offer, answer) + max(offer, answer)
    kck = hmac.new(pmk, seed + b"\0", "sha1").digest()[:16]
    note = b"\xdd\x14\x00\x0f\xac\x04" + hmac.new(pmk, b"PMK Name" + ap + sta, "sha1").digest()[:16] if pmkid else b""
    second = _key(0x010A, counter, answer, data=_rsn(2))
    second = _key(0x010A, counter, answer, hmac.new(kck, second, "sha1").digest()[:16], _rsn(2))
    frames = [_key(0x008A, counter, offer, data=note), second, _key(0x13CA, counter + 1, offer, b"\1" * 16), _key(0x030A, counter + 1, bytes(32), b"\2" * 16)]
    return [_data(ts + n / 10, EAPOL + frame, to_net=n % 2 == 1, device=device, far=POINT) for n, frame in enumerate(frames[:upto])]


def _join(ts, keys=2, name=b"home", device=PHONE):
    return [_frame(ts, 0, 11, POINT, device, POINT, struct.pack("<HHH", 0, 1, 0)), _frame(ts + 0.01, 0, 11, device, POINT, POINT, struct.pack("<HHH", 0, 2, 0)),
            _frame(ts + 0.02, 0, 0, POINT, device, POINT, b"\x11\0\x0a\0" + _element(0, name) + (_rsn(keys) if keys else b"")),
            _frame(ts + 0.03, 0, 1, device, POINT, POINT, b"\x11\0\0\0\x01\xc0")]


def _away(ts, by, to, reason, subtype=12, **more):
    return _frame(ts, 0, subtype, to, by, POINT, struct.pack("<H", reason), **more)


def _analyze(tmp_path, packets):
    path = tmp_path / "air.pcap"
    wrpcap(str(path), packets)
    return analyze_wlan(path, show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"]) for item in summary.detections]


@pytest.mark.parametrize("extra, privacy, name", [
    (b"", False, "Open"), (b"", True, "WEP"), (WPA1, True, "WPA-Personal"), (_rsn(2), True, "WPA2-Personal"), (WPA1 + _rsn(2), True, "WPA/WPA2-Personal"),
    (_rsn(1), True, "WPA2-Enterprise"), (_rsn(8), True, "WPA3-Personal"), (_rsn(18), True, "Enhanced Open"),
    (_element(48, bytes.fromhex("0100000fac040100000fac040200000fac02000fac080000")), True, "WPA2/WPA3-Personal"),
])
def test_how_a_network_is_protected(tmp_path, extra, privacy, name) -> None:
    net, = _analyze(tmp_path, [_beacon(0, POINT, extra=extra, privacy=privacy)]).networks
    assert (net.ssid, net.bssid, net.security, net.channel, net.beacon_count, net.made_up) == ("home", POINT, name, 6, 1, False)


def test_a_hidden_name_is_learnt_from_the_answer_to_a_probe(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        _beacon(0, POINT, name=b"\0\0\0\0", extra=_rsn(2)), _beacon(1, POINT, extra=_rsn(2) + _element(45, bytes(26)), subtype=5, to=PHONE),
        _beacon(2, POINT, name=b"", extra=_rsn(2), signal=-50), _frame(3, 0, 4, ALL, PHONE, ALL, _element(0, b"airport") + _element(1, b"\x82"), signal=-61),
    ])
    net, = summary.networks
    assert (net.ssid, net.beacon_count, net.max_signal_dbm) == ("home", 2, -50)
    phone, = summary.clients
    assert (phone.mac, phone.looks_for, phone.max_signal_dbm, phone.networks) == (PHONE, {"airport"}, -61, set())


def test_a_logon_accepted_and_its_line_for_hashcat(tmp_path) -> None:
    summary = _analyze(tmp_path, [_beacon(0, POINT, extra=_rsn(2)), *_join(1), *_handshake(2, pmkid=True)])
    row, = summary.logons
    assert (row.client, row.bssid, row.ssid, row.method, row.attempts, row.accepted_count, row.refused_count, row.messages) == (
        PHONE, POINT, "home", "WPA password", 1, 1, 0, {1, 2, 3, 4})
    second, first = (line.split("*") for line in row.hashes)
    pmk = hashlib.pbkdf2_hmac("sha1", b"correct horse", bytes.fromhex(second[5]), 4096, 32)
    ap, sta, offer, eapol = (bytes.fromhex(second[n]) for n in (3, 4, 6, 7))
    assert first[:2] == ["WPA", "01"] and first[2] == hmac.new(pmk, b"PMK Name" + ap + sta, "sha1").hexdigest()[:32]
    answer = eapol[17:49]
    seed = b"Pairwise key expansion\0" + min(ap, sta) + max(ap, sta) + min(offer, answer) + max(offer, answer)
    kck = hmac.new(pmk, seed + b"\0", "sha1").digest()[:16]
    assert second[:2] == ["WPA", "02"] and second[2] == hmac.new(kck, eapol, "sha1").hexdigest()[:32] and second[8] == "02"
    assert not summary.detections


def test_a_wrong_password_is_refused(tmp_path) -> None:
    packets = [_beacon(0, POINT, extra=_rsn(2))]
    for n in range(3):
        packets += [*_join(1 + 5 * n), *_handshake(2 + 5 * n, upto=2), *_handshake(3 + 5 * n, upto=2, counter=2), _away(4 + 5 * n, POINT, PHONE, 15)]
    summary = _analyze(tmp_path, packets)
    row, = summary.logons
    assert (row.attempts, row.accepted_count, row.refused_count) == (3, 0, 3)
    assert row.hashes[0].endswith("*00")  # both messages carry one counter, the access point never confirmed
    assert _titles(summary) == [("low", "Wi-Fi logon refused")]
    assert "3 wrong passwords for home" in summary.detections[0]["details"]


@pytest.mark.parametrize("won", [False, True])
def test_guessing_a_password(tmp_path, won) -> None:
    packets = [_beacon(0, POINT, extra=_rsn(2))]
    for n in range(12):
        packets += [*_join(1 + 5 * n), *_handshake(2 + 5 * n, upto=2), _away(4 + 5 * n, POINT, PHONE, 15)]
    summary = _analyze(tmp_path, packets + ([*_join(100), *_handshake(101)] if won else []))
    assert _titles(summary) == [("critical", "Wi-Fi password guessing, one accepted") if won else ("high", "Wi-Fi password guessing")]
    assert (summary.detections[0]["src"], summary.detections[0]["dst"], summary.detections[0]["attack"]) == (PHONE, POINT, "T1110.001")


def test_a_shared_wep_key_and_a_wpa3_password(tmp_path) -> None:
    def step(ts, by, to, method, number, status=0, more=b""):
        return _frame(ts, 0, 11, to, by, POINT, struct.pack("<HHH", method, number, status) + more)

    summary = _analyze(tmp_path, [
        _beacon(0, POINT), step(1, PHONE, POINT, 1, 1), step(2, POINT, PHONE, 1, 2, more=_element(16, bytes(128))), step(3, POINT, PHONE, 1, 4, 15),
        step(4, OTHER, POINT, 3, 1), step(5, POINT, OTHER, 3, 1), step(6, OTHER, POINT, 3, 2), step(7, POINT, OTHER, 3, 2),
    ])
    assert [(row.client, row.method, row.accepted_count, row.refused_count, row.hashes) for row in summary.logons] == [
        (PHONE, "WEP key", 0, 1, []), (OTHER, "WPA3 password", 1, 0, [])]


def test_company_logons_name_the_account(tmp_path) -> None:
    def eap(ts, code, more, to_net):
        return _data(ts, EAPOL + struct.pack(">BBHBBH", 2, 0, 4 + len(more), code, 1, 4 + len(more)) + more, to_net=to_net, far=POINT)

    summary = _analyze(tmp_path, [_beacon(0, POINT, extra=_rsn(1)), *_join(1, keys=1), eap(2, 1, b"\1", False), eap(3, 2, b"\1CORP\\anna", True), eap(4, 3, b"", False)])
    row, = summary.logons
    assert (row.method, row.accounts, row.attempts, row.accepted_count, row.hashes) == ("802.1X", {"CORP\\anna"}, 1, 1, [])


def test_guessing_a_routers_pin(tmp_path) -> None:
    name = b"\1WFA-SimpleConfig-Registrar-1-0"
    ask = EAPOL + struct.pack(">BBHBBH", 1, 0, 4 + len(name), 2, 1, 4 + len(name)) + name
    summary = _analyze(tmp_path, [_beacon(0, POINT, extra=_rsn(2)), *(_data(1 + n, ask, far=POINT) for n in range(11))])
    assert _titles(summary) == [("high", "Guessing of a router's WPS PIN")]
    assert summary.logons[0].method == "WPS PIN"
    setup = ask.replace(b"Registrar-1-0", b"Enrollee-1-0!")
    assert not _analyze(tmp_path / "..", [_beacon(0, POINT, extra=_rsn(2)), *(_data(1 + n, setup, far=POINT) for n in range(11))]).detections


def test_a_flood_of_forged_goodbyes(tmp_path) -> None:
    packets = [_beacon(0, POINT, extra=_rsn(2)), *_join(1), *_handshake(2)]
    for n in range(64):  # aireplay-ng: to the device and to the access point
        packets += [_away(3 + n / 50, POINT, PHONE, 7, number=2 * n), _away(3.01 + n / 50, PHONE, POINT, 7, number=2 * n + 1)]
    summary = _analyze(tmp_path, packets + [*_join(10), *_handshake(11)])
    assert _titles(summary) == [("high", "Deauthentication flood")]
    finding = summary.detections[0]
    assert (finding["src"], finding["dst"], finding["attack"]) == (None, POINT, "T1498")
    assert finding["details"].startswith(f"home: 128 unsigned frames send {PHONE} away, reason 7 not joined; 1 device logged on again")
    assert {(row.sender, row.target): row.packets for row in summary.goodbyes} == {(POINT, PHONE): 64, (PHONE, POINT): 64}
    text = render_wlan_summary(summary)
    assert "attack on a Wi-Fi network" in text and "Sent away" in text


def test_goodbyes_that_are_no_flood(tmp_path) -> None:
    """An access point answers each frame of a device that never joined with
    one; signed goodbyes prove their sender; a few are how devices leave."""
    packets = [_beacon(0, POINT, extra=_rsn(2))]
    for n in range(80):
        packets += [_data(1 + n / 50, bytes(3) + b"\x20" + bytes(40), sealed=True, number=2 * n), _away(1.01 + n / 50, POINT, PHONE, 7, 10, number=2 * n + 1)]
        packets += [_away(5 + n / 50, POINT, OTHER, 7, flags=0x40, number=1000 + n)]
    packets += [_away(20 + n, POINT, OTHER, 3) for n in range(20)]
    assert not _analyze(tmp_path, packets).detections


def _networks(count, clock, names=None, step=0.1, rounds=8):
    return [_beacon(n * step * count + i * step, f"06:00:00:00:01:{i:02x}", name=(names or f"net{i}").encode(), clock=clock(n * count + i))
            for n in range(rounds) for i in range(count)]


@pytest.mark.parametrize("clock", [lambda n: 9095990941, lambda n: (n + 1) * 102400 * 5], ids=["stands still", "one counter for all"])
def test_made_up_networks(tmp_path, clock) -> None:
    summary = _analyze(tmp_path, [_beacon(n, POINT, extra=_rsn(2)) for n in range(9)] + _networks(12, clock))
    assert _titles(summary) == [("high", "Beacon flood with made-up networks")]
    assert sum(net.made_up for net in summary.networks) == 12 and not summary.networks[0].made_up
    named = summary.detections[0]["evidence"]  # as many beacons each: not in the order of a set, another one in each process
    assert len(named) > 3 and named == sorted(named)
    text = render_wlan_summary(summary)
    assert "1 network ·" in text and "net3" not in text.split("Networks")[1].split("Frames")[0]


def test_a_flood_that_hides_a_real_network(tmp_path) -> None:
    summary = _analyze(tmp_path, [_beacon(n, POINT, extra=_rsn(2)) for n in range(9)] + _networks(12, lambda n: 9095990941, names="home"))
    finding, = summary.detections
    assert finding["attack"] == "T1557.004" and f"hide the real home ({POINT})" in finding["details"]


def test_many_real_networks_are_no_flood(tmp_path) -> None:
    packets = [_beacon(n * 5 + i / 10, f"06:00:00:00:01:{i:02x}", name=f"net{i}".encode(), extra=_rsn(2), clock=int((n * 5 + i / 10 + 977 * i + 5) * 1e6))
               for n in range(8) for i in range(20)]
    summary = _analyze(tmp_path, packets)
    assert not summary.detections and not any(net.made_up for net in summary.networks)


def test_two_access_points_with_one_address(tmp_path) -> None:
    packets = []
    for n in range(30):
        packets += [_beacon(n, POINT, extra=_rsn(2)), _beacon(n + 0.5, POINT, extra=_rsn(2), clock=int((n + 7.5) * 1e6))]
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [("high", "Two access points use one address")]
    restarted = [_beacon(n, POINT, extra=_rsn(2), clock=int((n + (5000 if n < 15 else -14)) * 1e6)) for n in range(30)]
    assert not _analyze(tmp_path / "..", restarted).detections


def test_an_access_point_that_answers_to_any_name(tmp_path) -> None:
    summary = _analyze(tmp_path, [_beacon(n, POINT, name=name, extra=_rsn(2), subtype=5, to=PHONE) for n, name in enumerate((b"home", b"airport", b"cafe"))])
    assert _titles(summary) == [("high", "Access point answers to any name")]
    assert "airport, cafe, home" in summary.detections[0]["details"]


def test_an_open_copy_of_a_protected_network(tmp_path) -> None:
    summary = _analyze(tmp_path, [_beacon(0, POINT, extra=_rsn(2)), _beacon(1, OTHER, privacy=False)])
    assert _titles(summary) == [("warning", "Open copy of a protected network")]
    assert summary.detections[0]["src"] == OTHER


def test_replayed_wep_packets(tmp_path) -> None:
    packets = [_beacon(0, POINT)]
    packets += [_data(1 + n / 100, struct.pack("<I", 0x100 + n % 7) + bytes(60), sealed=True, number=n) for n in range(400)]
    packets += [_data(1.005 + n / 100, struct.pack("<I", 0x5000 + n) + bytes(60), sealed=True, to_net=False, device=ALL, number=2000 + n) for n in range(400)]
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [("high", "WEP key attacked by replayed packets"), ("warning", "Network protected by WEP only")]
    assert "400 frames, only 7 of them different" in summary.detections[0]["details"] and "(400 captured)" in summary.detections[0]["details"]
    busy = [_beacon(0, POINT), *(_data(1 + n / 100, struct.pack("<I", 0x100 + n) + bytes(60), sealed=True, number=n) for n in range(400))]
    assert _titles(_analyze(tmp_path / "..", busy)) == [("warning", "Network protected by WEP only")]


def test_an_authentication_flood(tmp_path) -> None:
    ask = struct.pack("<HHH", 0, 1, 0)
    summary = _analyze(tmp_path, [_beacon(0, POINT, extra=_rsn(2)), *(_frame(1 + n / 100, 0, 11, POINT, f"02:00:00:00:09:{n:02x}", POINT, ask) for n in range(60))])
    assert _titles(summary) == [("high", "Authentication flood")]
    many = [_beacon(0, POINT, extra=_rsn(2))]
    for n in range(60):
        many += _join(1 + n, device=f"02:00:00:00:09:{n:02x}")
    assert not _analyze(tmp_path / "..", many).detections


def test_readable_frames_of_an_open_network(tmp_path) -> None:
    ask = bytes(LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0, code=0x0806) / ARP(psrc="10.0.0.5", pdst="10.0.0.1"))
    again = _data(2, ask, number=9)
    repeated = _data(2.01, ask, number=9)
    repeated[Dot11].FCfield = 0x09  # sent again by the card
    summary = _analyze(tmp_path, [_beacon(0, POINT, privacy=False), again, repeated])
    phone, = summary.clients
    assert (phone.ips, phone.data_packets, phone.sent_bytes, phone.networks) == ({"10.0.0.5"}, 1, len(ask), {"home"})
    assert _titles(summary) == [("low", "Open network in use")]


def test_damaged_frames_are_counted_but_not_read(tmp_path) -> None:
    bad = RadioTap(present="Flags", Flags="badFCS") / Dot11(type=0, subtype=8, addr1=ALL, addr2=OTHER, addr3=OTHER) / Raw(bytes(12) + _element(0, b"noise"))
    good = RadioTap(present="Flags", Flags="FCS") / Dot11FCS(type=0, subtype=8, addr1=ALL, addr2=POINT, addr3=POINT) / Raw(struct.pack("<QHH", 5, 100, 1) + _element(0, b"home"))
    bad.time = good.time = T0
    summary = _analyze(tmp_path, [bad, good])
    assert (summary.wlan_packets, summary.broken_packets, [net.ssid for net in summary.networks]) == (1, 1, ["home"])


def test_other_captures_have_no_wlan(tmp_path) -> None:
    from scapy.all import IP, UDP, Ether

    summary = _analyze(tmp_path, [Ether() / IP() / UDP() / Raw(b"x")])
    assert summary.total_packets == 1 and not summary.wlan_packets
    assert "no 802.11 frames" in render_wlan_summary(summary)


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _analyze(tmp_path, [_beacon(0, POINT, extra=_rsn(2), signal=-40), *_join(1), *_handshake(2)])
    path = tmp_path / "air.pcap"
    assert analyze_wlan(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk


def test_the_protocol_table_names_the_frames_and_points_here(tmp_path) -> None:
    """Not by the element that comes last in them."""
    from pcapper.protocols import analyze_protocols
    from pcapper.reporting import render_protocols_summary

    frames = [_beacon(1, POINT), _data(2, b"\1\2\3\4" * 9, sealed=True), *_handshake(3)]
    path = tmp_path / "air.pcap"
    wrpcap(str(path), frames)
    summary = analyze_protocols(path, show_status=False)
    assert dict(summary.port_protocols) == {"Wi-Fi management": 1, "Wi-Fi data, encrypted": 1, "EAPOL": 4}
    assert "--wlan" in render_protocols_summary(summary)
