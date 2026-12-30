"""--qos: who marks which traffic (DSCP, VLAN and Wi-Fi priorities), and what the
network made of the marks: proven by a packet seen on both sides of a router, or
by an ICMP error that quotes it."""

from __future__ import annotations

import struct
from pathlib import Path

from ot_talk import CLIENT, CLIENT_MAC, DEVICE, OTHER, T0, ether, save
from scapy.all import ICMP, IP, TCP, UDP, Ether, IPv6, Raw

from pcapper.frame_heads import mac_ends, read_head
from pcapper.qos import analyze_qos, mark_name, merge_qos_summaries
from pcapper.reporting import render_qos_summary

EF, AF21, CS3 = 46, 18, 24
ROUTER = "10.0.0.1"


def _packet(src: str, dst: str, layer, *, mark: int = 0, ecn: int = 0, ttl: int = 64, number: int = 7, at: float = 0.0, data: bytes = b"voice"):
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst, tos=mark << 2 | ecn, ttl=ttl, id=number) / layer
    packet = packet / Raw(load=data) if data else packet
    packet.time = T0 + at
    return packet


def _call(count: int = 10, mark: int = EF) -> list:
    """A phone's voice, marked, and the answers, which aren't."""
    out = []
    for n in range(count):
        out.append(_packet(CLIENT, DEVICE, UDP(sport=49_500, dport=5060), mark=mark, number=100 + n, at=n))
        out.append(_packet(DEVICE, CLIENT, UDP(sport=5060, dport=49_500), number=200 + n, at=n + 0.5))
    return out


def _qos(folder: Path, *packets: list, name: str = "talk.pcap", **how):
    return analyze_qos(save(folder, *packets, name=name), show_status=False, **how)


def _radio(folder: Path, *frames: bytes, name: str = "radio.pcap") -> Path:
    path = folder / name
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
                     + b"".join(struct.pack("<IIII", int(T0) + n, 0, len(frame), len(frame)) + frame for n, frame in enumerate(frames)))
    return path


# ---- marks ----


def test_who_marks_what(tmp_path) -> None:
    summary = _qos(tmp_path, _call())
    row, = summary.marks
    assert (row.kind, row.value, row.name, row.meant_for, row.packets, dict(row.senders)) == ("DSCP", EF, "EF", "voice", 10, {CLIENT: 10})
    talk, = summary.talks
    assert (talk.client, talk.server, talk.service, dict(talk.client_marks), dict(talk.server_marks)) == (CLIENT, DEVICE, "SIP", {"EF": 10},
                                                                                                          {"none": 10})
    assert (summary.marked_packets, summary.total_packets, summary.changes, summary.errors) == (10, 20, [], [])
    text = render_qos_summary(summary)
    assert "50.0% of the packets ask for a priority" in text and "--voip" in text


def test_traffic_without_marks_has_nothing_to_tell(tmp_path) -> None:
    assert "no priority marks in this capture" in render_qos_summary(_qos(tmp_path, _call(mark=0)))


def test_the_names_of_marks() -> None:
    assert [mark_name(value) for value in (0, EF, AF21, 48, 5)] == ["none", "EF", "AF21", "CS6", "DSCP 5"]


def test_the_older_type_of_service_and_unknown_numbers(tmp_path) -> None:
    summary = _qos(tmp_path, [_packet(CLIENT, DEVICE, TCP(sport=40_000, dport=22), mark=value, number=n + 1, at=n) for n,
                              value in enumerate((4, 4, 5))])
    assert [(row.name, row.meant_for, row.packets) for row in summary.marks] == [("TOS low delay", "typing", 2), ("DSCP 5", "no standard use", 1)]


def test_marks_of_ipv6(tmp_path) -> None:
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IPv6(src="fe80::1", dst="fe80::2", tc=CS3 << 2)
    packet = packet / UDP(sport=49_500, dport=5061) / Raw(load=b"hi")
    packet.time = T0
    row, = _qos(tmp_path, [packet]).marks
    assert (row.name, dict(row.senders)) == ("CS3", {"fe80::1": 1})


def test_vlan_priorities_of_frames_without_ip(tmp_path) -> None:
    summary = _qos(tmp_path, ether(0x88B8, [("*", b"\0\1\0\x0a\0\0\0\0")] * 3, vlan=True, group="01:0c:cd:01:00:00"))
    assert [(row.kind, row.value, row.meant_for, row.packets) for row in summary.marks] == [("VLAN priority", 6, "internetwork control", 3)]
    talk, = summary.talks
    assert (talk.client, talk.server, talk.service, dict(talk.client_marks)) == (CLIENT_MAC, "01:0c:cd:01:00:00", "IEC 61850 GOOSE", {"VLAN 6": 3})


def test_wifi_priorities_of_encrypted_frames(tmp_path) -> None:
    station, access_point, server = bytes.fromhex("020000000031"), bytes.fromhex("020000000032"), bytes.fromhex("020000000033")
    upwards = b"\x88\x41\0\0" + access_point + station + server + b"\0\0" + b"\x06\0" + bytes(24)
    empty = b"\xc8\x41\0\0" + access_point + station + server + b"\0\0" + b"\x07\0"  # carries nothing
    summary = analyze_qos(_radio(tmp_path, upwards, empty), show_status=False)
    assert [(row.kind, row.value, row.meant_for, row.packets, dict(row.senders)) for row in summary.marks] == [("Wi-Fi priority", 6, "voice", 1,
                                                                                                                {"02:00:00:00:00:31": 1})]
    assert [(talk.client, talk.server, talk.service) for talk in summary.talks] == [("02:00:00:00:00:31", "02:00:00:00:00:33", "encrypted Wi-Fi")]


def test_the_addresses_of_a_radio_frame() -> None:
    addresses = [bytes([2, 0, 0, 0, 0, n]) for n in (1, 2, 3, 4)]
    names = ["02:00:00:00:00:0" + str(n) for n in (1, 2, 3, 4)]
    for flags, ends in ((0, (1, 0)), (1, (1, 2)), (2, (2, 0)), (3, (3, 2))):  # by the bits "to the access point" and "from it"
        frame = b"\x08" + bytes([flags]) + b"\0\0" + b"".join(addresses[:3]) + b"\0\0" + addresses[3] + bytes(8)
        assert mac_ends(frame, read_head(frame, 105)) == (names[ends[0]], names[ends[1]])


# ---- what the network makes of them ----


def test_a_mark_changed_on_the_way_as_an_error_quotes_it(tmp_path) -> None:
    sent = _packet(CLIENT, DEVICE, UDP(sport=49_500, dport=9), number=77)
    quoted = sent[IP].copy()
    quoted.tos, quoted.ttl = AF21 << 2, 61
    error = _packet(DEVICE, CLIENT, ICMP(type=3, code=3) / bytes(quoted)[:28], number=9, at=0.1, data=b"")
    change, = _qos(tmp_path, [sent, error]).changes
    assert (change.sender, change.receiver, change.sent, change.arrived, change.where, change.packets) == (CLIENT, DEVICE, "none", "AF21",
                                                                                                           f"quoted by {DEVICE}", 1)


def test_a_mark_changed_by_a_router(tmp_path) -> None:
    before, after = [_packet(CLIENT, "10.9.9.9", UDP(sport=49_500, dport=5060), mark=mark, ttl=ttl, number=5, at=at) for mark, ttl,
                     at in ((EF, 64, 0.0), (0, 63, 0.001))]
    summary = _qos(tmp_path, [before, after])
    change, = summary.changes
    assert (change.sent, change.arrived, change.where) == ("EF", "none", "seen on both sides of a router, TTL 64 and 63")
    assert "the network changes marks on the way" in render_qos_summary(summary)


def test_other_packets_of_the_same_sender_prove_nothing(tmp_path) -> None:
    """Without a number of their own two packets can't be told to be one; and a
    host that marks one packet and not the next changed nothing on the way."""
    unnumbered = [_packet(CLIENT, DEVICE, UDP(sport=49_500, dport=5060), mark=mark, ttl=ttl, number=0, at=at) for mark, ttl,
                  at in ((EF, 64, 0.0), (0, 63, 0.1))]
    two = [_packet(CLIENT, DEVICE, UDP(sport=49_500, dport=5060), mark=mark, number=number, at=5 + number) for mark, number in ((EF, 1), (0, 2))]
    assert _qos(tmp_path, unnumbered, two).changes == []


def test_a_full_queue_on_the_way(tmp_path) -> None:
    flow = [_packet(CLIENT, DEVICE, TCP(sport=40_000, dport=443), ecn=2 if n else 3, number=n + 1, at=n) for n in range(10)]
    careless = [_packet(OTHER, DEVICE, TCP(sport=40_000, dport=443), ecn=3, number=n + 1, at=n) for n in range(10)]  # sets both bits itself
    summary = _qos(tmp_path, flow, careless)
    assert (summary.able_packets, summary.congested_packets, dict(summary.congested)) == (10, 1, {f"{CLIENT} -> {DEVICE}": 1})
    assert "a queue on the way was full" in render_qos_summary(summary)


# ---- limits and several captures ----


def test_one_host_only(tmp_path) -> None:
    other = [_packet(OTHER, DEVICE, UDP(sport=50_001, dport=5060), mark=CS3, number=1)]
    assert [row.name for row in _qos(tmp_path, _call(), other, filter_ip=OTHER).marks] == ["CS3"]


def test_a_limit_is_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PCAPPER_MAX_QOS_TALKS", "100")
    many = [_packet(f"10.1.{n // 200}.{n % 200 + 1}", DEVICE, UDP(sport=49_500, dport=5060), mark=EF, number=n + 1, at=n) for n in range(120)]
    summary = _qos(tmp_path, many)
    assert len(summary.talks) == 100 and summary.marks[0].packets == 120
    assert ["PCAPPER_MAX_QOS_TALKS" in error for error in summary.errors] == [True]


def test_captures_add_up(tmp_path) -> None:
    merged = merge_qos_summaries([_qos(tmp_path, _call(), name="one.pcap"), _qos(tmp_path, _call(4), name="two.pcap")])
    assert (merged.total_packets, merged.marked_packets, merged.marks[0].packets, merged.marks[0].senders[CLIENT]) == (28, 14, 14, 14)
    talk, = merged.talks
    assert dict(talk.client_marks) == {"EF": 14}
    assert (merged.first_seen, merged.last_seen) == (T0, T0 + 9.5)
