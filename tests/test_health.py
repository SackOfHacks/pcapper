"""--health: segments lost before and behind the capture point, needless repeats,
holes of the capture, full buffers, waiting times, requests without an answer,
control cycles, packets that come by twice or go in circles, and segments that
somebody slipped into a connection."""

from __future__ import annotations

from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, T0, ether, save
from scapy.all import IP, TCP, UDP, Ether, IPv6, Padding, Raw, rdpcap

from pcapper.health import HealthSummary, analyze_health, merge_health_summaries
from pcapper.reporting import render_health_summary, set_verbose_output

SERVER = "10.0.0.80"
_NUMBER = [100]


def _seg(at: float, src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: str = "A", data: bytes = b"", *, window: int = 8000,
         ttl: int = 64, number: int | None = None, mac: str = "02:00:00:00:00:01"):
    _NUMBER[0] += 1
    packet = Ether(src=mac, dst="02:00:00:00:00:02") / IP(src=src, dst=dst, ttl=ttl, id=_NUMBER[0] if number is None else number) / TCP(
        sport=sport, dport=dport, seq=seq, ack=ack if "A" in flags else 0, flags=flags, window=window)
    packet = packet / Raw(load=data) if data else packet
    packet.time = T0 + at
    return packet


class _Link:
    """A connection to port 80, opened, whose sides count for themselves."""

    def __init__(self, sport: int = 40_000, at: float = 0.0, client: str = CLIENT, server: str = SERVER, port: int = 80) -> None:
        self.client, self.server, self.sport, self.port = client, server, sport, port
        self.c, self.s, self.packets = 1000, 5000, []
        self.add(at, "c", flags="S")
        self.add(at + 0.02, "s", flags="SA")
        self.add(at + 0.04, "c")

    def add(self, at: float, side: str, data: bytes = b"", flags: str = "", *, seq: int | None = None, ack: int | None = None, seen: bool = True,
            **more):
        ends = (self.client, self.server, self.sport, self.port) if side == "c" else (self.server, self.client, self.port, self.sport)
        own, other = (self.c, self.s) if side == "c" else (self.s, self.c)
        flags = flags or ("PA" if data else "A")
        packet = _seg(at, *ends, own if seq is None else seq, other if ack is None else ack, flags, data, **more)
        if seq is None:
            step = len(data) + ("S" in flags or "F" in flags)
            self.c, self.s = (self.c + step, self.s) if side == "c" else (self.c, self.s + step)
        if seen:
            self.packets.append(packet)
        return packet


def _health(tmp_path: Path, *talks: list, name: str = "talk.pcap"):
    return analyze_health(save(tmp_path, *talks, name=name), show_status=False)


def _titles(summary) -> list[tuple]:
    return [(item["severity"], item["summary"], item.get("src", ""), item.get("dst", "")) for item in summary.detections]


def _way(summary, sender: str = SERVER):
    row, = [way for way in summary.ways if way.sender == sender]
    return row


# ---- losses ----


def test_the_padding_of_a_short_frame_is_no_data(tmp_path) -> None:
    """An acknowledgement is filled up to Ethernet's 60 bytes: three of them
    are no segments sent again."""
    link = _Link()
    for number in range(3):
        bare = link.add(1.0 + number, "c", seen=False)
        padded = bare / Padding(load=bytes(6))
        padded.time = bare.time
        link.packets.append(padded)
    assert _health(tmp_path, link.packets).ways == []


def test_a_quiet_connection_has_nothing_to_tell(tmp_path) -> None:
    link = _Link()
    link.add(1.0, "c", b"GET / HTTP/1.1\r\n\r\n")
    link.add(1.1, "s", b"x" * 500)
    summary = _health(tmp_path, link.packets)
    assert (summary.connections, dict(summary.outcomes), summary.detections, summary.errors) == (1, {"answered": 1}, [], [])
    assert (_way(summary).segments, _way(summary).bytes, _way(summary).again_count) == (1, 500, 0)
    text = render_health_summary(summary)
    assert "nothing gets lost or stuck" in text and "2 segments, none sent again" in text


def test_where_a_segment_was_lost(tmp_path) -> None:
    link = _Link()
    link.add(1.00, "s", b"a" * 100)
    first = link.s
    link.add(1.01, "s", b"b" * 100, seen=False)  # lost before it got here
    link.add(1.02, "s", b"c" * 100)
    link.add(1.50, "s", b"b" * 100, seq=first)
    link.add(2.00, "s", b"c" * 100, seq=first + 100)  # had been here: lost behind the capture point
    link.add(2.10, "c", ack=link.s)
    link.add(2.50, "s", b"c" * 100, seq=first + 100)  # the client has it already
    way = _way(_health(tmp_path, link.packets))
    assert (way.segments, way.again_count, way.unseen_count, way.needless_count, way.reordered_count, way.missing_count) == (5, 3, 1, 1, 0, 0)


def test_an_overtaken_segment_is_no_loss(tmp_path) -> None:
    link = _Link()
    link.add(1.000, "s", b"a" * 100)
    late = link.add(1.0015, "s", b"b" * 100, seen=False)
    link.add(1.001, "s", b"c" * 100)
    link.packets.append(late)
    way = _way(_health(tmp_path, link.packets))
    assert (way.segments, way.again_count, way.reordered_count) == (3, 0, 1)


def test_what_the_capture_lacks_is_no_loss_on_the_way(tmp_path) -> None:
    link = _Link()
    for number in range(20):
        link.add(1.0 + number, "s", b"d" * 1000, seen=number % 2 == 0)
        link.add(1.1 + number, "c")  # confirms all of it
    summary = _health(tmp_path, link.packets)
    way = _way(summary)
    assert (way.segments, way.again_count, way.missing_count, way.missing_bytes) == (10, 0, 10, 10_000)
    assert _titles(summary) == [("low", "Segments missing from the capture", "", "")]


def test_an_answer_captured_before_its_data_is_no_hole(tmp_path) -> None:
    link = _Link()
    data = link.add(1.0002, "s", b"d" * 100, seen=False)
    link.add(1.0001, "c")  # the network card handed the confirmation over first
    link.packets.append(data)
    way = _way(_health(tmp_path, link.packets))
    assert (way.segments, way.again_count, way.missing_count) == (1, 0, 0)


@pytest.mark.parametrize("repeats, total, severity", [(4, 60, None), (5, 200, "low"), (10, 100, "warning"), (5, 40, "low")])
def test_losses_are_graded_by_their_share(tmp_path, repeats, total, severity) -> None:
    link = _Link()
    for number in range(total):
        start = link.s
        link.add(1.0 + number, "s", b"d" * 100)
        if number < repeats:
            link.add(1.5 + number, "s", b"d" * 100, seq=start)
        link.add(1.8 + number, "c")
    summary = _health(tmp_path, link.packets)
    assert _titles(summary) == ([(severity, "Segments lost on the way", SERVER, CLIENT)] if severity else [])
    if severity:
        assert f"of {total + repeats} segments sent again ({repeats})" in str(summary.detections[0]["details"])


def test_syn_fin_and_keepalive_are_no_losses(tmp_path) -> None:
    link = _Link()
    link.packets.insert(1, _seg(0.01, CLIENT, SERVER, 40_000, 80, 1000, 0, "S"))
    link.add(1.0, "c", b"x" * 10)
    link.add(5.0, "c", b"\0", flags="A", seq=link.c - 1)  # keeps the connection alive
    end = link.c
    link.add(6.0, "c", flags="FA")
    link.add(7.0, "c", flags="FA", seq=end)
    summary = _health(tmp_path, link.packets)
    assert (_way(summary, CLIENT).segments, _way(summary, CLIENT).again_count) == (1, 0)
    assert (summary.opened_again_count, summary.closed_again_count) == (1, 1)


def test_a_host_that_fell_silent_is_told_apart_from_losses(tmp_path) -> None:
    links = []
    for number in range(3):
        link = _Link(40_000 + number, at=number * 0.001)
        start = link.c
        for turn in range(6):
            link.add(1.0 + turn * 2, "c", b"are you there", seq=start)
        links.append(link.packets)
    summary = _health(tmp_path, *links)
    way = _way(summary, CLIENT)
    assert (way.segments, way.again_count, way.deserted_count) == (3, 0, 3)
    assert _titles(summary) == [("low", "Host falls silent in open connections", SERVER, CLIENT)]


def test_made_up_sequence_numbers_prove_no_loss(tmp_path) -> None:
    link = _Link()
    for number in range(12):
        link.add(1.0 + number, "s", f"message {number}".encode().ljust(60, b"."), seq=5001)
    summary = _health(tmp_path, link.packets)
    assert (summary.made_up_count, summary.ways, summary.detections) == (1, [], [])


def test_a_full_buffer_stops_a_transfer(tmp_path) -> None:
    link = _Link()
    link.add(1.0, "s", b"d" * 1000)
    link.add(1.1, "c", window=0)
    link.add(4.1, "c", window=8000)
    link.add(5.0, "s", b"d" * 1000)
    link.add(5.1, "c", window=0)
    link.add(5.2, "c", window=0)
    link.add(17.2, "c", window=8000)
    link.add(18.0, "s", b"d" * 10)
    summary = _health(tmp_path, link.packets)
    way = _way(summary)
    assert (way.full_count, way.stalled, summary.zero_window_count) == (2, pytest.approx(15.1), 3)
    assert _titles(summary) == [("warning", "Receiver can't keep up", CLIENT, SERVER)]


def test_a_window_that_closes_after_the_end_stops_nothing(tmp_path) -> None:
    link = _Link()
    link.add(1.0, "s", b"d" * 100, flags="FA")
    for number in range(4):
        link.add(2.0 + 30 * number, "c", window=0)
    assert _way(_health(tmp_path, link.packets)).full_count == 0


# ---- waiting ----


def test_waiting_times_of_a_service(tmp_path) -> None:
    link = _Link()
    for number, waits in enumerate((0.1, 0.1, 0.1, 0.9)):
        link.add(1.0 + number * 2, "c", b"ask")
        link.add(1.0 + number * 2 + waits, "s", b"say")
    row, = _health(tmp_path, link.packets).services
    assert (row.server, row.port, row.service, row.clients, row.connections, row.requests) == (SERVER, 80, "HTTP", {CLIENT}, 1, 4)
    assert dict(row.replies) == {100_000: 3, 900_000: 1} and dict(row.handshakes) == {20_000: 1}


def test_requests_that_a_service_cuts_off(tmp_path) -> None:
    links = []
    for number in range(6):
        link = _Link(40_000 + number, at=float(number))
        link.add(number + 0.1, "c", b"GET / HTTP/1.1\r\n\r\n")
        link.add(number + 0.2, "s", flags="RA")
        links.append(link.packets)
    assert _titles(_health(tmp_path, *links)) == [("warning", "Connections cut instead of an answer", SERVER, CLIENT)]


def _dns(at: float, number: int, answers: bool, sport: int = 50_000):
    ends = (IP(src=SERVER, dst=CLIENT) / UDP(sport=53, dport=sport)) if answers else (IP(src=CLIENT, dst=SERVER) / UDP(sport=sport, dport=53))
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ends / Raw(
        load=number.to_bytes(2, "big") + (b"\x81\x80" if answers else b"\x01\0") + b"\0\x01" + bytes(6) + b"\x01a\0\0\x01\0\x01")
    packet.time = T0 + at
    return packet


def test_requests_without_an_answer(tmp_path) -> None:
    asked = [_dns(number, number, False) for number in range(20)]
    asked += [_dns(number + 0.5, number, False) for number in range(20)]  # the same question again
    other = _Link(at=30.0).packets  # the client gets answers in this capture
    summary = _health(tmp_path, asked, other)
    row, = [row for row in summary.services if row.transport == "UDP"]
    assert (row.requests, sum(row.replies.values())) == (20, 0)
    assert _titles(summary) == [("warning", "Service leaves requests unanswered", SERVER, CLIENT)]
    # A capture of one side alone, and a question at its very end, prove nothing.
    assert not _health(tmp_path, asked, name="one-sided.pcap").detections
    answered = _health(tmp_path, asked, [_dns(number + 0.6, number, True) for number in range(20)], [_dns(30.5, 99, False)], other,
                       name="answered.pcap")
    row, = [row for row in answered.services if row.transport == "UDP"]
    assert (row.requests, dict(row.replies), answered.detections) == (20, {600_000: 20}, [])


# ---- control cycles ----


def _beats(every: float, count: int, pause_at: int = -1, pause: float = 0.0) -> list:
    packets, at = [], T0
    for number in range(count):
        packet, = ether(0x8892, [("d", b"\x80\x01" + number.to_bytes(4, "big") + bytes(30))], at=at)
        packets.append(packet)
        at += every if number != pause_at else pause
    return packets


def test_cyclic_data_that_stays_away(tmp_path) -> None:
    steady = _health(tmp_path, _beats(0.002, 200))
    row, = steady.cycles
    assert (row.protocol, row.what, row.frames, row.every, row.later_than(2)) == ("PROFINET", "frame 0x8001", 200, pytest.approx(0.002), 0)
    assert not steady.detections
    broken = _health(tmp_path, _beats(0.002, 200, pause_at=99, pause=0.05), name="broken.pcap")
    assert [(item["severity"], item["summary"]) for item in broken.detections] == [("warning", "Cyclic data interrupted")]
    assert "every 2.0 ms, but stayed away 1 time, for up to 50.0 ms (25 cycles)" in str(broken.detections[0]["details"])


def test_polls_are_known_without_their_running_number(tmp_path) -> None:
    link = _Link(port=502, server=DEVICE)
    for number in range(30):
        for first in (0, 100):
            link.add(1.0 + number + first / 1000, "c", number.to_bytes(2, "big") + b"\0\0\0\x06\x01\x03" + first.to_bytes(2, "big") + b"\0\x0a")
    row, = _health(tmp_path, link.packets).cycles
    assert (row.protocol, row.kind, row.sender, row.receiver, row.what, row.requests, row.frames) == ("Modbus", "asked", CLIENT, DEVICE,
                                                                                                      "2 requests", 2, 60)
    assert row.every == pytest.approx(1.0)


def test_requests_now_and_then_are_no_cycle(tmp_path) -> None:
    link, at = _Link(port=502, server=DEVICE), 1.0
    for number in range(30):
        link.add(at, "c", number.to_bytes(2, "big") + b"\0\0\0\x06\x01\x03\0\0\0\x0a")
        at += (0.2, 3.0, 9.0)[number % 3]
    assert not _health(tmp_path, link.packets).cycles


# ---- copies, circles, forgeries ----


def test_packets_that_a_mirror_port_copies_count_once(tmp_path) -> None:
    link = _Link()
    for number in range(20):
        link.add(1.0 + number, "c", b"ask")
        link.add(1.1 + number, "s", b"say")
    copies = []
    for packet in link.packets:
        copy = packet.copy()
        copy.time = packet.time + 0.0001
        copies.append(copy)
    summary = _health(tmp_path, link.packets, copies)
    assert (summary.twice_count, summary.routed_count) == (43, 0)
    assert all(way.again_count == 0 and way.segments == 20 for way in summary.ways)
    assert _titles(summary) == [("low", "Packets captured twice", "", "")]


def test_a_packet_on_both_sides_of_a_router(tmp_path) -> None:
    link = _Link()
    for number in range(20):
        link.add(1.0 + number, "c", b"ask")
    behind = []
    for packet in link.packets:
        copy = packet.copy()
        copy[IP].ttl, copy.time = 63, packet.time + 0.0001
        behind.append(copy)
    summary = _health(tmp_path, link.packets, behind)
    assert (summary.twice_count, summary.routed_count) == (23, 23)
    assert "before and behind a router" in str(summary.detections[0]["details"])


def test_a_sender_that_numbers_all_packets_alike_is_not_copied(tmp_path) -> None:
    link = _Link()
    for number in range(40):
        link.add(1.0 + number * 0.05, "c", b"\x16", seq=2000 + number * 5, number=1)
    beacons = [_seg(3.0 + number * 0.05, "10.0.0.7", SERVER, 50_000, 81, 77, 0, "S", number=1) for number in range(40)]
    assert _health(tmp_path, link.packets, beacons).twice_count < 5


def test_packets_in_a_routing_loop(tmp_path) -> None:
    lap = [_seg(1.0 + n * 0.001, CLIENT, "10.9.9.9", 40_000, 80, 1000, 0, "S", ttl=64 - 2 * n, number=77) for n in range(20)]
    summary = _health(tmp_path, lap)
    assert _titles(summary) == [("warning", "Packets go in circles", CLIENT, "10.9.9.9"), ("low", "Packets captured twice", "", "")]
    circle, = summary.circles
    assert (circle.packets, circle.last_ttl) == (1, 26)


def _slashdot() -> _Link:
    """A forged answer that arrives before the true one."""
    link = _Link(server="93.184.216.34")
    link.packets[1][IP].ttl = 241
    link.add(1.0, "c", b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
    start = link.s
    link.add(1.01, "s", b"HTTP/1.1 302 Found\r\nLocation: http://elsewhere.example/\r\n\r\n", seq=start, ttl=64)
    link.add(1.10, "s", b"HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n" + b"x" * 500, ttl=241)
    link.add(1.20, "s", b"y" * 500, ttl=241)
    return link


def test_a_forged_answer_in_a_connection(tmp_path) -> None:
    summary = _health(tmp_path, _slashdot().packets)
    assert _titles(summary) == [("high", "Forged segment in a connection", "93.184.216.34", CLIENT)]
    finding = summary.detections[0]
    assert (finding["attack"], finding["packet"]) == ("T1557", 5)
    assert str(finding["details"]).startswith("TTL 64 instead of 241, and packet 6 says something else at the same place")
    assert "Location: http://elsewhere.example/" in finding["evidence"][0]
    assert _way(summary, "93.184.216.34").again_count == 0
    assert "somebody interferes with connections" in render_health_summary(summary)


def test_other_content_from_the_same_distance_is_not_forged(tmp_path) -> None:
    link = _slashdot()
    for packet in link.packets:
        packet[IP].ttl = 64
    assert not _health(tmp_path, link.packets).forged


def test_data_in_the_name_of_a_host_that_had_hung_up(tmp_path) -> None:
    link = _Link(port=4712, server=DEVICE)
    link.add(1.0, "s", b"\xaa\x01" + bytes(30))
    link.add(2.0, "c", flags="FA")
    link.add(2.1, "s", flags="RA")
    link.add(3.0, "s", b"\xaa\x01" + bytes(30), ttl=128, mac="02:00:00:00:00:66")
    summary = _health(tmp_path, link.packets)
    assert _titles(summary) == [("high", "Forged segment in a connection", DEVICE, CLIENT)]
    assert "after 10.0.0.9 had closed the connection" in str(summary.detections[0]["details"])


# ---- the report ----


def test_ipv6_and_memory_give_the_same(tmp_path) -> None:
    link = _Link()
    link.add(1.0, "c", b"ask")
    link.add(1.2, "s", b"say")
    v6 = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IPv6(src="fd00::5", dst="fd00::80") / TCP(sport=1, dport=80, seq=1, flags="S")
    v6.time = T0 + 5
    path = save(tmp_path, link.packets, [v6])
    disk = analyze_health(path, show_status=False)
    assert disk.connections == 2
    memory = analyze_health(path, show_status=False, packets=list(rdpcap(str(path))))
    assert memory == disk


def test_several_captures_are_judged_together(tmp_path) -> None:
    parts = []
    for number in range(2):
        link = _Link(at=number * 100.0)
        for turn in range(30):
            start = link.s
            link.add(number * 100.0 + 1 + turn, "s", b"d" * 100)
            if turn < 3:
                link.add(number * 100.0 + 1.5 + turn, "s", b"d" * 100, seq=start)
            link.add(number * 100.0 + 1.8 + turn, "c")
        parts.append(_health(tmp_path, link.packets, name=f"{number}.pcap"))
    assert not any(part.detections for part in parts)
    merged = merge_health_summaries(parts)
    assert (_way(merged).segments, _way(merged).again_count, merged.connections, len(merged.services)) == (66, 6, 2, 1)
    assert _titles(merged) == [("low", "Segments lost on the way", SERVER, CLIENT)]
    assert all(_way(part).again_count == 3 for part in parts)  # the parts stay as they were
    assert "Over time" not in render_health_summary(merged)


def test_the_report_fits_the_line_and_tells_more_with_v(tmp_path) -> None:
    summary = _health(tmp_path, _slashdot().packets, _beats(0.01, 60, 30, 1.0))
    text = render_health_summary(summary)
    assert max(map(len, text.splitlines())) <= 120
    assert "Control cycles" in text and "-v adds  changing distances" in text
    set_verbose_output(True)
    assert "241 (3), 64 (1)" in render_health_summary(summary)


def test_no_packets(tmp_path) -> None:
    path = tmp_path / "empty.pcap"
    path.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    assert "no packets in this capture" in render_health_summary(analyze_health(path, show_status=False))


def test_connections_inside_a_tunnel_are_followed(tmp_path) -> None:
    """VXLAN carries whole frames over UDP."""
    from scapy.all import VXLAN

    link = _Link()
    link.add(1.0, "c", b"GET / HTTP/1.1\r\n\r\n")
    link.add(1.2, "s", b"x" * 500)
    link.add(1.9, "s", b"x" * 500, seq=link.s - 500)
    wrapped = []
    for number, inner in enumerate(link.packets):
        packet = Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:0b") / IP(src="10.1.0.1", dst="10.1.0.2", id=number + 1) / UDP(
            sport=50_123, dport=4789) / VXLAN(vni=7) / inner
        packet.time = inner.time
        wrapped.append(packet)
    summary = _health(tmp_path, wrapped)
    assert (summary.connections, dict(summary.outcomes), _way(summary).segments, _way(summary).again_count) == (1, {"answered": 1}, 2, 1)


def test_a_quiet_capture_changes_nothing(tmp_path) -> None:
    link = _Link()
    for number in range(5):
        link.add(1.0 + number, "s", b"x" * 100)
    alone, quiet = _health(tmp_path, link.packets), HealthSummary(path=tmp_path / "quiet.pcap")
    merged = merge_health_summaries([alone, quiet])
    assert (merged.slices, merged.duration_seconds, merged.outcomes) == (alone.slices, alone.duration_seconds, alone.outcomes)
    twice = merge_health_summaries([alone, alone])
    assert twice.slices == [] and twice.connections == 2  # the course over time is each capture's own


def test_fragments_are_no_holes_in_the_capture(tmp_path) -> None:
    link = _Link()
    for number in range(30):
        link.add(1.0 + number / 10, "s", b"x" * 1000)
        link.add(1.05 + number / 10, "c")
    cut = []
    for packet in link.packets:
        inside = bytes(packet[IP].payload)
        for at in range(0, len(inside), 256):
            piece = Ether(src=packet[Ether].src, dst=packet[Ether].dst) / IP(
                src=packet[IP].src, dst=packet[IP].dst, ttl=packet[IP].ttl, id=packet[IP].id, proto=6, frag=at // 8,
                flags="MF" if at + 256 < len(inside) else 0) / Raw(inside[at:at + 256])
            piece.time = float(packet.time) + at / 1e6
            cut.append(piece)
    plain, pieces = _health(tmp_path, link.packets), _health(tmp_path, cut, name="pieces.pcap")
    assert [(way.sender, way.segments, way.missing_count) for way in pieces.ways] == [(way.sender, way.segments, way.missing_count) for way in plain.ways]
    assert not pieces.detections and pieces.total_packets == len(cut) == pieces.ip_packets
