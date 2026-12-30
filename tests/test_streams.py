"""--streams: TCP connections by Wireshark's numbers, how each came about, what
went each way; and one of them followed. Checked stream by stream against tshark
(tcp.stream, conv,tcp, follow,tcp) on the sample captures."""

from __future__ import annotations

from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, save, tcp

from pcapper.reporting import render_streams_summary, set_verbose_output
from pcapper.streams import StreamSummary, analyze_streams, merge_streams_summaries


def _read(path: Path, **kwargs: object) -> StreamSummary:
    return analyze_streams(path, show_status=False, **kwargs)


TALK = [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n"), ("d", b"\r\nsecond half"), ("c", b"\x00\x01\xff")]


def _flags(*packets: object) -> list:
    return list(packets)


def test_what_went_each_way(tmp_path: Path) -> None:
    talk = tcp(80, TALK)
    (row,) = _read(save(tmp_path, talk)).streams
    assert (row.number, row.client, row.client_port, row.server, row.server_port, row.state) == (0, CLIENT, 40_000, DEVICE, 80, "established")
    assert (row.packets_sent, row.packets_received, row.data_sent, row.data_received) == (4, 3, 21, 30)
    assert row.bytes == sum(len(packet) for packet in talk) and row.duration == 6.0 and row.first_packet == 1


@pytest.mark.parametrize(("said", "expected"), [
    (lambda talk: talk, "established"), (lambda talk: talk[:3], "established"), (lambda talk: talk[:2], "not completed"),
    (lambda talk: talk[:1], "silent"), (lambda talk: talk[3:], "open before"), (lambda talk: talk[3:4], "one side only"),
    (lambda talk: [talk[0], talk[3], talk[4]], "established"),  # both spoke: the capture only lacks the answer to the SYN
])
def test_how_it_came_about(tmp_path: Path, said, expected: str) -> None:
    assert _read(save(tmp_path, said(tcp(80, TALK)))).streams[0].state == expected


def test_a_refused_connection(tmp_path: Path) -> None:
    syn, answer = tcp(80, [])[:2]
    answer["TCP"].flags = "RA"
    (row,) = _read(save(tmp_path, [syn, answer])).streams
    assert (row.state, row.closed_by, row.client) == ("refused", "RST", CLIENT)


def test_the_client_is_who_opened_it(tmp_path: Path) -> None:
    whole = tcp(50_000, TALK, sport=22)  # from the port of a service to one of a client
    assert _read(save(tmp_path, whole, name="a.pcap")).streams[0].server_port == 50_000
    # Without the handshake the ports tell, whoever speaks first.
    (row,) = _read(save(tmp_path, tcp(80, [("d", b"ready"), ("c", b"go")], opened=False), name="b.pcap")).streams
    assert (row.client, row.data_sent, row.data_received) == (CLIENT, 2, 5)


def test_data_counts_once_and_what_is_missing_is_told(tmp_path: Path) -> None:
    talk = tcp(80, [("c", b"a" * 100), ("c", b"b" * 50), ("c", b"c" * 10), ("d", b"done")])
    again = talk[3].copy()
    again.time = float(talk[-1].time) + 1
    del talk[4]
    summary = _read(save(tmp_path, talk + [again]))
    (row,) = summary.streams
    assert (row.packets_sent, row.data_sent, row.missing_bytes) == (5, 110, 50)
    text = render_streams_summary(summary)
    assert "50 B more in 1 stream missing in the capture" in text and "MISSING" in text


def test_filters(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(80, TALK), tcp(443, [("c", b"x")], client=OTHER, sport=40_001), tcp(22, [], sport=40_002)[:1],
                tcp(80, [("c", b"split nee"), ("c", b"dle here")], sport=40_003))

    def numbers(**kwargs: object) -> list[int]:
        return [row.number for row in _read(path, **kwargs).streams]

    assert numbers() == [0, 1, 2, 3]
    assert numbers(filter_ip=OTHER) == [1] and numbers(filter_port=80) == [0, 3] and numbers(established_only=True) == [0, 1, 3]
    assert numbers(stream_search="NEEDLE") == [3]  # across two segments
    text = render_streams_summary(_read(path, stream_search="NEEDLE", filter_port=80))
    assert '1 TCP stream of 4: port 80, with "NEEDLE" in it' in text


def test_one_stream_followed(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(443, [("c", b"x")], sport=40_001, at=1_599_999_000.0), tcp(80, TALK))
    summary = _read(path, stream_id="1")
    assert summary.followed is not None and summary.followed.client_port == 40_000
    assert [(item.packet, item.from_client, item.flags, item.seq, item.ack, item.data) for item in summary.followed_packets] == [
        (5, True, "S", 0, 0, 0), (6, False, "SA", 0, 1, 0), (7, True, "A", 1, 1, 0), (8, True, "PA", 1, 1, 18), (9, False, "PA", 1, 19, 17),
        (10, False, "PA", 18, 19, 13), (11, True, "PA", 19, 31, 3)]
    assert [(part.from_client, part.packet, part.data) for part in summary.streams[1].said] == [
        (True, 8, TALK[0][1]), (False, 9, TALK[1][1] + TALK[2][1]), (True, 11, TALK[3][1])]
    text = render_streams_summary(summary)
    assert "stream 1: 10.0.0.5:40000 -> 10.0.0.9:80, established" in text and "tcp.stream == 1" in text
    assert "server, packet 9, 30 bytes" in text and "    second half" in text and "00 01 ff" in text


def test_a_stream_that_is_not_there(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(80, TALK))
    assert "There is no stream 7: the capture has 1 TCP stream, counted from 0." in render_streams_summary(_read(path, stream_id="7"))
    assert '"0fa9" is no number of a stream' in render_streams_summary(_read(path, stream_id="0fa9"))


def test_content_of_the_streams_shown(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(80, TALK), tcp(4444, [("c", b"hello there")], sport=40_001))
    assert not any(row.said for row in _read(path).streams)
    text = render_streams_summary(_read(path, view_content=True))
    assert "Content" in text and "    GET / HTTP/1.1" in text and "    hello there" in text and "client, packet 7, 18 bytes" in text


def test_every_stream_on_request(tmp_path: Path) -> None:
    path = save(tmp_path, *(tcp(80, TALK, sport=40_000 + n) for n in range(14)))
    short, full = render_streams_summary(_read(path)), render_streams_summary(_read(path, streams_full=True))
    assert "4 more streams" in short and "more streams" not in full
    assert all(f"10.0.0.5:{40_000 + n}" in full for n in range(14))
    set_verbose_output(True)
    assert "FIRST PACKET" in render_streams_summary(_read(path))


def test_a_capture_without_tcp(tmp_path: Path) -> None:
    from ot_talk import udp

    assert "no TCP in this capture" in render_streams_summary(_read(save(tmp_path, udp(53, [("c", b"x")]))))


def test_several_captures_keep_their_streams_apart(tmp_path: Path) -> None:
    summaries = [analyze_streams(save(tmp_path, tcp(80, [("c", name.encode())]), name=f"{name}.pcap"), show_status=False, view_content=True)
                 for name in ("one", "two")]
    merged = merge_streams_summaries(summaries)
    assert [(row.capture, row.number, row.said[0].data) for row in merged.streams] == [("one.pcap", 0, b"one"), ("two.pcap", 0, b"two")]
    text = render_streams_summary(merged)
    assert "2 TCP streams" in text and "stream 0 of two.pcap" in text and "pcapper one.pcap --streams -id 0" in text
    followed = [analyze_streams(tmp_path / f"{name}.pcap", show_status=False, stream_id="0") for name in ("one", "two")]
    assert "number 0" in render_streams_summary(merge_streams_summaries(followed))
