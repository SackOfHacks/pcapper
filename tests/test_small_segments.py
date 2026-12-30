"""A sender may cut its data into pieces of a few bytes to get past a sensor:
what looks at single packets sees them as one."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, save, tcp

from pcapper.creds import analyze_creds
from pcapper.pcap_cache import iter_packets
from pcapper.small_segments import WholeSegments
from pcapper.utils import transport_of

LINE = b"GET /private HTTP/1.1\r\nHost: intranet.example.org\r\nAuthorization: Basic " + base64.b64encode(b"ann:made-up") + b"\r\n\r\n"


def cut(data: bytes, size: int, side: str = "c") -> list[tuple[str, bytes]]:
    return [(side, data[at : at + size]) for at in range(0, len(data), size)]


def joined(path: Path) -> list[tuple[int, str, int, bytes]]:
    whole = WholeSegments(iter_packets(path, show_status=False, lite=True))
    return [(whole.position, found[1], found[5], bytes(found[7])) for pkt in whole if (found := transport_of(pkt)) and found[7]]


@pytest.mark.parametrize("size", [5, 17, 96, 512])
def test_pieces_are_given_as_one_packet_with_the_number_of_the_first(tmp_path: Path, size: int) -> None:
    path = save(tmp_path, tcp(80, [*cut(LINE, size), *cut(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", size, "d")]))
    asked, answered = joined(path)
    assert asked == (4, CLIENT, 1_001, LINE) and answered[1:] == (DEVICE, 5_001, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")


def test_nothing_is_lost_or_put_together_that_was_sent_apart(tmp_path: Path) -> None:
    said = [("c", b"a" * 40), ("d", b"b" * 40), ("c", b"c" * 90), ("c", b"d" * 10), ("c", b"e" * 700), ("c", b"f" * 20), ("d", b"g" * 1_400), ("d", b"h" * 1_400)]
    found = joined(save(tmp_path, tcp(80, said)))
    assert b"".join(data for *_ends, data in found) == b"".join(data for _side, data in said)
    assert [len(data) for *_ends, data in found] == [40, 40, 100, 700, 20, 1_400, 1_400]


def test_pieces_out_of_order_or_sent_twice_stay_what_they_are(tmp_path: Path) -> None:
    packets = tcp(80, cut(LINE, 30))
    packets[5], packets[6] = packets[6], packets[5]
    found = joined(save(tmp_path, packets))
    assert sorted(data for *_ends, data in found) != [] and sum(len(data) for *_ends, data in found) == len(LINE)


def test_two_connections_at_the_same_time(tmp_path: Path) -> None:
    talks = [tcp(80, cut(LINE, 11), sport=port, at=1_600_000_000.0 + n / 10) for n, port in enumerate((41_000, 41_001))]
    assert [data for *_ends, data in joined(save(tmp_path, *talks))] == [LINE, LINE]


@pytest.mark.parametrize("size", [9, 60])
def test_a_logon_in_pieces_is_found_with_its_packet(tmp_path: Path, size: int) -> None:
    hits = [hit for hit in analyze_creds(save(tmp_path, tcp(80, cut(LINE, size))), show_status=False).hits if hit.kind and hit.username == "ann"]
    assert [(hit.packet_number, hit.secret) for hit in hits][:1] == [(4, "made-up")]


@pytest.mark.parametrize("size", [6, 40])
def test_what_a_connection_begins_with_is_put_together(tmp_path: Path, size: int) -> None:
    from pcapper.data_flows import analyze_data_flows
    from pcapper.tls import analyze_tls

    path = save(tmp_path, tcp(443, [*cut(LINE, size), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], device="93.184.216.34"))
    talk, = analyze_data_flows(path, show_status=False).talks
    assert (talk.says, talk.host, talk.opening) == ("HTTP", "intranet.example.org", LINE[:64]) and talk.sent == len(LINE)
    assert [row["summary"] for row in analyze_tls(path, show_status=False).detections] == ["HTTP in clear text on port 443"]


def test_a_server_that_speaks_first_changes_nothing(tmp_path: Path) -> None:
    from pcapper.tls import analyze_tls

    path = save(tmp_path, tcp(443, [("d", b"\xcf\xa3" * 60), ("c", b"\xd4\xdf" * 60), ("d", b"\x98\xde" * 90)], device="93.184.216.34"))
    assert [row["summary"] for row in analyze_tls(path, show_status=False).detections] == ["Something other than TLS on port 443"]
