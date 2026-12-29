"""--search: every place where a text stands in the payloads, also across two
segments and in Windows' UTF-16, with what stands around it."""

from __future__ import annotations

from pathlib import Path

from ot_talk import CLIENT, DEVICE, OTHER, save, tcp, udp
from scapy.all import ICMP, IP, Ether, Raw

from pcapper import search
from pcapper.reporting import render_search_rollup, render_search_summary, set_verbose_output
from pcapper.search import SearchSummary, analyze_search


def _find(path: Path, text: str, **kwargs: object) -> SearchSummary:
    return analyze_search(path, text, show_status=False, **kwargs)


def _hits(summary: SearchSummary) -> list[tuple[int, str]]:
    return [(hit.packet, hit.text) for hit in summary.hits]


def test_each_match_is_told_with_its_packet(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(4444, [("c", b"Secret plan and secret plot"), ("d", b"no SECRET here")]))
    assert _hits(_find(path, "secret")) == [(4, "Secret"), (4, "secret"), (5, "SECRET")]
    assert _hits(_find(path, "secret", case_sensitive=True)) == [(4, "secret")]
    summary = _find(path, "secret")
    assert (summary.match_count, summary.packet_count, summary.total_packets) == (3, 2, 5)
    assert summary.hits[1].before == "Secret plan and " and summary.hits[1].after == " plot"


def test_a_match_that_runs_on_into_the_next_segment(tmp_path: Path) -> None:
    said = [("c", b"the pass"), ("d", b"yes?"), ("c", b"wor"), ("c", b"d is made-up")]
    summary = _find(save(tmp_path, tcp(4444, said)), "password")
    assert _hits(summary) == [(4, "password")] and summary.hits[0].before == "the " and summary.hits[0].after == " is made-up"
    lost = tcp(4444, said)
    del lost[5]
    assert not _find(save(tmp_path, lost, name="lost.pcap"), "password").hits  # nobody knows what was in between


def test_what_was_sent_twice_counts_once(tmp_path: Path) -> None:
    talk = tcp(4444, [("c", b"needle")])
    again = talk[3].copy()
    again.time = float(talk[3].time) + 1
    assert _find(save(tmp_path, talk + [again]), "needle").match_count == 1


def test_utf16_and_protocols_without_ports(tmp_path: Path) -> None:
    ping = Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09") / IP(src=CLIENT, dst=DEVICE) / ICMP() / Raw(b"\x00\x01needle\xff")
    ping.time = 1_600_000_900
    path = save(tmp_path, tcp(445, [("c", b"\x05\x00" + "a needle\\x".encode("utf-16-le"))]), [ping],
                udp(9999, [("c", b"needle")], client=OTHER, sport=50_000))
    summary = _find(path, "needle")
    assert {(hit.protocol, hit.before, hit.after) for hit in summary.hits} == {("TCP", "·a ", "\\x"), ("ICMP", "·", "·"), ("UDP", "", "")}
    text = render_search_summary(summary)
    assert '3 matches of "needle"' in text and "in 3 packets of 6" in text and "10.0.0.5 -> 10.0.0.9:445" in text and "SMB" in text
    assert "Between" in text


def test_the_match_stays_in_the_row(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(80, [("c", b"x" * 300 + b"needle" + b"y" * 300)]))
    line = next(line for line in render_search_summary(_find(path, "needle")).splitlines() if "needleyyy" in line)
    assert "…xxx" in line and "yyy…" in line and len(line) <= 120


def test_nothing_found(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(80, [("c", b"hay")]))
    text = render_search_summary(_find(path, "needle"))
    assert '"needle" stands nowhere' in text and "4 packets searched" in text and "Matches" not in text
    assert "There is no text to search for." in render_search_summary(_find(path, ""))


def test_a_limit_is_told(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(search, "MAX_HITS", 5)
    summary = _find(save(tmp_path, tcp(80, [("c", b"needle " * 30)])), "needle")
    assert summary.match_count == 30 and len(summary.hits) == 5
    assert summary.errors == ["30 matches: only the first 5 are listed (PCAPPER_MAX_SEARCH_HITS)."]


def test_several_captures(tmp_path: Path) -> None:
    one = _find(save(tmp_path, tcp(80, [("c", b"a needle")]), name="one.pcap"), "needle")
    two = _find(save(tmp_path, tcp(80, [("c", b"hay")]), name="two.pcap"), "needle")
    text = render_search_rollup([one, two])
    assert '1 match of "needle"' in text and "in 1 of 2 captures" in text and "one.pcap" in text and "two.pcap" in text
    set_verbose_output(True)
    assert "a needle" in render_search_rollup([one, two])
