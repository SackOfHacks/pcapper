"""--ptp: which clock a domain follows, who takes its place, how far the time
is off, and whose settings were changed."""

from __future__ import annotations

from ot_talk import (
    CLIENT,
    CLIENT_MAC,
    DEVICE,
    OTHER,
    PTP_GROUP,
    T0,
    done,
    ether,
    ptp,
    ptp_announce,
    ptp_manage,
    ptp_time,
    save,
    told,
    udp,
)

from pcapper.ptp import analyze_ptp, parse_ptp
from pcapper.reporting.ptp import render_ptp_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.threats import analyze_threats

GOOD, WRONG = "0011223344550001", "deadbeef00000001"


def _said(*messages: bytes, client: str = CLIENT, at: float = T0) -> list:
    return udp(320, [("c", message) for message in messages], client=client, device=PTP_GROUP, sport=320, at=at)


def _read(folder, *conversations: list, name: str = "talk.pcap"):
    return analyze_ptp(save(folder, *conversations, name=name), show_status=False)


def test_a_grandmaster_and_who_follows_it(tmp_path) -> None:
    master = _said(ptp_announce(), ptp(0x0, ptp_time(0), number=5), ptp(0x8, ptp_time(T0 + 2 + 37), number=5), ptp_announce(number=2))
    analysis = _read(tmp_path, master, _said(ptp(0x1, ptp_time(0), clock="00000000000000cc"), client=OTHER, at=T0 + 1.5))
    (row,) = analysis.grandmasters
    assert (row.domain, row.identity, row.rank, row.time_source, row.announce_count, dict(row.announcers)) == (
        "0", GOOD, "priority 128, class 6", "GPS", 2, {CLIENT: 2})
    assert abs(row.apart[0]) < 0.001  # 37 seconds ahead of UTC, as announced
    assert [(clock.address, clock.role) for clock in analysis.clocks] == [(CLIENT, "master"), (OTHER, "follows a master")]
    assert not analysis.anomalies and not analysis.errors


def test_on_ethernet_and_with_a_tag(tmp_path) -> None:
    analysis = _read(tmp_path, ether(0x88F7, [("*", ptp_announce())], vlan=True))
    assert analysis.ptp_packets == 1 and analysis.clocks[0].address == CLIENT_MAC


def _clocks(first: list, second: list, late: float = 0.0) -> list[list]:
    """Two grandmasters, the second from the third second on; ``late`` is how
    far its time is behind."""
    old = [part for number, one in enumerate(first) for part in (one, ptp(0x8, ptp_time(T0 + 2 * number + 1 + 37), number=number))]
    new = [part for number, one in enumerate(second)
           for part in (one, ptp(0x8, ptp_time(T0 + 2 * number + 3.5 + 37 - late), number=number, clock=WRONG))]
    return [_said(*old), _said(*new, client=OTHER, at=T0 + 2.5)]


def test_a_better_clock_takes_over(tmp_path) -> None:
    first, second = [ptp_announce()] * 4, [ptp_announce(WRONG, 1)] * 3
    (finding,) = _read(tmp_path, *_clocks(first, second)).anomalies
    assert (finding.severity, finding.title, finding.src, finding.dst, finding.attack) == ("MEDIUM", "PTP grandmaster taken over", OTHER, CLIENT,
        "T0848")
    assert finding.description == f"domain 0: {WRONG} (priority 1, class 6, GPS) after {GOOD} (priority 128, class 6, GPS)"
    (jump,) = _read(tmp_path, *_clocks(first, second, late=3_600), name="jump.pcap").anomalies
    assert jump.severity == "HIGH" and jump.description.endswith("; its time is 1h apart")


def test_a_second_clock_that_is_worse_and_one_that_replaces_a_silent_one(tmp_path) -> None:
    worse = _read(tmp_path, *_clocks([ptp_announce()] * 4, [ptp_announce(WRONG, 200)] * 2))
    assert told(worse) == [("MEDIUM", "Second PTP grandmaster in a domain", OTHER, CLIENT)] and not worse.anomalies[0].attack
    replaced = _read(tmp_path, *_clocks([ptp_announce()], [ptp_announce(WRONG, 200)] * 2), name="replaced.pcap")
    assert told(replaced) == [("MEDIUM", "PTP grandmaster replaced", OTHER, CLIENT)]
    apart = _read(tmp_path, _said(ptp_announce()), _said(ptp_announce(WRONG, 1, domain=7), client=OTHER), name="apart.pcap")
    assert not apart.anomalies  # each domain has its own


def test_a_clock_that_becomes_worse(tmp_path) -> None:
    analysis = _read(tmp_path, _said(ptp_announce(), ptp_announce(grade=7, number=2)))
    assert told(analysis) == [("MEDIUM", "PTP grandmaster became less accurate", "", CLIENT)]
    assert analysis.anomalies[0].description == "domain 0: class 6 -> 7"


def test_settings_changed_by_management(tmp_path) -> None:
    ask, say = ptp_manage(1, 0x2005, b"\1\0", number=3), ptp_manage(2, 0x2005, b"\1\0", clock=GOOD, to="00000000000000aa", number=3)
    analysis = _read(tmp_path, udp(320, [("c", ask), ("d", say)], sport=320))
    assert done(analysis) == [("Clock settings changed", "priority 1: 1", "accepted")]
    assert told(analysis) == [("HIGH", "PTP clock settings changed", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0836"
    no = ptp_manage(2, 0x200F, clock=GOOD, to="00000000000000aa", number=4, error=5)
    refused = _read(tmp_path, udp(320, [("c", ptp_manage(1, 0x200F, ptp_time(T0), number=4)), ("d", no)], sport=320), name="refused.pcap")
    assert done(refused) == [("Clock settings changed", "time: 2020-09-13T12:26:40Z", "refused (cannot be set)")]
    assert told(refused) == [("MEDIUM", "PTP clock settings changed refused", CLIENT, DEVICE)]
    alone = _read(tmp_path, _said(ptp_manage(3, 0x0005, b"\0\0")), name="alone.pcap")
    assert done(alone) == [("Clock settings changed", "initialize", "no answer captured")]
    assert not _read(tmp_path, _said(ptp_manage(0, 0x2005)), name="get.pcap").anomalies


def test_what_is_no_ptp(tmp_path) -> None:
    assert parse_ptp(ptp(0xB, bytes(30))[:40]) is None and parse_ptp(ptp(0xB, bytes(30), version=1)) is None
    analysis = _read(tmp_path, _said(ptp_announce(), b"\0\2short", ptp(0x0, bytes(10), version=1)))
    assert analysis.ptp_packets == 1 and len(analysis.errors) == 2 and "version 1" in analysis.errors[1]
    others = _read(tmp_path, udp(319, [("c", b"something else")]), name="others.pcap")
    assert not others.ptp_packets and not others.errors  # a port proves nothing


def test_the_report_alone_merged_and_among_the_threats(tmp_path) -> None:
    path = save(tmp_path, *_clocks([ptp_announce()] * 4, [ptp_announce(WRONG, 1)] * 3, late=3_600), name="first.pcap")
    first = analyze_ptp(path, show_status=False)
    text = render_ptp_summary(first)
    for piece in ("PTP grandmaster taken over", "T0848", "2 clocks", "1h behind", WRONG):
        assert piece in text
    merged = merge_generic_rollup_summaries([first, _read(tmp_path, _said(ptp_announce(), at=T0 + 60), name="more.pcap")])
    assert {row.identity: row.announce_count for row in merged.grandmasters} == {GOOD: 5, WRONG: 3}
    assert [row["summary"] for row in analyze_threats(path, show_status=False).detections if row["source"] == "PTP"] == ["PTP grandmaster taken over"]
