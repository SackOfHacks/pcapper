"""ARP: a poisoner is told by what it says itself, a gateway by the packets it
carries, and a sweep by the addresses that nobody has."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import pytest
from scapy.all import wrpcap
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether

from pcapper.arp import analyze_arp, merge_arp_summaries
from pcapper.reporting import render_arp_summary
from pcapper.threats import analyze_threats

T0 = 1_700_000_000.0
EVERYONE = "ff:ff:ff:ff:ff:ff"
ROUTER, VICTIM, EVIL, OTHER = "00:1b:0d:00:00:01", "00:21:70:c0:56:f0", "00:25:b3:bf:91:ee", "3c:a6:f6:00:bb:13"
GATEWAY_IP, VICTIM_IP, EVIL_IP, OTHER_IP = "10.0.0.1", "10.0.0.20", "10.0.0.66", "10.0.0.30"


def _asks(mac: str, ip: str, target: str, ts: float = 0.0, to: str = EVERYONE) -> Ether:
    frame = Ether(src=mac, dst=to) / ARP(op=1, hwsrc=mac, psrc=ip, hwdst="00:00:00:00:00:00", pdst=target)
    frame.time = T0 + ts
    return frame


def _tells(mac: str, ip: str, to_mac: str, to_ip: str, ts: float = 0.0) -> Ether:
    frame = Ether(src=mac, dst=to_mac) / ARP(op=2, hwsrc=mac, psrc=ip, hwdst=to_mac, pdst=to_ip)
    frame.time = T0 + ts
    return frame


def _packet(src_mac: str, dst_mac: str, src: str, dst: str, ts: float = 0.0) -> Ether:
    frame = Ether(src=src_mac, dst=dst_mac) / IP(src=src, dst=dst) / UDP(sport=40000, dport=9000) / b"data"
    frame.time = T0 + ts
    return frame


def _arp(tmp_path: Path, frames: list, name: str = "arp.pcap"):
    path = tmp_path / name
    wrpcap(str(path), sorted(frames, key=lambda frame: float(frame.time)))
    return analyze_arp(path, show_status=False)


def _found(summary, title: str) -> Optional[dict]:
    return next((item for item in summary.detections if item["summary"] == title), None)


def _loud(summary) -> list[str]:
    return [str(item["summary"]) for item in summary.detections if item["severity"] in ("high", "medium")]


# --- poisoning -----------------------------------------------------------------


def _between(every: float = 2.0, times: int = 10) -> list:
    """The attacker tells the victim that it is the router, and the other way."""
    frames = [_asks(EVIL, EVIL_IP, GATEWAY_IP, 0.1), _asks(EVIL, EVIL_IP, VICTIM_IP, 0.2)]
    for k in range(times):
        frames += [_tells(EVIL, GATEWAY_IP, VICTIM, VICTIM_IP, 10 + k * every), _tells(EVIL, VICTIM_IP, ROUTER, GATEWAY_IP, 10.1 + k * every)]
    return frames


def test_a_host_that_tells_two_others_to_be_each_other_poisons_them(tmp_path) -> None:
    frames = _between() + [_packet(VICTIM, EVIL, VICTIM_IP, GATEWAY_IP, 12 + k) for k in range(7)]
    summary = _arp(tmp_path, frames)
    item = _found(summary, "ARP poisoning")
    assert item and item["severity"] == "high" and item["attack"] == "T1557.002"
    assert item["src"] == EVIL_IP and {host for host, _n in item["top_destinations"]} == {VICTIM_IP, GATEWAY_IP}
    assert f"tells {GATEWAY_IP} that it is {VICTIM_IP}, and {VICTIM_IP} that it is {GATEWAY_IP}" in item["details"]
    assert "20 times" in item["details"] and "every 2.0" in item["details"] and "7 packets for them went to this host" in item["details"]
    assert _loud(summary) == ["ARP poisoning"], "one attack is one finding"
    # ... and its lies are no addresses of its own.
    assert [(row["ip"], row["mac"]) for row in summary.hosts] == [(EVIL_IP, EVIL)]


def test_a_host_that_asks_for_the_address_it_claims_lies_about_it(tmp_path) -> None:
    """The frames of the classic teaching capture: one unasked reply is enough,
    since the liar has to find the router it pretends to be."""
    summary = _arp(tmp_path, [
        _asks(EVIL, GATEWAY_IP, VICTIM_IP, 4.6, to=VICTIM), _tells(VICTIM, VICTIM_IP, EVIL, GATEWAY_IP, 4.61),
        _tells(EVIL, GATEWAY_IP, VICTIM, VICTIM_IP, 4.62), _asks(EVIL, EVIL_IP, GATEWAY_IP, 14.4),
    ])
    item = _found(summary, "ARP poisoning")
    assert item and item["src"] == EVIL_IP and f"it asks for {GATEWAY_IP} itself" in item["details"]


def test_a_host_that_insists_on_the_address_of_another_is_told_with_the_owner(tmp_path) -> None:
    frames = [_asks(ROUTER, GATEWAY_IP, OTHER_IP, 0), _asks(EVIL, EVIL_IP, OTHER_IP, 1)]
    frames += [_tells(EVIL, GATEWAY_IP, VICTIM, VICTIM_IP, 20 + 10 * k) for k in range(4)]
    item = _found(_arp(tmp_path, frames), "ARP poisoning")
    assert item and any(line.startswith(f"{GATEWAY_IP} is {ROUTER}") for line in item["evidence"])


def test_one_card_with_two_addresses_is_no_poisoner(tmp_path) -> None:
    """A virtual machine bridged over Wi-Fi shares its host's MAC: the guest
    asks for the host, and the MAC answers for both, whenever it is asked."""
    host, guest = "10.0.0.5", "10.0.0.6"
    frames = [_asks(EVIL, guest, host, 0)]
    for k in range(6):
        for n, address in enumerate((host, guest)):
            frames += [_asks(VICTIM, VICTIM_IP, address, 30 * k + n), _tells(EVIL, address, VICTIM, VICTIM_IP, 30 * k + n + 0.01)]
        frames += [_asks(EVIL, host, GATEWAY_IP, 30 * k + 5), _asks(EVIL, guest, GATEWAY_IP, 30 * k + 6)]
    assert _arp(tmp_path, frames).detections == []


@pytest.mark.parametrize("one,two", [("169.254.168.209", "10.0.0.20"), ("10.0.0.20", "93.184.216.34"), ("10.0.2.2", "10.0.3.2")])
def test_a_host_with_a_second_address_is_no_poisoner(tmp_path, one: str, two: str) -> None:
    """A client that gave itself an address before its lease came was a HIGH
    "gateway claimed by a host's MAC", and so was every router with two."""
    frames = [_asks(VICTIM, one, one, 0), _asks(VICTIM, one, OTHER_IP, 1), _asks(VICTIM, two, two, 5), _asks(VICTIM, two, GATEWAY_IP, 6)]
    for k in range(20):
        frames += [_asks(OTHER, OTHER_IP, two, 10 + 20 * k), _tells(VICTIM, two, OTHER, OTHER_IP, 10.01 + 20 * k)]
    assert _arp(tmp_path, frames).detections == []


def test_a_virtual_router_moves_without_an_alarm(tmp_path) -> None:
    virtual = "00:00:5e:00:01:0a"
    frames = [_asks(ROUTER, GATEWAY_IP, GATEWAY_IP, 0), _asks(virtual, GATEWAY_IP, GATEWAY_IP, 5), _asks(ROUTER, GATEWAY_IP, OTHER_IP, 9)]
    summary = _arp(tmp_path, frames)
    assert summary.detections == [] and len(summary.contested) == 2


def test_replies_on_a_schedule_without_the_other_side(tmp_path) -> None:
    item = _found(_arp(tmp_path, [_tells(EVIL, GATEWAY_IP, VICTIM, VICTIM_IP, 2 * k) for k in range(8)]), "ARP replies nobody asked for")
    assert item and item["severity"] == "medium" and item["src"] == GATEWAY_IP and "every 2.0" in item["details"]


# --- replies -------------------------------------------------------------------


def test_a_reply_answers_its_request_and_a_later_one_does_not(tmp_path) -> None:
    request, reply = _asks(VICTIM, VICTIM_IP, OTHER_IP, 0), _tells(OTHER, OTHER_IP, VICTIM, VICTIM_IP, 0.002)
    mirrored = _tells(OTHER, OTHER_IP, VICTIM, VICTIM_IP, 0.003)  # the same frame on a second mirrored port
    assert _arp(tmp_path, [request, reply, mirrored], "twice.pcap").unsolicited_replies == 0
    summary = _arp(tmp_path, [request, reply, _tells(OTHER, OTHER_IP, VICTIM, VICTIM_IP, 60)], "later.pcap")
    assert (summary.arp_requests, summary.arp_replies, summary.unsolicited_replies) == (1, 2, 1)
    assert summary.reply_latency_summary["samples"] == 1 and summary.reply_latency_summary["median_s"] == pytest.approx(0.002, abs=1e-4)


# --- addresses with two owners ---------------------------------------------------


def test_an_address_with_two_owners(tmp_path) -> None:
    moved = _arp(tmp_path, [_asks(VICTIM, OTHER_IP, GATEWAY_IP, 0), _asks(OTHER, OTHER_IP, GATEWAY_IP, 100)], "moved.pcap")
    assert [(item["severity"], item["summary"]) for item in moved.detections] == [("low", "Address moved to another device")]
    shared = _arp(tmp_path, [_asks(mac, OTHER_IP, GATEWAY_IP, 10 * k) for k, mac in enumerate((VICTIM, OTHER) * 3)], "shared.pcap")
    item = _found(shared, "One address used by several devices")
    assert item and item["severity"] == "medium" and f"{VICTIM} (Dell Inc.) 3 times" in item["details"]


@pytest.mark.parametrize("second", ["00:0c:29:b7:08:f3", "00:0c:29:b7:08:ea"])
def test_two_cards_of_one_machine_share_an_address_quietly(tmp_path, second: str) -> None:
    first = "00:0c:29:b7:08:e9"  # VMware numbers a machine's cards in steps of ten
    summary = _arp(tmp_path, [_asks(mac, OTHER_IP, GATEWAY_IP, 10 * k) for k, mac in enumerate((first, second) * 3)])
    assert [item["severity"] for item in summary.detections] == ["info"]


# --- sweeps ----------------------------------------------------------------------


def test_a_sweep_is_told_with_its_range_and_who_answered(tmp_path) -> None:
    frames = [_asks(EVIL, EVIL_IP, f"10.0.0.{n}", n / 50) for n in range(1, 255) if n != 66]
    frames.append(_tells(ROUTER, GATEWAY_IP, EVIL, EVIL_IP, 0.03))
    summary = _arp(tmp_path, frames)
    item = _found(summary, "ARP sweep")
    assert item and item["severity"] == "medium" and item["src"] == EVIL_IP and item["attack"] == "T1018"
    assert f"asked for 253 addresses (10.0.0.1 – 10.0.0.254) in 5.1 s; 1 answered: {GATEWAY_IP}" in item["details"]
    assert summary.sweeps[0]["requests"] == 253 and summary.silent == [], "what a sweep misses is no missing device"


@pytest.mark.parametrize("answers", [True, False])
def test_a_busy_host_does_not_sweep(tmp_path, answers: bool) -> None:
    """A server that looks for 27 clients in an hour was a "sweep" at 16."""
    frames = []
    for k in range(27):
        client, mac = f"10.0.0.{40 + k * 7}", f"00:21:70:00:00:{k:02x}"
        frames.append(_asks(ROUTER, GATEWAY_IP, client, 120 * k))
        if answers:
            frames.append(_tells(mac, client, ROUTER, GATEWAY_IP, 120 * k + 0.01))
    assert _arp(tmp_path, frames).detections == []


def test_probes_that_look_for_hosts_name_the_card(tmp_path) -> None:
    item = _found(_arp(tmp_path, [_asks(EVIL, "0.0.0.0", f"10.0.0.{n}", n / 50) for n in range(1, 101)]), "ARP sweep")
    assert item and item["src"] == EVIL


def test_a_storm_names_who_makes_it(tmp_path) -> None:
    frames = [_asks(OTHER, OTHER_IP, GATEWAY_IP, k / 1000) for k in range(400)] + [_asks(VICTIM, VICTIM_IP, GATEWAY_IP, 0.5)]
    item = _found(_arp(tmp_path, frames), "ARP storm")
    assert item and item["src"] == OTHER_IP and "401 ARP packets in one second, 400 of them from" in item["details"]


# --- the gateway and the hosts ------------------------------------------------------


def test_the_gateway_is_who_carries_foreign_packets(tmp_path) -> None:
    """It was whoever answered the most: a busy server, or the infected client."""
    frames = []
    for k in range(9):
        frames += [_asks(VICTIM, VICTIM_IP, OTHER_IP, 20 * k), _tells(OTHER, OTHER_IP, VICTIM, VICTIM_IP, 20 * k + 0.01)]
    frames += [_asks(VICTIM, VICTIM_IP, GATEWAY_IP, 1), _tells(ROUTER, GATEWAY_IP, VICTIM, VICTIM_IP, 1.01)]
    assert _arp(tmp_path, frames, "inside.pcap").gateway_ip == ""
    frames += [_packet(VICTIM, ROUTER, VICTIM_IP, public, 2) for public in ("93.184.216.34", "8.8.8.8")]
    summary = _arp(tmp_path, frames, "outside.pcap")
    assert (summary.gateway_ip, summary.gateway_mac) == (GATEWAY_IP, ROUTER)


def test_a_missing_device_is_listed_with_who_wants_it(tmp_path) -> None:
    frames = [_asks(VICTIM, VICTIM_IP, "10.0.0.99", 3 * k) for k in range(6)]  # asks again and again: no answer
    frames += [_asks(OTHER, OTHER_IP, "10.0.0.98", 0), _asks(OTHER, OTHER_IP, "10.0.0.98", 300)]  # may have had one
    summary = _arp(tmp_path, frames)
    assert [(row["ip"], row["asked_by"], row["requests"]) for row in summary.silent] == [("10.0.0.99", [VICTIM_IP], 6)]
    text = render_arp_summary(summary)
    assert "No answer" in text and "10.0.0.99" in text


def test_text_in_the_padding_names_the_device_that_leaks(tmp_path) -> None:
    frame = Ether(bytes(_tells(ROUTER, GATEWAY_IP, VICTIM, VICTIM_IP)) + b"\0\0GET /weather HT")
    frame.time = T0
    item = _found(_arp(tmp_path, [frame]), "Text in the padding of ARP frames")
    assert item and item["severity"] == "low" and item["src"] == GATEWAY_IP and "GET /weather HT" in item["details"]


# --- several captures, other reports --------------------------------------------------


def test_several_captures_are_judged_one_by_one(tmp_path) -> None:
    one = _arp(tmp_path, [_asks(VICTIM, VICTIM_IP, GATEWAY_IP, 0)], "one.pcap")
    two = _arp(tmp_path, [_asks(VICTIM, "10.0.0.21", GATEWAY_IP, 86_400), _asks(OTHER, VICTIM_IP, GATEWAY_IP, 86_401)], "two.pcap")
    merged = merge_arp_summaries([one, two])
    assert merged.arp_requests == 3 and merged.detections == [] and len(merged.hosts) == 3
    assert merged.duration == pytest.approx(86_401) and "all captures (2)" in render_arp_summary(merged)


def test_poisoning_is_one_finding_of_the_threat_report(tmp_path) -> None:
    """It was told four times: "ARP spoofing", "Poisoning indicators" and the
    like repeated the findings as bare counts that named nobody."""
    path = tmp_path / "threats.pcap"
    wrpcap(str(path), sorted(_between(), key=lambda frame: float(frame.time)))
    told = [item for item in analyze_threats(path, show_status=False).detections if item["source"] == "ARP"]
    assert [(item["severity"], item["summary"], item["src"]) for item in told] == [("high", "ARP poisoning", EVIL_IP)]


def test_the_report_names_the_lie_and_what_to_look_at_next(tmp_path) -> None:
    text = render_arp_summary(_arp(tmp_path, _between()))
    assert "ARP poisoning: a host puts itself between others" in text and "Contested addresses" not in text
    assert "20 unasked" in text and f"--hostdetails -ip {EVIL_IP}" in text and "--creds" in text
    assert all(len(line) <= 120 for line in text.splitlines())
