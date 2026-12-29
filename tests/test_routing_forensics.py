"""--routing: the routers with their roles and neighbours, shared gateways, the
networks announced, and what does not fit. The messages are built byte for byte
from their specifications; tests/routing_talk.py holds the builders."""

from __future__ import annotations

import pytest
from routing_talk import (
    HOLD, bfd, bgp, bgp_open, bgp_update, carp, eigrp, eigrp_route, frame, glbp, hsrp, hsrp2, igmp3, isis_frame, isis_hello, isis_link_state,
    notification, ospf, ospf3_link_states, ospf_external, ospf_hello, ospf_network, ospf_router, ospf_update, pim_bootstrap, pim_hello, rip, ripng,
    udp, vrrp2, vrrp3,
)
from scapy.all import IP, TCP, Dot1Q, Ether, Raw, wrpcap

from pcapper import routing
from pcapper import routing_wire as wire
from pcapper.creds import analyze_creds
from pcapper.reporting import render_routing_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.routing import analyze_routing
from pcapper.utils import clear_analysis_memo

T0 = 1_700_000_000.0
ONE, TWO, EVIL = "10.0.0.1", "10.0.0.2", "10.0.0.66"
ID_ONE, ID_TWO = "1.1.1.1", "2.2.2.2"
MAC_ONE, MAC_TWO = "02:00:00:00:00:01", "02:00:00:00:00:02"
AFTER_OPEN = 1 + len(bgp_open(65001, ID_ONE))


def _analyze(tmp_path, packets, name: str = "routing.pcap", every: float = 1.0):
    """``packets`` one after the other, or with their own seconds as (seconds, packet)."""
    out = []
    for n, item in enumerate(packets):
        seconds, pkt = item if isinstance(item, tuple) else (n * every, item)
        pkt.time = T0 + seconds
        out.append(pkt)
    path = tmp_path / name
    wrpcap(str(path), out)
    clear_analysis_memo()
    return analyze_routing(path, show_status=False)


def _titles(summary, protocol: str = ""):
    return [(row["severity"], row["summary"], row["src"], row["dst"], row.get("attack")) for row in summary.detections
            if "without authentication" not in str(row["summary"])]


def _hello(src: str, identity: str, *heard: str, priority: int = 1, first: str = "0.0.0.0", second: str = "0.0.0.0", **more):
    return ospf(src, ospf_hello(*heard, priority=priority, designated=first, backup=second), identity, 1, **more)


def _networks(summary):
    return {(row.network, row.router): (row.via, row.announced_count, row.withdrawn_count) for row in summary.networks.values()}


def test_the_number_of_a_protocol_alone_is_no_routing(tmp_path) -> None:
    summary = _analyze(tmp_path, [frame(ONE, "224.0.0.5", proto, bytes([7, 9]) + bytes(40)) for proto in (89, 88, 112, 103)] + [
        udp(ONE, TWO, 520, b"no rip message at all...."), udp(ONE, TWO, 1985, bytes([9] * 20)),
        frame(ONE, "224.0.0.18", 112, vrrp2(5, 100, "10.0.0.254"), ttl=64)])
    assert (summary.total_packets, summary.message_count) == (7, 0)
    assert "no routing protocol traffic" in render_routing_summary(summary)


def test_ospf_routers_with_roles_neighbours_and_networks(tmp_path) -> None:
    states = ospf_update(ospf_router(ID_ONE, ("192.168.7.0", "255.255.255.0", 10), border=True), ospf_network("10.0.0.1", "255.255.255.0", ID_ONE),
                         ospf_external("0.0.0.0", "0.0.0.0", ID_ONE, 20), ospf_external("172.16.0.0", "255.240.0.0", ID_TWO, 5, age=3600))
    summary = _analyze(tmp_path, [_hello(ONE, ID_ONE, ID_TWO, first=ONE, second=TWO), _hello(TWO, ID_TWO, ID_ONE, priority=5, first=ONE, second=TWO),
                                  ospf(ONE, states, ID_ONE, 4)])
    rows = {row.address: (row.identity, row.area, row.roles, row.priority, row.protection, row.neighbours) for row in summary.routers.values()}
    assert rows == {ONE: (ID_ONE, "0.0.0.0", ["designated router", "area border router"], "1", "none", {ID_TWO}),
                    TWO: (ID_TWO, "0.0.0.0", ["backup designated router"], "5", "none", {ID_ONE})}
    assert _networks(summary) == {
        ("192.168.7.0/24", ID_ONE): ("metric 10", 1, 0), ("10.0.0.0/24", ID_ONE): ("network of several routers", 1, 0),
        ("0.0.0.0/0", ID_ONE): ("external, metric 20", 1, 0), ("172.16.0.0/12", ID_TWO): ("", 0, 1)}
    found = [row for row in summary.detections if "without authentication" in str(row["summary"])]
    assert [(row["severity"], row["summary"], row["details"]) for row in found] == [
        ("low", "OSPF without authentication", f"{ONE}, {TWO} (0.0.0.0): whoever sends to them can announce routes")]


def test_ospf_version_3(tmp_path) -> None:
    summary = _analyze(tmp_path, [ospf("fe80::1", ospf3_link_states(ID_ONE, "2001:db8:7::/48"), ID_ONE, 4, version=3)])
    assert _networks(summary) == {("2001:db8:7::/48", ID_ONE): ("", 1, 0)}


@pytest.mark.parametrize("silent, severity", [(False, "warning"), (True, "low")])
def test_an_adjacency_that_is_lost(tmp_path, silent, severity) -> None:
    packets = [_hello(ONE, ID_ONE, ID_TWO), _hello(TWO, ID_TWO, ID_ONE), _hello(ONE, ID_ONE, ID_TWO), _hello(ONE, ID_ONE)]
    summary = _analyze(tmp_path, packets + ([] if silent else [_hello(TWO, ID_TWO, ID_ONE), _hello(ONE, ID_ONE, ID_TWO)]))
    assert _titles(summary) == [(severity, "OSPF adjacency lost", ONE, TWO, None)] and summary.detections[0]["packet"] == 4
    assert [(row.packet, row.router, row.other, row.what) for row in summary.changes] == [(4, ONE, ID_TWO, "lost")] + (
        [] if silent else [(6, ONE, ID_TWO, "heard again")])


def test_a_router_that_comes_later_and_announces_what_another_did(tmp_path) -> None:
    default = ospf_external("0.0.0.0", "0.0.0.0", ID_ONE, 20)
    before = [(0, _hello(ONE, ID_ONE)), (1, ospf(ONE, ospf_update(default), ID_ONE, 4)), (2, _hello(TWO, ID_TWO))]
    same = ospf_external("0.0.0.0", "0.0.0.0", "6.6.6.6", 1)
    late = [(300, _hello(EVIL, "6.6.6.6", priority=255)), (301, ospf(EVIL, ospf_update(same), "6.6.6.6", 4))]
    summary = _analyze(tmp_path, before + late)
    assert _titles(summary) == [("high", "Late router announces others' networks", EVIL, ONE, "T1557")]
    assert summary.detections[0]["details"] == (
        f"{EVIL} was first heard 5m after the other OSPF routers in 0.0.0.0 and announces 0.0.0.0/0, which {ID_ONE} announced before")
    assert _titles(_analyze(tmp_path, before + late[:1])) == [("low", "Router joined during the capture", EVIL, "", None)]
    assert _titles(_analyze(tmp_path, before + [(30, _hello(EVIL, "6.6.6.6"))])) == []  # within the time of a few hellos


def test_a_link_state_with_the_last_number(tmp_path) -> None:
    state = ospf_router(ID_TWO, ("192.168.7.0", "255.255.255.0", 1), number=0x7FFFFFFF)
    summary = _analyze(tmp_path, [_hello(TWO, ID_TWO), _hello(EVIL, "6.6.6.6"), ospf(EVIL, ospf_update(state), "6.6.6.6", 4)])
    assert _titles(summary) == [("high", "OSPF link state with the last number", EVIL, TWO, "T1557")]


def test_passwords_of_routers_are_told_by_the_credentials(tmp_path) -> None:
    summary = _analyze(tmp_path, [_hello(ONE, ID_ONE, password="made-up"), frame(TWO, "224.0.0.18", 112, vrrp2(5, 100, "10.0.0.254", "made-up")),
                                  udp(ONE, "224.0.0.9", 520, rip(("10.7.0.0", "255.255.0.0", 1), password="made-up"), 520),
                                  isis_frame(MAC_ONE, isis_hello("0000.0000.0001", password="made-up")),
                                  udp(ONE, "224.0.0.2", 1985, hsrp(16, 100, "made-up"))])
    assert {(row["protocol"], row["src"]) for row in summary.cleartext_auth} == {
        ("OSPF", ONE), ("VRRP", TWO), ("RIP", ONE), ("IS-IS", MAC_ONE), ("HSRP", ONE)}
    told = [row for row in summary.detections if row.get("from") == "Creds"]
    assert told and "made-up" not in render_routing_summary(summary)
    hits = analyze_creds(summary.path, show_status=False).hits
    assert {hit.protocol for hit in hits if hit.secret == "made-up"} == {"OSPF", "VRRP", "RIP", "IS-IS", "HSRP"}


def test_isis_routers_by_name(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        isis_frame(MAC_ONE, isis_hello("0000.0000.0001", MAC_TWO, elected="0000.0000.0002")),
        isis_frame(MAC_TWO, isis_hello("0000.0000.0002", MAC_ONE)),
        isis_frame(MAC_ONE, isis_link_state("0000.0000.0001", "core-1", "10.7.0.0/16", 10)),
        isis_frame(MAC_ONE, isis_link_state("0000.0000.0001", "core-1", "10.8.0.0/16", 10, life=0))])
    rows = {row.address: (row.identity, row.name, row.area, row.roles, row.neighbours) for row in summary.routers.values()}
    assert rows[MAC_ONE] == ("0000.0000.0001", "core-1", "level 2 area 49.0001", [], {MAC_TWO})
    assert rows[MAC_TWO] == ("0000.0000.0002", "", "level 2 area 49.0001", ["designated router"], {MAC_ONE})
    assert _networks(summary) == {("10.7.0.0/16", "0000.0000.0001"): ("metric 10", 1, 0), ("10.8.0.0/16", "0000.0000.0001"): ("", 0, 1)}


def test_eigrp_routes_and_a_goodbye(tmp_path) -> None:
    both = eigrp_route("10.7.0.0/16", "10.0.0.9") + eigrp_route("10.8.0.0/16", gone=True)
    summary = _analyze(tmp_path, [frame(ONE, "224.0.0.10", 88, eigrp(1, both)),
                                  frame(ONE, "224.0.0.10", 88, eigrp(1, eigrp_route("172.16.0.0/12", external=True))),
                                  frame(ONE, "224.0.0.10", 88, eigrp(5, goodbye=True))])
    assert _networks(summary) == {
        ("10.7.0.0/16", ONE): ("via 10.0.0.9", 1, 0), ("10.8.0.0/16", ONE): ("", 0, 1), ("172.16.0.0/12", ONE): ("external", 1, 0)}
    assert summary.routers[f"EIGRP|{ONE}"].area == "AS 41" and summary.changes[0].what == "says goodbye"


def test_rip_and_who_asks_for_its_table(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        udp(ONE, "224.0.0.9", 520, rip(("10.7.0.0", "255.255.0.0", 2), ("10.8.0.0", "255.255.0.0", 16)), 520),
        udp("fe80::1", "ff02::9", 521, ripng("2001:db8::/32", 3), 521), udp(EVIL, ONE, 520, rip(request=True), 42627),
        udp(TWO, ONE, 520, rip(request=True), 520),
        udp(EVIL, "224.0.0.9", 520, rip(("0.0.0.0", "0.0.0.0", 1)), 42627)])
    assert _networks(summary) == {
        ("10.7.0.0/16", ONE): ("metric 2", 1, 0), ("10.8.0.0/16", ONE): ("", 0, 1), ("2001:db8::/32", "fe80::1"): ("metric 3", 1, 0),
        ("0.0.0.0/0", EVIL): ("metric 1", 1, 0)}
    assert _titles(summary) == [("warning", "Routes announced from a wrong port", EVIL, "224.0.0.9", "T1557"),
                                ("low", "Routing table asked for", EVIL, ONE, "T1016")]


# --- shared gateways


def _advert(src: str, priority: int, virtual: str = "10.0.0.254"):
    return frame(src, "224.0.0.18", 112, vrrp2(5, priority, virtual))


def test_a_gateway_that_changes_hands_while_its_owner_is_there(tmp_path) -> None:
    summary = _analyze(tmp_path, [_advert(ONE, 100), _advert(ONE, 100), _advert(EVIL, 255), _advert(EVIL, 255)])
    assert _titles(summary) == [("high", "Gateway role taken over", EVIL, ONE, "T1557")]
    assert summary.detections[0]["details"] == (
        f"{EVIL} with priority 255 took 10.0.0.254 of VRRP from {ONE} with priority 100, which was still there")
    assert _titles(_analyze(tmp_path, [_advert(ONE, 100), _advert(TWO, 150)]))[0][0] == "warning"
    assert _titles(_analyze(tmp_path, [_advert(ONE, 100), _advert("10.0.0.254", 255)]))[0][0] == "warning"  # the owner of the address


@pytest.mark.parametrize("packets", [
    [(0, _advert(ONE, 100)), (30, _advert(TWO, 90))], [(0, _advert(ONE, 100)), (1, _advert(ONE, 0)), (1.5, _advert(TWO, 90))],
], ids=["silent", "resigned"])
def test_a_standby_that_steps_in_is_no_finding(tmp_path, packets) -> None:
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [] and {row.router: row.state for row in summary.gateways.values()}[TWO] == "active"


def test_two_routers_that_both_answer(tmp_path) -> None:
    summary = _analyze(tmp_path, [_advert(ONE, 100), _advert(TWO, 100), _advert(ONE, 100), _advert(TWO, 100)])
    assert [row[1] for row in _titles(summary)] == ["Two routers act as one gateway"]


def test_the_other_protocols_of_shared_gateways(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        udp(ONE, "224.0.0.2", 1985, hsrp(16, 110)), udp(TWO, "224.0.0.2", 1985, hsrp(8, 100)), udp(ONE, "224.0.0.102", 1985, hsrp2(6, 120, 700)),
        udp(ONE, "224.0.0.102", 3222, glbp(32, 130)), udp(TWO, "224.0.0.102", 3222, glbp(16, 90)), frame(ONE, "224.0.0.18", 112, carp(7, 0)),
        frame(TWO, "224.0.0.18", 112, vrrp3(9, 100, "10.0.0.253"))])
    rows = summary.gateways.values()
    assert sorted((row.protocol, row.group, row.address, row.router, row.state, row.priority, row.protection) for row in rows) == [
        ("CARP", "7", "", ONE, "active", "255", "keyed hash"), ("GLBP", "10", "10.0.0.252", ONE, "active", "130", "none"),
        ("GLBP", "10", "10.0.0.252", TWO, "standby", "90", "none"), ("HSRP", "1", "10.0.0.254", ONE, "active", "110", "none (the default password)"),
        ("HSRP", "1", "10.0.0.254", TWO, "standby", "100", "none (the default password)"),
        ("HSRP", "700", "10.0.0.251", ONE, "active", "120", "none (the default password)"), ("VRRP", "9", "10.0.0.253", TWO, "active", "100", "none")]
    assert _titles(summary) == [] and "Shared gateways" in render_routing_summary(summary)


def test_a_coup_takes_the_role_at_once(tmp_path) -> None:
    summary = _analyze(tmp_path, [udp(ONE, "224.0.0.2", 1985, hsrp(16, 110)), udp(EVIL, "224.0.0.2", 1985, hsrp(16, 255, kind=1))], every=HOLD + 60)
    assert _titles(summary) == [("high", "Gateway role taken over", EVIL, ONE, "T1557")]


# --- BGP


def _peer(src: str, dst: str, data: bytes, seq: int = 1, flags: str = "PA"):
    ports = {"sport": 179, "dport": 50000} if src < dst else {"sport": 50000, "dport": 179}
    return Ether(src=MAC_ONE, dst=MAC_TWO) / IP(src=src, dst=dst) / TCP(seq=seq, flags=flags, **ports) / Raw(data)


def test_a_bgp_session_with_its_networks(tmp_path) -> None:
    update = bgp_update([65001, 65010], "10.0.0.1", ["203.0.113.0/24", "198.51.100.0/25"], gone=["192.0.2.0/24"])
    said = bgp_open(65001, ID_ONE) + bgp(4) + update
    summary = _analyze(tmp_path, [_peer(TWO, ONE, bgp_open(4_200_000_001, ID_TWO)), _peer(ONE, TWO, said[:40]), _peer(ONE, TWO, said[40:], 41),
                                  _peer(TWO, ONE, bgp(4), AFTER_OPEN)])
    session = summary.sessions[f"{ONE}|{TWO}"]
    assert (session.systems, session.identities) == ({ONE: "AS 65001", TWO: "AS 4200000001"}, {ONE: ID_ONE, TWO: ID_TWO})
    assert (session.state, session.signed, dict(session.messages)) == ("up", False, {"open": 2, "keepalive": 2, "update": 1})
    way = "65001 65010, via 10.0.0.1"
    assert _networks(summary) == {("203.0.113.0/24", ONE): (way, 1, 0), ("198.51.100.0/25", ONE): (way, 1, 0), ("192.0.2.0/24", ONE): ("", 0, 1)}


def test_a_session_that_is_closed_or_cut_off(tmp_path) -> None:
    begun = [_peer(TWO, ONE, bgp_open(65002, ID_TWO)), _peer(ONE, TWO, bgp_open(65001, ID_ONE)), _peer(TWO, ONE, bgp(4), AFTER_OPEN),
             _peer(ONE, TWO, bgp(4), AFTER_OPEN)]
    closed = _analyze(tmp_path, begun + [_peer(ONE, TWO, notification(6, 2, "upgrade"), AFTER_OPEN + 19)])
    assert _titles(closed) == [("low", "BGP session closed", ONE, TWO, None)]
    assert closed.detections[0]["details"] == f"{ONE} closes: shut down by its administrator (upgrade)"
    cut = _analyze(tmp_path, begun + [_peer(ONE, TWO, b"", AFTER_OPEN + 19, "R")])
    assert _titles(cut) == [("warning", "BGP session cut off", ONE, TWO, None)]


def test_one_network_of_two_origins(tmp_path) -> None:
    summary = _analyze(tmp_path, [_peer(ONE, TWO, bgp_update([65001], ONE, ["203.0.113.0/24"])), _peer(ONE, "10.0.0.3", bgp(4)),
                                  _peer("10.0.0.3", TWO, bgp_update([65066], "10.0.0.3", ["203.0.113.0/24"]))])
    assert _titles(summary) == [("warning", "Network announced by two origins", "10.0.0.3", "", "T1557")]
    assert summary.detections[0]["details"] == f"203.0.113.0/24 belongs to AS 65001 by {ONE} and to AS 65066 by 10.0.0.3"


# --- the rest


def test_links_watched_by_bfd(tmp_path) -> None:
    summary = _analyze(tmp_path, [udp(ONE, TWO, 3784, bfd(3)), udp(TWO, ONE, 3784, bfd(3)), udp(ONE, TWO, 3784, bfd(1)), udp(TWO, ONE, 3784, bfd(3))])
    assert _titles(summary) == [("warning", "BFD adjacency lost", ONE, TWO, None)] and [row.what for row in summary.changes] == ["link is down"]


def test_multicast_routers_and_members(tmp_path) -> None:
    summary = _analyze(tmp_path, [frame(ONE, "224.0.0.13", 103, pim_hello(7)), frame(ONE, "224.0.0.13", 103, pim_bootstrap(TWO, 192)),
                                  frame(ONE, "224.0.0.1", 2, bytes([0x11, 0, 0, 0]) + bytes(4)), frame(TWO, "224.0.0.22", 2, igmp3("239.1.2.3")),
                                  frame(EVIL, "224.0.0.22", 2, igmp3("239.1.2.3", leaves=True))])
    assert (summary.routers[f"PIM|{ONE}"].priority, dict(summary.queriers)) == ("7", {ONE: 1})
    group = summary.groups["239.1.2.3"]
    assert (group.members, group.left, group.report_count) == ({TWO}, {EVIL}, 2)
    assert "Multicast groups" in render_routing_summary(_analyze(tmp_path, [frame(TWO, "224.0.0.22", 2, igmp3("239.1.2.3"))]))


def test_messages_inside_tunnels_and_tags(tmp_path) -> None:
    inner = bytes(_hello(ONE, ID_ONE))
    ip = inner[14:]
    packets = [
        Ether(bytes(Ether(src=MAC_ONE, dst=MAC_TWO) / Dot1Q(vlan=7) / Dot1Q(vlan=8, type=0x0800)) + ip),
        frame("192.0.2.1", "192.0.2.2", 47, bytes.fromhex("00000800") + ip),
        frame("192.0.2.1", "192.0.2.2", 47, bytes.fromhex("20006558") + bytes(4) + inner),
        frame("192.0.2.1", "192.0.2.2", 4, ip), udp("192.0.2.1", "192.0.2.2", 4789, bytes([8]) + bytes(7) + inner)]
    summary = _analyze(tmp_path, packets)
    assert summary.message_count == 5 and list(summary.routers) == [f"OSPF|{ONE}"]


def test_captures_merge_by_router(tmp_path) -> None:
    one = _analyze(tmp_path, [_hello(ONE, ID_ONE, ID_TWO, first=ONE)])
    two = _analyze(tmp_path, [_hello(ONE, ID_ONE, "3.3.3.3", first=ONE), _advert(ONE, 100)], "two.pcap")
    both = merge_generic_rollup_summaries([one, two])
    row = both.routers[f"OSPF|{ONE}"]
    assert (len(both.routers), row.neighbours, sum(row.messages.values()), both.message_count) == (1, {ID_TWO, "3.3.3.3"}, 2, 3)
    assert "OSPF (2)" in render_routing_summary(both)


@pytest.mark.parametrize("cut", range(3, 60, 9))
def test_messages_cut_short_are_no_error(tmp_path, cut) -> None:
    whole = [_hello(ONE, ID_ONE, ID_TWO), ospf(ONE, ospf_update(ospf_router(ID_ONE, ("10.7.0.0", "255.255.0.0", 1))), ID_ONE, 4), _advert(ONE, 100),
             frame(ONE, "224.0.0.10", 88, eigrp(1, eigrp_route("10.7.0.0/16"))), udp(ONE, TWO, 520, rip(("10.7.0.0", "255.255.0.0", 1)), 520),
             isis_frame(MAC_ONE, isis_link_state("0000.0000.0001", "core-1", "10.7.0.0/16", 10)), frame(ONE, "224.0.0.13", 103, pim_hello(7))]
    assert _analyze(tmp_path, [Ether(bytes(pkt)[: 34 + cut]) for pkt in whole]).errors == []


def test_the_quick_check_changes_nothing(tmp_path, monkeypatch) -> None:
    """What decides from a few bytes that a packet is none of these may only save time."""
    packets = [
        _hello(ONE, ID_ONE), isis_frame(MAC_ONE, isis_hello("0000.0000.0001")), _advert(ONE, 100),
        udp(ONE, "224.0.0.9", 520, rip(("10.7.0.0", "255.255.0.0", 1)), 520),
        udp("fe80::1", "ff02::9", 521, ripng("2001:db8::/32", 3), 521), udp(ONE, "224.0.0.2", 1985, hsrp(16, 110)), udp(ONE, TWO, 3784, bfd(3)),
        _peer(ONE, TWO, bgp_open(65001, ID_ONE)), frame(TWO, "224.0.0.22", 2, igmp3("239.1.2.3")),
        frame("192.0.2.1", "192.0.2.2", 4, bytes(_hello(TWO, ID_TWO))[14:]),
        udp("192.0.2.1", "192.0.2.2", 4789, bytes([8]) + bytes(7) + bytes(_hello(TWO, ID_TWO))), udp(ONE, TWO, 53, b"something else"),
        Ether(src=MAC_ONE, dst=MAC_TWO, type=0x88B5) / Raw(b"\x83 another protocol")]
    quick = _analyze(tmp_path, packets)
    monkeypatch.setattr(routing, "_may_route", lambda _pkt: True)
    assert repr(_analyze(tmp_path, packets)) == repr(quick) and quick.message_count == 11


def test_the_path_of_a_network_in_both_sizes() -> None:
    assert wire._path(bytes([2, 2, 0, 1, 0, 2])) == ["1", "2"] and wire._path(bytes([2, 1, 0, 1, 0, 2, 1, 1, 0, 0, 0, 9])) == ["65538", "{9}"]
    assert wire.bgp_size(b"\xff" * 16) is None and wire.bgp_size(b"GET / HTTP/1.1\r\n" * 2) == 0
