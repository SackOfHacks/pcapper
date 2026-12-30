"""--snmp: the agents, what was read and set and how they answered, their traps,
the users of version 3, and what of it changes a device or gives it away."""

from __future__ import annotations

import pytest
from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

from pcapper import snmp as snmp_module
from pcapper import snmp_wire as wire
from pcapper.creds import analyze_creds
from pcapper.reporting import render_snmp_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.snmp import analyze_snmp
from pcapper.snmp_names import area_of, object_name, trap_name, vendor_of
from pcapper.utils import clear_analysis_memo

T0 = 1_700_000_000.0
MANAGER, SWITCH, EVIL, OUTSIDE = "10.0.0.9", "10.0.0.1", "10.0.0.66", "93.184.216.7"
SYSTEM, COPY = "1.3.6.1.2.1.1.", "1.3.6.1.4.1.9.9.96.1.1.1.1."
WRONG_KEY, UNKNOWN_ENGINE = "1.3.6.1.6.3.15.1.1.5.0", "1.3.6.1.6.3.15.1.1.4.0"
ENGINE = bytes.fromhex("8000000903") + bytes.fromhex("0011223344aa")  # Cisco, by its MAC address


def _tlv(tag: int, body: bytes) -> bytes:
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + len(body).to_bytes(2, "big")
    return bytes([tag]) + size + body


def _int(value: int, tag: int = 0x02) -> bytes:
    return _tlv(tag, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=tag == 0x02))


def _oid(text: str, tag: int = 0x06) -> bytes:
    first, second, *rest = map(int, text.split("."))
    out = bytearray([first * 40 + second])
    for number in rest:
        chunk = [number & 0x7F]
        while number := number >> 7:
            chunk.append(number & 0x7F | 0x80)
        out += bytes(reversed(chunk))
    return _tlv(tag, bytes(out))


def _value(value) -> bytes:
    if value is None:
        return b"\x05\0"
    if isinstance(value, bytes):  # encoded already
        return value
    return _int(value) if isinstance(value, int) else _tlv(0x04, value.encode())


def _binds(values: dict) -> bytes:
    return _tlv(0x30, b"".join(_tlv(0x30, _oid(oid) + _value(value)) for oid, value in values.items()))


def _pdu(kind: int, values: dict, number: int = 1, error: int = 0) -> bytes:
    return _tlv(kind, _int(number) + _int(error) + _int(0) + _binds(values))


def _v2(kind: int, values: dict, number: int = 1, error: int = 0, community: str = "made-up", version: int = 1) -> bytes:
    return _tlv(0x30, _int(version) + _tlv(0x04, community.encode()) + _pdu(kind, values, number, error))


def _v3(kind: int, values: dict, number: int = 1, level: int = 0, user: str = "", engine: bytes = ENGINE) -> bytes:
    keys = _tlv(0x30, _tlv(0x04, engine) + _int(1) + _int(100) + _tlv(0x04, user.encode()) + _tlv(0x04, b"") + _tlv(0x04, b""))
    inside = _tlv(0x04, bytes(24)) if level & 2 else _tlv(0x30, _tlv(0x04, engine) + _tlv(0x04, b"") + _pdu(kind, values, number))
    return _tlv(0x30, _int(3) + _tlv(0x30, _int(number) + _int(65507) + _tlv(0x04, bytes([level | 4])) + _int(3)) + _tlv(0x04, keys) + inside)


def _asks(data: bytes, src: str = MANAGER, dst: str = SWITCH, sport: int = 50000, dport: int = 161):
    return Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=data)


def _says(data: bytes, src: str = SWITCH, dst: str = MANAGER, dport: int = 50000, sport: int = 161):
    return _asks(data, src, dst, sport, dport)


def _read_and_told(values: dict, number: int = 1, **ends):
    kind = ends.pop("kind", wire.GET)
    back = {"src": ends.get("dst", SWITCH), "dst": ends.get("src", MANAGER)}
    return [_asks(_v2(kind, dict.fromkeys(values), number), **ends), _says(_v2(wire.RESPONSE, values, number), **back)]


def _set(values: dict, error: int = 0, number: int = 5, answered: bool = True):
    return [_asks(_v2(wire.SET, values, number))] + ([_says(_v2(wire.RESPONSE, values, number, error))] if answered else [])


def _analyze(tmp_path, packets, name: str = "snmp.pcap"):
    for n, pkt in enumerate(packets):
        pkt.time = T0 + n
    path = tmp_path / name
    wrpcap(str(path), packets)
    clear_analysis_memo()
    return analyze_snmp(path, show_status=False)


def _titles(summary):
    return [(row["severity"], row["summary"], row["src"], row["dst"], row.get("attack")) for row in summary.detections if row.get("from") != "Creds"]


def test_the_port_alone_is_no_snmp(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks(b"\x30\x05hello"), _asks(b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\0\x80\0")])  # the second is LDAP
    assert (summary.total_packets, summary.message_count) == (2, 0)
    assert "no SNMP traffic" in render_snmp_summary(summary)


def test_an_agent_is_what_it_says(tmp_path) -> None:
    summary = _analyze(tmp_path, _read_and_told({
        f"{SYSTEM}1.0": "Cisco IOS Software", f"{SYSTEM}2.0": _oid("1.3.6.1.4.1.9.1.516"), f"{SYSTEM}3.0": _int(8_640_000, 0x43),
        f"{SYSTEM}5.0": "sw-core-1", f"{SYSTEM}6.0": "Building 7"}))
    agent = summary.agents[SWITCH]
    assert (agent.address, agent.name, agent.descr, agent.location, agent.vendor, agent.uptime) == (
        SWITCH, "sw-core-1", "Cisco IOS Software", "Building 7", "Cisco", "24h")
    talk = summary.talks[0]
    assert (talk.manager, talk.agent, talk.request_count, talk.answer_count, dict(talk.read)) == (MANAGER, SWITCH, 1, 1, {"system description": 5})
    assert _titles(summary) == []


def test_a_request_on_another_port_and_one_without_an_answer(tmp_path) -> None:
    asked = _v2(wire.GET, {f"{SYSTEM}1.0": None})
    summary = _analyze(tmp_path, [_asks(asked, dport=1161), _asks(asked, dst="10.0.0.2")])
    assert (summary.request_count, summary.unanswered_count, summary.agents) == (2, 2, {})
    assert "2 requests without a captured answer" in render_snmp_summary(summary)


def test_what_is_read_goes_by_the_part_of_the_tree(tmp_path) -> None:
    summary = _analyze(tmp_path, _read_and_told({
        "1.3.6.1.2.1.4.22.1.2.3.10.0.0.7": _tlv(0x04, bytes.fromhex("0011223344bb")), "1.3.6.1.2.1.25.4.2.1.2.812": "sshd",
        "1.3.6.1.4.1.253.8.51.1": 7, "1.3.6.1.2.1.2.2.1.8.3": 2, "1.3.6.1.2.1.31.1.1.1.1.9": _tlv(0x81, b"")}))
    assert dict(summary.talks[0].read) == {"ARP table": 1, "running programs": 1, "Xerox objects": 1, "interfaces": 1}
    assert {row.name: row.example for row in summary.objects.values()} == {
        "ipNetToMediaPhysAddress": "00:11:22:33:44:bb", "hrSWRunName": "sshd", "Xerox 8.51.1": "7", "ifOperStatus": "down"}


def test_an_accepted_setting_names_the_value_and_the_one_before(tmp_path) -> None:
    packets = _read_and_told({f"{SYSTEM}5.0": "sw-core-1"}) + _set({f"{SYSTEM}5.0": "renamed"})
    summary = _analyze(tmp_path, packets)
    change = summary.changes[0]
    assert (change.packet, change.manager, change.agent, change.name, change.value, change.before, change.outcome) == (
        3, MANAGER, SWITCH, "sysName", "renamed", "sw-core-1", "accepted")
    assert _titles(summary) == [("warning", "Settings changed over SNMP", MANAGER, SWITCH, "T1565.001")]
    assert summary.detections[0]["details"] == "sysName = renamed (was sw-core-1): accepted" and summary.detections[0]["packet"] == 3


@pytest.mark.parametrize("error, answered, title, outcome", [
    (17, True, "Settings changed over SNMP refused", "refused: not writable"), (0, False, "Settings changed over SNMP", "no answer captured")])
def test_a_setting_that_was_not_taken_is_a_grade_lower(tmp_path, error, answered, title, outcome) -> None:
    summary = _analyze(tmp_path, _set({f"{SYSTEM}5.0": "renamed"}, error, answered=answered))
    assert _titles(summary) == [("low", title, MANAGER, SWITCH, "T1565.001")] and summary.changes[0].outcome == outcome


def test_a_configuration_that_leaves_and_one_that_is_replaced(tmp_path) -> None:
    server = _tlv(0x40, bytes([10, 0, 0, 66]))
    out = {f"{COPY}2.7": 1, f"{COPY}3.7": 4, f"{COPY}4.7": 1, f"{COPY}5.7": server, f"{COPY}6.7": "sw1.cfg", f"{COPY}14.7": 4}
    back = {f"{COPY}2.8": 1, f"{COPY}3.8": 1, f"{COPY}4.8": 4, f"{COPY}5.8": server, f"{COPY}6.8": "sw1.cfg", f"{COPY}14.8": 4}
    summary = _analyze(tmp_path, _set(out) + _set(back, number=6))
    assert _titles(summary) == [("high", "Configuration copied out over SNMP", MANAGER, SWITCH, "T1602.002"),
                                ("high", "Configuration replaced over SNMP", MANAGER, SWITCH, "T1565.001")]
    assert summary.detections[0]["details"] == "running configuration to file on a server, server 10.0.0.66, sw1.cfg by TFTP: accepted"
    assert "--files" in render_snmp_summary(summary)


@pytest.mark.parametrize("oid, value, title, attack", [
    ("1.3.6.1.4.1.8072.1.3.2.2.1.2.1.97", "/bin/id", "Command stored in an agent over SNMP", "T1059"),
    ("1.3.6.1.2.1.33.1.8.2.0", 0, "UPS told to switch off over SNMP", "T1529"),
    ("1.3.6.1.2.1.2.2.1.7.3", 2, "Interface switched off over SNMP", "T1489"),
    ("1.3.6.1.6.3.18.1.1.1.8.1.97", 4, "Access to an agent changed over SNMP", "T1098"),
    ("1.3.6.1.4.1.9.2.1.55.10.0.0.66", "sw1.cfg", "Configuration copied out over SNMP", "T1602.002")])
def test_settings_that_mean_more(tmp_path, oid, value, title, attack) -> None:
    assert [(row[1], row[4]) for row in _titles(_analyze(tmp_path, _set({oid: value})))] == [(title, attack)]


def test_an_interface_that_is_switched_on_is_a_setting_like_others(tmp_path) -> None:
    assert _titles(_analyze(tmp_path, _set({"1.3.6.1.2.1.2.2.1.7.3": 1})))[0][1] == "Settings changed over SNMP"


def test_a_secret_that_is_written_is_not_told(tmp_path) -> None:
    summary = _analyze(tmp_path, _set({"1.3.6.1.6.3.18.1.1.1.2.1.97": "made-up-secret", f"{COPY}8.7": "made-up-word"}))
    assert [change.value for change in summary.changes] == ["(hidden)", "(hidden)"]
    assert "made-up-secret" not in str(summary) and "made-up-word" not in str(summary)


def test_the_whole_tree_of_many_hosts(tmp_path) -> None:
    def walk(agent: str):
        parts = [f"{SYSTEM}1.0", "1.3.6.1.2.1.2.2.1.2.1", "1.3.6.1.2.1.4.21.1.1.0.0.0.0", "1.3.6.1.2.1.25.4.2.1.2.1"]
        return [pkt for number, oid in enumerate(parts) for pkt in _read_and_told({oid: "x"}, number, dst=agent, kind=wire.GET_NEXT)]

    summary = _analyze(tmp_path, [pkt for host in range(1, 6) for pkt in walk(f"10.0.0.{host}")])
    assert _titles(summary) == [("warning", "Whole SNMP tree read from many hosts", MANAGER, "", "T1602.001")]
    assert "20 values of 5 hosts" in summary.detections[0]["details"]
    assert _titles(_analyze(tmp_path, walk(SWITCH))) == []  # one host


def test_accounts_of_a_windows_host(tmp_path) -> None:
    summary = _analyze(tmp_path, _read_and_told({f"1.3.6.1.4.1.77.1.2.25.1.1.{n}": name for n, name in enumerate(("Administrator", "jdoe"), 5)}))
    assert _titles(summary) == [("warning", "Accounts listed over SNMP", MANAGER, SWITCH, "T1087.001")]
    told = next(row for row in summary.detections if row["summary"].startswith("Accounts"))
    assert told["evidence"] == ["Administrator", "jdoe"] and dict(summary.talks[0].read) == {"Windows accounts": 2}


def test_traps_of_both_kinds(tmp_path) -> None:
    told = (_oid("1.3.6.1.4.1.9.1.516") + _tlv(0x40, bytes([192, 168, 1, 7])) + _int(2) + _int(0) + _int(12_000, 0x43)
            + _binds({"1.3.6.1.2.1.2.2.1.1.3": 3}))
    old = _tlv(0x30, _int(0) + _tlv(0x04, b"made-up") + _tlv(wire.TRAP_V1, told))
    new = _v2(wire.TRAP, {f"{SYSTEM}3.0": _int(6_000, 0x43), "1.3.6.1.6.3.1.1.4.1.0": _oid("1.3.6.1.2.1.33.2.1"), "1.3.6.1.2.1.33.1.2.2.0": 60})
    summary = _analyze(tmp_path, [_asks(old, SWITCH, MANAGER, 1024, 162)] + [_asks(new, "10.0.0.2", MANAGER, 1024, 162) for _ in range(2)])
    assert [(row.sender, row.receiver, row.name, row.trap_count, row.device, row.says) for row in summary.traps] == [
        ("10.0.0.2", MANAGER, "upsTrapOnBattery", 2, "", "upsSecondsOnBattery 60"), (SWITCH, MANAGER, "linkDown", 1, "192.168.1.7", "ifIndex.3 3")]
    assert (summary.trap_count, summary.request_count, summary.talks) == (3, 0, [])
    assert {address: agent.uptime for address, agent in summary.agents.items()} == {SWITCH: "2m", "10.0.0.2": "1m"}


def test_an_inform_and_its_receipt_are_no_request(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks(_v2(wire.INFORM, {"1.3.6.1.6.3.1.1.4.1.0": _oid("1.3.6.1.6.3.1.1.5.1")}), SWITCH, MANAGER, 1024, 162),
                                  _asks(_v2(wire.RESPONSE, {}), MANAGER, SWITCH, 162, 1024)])
    assert (summary.trap_count, summary.talks, summary.traps[0].name) == (1, [], "coldStart")


def test_an_agent_that_was_asked_with_a_wrong_community(tmp_path) -> None:
    trap = _v2(wire.TRAP, {"1.3.6.1.6.3.1.1.4.1.0": _oid("1.3.6.1.6.3.1.1.5.5"), "1.3.6.1.4.1.9.2.1.5.0": _tlv(0x40, bytes([10, 0, 0, 66]))})
    once = _analyze(tmp_path, [_asks(trap, SWITCH, MANAGER, 1024, 162)])
    assert _titles(once) == [("low", "Agent reports a wrong community", EVIL, SWITCH, None)]
    often = _analyze(tmp_path, [_asks(trap, SWITCH, MANAGER, 1024, 162) for _ in range(12)])
    assert _titles(often) == [("warning", "Agent reports a wrong community", EVIL, SWITCH, "T1110.001")]


def test_users_of_version_3_with_their_protection(tmp_path) -> None:
    name = {f"{SYSTEM}5.0": "sw-core-1"}
    summary = _analyze(tmp_path, [
        _asks(_v3(wire.GET, {}, 1, engine=b"")), _says(_v3(wire.REPORT, {UNKNOWN_ENGINE: _int(1, 0x41)}, 1)),
        _asks(_v3(wire.GET, name, 2, 3, "operator")), _says(_v3(wire.RESPONSE, name, 2, 3, "operator")),
        _asks(_v3(wire.GET, name, 3, 0, "guest")), _says(_v3(wire.RESPONSE, name, 3, 0, "guest"))])
    assert [(user.name, user.level, user.message_count) for user in summary.users] == [
        ("operator", "signed and encrypted", 2), ("guest", "no key", 2)]
    assert (summary.agents[SWITCH].vendor, summary.agents[SWITCH].identity, summary.unanswered_count) == ("Cisco", "00:11:22:33:44:aa", 0)
    assert _titles(summary) == [("low", "SNMPv3 user without a key", MANAGER, SWITCH, None)]
    assert "1 encrypted request" in render_snmp_summary(summary)


def test_wrong_keys_of_version_3(tmp_path) -> None:
    def tries(count: int):
        return [pkt for n in range(count) for pkt in (_asks(_v3(wire.GET, {f"{SYSTEM}5.0": None}, n, 1, "operator")),
                                                      _says(_v3(wire.REPORT, {WRONG_KEY: _int(1, 0x41)}, n, 0, "operator")))]

    assert _titles(_analyze(tmp_path, tries(1))) == [("low", "SNMPv3 logon refused", MANAGER, SWITCH, None)]
    many = _analyze(tmp_path, tries(12))
    assert _titles(many) == [("high", "SNMPv3 logons guessed", MANAGER, SWITCH, "T1110.001")]
    assert many.detections[0]["details"] == f"{SWITCH} refused 12 messages for operator: wrong key"


def test_the_communities_are_judged_by_the_credentials(tmp_path) -> None:
    asked = [_asks(_v2(wire.GET, {f"{SYSTEM}1.0": None}, n, community=f"made-up-{n}")) for n in range(12)]
    summary = _analyze(tmp_path, asked + [_says(_v2(wire.RESPONSE, {f"{SYSTEM}1.0": "x"}, 11, community="made-up-11"))])
    told = [row for row in summary.detections if row.get("from") == "Creds"]
    assert [(row["severity"], row["summary"], row["src"], row["dst"]) for row in told] == [
        ("critical", "SNMP password guessing, one accepted", MANAGER, SWITCH), ("warning", "SNMP community in clear text", MANAGER, SWITCH)]
    assert [row["summary"] for row in analyze_creds(summary.path, show_status=False).detections] == [row["summary"] for row in told]
    assert "made-up-3" not in render_snmp_summary(summary)


def test_an_agent_that_answers_the_internet(tmp_path) -> None:
    summary = _analyze(tmp_path, _read_and_told({f"{SYSTEM}1.0": "x"}, src=OUTSIDE))
    assert _titles(summary) == [("warning", "SNMP answers the internet", OUTSIDE, SWITCH, None)]


def test_messages_over_tcp(tmp_path) -> None:
    both = _v2(wire.GET, {f"{SYSTEM}1.0": None}, 1) + _v2(wire.GET, {f"{SYSTEM}5.0": None}, 2)
    packet = Ether() / IP(src=MANAGER, dst=SWITCH) / TCP(sport=50000, dport=161, flags="PA") / Raw(load=both)
    assert _analyze(tmp_path, [packet]).request_count == 2


def test_captures_merge_by_host(tmp_path) -> None:
    one = _analyze(tmp_path, _read_and_told({f"{SYSTEM}5.0": "sw-core-1"}))
    two = _analyze(tmp_path, _read_and_told({f"{SYSTEM}1.0": "Cisco IOS"}) + _set({f"{SYSTEM}5.0": "renamed"}), "two.pcap")
    both = merge_generic_rollup_summaries([one, two])
    assert (both.message_count, len(both.talks), both.talks[0].request_count) == (6, 1, 3)
    assert {address: (agent.name, agent.descr) for address, agent in both.agents.items()} == {SWITCH: ("sw-core-1", "Cisco IOS")}
    assert len(both.changes) == 1 and "1 manager -> 1 agent" in render_snmp_summary(both)


def test_the_limit_is_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(snmp_module, "MAX_ROWS", 3)
    summary = _analyze(tmp_path, [_asks(_v2(wire.GET, {f"{SYSTEM}1.0": None}), dst=f"10.0.1.{n}") for n in range(5)])
    assert len(summary.talks) == 3 and "PCAPPER_MAX_SNMP_ROWS" in summary.errors[0]


@pytest.mark.parametrize("cut", range(5, 60, 11))
def test_a_message_cut_short_is_no_error(tmp_path, cut) -> None:
    whole = [_v2(wire.SET, {f"{SYSTEM}5.0": "renamed"}), _v3(wire.GET, {f"{SYSTEM}5.0": None}, 3, 0, "guest")]
    assert _analyze(tmp_path, [_asks(data[:cut]) for data in whole]).errors == []


def test_reading_the_encoding() -> None:
    assert wire.oid_text(bytes.fromhex("883703")) == "2.999.3" and wire.oid_text(b"\x2b\x86") == ""
    assert wire.Varbind("1.3", 0x02, b"\xff").number == -1 and wire.Varbind("1.3", 0x41, b"\xff").number == 255
    assert wire.of_engine(bytes.fromhex("80001f8804") + b"host-7") == (8072, "host-7") and wire.of_engine(b"\x80") == (0, "")
    assert wire.read(b"\x30\x84\xff\xff\xff\xff\x02\x01\x01") is None


def test_the_names_of_objects() -> None:
    assert [object_name(oid) for oid in ("1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.2.2.1.2.3", "1.3.6.1.4.1.99999.4", "1.3")] == [
        "sysName", "ifDescr.3", "vendor 99999 4", "1.3"]
    assert (area_of("1.3.6.1.2.1.4.21.1.7.0.0.0.0"), area_of("1.3.6.1.2.1")) == ("routing table", "the top of the tree")
    assert vendor_of("1.3.6.1.4.1.9.1.516") == "Cisco"
    assert trap_name("1.3.6.1.4.1.9.9.43.2", 6, 1) == ("Cisco trap 1", "1.3.6.1.4.1.9.9.43.2.0.1")
