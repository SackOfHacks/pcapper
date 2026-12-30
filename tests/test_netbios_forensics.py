"""--netbios: the names and roles of Windows hosts, their workgroups, the names
looked up, and a host that answers for the names of others."""

from __future__ import annotations

import struct

import pytest
from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

from pcapper import netbios_wire as wire
from pcapper.netbios import analyze_netbios, browser_role, chromium_probe_names, collect_netbios_host_intel
from pcapper.reporting import render_netbios_summary
from pcapper.rollup import merge_generic_rollup_summaries

T0 = 1_700_000_000.0
PC, SERVER, WINS, EVIL, ALL, OUTSIDE = "10.0.0.5", "10.0.0.20", "10.0.0.2", "10.0.0.66", "10.0.0.255", "93.184.216.7"
QUERY, REGISTER, REFRESH = 0, 5, 8
XP, SERVER_2016, PDC = 0x00011003, 0x00009003, 0x0084102B


def _name(name: str, suffix: int) -> bytes:
    raw = (b"*" + bytes(15)) if name == "*" else name.ljust(15).encode("cp437") + bytes([suffix])
    return b"\x20" + bytes(half + 65 for byte in raw for half in (byte >> 4, byte & 15)) + b"\0"


def _header(number: int, flags: int, questions: int, answers: int, more: int) -> bytes:
    return struct.pack(">6H", number, flags, questions, answers, 0, more)


def _addresses(*addresses: str, group: bool = False) -> bytes:
    return b"".join(struct.pack(">H4B", 0x8000 if group else 0, *map(int, address.split("."))) for address in addresses)


def _record(body: bytes, kind: int = 0x20) -> bytes:
    return struct.pack(">HHLH", kind, 1, 300, len(body)) + body


def _asks(name: str, suffix: int = 0x20, src: str = PC, dst: str = ALL, number: int = 1, kind: int = 0x20):
    flags = 0x0110 if dst == ALL else 0x0100
    return _udp(src, dst, 137, _header(number, flags, 1, 0, 0) + _name(name, suffix) + struct.pack(">HH", kind, 1))


def _answers(name: str, src: str, *addresses: str, suffix: int = 0x20, dst: str = PC, number: int = 1, group: bool = False, code: int = 0):
    body = _record(_addresses(*(addresses or (src,)), group=group)) if not code else _record(b"")
    return _udp(src, dst, 137, _header(number, 0x8500 | code, 0, 1, 0) + _name(name, suffix) + body)


def _registers(name: str, suffix: int = 0x00, src: str = PC, group: bool = False, operation: int = REGISTER, dst: str = ALL):
    flags = operation << 11 | (0x0110 if dst == ALL else 0x0100)
    return _udp(src, dst, 137, _header(9, flags, 1, 0, 1) + _name(name, suffix) + struct.pack(">HH", 0x20, 1) + b"\xc0\x0c"
                + _record(_addresses(src, group=group)))


def _refuses(name: str, src: str, dst: str, suffix: int = 0x00, code: int = 6, owner: str = ""):
    return _udp(src, dst, 137, _header(9, 0x8000 | REGISTER << 11 | code, 0, 1, 0) + _name(name, suffix) + _record(_addresses(owner or src)))


def _lists(src: str, *names: tuple[str, int, bool]):
    each = [name.ljust(15).encode() + bytes([suffix]) + struct.pack(">H", 0x8400 if group else 0x0400) for name, suffix, group in names]
    body = bytes([len(names)]) + b"".join(each)
    return _udp(src, PC, 137, _header(3, 0x8400, 0, 1, 0) + _name("*", 0) + _record(body + bytes.fromhex("020000000020") + bytes(40), 0x21))


def _udp(src: str, dst: str, port: int, data: bytes):
    to = "ff:ff:ff:ff:ff:ff" if dst == ALL else "02:00:00:00:00:02"
    return Ether(src=f"02:00:00:00:00:{int(src.split('.')[-1]):02x}", dst=to) / IP(src=src, dst=dst) / UDP(sport=port, dport=port) / Raw(load=data)


def _mailslot(src: str, sender: str, target: str, suffix: int, data: bytes, slot: str = "\\MAILSLOT\\BROWSE", dst: str = ALL):
    name = slot.encode() + b"\0"
    words = struct.pack("<HHHHBBHLHHHHHBB3H", 0, len(data), 0, 0, 0, 0, 2, 0, 0, 0, 0, len(data), 32 + 1 + 34 + 2 + len(name), 3, 0, 1, 0, 2)
    smb = b"\xffSMB\x25" + bytes(27) + bytes([17]) + words + struct.pack("<H", len(name) + len(data)) + name + data
    names = _name(sender, 0x00) + _name(target, suffix)
    return _udp(src, dst, 138, struct.pack(">BBH4BHHH", 0x11, 0x02, 7, *map(int, src.split(".")), 138, len(names) + len(smb), 0) + names + smb)


def _announces(src: str, name: str, kind: int, version: tuple[int, int] = (5, 1), comment: str = "", master: bool = False, group: str = "OFFICE"):
    data = bytes([0x0F if master else 0x01, 0]) + struct.pack("<L", 720_000) + name.ljust(16, "\0").encode() + bytes(version)
    return _mailslot(src, name, group, 0x1E if master else 0x1D, data + struct.pack("<LHH", kind, 0x010F, 0xAA55) + comment.encode() + b"\0")


def _analyze(tmp_path, packets, name: str = "nb.pcap"):
    for n, pkt in enumerate(packets):
        pkt.time = T0 + n
    path = tmp_path / name
    wrpcap(str(path), packets)
    return analyze_netbios(path, show_status=False)


def _titles(summary):
    return [(row["severity"], row["summary"], row["src"], row["dst"], row.get("attack")) for row in summary.detections]


def test_a_port_alone_is_no_netbios(tmp_path) -> None:
    summary = _analyze(tmp_path, [_udp(PC, ALL, 137, b"something else"), _udp(PC, ALL, 138, b"\x11 no datagram")])
    assert (summary.total_packets, summary.message_count, summary.hosts) == (2, 0, {})
    assert "no NetBIOS traffic" in render_netbios_summary(summary)


def test_names_by_registration_with_what_their_suffix_says(tmp_path) -> None:
    summary = _analyze(tmp_path, [_registers("WS01"), _registers("WS01", 0x20), _registers("OFFICE", group=True),
                                  _registers("WS01", operation=REFRESH)])
    host = summary.hosts[PC]
    assert (host.hostname, host.workgroup, host.mac, host.is_domain_controller) == ("WS01", "OFFICE", "02:00:00:00:00:05", False)
    assert [(name.name, name.suffix, name.meaning, name.known_by, name.is_computer) for name in host.names] == [
        ("WS01", 0x00, "computer", "registered", True), ("WS01", 0x20, "shares files", "registered", True),
        ("OFFICE", 0x00, "workgroup or domain", "registered", False)]
    assert (summary.first_seen, summary.last_seen, summary.duration_seconds) == (T0, T0 + 3, 3)


def test_a_name_that_is_only_looked_up_is_nobodys(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks("PRINTSRV"), _asks("PRINTSRV", src="10.0.0.6"), _asks("OFFICE", 0x1C)])
    assert summary.hosts == {}
    assert [(row.name, row.suffix, row.query_count, dict(row.askers), dict(row.answers)) for row in summary.lookups] == [
        ("PRINTSRV", 0x20, 2, {PC: 1, "10.0.0.6": 1}, {}), ("OFFICE", 0x1C, 1, {PC: 1}, {})]
    assert "none captured" in render_netbios_summary(summary)


def test_a_name_servers_answer_names_the_address_in_it(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks("FILESRV", dst=WINS), _answers("FILESRV", WINS, SERVER), _asks("MAILSRV", dst=WINS, number=2),
                                  _answers("MAILSRV", WINS, "10.0.0.30", number=2), _asks("GONE", dst=WINS, number=3),
                                  _answers("GONE", WINS, number=3, code=3)])
    assert {address: host.hostname for address, host in summary.hosts.items()} == {SERVER: "FILESRV", "10.0.0.30": "MAILSRV"}
    assert summary.name_servers == {WINS: 3} and summary.detections == []
    assert "no such name" in render_netbios_summary(summary)


def test_a_host_with_several_addresses(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks("FILESRV"), _answers("FILESRV", SERVER, "192.168.7.1", SERVER)])
    assert list(summary.hosts) == [SERVER] and summary.hosts[SERVER].also == ["192.168.7.1"]
    assert "10.0.0.20 +1" in render_netbios_summary(summary)


def test_one_host_that_answers_for_others(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks("FILESRV"), _answers("FILESRV", EVIL), _asks("WPAD", src="10.0.0.6", number=2),
                                  _answers("WPAD", EVIL, dst="10.0.0.6", number=2)])
    assert _titles(summary) == [("high", "Host poses as any name over NetBIOS", EVIL, PC, "T1557.001")]
    row = summary.detections[0]
    assert "WPAD, FILESRV" in row["details"] and "2 hosts" in row["details"] and row["packet"] == 2
    assert summary.hosts == {}  # none of the names is its own


def test_a_host_that_answers_for_its_own_names_is_honest(tmp_path) -> None:
    summary = _analyze(tmp_path, [_registers("FILESRV", src=SERVER), _registers("ARCHIVE", src=SERVER), _asks("FILESRV"), _answers("FILESRV", SERVER),
                                  _asks("ARCHIVE", number=2), _answers("ARCHIVE", SERVER, number=2), _asks("PRINTSRV", number=3),
                                  _answers("PRINTSRV", "10.0.0.30", number=3)])
    assert summary.detections == []


def test_wpad_alone_is_enough(tmp_path) -> None:
    assert _titles(_analyze(tmp_path, [_asks("WPAD", 0x00), _answers("WPAD", EVIL, suffix=0x00)]))[0][1] == "Host poses as any name over NetBIOS"


def test_two_answers_to_one_question(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks("FILESRV"), _answers("FILESRV", SERVER), _answers("FILESRV", EVIL), _asks("FILESRV", number=2),
                                  _answers("FILESRV", SERVER, number=2), _answers("FILESRV", EVIL, number=2)])
    assert _titles(summary) == [("warning", "Two hosts answer to one name", EVIL, PC, "T1557.001")]
    assert summary.detections[0]["details"].startswith(f"FILESRV is {SERVER} by {SERVER} and {EVIL} by {EVIL}")


def test_a_name_in_use_is_a_weakness_without_a_technique(tmp_path) -> None:
    summary = _analyze(tmp_path, [_registers("HOME"), _refuses("HOME", SERVER, PC), _registers("HOME", 0x20), _refuses("HOME", SERVER, PC, 0x20)])
    assert _titles(summary) == [("low", "Computer name already in use", PC, SERVER, None)]
    assert summary.detections[0]["details"] == f"{PC} wants to be HOME, {SERVER} says that the name is its own (2 times)"


def test_who_is_master_browser_is_settled_by_refusals(tmp_path) -> None:
    assert _analyze(tmp_path, [_registers("OFFICE", 0x1D), _refuses("OFFICE", SERVER, PC, 0x1D)]).detections == []


def test_a_name_table_tells_all_names_and_the_mac(tmp_path) -> None:
    told = _lists(SERVER, ("DC01", 0x00, False), ("CORP", 0x00, True), ("CORP", 0x1C, True), ("CORP", 0x1B, False), ("JDOE", 0x03, False))
    summary = _analyze(tmp_path, [_asks("*", 0, dst=SERVER, kind=0x21), told])
    host = summary.hosts[SERVER]
    assert (host.hostname, host.workgroup, host.mac, host.is_domain_controller) == ("DC01", "CORP", "02:00:00:00:00:20", True)
    assert [(group.name, group.is_domain, group.controllers) for group in summary.workgroups] == [("CORP", True, {SERVER})]
    row = summary.tables[0]
    assert (row.client, row.host, row.query_count, row.answer_count, row.names[:2]) == (PC, SERVER, 1, 1, ["DC01<00>", "CORP<00>"])


def test_iis_registers_a_name_like_a_domain_controller(tmp_path) -> None:
    told = _lists(SERVER, ("WEB01", 0x00, False), ("INet~Services", 0x1C, True))
    host = _analyze(tmp_path, [_asks("*", 0, dst=SERVER, kind=0x21), told]).hosts[SERVER]
    assert host.roles == ["web server (IIS)"] and not host.is_domain_controller and host.workgroup == ""


def test_what_hosts_announce(tmp_path) -> None:
    summary = _analyze(tmp_path, [_announces(PC, "WS01", XP, comment="Reception"), _announces(SERVER, "DC01", PDC, (10, 0), master=True),
                                  _announces("10.0.0.7", "NAS", 0x00849A03, (4, 9), "Samba 3.6"),
                                  _announces("10.0.0.8", "FS01", SERVER_2016, (10, 0))])
    told = {address: (host.hostname, host.os, host.roles, host.comment) for address, host in summary.hosts.items()}
    assert told[PC] == ("WS01", "Windows XP", ["workstation"], "Reception")
    assert told[SERVER] == ("DC01", "Windows Server 2016 or later", ["domain controller", "master browser"], "")
    assert told["10.0.0.7"] == ("NAS", "Samba", ["server", "print server", "master browser"], "Samba 3.6")
    assert told["10.0.0.8"] == ("FS01", "Windows Server 2016 or later", ["server"], "")
    group = summary.workgroups[0]
    assert (group.name, group.is_domain, dict(group.masters), len(group.members)) == ("OFFICE", True, {SERVER: 1}, 4)


def test_elections_are_counted_and_no_finding(tmp_path) -> None:
    bid = b"\x08\x01" + struct.pack("<LLL", 0x20010F03, 1000, 0) + b"WS01\0"
    summary = _analyze(tmp_path, [_mailslot(PC, "WS01", "OFFICE", 0x1E, bid) for _ in range(30)])
    assert (summary.workgroups[0].election_count, summary.browser_message_count, summary.detections) == (30, 30, [])


def test_sessions_with_the_names_in_the_request(tmp_path) -> None:
    def segment(src, dst, sport, dport, data):
        return Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=1) / Raw(load=data)

    asked = b"\x81\0\0\x44" + _name("FILESRV", 0x20) + _name("WS01", 0x00)
    summary = _analyze(tmp_path, [segment(PC, SERVER, 1025, 139, asked), segment(SERVER, PC, 139, 1025, b"\x82\0\0\0"),
                                  segment(PC, SERVER, 1026, 139, asked), segment(SERVER, PC, 139, 1026, b"\x83\0\0\x01\x82")])
    row = summary.sessions[0]
    assert (row.client, row.caller, row.server, row.called, row.request_count) == (PC, "WS01", SERVER, "FILESRV", 2)
    assert row.outcomes == {"accepted": 1, "refused: no such name there": 1} and summary.session_message_count == 4


def test_a_computer_that_looks_for_its_domain_controller(tmp_path) -> None:
    def text(value: str) -> bytes:
        return value.encode("utf-16le") + b"\0\0"

    ask = struct.pack("<HH", 18, 0) + text("WS01") + text("jdoe") + b"\\MAILSLOT\\NET\\GETDC123\0"
    told = struct.pack("<H", 19) + text("\\\\DC01") + text("jdoe") + text("CORP")
    summary = _analyze(tmp_path, [_mailslot(PC, "WS01", "CORP", 0x1C, ask, "\\MAILSLOT\\NET\\NTLOGON"),
                                  _mailslot(SERVER, "DC01", "WS01", 0x00, told, "\\MAILSLOT\\NET\\GETDC123", dst=PC)])
    row = summary.logons[0]
    assert (row.client, row.computer, row.domain, row.account, dict(row.answered_by), dict(row.answers)) == (
        PC, "WS01", "CORP", "jdoe", {SERVER: 1}, {"domain controller": 1})
    assert "domain controller" in render_netbios_summary(summary)
    assert wire.logon_message(b"\x63\0\0\0") is None


def test_netbios_open_to_the_internet(tmp_path) -> None:
    summary = _analyze(tmp_path, [_asks("*", 0, src=OUTSIDE, dst=SERVER, kind=0x21),
                                  _udp(SERVER, OUTSIDE, 137, bytes(_lists(SERVER, ("DC01", 0x00, False))[Raw].load))])
    assert _titles(summary) == [("warning", "NetBIOS answers the internet", OUTSIDE, SERVER, None)]


def test_captures_merge_by_host_and_name(tmp_path) -> None:
    one = _analyze(tmp_path, [_registers("WS01"), _asks("FILESRV"), _announces(PC, "WS01", XP)])
    two = _analyze(tmp_path, [_registers("WS01"), _asks("FILESRV"), _registers("FILESRV", src=SERVER)], "two.pcap")
    both = merge_generic_rollup_summaries([one, two])
    assert sorted(both.hosts) == [SERVER, PC] and both.message_count == 6
    assert (both.hosts[PC].os, len(both.hosts[PC].names)) == ("Windows XP", 1)
    assert [(row.name, row.query_count) for row in both.lookups] == [("FILESRV", 2)]
    assert "2 hosts" in render_netbios_summary(both)


def test_facts_for_the_reports_about_hosts(tmp_path) -> None:
    summary = _analyze(tmp_path, [_announces(PC, "WS01", XP | 0x200), _registers("DC01", src=SERVER), _registers("CORP", 0x1C, SERVER, group=True)])
    facts = collect_netbios_host_intel(summary)
    assert facts[PC] == {"hostname": "WS01", "os": "Windows XP", "roles": ["workstation", "print server"], "domain": "OFFICE", "comment": "",
                         "is_dc": False, "is_master_browser": False}
    assert (facts[SERVER]["hostname"], facts[SERVER]["is_dc"], browser_role(facts[SERVER]["roles"])) == ("DC01", True, "domain controller")
    assert browser_role(facts[PC]["roles"]) == "workstation"


def test_chromium_probe_names_are_three_random_ones() -> None:
    assert chromium_probe_names(["IYTXHJXLFC", "JBQPSXVQBJZY", "NGGPUEXJCCJLEOH"]) == ["IYTXHJXLFC", "JBQPSXVQBJZY", "NGGPUEXJCCJLEOH"]
    assert chromium_probe_names(["IYTXHJXLFC", "WPAD"]) == []  # fewer than three
    assert chromium_probe_names(["FILESERVER", "WORKSTATION", "PRINTERS"]) == []  # real names have vowels


@pytest.mark.parametrize("cut", [13, 40, 60, 80, 100, 150])
def test_messages_cut_short_are_no_error(tmp_path, cut) -> None:
    whole = [_registers("WS01"), _lists(SERVER, ("DC01", 0x00, False)), _announces(PC, "WS01", XP)]
    summary = _analyze(tmp_path, [pkt.__class__(bytes(pkt)[:42] + bytes(pkt)[42 : 42 + cut]) for pkt in whole])
    assert summary.errors == []
