"""--baseline and --baseline-diff: what a baseline records, and the rules that
make a finding of a difference, each with what was before and what is now."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from ot_talk import ether, save
from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, IPv6, Raw

from pcapper.baseline import (
    BaselineSnapshot,
    baseline_file_name,
    build_baseline_from_parts,
    collect_capture_parts,
    compare_baseline,
    load_baseline,
    write_baseline,
)
from pcapper.baseline_profile import analyze_baseline_profile, interval_stats
from pcapper.reporting import render_baseline_delta, render_baseline_profile, set_verbose_output

T0 = 1_700_000_000.0
HMI, PLC, ROGUE = "10.0.0.10", "10.0.0.20", "10.0.0.99"
MACS = {HMI: "02:00:00:00:00:10", PLC: "02:00:00:00:00:20", ROGUE: "02:00:00:00:00:99"}


def _frame(src: str, dst: str, ts: float, layer: object, src_mac: str = "") -> object:
    router = "02:00:00:00:00:01"
    packet = Ether(src=src_mac or MACS.get(src, router), dst=MACS.get(dst, router)) / IP(src=src, dst=dst) / layer
    packet.time = ts
    return packet


class Net:
    """Traffic between hosts. Sequence numbers go on where they stopped: the
    analyzers put streams together and drop what comes twice."""

    def __init__(self) -> None:
        self.packets: list = []
        self.sent: dict[tuple, int] = {}

    def say(self, src: str, dst: str, sport: int, dport: int, data: bytes, ts: float, flags: str = "PA", src_mac: str = "") -> None:
        key = (src, dst, sport, dport)
        seq = self.sent.get(key, 1000)
        self.sent[key] = seq + len(data) + ("S" in flags)
        layer = TCP(sport=sport, dport=dport, flags=flags, seq=seq)
        self.packets.append(_frame(src, dst, ts, layer / Raw(data) if data else layer, src_mac))

    def modbus(self, client: str, server: str, ts: float, number: int, pdu: bytes, answer: bytes, port: int = 40_000, server_mac: str = "") -> None:
        for data, back in ((pdu, False), (answer, True)):
            frame = struct.pack(">HHHB", number & 0xFFFF, 0, len(data) + 1, 1) + data
            ends = (server, client, 502, port) if back else (client, server, port, 502)
            self.say(*ends, frame, ts + 0.005 * back, src_mac=server_mac if back else "")

    def polls(self, every: float, seconds: float, value: int = 0, start: float = 0.0, server_mac: str = "") -> "Net":
        for number in range(round(seconds / every)):
            self.modbus(HMI, PLC, T0 + start + number * every, number, struct.pack(">BHH", 3, 0, 10), struct.pack(">BBH", 3, 20, value) + bytes(18),
                        server_mac=server_mac)
        return self

    def write(self, client: str, ts: float, number: int, register: int = 1, value: int = 99) -> None:
        pdu = struct.pack(">BHH", 6, register, value)
        self.modbus(client, PLC, ts, number, pdu, pdu, port=41_000)


def _snap(folder: Path, name: str, *talks: list) -> BaselineSnapshot:
    path = save(folder, *talks, name=f"{name}.pcap")
    return build_baseline_from_parts("test", [collect_capture_parts(path)])


def _told(now: BaselineSnapshot, before: BaselineSnapshot, least: tuple = ("high", "warning", "low")) -> list[tuple]:
    return [(row["severity"], row["summary"], row.get("src", ""), row.get("dst", ""), row["now"], row["before"])
            for row in compare_baseline(now, before).detections if row["severity"] in least]


@pytest.fixture(scope="module")
def normal(tmp_path_factory: pytest.TempPathFactory) -> BaselineSnapshot:
    return _snap(tmp_path_factory.mktemp("normal"), "normal", Net().polls(1.0, 120).packets)


# --- what is recorded -------------------------------------------------------


def test_the_profile_of_a_conversation(tmp_path: Path) -> None:
    net = Net().polls(1.0, 60)
    for number in range(10):  # a write and its read-back are one poll
        net.say(HMI, PLC, 40_000, 502, b"", T0 + number, flags="A")
    profile = analyze_baseline_profile(save(tmp_path, net.packets), show_status=False)
    stats = profile.flows[(HMI, PLC, "TCP", 502)]
    median, jitter = interval_stats(stats.intervals)
    assert (stats.packets, stats.requests, stats.answers, stats.certain) == (130, 60, 60, True)
    assert median == pytest.approx(1.0, abs=1e-3) and jitter == pytest.approx(0.0, abs=1e-3)
    assert profile.ip_macs[(PLC, MACS[PLC])].frames == 60


def test_requests_in_a_burst_are_one_poll(tmp_path: Path) -> None:
    net = Net()
    for number in range(40):
        net.say(HMI, PLC, 40_000, 502, b"request", T0 + number // 2 * 2 + 0.001 * (number % 2))
    profile = analyze_baseline_profile(save(tmp_path, net.packets), show_status=False)
    assert interval_stats(profile.flows[(HMI, PLC, "TCP", 502)].intervals)[0] == pytest.approx(2.0, abs=1e-3)


def test_the_client_is_who_opened_the_connection(tmp_path: Path) -> None:
    net = Net()  # from a port that is EtherNet/IP's by chance
    for src, dst, sport, dport, data, flags in ((HMI, ROGUE, 44818, 9443, b"", "S"), (ROGUE, HMI, 9443, 44818, b"", "SA"),
                                                (HMI, ROGUE, 44818, 9443, b"x", "PA"), (ROGUE, HMI, 9443, 44818, b"y", "PA")):
        net.say(src, dst, sport, dport, data, T0, flags)
    snapshot = _snap(tmp_path, "chance", net.packets)
    assert [(flow["client"], flow["server"], flow["port"], flow["category"]) for flow in snapshot.flows] == [(HMI, ROGUE, 9443, "IT")]


def test_a_baseline_survives_its_file(normal: BaselineSnapshot, tmp_path: Path) -> None:
    write_baseline(normal, tmp_path / "x.baseline.json")
    assert load_baseline(tmp_path / "x.baseline.json").to_dict() == json.loads(json.dumps(normal.to_dict()))
    assert normal.values[0] == {"protocol": "Modbus", "device": PLC, "place": "unit 1 holding register 0", "min": 0, "max": 0, "samples": 120,
                                "min_first_seen": T0 + 0.005,
                                "max_first_seen": T0 + 0.005}
    assert [(row["src"], row["dst"], row["command"], row["write"], row["count"])
            for row in normal.pair_commands] == [(HMI, PLC, "Read Holding Registers", False, 120)]
    text = render_baseline_profile(normal, saved_to="here")
    assert "recorded: 2 hosts, 1 OT conversation, 10 process values" in text and "written to here" in text and f"{HMI} -> {PLC}" in text


@pytest.mark.parametrize(("content", "why"), [
    ("", "is empty or can't be read"), ("{", "is not valid JSON"), ('{"summaries": {}}', "is no baseline: write one with --baseline"),
    ('{"schema_version": 9, "hosts": [], "pcapper_version": "9.0"}',
     "can't be used as a baseline: it was written by pcapper 9.0, which is newer than this one"),
    ('{"schema_version": 3, "hosts": [], "pcapper_version": "3.8", "flows": [1]}', "flows is not a list of objects"),
])
def test_a_file_that_is_no_baseline_is_refused(tmp_path: Path, content: str, why: str) -> None:
    (tmp_path / "x.json").write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=why):
        load_baseline(tmp_path / "x.json")


@pytest.mark.parametrize(("names", "expected"), [
    (["site.pcap"], "site.baseline.json"),
    (["a/site.pcapng"], "site.baseline.json"),
    (["cap.pcap.gz"], "cap.baseline.json"),
    (["Industroyer2-StationAddress1.pcap", "Industroyer2-StationAddress3.pcap"], "Industroyer2-StationAddress.baseline.json"),
    (["capture-1.pcap", "capture-12.pcap"], "capture.baseline.json"),
    (["alpha.pcap", "beta.pcap"], "merged-2-captures.baseline.json"),
])
def test_the_name_of_the_file(names: list[str], expected: str) -> None:
    assert baseline_file_name([Path(name) for name in names]) == expected


def test_several_captures_make_one_baseline(tmp_path: Path) -> None:
    paths = [save(tmp_path, Net().polls(1.0, 60, start=start).packets, name=f"{start}.pcap") for start in (0, 9_000)]
    snapshot = build_baseline_from_parts("test", [collect_capture_parts(path) for path in paths])
    (flow,) = snapshot.flows
    assert (flow["packets"], flow["interval_samples"], round(snapshot.seconds)) == (240, 118, 118)  # the hours between them are no interval
    assert snapshot.pair_commands[0]["count"] == 120 and snapshot.values[0]["samples"] == 120


# --- what is different ------------------------------------------------------


def test_the_same_again_is_no_finding(normal: BaselineSnapshot, tmp_path: Path) -> None:
    again = _snap(tmp_path, "again", Net().polls(1.0, 60, start=86_400).packets)
    assert _told(again, normal, ("high", "warning", "low", "info")) == []
    assert "as in the baseline" in render_baseline_delta(compare_baseline(again, normal))


def test_a_stranger_writes(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net().polls(1.0, 120)
    for number in range(3):
        net.write(ROGUE, T0 + 30 + number, 9_000 + number)
    now = _snap(tmp_path, "writes", net.packets)
    assert _told(now, normal) == [
        ("high", "First command to a device", ROGUE, PLC, "Modbus: Write Single Register ×3", f"{ROGUE} wasn't there, nobody did"),
        ("warning", "Constant value changed", "", PLC, "Modbus: unit 1 holding register 1 stands at 0 to 99", "always 0"),
    ]
    delta = compare_baseline(now, normal)
    assert delta.detections[0]["attack"] == "T1692.001" and delta.detections[0]["ts"] == pytest.approx(T0 + 30)
    text = render_baseline_delta(delta)
    assert f"2 findings · look at {ROGUE} first" in text and "before: 10.0.0.99 wasn't there, nobody did" in text
    assert f"--hostdetails -ip {ROGUE}" in text and "--modbus" in text


def test_who_never_wrote_and_where(tmp_path: Path) -> None:
    def net(*registers: int, more: int = 0) -> list:
        one = Net().polls(1.0, 60)
        for number, register in enumerate(registers * (more + 1)):
            one.write(HMI, T0 + 10 + number, 9_000 + number, register)
        return one.packets

    reads, writes, elsewhere, often = _snap(tmp_path, "r", net()), _snap(tmp_path, "w", net(1, 1, 1, 1, 1, 1)), _snap(tmp_path, "e",
        net(1, 1, 7)), _snap(tmp_path, "o", net(1, 1, 1, 1, 1, 1, more=5))
    assert ("warning", "First command to a device", HMI, PLC, "Modbus: Write Single Register ×6", "it only read") in _told(writes, reads)
    assert ("warning", "New points written", HMI, PLC, "Modbus: unit 1 holding register 7",
            "1 other point (unit 1 holding register 1)") in _told(elsewhere, writes)
    assert ("warning", "Device commanded more often") in {row[:2] for row in _told(often, writes)}
    assert _told(writes, writes) == []


def test_a_stranger_reads_and_one_that_nobody_answers(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net().polls(1.0, 60)
    net.modbus(ROGUE, PLC, T0 + 5, 7, struct.pack(">BHH", 3, 0, 1), b"\x03\x02\0\0", port=41_000)
    (row,) = _told(_snap(tmp_path, "reads", net.packets), normal)
    assert row == ("high", "New client of an OT device", ROGUE, PLC, "Modbus on 502/tcp, 2 packets", f"{ROGUE} wasn't there")
    net = Net().polls(1.0, 60)
    net.say(ROGUE, PLC, 41_000, 502, b"", T0 + 5, "S")
    assert _told(_snap(tmp_path, "tries", net.packets), normal)[0][:2] == ("warning", "New client of an OT device, no answer")
    net.say(PLC, ROGUE, 502, 41_000, b"", T0 + 6, "RA")
    assert _told(_snap(tmp_path, "refused", net.packets), normal)[0][:2] == ("warning", "New client of an OT device, refused")


def test_remote_access_and_the_internet(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net().polls(1.0, 60)
    for client, server, port in ((ROGUE, PLC, 22), (HMI, PLC, 445), (PLC, "93.184.216.34", 443), ("93.184.216.34", PLC, 80)):
        net.say(client, server, 50_000, port, b"", T0 + 1, "S")
        net.say(server, client, port, 50_000, b"", T0 + 1, "SA")
        net.say(client, server, 50_000, port, b"hello", T0 + 2)
    told = {(row[0], row[1], row[2], row[3]): row[4:] for row in _told(_snap(tmp_path, "access", net.packets), normal)}
    assert ("high", "Remote access to an OT host", ROGUE, PLC) in told
    assert ("warning", "Remote access to an OT host", HMI, PLC) in told  # Windows hosts that know each other
    assert ("warning", "OT host in touch with the internet", PLC, "93.184.216.34") in told
    assert ("high", "OT host reached from the internet", "93.184.216.34", PLC) in told


@pytest.mark.parametrize("many", [False, True])
def test_a_flood_from_one_sender_or_many(normal: BaselineSnapshot, tmp_path: Path, many: bool) -> None:
    net = Net().polls(1.0, 60)
    for number in range(3_000):
        src = f"10.{number // 250 + 1}.{number % 250 + 1}.7" if many else ROGUE
        net.packets.append(_frame(src, PLC, T0 + 20 + number * 0.004, TCP(sport=1024 + number, dport=502, flags="S", seq=number), MACS[ROGUE]))
    told = _told(_snap(tmp_path, f"flood{many}", net.packets), normal)
    assert told[0][:4] == ("high", "Flood of packets to an OT device", "" if many else ROGUE, PLC)
    assert ("from 3,000 addresses, 3,000 packets" if many else "3,000 packets") in told[0][4] and told[0][5] == "121 packets a minute from all others"
    assert not [row for row in told if row[1].startswith("New host")]  # the forged ones are told


def test_how_often_a_device_is_asked(normal: BaselineSnapshot, tmp_path: Path) -> None:
    faster = _told(_snap(tmp_path, "faster", Net().polls(0.4, 60).packets), normal)
    assert faster == [("warning", "Device polled faster", HMI, PLC, "Modbus on 502/tcp: every 400 ms", "every 1.0 s")]
    assert [row[:2] for row in _told(_snap(tmp_path, "slower", Net().polls(2.0, 60).packets), normal)] == [("warning", "Device polled slower")]
    much = _told(_snap(tmp_path, "much", Net().polls(0.05, 60).packets), normal)
    assert [(row[1], row[4], row[5]) for row in much] == [("Far more OT traffic", "Modbus on 502/tcp: 2,402 packets a minute", "121")]


def test_a_short_capture_says_nothing_about_rates(normal: BaselineSnapshot, tmp_path: Path) -> None:
    delta = compare_baseline(_snap(tmp_path, "short", Net().polls(0.05, 12).packets), normal)
    assert [row["summary"] for row in delta.detections] == ["Device polled faster"]  # ten intervals are enough for that
    assert any("compared from 30 s on" in note for note in delta.notes)


def test_a_device_that_nobody_asks_any_more(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net()
    net.say(ROGUE, HMI, 50_000, 8080, b"x", T0)
    net.say(ROGUE, HMI, 50_000, 8080, b"x", T0 + 60)
    assert ("warning", "OT conversation missing", HMI, PLC, "none",
            "Modbus on 502/tcp, 240 packets, every 1.0 s") in _told(_snap(tmp_path, "gone", net.packets), normal)
    net.packets = net.packets[:1]
    assert not [row for row in _told(_snap(tmp_path, "brief", net.packets), normal) if row[1] == "OT conversation missing"]  # too short to tell


def test_whose_mac_address_it_is(normal: BaselineSnapshot, tmp_path: Path) -> None:
    replaced = _told(_snap(tmp_path, "replaced", Net().polls(1.0, 60, server_mac="02:00:00:00:00:21").packets), normal)
    assert replaced == [("warning", "Address with another MAC address", "", PLC, "sent from 02:00:00:00:00:21", f"from {MACS[PLC]}")]
    net = Net().polls(1.0, 60)
    for sender, address in ((ROGUE, ROGUE), (ROGUE, PLC), (ROGUE, PLC)):
        packet = Ether(src=MACS[sender], dst=MACS[HMI]) / ARP(op=2, hwsrc=MACS[sender], psrc=address, hwdst=MACS[HMI], pdst=HMI)
        packet.time = T0 + 20
        net.packets.append(packet)
    told = compare_baseline(_snap(tmp_path, "poisoned", net.packets), normal).detections
    assert (told[0]["severity"], told[0]["summary"], told[0]["src"], told[0]["dst"],
            told[0]["attack"]) == ("high", "Address taken over by another host", ROGUE, PLC, "T0830")
    assert told[0]["now"] == f"also sent from {MACS[ROGUE]}" and told[0]["before"] == f"from {MACS[PLC]}"


def test_values_that_were_tampered_with(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net().polls(1.0, 30).polls(1.0, 30, value=95, start=30)
    (row,) = compare_baseline(_snap(tmp_path, "tampered", net.packets), normal).detections
    assert (row["severity"], row["summary"], row["now"], row["before"]) == ("warning", "Constant value changed",
                                                                            "Modbus: unit 1 holding register 0 stands at 0 to 95", "always 0")
    assert row["ts"] == pytest.approx(T0 + 30.005)


def test_layer_2_streams(tmp_path: Path) -> None:
    before = _snap(tmp_path, "l2", ether(0x88B8, [("*", b"goose")] * 40))
    now = _snap(tmp_path, "l2n", ether(0x88B8, [("*", b"goose")] * 40), ether(0x88B8, [("*", b"goose")] * 5, client="02:00:00:00:00:55"))
    (row,) = _told(now, before)
    assert row[:3] == ("high", "New sender of layer-2 OT frames", "02:00:00:00:00:55") and row[4:] == ("IEC 61850 GOOSE, 5 frames",
        "it wasn't there, 1 other sent IEC 61850 GOOSE")
    empty = _snap(tmp_path, "l2e", ether(0x88CC, [("*", b"lldp")] * 60))
    assert ("warning", "Layer-2 OT stream missing") in {found[:2] for found in _told(empty, before)}


def test_new_hosts_talks_and_services_of_an_ordinary_network(tmp_path: Path) -> None:
    def talk(net: Net, client: str, server: str, port: int, banner: bytes = b"HTTP/1.1 200 OK\r\nServer: made-up/1\r\n\r\n") -> None:
        net.say(client, server, 50_000 + port % 97, port, b"", T0, "S")
        net.say(server, client, port, 50_000 + port % 97, b"", T0, "SA")
        net.say(client, server, 50_000 + port % 97, port, b"GET / HTTP/1.1\r\n\r\n", T0 + 1)
        net.say(server, client, port, 50_000 + port % 97, banner, T0 + 40)

    old, new = Net(), Net()
    talk(old, HMI, PLC, 80)
    newer = b"HTTP/1.1 200 OK\r\nServer: made-up/2\r\n\r\n"
    talk(new, HMI, PLC, 80, newer)
    talk(new, HMI, PLC, 8080)
    talk(new, ROGUE, PLC, 80, newer)
    told = _told(_snap(tmp_path, "n", new.packets), _snap(tmp_path, "o", old.packets))
    assert ("low", "Service with other software", "", PLC, "HTTP on 80/tcp (made-up/2)", "HTTP on 80/tcp (made-up/1)") in told
    assert ("low", "New host", ROGUE, "", f"{MACS[ROGUE]}, talks with {PLC}", "it wasn't there") in told
    assert ("low", "New service", "", PLC, f"HTTP on 8080/tcp (made-up/1), used by {HMI}", "HTTP on 80/tcp (made-up/1)") in told
    assert len(told) == 3  # that HMI talks with the new service is told there


def test_many_of_a_kind_are_one_finding(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net().polls(1.0, 60)
    for number in range(1, 60):
        net.packets.append(_frame(HMI, f"10.0.1.{number}", T0 + number / 10, ICMP(type=8) / Raw(b"ping")))
        net.say(HMI, ROGUE, 50_000 + number, 9_000 + number, b"", T0 + 10 + number / 10, "S")
    told = _told(_snap(tmp_path, "scan", net.packets), normal)
    assert ("low", "New conversation of an OT host, no answer", HMI, "", "ICMP with 59 hosts, 59 packets", "they had no such conversation") in told
    ports = [row for row in told if row[3] == ROGUE]
    assert len(ports) == 1 and "59 ports, such as" in ports[0][4]


def test_what_goes_to_all_is_no_difference(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net().polls(1.0, 60)
    for number in range(3):
        for layer in (IP(src=HMI, dst="239.255.255.250") / UDP(sport=50_000, dport=1900),
                      IPv6(src="fe80::77", dst="ff02::1:3") / UDP(sport=5355, dport=5355)):
            packet = Ether(src=MACS[HMI], dst="01:00:5e:7f:ff:fa") / layer / Raw(b"M-SEARCH")
            packet.time = T0 + number
            net.packets.append(packet)
    assert _told(_snap(tmp_path, "chatter", net.packets), normal, ("high", "warning", "low", "info")) == []


def test_systems_of_one_kin_are_the_same() -> None:
    def snap(system: str) -> BaselineSnapshot:
        return BaselineSnapshot("t", "t", [], hosts=[{"ip": "10.0.0.1", "os": system}])

    for one, other in (("Windows", "Unknown"), ("Windows", "Windows 10 or newer"), ("Windows 10 or 11", "Windows 10 or newer"),
                       ("macOS", "Apple device"), ("Android", "Linux/Unix")):
        assert compare_baseline(snap(one), snap(other)).detections == [], (one, other)
    (row,) = compare_baseline(snap("Windows 10 or 11"), snap("Linux/Unix")).detections
    assert (row["severity"], row["summary"], row["now"], row["before"]) == ("low", "Host with another system", "Windows 10 or 11", "Linux/Unix")


# --- baselines of earlier versions ------------------------------------------


def _as_written_by_370(snapshot: BaselineSnapshot) -> dict:
    data = json.loads(json.dumps(snapshot.to_dict()))
    data.update(schema_version=2, pcapper_version="3.7.0", ot_commands={"Modbus:Write Single Register": 6}, registers=[
        {"protocol": "Modbus", "server": row["device"], "unit": 1, "type": "holding_register", "address": int(row["place"].split()[-1]),
         "min": row["min"], "max": row["max"],
         "samples": row["samples"], "min_first_seen": None, "max_first_seen": None} for row in data.pop("values")])
    for flow in data["flows"]:
        for name in ("answered", "refused", "certain", "client_port"):
            flow.pop(name, None)
    for row in data["pair_commands"]:
        row.pop("kind"), row.pop("refused")
    for host in data["hosts"]:
        host["os"], host["open_ports"] = "OT/ICS Device (Embedded/Appliance)", []
    return data


def test_a_baseline_of_version_370_is_still_read(normal: BaselineSnapshot, tmp_path: Path) -> None:
    path = tmp_path / "old.baseline.json"
    old = _as_written_by_370(normal)
    old["pair_commands"].append({"protocol": "S7", "src": HMI, "dst": PLC, "command": "What it was called then", "write": True, "count": 4})
    path.write_text(json.dumps(old), encoding="utf-8")
    before = load_baseline(path)
    delta = compare_baseline(normal, before)
    assert delta.detections == [] and "Write the baseline anew" in delta.notes[0]
    net = Net().polls(1.0, 60, value=95)
    net.write(HMI, T0 + 10, 9_000)
    told = _told(_snap(tmp_path, "now", net.packets), before)
    assert ("warning", "First command to a device", HMI, PLC, "Modbus: Write Single Register",
            "it only read") in told  # its names for Modbus writes are today's
    assert "Constant value changed" in {row[1] for row in told}


def test_a_baseline_of_the_first_kind_holds_hosts_and_services_only(normal: BaselineSnapshot, tmp_path: Path) -> None:
    old = {name: value for name, value in normal.to_dict().items() if name in ("created_at", "sources", "hosts", "services")}
    path = tmp_path / "older.json"
    path.write_text(json.dumps({**old, "pcapper_version": "2.9", "ot_commands": {}}), encoding="utf-8")
    delta = compare_baseline(normal, load_baseline(path))
    assert delta.detections == []
    assert delta.notes == ["The baseline of pcapper 2.9 holds hosts and services only. Write it anew with --baseline to compare the rest."]


# --- on the command line ----------------------------------------------------


def _cli(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ, NO_COLOR="1", PYTHONPATH=str(Path(__file__).parents[1]))  # this checkout, not what is installed
    return subprocess.run([sys.executable, "-m", "pcapper", *args], cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=300)


def test_baseline_then_diff_on_the_command_line(tmp_path: Path) -> None:
    save(tmp_path, Net().polls(1.0, 60).packets, name="normal.pcap")
    net = Net().polls(1.0, 60)
    net.write(ROGUE, T0 + 30, 9_000)
    save(tmp_path, net.packets, name="attack.pcap")
    run = _cli("normal.pcap", "--baseline", cwd=tmp_path)
    assert run.returncode == 0, run.stderr
    assert (tmp_path / "normal.baseline.json").exists() and "BASELINE · normal.pcap" in run.stdout and "Top Protocols" not in run.stdout
    diff = _cli("attack.pcap", "--baseline-diff", "normal.baseline.json", "--json", "out.json", "--csv", "out.csv", cwd=tmp_path)
    assert diff.returncode == 0, diff.stderr
    assert "BASELINE DIFF · attack.pcap" in diff.stdout and "First command to a device" in diff.stdout
    exported = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["summaries"]["baseline_diff"]
    assert exported["detections"][0]["before"] == f"{ROGUE} wasn't there, nobody did"
    assert "First command to a device" in (tmp_path / "out.csv").read_text(encoding="utf-8")
    assert "First command to a device" in _cli("attack.pcap", "--baseline-diff", "normal.pcap", cwd=tmp_path).stdout  # a capture serves as well
    wrong = _cli("attack.pcap", "--baseline-diff", "out.json", cwd=tmp_path)
    assert "is no baseline: write one with --baseline" in wrong.stderr


# --- shared parts it rests on -----------------------------------------------


def test_positional_and_keyword_calls_share_one_memo_entry(tmp_path: Path) -> None:
    """The same call, spelled in two ways: one computation, not two."""
    from pcapper.hostname import analyze_hostname

    path = save(tmp_path, Net().polls(1.0, 5).packets)
    first = analyze_hostname(path, None, show_status=False)
    assert analyze_hostname(path, target_ip=None, show_status=False, search_query=None) is first


def test_os_fingerprints_from_disk_match_dissected_packets() -> None:
    """The fingerprint pass skips non-SYN records from their bytes; the
    result must equal the same pass over scapy packets."""
    from pcapper.hosts import _collect_os_fingerprints
    from pcapper.pcap_cache import load_packets

    path = Path(__file__).parent / "data" / "mixed.pcap"
    disk = _collect_os_fingerprints(path, False)
    packets, meta = load_packets(path, show_status=False)
    dissected = _collect_os_fingerprints(path, False, packets=packets, meta=meta)
    assert disk[0] and ({k: dict(v) for k, v in disk[0].items()}, dict(disk[1])) == ({k: dict(v) for k, v in dissected[0].items()},
                                                                                     dict(dissected[1]))


def test_every_finding_of_a_group_can_be_read(normal: BaselineSnapshot, tmp_path: Path) -> None:
    net = Net().polls(1.0, 60)
    for number, port in enumerate((22, 23, 3389)):
        net.say(ROGUE, PLC, 50_000 + number, port, b"", T0 + number, "S")
        net.say(PLC, ROGUE, port, 50_000 + number, b"", T0 + number, "SA")
    delta = compare_baseline(_snap(tmp_path, "three", net.packets), normal)
    text = render_baseline_delta(delta)
    assert "×3" in text and all(name in text for name in ("One by one", "SSH on 22/tcp", "Telnet on 23/tcp", "RDP on 3389/tcp"))
    set_verbose_output(True)
    assert "One by one" not in render_baseline_delta(delta)
