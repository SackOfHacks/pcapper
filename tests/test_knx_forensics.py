"""--knx: which group addresses of a building were written, which devices were
programmed or restarted, and whether the interface sent it to the bus."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, T0, asked, done, knx, knx_bus, knx_tunnel, save, told, udp

from pcapper import knx as module
from pcapper.knx import analyze_knx, parse_knx
from pcapper.ot_extra import BY_STEP
from pcapper.port_heuristics import detect_nonstandard_ports
from pcapper.reporting._ot import render_ot_extra_summary
from pcapper.rollup import merge_generic_rollup_summaries

PORT, EVERYBODY = 3671, "224.0.23.12"
READ, ANSWER, WRITE, MEMORY, DESCRIPTOR, RESTART, KEY = 0x000, 0x040, 0x080, 0x280, 0x300, 0x380, 0x3D3


def _ask(purpose: int, to: str, data: bytes = b"", number: int = 0, **how) -> list[tuple[str, bytes]]:
    """A telegram through the tunnel, and the interface's word that it is on the bus."""
    failed = how.pop("failed", False)
    return [("c", knx_tunnel(knx_bus(0x11, purpose, to, data, **how), number)), ("d", knx(0x0421, bytes((4, 1, number & 255, 0)))),
            ("d", knx_tunnel(knx_bus(0x2E, purpose, to, data, failed=failed, **how), number))]


def _read(folder, *said: tuple[str, bytes], name: str = "talk.pcap", **how):
    return analyze_knx(save(folder, udp(PORT, said, **how), name=name), show_status=False)


def test_a_light_switched_and_a_temperature_read(tmp_path) -> None:
    said = [("c", knx(0x0205, bytes(20))), ("d", knx(0x0206, b"\1\0" + bytes(12))), *_ask(WRITE, "1/2/3", small=1), *_ask(READ, "3/0/7", number=1),
            ("d", knx_tunnel(knx_bus(0x29, ANSWER, "3/0/7", b"\x0c\x1a", by="1.1.9"), 2))]
    analysis = _read(tmp_path, *said)
    assert done(analysis) == [("Values written", "1/2/3: 1", "accepted")] and told(analysis) == [("MEDIUM", "Values written over KNXnet/IP", CLIENT,
        DEVICE)]
    assert asked(analysis) == {"CONNECT_REQUEST": ("setup", 1, 0, 0), "GroupValueWrite": ("write", 1, 0, 0), "GroupValueRead": ("read", 1, 0, 0)}
    assert [(row.group, row.write_count, row.read_count, row.report_count, list(row.said)) for row in analysis.groups] == [("1/2/3", 1, 0, 0, ["1"]),
        ("3/0/7", 0, 1, 1, ["0c1a"])]
    assert "1/2/3" in render_ot_extra_summary(BY_STEP["knx"], analysis)


@pytest.mark.parametrize("purpose, to, action, detail, finding", [
    (MEMORY, "1.1.5", "Device programmed", "1.1.5: memory write", "Device programmed over KNXnet/IP"),
    (0x3D7, "1.1.5", "Device programmed", "1.1.5: property value write", "Device programmed over KNXnet/IP"),
    (0x0C0, "0/0/0", "Device programmed", "whichever is in programming mode: individual address write", "Device programmed over KNXnet/IP"),
    (RESTART, "1.1.5", "Device restarted", "1.1.5", "Device restarted over KNXnet/IP"), (KEY, "1.1.5", "Access key written", "1.1.5",
        "Device access key written over KNXnet/IP"),
])
def test_what_is_done_to_a_device(tmp_path, purpose, to, action, detail, finding) -> None:
    analysis = _read(tmp_path, *_ask(purpose, to, b"\1\2"))
    assert done(analysis) == [(action, detail, "accepted")] and told(analysis) == [("HIGH", finding, CLIENT, DEVICE)] and analysis.anomalies[0].attack


def test_what_does_not_reach_the_bus(tmp_path) -> None:
    analysis = _read(tmp_path, *_ask(WRITE, "1/2/3", small=1, failed=True), ("c", knx_tunnel(knx_bus(0x11, WRITE, "1/2/4", small=1), 9)),
                     ("d", knx(0x0421, b"\4\1\x09\x29")))
    assert done(analysis) == [("Values written", "1/2/3: 1, 1/2/4: 1", "2 refused (not sent to the bus, tunnelling layer not supported)")]
    full = _read(tmp_path, ("c", knx(0x0205, bytes(20))), ("d", knx(0x0206, b"\0\x24")), name="full.pcap")
    assert asked(full) == {"CONNECT_REQUEST": ("setup", 1, 1, 0)}


def test_the_interface_itself(tmp_path) -> None:
    write = b"\0\x0b\1\x35\x10\1"
    said = [("c", knx_tunnel(b"\xf6" + write + b"\1", service=0x0310)), ("d", knx_tunnel(b"\xf5" + write[:4] + b"\0\1\7", service=0x0310)),
            ("c", knx(0x0743, bytes(8)))]
    analysis = _read(tmp_path, *said)
    assert done(analysis) == [("Device programmed", "property 53 of object type 11: written", "refused (no such property)"),
                              ("Device restarted", "the interface itself", "sent (no answer asked for)")]


def test_routers_only_pass_on_what_is_on_the_bus(tmp_path) -> None:
    routed = [("c", knx(0x0530, knx_bus(0x29, WRITE, "1/2/3", small=n % 2, by="1.1.7"))) for n in range(9)]
    analysis = _read(tmp_path, *routed, device=EVERYBODY)
    assert not analysis.anomalies and not analysis.actions and analysis.groups[0].report_count == 9
    analysis = _read(tmp_path, *routed, ("c", knx(0x0530, knx_bus(0x29, RESTART, "1.1.5"))), device=EVERYBODY, name="restart.pcap")
    assert told(analysis) == [("HIGH", "Device restarted over KNXnet/IP", CLIENT, EVERYBODY)]


def test_scans_and_floods(tmp_path) -> None:
    scan = [part for n in range(1, 13) for part in _ask(DESCRIPTOR, f"1.1.{n}", number=n)] + [("d",
        knx_tunnel(knx_bus(0x29, 0x340, "1.1.250", b"\7\1", by="1.1.3"), 50))]
    analysis = _read(tmp_path, *scan)
    assert told(analysis) == [("MEDIUM", "KNX bus scanned", CLIENT, DEVICE)] and "12 devices called, 1 answered" in analysis.anomalies[0].description
    vain = _read(tmp_path, *[part for n in range(80) for part in _ask(READ, f"5/0/{n}", number=n)], name="vain.pcap")
    assert told(vain) == [("MEDIUM", "KNX group addresses tried in vain", CLIENT, DEVICE)]
    flood = _read(tmp_path, *[("c", knx_tunnel(knx_bus(0x11, WRITE, f"6/0/{n}", small=1), n)) for n in range(80)], every=0.01, name="flood.pcap")
    assert ("HIGH", "Many group addresses written over KNXnet/IP", CLIENT, DEVICE) in told(flood)


def test_who_an_interface_is(tmp_path) -> None:
    device = b"\x36\1\2\0\x11\x01\0\0" + bytes(range(6)) + bytes(10) + b"Line 1 router".ljust(30, b"\0")
    look = [("c", knx(0x0203, bytes(8))), ("d", knx(0x0204, device))]
    analysis = _read(tmp_path, *look)
    assert [item.detail for item in analysis.artifacts] == ["Line 1 router, 1.1.1, serial 000102030405"]
    assert told(analysis) == [("MEDIUM", "KNX devices identified", CLIENT, DEVICE)]
    assert not _read(tmp_path, *look, *_ask(READ, "1/1/1"), name="used.pcap").anomalies


def test_secured_damaged_and_foreign(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", knx(0x0950, bytes(30))), ("c", knx_tunnel(knx_bus(0x11, WRITE, "1/2/3", small=1)[:-1] + b"\x81\1")))
    assert analysis.errors == [f"1 frame between {CLIENT} and {DEVICE} not read: KNX IP Secure is encrypted."]
    assert ("LOW", "Malformed KNX telegrams", CLIENT, DEVICE) in told(analysis)
    assert parse_knx(b"\6\x10\4\x20\0\7") is None and parse_knx(b"\6\x11\4\x20\0\6") is None
    other = _read(tmp_path, ("c", b"something else"), ("d", b"another thing"), name="other.pcap")
    assert not other.protocol_packets and not other.anomalies


def test_another_port_and_many(tmp_path, monkeypatch) -> None:
    said = [part for n in range(4) for part in _ask(WRITE, f"1/2/{n}", number=n, small=1)]
    path = save(tmp_path, udp(20_100, said))
    assert [(found.step, found.port) for found in detect_nonstandard_ports(path)] == [("knx", 20_100)]
    first = _read(tmp_path, *said, name="first.pcap")
    merged = merge_generic_rollup_summaries([first, _read(tmp_path, *said, client=OTHER, at=T0 + 60, name="second.pcap")])
    assert [(row.group, row.write_count) for row in merged.groups] == [(f"1/2/{n}", 2) for n in range(4)]
    monkeypatch.setattr(module, "_MOST", 1)
    assert "PCAPPER_MAX_KNX_GROUPS" in _read(tmp_path, *said, name="many.pcap").errors[0]


def test_a_scan_that_opens_connections_too(tmp_path) -> None:
    """What it asks for tells: it goes through none of the connections that it opened."""
    look = [("c", knx(0x0203, bytes(8))), ("d", knx(0x0204, b"\x36\1\2\0\x11\x01\0\0" + bytes(16) + b"Router".ljust(30, b"\0")))]
    connect = [("c", knx(0x0205, bytes(20))), ("d", knx(0x0206, b"\1\0" + bytes(12))), ("c", knx(0x0209, b"\1\0" + bytes(8))), ("d", knx(0x020A, b"\1\0"))]
    analysis = _read(tmp_path, *look, *connect)
    assert told(analysis) == [("MEDIUM", "KNX devices identified", CLIENT, DEVICE)]
    assert "it used none of the connections that it opened" in analysis.anomalies[0].description


def test_an_interface_that_ends_the_connection_itself(tmp_path) -> None:
    said = [("c", knx(0x0205, bytes(20))), ("d", knx(0x0206, b"\1\0" + bytes(12))), *_ask(READ, "1/1/1"), ("d", knx(0x0209, b"\1\0" + bytes(8))),
            ("c", knx(0x020A, b"\1\0"))]
    analysis = _read(tmp_path, *said)
    assert dict(analysis.client_ips) == {CLIENT: len(said)} and dict(analysis.server_ips) == {DEVICE: len(said)}
    assert set(asked(analysis)) == {"CONNECT_REQUEST", "GroupValueRead"} and not analysis.anomalies


def test_an_interface_without_a_connection_for_anybody_else(tmp_path) -> None:
    refused = [("c", knx(0x0205, bytes(20))), ("d", knx(0x0206, b"\0\x24"))]
    analysis = _read(tmp_path, *refused * 100, every=0.01)
    assert told(analysis) == [("HIGH", "KNX interface flooded with connections", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0814"
    assert analysis.anomalies[0].description == "100 asked for in vain, 51 a second: it has none left for anybody else"
    assert not _read(tmp_path, *refused * 100, every=5.0, name="patient.pcap").anomalies


def test_a_device_searched_for_its_properties(tmp_path) -> None:
    def said(number: int, answer: bytes) -> list[tuple[str, bytes]]:
        place = bytes((0, 0, 1, number))
        return [("c", knx_tunnel(b"\xfc" + place + b"\x10\1", number, service=0x0310)), ("d", knx_tunnel(b"\xfb" + place + answer, number, service=0x0310))]

    searched = [part for number in range(100) for part in said(number, b"\0\0\7" if number % 10 else b"\x10\1\x2a")]
    analysis = _read(tmp_path, *searched)
    assert told(analysis) == [("MEDIUM", "KNX device searched for its properties", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0888"
    assert analysis.anomalies[0].description == "100 asked for, 90 refused: no such property"
    assert not _read(tmp_path, *[part for number in range(100) for part in said(number, b"\x10\1\x2a")], name="read.pcap").anomalies
