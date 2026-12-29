"""Niagara Fox: messages of any length, who asks which station, what a station
says about itself, and what was changed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ot_talk import CLIENT, DEVICE, OTHER, asked, done, fox, fox_hello, save, tcp, told
from pcapper.hostname import analyze_hostname
from pcapper.niagara import _CANNED, Field, _Stream, analyze_niagara, hello_host, read, walk
from pcapper.port_heuristics import auto_decode, clear_detections
from pcapper.port_overrides import clear
from pcapper.reporting import render_niagara_summary
from pcapper.reporting._common import set_verbose_output
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.threats import analyze_threats

PORT = 1911


def sized(key: str, content: bytes, kind: str = "o:bog ") -> bytes:
    """A field that says how long it is: an object, or (kind "b:") plain bytes."""
    return f"{key}={kind}{len(content)}[".encode() + content + b"]"


WORKBENCH = ("hostName=s:eng-07", f"hostAddress=s:{CLIENT}", "app.name=s:Workbench", "app.version=s:4.10.1", "os.name=s:Windows 10",
             "os.version=s:10.0", "vmUuid=s:11111111-2222-3333-4444-555555555555", "brandId=s:vykon")
STATION = ("hostName=s:192.168.7.7", "hostAddress=s:192.168.7.7", "app.name=s:Station", "app.version=s:4.8.0", "os.name=s:QNX",
           "os.version=s:6.5.0", "station.name=s:NorthWing", "hostId=s:Qnx-TITAN-1234-5678-9ABC", "brandId=s:vykon",
           'sysInfo=o:bog 61[<bog version="1.0">\n<p m="b=baja" t="b:Facets" v=""/>\n</bog>\n]')
CHALLENGE = ("d", fox("fox challenge", "method=s:digest-md5", sized("nonce", b"\x00\n};;\n}\n\x05", "b:"), kind="a"))
LOGON = ("c", fox("fox logon", "username=s:operator", "response=s:0123456789abcdef", kind="a", number=2))
OPENED = [fox_hello(*WORKBENCH), fox_hello(*STATION, station=True), CHALLENGE, LOGON]


def session(tmp_path: Path, *said: tuple[str, bytes], port: int = PORT, name: str = "talk.pcap", **who: Any) -> Any:
    return analyze_niagara(save(tmp_path, tcp(port, [*OPENED, *said], **who), name=name), show_status=False)


def details(analysis: Any) -> dict[str, str]:
    return {row.title: row.description for row in analysis.anomalies}


# ---- the messages ----

EVERY = fox("station set", "path=s:station:|slot:/Drivers/AHU 1", "on=z:t", "count=i:-7", "value=f:72.5", "timeout=t:3e8", f"at=t:{1_600_000_000_400:x}",
            sized("raw", b"ab\n};;\n}\n=]\x00", "b:"), sized("units", b'<p t="b:Unit" v="C"/>\n'), "facets=m:{", "min=f:1.5", "deep=m:{", "x=s:", "}", "}",
            "last=s:end=of [it]", number=17, reply=3)


def test_a_message_is_read_with_every_kind_of_value() -> None:
    message = read(EVERY)
    assert message is not None
    assert (message.kind, message.number, message.reply, message.name) == ("s", 17, 3, "station set")
    assert [(field.key, field.text) for field in message.fields] == [
        ("path", "station:|slot:/Drivers/AHU 1"), ("on", "true"), ("count", "-7"), ("value", "72.5"), ("timeout", "1.0 s"),
        ("at", "2020-09-13T12:26:40.400000Z"), ("raw", "12 bytes"), ("units", "C"), ("facets.min", "1.5"), ("facets.deep.x", ""),
        ("last", "end=of [it]")]


def test_the_end_of_a_message_is_found_wherever_it_was_cut() -> None:
    assert walk(EVERY + b"fox a")[1] == len(EVERY)
    for size in range(1, len(EVERY)):
        at, known = walk(EVERY[:size])
        assert known is None, (size, EVERY[:size][-20:])
        assert walk(EVERY, at)[1] == len(EVERY), size  # going on from what was known
        assert walk(bytearray(EVERY[:size])) == (at, known)


@pytest.mark.parametrize("raw", [
    b"GET / HTTP/1.1\r\n", b"fox x\n", b"fox a 1 -1 fox hello\nno brace", b"fox a 1 -1 fox\n{\n};;\n", b"foxtrot", b"\x16\x03\x01\x02\x00\x01",
    b"fox s 1 -1 a b\n{\nno field\n", b"fox s 1 -1 a b\n{\nk=b:x\n", b"fox s 1 -1 a b\n{\nk=b:2[abc]\n", b"fox s 1 -1 a b\n{\nk=m:[\n",
    b"fox s 1 -1 a b\n{\n}x", b"fox s 1 -1 a b\n{\nk=b:999999999[", b"fox s 1 -1 a b\n{\nk=s:" + b"x" * 70_000,
    b"fox s 1 -1 " + b"x" * 500])
def test_what_is_no_message(raw: bytes) -> None:
    assert walk(raw)[1] == 0


def test_a_stream_is_cut_into_messages_whatever_the_segments() -> None:
    messages = [EVERY, fox("fox hello", kind="a"), EVERY]
    whole = b"".join(messages)
    for step in (1, 7, 100, len(whole)):
        stream = _Stream()
        found = [piece for at in range(0, len(whole), step) for piece in stream.take(whole[at:at + step], (at, None))]
        assert [piece.data for piece in found] == messages
        assert found[2].origin[0] <= len(messages[0] + messages[1]) < found[2].origin[0] + step
    stream = _Stream()
    stream.take(EVERY[:100], (1, None))
    stream.skip(50, (2, None))  # bytes that the capture lacks
    assert stream.take(EVERY[150:] + EVERY, (3, None)) == []
    assert [piece.data for piece in stream.take(EVERY[:300], (4, None)) + stream.take(EVERY[300:], (5, None))] == [EVERY]


def test_a_long_message_in_many_segments_takes_no_time_to_speak_of() -> None:
    raw = fox("history get", *(f"row{number}=s:value {number}" for number in range(60_000)))
    stream = _Stream()
    found = [piece for at in range(0, len(raw), 1_460) for piece in stream.take(raw[at:at + 1_460], (at, None))]
    assert [len(piece.data) for piece in found] == [len(raw)]


def test_values_as_a_report_shows_them() -> None:
    assert Field("a", "t", b"5265c00").text == "24h"
    assert Field("a", "o", b"<bog/>").text == "6 bytes"
    assert Field("a", "o", b'<p v="on"/><p v="auto"/>').text == "on auto"
    assert Field("a", "z", b"f").text == "false"
    assert Field("a", "t", b"none").text == "none"


# ---- the session ----


def test_a_session_names_both_ends_and_the_logon(tmp_path: Path) -> None:
    analysis = session(tmp_path, ("c", fox("station sub", "ord=s:h:1a2b", number=3)), ("d", fox("station sub", kind="r", number=5, reply=3)))
    assert told(analysis) == [("LOW", "Niagara Fox session without encryption", CLIENT, DEVICE)]
    seen = {(row.kind, row.src): row.detail for row in analysis.artifacts}
    assert seen["device", DEVICE] == (
        'Niagara Station 4.8.0, station "NorthWing", QNX 6.5.0, brand vykon, host ID Qnx-TITAN-1234-5678-9ABC, own address 192.168.7.7, '
        "logon by digest-md5")
    assert seen["device", CLIENT] == 'Niagara Workbench 4.10.1, Windows 10 10.0 on "eng-07", brand vykon'
    assert seen["logon", CLIENT] == 'user "operator"'
    assert asked(analysis) == {"Hello": ("setup", 1, 0, 0), "Logon": ("setup", 1, 0, 0), "station sub": ("read", 1, 0, 0)}
    assert analysis.commands == {"Hello": 1, "Hello (answer)": 1, "Challenge": 1, "Logon": 1, "station sub": 1, "station sub (answer)": 1}
    assert not analysis.errors


@pytest.mark.parametrize("fields, tool", [
    (("hostName=s:xpvm-0omdc01xmy", "app.name=s:Workbench", "app.version=s:3.7.44", f"vmUuid=s:{_CANNED}"),
     "asked who it is and nothing else, with the hello of the scan scripts fox-info (Redpoint) and zgrab2"),
    ((), "asked who it is and nothing else, with a hello without a name, as Nmap's fox-info sends it"),
    (WORKBENCH, "asked who it is and nothing else")])
def test_a_client_that_only_asks_who_the_stations_are(tmp_path: Path, fields: tuple[str, ...], tool: str) -> None:
    path = save(tmp_path, tcp(PORT, [fox_hello(*fields), fox_hello(*STATION, station=True), CHALLENGE]))
    analysis = analyze_niagara(path, show_status=False)
    assert told(analysis) == [("MEDIUM", "Niagara stations identified", CLIENT, DEVICE)]
    assert details(analysis)["Niagara stations identified"] == tool
    named = {row.hostname: row.mapped_ip for row in analyze_hostname(path, "", show_status=False).findings}
    assert named == ({"eng-07": CLIENT} if fields is WORKBENCH else {})  # nobody is called what a script says


def test_a_hello_that_the_station_refuses(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(PORT, [fox_hello(*WORKBENCH), fox_hello("fatal=s:unsupported version", station=True)]))
    analysis = analyze_niagara(path, show_status=False)
    assert asked(analysis) == {"Hello": ("setup", 1, 1, 0)}
    assert dict(analysis.operations[0].refusals) == {"unsupported version": 1}


def test_a_name_in_a_hello_that_is_none() -> None:
    assert hello_host(fox_hello("hostName=s:10.1.1.1")[1]) == ""
    assert hello_host(fox_hello("hostName=s:ahu-07")[1]) == "ahu-07"
    assert hello_host(fox("station hello", "hostName=s:ahu-07")) == ""
    assert hello_host(b"fox a 1 -1 fox hello") == ""


# ---- what is done to a station ----

SETPOINT = "ord=s:station:|slot:/Drivers/AHU1/setpoint"


@pytest.mark.parametrize("command, fields, finding, change", [
    ("station set", (SETPOINT, "value=f:72.5"), ("MEDIUM", "Values written over Niagara Fox"),
     ("Values written", "station:|slot:/Drivers/AHU1/setpoint: 72.5", "accepted")),
    ("station invoke", (SETPOINT, "action=s:override", sized("arg", b'<p t="b:Double" v="9.5"/>')), ("MEDIUM", "Actions invoked over Niagara Fox"),
     ("Action invoked", "station:|slot:/Drivers/AHU1/setpoint: override 9.5", "accepted")),
    ("station delete", (SETPOINT,), ("HIGH", "Objects deleted over Niagara Fox"), ("Object deleted", "station:|slot:/Drivers/AHU1/setpoint", "accepted")),
    ("station remove", (SETPOINT,), ("HIGH", "Objects deleted over Niagara Fox"), ("Object deleted", "station:|slot:/Drivers/AHU1/setpoint", "accepted")),
    ("station add", ("parent=s:h:12", "name=s:Pump"), ("MEDIUM", "Objects created over Niagara Fox"), ("Object created", "h:12: Pump", "accepted")),
    ("crypto keystore.setCertificate", ("alias=s:web",), ("MEDIUM", "Values written over Niagara Fox"),
     ("Values written", "crypto keystore.setCertificate: web", "accepted"))])
def test_what_a_command_changes(tmp_path: Path, command: str, fields: tuple[str, ...], finding: Any, change: Any) -> None:
    analysis = session(tmp_path, ("c", fox(command, *fields, number=9)), ("d", fox(command, kind="r", number=4, reply=9)))
    assert told(analysis)[0] == (*finding, CLIENT, DEVICE)
    assert done(analysis) == [change]


def test_reads_change_nothing_and_what_is_not_known_says_so(tmp_path: Path) -> None:
    commands = ("station load", "station sub", "station unsubscribe", "history query", "crypto keystore.getCertificates", "alarm list", "station sync")
    said = []
    for number, command in enumerate(commands, 10):
        said += [("c", fox(command, SETPOINT, number=number)), ("d", fox(command, kind="r", number=number, reply=number))]
    analysis = session(tmp_path, *said)
    assert told(analysis) == [("LOW", "Niagara Fox session without encryption", CLIENT, DEVICE)]
    assert done(analysis) == []
    kinds = {name: row[0] for name, row in asked(analysis).items()}
    assert [kinds[command] for command in commands] == ["other", "read", "read", "read", "read", "read", "other"]


def test_a_refused_change_and_one_without_an_answer(tmp_path: Path) -> None:
    analysis = session(tmp_path, ("c", fox("station delete", SETPOINT, number=9)), ("d", fox("station delete", "msg=s:Missing permission", kind="e", reply=9)))
    assert told(analysis)[0] == ("MEDIUM", "Objects deleted over Niagara Fox refused", CLIENT, DEVICE)
    assert done(analysis) == [("Object deleted", "station:|slot:/Drivers/AHU1/setpoint", "refused (Missing permission)")]
    analysis = session(tmp_path, ("c", fox("station set", SETPOINT, "v=z:t", number=9)), name="open.pcap")
    assert done(analysis) == [("Values written", "station:|slot:/Drivers/AHU1/setpoint: true", "no answer captured")]
    analysis = session(tmp_path, ("c", fox("station set", SETPOINT, "v=z:t", kind="a")), name="async.pcap")
    assert done(analysis) == [("Values written", "station:|slot:/Drivers/AHU1/setpoint: true", "sent (no answer asked for)")]


def test_the_station_asks_as_well(tmp_path: Path) -> None:
    """Both ends number their own requests, and answer those of the other."""
    analysis = session(
        tmp_path, ("c", fox("station get", SETPOINT, number=7)), ("d", fox("station get", "ord=s:h:1", number=7)),
        ("c", fox("station get", "v=i:1", kind="r", reply=7)), ("d", fox("station get", "text=s:gone", kind="e", reply=7)),
        ("d", fox("station event", "v=i:3", kind="a")), ("d", fox("fox ping", kind="k")))
    row, = [row for row in analysis.operations if row.name == "station get"]
    assert (row.request_count, row.refused_count, row.unanswered_count) == (2, 1, 0)
    assert sorted(row.flows) == [f"{CLIENT} -> {DEVICE}", f"{DEVICE} -> {CLIENT}"]
    assert analysis.commands["station event (from the station)"] == 1 and analysis.commands["Keep-alive"] == 1


# ---- the ports, and the other reports ----


def test_fox_inside_tls_is_said_to_be_unreadable(tmp_path: Path) -> None:
    hello = bytes.fromhex("1603010005") + bytes(5)
    analysis = analyze_niagara(save(tmp_path, tcp(4911, [("c", hello), ("d", hello)]), tcp(4911, [("c", hello)], sport=40_001)), show_status=False)
    assert analysis.errors == [f"2 Niagara Fox connections between {CLIENT} and {DEVICE} not read: encrypted (TLS)."]
    assert told(analysis) == []


def test_fox_on_a_port_of_its_own_is_found_by_its_messages(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(8080, OPENED))
    try:
        assert [(found.step, found.port, found.hits, found.total) for found in auto_decode(path)] == [("niagara", 8080, 4, 4)]
        analysis = analyze_niagara(path, show_status=False)
        assert told(analysis) == [("LOW", "Niagara Fox session without encryption", CLIENT, DEVICE), ("MEDIUM", "Niagara Fox on an unusual port", CLIENT, DEVICE)]
    finally:
        clear()
        clear_detections()


def test_a_station_on_the_internet(tmp_path: Path) -> None:
    analysis = session(tmp_path, device="93.184.216.34")
    assert ("HIGH", "Niagara Fox exposure to a public IP", CLIENT, "93.184.216.34") in told(analysis)


def test_other_traffic_on_the_port(tmp_path: Path) -> None:
    said = [("c", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")]
    analysis = analyze_niagara(save(tmp_path, tcp(PORT, said)), show_status=False)
    assert told(analysis) == [("MEDIUM", "Something other than Niagara Fox on port 1911", CLIENT, DEVICE)]
    analysis = session(tmp_path, ("c", b"fox s 9 -1 station set\n{\nbroken\n};;\n"), name="broken.pcap")
    assert ("LOW", "Malformed Niagara Fox messages", CLIENT, DEVICE) in told(analysis)


def test_the_report_and_the_merged_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write = [("c", fox("station set", SETPOINT, "value=f:72.5", number=9)), ("d", fox("station set", kind="r", reply=9))]
    first, second = session(tmp_path, *write), session(tmp_path, *write, name="second.pcap", client=OTHER)
    text = render_niagara_summary(first)
    assert "NIAGARA FOX · talk.pcap" in text and "station:|slot:/Drivers/AHU1/setpoint: 72.5" in text and "station set" in text
    assert "operator" not in text  # who logged on stands with -v
    set_verbose_output(True)
    try:
        assert 'user "operator"' in render_niagara_summary(first)
    finally:
        set_verbose_output(False)
    merged = merge_generic_rollup_summaries([first, second])
    assert {(row.src, row.detail) for row in merged.actions} == {
        (client, "station:|slot:/Drivers/AHU1/setpoint: 72.5") for client in (CLIENT, OTHER)}
    assert sum(row.request_count for row in merged.operations if row.name == "station set") == 2


def test_threats_tells_each_finding_once(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(PORT, [*OPENED, ("c", fox("station delete", SETPOINT, number=9)), ("d", fox("station delete", kind="r", reply=9))]))
    rows = [row for row in analyze_threats(path, show_status=False).detections if "Niagara" in str(row.get("summary", ""))]
    assert sorted(row["summary"] for row in rows) == ["Niagara Fox session without encryption", "Objects deleted over Niagara Fox"]
