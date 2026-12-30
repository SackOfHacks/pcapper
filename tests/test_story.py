"""The story of --overview: who is there, what was done by whom to whom in order
of time, and what it comes to. It claims no more than the findings do."""

from __future__ import annotations

import json
from pathlib import Path

import ot_talk
import pytest
import smb_talk
from ot_talk import T0, tcp, udp

from pcapper import story
from pcapper.attack import tactics, technique
from pcapper.exporting import ExportBundle, export_json
from pcapper.ips import analyze_ips
from pcapper.overview import analyze_overview, merge_overview_summaries
from pcapper.protocols import analyze_protocols
from pcapper.reporting import _style as st
from pcapper.reporting import overview, render_overview_summary
from pcapper.story import Story, tell

HOST, PEER, SERVER, OUTSIDE = "10.0.0.5", "10.0.0.6", "10.0.0.9", "93.184.216.34"


def _row(title: str, attack: str, src: str = HOST, dst: str = OUTSIDE, *, ts: float = T0, severity: str = "high", source: str = "HTTP",
         details: str = "what was seen", **more: object) -> dict:
    return {"source": source, "severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": ts, "attack": attack, **more}


@pytest.fixture(scope="module")
def traffic(tmp_path_factory) -> tuple:
    """A host asks a server of the network for 100 bytes and gets 60,000."""
    folder = tmp_path_factory.mktemp("traffic")
    path = ot_talk.save(folder, tcp(8123, [("c", b"x" * 100)] + [("d", b"y" * 1_000)] * 60, client=HOST, device=SERVER, sport=2_000))
    return analyze_ips(path, show_status=False), analyze_protocols(path, show_status=False)


def _tell(traffic: tuple, *rows: dict, plant: dict | None = None, unread: dict | None = None, controllers: tuple = ()) -> Story:
    return tell(list(rows), controllers, plant or {}, *traffic, unread or {})


def _said(told: Story) -> list[str]:
    return [f"{step.text}: {', '.join(step.what)}" for step in told.steps]


def test_there_is_a_verb_for_every_tactic_and_techniques_exist() -> None:
    assert set(story._BY_TACTIC) == {*tactics("enterprise"), *tactics("ics")}
    assert [tag for tag in story._BY_TECHNIQUE if technique(tag) is None] == []
    assert all("{a}" in form and "{b}" in form for form in (*story._BY_TACTIC.values(), *story._BY_TECHNIQUE.values(), *story._BY_SOURCE.values()))


def test_the_steps_stand_in_order_of_time_whatever_their_grade(traffic) -> None:
    told = _tell(traffic, _row("Regular check-ins with a public host", "T1071.001", ts=T0 + 60, severity="critical"),
                 _row("Executable received from a public host", "T1105", OUTSIDE, HOST, ts=T0 + 10, source="Files"),
                 _row("Port scan", "T1046", HOST, SERVER, ts=T0 + 90, severity="warning"))
    assert _said(told) == [
        f"{HOST} got a file from {OUTSIDE}: executable received from a public host", f"{HOST} called {OUTSIDE}: regular check-ins with a public host",
        f"{HOST} looked around at {SERVER}: port scan"]
    assert [step.ts for step in told.steps] == [T0 + 10, T0 + 60, T0 + 90]


def test_what_one_host_does_to_another_in_a_row_is_one_step(traffic) -> None:
    told = _tell(traffic, _row("Service created over RPC", "T1569.002", HOST, SERVER, ts=T0 + 1), _row("Commands run on another host", "T1569.002", HOST, SERVER, ts=T0 + 2),
                 _row("Commands run on another host", "T1569.002", HOST, PEER, ts=T0 + 3), _row("Port scan", "T1046", HOST, PEER, ts=T0 + 4),
                 _row("Commands run on another host", "T1569.002", HOST, SERVER, ts=T0 + 5))
    assert _said(told) == [
        f"{HOST} ran something on {SERVER}: service created over RPC, commands run on another host",
        f"{HOST} ran something on {PEER}: commands run on another host", f"{HOST} looked around at {PEER}: port scan"]
    assert (told.steps[0].ts, told.steps[0].last_ts, told.steps[0].detail) == (T0 + 1, T0 + 5, "what was seen")


def test_the_same_done_to_many_is_one_step(traffic) -> None:
    rows = [_row("Registers written over Modbus", "T0836", HOST, f"10.0.1.{n}", ts=T0 + n, severity="warning", source="Modbus") for n in range(5)]
    assert _said(_tell(traffic, *rows)) == [f"{HOST} changed 5 hosts: registers written over Modbus"]
    # Two kinds of orders to each of them, in turn, are one step, not ten; after a pause it is told anew.
    turns = [{**row, "summary": title, "ts": T0 + 2 * n + at} for n, row in enumerate(rows) for at, title in enumerate(("Registers written over Modbus", "Setpoints written over DNP3"))]
    assert _said(_tell(traffic, *turns)) == [f"{HOST} changed 5 hosts: registers written over Modbus, setpoints written over DNP3"]
    assert len(_tell(traffic, *rows, {**rows[0], "dst": PEER, "ts": T0 + 4_000}).steps) == 2


def test_a_host_that_talks_to_itself(traffic) -> None:
    told = _tell(traffic, _row("Coils written over Modbus", "T1692.001", "127.0.0.1", "127.0.0.1", source="Modbus"))
    assert told.steps[0].text == "127.0.0.1 gave orders to itself"


@pytest.mark.parametrize("title, attack, source, said", [
    ("Executable hidden by encoding", "T1027.013", "Files", "{b} got a file from {a}"),  # the sender is the source of the finding
    ("Request shaped like an exploit kit's gate", "T1189", "Malware", "{a} was led to {b}"),
    ("ARP poisoning", "T1557.002", "ARP", "{a} put itself between {b} and others"),
    ("Dynamic DNS name looked up", "T1568", "DNS", "{a} asked {b}"),
    ("Zone transferred", "T1590.002", "DNS", "{a} copied the names of {b}"),
    ("Download command", "T1105", "Commands", "{a} sent {b} a command"),  # no file yet
    ("File named like known malware", "T1570", "Files", "{b} got a file from {a}"),
    ("WEP key attacked by replayed packets", "T1110.002", "WLAN", "{a} went for the key of {b}"),
    ("Controller stopped over S7", "T0858", "S7", "{a} switched the mode of {b}"),
    ("Path traversal in a web request, refused", "T1190", "HTTP", "{a} tried at {b}"),
    ("Modbus functions tried in vain", "T0888", "Modbus", "{a} tried at {b}"),
    ("Forged segment in a connection", "T1557", "Health", "Somebody stood between {a} and {b}"),  # under the address of an innocent
])
def test_who_did_it_to_whom(traffic, title: str, attack: str, source: str, said: str) -> None:
    told = _tell(traffic, _row(title, attack, HOST, SERVER, source=source))
    assert told.steps[0].text == said.format(a=HOST, b=SERVER)


def test_a_program_that_fetches_something_is_the_victims(traffic) -> None:
    told = _tell(traffic, _row("PowerShell fetched from a public host", "T1059.001"), _row("certutil fetched from a public host", "T1105", ts=T0 + 1))
    assert _said(told) == [f"{HOST} fetched something from {OUTSIDE}: PowerShell fetched from a public host, certutil fetched from a public host"]
    assert told.ending == (f"{HOST} looks infected.",)


def test_what_the_verb_says_is_not_said_again(traffic) -> None:
    asked = _row("Host asks a web service for its public address", "T1016", severity="warning", details="a program on 10.0.0.5 asked api.ipify.org")
    (step,) = _tell(traffic, asked).steps
    assert (step.text, step.what, step.detail) == (f"{HOST} asked {OUTSIDE} for its own address", (), "")
    assert overview._step(step, "12:00:00Z") == [f"  12:00:00Z  {HOST} asked {OUTSIDE} for its own address"]


def test_an_order_without_an_answer_is_not_told_as_done(traffic) -> None:
    alone = _tell(traffic, _row("Controller switched to run mode", "T0858", HOST, SERVER, source="CIP", details="slot 0; no answer captured"))
    assert alone.steps[0].what == ("controller switched to run mode", "no answer captured") and alone.steps[0].detail == "slot 0"
    mixed = _tell(traffic, _row("Coils written over Modbus", "T1692.001", HOST, SERVER, source="Modbus", details="coil 1: on; 3 accepted, 1 unanswered"))
    assert mixed.steps[0].what == ("coils written over Modbus",)


def test_a_password_given_away_is_a_step_and_other_openings_are_weak_spots(traffic) -> None:
    told = _tell(traffic, _row("Password in clear text over the internet", "T1040", severity="critical", source="Credentials", details="ann by HTTP"),
                 _row("SNMP community in clear text", "T1040", severity="warning", source="Credentials"),
                 _row("Broken SSL version in use", "", severity="warning", source="TLS"), _row("Port 23 open", "", severity="low"))
    assert _said(told) == [f"{HOST} sent {OUTSIDE} a secret that others could read: password in clear text over the internet"]
    assert told.ending == ("Worth a look as well: SNMP community in clear text; broken SSL version in use.",)


def test_names_stay_as_they_are_within_a_sentence() -> None:
    assert [story._inside(title) for title in ("Zerologon exploited (CVE-2020-1472)", "SMB signing off", "Remote Desktop switched on over WMI",
                                               "Remote sessions", "Self-signed certificate")] == [
        "Zerologon exploited (CVE-2020-1472)", "SMB signing off", "Remote Desktop switched on over WMI", "remote sessions", "self-signed certificate"]


def test_the_setting(traffic) -> None:
    told = _tell(traffic, plant={"Modbus": 7})
    # The server's port, though the client's is the lower one.
    assert told.setting == (f"Hosts: {HOST} and {SERVER}.", f"Most of the data: 61.81 KB from {SERVER} to {HOST} over TCP/8123, by a protocol not known here.",
                            "Of the plant: Modbus (7 packets).")
    assert told.ending == ("No finding shows an attack, which doesn't prove that there was none.",)
    weak = _tell(traffic, _row("SNMP community in clear text", "T1040", severity="warning", source="Credentials"))
    assert weak.ending[-1] == "Worth a look: SNMP community in clear text."  # nothing stands before it


def test_a_port_whose_protocol_is_not_spoken_there(tmp_path: Path) -> None:
    path = ot_talk.save(tmp_path, tcp(53, [("c", b"x" * 100), ("d", b"y" * 1_000)], client=HOST, device=SERVER))
    seen = analyze_ips(path, show_status=False), analyze_protocols(path, show_status=False)
    odd = _row("Something other than DNS on port 53", "T1571", HOST, SERVER, source="DNS")
    assert "over DNS." in _tell(seen).setting[1] and _tell(seen, odd).setting[1].endswith("over port 53, by another protocol than its own.")


def test_what_other_reports_know_of_a_conversation(tmp_path: Path) -> None:
    """The ports of a transfer or of a call say nothing."""
    ftp = tcp(21, [("d", b"220 ready\r\n"), ("c", b"PASV\r\n"), ("d", b"227 Entering Passive Mode (10,0,0,9,195,80).\r\n"), ("c", b"RETR a.bin\r\n"),
                   ("d", b"150 here it comes\r\n")], client=HOST, device=SERVER, at=T0)
    data = tcp(195 * 256 + 80, [("d", bytes(1_000))] * 30, client=HOST, device=SERVER, sport=40_100, at=T0 + 1)
    call = udp(16_384, [("c", b"\x80\0" + n.to_bytes(2, "big") + (160 * n).to_bytes(4, "big") + b"\1\2\3\4" + bytes(160)) for n in range(400)],
               client=PEER, device=SERVER, sport=16_400, at=T0 + 9)
    one, other = (analyze_overview(ot_talk.save(tmp_path, *talks, name=f"{n}.pcap"), show_status=False) for n, talks in enumerate(((ftp, data), (call,))))
    assert one.story.setting[1] == f"Most of the data: 30.93 KB from {SERVER} to {HOST} over FTP."  # 31 frames of 1,054 and 54 bytes
    assert other.story.setting[1].endswith(" over RTP.")
    both = merge_overview_summaries([one, other])
    assert sorted(both.spoken.values()) == ["FTP", "RTP"] and " over RTP." in both.story.setting[1]


def test_the_gravest_finding_of_a_step_shows_its_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    several = story.Step(f"{HOST} called {OUTSIDE}", ("certificate of an attack tool", "regular check-ins"), "Cobalt Strike's default certificate", ts=T0)
    alone = story.Step(f"{HOST} called {OUTSIDE}", ("regular check-ins", "no answer captured"), "every 60.0 s (10 times), and a great deal more that takes a lot of room to say", ts=T0)
    said = [" ".join(line.strip() for line in overview._step(step, "12:00:00Z")) for step in (several, alone)]
    assert said == [f"12:00:00Z  {HOST} called {OUTSIDE}: certificate of an attack tool (Cobalt Strike's default certificate), regular check-ins",
                    f"12:00:00Z  {HOST} called {OUTSIDE}: regular check-ins, every 60.0 s (10 times), no answer captured"]


def test_what_cannot_be_read(traffic, tmp_path: Path) -> None:
    told = _tell(traffic, unread={"RPC calls": (193, 195), "SMB messages": (1, 100)})
    assert told.ending[-1] == "Encrypted: 99% of the RPC calls. Only who, when and how much can be seen of it."
    assert [story._share(part, 1_000) for part in (1_000, 999, 500)] == ["all", "99%", "50%"]


@pytest.mark.parametrize("rows, ending", [
    ([_row("Regular check-ins with a public host", "T1071.001")], f"{HOST} looks infected."),
    ([_row("Commands run on another host", "T1569.002", HOST, SERVER), _row("Program copied to an administrative share", "T1570", HOST, SERVER)],
     f"{HOST} looks like the attacker."),
    ([_row("Regular check-ins with a public host", "T1071.001"), _row("Password guessed", "T1110.001", HOST, SERVER)], f"{HOST} looks infected and goes after others."),
    ([_row("Port scan", "T1046", HOST, SERVER, severity="warning")], f"Only one finding of medium severity speaks against {HOST}."),
    ([_row("Port scan", "T1046", HOST, SERVER, severity="warning"), _row("Something else", "T1071.001", PEER, severity="warning")],
     f"Only one finding of medium severity speaks against each of {HOST}, {PEER}."),
    ([_row("SQL injection in a web request", "T1190", OUTSIDE, HOST), _row("Regular check-ins with a public host", "T1071.001")],
     f"{HOST} was attacked and looks infected."),
    ([_row("SQL injection in a web request", "T1190", OUTSIDE, HOST), _row("Port scan", "T1046", OUTSIDE, HOST, severity="warning")], f"{HOST} was attacked."),
    ([_row("Password guessed", "T1110.001", HOST, SERVER), _row("Password guessed", "T1110.001", PEER, SERVER)], f"{HOST}, {PEER} look like attackers."),
    ([_row("Values written over S7", "T0836", HOST, SERVER, severity="warning", source="S7")],
     f"An engineer does the same to devices; whether {HOST} is an engineer's doesn't show."),
    ([_row("Program poses as a browser", "T1071.001", severity="warning"), _row("Accounts listed over RPC", "T1087.002", HOST, SERVER, severity="warning")],
     f"{HOST} may be infected and go after others."),  # nothing grave
    ([_row("PowerShell fetched from a public host", "T1059.001"), _row("Something else", "T1071.001", PEER)], f"{HOST}, {PEER} look infected."),
    ([_row("Forged segment in a connection", "T1557", OUTSIDE, HOST, source="Health")],
     "Who stood in between doesn't show: the forged packets carry the addresses of others."),
])
def test_what_it_comes_to(traffic, rows: list[dict], ending: str) -> None:
    told = _tell(traffic, *rows)
    assert ending in told.ending and not any("No finding shows an attack" in line for line in told.ending)


def test_a_resolver_that_was_asked_is_not_infected(traffic) -> None:
    told = _tell(traffic, _row("Data tunnelled through DNS", "T1071.004", HOST, SERVER, source="DNS"))
    assert told.ending == (f"{HOST} looks infected.",)


# ---- the whole report -----------------------------------------------------------------


def _intrusion() -> list[list]:
    """A program comes in from outside, then goes on to a server of the network."""
    program = b"MZ" + bytes(58) + (128).to_bytes(4, "little") + bytes(64) + b"PE\0\0" + bytes(400)
    answer = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " + str(len(program)).encode() + b"\r\n\r\n" + program
    first = tcp(80, [("c", b"GET /setup.exe HTTP/1.1\r\nHost: files.example.org\r\n\r\n"), ("d", answer)], client=HOST, device=OUTSIDE)
    copy = smb_talk.Talk(HOST, SERVER).logged_on().ask(smb_talk.create("tool.exe", disposition=2)).answer(smb_talk.created(b"F" * 16, action=2))
    copy.ask(smb_talk.write(b"F" * 16, program)).answer(smb_talk.written(len(program)))
    for number, packet in enumerate(copy.packets):
        packet.time = T0 + 120 + number / 100
    return [first, copy.packets]


def test_the_overview_tells_it_before_the_findings(tmp_path: Path) -> None:
    summary = analyze_overview(ot_talk.save(tmp_path, *_intrusion()), show_status=False)
    text = render_overview_summary(summary)
    lines = text[text.index("What happened") : text.index("Findings ")].splitlines()
    assert f"Hosts: {HOST} (ws01), {SERVER} and 1 public one." in text
    steps = [line for line in lines if line[4:5] == ":"]
    assert steps[0].startswith(f"  12:26:44Z  {HOST} got a file from {OUTSIDE}") and "setup.exe" in "".join(lines)
    assert any(line.startswith("  12:28:4") and SERVER in line for line in steps[1:]) and steps == sorted(steps)
    assert f"{HOST} looks infected and goes after others." in text and max(map(len, text.splitlines())) <= st.LINE_WIDTH


def _with_steps(count: int, apart: float) -> object:
    from dataclasses import replace

    path_free = analyze_overview(Path(__file__).parent / "data" / "dns.pcap", show_status=False)
    steps = tuple(story.Step(f"{HOST} called 45.0.0.{n}", ("something",), severity="high" if n % 2 else "warning", ts=T0 + n * apart) for n in range(count))
    return replace(path_free, story=Story(steps=steps), first_seen=T0, last_seen=T0 + count * apart)


def test_the_gravest_steps_are_kept_and_days_named(monkeypatch: pytest.MonkeyPatch) -> None:
    text = render_overview_summary(_with_steps(20, 60.0))
    shown = [line for line in text.splitlines() if " called 45.0.0." in line]
    assert len(shown) == 8 and all(int(line.split("45.0.0.")[1].split(":")[0]) % 2 for line in shown) and "12 more steps" in text
    assert shown == sorted(shown) and shown[0].startswith("  12:27:40Z  ")
    assert "  2020-09-13T12:26:40Z  " in render_overview_summary(_with_steps(3, 86_400.0))
    monkeypatch.setattr(st, "verbose", lambda: True)
    assert render_overview_summary(_with_steps(20, 60.0)).count(" called 45.0.0.") == 20


def test_several_captures_make_one_story_and_the_export_has_it(tmp_path: Path) -> None:
    first, second = (analyze_overview(ot_talk.save(tmp_path, talk, name=f"{n}.pcap"), show_status=False) for n, talk in enumerate(_intrusion()))
    both = merge_overview_summaries([second, first])
    assert len(both.story.steps) >= 2 and [step.ts for step in both.story.steps] == sorted(step.ts for step in both.story.steps)
    assert f"{HOST} looks infected and goes after others." in both.story.ending
    bundle = ExportBundle(path=tmp_path / "0.pcap", summaries={"overview": first})
    export_json(bundle, tmp_path / "out.json")
    assert "got a file from" in json.dumps(json.loads((tmp_path / "out.json").read_text(encoding="utf-8")))


@pytest.mark.parametrize("title, attack, source, said", [
    ("Recovery disabling command over WMI", "T1490", "WMI", f"{HOST} sabotaged the recovery of {SERVER}: recovery disabling command over WMI"),
    ("Magic packet for BPFDoor", "T1205.002", "Malware", f"{HOST} knocked at {SERVER}: magic packet for BPFDoor"),
    ("Sliver pivot between two implants", "T1090.001", "Malware", f"{HOST} called {SERVER}: Sliver pivot between two implants"),
    ("PowerShell fetched from a public host", "T1059.001", "HTTP", f"{HOST} fetched something from {SERVER}: PowerShell fetched from a public host"),
])
def test_how_an_act_is_told(traffic, title: str, attack: str, source: str, said: str) -> None:
    assert _said(_tell(traffic, _row(title, attack, HOST, SERVER, source=source))) == [said]


def test_who_obeys_takes_orders(traffic) -> None:
    from pcapper.compromised import OBEYS

    for title in OBEYS:
        assert _said(_tell(traffic, _row(title, "T1090", HOST, OUTSIDE, source="SOCKS")))[0].startswith(f"{HOST} took orders from {OUTSIDE}: ")


def test_a_quotation_is_cut_and_closed() -> None:
    said = overview._brief('started as process 1: "' + "a" * 90 + '"')
    assert said.count('"') == 2 and said.endswith('…"') and len(said) <= 71
