"""The frame that the readers of OT protocols share, shown with a protocol made
up for it: a message is its length, "?" or "!", a number and words. "write 5: 7"
asks for something, the words of an answer are its refusal."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Optional

import pytest
from scapy.all import Ether

import ot_talk
from ot_talk import CLIENT, DEVICE, OTHER, T0, asked, done, save, tcp, told, udp
from pcapper.industrial_helpers import analyze_port_protocol
from pcapper.ot_acts import SENT, STARTED, STOPPED, Act, Exchanges, Identities, Password, Place, Tally, Talk, places_text

PORT = 4000
WRITE = Act("MEDIUM", "Values written over Toy", "Values written", "T0836")
ACTS = {"write": WRITE, "tell": WRITE, "stop": STOPPED, "start": STARTED, "halt": STOPPED, "go": STARTED}
SILENT = {"tell", "halt", "go"}  # ask for no answer


class Toy(Exchanges):
    home = frozenset({PORT})
    protocol, unknown, absent = "Toy", frozenset({"no such command"}), frozenset({"no such address"})
    wrong = frozenset({"wrong password"})

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.known.order = ("name",)

    def size(self, data: bytes) -> Optional[int]:
        if len(data) < 2:
            return None
        return data[0] if data[0] >= 3 and data[1:2] in (b"?", b"!") else 0

    def role(self, payload: bytes) -> Optional[bool]:
        return {b"?": True, b"!": False}.get(payload[1:2])

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        number, said = raw[2], raw[3:].decode()
        if raw[1:2] == b"!":
            if said.startswith("I am"):
                for fact in said[5:].split("|"):
                    what, _, text = fact.partition("=")
                    self.known.learn(talk.server, what.rpartition("/")[2], text, talk.client, origin, part=what.rpartition("/")[0])
                return ["Introduction"]
            request = self.answered(talk, number, said)
            return [f"{request.name} (answer)" if request else "Answer"]
        name, _, detail = said.partition(" ")
        if name == "login":  # "pump", "operator=pump", "operator=?" for a password that is encrypted
            user, _, secret = detail.rpartition("=")
            self.asked(talk, number, name, "setup", origin, about=Password.of(user, None if secret == "?" else secret))
            return [name]
        act = ACTS.get(name)
        kind = "read" if act is None else "write" if act is WRITE else "control"
        if name in SILENT:
            self.done(talk, name, kind, origin, act, detail)
        else:
            self.asked(talk, number, name, kind, origin, act, detail)
        return [name]

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)


def ask(words: str, number: int = 1) -> tuple[str, bytes]:
    return "c", bytes((3 + len(words), ord("?"), number)) + words.encode()


def say(words: str = "", number: int = 1) -> tuple[str, bytes]:
    return "d", bytes((3 + len(words), ord("!"), number)) + words.encode()


def read(tmp_path, *conversations: list) -> Any:
    return analyze_port_protocol(save(tmp_path, *conversations), "Toy", tcp_ports={PORT}, udp_ports={PORT}, reader=Toy(), show_status=False)


# -- a request and its answer ----------------------------------------------


def test_each_answer_goes_to_the_request_with_its_number(tmp_path):
    result = read(tmp_path, tcp(PORT, [
        ask("write 5: 7", 1), ask("write 6: 8", 2), say("write protected", 2), say("", 1), ask("write 7: 9", 3)]))
    assert asked(result) == {"write": ("write", 3, 1, 1)}
    assert done(result) == [("Values written", "6: 8, 5: 7, 7: 9", "1 accepted, 1 refused (write protected), 1 unanswered")]
    assert told(result) == [("MEDIUM", "Values written over Toy", CLIENT, DEVICE)]
    assert result.targets == {f"{DEVICE} 5": 1, f"{DEVICE} 6": 1, f"{DEVICE} 7": 1}


def test_a_number_used_again_ends_the_wait_for_the_first_answer(tmp_path):
    result = read(tmp_path, tcp(PORT, [ask("read 5", 1), ask("read 6", 1), say("", 1)]))
    assert asked(result) == {"read": ("read", 2, 0, 1)}


def test_what_asks_for_no_answer_is_neither_accepted_nor_unanswered(tmp_path):
    one = read(tmp_path, tcp(PORT, [ask("tell 5: 7")]))
    assert asked(one) == {"tell": ("write", 1, 0, 0)}
    assert done(one) == [("Values written", "5: 7", "sent (no answer asked for)")]
    more = read(tmp_path, tcp(PORT, [ask("tell 5: 7"), ask("tell 5: 8"), ask("write 5: 9"), say()]))
    assert done(more) == [("Values written", "5: 7, 5: 8, 5: 9", "1 accepted, 2 sent (no answer asked for)")]


def test_a_refused_act_is_a_grade_lower_and_no_technique(tmp_path):
    result = read(tmp_path, tcp(PORT, [ask("write 5: 7"), say("write protected")]))
    [finding] = result.anomalies
    assert (finding.severity, finding.title, finding.attack) == ("LOW", "Values written over Toy refused", "")
    assert finding.description == "5: 7; refused (write protected)"


@pytest.mark.parametrize("stop, start, outcome", [
    ([ask("stop"), say()], [ask("start"), say()], "accepted"), ([ask("halt")], [ask("go")], "sent (no answer asked for)")])
def test_a_stop_and_its_start_are_one_finding(tmp_path, stop, start, outcome):
    result = read(tmp_path, tcp(PORT, stop + start))
    [finding] = result.anomalies
    assert (finding.severity, finding.title, finding.attack) == ("HIGH", "Controller stopped and started over Toy", "T0858")
    assert finding.description == f"stopped for {len(stop):.1f} s; {outcome}"
    assert [action for action, _detail, _outcome in done(result)] == ["Controller stopped", "Controller started"]


def test_a_refused_stop_beside_a_start_that_worked_is_no_stop(tmp_path):
    result = read(tmp_path, tcp(PORT, [ask("stop"), say("key switch"), ask("start"), say()]))
    assert told(result) == [("HIGH", "Controller started over Toy", CLIENT, DEVICE)]


def test_commands_and_addresses_tried_in_vain(tmp_path):
    names = [part for number in range(8) for part in (ask(f"cmd{number}"), say("no such command"))]
    [finding] = read(tmp_path, tcp(PORT, names)).anomalies
    assert (finding.severity, finding.title, finding.attack) == ("MEDIUM", "Toy commands tried in vain", "T0888")
    assert not read(tmp_path, tcp(PORT, names[:-2])).anomalies  # seven are a wrong setting

    places = [part for number in range(10) for part in (ask(f"read {number}"), say("no such address"))]
    [finding] = read(tmp_path, tcp(PORT, places)).anomalies
    assert (finding.title, finding.attack) == ("Toy addresses tried in vain", "T0861")
    assert finding.description == "10 addresses that the device does not have: 0, 1, 2 +7; 10 requests refused: no such address"
    assert not read(tmp_path, tcp(PORT, places[:-2])).anomalies


def logins(tries: Iterable[tuple[str, Optional[str]]], device: str = DEVICE) -> list:
    """One connection with a logon for each password and what the device said
    to it (None: nothing)."""
    said = []
    for number, (password, refusal) in enumerate(tries, 1):
        said += [ask(f"login {password}", number)] + ([] if refusal is None else [say(refusal, number)])
    return tcp(PORT, said, device=device)


NO = "wrong password"


@pytest.mark.parametrize("tries, expected", [
    ([("pump", "")], []),
    ([("a1", NO), ("a2", NO), ("pump", "")], [("LOW", "Toy password refused", "3 different passwords; 1 accepted, 2 refused (wrong password)")]),
    ([("old", NO)], [("LOW", "Toy password refused", "refused (wrong password)")]),
    # A job that nobody told about the new password.
    ([("old", NO)] * 40, [("LOW", "Toy password refused", "always the same password; 40 refused (wrong password)")]),
    ([(f"a{n}", NO) for n in range(9)], [("LOW", "Toy password refused", "9 different passwords; 9 refused (wrong password)")]),
    ([(f"a{n}", NO) for n in range(10)], [("HIGH", "Toy password guessing", "10 different passwords; 10 refused (wrong password)")]),
    ([(f"a{n}", None) for n in range(12)], [("HIGH", "Toy password guessing", "12 different passwords; 12 unanswered")]),
    ([(f"a{n}", NO) for n in range(10)] + [("pump", "")],
     [("CRITICAL", "Toy password guessing, one accepted", "11 different passwords; 1 accepted, 10 refused (wrong password)")]),
])
def test_passwords_shown_to_one_device(tmp_path, tries, expected):
    findings = read(tmp_path, logins(tries)).anomalies
    assert [(row.severity, row.title, row.description) for row in findings] == expected
    assert all((row.src, row.dst) == (CLIENT, DEVICE) for row in findings)
    assert [row.attack for row in findings] == ["T1110.001" if row.severity != "LOW" else "" for row in findings]


def test_passwords_shown_to_many_devices(tmp_path):
    devices = [f"10.0.1.{n}" for n in range(1, 7)]
    sprayed = read(tmp_path, *(logins([("summer", NO)], device) for device in devices)).anomalies
    assert [(row.severity, row.title, row.attack, row.description) for row in sprayed] == [
        ("HIGH", "Toy password spraying", "T1110.003", "one password at 6 devices; 6 refused (wrong password)")]
    assert sprayed[0].src == CLIENT and not sprayed[0].dst and {device for device, _count in sprayed[0].top_destinations} == set(devices)

    # A few guesses at each of them; two let it in.
    guessed = [logins([(f"{device[-1]}{n}", NO) for n in range(3)] + ([("pump", "")] if device[-1] in "25" else []), device) for device in devices]
    (found,) = analyze_port_protocol(save(tmp_path, *guessed, name="guessed.pcap"), "Toy", tcp_ports={PORT}, reader=Toy(), show_status=False).anomalies
    assert (found.severity, found.title) == ("CRITICAL", "Toy password guessing, several accepted")
    assert found.description == "19 different passwords at 6 devices; 2 accepted, 18 refused (wrong password)"


@pytest.mark.parametrize("tries, grade, title, attack, text", [
    ([(f"operator=a{n}", NO) for n in range(10)], "HIGH", "guessing", "T1110.001",
     '10 different passwords for "operator"; 10 refused (wrong password)'),
    ([(f"user{n}=summer", NO) for n in range(5)], "HIGH", "spraying", "T1110.003", "one password for 5 accounts; 5 refused (wrong password)"),
    # Many accounts, a few passwords each: that is spraying, not guessing.
    ([(f"user{n}={word}", NO) for n in range(6) for word in ("summer", "winter")], "HIGH", "spraying", "T1110.003",
     "2 different passwords for 6 accounts; 12 refused (wrong password)"),
    ([(f"user{n}=?", NO) for n in range(5)] + [("user2=?", "")], "CRITICAL", "spraying, one accepted", "T1110.003",
     "for 5 accounts; encrypted, so they may differ; 1 accepted, 5 refused (wrong password)"),
    ([(f"user{n}=summer", NO) for n in range(4)], "LOW", "refused", "", "one password for 4 accounts; 4 refused (wrong password)"),
    # Encrypted ones are never alike: whether somebody guesses can't be seen.
    ([("operator=?", NO)] * 9, "LOW", "refused", "", 'for "operator"; encrypted, so they may differ; 9 refused (wrong password)'),
    ([("operator=?", NO)] * 10, "MEDIUM", "refused many times", "T1110", 'for "operator"; encrypted, so they may differ; 10 refused (wrong password)'),
    ([("operator=?", NO)], "LOW", "refused", "", 'for "operator"; refused (wrong password)'),
])
def test_passwords_of_accounts(tmp_path, tries, grade, title, attack, text):
    (finding,) = read(tmp_path, logins(tries)).anomalies
    assert (finding.severity, finding.title, finding.attack) == (grade, f"Toy password {title}", attack)
    assert finding.description == text


def test_accounts_without_a_captured_answer_are_no_spraying(tmp_path):
    assert not read(tmp_path, logins([(f"user{n}=own{n}", None) for n in range(8)])).anomalies


def test_a_password_for_each_device_is_no_guessing(tmp_path):
    """The capture lacks the answers, as one taken on a mirror port of one
    direction does."""
    assert not read(tmp_path, *(logins([(f"own{n}", None)], f"10.0.1.{n}") for n in range(1, 15))).anomalies


def test_no_finding_writes_a_password_out(tmp_path):
    result = read(tmp_path, logins([(f"hidden{n}", NO) for n in range(12)]))
    assert result.anomalies and "hidden" not in repr(result)


# -- tallies and places -----------------------------------------------------


def test_a_tally_in_words():
    assert str(Tally().add((1, T0), "")) == "accepted"
    assert str(Tally().add((1, T0), "busy")) == "refused (busy)"
    assert str(Tally().add((1, T0), None)) == "no answer captured"
    assert str(Tally().add((1, T0), SENT)) == "sent (no answer asked for)"
    many = Tally()
    for refusal in ("", "", "busy", "locked", "busy", "ill", None, SENT):
        many.add((1, T0), refusal)
    assert str(many) == "2 accepted, 4 refused (busy, locked +1), 1 sent (no answer asked for), 1 unanswered"
    assert not many.failed and Tally().add((1, T0), "busy").failed


def test_a_tally_keeps_the_first_packet_and_both_times_in_any_order():
    left, right = Tally(), Tally()
    for tally, packets in ((left, (9, 7)), (right, (8, 3))):
        for packet in packets:
            tally.add((packet, T0 + packet), "")
    total = Tally().join(left).join(right).join(Tally())
    assert (total.packet, total.first, total.last, total.asked, total.accepted) == (3, T0 + 3, T0 + 9, 4, 4)


def test_places_in_words():
    points = [Place(3, "point", 4600), Place(3, "point", 4601), Place(5)]
    assert places_text("station", points) == "station 3 points 4600, 4601, station 5"
    assert places_text("", [Place("LD0", "", "XCBR1.Pos"), Place("", "", "Mod")]) == "LD0/XCBR1.Pos, Mod"


# -- what the packets bring --------------------------------------------------


def test_messages_joined_and_split(tmp_path):
    (_, first), (_, second), (_, third) = ask("write 5: 7", 1), ask("write 6: 8", 2), ask("read 9", 3)
    whole = first + second + third
    result = read(tmp_path, tcp(PORT, [("c", whole[:5]), ("c", whole[5:20]), ("c", whole[20:]), say("", 1), say("", 2), say("", 3)]))
    assert asked(result) == {"write": ("write", 2, 0, 0), "read": ("read", 1, 0, 0)}
    assert [act.packet for act in result.actions] == [4]  # where the first of them begins


def test_reading_goes_on_behind_lost_packets(tmp_path):
    talk = tcp(PORT, [ask("write 5: 1", 1), say("", 1), ask("write 5: 2", 2), say("", 2), ask("write 5: 3", 3), say("", 3)])
    del talk[5]  # the second request
    result = read(tmp_path, talk)
    assert asked(result) == {"write": ("write", 2, 0, 0)}
    assert done(result) == [("Values written", "5: 1, 5: 3", "2 accepted")]


def test_another_connection_on_the_same_ports(tmp_path):
    before = tcp(PORT, [ask("write 5: 1", 1)])
    result = read(tmp_path, before, tcp(PORT, [say("refused", 1), ask("read 1", 2), say("", 2)], at=T0 + 60, first=70_000))
    assert asked(result) == {"write": ("write", 1, 0, 1), "read": ("read", 1, 0, 0)}  # nobody refused the write


def test_a_datagram_that_ends_inside_its_message_is_malformed(tmp_path):
    whole, part = ask("write 5: 1"), ("c", ask("write 5: 2")[1][:-3])
    result = read(tmp_path, udp(PORT, [whole, part]))
    assert asked(result) == {"write": ("write", 1, 0, 1)}
    [malformed] = [finding for finding in result.anomalies if finding.title.startswith("Malformed")]
    assert (malformed.severity, malformed.description, malformed.evidence) == ("LOW", "10 bytes outside any Toy message", ["packet 2"])


def test_a_datagram_that_the_capture_cut_is_not_malformed(tmp_path):
    [packet] = udp(PORT, [ask("write 5: 1")])
    short = Ether(bytes(packet)[:-3])
    short.time = packet.time
    assert read(tmp_path, [short]).anomalies == []


def test_words_and_garbage_that_are_no_messages(tmp_path):
    result = read(tmp_path, tcp(PORT, [("c", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], client=OTHER),
                  tcp(PORT, [ask("read 1"), say(), ("c", b"\0\0\0\0")], at=T0 + 100))
    assert [(finding.severity, finding.title, finding.src, finding.attack) for finding in result.anomalies] == [
        ("LOW", "Malformed Toy messages", CLIENT, ""), ("MEDIUM", f"Something other than Toy on port {PORT}", OTHER, "T1571")]
    assert set(result.client_ips) == {CLIENT}  # the browser's connection is no Toy
    assert [(flow.client, flow.server) for flow in result.flows] == [(CLIENT, DEVICE)]


def test_datagrams_on_the_port_count_only_where_the_protocol_was_spoken(tmp_path):
    voice = [("d", b"\x80\x00" + bytes(100)), ("c", b"\x80\x00" + bytes(100))]
    alone = read(tmp_path, udp(PORT, voice))  # a port of its own choice, as every program may take one
    assert alone.protocol_packets == 0 and not alone.client_ips and told(alone) == []
    beside = read(tmp_path, udp(PORT, [ask("read"), say()]), udp(PORT, voice, client=OTHER, at=T0 + 10))
    assert beside.protocol_packets == 2 and told(beside) == [("MEDIUM", "Something other than Toy on port 4000", OTHER, DEVICE)]
    over_tcp = read(tmp_path, tcp(PORT, [("c", b"\x80\x00" + bytes(100))]))  # here the handshake says who serves
    assert told(over_tcp) == [("LOW", "Malformed Toy messages", CLIENT, DEVICE)]


def test_a_broadcast_address_is_nobodys_client(tmp_path):
    result = read(tmp_path, udp(PORT, [say("I am name=pump")], client="10.0.0.255"))
    assert (dict(result.client_ips), dict(result.server_ips)) == ({}, {DEVICE: 1})
    assert [(row.kind, row.detail, row.src) for row in result.artifacts] == [("device", "pump", DEVICE)]


def test_what_a_gateway_says_of_the_devices_behind_it(tmp_path):
    result = read(tmp_path, tcp(PORT, [say("I am version=2.1|name=gate|bus 1/name=pump|bus 2/name=valve"), say("I am bus 1/version=7")]))
    assert [(row.detail, row.src) for row in result.artifacts] == [
        ("gate, 2.1", DEVICE), ("bus 1: pump, 7", DEVICE), ("bus 2: valve", DEVICE)]


def test_the_duration_goes_by_time_not_by_place(tmp_path):
    talk = udp(PORT, [ask("read 1", 1), ask("read 2", 2), ask("read 3", 3)])
    path = tmp_path / "talk.pcap"
    ot_talk.wrpcap(str(path), [talk[2], talk[0], talk[1]])
    result = analyze_port_protocol(path, "Toy", tcp_ports={PORT}, udp_ports={PORT}, reader=Toy(), show_status=False)
    assert (result.first_seen, result.last_seen, result.duration) == (T0, T0 + 2, 2.0)


def test_equal_rows_stand_in_the_order_of_their_names(tmp_path):
    result = read(tmp_path, tcp(PORT, [ask(f"{word} 1", number) for number, word in enumerate(("beta", "alpha", "gamma"))]))
    assert [row.name for row in result.operations] == ["alpha", "beta", "gamma"]
    assert result.commands == Counter({"alpha": 1, "beta": 1, "gamma": 1})
