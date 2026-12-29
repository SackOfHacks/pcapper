"""--mqtt: who connects to a broker, what is published, and who listens."""

from __future__ import annotations

import struct

import pytest
from ot_talk import (
    CLIENT,
    DEVICE,
    OTHER,
    asked,
    done,
    mqtt,
    mqtt_connect,
    mqtt_connected,
    mqtt_publish,
    mqtt_subscribe,
    mqtt_subscribed,
    save,
    tcp,
    told,
)

from pcapper import mqtt as module
from pcapper.creds import analyze_creds
from pcapper.mqtt import analyze_mqtt, matches
from pcapper.reporting import render_mqtt_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.threats import analyze_threats

_PROGRAM = b"\x7fELF" + bytes(96)
_HELLO = [mqtt_connect(), mqtt_connected()]


def _read(folder, *said, name: str = "talk.pcap", **how):
    return analyze_mqtt(save(folder, tcp(1883, said, **how), name=name), show_status=False)


def test_who_publishes_and_who_gets_it(tmp_path) -> None:
    publisher = tcp(1883, [*_HELLO, mqtt_publish("line1/pump7/speed", b"72.5", retained=True), mqtt_publish("line1/pump7/speed", b"73.0")])
    listener = tcp(1883, [mqtt_connect("historian"), mqtt_connected(), mqtt_subscribe("line1/+/speed"), mqtt_subscribed(0),
                          mqtt_publish("line1/pump7/speed", b"72.5", side="d")], client=OTHER, sport=41_000)
    analysis = analyze_mqtt(save(tmp_path, publisher, listener), show_status=False)
    (topic,) = analysis.topics
    assert (topic.topic, topic.messages, topic.bytes, topic.retained_count) == ("line1/pump7/speed", 2, 8, 1)
    assert dict(topic.publishers) == {CLIENT: 2} and dict(topic.receivers) == {OTHER: 1} and dict(topic.said) == {"72.5": 2, "73.0": 1}
    assert [(row.client, row.client_id, row.version, row.attempt_count, row.refused_count) for row in analysis.clients] == [
        (CLIENT, "pump-7", "3.1.1", 1, 0), (OTHER, "historian", "3.1.1", 1, 0)]
    assert [(row.client, row.topics, row.attempt_count) for row in analysis.subscriptions] == [(OTHER, "line1/+/speed", 1)]
    assert asked(analysis) == {"Connect": ("setup", 2, 0, 0), "Publish": ("other", 2, 0, 0), "Subscribe": ("read", 1, 0, 0)}
    assert not analysis.anomalies and not analysis.actions  # what a message does is up to who gets it


@pytest.mark.parametrize("topics, code, expected", [
    ("#", 0, ("MEDIUM", "All topics subscribed to over MQTT")), ("+/#", 1, ("MEDIUM", "All topics subscribed to over MQTT")),
    ("$share/spies/#", 0, ("MEDIUM", "All topics subscribed to over MQTT")), ("#", 0x80, ("LOW", "All topics subscribed to over MQTT refused")),
    ("$SYS/#", 0, ("LOW", "Broker status subscribed to over MQTT")), ("line1/#", 0, None),
])
def test_what_a_subscription_is_worth(tmp_path, topics, code, expected) -> None:
    analysis = _read(tmp_path, *_HELLO, mqtt_subscribe(topics), mqtt_subscribed(code))
    assert told(analysis) == ([(*expected, CLIENT, DEVICE)] if expected else [])
    assert analysis.subscriptions[0].refused_count == (code == 0x80)


def test_which_topics_a_subscription_covers() -> None:
    for topics, topic, expected in (("#", "a/b", True), ("a/+/c", "a/b/c", True), ("a/+", "a/b/c", False), ("a/#", "a", True),
                                    ("#", "$SYS/uptime", False),
                                    ("$SYS/#", "$SYS/uptime", True), ("$share/group/a/b", "a/b", True), ("a/b", "a", False)):
        assert matches(topics, topic) is expected, (topics, topic)


def test_logons(tmp_path) -> None:
    tries = [tcp(1883, [mqtt_connect("scan", "admin", f"made-up{number}"), mqtt_connected(5)], sport=40_000 + number, at=1_600_000_000.0
                 + 10 * number)
             for number in range(10)]
    path = save(tmp_path, *tries, tcp(1883, [mqtt_connect("scan", "admin", "made-up-right"), mqtt_connected()], sport=42_000, at=1_600_000_200.0))
    analysis = analyze_mqtt(path, show_status=False)
    assert told(analysis) == [("CRITICAL", "MQTT password guessing, one accepted", CLIENT, DEVICE)]
    assert [(row.user, row.attempt_count, row.refused_count) for row in analysis.clients] == [("admin", 11, 10)]
    assert "made-up" not in repr(analysis)
    threats = [(row["source"], row["summary"]) for row in analyze_threats(path, show_status=False).detections]
    assert threats.count(("MQTT", "MQTT password guessing, one accepted")) == 1 and all(source != "Credentials" or "guess" not in title for source,
        title in threats)


def test_what_the_credentials_report_gets(tmp_path) -> None:
    raw = mqtt_connect("dev001", "sensor01", "made-up", will="line1/dev001/state")[1]
    assert module.credentials(raw) == [("MQTT CONNECT Credentials", "sensor01", "made-up", "CONNECT client id 'dev001' username/password")]
    assert not module.credentials(mqtt_connect("dev001")[1]) and not module.credentials(b"\x10\x05junk") and not module.credentials(b"")
    path = save(tmp_path, tcp(1883, [mqtt_connect("dev001", "sensor01", "made-up"), mqtt_connected()]))
    (finding,) = [row for row in analyze_creds(path, show_status=False).detections if row["severity"] == "high"]
    assert not finding.get("from") and not analyze_mqtt(path, show_status=False).anomalies  # told there, not here


def test_messages_that_ask_for_an_answer(tmp_path) -> None:
    said = [mqtt_connect(level=5), mqtt_connected(level=5), mqtt_publish("a", b"1", quality=1, number=7, level=5), ("d", mqtt(4, b"\0\7")),
            mqtt_publish("a", b"2", quality=1, number=8, level=5), ("d", mqtt(4, b"\0\x08\x87")),
            mqtt_publish("a", b"3", quality=2, number=9, level=5), ("d", mqtt(5, b"\0\x09")), ("c", mqtt(6, b"\0\x09", 2)), ("d", mqtt(7, b"\0\x09")),
            mqtt_publish("a", b"4", quality=1, number=10, level=5)]
    analysis = _read(tmp_path, *said)
    assert asked(analysis)["Publish"] == ("other", 4, 1, 1)
    assert next(row for row in analysis.operations if row.name == "Publish").refusals == {"not authorized": 1}


def test_a_topic_by_its_number(tmp_path) -> None:
    said = [mqtt_connect(level=5), mqtt_connected(level=5), mqtt_publish("line1/speed", b"1", alias=3, level=5),
            mqtt_publish("", b"2", alias=3, level=5)]
    assert [(row.topic, row.messages) for row in _read(tmp_path, *said).topics] == [("line1/speed", 2)]


def _metric(name: str, value: bytes) -> bytes:
    body = b"\x0a" + bytes((len(name),)) + name.encode() + value
    return b"\x12" + bytes((len(body),)) + body


def test_a_command_by_sparkplug(tmp_path) -> None:
    payload = b"\x08\x05" + _metric("Speed", b"\x65" + struct.pack("<f", 72.5)) + _metric("Run", b"\x70\x01") + _metric("Step", b"\x50\x07")
    analysis = _read(tmp_path, *_HELLO, mqtt_publish("spBv1.0/plant/DCMD/edge1/pump7", payload),
                     mqtt_publish("spBv1.0/plant/DDATA/edge1/pump7", payload))
    assert done(analysis) == [("Command sent", "plant/edge1/pump7 Speed: 72.5, Run: on, Step: 7", "sent (no answer asked for)")]
    assert told(analysis) == [("MEDIUM", "Commands sent over MQTT", CLIENT, DEVICE)]
    assert asked(analysis)["Sparkplug command"] == ("write", 1, 0, 0)


def test_a_program_in_a_message_is_told_once(tmp_path) -> None:
    sender = tcp(1883, [*_HELLO, mqtt_publish("update/edge1", _PROGRAM)])
    listener = tcp(1883, [mqtt_connect("edge1"), mqtt_connected(), mqtt_publish("update/edge1", _PROGRAM, side="d")], client=OTHER, sport=41_000,
                   at=1_600_000_010.0)
    analysis = analyze_mqtt(save(tmp_path, sender, listener), show_status=False)
    assert told(analysis) == [("HIGH", "Program sent over MQTT", CLIENT, DEVICE)]
    assert done(analysis)[0][:2] == ("Program sent", "update/edge1: ELF, 100 bytes")
    only = analyze_mqtt(save(tmp_path, listener, name="only.pcap"), show_status=False)
    assert told(only) == [("HIGH", "Program sent over MQTT", DEVICE, OTHER)]  # nobody saw who published it
    script = _read(tmp_path, *_HELLO, mqtt_publish("run", b"#!/bin/sh\n" + b"echo made up\n" * 8), name="script.pcap")
    assert told(script) == [("MEDIUM", "Script sent over MQTT", CLIENT, DEVICE)]


def test_one_name_for_two_clients(tmp_path) -> None:
    path = save(tmp_path, tcp(1883, _HELLO), tcp(1883, _HELLO, client=OTHER, sport=41_000, at=1_600_000_060.0))
    (finding,) = analyze_mqtt(path, show_status=False).anomalies
    assert (finding.severity, finding.title, finding.dst) == ("LOW", "Client ID used by several hosts over MQTT", DEVICE)
    assert [host for host, _count in finding.top_sources] == [CLIENT, OTHER]


def test_a_broker_on_the_internet_and_a_client_from_there(tmp_path) -> None:
    out = _read(tmp_path, *_HELLO, device="93.184.216.34")
    assert told(out) == [("MEDIUM", "MQTT broker on the internet", CLIENT, "93.184.216.34")]
    inside = _read(tmp_path, *_HELLO, client="93.184.216.34", name="in.pcap")
    assert told(inside) == [("HIGH", "MQTT exposure to a public IP", "93.184.216.34", DEVICE)]


def test_what_the_broker_says_it_is(tmp_path) -> None:
    analysis = _read(tmp_path, *_HELLO, mqtt_publish("$SYS/broker/version", b"mosquitto version 2.0.18", side="d", retained=True))
    assert [(item.kind, item.detail, item.src) for item in analysis.artifacts] == [("device", "mosquitto version 2.0.18", DEVICE)]


def test_what_is_no_mqtt(tmp_path) -> None:
    tls = b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03" + bytes(41)
    sealed = analyze_mqtt(save(tmp_path, tcp(8883, [("c", tls), ("d", b"\x16\x03\x03\x00\x04\x0e\x00\x00\x00")])), show_status=False)
    assert not sealed.operations and not sealed.anomalies and "encrypted (TLS)" in sealed.errors[0]
    for name, raw in (("flags.pcap", b"\x15\x02ab"), ("length.pcap", b"\xc0\x05hello"), ("long.pcap", b"\x30\x80\x80\x80\x80\x01")):
        assert not _read(tmp_path, ("c", raw), name=name).operations
    assert "Damaged message" in _read(tmp_path, *_HELLO, ("c", mqtt(8, b"\0\1\0\x20abc", 2)), name="cut.pcap").commands


def test_more_topics_than_are_kept(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(module._Reader, "MOST", 2)
    analysis = _read(tmp_path, *_HELLO, *[mqtt_publish(f"t{number}", b"1") for number in range(5)])
    assert len(analysis.topics) == 2 and "PCAPPER_MAX_MQTT_TOPICS" in analysis.errors[0]


def test_the_report_alone_and_merged(tmp_path) -> None:
    first = _read(tmp_path, *_HELLO, mqtt_publish("line1/speed", b"72.5"), mqtt_subscribe("#"), mqtt_subscribed(0), name="first.pcap")
    second = _read(tmp_path, *_HELLO, mqtt_publish("line1/speed", b"80.0"), name="second.pcap")
    text = render_mqtt_summary(first)
    for piece in ("All topics subscribed to over MQTT", "line1/speed", "pump-7", "T0802", "1 client -> 1 device"):
        assert piece in text
    merged = merge_generic_rollup_summaries([first, second])
    assert [(row.topic, row.messages, sorted(row.said)) for row in merged.topics] == [("line1/speed", 2, ["72.5", "80.0"])]
    assert [(row.client_id, row.attempt_count) for row in merged.clients] == [("pump-7", 2)]
    assert "line1/speed" in render_mqtt_summary(merged)
