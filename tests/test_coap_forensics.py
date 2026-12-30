"""--coap: which resources of small devices were read, written or deleted,
and what the device answered."""

from __future__ import annotations

from ot_talk import CLIENT, DEVICE, OTHER, asked, coap, done, save, told, udp

from pcapper import coap as module
from pcapper.coap import analyze_coap, parse
from pcapper.reporting import render_coap_summary
from pcapper.rollup import merge_generic_rollup_summaries

PORT = 5683


def _read(folder, *said: tuple[str, bytes], name: str = "talk.pcap", port: int = PORT, **how):
    return analyze_coap(save(folder, udp(port, said, **how), name=name), show_status=False)


def test_a_resource_read_written_and_deleted(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", coap(0.01, "/room/temp")), ("d", coap(2.05, payload=b"21.5", kind=2)),
                     ("c", coap(0.03, "/light", b"on", number=2)),
                     ("d", coap(2.04, kind=2, number=2)), ("c", coap(0.04, "/rule/7", number=3)), ("d", coap(4.03, kind=2, number=3)))
    assert done(analysis) == [("Resource written", "/light: on", "accepted"), ("Resource deleted", "/rule/7", "refused (forbidden)")]
    assert told(analysis) == [("MEDIUM", "Resources written over CoAP", CLIENT, DEVICE), ("LOW", "Resources deleted over CoAP refused", CLIENT,
        DEVICE)]
    assert analysis.anomalies[0].attack == "T0836" and analysis.targets[f"{DEVICE} /light"] == 1
    assert asked(analysis) == {"GET": ("read", 1, 0, 0), "PUT": ("write", 1, 0, 0), "DELETE": ("control", 1, 1, 0)}
    assert {row.resource: (dict(row.methods), row.refused_count, list(row.said)) for row in analysis.resources} == {
        "/room/temp": ({"GET": 1}, 0, ["21.5"]), "/light": ({"PUT": 1}, 0, ["on"]), "/rule/7": ({"DELETE": 1}, 1, [])}
    text = render_coap_summary(analysis)
    assert "/room/temp" in text and "21.5" in text


def test_an_answer_that_comes_later_and_a_question_sent_again(tmp_path) -> None:
    ask = coap(0.01, "/slow")
    analysis = _read(tmp_path, ("c", ask), ("c", ask), ("d", b"\x60\0\0\1"), ("d", coap(2.05, payload=b"7", number=900)), ("c", b"\x60\0\3\x84"))
    assert asked(analysis) == {"GET": ("read", 1, 0, 0)}
    assert dict(analysis.commands) == {"GET": 1, "Sent again": 1, "Acknowledged": 2, "GET (answer)": 1}


def test_a_resource_that_is_observed(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", coap(0.01, "/level", observe=0)), ("d", coap(2.05, payload=b"1", kind=2, observe=1)),
                     *[("d", coap(2.05, payload=str(n).encode(), number=n + 50, observe=n)) for n in (2, 3)])
    (row,) = analysis.resources
    assert (row.report_count, list(row.said)) == (2, ["1", "2", "3"]) and not analysis.anomalies


def test_what_nobody_can_know_of_a_post(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", coap(0.02, "/cmd", bytes(9), shape=60)), ("d", coap(4.05, kind=2)))
    assert asked(analysis) == {"POST": ("other", 1, 1, 0)} and not analysis.anomalies and not analysis.actions
    assert parse(coap(0.02, "/cmd", bytes(9), shape=60)).content() == "CBOR, 9 bytes"


def test_clients_that_only_look(tmp_path) -> None:
    look = [("c", coap(0.01, "/.well-known/core")), ("d", coap(2.05, payload=b"</light>;rt=\"x\"", kind=2, shape=40))]
    path = save(tmp_path, udp(PORT, look), udp(PORT, look, device=OTHER))
    (finding,) = analyze_coap(path, show_status=False).anomalies
    assert (finding.severity, finding.title, finding.src, finding.dst, finding.attack) == ("MEDIUM", "CoAP devices identified", CLIENT, "", "T0888")
    assert not _read(tmp_path, *look, ("c", coap(0.01, "/light", number=5)), name="used.pcap").anomalies
    tried = [part for n in range(12) for part in (("c", coap(0.01, f"/p{n}", number=n + 1, token=bytes((n,)))),
                                                  ("d", coap(4.04, kind=2, number=n + 1, token=bytes((n,)))))]
    assert told(_read(tmp_path, *tried, name="tried.pcap")) == [("MEDIUM", "CoAP addresses tried in vain", CLIENT, DEVICE)]


def test_dtls_and_what_is_no_coap(tmp_path) -> None:
    sealed = _read(tmp_path, ("c", b"\x16\xfe\xfd" + bytes(30)), ("d", b"\x17\xfe\xfd" + bytes(30)), port=5684)
    assert sealed.errors == [f"2 packets between {CLIENT} and {DEVICE} not read: CoAP over DTLS is encrypted."] and not sealed.protocol_packets
    other = _read(tmp_path, ("c", b"\x12\x34\1\0\0\1"), ("d", b"something else"), name="other.pcap")
    assert not other.protocol_packets and not other.anomalies
    for damaged in (b"\x49\1" + bytes(11), b"\x40\1\0\1\xf1", b"\x40\1\0\1\x1d", b"\x40\xff\0\1", b"\x40\1"):
        assert parse(damaged) is None


def test_merged_and_many(tmp_path, monkeypatch) -> None:
    said = ("c", coap(0.01, "/a")), ("d", coap(2.05, payload=b"1", kind=2)), ("c", coap(0.01, "/b", number=2)), ("d",
        coap(2.05, payload=b"2", kind=2, number=2))
    first = _read(tmp_path, *said)
    merged = merge_generic_rollup_summaries([first, _read(tmp_path, *said, name="more.pcap", client=OTHER)])
    assert [(row.resource, row.methods["GET"], sorted(row.clients)) for row in merged.resources] == [("/a", 2, [CLIENT, OTHER]),
        ("/b", 2, [CLIENT, OTHER])]
    monkeypatch.setattr(module, "_MOST", 1)
    assert "PCAPPER_MAX_COAP_RESOURCES" in _read(tmp_path, *said, name="many.pcap").errors[0]
