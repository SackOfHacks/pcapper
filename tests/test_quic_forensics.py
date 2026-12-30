"""--quic: connections proven by the seal of their first packet, on any port,
with the server's name, the application and what became of them.

On real captures (Chromium, curl, Firefox, quic-go, Google's own versions) the
names, applications and fingerprints were compared with Wireshark 4.6's."""

from __future__ import annotations

import pytest
from ot_talk import save, udp
from quic_talk import FIRST_ID, SERVER_SIDE, answers, asks, crypto, hello, initial, long_header

import pcapper.quic as quic
from pcapper import quic_wire as wire
from pcapper.quic import analyze_quic
from pcapper.reporting import render_quic_summary
from pcapper.utils import clear_analysis_memo

HOST, SERVER, INSIDE = "10.0.0.5", "93.184.216.34", "10.0.0.9"
SHORT = b"\x41" + bytes(range(60))  # a packet of data: nothing of it can be read


def _talk(*said, port=443, server=SERVER, **how):
    return udp(port, said, client=HOST, device=server, **how)


def _analyze(tmp_path, *talks, name="quic.pcap"):
    return analyze_quic(save(tmp_path, *talks, name=name), show_status=False)


def _found(summary):
    return [(item["severity"], item["summary"], item["src"], item["dst"], item.get("attack")) for item in summary.detections]


def test_initial_keys_match_the_rfcs() -> None:
    """RFC 9001, appendix A.1, and RFC 9369, appendix A.1."""
    assert [part.hex() for part in wire.initial_keys(wire.V1, FIRST_ID)] == [
        "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"]
    assert [part.hex() for part in wire.initial_keys(wire.V1, FIRST_ID, SERVER_SIDE)] == [
        "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"]
    assert [part.hex() for part in wire.initial_keys(wire.V2, FIRST_ID)] == [
        "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"]


def test_a_connection_with_its_name(tmp_path) -> None:
    summary = _analyze(tmp_path, _talk(("c", asks("www.example.org")), ("d", answers()), ("c", SHORT), ("d", SHORT)))
    (row,) = summary.connections
    assert (row["client"], row["server"], row["server_port"], row["sni"], row["alpn"], row["version"], row["outcome"]) == (
        HOST, SERVER, 443, "www.example.org", ["h3"], "v1", "answered")
    assert str(row["ja4"]).startswith("q13d0306h3_")  # q for QUIC; 3 ciphers, 6 extensions
    assert (row["client_packets"], row["server_packets"], row["client_bytes"]) == (2, 2, len(asks("www.example.org")) + len(SHORT))
    assert (summary.quic_packets, summary.total_packets, summary.unproven_packets) == (4, 4, 0)
    assert not summary.detections  # a named site is what browsers send


def test_a_hello_in_pieces_and_out_of_order(tmp_path) -> None:
    message = hello("cdn.example.net", ["h3", "h3-29"])
    first = initial(b"\0" * 5 + crypto(200, message[200:240]) + b"\x01" + crypto(240, message[240:]))
    (row,) = _analyze(tmp_path, _talk(("c", first), ("c", initial(crypto(0, message[:200]), 1)))).connections
    assert (row["sni"], row["alpn"]) == ("cdn.example.net", ["h3", "h3-29"])
    (row,) = _analyze(tmp_path, _talk(("c", initial(crypto(len(message), message)))), name="gap.pcap").connections
    assert not row["sni"]  # what stands behind a gap is not the beginning


@pytest.mark.parametrize(("version", "name"), [
    (wire.V1, "v1"), (wire.V2, "v2"), (0xFF00001D, "draft-29"), (0xFF00001B, "draft-27"), (0xFACEB002, "Facebook's faceb002"),
    (0x51303530, "Google's Q050"), (0x54303531, "Google's T051"),
])
def test_versions(tmp_path, version, name) -> None:
    (row,) = _analyze(tmp_path, _talk(("c", asks("a.example.org", version=version)))).connections
    assert (row["version"], row["sni"], row["outcome"]) == (name, "a.example.org", "no answer")


def test_the_seal_proves_it_on_any_port(tmp_path) -> None:
    good, broken = asks("a.example.org"), bytearray(asks("a.example.org"))
    broken[600] ^= 1
    summary = _analyze(tmp_path, _talk(("c", good), port=9999), _talk(("c", bytes(broken)), sport=41_000), _talk(("c", SHORT), ("d", SHORT), sport=42_000))
    (row,) = summary.connections
    assert (row["server_port"], summary.quic_packets) == (9999, 1)
    assert summary.unproven_packets == 3  # on port 443, but nobody can tell
    assert not _analyze(tmp_path, _talk(("c", SHORT), port=9999), name="b.pcap").unproven_packets


@pytest.mark.parametrize(("reply", "outcome"), [
    (answers(), "answered"), (answers(b"\x1c\x02\0\0"), "ended by the server (connection refused)"),
    (answers(b"\x1c\x41\x28\0\0"), "ended by the server (handshake failure)"),
    (long_header(0, 0, bytes.fromhex("6b3343cf")), "other version asked for"), (b"\x01\x02\x03", "no answer"),
])
def test_what_became_of_it(tmp_path, reply, outcome) -> None:
    (row,) = _analyze(tmp_path, _talk(("c", asks("a.example.org")), ("d", reply))).connections
    assert row["outcome"] == outcome


def test_a_retry_is_the_same_connection(tmp_path) -> None:
    other = bytes.fromhex("0102030405060708")
    again = initial(crypto(0, hello("a.example.org", ["h3"])), 1, first_id=other, token=b"made-up")
    summary = _analyze(tmp_path, _talk(("c", asks("a.example.org")), ("d", long_header(3, wire.V1, b"made-up" + bytes(16), sender=other)), ("c", again),
                                       ("d", answers(first_id=other))))
    (row,) = summary.connections
    assert (row["outcome"], row["client_packets"], row["server_packets"]) == ("answered", 2, 2)


def test_googles_own_versions(tmp_path) -> None:
    name = b"video.example.org"
    chlo = b"CHLO\x02\0\0\0" + b"SNI\0" + len(name).to_bytes(4, "little") + b"VER\0" + (len(name) + 4).to_bytes(4, "little") + name + b"Q043"
    datagram = b"\x0d" + bytes(range(8)) + b"Q043" + b"\x01" + bytes(12) + b"\xa0\x01\x00\x04" + chlo
    (row,) = _analyze(tmp_path, _talk(("c", datagram.ljust(1350, b"\0")))).connections
    assert (row["version"], row["sni"]) == ("Google's Q043", "video.example.org")


def test_http3_without_a_name(tmp_path) -> None:
    talk = _talk(("c", asks(None)), ("d", answers()), ("c", SHORT))
    summary = _analyze(tmp_path, talk)
    assert _found(summary) == [("warning", "HTTP/3 to an address instead of a name", HOST, SERVER, None)]
    (finding,) = summary.detections
    assert finding["details"].startswith("port 443: the client asks for no server name, which browsers always do; 1 connection, ")
    assert finding["evidence"][0].startswith("JA4 q13i0305h3_") and finding["packet"] == 1
    assert _found(_analyze(tmp_path, talk[:1], name="b.pcap")) == [("low", "HTTP/3 to an address instead of a name", HOST, SERVER, None)]
    assert not _analyze(tmp_path, _talk(("c", asks(None)), ("d", answers()), server=INSIDE), name="c.pcap").detections


def test_an_unusual_port(tmp_path) -> None:
    nameless = _analyze(tmp_path, _talk(("c", asks(None, ["made-up"])), ("d", answers()), port=9999))
    assert _found(nameless) == [("warning", "QUIC on an unusual port", HOST, SERVER, "T1571")]
    assert nameless.detections[0]["details"].startswith("port 9999, made-up, no name asked for; ")
    named = _analyze(tmp_path, _talk(("c", asks("a.example.org")), ("d", answers()), port=9999), name="b.pcap")
    assert _found(named) == [("low", "QUIC on an unusual port", HOST, SERVER, None)]


def test_file_sharing_over_quic(tmp_path) -> None:
    summary = _analyze(tmp_path, _talk(("c", asks("files.example.org", ["smb"])), ("d", answers())))
    assert _found(summary) == [("warning", "File sharing with a public server over QUIC", HOST, SERVER, None)]


def test_more_connections_than_are_listed(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(quic, "MAX_QUIC_CONNECTIONS", 1)
    clear_analysis_memo()
    summary = _analyze(tmp_path, *(_talk(("c", asks("a.example.org")), sport=40_000 + n) for n in range(3)))
    assert len(summary.connections) == 1 and summary.quic_packets == 3
    assert summary.errors == ["Only the first 1 connections are listed, 2 more were seen (PCAPPER_MAX_QUIC_FLOWS)."]
    clear_analysis_memo()


def test_the_report(tmp_path) -> None:
    text = render_quic_summary(_analyze(tmp_path, _talk(("c", asks("www.example.org")), ("d", answers())),
                                        _talk(("c", asks(None)), ("d", answers()), server="151.101.1.69", sport=41_000)))
    for piece in ("MEDIUM    1 finding · QUIC connections to review", "2 connections · 1 client -> 2 servers · 4 packets", "HTTP/3 to an address instead of a name",
                  "www.example.org", "HTTP/3", "Client fingerprints", "-v adds"):
        assert piece in text, piece
    assert "no QUIC traffic in this capture" in render_quic_summary(_analyze(tmp_path, udp(53, [("c", bytes(40))]), name="b.pcap"))
