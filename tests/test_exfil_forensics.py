"""--exfil: what each host sends to servers outside, over what and how much, and
which of it is unusual."""

from __future__ import annotations

import io
import zipfile

import pytest
from dns_talk import A, message
from make_fixtures import _client_hello
from ot_talk import save, tcp, udp

import pcapper.data_flows as data_flows
from pcapper.data_flows import analyze_data_flows
from pcapper.exfil import analyze_exfil
from pcapper.reporting import render_exfil_summary
from pcapper.utils import clear_analysis_memo

HOST, SERVER, OTHER, INSIDE = "10.0.0.5", "93.184.216.34", "151.101.1.69", "10.0.0.9"
KB, MB = 1 << 10, 1 << 20
SEALED = b"\x0c\x00\x0f\x0a\x91\x8b" + bytes(range(1, 251)) * 236  # 59,006 bytes that no protocol begins with


def _analyze(tmp_path, *talks, name="talk.pcap"):
    return analyze_exfil(save(tmp_path, *talks, name=name), show_status=False)


def _found(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst"), item.get("attack")) for item in summary.detections]


def _upload(size, port, opening=b"", *, back=b"ok", chunk=SEALED, **how):
    """A client that says ``opening`` and then ``size`` bytes, and gets ``back``."""
    pieces = [chunk[:size - at] for at in range(0, size, len(chunk))]
    return tcp(port, [("c", opening + pieces[0])] + [("c", piece) for piece in pieces[1:]] + ([("d", back)] if back else []),
               **{"client": HOST, "device": SERVER, **how})


def _post(size, host, uri="/gate", **how):
    head = f"POST {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\nContent-Length: {size}\r\n\r\n".encode()
    return _upload(size, how.pop("port", 80), head, back=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", **how)


def _named(name, address, client=HOST, at=1_599_999_000.0):
    return udp(53, [("c", message(7, [(name, A)])), ("d", message(7, [(name, A)], [(name, A, address)], reply=True))], client=client, device="10.0.0.53", at=at)


def _sealed(size, name, **how):
    """A TLS hello and records of application data."""
    records = b"".join(b"\x17\x03\x03\x3f\xfb" + SEALED[:0x3FFB] for _n in range(3))
    hello = _client_hello(sni=name, alpn=[], ciphers=[0x1301, 0xC02F], versions=[0x0304, 0x0303], seed=3)
    return tcp(443, [("c", hello)] + [("c", records)] * -(-size // len(records)) + [("d", b"\x17\x03\x03\x00\x30" + bytes(range(48)))],
               **{"client": HOST, "device": SERVER, **how})


def test_much_data_in_no_known_protocol(tmp_path) -> None:
    summary = _analyze(tmp_path, _named("drop.example", SERVER), _upload(2 * MB, 80))
    assert _found(summary) == [("high", "Large upload to a public server", HOST, SERVER, "T1048")]
    (finding,) = summary.detections
    assert finding["details"] == "2.00 MB over TCP port 80 to drop.example in 36.0 s, 2 B back, 100% of all it sends out; no protocol known here"
    assert finding["packet"] == 6  # behind the lookup and the handshake
    (row,) = summary.outbound
    assert (row.client_bytes, row.server_bytes, row.connection_count, row.name) == (2 * MB, 2, 1, "drop.example")
    assert summary.sent_by == {HOST: 2 * MB} and summary.received_by == {HOST: 2}


def test_on_an_unusual_port_it_weighs_less(tmp_path) -> None:
    assert _found(_analyze(tmp_path, _upload(2 * MB, 20640))) == [("warning", "Large upload to a public server", HOST, SERVER, "T1048")]
    assert _found(_analyze(tmp_path, _upload(100 * KB, 20640), name="b.pcap")) == [("warning", "Upload in an unknown protocol", HOST, SERVER, "T1048")]
    assert not _analyze(tmp_path, _upload(30 * KB, 20640), name="c.pcap").detections


def test_nothing_unknown_is_claimed_without_the_beginning(tmp_path) -> None:
    summary = _analyze(tmp_path, _upload(100 * KB, 20640, opened=False))
    assert not summary.detections and summary.outbound[0].client_bytes == 100 * KB


def test_as_much_back_is_no_upload(tmp_path) -> None:
    talk = tcp(20640, [piece for _n in range(20) for piece in (("c", SEALED), ("d", SEALED[:30_000]))], client=HOST, device=SERVER)
    summary = _analyze(tmp_path, talk)
    assert not summary.detections
    assert (summary.outbound[0].client_bytes, summary.outbound[0].server_bytes) == (20 * len(SEALED), 600_000)


def test_a_request_for_a_bare_address(tmp_path) -> None:
    summary = _analyze(tmp_path, _post(100 * KB, SERVER))
    assert _found(summary) == [("warning", "Upload to a bare address", HOST, SERVER, "T1048.003")]
    (finding,) = summary.detections
    assert "over HTTP in" in finding["details"] and finding["details"].endswith("asked for by its address, not by a name")
    assert any(line.startswith("POST of 100.00 KB to 93.184.216.34/gate, application/octet-stream") for line in finding["evidence"])
    assert _found(_analyze(tmp_path, _post(2 * MB, SERVER + ":8080", port=8080), name="b.pcap"))[0][:2] == ("high", "Large upload to a public server")


def test_clear_http_to_one_and_to_many(tmp_path) -> None:
    assert _found(_analyze(tmp_path, _post(60 * KB, "a.example"))) == [("low", "Upload over clear HTTP", HOST, SERVER, None)]
    talks = [_post(60 * KB, f"c{n}.example", device=f"93.184.216.{n}", sport=40_000 + n) for n in range(4)]
    (finding,) = _analyze(tmp_path, *talks, name="b.pcap").detections
    assert (finding["severity"], finding["summary"], finding["attack"]) == ("warning", "Upload over clear HTTP", "T1048.003")
    assert finding["details"].startswith("240.") and " to 4 servers, the most: 60." in finding["details"]
    assert len(finding["top_destinations"]) == 4 and "dst" not in finding


def test_many_small_requests_are_no_upload(tmp_path) -> None:
    ask = b"GET /pixel.gif HTTP/1.1\r\nHost: a.example\r\nCookie: " + b"k" * 900 + b"\r\n\r\n"
    talk = tcp(80, [piece for _n in range(80) for piece in (("c", ask), ("d", b"HTTP/1.1 304 Not Modified\r\n\r\n"))], client=HOST, device=SERVER)
    summary = _analyze(tmp_path, talk)
    assert summary.outbound[0].client_bytes > 70 * KB and not summary.detections


def test_knocks_are_no_upload_but_a_trickle_is(tmp_path) -> None:
    knocks = [tcp(9999, [("c", b"\x0c\x00" + bytes(40))], client=HOST, device=SERVER, sport=20_000 + n) for n in range(1500)]
    assert not _analyze(tmp_path, *knocks).detections
    trickle = tcp(9999, [piece for _n in range(400) for piece in (("c", b"\x0c\x00" + bytes(300)), ("d", b"\1"))], client=HOST, device=SERVER)
    assert [item["summary"] for item in _analyze(tmp_path, trickle, name="b.pcap").detections] == ["Upload in an unknown protocol"]


def test_tls_uploads_by_name_and_share(tmp_path) -> None:
    summary = _analyze(tmp_path, _sealed(2 * MB, "files.example"))
    assert _found(summary) == [("warning", "Large upload to a public server", HOST, SERVER, "T1048.002")]
    assert " over HTTPS to files.example in " in summary.detections[0]["details"]
    mostly_elsewhere = _sealed(5 * MB, "www.microsoft.com", device=OTHER, sport=41_000)
    summary = _analyze(tmp_path, _sealed(2 * MB, "files.example"), mostly_elsewhere, name="b.pcap")
    assert _found(summary) == [("low", "Large upload to a public server", HOST, SERVER, None)]  # the vendor's own servers are left out
    assert "29% of all it sends out" in summary.detections[0]["details"]


@pytest.mark.parametrize(("name", "technique"), [("content.dropboxapi.com", "T1567.002"), ("pastebin.com", "T1567.003"), ("discord.com", "T1567.004")])
def test_services_where_anybody_leaves_files(tmp_path, name, technique) -> None:
    summary = _analyze(tmp_path, _sealed(2 * MB, name))
    assert _found(summary) == [("warning", "Upload to a file-sharing service", HOST, SERVER, technique)]


def test_a_server_without_a_name(tmp_path) -> None:
    summary = _analyze(tmp_path, _sealed(200 * KB, None))
    assert _found(summary) == [("low", "Upload to a server without a name", HOST, SERVER, None)]


def test_what_goes_through_the_proxy_leaves_too(tmp_path) -> None:
    head = b"POST http://drop.example.com/in HTTP/1.1\r\nHost: drop.example.com\r\nContent-Length: 102400\r\n\r\n"
    summary = _analyze(tmp_path, _upload(100 * KB, 3128, head, device=INSIDE, back=b"HTTP/1.1 200 OK\r\n\r\n"))
    (row,) = summary.outbound
    assert (row.server, row.protocol, row.name) == (INSIDE, "HTTP through a proxy", "drop.example.com")
    assert _found(summary) == [("low", "Upload over clear HTTP", HOST, INSIDE, None)]
    inside = _analyze(tmp_path, _upload(100 * KB, 3128, head.replace(b"drop.example.com", b"wiki.corp"), device=INSIDE), name="b.pcap")
    assert not inside.outbound and len(inside.internal) == 1


def test_the_networks_own_servers_and_inside_transfers_are_only_listed(tmp_path) -> None:
    handed_out = tcp(80, [("c", b"GET /all HTTP/1.1\r\nHost: x\r\n\r\n")] + [("d", SEALED)] * 30, client=SERVER, device=INSIDE)
    backup = _upload(3 * MB, 9000, device=INSIDE, sport=42_000)
    summary = _analyze(tmp_path, handed_out, backup)
    assert not summary.detections and not summary.outbound
    assert [(row.client, row.server, row.server_bytes) for row in summary.served] == [(SERVER, INSIDE, 30 * len(SEALED))]
    assert [(row.client, row.server, row.client_bytes) for row in summary.internal] == [(HOST, INSIDE, 3 * MB)]


def test_ftp_uploads_are_told_by_the_ftp_report(tmp_path) -> None:
    control = tcp(21, [("d", b"220 ready\r\n"), ("c", b"USER a\r\n"), ("d", b"230 in\r\n"), ("c", b"STOR all.bin\r\n"), ("d", b"150 go\r\n")],
                  client=HOST, device=SERVER)
    dialled = tcp(50_010, [("d", SEALED)] * 20, client=SERVER, device=HOST, sport=20, at=1_600_000_010.0)
    summary = _analyze(tmp_path, control, dialled)
    (finding,) = summary.detections
    assert (finding["summary"], finding["src"], finding["dst"], finding["from"]) == ("Large upload to a public server", HOST, SERVER, "FTP")
    assert " over FTP data " in finding["details"]
    assert [row.client_bytes for row in summary.outbound if row.protocol == "FTP data"] == [20 * len(SEALED)]


def test_calls_and_lookups_are_no_uploads(tmp_path) -> None:
    call = udp(17_000, [("c", b"\x80\x00" + n.to_bytes(2, "big") + bytes(4) + b"\x11\x22\x33\x44" + b"\x55" * 1200) for n in range(1000)],
               client=HOST, device=SERVER, sport=16_000)
    lookups = [udp(53, [("c", b"\1\2" + bytes(1300))], client=HOST, device=OTHER, sport=20_000 + n) for n in range(60)]
    summary = _analyze(tmp_path, call, *lookups)
    assert not summary.detections
    assert {(row.protocol, row.connection_count) for row in summary.outbound} == {("RTP on port 17000", 1), ("DNS", 60)}


def _archive(name="report.xlsx"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as box:
        box.writestr(name, b"made-up figures " * 40)
    return out.getvalue()


def test_files_that_left(tmp_path) -> None:
    content = _archive()
    body = (b'--b\r\nContent-Disposition: form-data; name="f"; filename="figures.zip"\r\nContent-Type: application/zip\r\n\r\n' + content + b"\r\n--b--\r\n")
    head = b"POST /up HTTP/1.1\r\nHost: share.example\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: %d\r\n\r\n" % len(body)
    talk = tcp(80, [("c", head + body), ("d", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")], client=HOST, device=SERVER)
    summary = _analyze(tmp_path, talk)
    (sent,) = summary.files
    assert (sent.client, sent.server, sent.filename, sent.size_bytes, sent.file_type) == (HOST, SERVER, "figures.zip", len(content), "ZIP/Office")
    (finding,) = summary.detections
    assert (finding["severity"], finding["summary"], finding["attack"]) == ("warning", "Files sent to a public server", "T1048.003")
    assert finding["details"] == f"figures.zip ({len(content)} B) over HTTP to share.example"
    assert finding["evidence"][0].startswith("figures.zip: ZIP/Office, ") and "sha256 " in finding["evidence"][0]


def test_repeated_segments_count_once_and_gaps_count(tmp_path) -> None:
    talk = _upload(3 * len(SEALED), 9999)
    repeated = [talk[at].copy() for at in (3, 4)]
    for packet in repeated:
        packet.time = talk[5].time + 0.5
    summary = _analyze(tmp_path, talk, repeated)
    assert summary.outbound[0].client_bytes == 3 * len(SEALED)
    for gone in (3, 4):  # the capture misses the first or the second of three segments
        lost = _upload(3 * len(SEALED), 9999)
        del lost[gone]
        assert _analyze(tmp_path, lost, name=f"lost{gone}.pcap").outbound[0].client_bytes == 3 * len(SEALED)
    mixed = _upload(3 * len(SEALED), 9999, opened=False)
    mixed[0].time, mixed[1].time = mixed[1].time, mixed[0].time  # the first one is overtaken
    assert _analyze(tmp_path, mixed, name="mixed.pcap").outbound[0].client_bytes == 3 * len(SEALED)


def test_a_server_whose_address_ends_in_255(tmp_path) -> None:
    summary = _analyze(tmp_path, _upload(100 * KB, 20640, device="93.184.216.255"))
    assert [row.server for row in summary.outbound] == ["93.184.216.255"]


def test_data_that_scapy_reads_further_counts(tmp_path) -> None:
    """Behind ports 53, 88 and 2000 scapy finds a layer of its own."""
    summary = _analyze(tmp_path, *(_upload(100 * KB, port, sport=40_000 + port) for port in (53, 88, 2000)))
    assert {(row.server_port, row.client_bytes) for row in summary.outbound} == {(53, 100 * KB), (88, 100 * KB), (2000, 100 * KB)}


def test_a_one_sided_capture(tmp_path) -> None:
    talk = [packet for packet in _sealed(2 * MB, "files.example") if packet["IP"].src == HOST]
    (finding,) = _analyze(tmp_path, talk).detections
    assert (finding["severity"], finding["summary"]) == ("low", "Large upload to a public server")
    assert finding["details"].endswith("the server's side is not in the capture")


def test_connections_beyond_the_limit_still_count(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(data_flows, "MAX_CONNECTIONS", 2)
    clear_analysis_memo()
    talks = [_upload(1000, 9999, sport=40_000 + n) for n in range(5)]
    summary = _analyze(tmp_path, *talks)
    assert sum(row.client_bytes for row in summary.outbound) == 5000
    assert any("PCAPPER_MAX_DATA_FLOWS" in error for error in summary.errors)
    clear_analysis_memo()


def test_who_is_the_client(tmp_path) -> None:
    """The one who dials; without that, the ports; without these, who speaks first."""
    dialled = tcp(40_001, [("c", b"x" * 100), ("d", b"y" * 50)], client=HOST, device=SERVER, sport=443)
    ports = tcp(443, [("d", b"y" * 50), ("c", b"x" * 100)], client=HOST, device=OTHER, sport=50_000, opened=False)
    first = tcp(50_001, [("c", b"x" * 100), ("d", b"y" * 50)], client=HOST, device="151.101.1.70", sport=50_000, opened=False)
    flows = analyze_data_flows(save(tmp_path, dialled, ports, first), show_status=False)
    assert {(talk.client, talk.server, talk.port, talk.sent, talk.received) for talk in flows.talks} == {
        (HOST, SERVER, 40_001, 100, 50), (HOST, OTHER, 443, 100, 50), (HOST, "151.101.1.70", 50_001, 100, 50)}


def test_the_report(tmp_path) -> None:
    text = render_exfil_summary(_analyze(tmp_path, _named("drop.example", SERVER), _upload(2 * MB, 80), _upload(3 * MB, 9000, device=INSIDE, sport=42_000)))
    for piece in ("HIGH      1 finding · data left the network in a way to investigate", "2.00 MB sent to 1 server outside, 2 B back", "Sent to servers outside",
                  "drop.example", "TCP port 80", "-v adds  between hosts of the network", "--timeline -ip 10.0.0.5"):
        assert piece in text, piece
    assert "3.00 MB" not in text
    quiet = render_exfil_summary(_analyze(tmp_path, _upload(3 * MB, 9000, device=INSIDE), name="b.pcap"))
    assert "no traffic with a server outside in this capture" in quiet
