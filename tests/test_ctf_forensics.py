"""--ctf: a flag is found wherever a capture holds it, told once, with what it
was encoded in and where it stood."""

from __future__ import annotations

import base64
import codecs
import gzip
import io
import struct
import zipfile
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, T0, save, tcp, udp
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Padding, PcapNgWriter, Raw

from pcapper.ctf import _PARAM_VALUE_RE, CtfSummary, _iter_decode_candidates, analyze_ctf, flags_in
from pcapper.reporting import render_ctf_summary, set_verbose_output

FLAG = "picoCTF{n0t_tw1c3}"


def _read(path: Path) -> CtfSummary:
    return analyze_ctf(path, show_status=False)


def _found(path: Path) -> list[tuple[str, str, str]]:
    return [(hit.flag, hit.how, hit.where) for hit in _read(path).flags]


def _ether(count: int = 1) -> object:
    return Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09") / IP(src=CLIENT, dst=DEVICE, id=count)


def _timed(packets: list) -> list:
    for index, packet in enumerate(packets):
        packet.time = T0 + index
    return packets


def test_key_value_token_value_is_decoded() -> None:
    token = "d=" + base64.b64encode(b"picoCTF{b4s3_64_1n_ur1}").decode()
    found = [(value, chain) for value, chain in _iter_decode_candidates(token) if value == "picoCTF{b4s3_64_1n_ur1}"]
    assert found and found[0][1] == "raw -> param -> b64"


def test_base64_padding_is_not_a_key_value_pair() -> None:
    assert _PARAM_VALUE_RE.match("YWJjZA==") is None
    assert _PARAM_VALUE_RE.match("YWJj=") is None
    assert _PARAM_VALUE_RE.match("password=hunter2").group(1) == "hunter2"


def test_what_a_flag_looks_like() -> None:
    assert flags_in("x flag{abcd} y, HTB{x_y-z!}, DUCTF{four}, vsctf{a b c d} and CSAW{l33t_sp34k}") == [
        "flag{abcd}", "HTB{x_y-z!}", "DUCTF{four}", "vsctf{a b c d}", "CSAW{l33t_sp34k}"]
    assert flags_in("HTB{th3_j(u)ngl3,_t00!} and flag{h3ll0:w0rld}") == ["HTB{th3_j(u)ngl3,_t00!}", "flag{h3ll0:w0rld}"]
    for no_flag in (".flag{background:url(x.png);}", "flag{color:red;margin:0}", "JVcx1gy{KJy_JP%LLp}", "function{return}", "BODY{font-size}",
                    "flag{}",
                    "htb{bcaorgk:dnu99#}", "vctf{nn(caey o=:r)iutm=inc,ud,at,o;hbedser}"):
        assert flags_in(no_flag) == [], no_flag


@pytest.mark.parametrize(("sent", "how"), [
    (FLAG, "in clear"),
    (base64.b64encode(FLAG.encode()).decode(), "Base64"),
    (base64.b64encode(FLAG.encode()).hex(), "Base64 in hex"),
    ("".join(f"%{byte:02X}" for byte in FLAG.encode()), "percent signs"),
    (base64.b32encode(FLAG.encode()).decode(), "Base32"),
    (codecs.encode(FLAG, "rot13"), "ROT13"),
    (FLAG[::-1], "backwards"),
])
def test_encodings(tmp_path: Path, sent: str, how: str) -> None:
    assert _found(save(tmp_path, tcp(4444, [("c", f"the answer is {sent} of course\n".encode())]))) == [(FLAG, how, "")]


def test_a_flag_in_pieces(tmp_path: Path) -> None:
    segments = save(tmp_path, tcp(4444, [("c", b"xx pico"), ("d", b"ok"), ("c", b"CTF{n0t_"), ("c", b"tw1c3} yy")]), name="a.pcap")
    assert _found(segments) == [(FLAG, "in clear", "")]
    letters = _timed([_ether() / ICMP(type=8, id=1, seq=n) / Raw(char.encode()) for n, char in enumerate(FLAG)])
    assert _found(save(tmp_path, letters, name="b.pcap")) == [(FLAG, "in clear", "payloads of several packets")]
    encoded = base64.urlsafe_b64encode(FLAG.encode()).decode().rstrip("=")
    names = _timed([_ether() / UDP(sport=50_000 + n, dport=53) / DNS(id=n, rd=1, qd=DNSQR(qname=f"{encoded[at : at + 6]}.x.example.com"))
                    for n, at in enumerate(range(0, len(encoded), 6))])
    assert _found(save(tmp_path, names, name="c.pcap")) == [(FLAG, "Base64", "names under x.example.com")]


def test_a_flag_spelled_by_header_fields(tmp_path: Path) -> None:
    idents = _timed([_ether(ord(char)) / TCP(sport=40_000 + n, dport=80, flags="S", seq=n * 1000) for n, char in enumerate(FLAG)])
    assert _found(save(tmp_path, idents, name="a.pcap")) == [(FLAG, "one character a packet", "low byte of the IP identifier")]
    ports = _timed([_ether() / UDP(sport=ord(char) + 256, dport=9999) / Raw(b"x") for char in FLAG])
    assert _found(save(tmp_path, ports, name="b.pcap")) == [(FLAG, "one character a packet", "low byte of the source port")]


def test_a_flag_outside_of_the_payload(tmp_path: Path) -> None:
    padded = _timed([_ether() / TCP(sport=40_000, dport=80, flags="A", seq=1, ack=1) / Padding(FLAG.encode())])
    assert _found(save(tmp_path, padded, name="a.pcap")) == [(FLAG, "in clear", "outside of the payload")]
    path = tmp_path / "b.pcapng"
    writer = PcapNgWriter(str(path))
    packet = _timed([_ether() / UDP(sport=1, dport=2) / Raw(b"nothing")])[0]
    packet.comments = [b"psst: " + FLAG.encode()]
    writer.write(packet)
    writer.close()
    assert _found(path) == [(FLAG, "in clear", "packet comment")]


def test_flags_in_files_also_packed_ones(tmp_path: Path) -> None:
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("deep/flag.txt", f"well done: {FLAG}\n" * 3)

    def answer(body: bytes, extra: str = "") -> bytes:
        return f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n{extra}\r\n".encode() + body

    archive_talk = tcp(80, [("c", b"GET /a.zip HTTP/1.1\r\nHost: x\r\n\r\n"), ("d", answer(packed.getvalue()))])
    page_talk = tcp(80, [("c", b"GET /flag.html HTTP/1.1\r\nHost: x\r\n\r\n"),
                         ("d", answer(gzip.compress(b"<p>HTB{0n_th3_p4g3}</p>" * 9), "Content-Encoding: gzip\r\n"))])
    assert _found(save(tmp_path, archive_talk, name="a.pcap")) == [(FLAG, "in clear", "file a.zip: deep/flag.txt")]
    summary = _read(save(tmp_path, page_talk, name="b.pcap"))
    assert [(hit.flag, hit.where) for hit in summary.flags] == [("HTB{0n_th3_p4g3}", "file flag.html")]
    assert summary.file_hints == [f"flag.html {DEVICE} -> {CLIENT} HTTP"]


def test_report_lists_each_flag_once_with_its_first_packet(tmp_path: Path) -> None:
    encoded = base64.b64encode(FLAG.encode())
    path = save(tmp_path, tcp(80, [("c", b"GET /?d=" + encoded + b" HTTP/1.1\r\nAuthorization: Basic YWRtaW46bWFkZS11cA==\r\n\r\n"),
                                   ("d", f"{FLAG} and once more {FLAG}\n".encode())]))
    summary = _read(path)
    assert [(hit.how, hit.count, hit.packet) for hit in summary.flags] == [("Base64", 1, 4), ("in clear", 2, 5)]
    text = render_ctf_summary(summary)
    table = text.split("Flags ", 1)[1].split("Next", 1)[0]
    assert "1 flag found" in text and table.count(FLAG) == 1 and "Base64" in table and "10.0.0.5 -> 10.0.0.9:80" in table
    assert "made-up" not in text and "--creds" in text  # the logon is --creds' to tell
    for word in ("Assessment", "score", "confidence", "Verdict"):
        assert word not in text
    set_verbose_output(True)
    assert render_ctf_summary(summary).count(FLAG) == 2


def test_no_flag(tmp_path: Path) -> None:
    noise = b"".join(struct.pack(">I", (n * 2_654_435_761) & 0xFFFFFFFF) for n in range(2000))
    text = render_ctf_summary(_read(save(tmp_path, tcp(80, [("d", noise[at : at + 1000]) for at in range(0, 8000, 1000)]),
                                         udp(53, [("c", b"x" * 30)]))))
    assert "no flag found" in text and "Flags" not in text
