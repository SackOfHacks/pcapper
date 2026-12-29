"""The payload of a capture for the tools that read content: TCP in the order it
was sent and once, text whole across segments, nothing out of encrypted
connections."""

from __future__ import annotations

import struct
from pathlib import Path

from ot_talk import CLIENT, DEVICE, ether, save, tcp, udp
from scapy.all import ICMP, IP, TCP, Ether, Raw

from pcapper.payloads import Bytes, Line, Payloads, TextLines, sealed_text, service_flow

_TLS_HELLO = b"\x16\x03\x01\x00\x2e\x01\x00\x00\x2a\x03\x03" + bytes(range(40))


def _lines(path: Path, **kwargs: object) -> list[Line]:
    return list(Payloads(path, TextLines, show_status=False, **kwargs))


def _texts(path: Path) -> list[str]:
    return [line.text for line in _lines(path)]


def test_a_line_is_whole_across_segments_and_told_with_its_first_packet(tmp_path: Path) -> None:
    path = save(tmp_path, tcp(4444, [("c", b"whoami /priv\nnet user hac"), ("c", b"ker /add\n")]))
    assert [(line.text, line.packet) for line in _lines(path)] == [("whoami /priv", 4), ("net user hacker /add", 4)]


def test_segments_out_of_order_and_sent_twice_are_read_once(tmp_path: Path) -> None:
    talk = tcp(4444, [("c", b"first part, "), ("c", b"second part\n"), ("d", b"understood\n")])
    talk[3], talk[4] = talk[4], talk[3]
    again = talk[4].copy()
    again.time = float(talk[-1].time) + 1
    for index, packet in enumerate(talk):
        packet.time = 1_600_000_000 + index
    assert _texts(save(tmp_path, talk + [again])) == ["first part, second part", "understood"]


def test_text_behind_a_gap_is_not_glued_to_what_came_before(tmp_path: Path) -> None:
    talk = tcp(4444, [("c", b"the beginning "), ("c", b"is missing here "), ("c", b"and the end\n")])
    del talk[4]
    assert _texts(save(tmp_path, talk)) == ["the beginning ", "and the end"]


def test_utf8_latin1_and_utf16(tmp_path: Path) -> None:
    said = "Grüße aus Köln\nпривет мир\n".encode()
    path = save(tmp_path, tcp(4444, [("c", said[:3]), ("c", said[3:]), ("d", "Zugang für Müller\n".encode("latin-1")),
                                     ("c", b"\x01\x02" + "\\\\srv\\Finance$".encode("utf-16-le") + b"\x03\x04\xff")]))
    assert _texts(path) == ["Grüße aus Köln", "привет мир", "Zugang für Müller", "\\\\srv\\Finance$"]


def test_the_length_in_front_of_a_string_is_no_part_of_it(tmp_path: Path) -> None:
    name = b"A name of forty characters, not one more"
    assert len(name) == 40
    path = save(tmp_path, udp(9999, [("c", b"\xff\x00" + bytes([40]) + name + b"\x00\xfe"),
                                     ("c", b"\xff\xfe\x0aDIGEST-MD50\x82\x01"),
                                     ("c", b"\xff\xfe" + struct.pack("<H", 36) + "$MELPRJ$\\MAIN.PRG".encode("utf-16-le") + b"\0\0\xff")]))
    assert _texts(path) == [name.decode(), "DIGEST-MD5", "$MELPRJ$\\MAIN.PRG"]


def test_encrypted_connections_are_counted_not_read(tmp_path: Path) -> None:
    ssh = tcp(22, [("c", b"SSH-2.0-OpenSSH_9.6\r\n"), ("d", b"SSH-2.0-dropbear\r\n"), ("c", b"curve25519-sha256,ssh-ed25519 and more\n")])
    tls = tcp(443, [("c", _TLS_HELLO), ("c", b"\x17\x03\x03\x00\x20readable by chance, but sealed..")], sport=40_001)
    path = save(tmp_path, ssh, tls)
    payloads = Payloads(path, TextLines, show_status=False)
    assert [line.text for line in payloads] == ["SSH-2.0-OpenSSH_9.6", "SSH-2.0-dropbear"]
    assert len(payloads.sealed) == 2
    everything = Payloads(path, Bytes, show_status=False, everything=True)
    assert any(b"readable by chance" in part.data for part in everything)


def test_sound_is_passed_over(tmp_path: Path) -> None:
    said = [("c", bytes([0x80, 0x00]) + struct.pack(">HII", 100 + n, 160 * n, 7) + b"sound like words here" * 4) for n in range(5)]
    assert len(_texts(save(tmp_path, udp(20_000, said, sport=30_000)))) == 1  # a single packet proves nothing yet


def test_dns_gives_its_texts_not_the_pieces_of_names(tmp_path: Path) -> None:
    name = b"\x06update\x07example\x03com\x00"
    text = b"v=spf1 include:_spf.example.com"
    answer = struct.pack(">6H", 7, 0x8180, 1, 1, 0, 0) + name + struct.pack(">2H", 16, 1) + b"\xc0\x0c" + struct.pack(
        ">2HIH", 16, 1, 60, len(text) + 1) + bytes([len(text)]) + text
    path = save(tmp_path, udp(53, [("d", answer)]))
    assert _texts(path) == [text.decode()]

    class Named(TextLines):
        names = True

    assert [line.text for line in Payloads(path, Named, show_status=False)] == [text.decode(), "update.example.com"]


def test_payloads_without_ports(tmp_path: Path) -> None:
    ping = Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09") / IP(src=CLIENT, dst=DEVICE) / ICMP(type=8) / Raw(b"tunnel says hello")
    error = Ether(src="02:00:00:00:00:09", dst="02:00:00:00:00:05") / IP(src=DEVICE, dst=CLIENT) / ICMP(type=3, code=3) / IP(
        src=CLIENT, dst=DEVICE) / TCP(sport=1, dport=2) / Raw(b"quoted, said by the other side")
    ping.time, error.time = 1_600_000_000, 1_600_000_001
    path = save(tmp_path, [ping, error], ether(0x88B8, [("*", b"\x01\x02\x03ctrl/LLN0$GO$gcb01\x80\x01")]))
    lines = _lines(path)
    assert [(line.text, line.ends[4]) for line in lines] == [("tunnel says hello", "ICMP"), ("ctrl/LLN0$GO$gcb01", "IEC 61850 GOOSE")]


def test_who_sent_it_to_whom_names_the_service(tmp_path: Path) -> None:
    assert service_flow(("10.0.0.5", 50_000, "10.0.0.9", 4444, "TCP"), False) == "10.0.0.5 -> 10.0.0.9:4444"
    assert service_flow(("10.0.0.9", 80, "10.0.0.5", 50_000, "TCP"), True) == "10.0.0.9:80 -> 10.0.0.5"
    assert service_flow(("fe80::1", 53, "fe80::2", 5353, "UDP"), None) == "[fe80::1]:53 -> [fe80::2]:5353"
    # Both ports could be a client's: who opened the connection tells.
    payloads = Payloads(save(tmp_path, tcp(41_000, [("d", b"who are you?\n")])), TextLines, show_status=False)
    assert [service_flow(line.ends, payloads.from_server(line.ends)) for line in payloads] == ["10.0.0.9:41000 -> 10.0.0.5"]
    assert service_flow(("10.0.0.9", 0, "10.0.0.5", 0, "ICMP"), None) == "10.0.0.9 -> 10.0.0.5"


def test_encrypted_wifi_frames_are_passed_over(tmp_path: Path) -> None:
    def frame(protected: bool) -> bytes:  # a data frame to the access point
        return bytes((0x08, 0x41 if protected else 0x01, 0, 0)) + b"\x02" * 18 + bytes(2) + b"plainly readable words"

    path = tmp_path / "wifi.pcap"
    head = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
    path.write_bytes(head + b"".join(struct.pack("<IIII", at, 0, len(data), len(data)) + data for at,
                                     data in enumerate((frame(True), frame(True), frame(False)))))
    payloads = Payloads(path, TextLines, show_status=False)
    assert "plainly readable words" in "".join(line.text for line in payloads)
    assert payloads.payloads == 1 and sealed_text(payloads.passed_over) == "2 encrypted Wi-Fi frames"
    everything = Payloads(path, TextLines, show_status=False, everything=True)
    assert sum("readable" in line.text for line in everything) == 3 and not everything.passed_over
