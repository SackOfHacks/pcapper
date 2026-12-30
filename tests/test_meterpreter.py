"""Sessions of Meterpreter, told by the packets' own header: key, length, kind.

The packets are made up after the framework's packet.rb; what they hold is
noise, as encrypted content is."""

from __future__ import annotations

import random
import struct
from pathlib import Path

import ot_talk
import pytest
from ot_talk import tcp
from scapy.layers.inet import IP, TCP  # type: ignore
from scapy.layers.l2 import Ether  # type: ignore
from scapy.packet import Raw  # type: ignore

from pcapper.compromised import analyze_compromised
from pcapper.data_flows import analyze_data_flows, service_of
from pcapper.malware import analyze_malware
from pcapper.meterpreter import answers
from pcapper.overview import analyze_overview
from pcapper.threats import analyze_threats

TARGET, OPERATOR, OUTSIDE = "10.0.0.5", "10.0.0.66", "93.184.216.34"
KEY = b"\x1c\x4f\xb2\x9d"
_noise = random.Random(5)


def packet(kind: int, size: int = 184, *, key: bytes = KEY, sealed: int = 1, length: int | None = None) -> bytes:
    """A packet with ``size`` bytes of content."""
    clear = _noise.randbytes(16) + struct.pack(">III", sealed, size + 8 if length is None else length, kind) + _noise.randbytes(size)
    return key + bytes(byte ^ key[n % 4] for n, byte in enumerate(clear))


@pytest.mark.parametrize("data, answer", [
    (packet(0), False), (packet(1), True), (packet(10, sealed=0), False), (packet(11, sealed=0), True), (packet(2), False), (packet(1, sealed=2), True),
    (packet(1, 0), True), (packet(1)[:-1], None), (packet(1) + b"x", None), (packet(1, length=9), None), (packet(3), None), (packet(1, sealed=3), None),
    (packet(1, key=b"\x1c\x00\xb2\x9d"), None), (packet(1, key=b"\xff\x4f\xb2\x9d"), None), (b"", None), (bytes(200), None), (b"\x20" * 200, None),
])
def test_what_a_packet_is(data: bytes, answer: bool | None) -> None:
    assert answers(data) is answer


def test_noise_is_never_one() -> None:
    assert not [size for size in range(32, 2_000) if answers(_noise.randbytes(size)) is not None]


SESSION = [("d", packet(0)), ("c", packet(1)), ("c", packet(0, 90)), ("d", packet(0, 60)), ("c", packet(1, 500))]


def _found(path: Path) -> list[tuple]:
    return [(row["severity"], row["summary"], row["src"], row["dst"], row["attack"], row["details"]) for row in analyze_malware(path, show_status=False).detections
            if not row.get("from")]


def test_who_obeys_whom(tmp_path: Path) -> None:
    """The target may dial, or be dialled; both sides send requests, the target
    answers. The capture may begin in the middle."""
    dialled = [("c" if side == "d" else "d", data) for side, data in SESSION]
    for number, (said, client, server, opened) in enumerate((
            (SESSION, TARGET, OPERATOR, True), (SESSION, TARGET, OPERATOR, False), (dialled, OPERATOR, TARGET, True), (SESSION[2:], TARGET, OPERATOR, False))):
        path = ot_talk.save(tmp_path, tcp(4444, said, client=client, device=server, opened=opened), name=f"{number}.pcap")
        ((severity, title, src, dst, attack, details),) = _found(path)
        assert (severity, title, src, dst, attack) == ("critical", "Meterpreter session", TARGET, OPERATOR, "T1095"), number
        assert details.startswith(f"{TARGET} obeys {OPERATOR} over TCP/4444; ") and " to it in " in details


def test_the_first_pieces_may_be_something_else(tmp_path: Path) -> None:
    """What loads it goes over the same connection before."""
    stage = [("d", struct.pack("<I", 9_000) + b"MZ" + bytes(994))] + [("d", _noise.randbytes(1_000)) for _n in range(8)]
    path = ot_talk.save(tmp_path, tcp(4444, stage + SESSION, client=TARGET, device=OPERATOR))
    assert [row[1] for row in _found(path)] == ["Meterpreter session"]
    (talk,) = analyze_data_flows(path, show_status=False).talks
    assert service_of(talk) == "Meterpreter on port 4444" and talk.obeys is True


def _posted(tmp_path: Path, body: bytes) -> Path:
    head = f"POST /aBcD/ HTTP/1.1\r\nHost: {OUTSIDE}\r\nUser-Agent: Mozilla/5.0\r\nContent-Length: {len(body)}\r\n\r\n".encode()
    said = Ether() / IP(src=TARGET, dst=OUTSIDE) / TCP(sport=49_200, dport=8080, flags="PA", seq=1, ack=1) / Raw(head + body)
    back = Ether() / IP(src=OUTSIDE, dst=TARGET) / TCP(sport=8080, dport=49_200, flags="PA", seq=1, ack=1 + len(head + body)) / Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    for index, one in enumerate((said, back)):
        one.time = ot_talk.T0 + index
    return ot_talk.save(tmp_path, [said, back], name=f"{len(body)}.pcap")


def test_a_session_over_http(tmp_path: Path) -> None:
    ((severity, title, src, dst, attack, details),) = _found(_posted(tmp_path, packet(1, 300)))
    assert (severity, title, src, dst, attack) == ("critical", "Meterpreter session", TARGET, OUTSIDE, "T1071.001")
    assert details == f"{TARGET} obeys {OUTSIDE} over HTTP on port 8080; 332 B from it; the one in control is outside"
    assert _found(_posted(tmp_path, packet(1, 300) + b"more")) == []


def test_every_report_tells_who_is_who(tmp_path: Path) -> None:
    path = ot_talk.save(tmp_path, tcp(4444, SESSION, client=TARGET, device=OPERATOR))
    assert [(row["source"], row["summary"]) for row in analyze_threats(path, show_status=False).detections] == [("Malware", "Meterpreter session")]
    assert {host.ip: host.roles for host in analyze_compromised(path, show_status=False).compromised_hosts} == {TARGET: ["infected"], OPERATOR: ["attacker"]}
    told = analyze_overview(path, show_status=False).story
    assert told.setting[1].endswith(" over Meterpreter.") and told.steps[0].text == f"{TARGET} took orders from {OPERATOR}"
    assert told.steps[0].what == ("Meterpreter session",) and set(told.ending) == {f"{TARGET} looks infected.", f"{OPERATOR} looks like the attacker."}
