"""Implants known by the messages they begin with: two of Sliver's that join as
a pivot, and BPFDoor with its magic packet and its shell over ICMP."""

from __future__ import annotations

from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, T0, save, tcp, udp
from scapy.all import ICMP, IP, Ether, Raw

from pcapper import implants
from pcapper.compromised import analyze_compromised
from pcapper.icmp import analyze_icmp
from pcapper.implants import BPFDOOR, PIVOT, SHELL, SLIVER, WAKES, greets, knocks
from pcapper.malware import analyze_malware

STRANGER = "203.0.113.77"
_KEY = b"age1" + b"qpzry9x8gf2tvdw0s3jn54khce6mua7l" + b"q" * 26  # 58 letters behind the first four
_SIGNED = b"untrusted comment: \nmade up\ntrusted comment: 1\nmade up"


def hello(peer: bytes = b"\x10\xb0\xda\xdd\xc3\x01") -> bytes:
    """What an implant sends: its key, the number of the peer, the signature, the key of the session."""
    return b"\n>" + _KEY + peer + b"\x1a" + bytes([len(_SIGNED)]) + _SIGNED + b"\x22\x10" + bytes(range(16))


def _sized(message: bytes) -> list[bytes]:
    return [len(message).to_bytes(4, "little"), message]


def _said(path: Path) -> list[tuple]:
    return [(row["severity"], row["summary"], row["src"], row["dst"]) for row in analyze_malware(path, show_status=False).detections]


def test_the_greeting_has_a_form_that_nothing_else_has() -> None:
    assert greets(hello()) and greets(hello(peer=b"")) and greets(b"".join(_sized(hello())))
    for other in (hello().replace(b"age1", b"age2"), hello().replace(b"untrusted", b"a trusted"), b"\n>" + _KEY, _KEY, b"", hello()[1:], b"\n>age1" + b"b" * 200):
        assert not greets(other)


def test_a_pivot_of_sliver(tmp_path: Path) -> None:
    ours, theirs = _sized(hello()), _sized(hello(peer=b""))  # who has no number leaves it out
    talk = [("c", ours[0]), ("c", ours[1]), ("d", theirs[0]), ("d", theirs[1]), ("c", bytes(300)), ("d", bytes(200))]
    path = save(tmp_path, tcp(8000, talk))
    assert _said(path) == [("critical", PIVOT, CLIENT, DEVICE)]
    row, = analyze_malware(path, show_status=False).detections
    assert "each sent the other its age key" in str(row["details"]) and row["attack"] == "T1090.001"
    alone = save(tmp_path, tcp(8000, talk[:2]), name="alone.pcap")
    assert _said(alone) == [("high", PIVOT, CLIENT, DEVICE)]
    assert SLIVER in PIVOT and _said(save(tmp_path, tcp(8000, [("c", b"mail to age1 of us")]), name="none.pcap")) == []


def _knock(magic: str, address: bytes = bytes((203, 0, 113, 77)), port: int = 8000, password: bytes = b"made-up") -> bytes:
    return bytes.fromhex(magic) + address + port.to_bytes(2, "big") + password.ljust(14, b"\0")


def test_what_wakes_bpfdoor() -> None:
    assert knocks(_knock("52930000"), over_tcp=True) == "203.0.113.77:8000" == knocks(_knock("72550000"), over_tcp=False)
    for other in (_knock("72550000"), _knock("52930000", password=b""), _knock("52930000", password=b"\xff\1"), _knock("52930000") + bytes(100), b""):
        assert knocks(other, over_tcp=True) == ""


@pytest.mark.parametrize("talk", [tcp(443, [("c", _knock("52930000"))]), udp(53, [("c", _knock("72550000"))])])
def test_a_knock_is_told_with_whom_it_wants_called(tmp_path: Path, talk: list) -> None:
    path = save(tmp_path, talk)
    assert ("warning", WAKES, CLIENT, DEVICE) in _said(path)
    assert any("203.0.113.77:8000" in str(row["details"]) for row in analyze_malware(path, show_status=False).detections)


def _ping(src: str, dst: str, kind: int, data: bytes, *, code: int = 0, number: int = implants.SEQUENCE, ident: int = 7, at: float = 0.0) -> object:
    packet = Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:09") / IP(src=src, dst=dst) / ICMP(type=kind, code=code, id=ident, seq=number) / Raw(load=data)
    packet.time = T0 + at
    return packet


def _shell(**more: object) -> list:
    def printed(text: str) -> bytes:
        return implants._rc4(b"icmp", text.encode())
    return [_ping(STRANGER, CLIENT, 8, b"X:3458", at=0, **more), _ping(CLIENT, STRANGER, 0, b"8543", at=1, **more),
            _ping(STRANGER, CLIENT, 8, b"X:id", at=2, **more), _ping(CLIENT, STRANGER, 0, printed("uid=0(root)\n"), at=3, **more),
            _ping(CLIENT, STRANGER, 8, b"still here", code=1, at=4, **more), _ping(STRANGER, CLIENT, 8, b"X:pwd", at=5, **more),
            _ping(CLIENT, STRANGER, 0, printed("/tmp\n"), at=6, **more)]


def test_the_shell_of_bpfdoor(tmp_path: Path) -> None:
    path = save(tmp_path, _shell())
    summary = analyze_icmp(path, show_status=False)
    row, = summary.detections
    assert (row["severity"], row["summary"], row["src"], row["dst"], row["attack"]) == ("critical", SHELL, CLIENT, STRANGER, "T1095")
    assert '2 orders in clear: "id", "pwd"' in str(row["details"]) and '"uid=0(root)"' in str(row["details"]) and "1 sign of life" in str(row["details"])
    assert row["evidence"][0].endswith('"id" printed "uid=0(root)"') and row["evidence"][1].endswith('"pwd" printed "/tmp"')
    assert all("BPFDoor" in str(tunnel["carries"]) for tunnel in summary.tunnels)
    host, = analyze_compromised(path, show_status=False).compromised_hosts
    assert host.ip == CLIENT and host.roles == ["infected"] and BPFDOOR in SHELL


def test_a_ping_with_its_number_is_no_shell(tmp_path: Path) -> None:
    data = bytes(range(8, 64))
    pings = [_ping(CLIENT, DEVICE, kind, data, at=n) for n, kind in enumerate((8, 0) * 5)]
    assert not analyze_icmp(save(tmp_path, pings), show_status=False).detections
    other = analyze_icmp(save(tmp_path, _shell(number=2), name="other.pcap"), show_status=False)  # another number: some tunnel, not this one
    assert SHELL not in {row["summary"] for row in other.detections}


def test_the_cipher_may_go_on_from_one_answer_to_the_next(tmp_path: Path) -> None:
    whole = implants._rc4(b"icmp", b"uid=0(root)\n/tmp/made/up\n")
    talk = _shell()
    talk[3][Raw].load, talk[6][Raw].load = whole[:12], whole[12:]
    row, = analyze_icmp(save(tmp_path, talk), show_status=False).detections
    assert [text.rpartition(" printed ")[2] for text in row["evidence"]] == ['"uid=0(root)"', '"/tmp/made/up"']


def test_orders_without_end_are_kept_within_bounds_and_take_no_long_time() -> None:
    import time

    shell, began = implants.Shell(), time.process_time()
    for n in range(20_000):
        shell.hears(STRANGER, CLIENT, True, 0, b"X:" + b"a" * 20, n, T0)
        shell.hears(CLIENT, STRANGER, False, 0, bytes(2_000), n, T0)
    assert len(shell.orders) == 1_000 and not shell.answers and time.process_time() - began < 6
