"""--ptp reads the grandmaster election and time-control messages (IEEE
1588-2008): a second grandmaster that claims the better Best Master Clock
rank is the rogue-grandmaster takeover (ot-ics-reference protocol_ptp.md,
T0848); Management SET/COMMAND changes clock datasets (T0855); unicast is a
profile, not a finding."""

from __future__ import annotations

from scapy.all import IP, UDP, Ether, Raw, wrpcap

from pcapper.ptp import analyze_ptp


def _header(msg_type: int, length: int, clock: bytes, seq: int, domain: int = 0) -> bytearray:
    msg = bytearray(length)
    msg[0] = msg_type
    msg[1] = 2  # PTPv2
    msg[2:4] = length.to_bytes(2, "big")
    msg[4] = domain
    msg[20:28] = clock
    msg[28:30] = (1).to_bytes(2, "big")
    msg[30:32] = seq.to_bytes(2, "big")
    return msg


def _announce(clock: bytes, priority1: int, clock_class: int, seq: int) -> bytes:
    msg = _header(0x0B, 64, clock, seq)
    msg[47], msg[48], msg[49], msg[52] = priority1, clock_class, 0x21, 128
    msg[53:61] = clock
    msg[63] = 0x20  # GPS
    return bytes(msg)


def _capture(tmp_path, frames: list[tuple[str, str, bytes]]):
    pkts = []
    for i, (src, dst, data) in enumerate(frames):
        pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=320, dport=320) / Raw(data)
        pkt.time = 1_700_000_000 + i
        pkts.append(pkt)
    path = tmp_path / "ptp.pcap"
    wrpcap(str(path), pkts)
    return analyze_ptp(path, show_status=False)


GM = bytes.fromhex("0011223344550001")
ROGUE = bytes.fromhex("deadbeef00000001")


def test_a_later_clock_claiming_the_better_rank_is_the_takeover(tmp_path) -> None:
    result = _capture(tmp_path, [("10.0.0.1", "224.0.1.129", _announce(GM, 128, 248, 1)),
                                 ("10.0.0.66", "224.0.1.129", _announce(ROGUE, 0, 6, 1)),
                                 ("10.0.0.66", "224.0.1.129", _announce(ROGUE, 0, 6, 2))])
    (gm,) = [d for d in result.detections if "grandmaster" in str(d["summary"])]
    assert gm["severity"] == "high" and gm["mitre"] == "T0848" and gm["src"] == "10.0.0.66"
    assert "priority1 0, class 6, GPS" in str(gm["details"])


def test_management_set_is_time_control_and_unicast_is_context(tmp_path) -> None:
    management = _header(0x0D, 54, GM, 7)
    management[46] = 0x01  # SET
    result = _capture(tmp_path, [("10.0.0.9", "10.0.0.1", bytes(management))])
    grades = {str(d["summary"]): str(d["severity"]) for d in result.detections}
    assert grades["PTP Management SET (time control)"] == "high"
    assert grades["PTP Unicast Destinations"] == "info"
