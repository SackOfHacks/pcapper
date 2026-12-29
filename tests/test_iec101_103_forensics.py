"""--iec101-103: the serial frames of telecontrol stations and protection
relays on IP. No capture at hand holds one, so every case is made up after
the standard's frame, FT 1.2, and Wireshark's tables."""

from __future__ import annotations

from ot_talk import CLIENT, DEVICE, asked, done, ft12, save, tcp, told

from pcapper.iec101_103 import analyze_iec101_103

ASKS, ANSWERS, REPORTS = 0x73, 0x08, 0xD3  # control bytes: of the primary station, of the secondary one, of a station that speaks up
ON = 1


def _read(folder, *said, name: str = "talk.pcap"):
    return analyze_iec101_103(save(folder, tcp(4001, said), name=name), show_status=False)


def test_a_command_with_its_confirmation(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", ft12(ASKS, 1, 45, 1, 6, 1, 7, ON)), ("d", ft12(ANSWERS, 1, 45, 1, 7, 1, 7, ON)))
    # How long a point's address is doesn't stand in the frame: only the station is told.
    assert done(analysis) == [("Point switched", "station 1: ON", "accepted")]
    assert told(analysis) == [("MEDIUM", "Points switched over IEC-101", CLIENT, DEVICE)]
    assert asked(analysis) == {"Single command": ("control", 1, 0, 0)}


def test_a_station_that_speaks_up_by_itself(tmp_path) -> None:
    analysis = _read(tmp_path, ("d", ft12(REPORTS, 1, 1, 1, 3, 1, 5, ON)), ("c", ft12(ASKS, 1, 45, 1, 6, 1, 7, ON)), ("d", ft12(0xF3, 1, 45, 1, 7, 1, 7, ON)))
    assert done(analysis) == [("Point switched", "station 1: ON", "accepted")]
    assert (list(analysis.client_ips), list(analysis.server_ips)) == ([CLIENT], [DEVICE])


def test_two_frames_in_one_segment(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", ft12(ASKS, 1, 45, 1, 6, 1, 7, 1) + ft12(ASKS, 2, 45, 1, 6, 2, 7, 0)))
    assert sorted(done(analysis)) == [("Point switched", "station 1: ON", "no answer captured"), ("Point switched", "station 2: OFF", "no answer captured")]


def test_a_relay_is_switched(tmp_path) -> None:
    order = ("c", ft12(ASKS, 5, 20, 0x81, 20, 5, 160, 17, 2, 9))
    taken = _read(tmp_path, order, ("d", ft12(ANSWERS, 5, 1, 0x81, 20, 5, 160, 17, 2, 0, 0, 0, 0, 9)))
    assert done(taken) == [("Relay switched", "relay 5 function 160 item 17: ON", "accepted")]
    assert told(taken) == [("MEDIUM", "Relay switched over IEC-103", CLIENT, DEVICE)] and taken.anomalies[0].attack == "T1692.001"
    refused = _read(tmp_path, order, ("d", ft12(ANSWERS, 5, 1, 0x81, 21, 5, 160, 17, 2, 0, 0, 0, 0, 9)), name="refused.pcap")
    assert done(refused) == [("Relay switched", "relay 5 function 160 item 17: ON", "refused (negative acknowledgement)")]
    assert told(refused) == [("LOW", "Relay switched over IEC-103 refused", CLIENT, DEVICE)]


def test_a_frame_must_be_whole_and_its_checksum_right(tmp_path) -> None:
    frame = ft12(ASKS, 1, 45, 1, 6, 1, 7, ON)
    wrong = frame[:-2] + bytes((frame[-2] ^ 1,)) + frame[-1:]
    for number, said in enumerate((wrong, frame[:-1], b"\x68" + bytes(20), b"hello")):
        assert not _read(tmp_path, ("c", said), name=f"{number}.pcap").protocol_packets
