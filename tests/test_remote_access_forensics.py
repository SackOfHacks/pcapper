"""Remote sessions into a host, and what the host begins to say to controllers
after them. The findings stand in --threats; --timeline shows the sessions."""

from __future__ import annotations

from ot_talk import CLIENT, DEVICE, OTHER, T0, save, tcp

from pcapper.remote_access import analyze_remote_access
from pcapper.threats import analyze_threats

PLC, SECOND, OUTSIDE = "10.0.0.20", "10.0.0.21", "93.184.216.34"
_READ = bytes.fromhex("000100000006010300000001")
_VALUE = bytes.fromhex("00010000000501030200ff")


def _session(client: str = CLIENT, at: float = T0, said: bool = True) -> list:
    talk = [("d", b"SSH-2.0-server\r\n"), ("c", b"SSH-2.0-client\r\n"), ("d", b"key"), ("c", b"key")] if said else []
    return tcp(22, talk, client=client, device=DEVICE, at=at)


def _modbus(device: str = PLC, at: float = T0 + 60, host: str = DEVICE) -> list:
    return tcp(502, [("c", _READ), ("d", _VALUE)], client=host, device=device, sport=41_000, at=at)


def _found(folder, *talks, name: str = "talk.pcap") -> list[tuple]:
    return [(row["severity"], row["src"], row["dst"]) for row in analyze_remote_access(save(folder, *talks, name=name), show_status=False).detections]


def test_a_host_that_talks_to_controllers_only_after_a_session(tmp_path) -> None:
    path = save(tmp_path, _session(), _modbus())
    (row,) = analyze_remote_access(path, show_status=False).detections
    assert (row["severity"], row["summary"], row["src"], row["dst"], row["attack"]) == (
        "warning", "OT traffic begins after a remote session", CLIENT, DEVICE, "T0886")
    assert row["details"] == f"SSH into {DEVICE}, then its first Modbus to {PLC} 59.0 s later"
    told = [found for found in analyze_threats(path, show_status=False).detections if found["summary"] == row["summary"]]
    assert [found["source"] for found in told] == ["Remote access"]


def test_a_session_from_the_internet_is_graver(tmp_path) -> None:
    assert _found(tmp_path, _session(OUTSIDE), _modbus()) == [("high", OUTSIDE, DEVICE)]


def test_a_host_that_talked_to_them_before(tmp_path) -> None:
    assert _found(tmp_path, _modbus(at=T0 - 60), _session(), _modbus(at=T0 + 60)) == []


def test_a_device_that_is_new_after_the_session(tmp_path) -> None:
    assert _found(tmp_path, _modbus(at=T0 - 60), _session(), _modbus(SECOND)) == [("warning", CLIENT, DEVICE)]


def test_a_connection_without_a_word_is_no_session(tmp_path) -> None:
    assert _found(tmp_path, _session(said=False), _modbus()) == []


def test_another_hosts_traffic_says_nothing(tmp_path) -> None:
    assert _found(tmp_path, _session(), _modbus(host=OTHER)) == []


def test_connections_beyond_the_limit_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PCAPPER_MAX_REMOTE_SESSIONS", "1")
    summary = analyze_remote_access(save(tmp_path, _session(), _session(OTHER, T0 + 1)), show_status=False)
    assert len(summary.sessions) == 1 and "PCAPPER_MAX_REMOTE_SESSIONS" in summary.errors[0]
