"""Regression tests from the third pass of the 2026-09 production-readiness
review: the compromise assessment. Each test names the failure it pins.
"""

from __future__ import annotations

from pathlib import Path

from pcapper import utils
from test_review_batches import T0, _tcp, _write


def _at(pkt, ts: float):
    pkt.time = ts
    return pkt


def _connection(client: str, server: str, sport: int, dport: int, request: bytes, response: bytes, t: float) -> list:
    """One complete TCP connection (handshake, one exchange, FIN) starting at ``t``."""
    cs, ss = 1000, 5000
    pkts = [
        _at(_tcp(client, server, sport, dport, seq=cs, flags="S"), t),
        _at(_tcp(server, client, dport, sport, seq=ss, flags="SA"), t + 0.001),
        _at(_tcp(client, server, sport, dport, request, seq=cs + 1), t + 0.002),
        _at(_tcp(server, client, dport, sport, response, seq=ss + 1), t + 0.003),
        _at(_tcp(client, server, sport, dport, seq=cs + 1 + len(request), flags="FA"), t + 0.004),
        _at(_tcp(server, client, dport, sport, seq=ss + 1 + len(response), flags="FA"), t + 0.005),
    ]
    return pkts


def _reconnecting_c2(tmp_path: Path, name: str = "c2.pcap", checkins: int = 12, gap: float = 300.0) -> Path:
    """HTTP C2 that opens a fresh connection per check-in (Ursnif, Cobalt Strike HTTP)."""
    client, server = "192.168.10.50", "93.184.216.34"
    request = b"POST /gate.php HTTP/1.1\r\nHost: c2.example\r\nContent-Length: 20\r\n\r\n" + b"A" * 20
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    pkts = []
    for i in range(checkins):
        pkts += _connection(client, server, 50000 + i, 80, request, response, T0 + i * gap)
    return _write(tmp_path, name, pkts)


def _hmi_polling(tmp_path: Path, plcs: int = 7, polls: int = 40, gap: float = 90.0) -> Path:
    """An HMI polling several PLCs over Modbus/TCP, one connection per poll."""
    hmi = "192.168.20.10"
    request = bytes.fromhex("000100000006") + bytes([1, 3, 0, 0, 0, 10])
    response = bytes.fromhex("000100000017") + bytes([1, 3, 20]) + bytes(20)
    pkts = []
    for pi in range(plcs):
        plc = f"192.168.20.{101 + pi}"
        for poll in range(polls):
            pkts += _connection(hmi, plc, 40000 + pi * 100 + poll, 502, request, response, T0 + poll * gap + pi * 0.01)
    pkts.sort(key=lambda p: p.time)
    return _write(tmp_path, "hmi.pcap", pkts)


# --- Compromise assessment -----------------------------------------------------


class TestCompromisedOtBaseline:
    def test_hmi_polling_its_plcs_is_not_a_compromised_host(self, tmp_path) -> None:
        """An HMI polling seven PLCs keeps a schedule by design: no beacon, no
        evidence, and nothing for info-level entries to add up to."""
        from pcapper.compromised import analyze_compromised

        utils.clear_analysis_memo()
        summary = analyze_compromised(_hmi_polling(tmp_path), show_status=False)
        assert summary.compromised_hosts == summary.single_signs == []

    def test_hmi_polling_maps_to_no_attack_technique(self, tmp_path) -> None:
        """The same polling reached --mitre as three Command and Control
        TTPs ("beacon" in the text), and the executive assessment credited an
        objective-stage tactic to a controller being polled."""
        from pcapper.mitre import analyze_mitre

        utils.clear_analysis_memo()
        summary = analyze_mitre(_hmi_polling(tmp_path), show_status=False)
        assert summary.findings == []

    def test_reconnecting_external_c2_is_still_listed(self, tmp_path) -> None:
        """The other side of the change: a private->public reconnecting beacon
        keeps its HIGH severity and lists the client as compromised."""
        from pcapper.compromised import analyze_compromised

        utils.clear_analysis_memo()
        summary = analyze_compromised(_reconnecting_c2(tmp_path), show_status=False)
        ips = [h.ip for h in summary.compromised_hosts]
        assert ips == ["192.168.10.50"]
        host = next(h for h in summary.compromised_hosts if h.ip == "192.168.10.50")
        assert host.severity == "high"
