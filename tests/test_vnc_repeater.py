"""VNC: an UltraVNC repeater "Mode II" standby link, in the shape of a real
HMI capture -- the desktop dials the repeater on 5500, registers a 250-byte
"ID:" block (uninitialised padding), sends its RFB version and then only TCP
keepalives; no viewer ever attaches. The repeater closes the idle link, the
desktop re-dials at once. Every frame is in the capture twice (multi-tap)."""

from __future__ import annotations

from scapy.all import IP, TCP, Ether, Raw, wrpcap  # type: ignore

from pcapper.compromised import _classify_stage
from pcapper.threats import _curate_threat_detections
from pcapper.vnc import _guessable_id, analyze_vnc

DESKTOP, REPEATER = "172.16.5.25", "172.16.5.244"
T0 = 1_797_000_000.0


class _Builder:
    def __init__(self) -> None:
        self.frames: list = []
        self.ip_id = 100

    def seg(self, t, src, dst, sport, dport, seq, ack, flags, payload=b"", copies=2):
        self.ip_id += 1
        pkt = (
            Ether(src="c4:00:ad:d9:26:4b" if src == DESKTOP else "00:13:3b:0f:a4:7e")
            / IP(src=src, dst=dst, id=self.ip_id, ttl=128)
            / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        for i in range(copies):  # the same frame from more than one tap
            copy = pkt.copy()
            copy.time = t + i * 0.000002
            self.frames.append(copy)


def _capture(tmp_path):
    b = _Builder()
    # Link 1: already open when the capture starts -- keepalives only.
    d_seq, r_seq = 5000, 9000
    for i in range(6):
        b.seg(T0 + i * 10, DESKTOP, REPEATER, 56085, 5500, d_seq - 1, r_seq, "A", b"\x00")
        b.seg(T0 + i * 10 + 0.0003, REPEATER, DESKTOP, 5500, 56085, r_seq, d_seq, "A")
    b.seg(T0 + 70, REPEATER, DESKTOP, 5500, 56085, r_seq, d_seq, "FA")  # repeater ends it
    b.seg(T0 + 91.5, DESKTOP, REPEATER, 56085, 5500, d_seq, r_seq + 1, "FA")
    # Link 2: the desktop re-dials and registers.
    t = T0 + 91.5005
    d_seq, r_seq = 70000, 80000
    b.seg(t, DESKTOP, REPEATER, 58029, 5500, d_seq, 0, "S")
    b.seg(t + 0.0004, REPEATER, DESKTOP, 5500, 58029, r_seq, d_seq + 1, "SA")
    b.seg(t + 0.0008, DESKTOP, REPEATER, 58029, 5500, d_seq + 1, r_seq + 1, "A")
    hello = b"ID:1234567\x00" + b"\x00" * 6 + b"\x7c\x15" + b"\x00" * 100 + b"WinSock 2.0\x00\xc3\x08\xed\x18"
    hello += b"\x00" * (250 - len(hello))
    assert len(hello) == 250
    b.seg(t + 0.001, DESKTOP, REPEATER, 58029, 5500, d_seq + 1, r_seq + 1, "PA", hello)
    b.seg(t + 0.004, DESKTOP, REPEATER, 58029, 5500, d_seq + 251, r_seq + 1, "PA", b"RFB 003.008\n")
    b.seg(t + 0.0041, REPEATER, DESKTOP, 5500, 58029, r_seq + 1, d_seq + 263, "A")
    for i in range(1, 8):
        b.seg(t + i * 10, DESKTOP, REPEATER, 58029, 5500, d_seq + 262, r_seq + 1, "A", b"\x00")
        b.seg(t + i * 10 + 0.0002, REPEATER, DESKTOP, 5500, 58029, r_seq + 1, d_seq + 263, "A")
    path = tmp_path / "repeater.pcap"
    wrpcap(str(path), b.frames)
    return path


def test_repeater_standby_link(tmp_path) -> None:
    summary = analyze_vnc(_capture(tmp_path), show_status=False)
    convs = sorted(summary.conversations, key=lambda c: c.first_seen or 0)
    assert len(convs) == 2, "the link already open at capture start is a session too"
    early, registered = convs

    assert early.mid_stream and early.reverse and early.handshake == "began before the capture"
    assert early.peer_role == "UltraVNC repeater" and early.closed_by == REPEATER
    assert registered.repeater_id == "1234567" and registered.id_strength == "sequential digits"
    assert registered.handshake == "viewer never answered" and registered.standby
    assert registered.hello_leak_bytes > 0 and "WinSock 2.0" in registered.hello_strings
    assert (registered.server_ip, registered.client_ip, registered.client_port) == (DESKTOP, REPEATER, 5500)

    # Keepalives: the desktop's 1-byte probes, every ~10s, are not VNC data.
    assert early.keepalives == 6 and registered.keepalives == 7
    assert registered.keepalive_sender == DESKTOP
    assert registered.keepalive_interval is not None and abs(registered.keepalive_interval - 10) < 0.1
    assert registered.data_bytes == 250 + 12

    # Every frame was captured twice: counted once, the copies reported.
    total_frames = summary.total_packets
    assert summary.vnc_packets + summary.duplicate_frames == total_frames
    assert summary.duplicate_frames == total_frames // 2
    assert summary.server_ports == {5500: summary.vnc_packets}

    [finding] = [d for d in summary.detections if "Reverse VNC" in str(d.get("summary"))]
    assert finding["severity"] == "warning" and finding["attack"] == "T1219"
    assert finding["src"] == DESKTOP and finding["dst"] == REPEATER
    details = str(finding["details"])
    assert "1234567" in details and "no viewer attached" in details
    assert "re-dialled within" in details and "auto-reconnect" in details
    # Measured from the repeater's FIN, not the desktop's late one.
    assert "re-dialled within 21.50 s" in details
    assert not any(a.get("title") == "Long-lived VNC session" for a in summary.anomalies)

    # --threats keeps it (it used to be curated away as context-free noise),
    # and --compromised does not call an auto-reconnect "recon".
    kept = _curate_threat_detections([dict(finding)])
    assert kept and kept[0]["summary"] == finding["summary"]
    assert _classify_stage(str(finding["summary"]), details, "VNC") == "c2"


def test_guessable_repeater_ids() -> None:
    assert _guessable_id("1234567") == "sequential digits"
    assert _guessable_id("9876") == "sequential digits"
    assert _guessable_id("1111111") == "one repeated digit"
    assert _guessable_id("42") == "only 2 digits"
    assert _guessable_id("5376529") == ""


def test_unconfirmed_5500_flow_is_not_vnc(tmp_path) -> None:
    b = _Builder()
    for i in range(5):
        b.seg(T0 + i, "10.1.1.1", "10.1.1.2", 50000, 5500, 1000 + i * 10, 1, "PA", b"hello there", copies=1)
    path = tmp_path / "not_vnc.pcap"
    wrpcap(str(path), b.frames)
    summary = analyze_vnc(path, show_status=False)
    assert summary.conversations == [] and summary.vnc_packets == 0
    assert summary.first_seen is None


def _handshake_flow(b: _Builder, t: float, client: str, server: str, cport: int, sport: int, first: bytes) -> None:
    """SYN / SYN-ACK / ACK, then ``first`` from the client and an ACK."""
    b.seg(t, client, server, cport, sport, 100, 0, "S", copies=1)
    b.seg(t + 0.001, server, client, sport, cport, 500, 101, "SA", copies=1)
    b.seg(t + 0.002, client, server, cport, sport, 101, 501, "A", copies=1)
    b.seg(t + 0.003, client, server, cport, sport, 101, 501, "PA", first, copies=1)
    b.seg(t + 0.004, server, client, sport, cport, 501, 101 + len(first), "A", copies=1)


def test_protocols_and_services_name_vnc_by_payload_not_port(tmp_path) -> None:
    """VNC is named from its handshake on any port (a repeater on 6000 here);
    other traffic on 5500 stays TCP/5500 -- 5500 is not a VNC port by itself."""
    from pcapper.protocols import analyze_protocols
    from pcapper.services import analyze_services

    hello = b"ID:4815162\x00" + b"\x00" * (250 - 11)
    b = _Builder()
    _handshake_flow(b, T0, "10.9.0.5", "10.9.0.9", 50001, 6000, hello)  # desktop -> repeater on 6000
    _handshake_flow(b, T0 + 5, "10.9.0.6", "10.9.0.7", 50002, 5500, b"GET / HTTP/1.0\r\n\r\n")  # not VNC
    path = tmp_path / "labels.pcap"
    wrpcap(str(path), b.frames)

    protocols = analyze_protocols(path, show_status=False)
    labels = {(c.src, c.dst): c.protocol for c in protocols.conversations}
    assert labels[("10.9.0.5", "10.9.0.9")] == "VNC"
    assert labels[("10.9.0.6", "10.9.0.7")] == "TCP"

    services = {(a.ip, a.port): a for a in analyze_services(path, show_status=False).assets}
    assert services[("10.9.0.9", 6000)].service_name == "VNC"
    assert services[("10.9.0.9", 6000)].software == "UltraVNC repeater ID 4815162"
    assert services[("10.9.0.7", 5500)].service_name != "VNC"
