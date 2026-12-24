"""--nfs keys on outcomes: what was done to which file, by which uid, and
whether the server let it -- not on a uid 0 in a call (every Linux mount
sends one) or a NULL ping's AUTH_NULL. NFSv3 messages are built byte for
byte from RFC 1813's XDR."""

from __future__ import annotations

import struct

from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

from pcapper.nfs import analyze_nfs

CLIENT, SERVER = "10.1.1.20", "10.1.1.5"
ROOT_FH, SHARE_FH, FILE_FH = b"R" * 32, b"S" * 32, b"F" * 32


def _opaque(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data + b"\0" * (-len(data) % 4)


def _auth_sys(uid: int) -> bytes:
    body = struct.pack(">I", 0) + _opaque(b"build-host") + struct.pack(">3I", uid, uid, 0)
    return struct.pack(">2I", 1, len(body)) + body  # AUTH_SYS, then its length


def _call(xid: int, proc: int, args: bytes, uid: int) -> bytes:
    return struct.pack(">6I", xid, 0, 2, 100003, 3, proc) + _auth_sys(uid) + struct.pack(">2I", 0, 0) + args


def _reply(xid: int, status: int, body: bytes = b"") -> bytes:
    return struct.pack(">7I", xid, 1, 0, 0, 0, 0, status) + body


def _fattr(uid: int, mode: int) -> bytes:
    return struct.pack(">5I", 1, mode, 1, uid, 0) + b"\0" * 64


def _sattr(mode: int | None = None) -> bytes:
    return (struct.pack(">2I", 1, mode) if mode is not None else struct.pack(">I", 0)) + struct.pack(">5I", 0, 0, 0, 0, 0)


def _udp(messages: list[tuple[bool, bytes]], path):
    pkts = []
    for i, (to_server, data) in enumerate(messages):
        ends = (CLIENT, SERVER, 800, 2049) if to_server else (SERVER, CLIENT, 2049, 800)
        pkt = Ether() / IP(src=ends[0], dst=ends[1]) / UDP(sport=ends[2], dport=ends[3]) / Raw(data)
        pkt.time = 1_700_000_000 + i
        pkts.append(pkt)
    wrpcap(str(path), pkts)
    return analyze_nfs(path, show_status=False)


def _plant(owner_after: int) -> list[tuple[bool, bytes]]:
    """Root copies a shell to the export and sets the setuid bit."""
    return [
        (True, _call(1, 3, _opaque(ROOT_FH) + _opaque(b"share"), 0)),  # LOOKUP share
        (False, _reply(1, 0, _opaque(SHARE_FH) + struct.pack(">I", 0) + struct.pack(">I", 0))),
        (True, _call(2, 8, _opaque(SHARE_FH) + _opaque(b"bash") + struct.pack(">I", 0) + _sattr(0o755), 0)),  # CREATE
        (False, _reply(2, 0, struct.pack(">I", 1) + _opaque(FILE_FH) + struct.pack(">I", 1)
                       + _fattr(owner_after, 0o100755) + struct.pack(">2I", 0, 0))),
        (True, _call(3, 7, _opaque(FILE_FH) + struct.pack(">QII", 0, 1000, 2) + _opaque(b"\x7fELF" * 250), 0)),  # WRITE
        (False, _reply(3, 0, struct.pack(">I", 0) + struct.pack(">I", 1) + _fattr(owner_after, 0o100755)
                       + struct.pack(">2I", 1000, 2) + b"\0" * 8)),
        (True, _call(4, 2, _opaque(FILE_FH) + _sattr(0o4755) + struct.pack(">I", 0), 0)),  # SETATTR mode 4755
        (False, _reply(4, 0, struct.pack(">I", 0) + struct.pack(">I", 1) + _fattr(owner_after, 0o104755))),
    ]


def test_setuid_shell_planted_as_root_is_high(tmp_path) -> None:
    summary = _udp(_plant(owner_after=0), tmp_path / "plant.pcap")
    rows = [(f.action, f.name, f.detail, f.result, f.bytes) for f in summary.files]
    # The names come from the LOOKUP and CREATE that produced the handles.
    assert rows == [
        ("CREATE", "share/bash", "mode 0755", "OK", 0),
        ("WRITE", "share/bash", "", "OK", 1000),
        ("SETATTR", "share/bash", "mode 4755", "OK", 0),
    ]
    (anomaly,) = summary.anomalies
    assert (anomaly.severity, anomaly.title, anomaly.mitre) == ("HIGH", "Setuid root file planted over NFS", "T1548.001")
    assert "share/bash (4755)" in anomaly.description and "no_root_squash" in anomaly.description
    assert (anomaly.src, anomaly.dst) == (CLIENT, SERVER)


def test_a_squashed_root_plants_nothing(tmp_path) -> None:
    # root_squash: the server made the file nobody's, so the setuid bit
    # gives nobody's rights -- not the finding.
    summary = _udp(_plant(owner_after=65534), tmp_path / "squashed.pcap")
    assert not summary.anomalies


def test_uid_zero_mount_calls_and_null_pings_are_not_findings(tmp_path) -> None:
    summary = _udp([
        (True, struct.pack(">10I", 9, 0, 2, 100003, 3, 0, 0, 0, 0, 0)),  # NULL, AUTH_NULL
        (False, struct.pack(">6I", 9, 1, 0, 0, 0, 0)),
        (True, _call(10, 19, _opaque(ROOT_FH), 0)),  # FSINFO as root, as a mount does
        (False, _reply(10, 0)),
        (True, _call(11, 1, _opaque(ROOT_FH), 0)),  # GETATTR as root
        (False, _reply(11, 0)),
    ], tmp_path / "mount.pcap")
    assert not summary.anomalies
    assert summary.status_codes == {"OK": 3}  # a NULL reply carries no status: it is not "truncated"
    assert summary.responses == {"NULL": 1, "FSINFO": 1, "GETATTR": 1}


def test_repeated_refusals_are_medium(tmp_path) -> None:
    messages = []
    for xid in range(20, 32):
        messages += [(True, _call(xid, 3, _opaque(ROOT_FH) + _opaque(f"secret{xid}".encode()), 1000)),
                     (False, _reply(xid, 13))]
    (anomaly,) = _udp(messages, tmp_path / "denied.pcap").anomalies
    assert (anomaly.severity, anomaly.title, anomaly.mitre) == ("MEDIUM", "NFS Access Denied", "T1083")
    assert "refused 12 call(s)" in anomaly.description


def test_two_rpc_records_in_one_tcp_segment(tmp_path) -> None:
    def marked(*messages: bytes) -> bytes:
        return b"".join(struct.pack(">I", 0x80000000 | len(m)) + m for m in messages)

    lookup = _call(40, 3, _opaque(ROOT_FH) + _opaque(b"docs"), 3125)
    remove = _call(41, 12, _opaque(SHARE_FH) + _opaque(b"report.pdf"), 3125)
    replies = marked(_reply(40, 0, _opaque(SHARE_FH) + struct.pack(">2I", 0, 0)), _reply(41, 0, struct.pack(">2I", 0, 0)))
    # Both replies ride one segment. The REMOVE was called before the
    # LOOKUP's reply named its directory, so its name is the bare one.
    pkts = [Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=900, dport=2049, flags="PA") / Raw(marked(lookup)),
            Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=900, dport=2049, flags="PA") / Raw(marked(remove)),
            Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=2049, dport=900, flags="PA") / Raw(replies)]
    for i, pkt in enumerate(pkts):
        pkt.time = 1_700_000_100 + i
    path = tmp_path / "tcp.pcap"
    wrpcap(str(path), pkts)
    summary = analyze_nfs(path, show_status=False)
    assert summary.status_codes == {"OK": 2}
    ((action, name, result),) = [(f.action, f.name, f.result) for f in summary.files]
    assert (action, result) == ("REMOVE", "OK") and name == "report.pdf"
