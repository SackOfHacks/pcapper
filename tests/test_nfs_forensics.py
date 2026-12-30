"""--nfs: who mounted what, what was done to which file with the server's
answer, and what the port mapper and the mount service gave away. The messages
are built byte for byte from RFC 1813, 1833, 5531, 7530 and 8881."""

from __future__ import annotations

import struct

import pytest
from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

from pcapper.nfs import analyze_nfs
from pcapper.nfs_wire import MOUNT, NFS, PORTMAP, record_size
from pcapper.reporting import render_nfs_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.utils import clear_analysis_memo

T0 = 1_700_000_000.0
CLIENT, SERVER, OUTSIDE = "10.1.1.20", "10.1.1.5", "93.184.216.7"
ROOT, SHARE, FILE = b"R" * 32, b"S" * 32, b"F" * 32
LOOKUP, READ, WRITE, CREATE, REMOVE, RENAME, SETATTR = 3, 6, 7, 8, 12, 14, 2


def _u32(*values: int) -> bytes:
    return struct.pack(f">{len(values)}I", *values)


def _opaque(data) -> bytes:
    data = data.encode() if isinstance(data, str) else data
    return _u32(len(data)) + data + b"\0" * (-len(data) % 4)


def _credential(user) -> bytes:
    if user is None:
        return _u32(0, 0)
    body = _u32(0) + _opaque("build-host") + _u32(user, user, 0)
    return _u32(1, len(body)) + body


def _call(number: int, procedure: int, arguments: bytes = b"", user=1000, program: int = NFS, version: int = 3) -> bytes:
    return _u32(number, 0, 2, program, version, procedure) + _credential(user) + _u32(0, 0) + arguments


def _taken(number: int, body: bytes = b"") -> bytes:
    return _u32(number, 1, 0, 0, 0, 0) + body


def _done(number: int, body: bytes = b"") -> bytes:
    return _taken(number, _u32(0) + body)


def _attributes(user: int, mode: int = 0o100644) -> bytes:
    return _u32(1) + _u32(1, mode, 1, user, 0) + bytes(64)


def _set(mode=None) -> bytes:
    return (_u32(1, mode) if mode is not None else _u32(0)) + _u32(0, 0, 0, 0, 0)


def _packets(messages, udp: bool = True, client: str = CLIENT, port: int = 2049):
    out, places = [], {True: 1, False: 1}
    for ours, data in messages:
        src, dst, sport, dport = (client, SERVER, 800, port) if ours else (SERVER, client, port, 800)
        if udp:
            layer = UDP(sport=sport, dport=dport) / Raw(data)
        else:
            data = _u32(0x80000000 | len(data)) + data
            layer = TCP(sport=sport, dport=dport, seq=places[ours], flags="PA") / Raw(data)
            places[ours] += len(data)
        out.append(Ether() / IP(src=src, dst=dst) / layer)
    return out


def _analyze(tmp_path, packets, name: str = "nfs.pcap"):
    for n, pkt in enumerate(packets):
        pkt.time = T0 + n
    path = tmp_path / name
    wrpcap(str(path), packets)
    clear_analysis_memo()
    return analyze_nfs(path, show_status=False)


def _titles(summary):
    return [(row["severity"], row["summary"], row["src"], row["dst"], row.get("attack")) for row in summary.detections]


def _ops(summary):
    return [(row.action, row.name, row.outcome) for row in summary.files]


def _mounted(path: str = "/srv/share", handle: bytes = ROOT):
    return [(True, _call(900, 1, _opaque(path), 0, MOUNT)), (False, _done(900, _opaque(handle) + _u32(1, 1)))]


def _planted(owner: int):
    """Root copies a shell to the export and gives it the setuid bit."""
    return _mounted() + [
        (True, _call(2, CREATE, _opaque(ROOT) + _opaque("bash") + _u32(0) + _set(0o755), 0)),
        (False, _done(2, _u32(1) + _opaque(FILE) + _attributes(owner, 0o100755) + _u32(0, 0))),
        (True, _call(3, WRITE, _opaque(FILE) + _u32(0, 0, 1000, 2) + _opaque(bytes(1000)), 0)),
        (False, _done(3, _u32(0) + _attributes(owner, 0o100755) + _u32(1000, 2) + bytes(8))),
        (True, _call(4, SETATTR, _opaque(FILE) + _set(0o4755) + _u32(0), 0)),
        (False, _done(4, _u32(0) + _attributes(owner, 0o104755)))]


def test_a_mount_names_the_files_below_it(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets(_planted(0)))
    row = summary.mounts[0]
    assert (row.packet, row.client, row.machine, row.server, row.path, row.what, row.outcome) == (
        1, CLIENT, "build-host", SERVER, "/srv/share", "mount", "done")
    assert [(op.action, op.name, op.detail, op.outcome, op.owner, op.bytes, op.packet) for op in summary.files] == [
        ("create", "/srv/share/bash", "mode 0755", "done", "0", 0, 3), ("write", "/srv/share/bash", "", "done", "0", 1000, 5),
        ("change", "/srv/share/bash", "mode 4755", "done", "0", 0, 7)]
    client = summary.clients[0]
    assert (dict(client.machines), client.users, client.call_count, client.refused_count) == ({"build-host": 4}, {0}, 4, 0)
    assert (summary.message_count, summary.call_count, summary.unanswered_count) == (8, 4, 0)


def test_a_setuid_file_that_stays_roots(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets(_planted(0)))
    assert _titles(summary) == [("high", "Setuid root file planted over NFS", CLIENT, SERVER, "T1548.001")]
    assert "/srv/share/bash (4755)" in summary.detections[0]["details"] and summary.detections[0]["packet"] == 7
    assert _titles(_analyze(tmp_path, _packets(_planted(65534)))) == []  # the server made root's files nobody's


def test_an_export_that_trusts_root(tmp_path) -> None:
    assert _titles(_analyze(tmp_path, _packets(_planted(0)[:4]))) == [("low", "NFS export trusts root of its clients", CLIENT, SERVER, None)]


def test_what_every_mount_does_is_no_finding(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets([
        (True, _call(9, 0, user=None)), (False, _taken(9)), (True, _call(10, 19, _opaque(ROOT), 0)), (False, _done(10)),
        (True, _call(11, 1, _opaque(ROOT), 0)), (False, _done(11))]))
    assert summary.detections == [] and dict(summary.procedures) == {"NULL": 1, "FSINFO": 1, "GETATTR": 1} and dict(summary.outcomes) == {"done": 2}


def test_refused_files(tmp_path) -> None:
    def tries(count: int):
        return [pair for n in range(count) for pair in (
            (True, _call(20 + n, LOOKUP, _opaque(ROOT) + _opaque(f"secret{n}"))), (False, _taken(20 + n, _u32(13))))]

    few = _analyze(tmp_path, _packets(_mounted() + tries(2)))
    assert _titles(few) == [("low", "Access refused over NFS", CLIENT, SERVER, None)] and few.clients[0].refused_count == 2
    many = _analyze(tmp_path, _packets(_mounted() + tries(12)))
    assert _titles(many) == [("warning", "Many files refused over NFS", CLIENT, SERVER, "T1083")]
    assert many.detections[0]["details"] == f"{SERVER} refused 12 calls: /srv/share/secret0, /srv/share/secret1, /srv/share/secret2 +9"


def test_a_server_that_does_not_take_the_user(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets([(True, _call(1, 1, _opaque(ROOT))), (False, _u32(1, 1, 1, 1, 5))]))
    assert dict(summary.outcomes) == {"user not accepted": 1} and summary.clients[0].refused_count == 1


def test_a_denial_over_tcp_is_the_shortest_answer(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets([(True, _call(1, 1, _opaque(ROOT))), (False, _u32(1, 1, 1, 1, 5))], udp=False))
    assert summary.message_count == 2 and dict(summary.outcomes) == {"user not accepted": 1}


def test_a_refused_file_and_another_user(tmp_path) -> None:
    def read(number: int, user: int, status: int):
        body = b"" if status else _u32(0, 100, 1) + _opaque(bytes(100))
        return [(True, _call(number, READ, _opaque(FILE) + _u32(0, 0, 100), user)), (False, _taken(number, _u32(status) + body))]

    named = [(True, _call(1, LOOKUP, _opaque(ROOT) + _opaque("payroll.xls"))), (False, _done(1, _opaque(FILE) + _u32(0, 0)))]
    summary = _analyze(tmp_path, _packets(_mounted() + named + read(2, 1000, 13) + read(3, 501, 0)))
    assert ("warning", "Refused NFS file given to another user", CLIENT, SERVER, None) in _titles(summary)
    assert [(op.action, op.user, op.outcome, op.bytes) for op in summary.files] == [
        ("read", 1000, "refused: access denied", 0), ("read", 501, "done", 100)]
    assert len(_titles(_analyze(tmp_path, _packets(_mounted() + named + read(2, 1000, 13) + read(3, 1000, 0))))) == 1  # the same user, later


@pytest.mark.parametrize("procedure, count, title, severity", [
    (READ, 100, "Many files read over NFS", "warning"), (READ, 99, "", ""), (RENAME, 50, "Many files rewritten over NFS", "high"),
    (REMOVE, 100, "Many files changed over NFS", "warning")])
def test_many_files(tmp_path, procedure, count, title, severity) -> None:
    messages = []
    for n in range(count):
        if procedure == READ:
            messages += [(True, _call(n, READ, _opaque(struct.pack(">I", n) * 8) + _u32(0, 0, 100))),
                         (False, _done(n, _u32(0, 100, 1) + _opaque(bytes(100))))]
        else:
            more = _opaque(SHARE) + _opaque(f"{n}.locked") if procedure == RENAME else b""
            messages += [(True, _call(n, procedure, _opaque(SHARE) + _opaque(f"{n}.doc") + more)), (False, _done(n, bytes(8)))]
    assert [(row[1], row[0]) for row in _titles(_analyze(tmp_path, _packets(messages)))] == ([(title, severity)] if title else [])


def test_a_renamed_file_keeps_its_handle(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets(_planted(65534)[:4] + [
        (True, _call(5, RENAME, _opaque(ROOT) + _opaque("bash") + _opaque(ROOT) + _opaque("sh"))), (False, _done(5, bytes(16))),
        (True, _call(6, SETATTR, _opaque(FILE) + _set(0o700) + _u32(0))), (False, _done(6, _u32(0) + _attributes(1000)))]))
    assert _ops(summary)[1:] == [("rename", "/srv/share/bash", "done"), ("change", "/srv/share/sh", "done")]
    assert summary.files[1].target == "/srv/share/sh"


def test_a_call_without_an_answer(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets([(True, _call(1, REMOVE, _opaque(ROOT) + _opaque("a")))] * 2))
    assert _ops(summary) == [("delete", "a", "no answer captured")]  # it was sent twice
    assert (summary.call_count, summary.unanswered_count) == (2, 1)


def test_records_that_share_or_cross_segments(tmp_path) -> None:
    def marked(*messages: bytes) -> bytes:
        return b"".join(_u32(0x80000000 | len(data)) + data for data in messages)

    gone = _call(41, REMOVE, _opaque(SHARE) + _opaque("a.pdf"))
    asked = marked(_call(40, LOOKUP, _opaque(ROOT) + _opaque("docs"))) + _u32(20) + gone[:20] + marked(gone[20:])  # the second in two fragments
    told = marked(_done(40, _opaque(SHARE) + _u32(0, 0)), _done(41, _u32(0, 0)))

    def segment(ours: bool, data: bytes, seq: int):
        ends = (CLIENT, SERVER, 900, 2049) if ours else (SERVER, CLIENT, 2049, 900)
        return Ether() / IP(src=ends[0], dst=ends[1]) / TCP(sport=ends[2], dport=ends[3], flags="PA", seq=seq) / Raw(data)

    for cut in (60, len(asked) - 30, len(asked)):
        parts = [data for data in (asked[:cut], asked[cut:]) if data]
        packets = [segment(True, data, 1 + (cut if n else 0)) for n, data in enumerate(parts)]
        answers = [segment(False, told[:50], 1), segment(False, told[50:], 51)]
        assert _ops(_analyze(tmp_path, packets + answers)) == [("delete", "docs/a.pdf", "done")]
    assert record_size(b"GET / HTTP/1.1\r\n") == 0 and record_size(b"\x80\0") is None


def test_exports_and_who_may_mount_them(tmp_path) -> None:
    listed = _u32(1) + _opaque("/srv") + _u32(1) + _opaque("10.1.1.0/24") + _u32(0) + _u32(1) + _opaque("/pub") + _u32(0) + _u32(0)
    summary = _analyze(tmp_path, _packets([(True, _call(1, 5, user=None, program=MOUNT)), (False, _taken(1, listed))], port=20048))
    assert [(row.server, row.path, row.open_to) for row in summary.exports] == [(SERVER, "/srv", "10.1.1.0/24"), (SERVER, "/pub", "everybody")]
    assert _titles(summary) == [("low", "NFS exports listed", CLIENT, SERVER, "T1135"), ("low", "NFS export open to every host", "", SERVER, None)]


def test_a_refused_mount(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets([(True, _call(1, 1, _opaque("/srv"), 0, MOUNT)), (False, _taken(1, _u32(13)))], port=20048))
    assert summary.mounts[0].outcome == "refused: access denied" and _titles(summary)[0][1] == "Access refused over NFS"


def test_a_port_mapper_that_names_its_services(tmp_path) -> None:
    told = _u32(1, NFS, 3, 6, 2049, 1, MOUNT, 3, 17, 20048, 0)
    summary = _analyze(tmp_path, _packets([(True, _call(1, 4, user=None, program=PORTMAP, version=2)), (False, _taken(1, told))], port=111))
    assert [(row.service, row.protocol, row.port, row.asked_count) for row in summary.services] == [
        ("NFS v3", "TCP", 2049, 0), ("mount v3", "UDP", 20048, 0)]
    assert _titles(summary) == [("low", "RPC services of a host listed", CLIENT, SERVER, None)]
    assert "no NFS, only the port mapper" in render_nfs_summary(summary)


def test_the_newer_port_mapper_answers_with_an_address(tmp_path) -> None:
    ask = _u32(MOUNT, 3) + _opaque("tcp") + _opaque("") + _opaque("rpcb")
    summary = _analyze(tmp_path, _packets([(True, _call(1, 3, ask, None, PORTMAP, 4)), (False, _taken(1, _opaque("10.1.1.5.78.80")))], port=111))
    row = summary.services[0]
    assert (row.service, row.protocol, row.port, row.asked_count, row.answer_count) == ("mount v3", "TCP", 20048, 1, 1)


def test_one_service_looked_for_on_many_hosts(tmp_path) -> None:
    packets = []
    for host in range(1, 7):
        ask = _call(host, 3, _u32(100232, 10, 17, 0), None, PORTMAP, 2)
        packets.append(Ether() / IP(src=CLIENT, dst=f"10.1.2.{host}") / UDP(sport=800, dport=111) / Raw(ask))
    packets.append(Ether() / IP(src="10.1.2.1", dst=CLIENT) / UDP(sport=111, dport=800) / Raw(_taken(1, _u32(32773))))
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [("warning", "RPC service looked for on many hosts", CLIENT, "", "T1046")]
    assert summary.detections[0]["details"] == "sadmind v10 asked of 6 port mappers, 1 have it"


def test_an_export_that_answers_the_internet(tmp_path) -> None:
    assert _titles(_analyze(tmp_path, _packets(_mounted(), client=OUTSIDE))) == [("warning", "NFS answers the internet", OUTSIDE, SERVER, None)]


# --- version 4


def _bits(*numbers: int) -> bytes:
    words = [0] * (max(numbers, default=-1) // 32 + 1)
    for number in numbers:
        words[number // 32] |= 1 << number % 32
    return _u32(len(words), *words)


def _values4(owner: str = "root@corp", mode: int = 0o100644) -> bytes:
    return _bits(1, 3, 4, 33, 36, 37) + _opaque(_u32(1) + bytes(8) + struct.pack(">Q", 5) + _u32(mode) + _opaque(owner) + _opaque("root@corp"))


def _compound(number: int, *operations: bytes, user: int = 0) -> bytes:
    return _call(number, 1, _opaque("") + _u32(1, len(operations)) + b"".join(operations), user, version=4)


def _results(number: int, *results: bytes, status: int = 0) -> bytes:
    return _taken(number, _u32(status) + _opaque("") + _u32(len(results)) + b"".join(results))


SEQUENCE = _u32(53) + bytes(16) + _u32(1, 0, 0, 1)
SEQUENCED = _u32(53, 0) + bytes(16) + _u32(1, 0, 0, 0, 0)
STATE, CHANGE = bytes(16), _u32(1) + bytes(16)


def _version_4():
    """A client goes to /srv, creates a file there, writes it, makes it setuid and renames it; then a delete is refused."""
    creates = _u32(18, 1, 2, 0) + bytes(8) + _opaque("owner") + _u32(1, 0) + _bits(33) + _opaque(_u32(0o644)) + _u32(0) + _opaque("bash")
    created = _u32(18, 0) + STATE + CHANGE + _u32(0) + _bits(33) + _u32(0)
    return [
        (True, _compound(1, SEQUENCE, _u32(24), _u32(15) + _opaque("srv"), _u32(10), _u32(9) + _bits(1, 4))),
        (False, _results(1, SEQUENCED, _u32(24, 0), _u32(15, 0), _u32(10, 0) + _opaque(SHARE),
                         _u32(9, 0) + _bits(1, 4) + _opaque(_u32(2) + bytes(8)))),
        (True, _compound(2, SEQUENCE, _u32(22) + _opaque(SHARE), creates, _u32(10), _u32(9) + _bits(33, 36))),
        (False, _results(2, SEQUENCED, _u32(22, 0), created, _u32(10, 0) + _opaque(FILE), _u32(9, 0) + _values4())),
        (True, _compound(3, SEQUENCE, _u32(22) + _opaque(FILE), _u32(38) + STATE + bytes(8) + _u32(2) + _opaque(bytes(1000)))),
        (False, _results(3, SEQUENCED, _u32(22, 0), _u32(38, 0, 1000, 2) + bytes(8))),
        (True, _compound(4, SEQUENCE, _u32(22) + _opaque(FILE), _u32(34) + STATE + _bits(33) + _opaque(_u32(0o4755)), _u32(9) + _bits(33, 36))),
        (False, _results(4, SEQUENCED, _u32(22, 0), _u32(34, 0) + _bits(33), _u32(9, 0) + _values4(mode=0o104755))),
        (True, _compound(5, SEQUENCE, _u32(22) + _opaque(SHARE), _u32(32), _u32(22) + _opaque(SHARE), _u32(29) + _opaque("bash") + _opaque("sh"))),
        (False, _results(5, SEQUENCED, _u32(22, 0), _u32(32, 0), _u32(22, 0), _u32(29, 0) + CHANGE + CHANGE)),
        (True, _compound(6, SEQUENCE, _u32(22) + _opaque(SHARE), _u32(28) + _opaque("keep"), user=1000)),
        (False, _results(6, SEQUENCED, _u32(22, 0), _u32(28, 13), status=13))]


def test_version_4_reads_the_operations_of_a_compound(tmp_path) -> None:
    summary = _analyze(tmp_path, _packets(_version_4(), udp=False))
    assert [(op.action, op.name, op.target, op.detail, op.outcome, op.owner, op.bytes, op.user) for op in summary.files] == [
        ("create", "/srv/bash", "", "mode 0644", "done", "root", 0, 0), ("write", "/srv/bash", "", "", "done", "", 1000, 0),
        ("change", "/srv/bash", "", "mode 4755", "done", "root", 0, 0), ("rename", "/srv/bash", "/srv/sh", "", "done", "", 0, 0),
        ("delete", "/srv/keep", "", "", "refused: access denied", "", 0, 1000)]
    assert _titles(summary) == [("high", "Setuid root file planted over NFS", CLIENT, SERVER, "T1548.001"),
                                ("low", "Access refused over NFS", CLIENT, SERVER, None)]
    assert summary.versions == {"NFSv4": 6} and summary.procedures["v4 SEQUENCE"] == 6


def test_captures_merge_by_client(tmp_path) -> None:
    one, two = _analyze(tmp_path, _packets(_planted(65534))), _analyze(tmp_path, _packets(_version_4(), udp=False), "two.pcap")
    both = merge_generic_rollup_summaries([one, two])
    assert (len(both.clients), both.clients[0].call_count, both.clients[0].users, len(both.files)) == (1, 10, {0, 1000}, 8)
    assert "1 client -> 1 server" in render_nfs_summary(both)


@pytest.mark.parametrize("cut", range(30, 200, 17))
def test_a_message_cut_short_is_no_error(tmp_path, cut) -> None:
    messages = [(ours, data[:cut]) for ours, data in _version_4() + _planted(0)]
    assert _analyze(tmp_path, _packets(messages)).errors == []
