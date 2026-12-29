"""SMB read from whole messages: a file is one file with its own name and
hash, a reply is a reply, and a finding says what the server answered."""

from __future__ import annotations

import hashlib
import struct
from collections import Counter

import pytest
import smb_talk as t
from scapy.all import IP, TCP, Ether, Raw, wrpcap

from pcapper.files import analyze_files
from pcapper.malware import analyze_malware
from pcapper.reporting import render_smb_summary
from pcapper.smb import analyze_smb
from pcapper.utils import detect_file_type_bytes, ntlm_names

CLIENT, SERVER = "10.0.0.5", "10.0.0.9"
FID = b"F" * 16
PROGRAM = b"MZ" + bytes(range(256)) * 400  # 102,402 bytes: many segments
ACCESS_DENIED, LOGON_FAILURE = 0xC0000022, 0xC000006D


def _found(path) -> dict[str, tuple[str, str]]:
    """Title -> (severity, description) of the SMB findings."""
    return {a.title: (a.severity, a.description) for a in analyze_smb(path, show_status=False).anomalies}


def _copy(name: str = "tool.exe", data: bytes = PROGRAM, share: str = "ADMIN$", action: int = 2) -> t.Talk:
    """The client writes ``data`` to a file in two WRITEs."""
    half = len(data) // 2
    return (t.Talk().logged_on(share=share).ask(t.create(name, disposition=5)).answer(t.created(FID, action=action))
            .ask(t.write(FID, data[:half])).answer(t.written(half))
            .ask(t.write(FID, data[half:], half, mid=7)).answer(t.written(len(data) - half, mid=7)))


class TestFiles:
    def test_a_file_in_many_segments_is_one_file_with_its_hash(self, tmp_path) -> None:
        talk = _copy()
        talk.packets[20], talk.packets[21] = talk.packets[21], talk.packets[20]  # out of order
        [found] = analyze_files(t.save(tmp_path / "copy.pcap", talk), show_status=False).artifacts
        assert (found.filename, found.size_bytes, found.src_ip, found.dst_ip) == ("tool.exe", len(PROGRAM), CLIENT, SERVER)
        assert found.sha256 == hashlib.sha256(PROGRAM).hexdigest()
        assert found.note == f"SMB2 write \\\\{SERVER}\\ADMIN$\\tool.exe"

    def test_a_file_with_a_missing_segment_says_so(self, tmp_path) -> None:
        talk = _copy()
        del talk.packets[25]
        [found] = analyze_files(t.save(tmp_path / "gap.pcap", talk), show_status=False).artifacts
        assert "TRUNCATED" in found.note

    def test_a_file_read_from_a_share_flows_to_the_client(self, tmp_path) -> None:
        talk = (t.Talk().logged_on(share="public").ask(t.create("notes.txt")).answer(t.created(FID, size=11))
                .ask(t.read(FID, 4096)).answer(t.returned(b"hello world")))
        [found] = analyze_files(t.save(tmp_path / "read.pcap", talk), show_status=False).artifacts
        assert (found.filename, found.src_ip, found.dst_ip, found.to_server) == ("notes.txt", SERVER, CLIENT, False)
        assert (found.file_type, found.sha256) == ("TEXT", hashlib.sha256(b"hello world").hexdigest())

    def test_a_named_pipe_is_not_a_file(self, tmp_path) -> None:
        talk = (t.Talk().logged_on(share="IPC$").ask(t.create("svcctl")).answer(t.created(FID))
                .ask(t.write(FID, b"\x05\0\x0b" + bytes(60))).answer(t.written(63)))
        path = t.save(tmp_path / "pipe.pcap", talk)
        assert not analyze_files(path, show_status=False).artifacts
        text = render_smb_summary(analyze_smb(path, show_status=False))
        assert "Named pipes" in text and "svcctl" in text and "Files" not in text


class TestReport:
    def test_reads_and_writes_carry_the_files_name_share_and_size(self, tmp_path) -> None:
        summary = analyze_smb(t.save(tmp_path / "ops.pcap", _copy()), show_status=False)
        # The two writes to the open file are one entry with the size of both.
        assert [(o.action, o.filename, o.share, o.size, o.count) for o in summary.files] == [
            ("Create", "tool.exe", f"\\\\{SERVER}\\ADMIN$", 0, 1), ("Write", "tool.exe", f"\\\\{SERVER}\\ADMIN$", len(PROGRAM), 2)]
        assert summary.files[1].last_ts > summary.files[1].ts and "Write ×2" in render_smb_summary(summary)

    def test_a_long_transfer_takes_one_entry_and_a_refused_call_its_own(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr("pcapper.smb.MAX_SMB_FILES", 6)
        talk = t.Talk().logged_on().ask(t.create("log.txt", mid=20)).answer(t.created(FID, mid=20))
        for mid in range(30, 60):
            talk.ask(t.read(FID, 10, mid=mid)).answer(t.returned(b"x" * 10, mid=mid) if mid != 45 else t.smb2(
                8, bytes(9), reply=True, status=ACCESS_DENIED, mid=mid, tree=5))
        talk.ask(t.create("next.txt", mid=70)).answer(t.created(FID, mid=70)).ask(t.read(FID, 10, mid=71)).answer(t.returned(b"y" * 7, mid=71))
        summary = analyze_smb(t.save(tmp_path / "long.pcap", talk), show_status=False)
        assert [(o.action, o.filename, o.size, o.count) for o in summary.files] == [
            ("Open", "log.txt", 0, 1), ("Read", "log.txt", 290, 29), ("Read refused", "log.txt", 0, 1), ("Open", "next.txt", 0, 1), ("Read", "next.txt", 7, 1)]
        assert not summary.errors

    def test_messages_are_counted_not_segments(self, tmp_path) -> None:
        summary = analyze_smb(t.save(tmp_path / "count.pcap", _copy()), show_status=False)
        assert summary.versions == {"SMB2/3": 11}
        assert sum(summary.requests.values()) == 5 and sum(summary.responses.values()) == 6
        assert summary.smb_packets > 70  # the segments

    def test_compounded_calls_are_one_message_each(self, tmp_path) -> None:
        first, second = t.create("a.txt"), t.smb2(6, bytes(24), mid=5, tree=5)
        first += bytes(-len(first) % 8)
        pair = first[:20] + struct.pack("<I", len(first)) + first[24:] + second
        summary = analyze_smb(t.save(tmp_path / "pair.pcap", t.Talk().logged_on().ask(pair)), show_status=False)
        assert summary.requests["SMB2:Create"] == 1 and summary.requests["SMB2:Close"] == 1

    def test_signing_is_counted_where_signing_applies(self, tmp_path) -> None:
        talk = t.Talk().logged_on().ask(t.smb2(13, bytes(4), mid=9, signed=True))
        summary = analyze_smb(t.save(tmp_path / "signed.pcap", talk), show_status=False)
        # The negotiation and the logon are never signed; the mount and its reply were not.
        assert (summary.signed_packets, summary.unsigned_packets) == (1, 2)


class TestAdminShares:
    @pytest.mark.parametrize("reply, title, severity", [
        (t.mount_reply(), "Administrative share opened", "MEDIUM"),
        (t.mount_reply(ACCESS_DENIED), "Administrative share refused", "LOW"),
        (None, "Administrative share opened", "MEDIUM"),
    ])
    def test_graded_by_the_servers_answer(self, tmp_path, reply, title, severity) -> None:
        talk = t.Talk().answer(t.negotiated()).ask(t.logon("alice")).answer(t.logon_reply()).ask(t.mount(f"\\\\{SERVER}\\C$"))
        if reply:
            talk.answer(reply)
        found = _found(t.save(tmp_path / "share.pcap", talk))
        assert found[title][0] == severity
        assert ("no answer captured" in found[title][1]) == (reply is None)

    def test_a_program_opened_is_not_a_program_created(self, tmp_path) -> None:
        copied = "Program copied to an administrative share"
        assert copied not in _found(t.save(tmp_path / "opened.pcap", _copy(action=1)))
        assert _found(t.save(tmp_path / "created.pcap", _copy()))[copied] == ("HIGH", f"tool.exe on \\\\{SERVER}\\ADMIN$")
        assert copied not in _found(t.save(tmp_path / "public.pcap", _copy(share="public")))  # the file report tells of that one


class TestTraces:
    """What tools and ransomware leave behind."""

    def _written(self, tmp_path, *names: tuple[str, str], name: str = "share.pcap", then: tuple[bytes, ...] = ()):
        """Files read, each written back under a second name."""
        talk = t.Talk().logged_on(share="data")
        for number, (old, new) in enumerate(names):
            first, second = bytes([number + 1]) * 16, bytes([number + 101]) * 16
            talk.ask(t.create(old, mid=10 + 8 * number)).answer(t.created(first, size=9, mid=10 + 8 * number))
            talk.ask(t.read(first, 9, mid=11 + 8 * number)).answer(t.returned(b"some text", mid=11 + 8 * number))
            talk.ask(t.create(new, mid=12 + 8 * number, disposition=2)).answer(t.created(second, action=2, mid=12 + 8 * number))
            talk.ask(t.write(second, b"0123456789", mid=13 + 8 * number)).answer(t.written(10, mid=13 + 8 * number))
        return _found(t.save(tmp_path / name, talk))

    def test_files_of_many_kinds_under_one_new_extension(self, tmp_path) -> None:
        many = [("a.docx", "a.locked"), ("b.xlsx", "b.locked"), ("c.pdf", "c.locked"), ("d.docx", "d.docx.locked"), ("e.txt", "e.txt.locked")]
        grade, text = self._written(tmp_path, *many)["Files rewritten under a new extension"]
        assert grade == "HIGH" and text.startswith(f"5 files of 4 kinds on \\\\{SERVER}\\data read and written back as .locked")
        # Documents exported to one format are no ransomware, nor are a few files.
        exported = [(f"{n}.docx", f"{n}.pdf") for n in range(8)]
        assert not self._written(tmp_path, *exported, name="export.pcap") and not self._written(tmp_path, *many[:4], name="few.pcap")

    def test_the_pipe_of_a_remote_command_service(self, tmp_path) -> None:
        def pipe(name: str) -> dict:
            return _found(t.save(tmp_path / "pipe.pcap", t.Talk().logged_on(share="IPC$").ask(t.create(name)).answer(t.created(FID))))
        assert pipe("PSEXESVC")["Commands run on another host"] == ("HIGH", "through the service of PsExec (pipe PSEXESVC)")
        assert pipe("msagent_5f")["Pipe of an implant opened"][0] == "HIGH" and not pipe("svcctl")


class TestLogons:
    def _tries(self, tmp_path, users: list[str], name: str = "logons.pcap") -> dict[str, tuple[str, str]]:
        talks = [t.Talk(sport=50000 + n).answer(t.negotiated()).ask(t.logon(user)).answer(t.logon_reply(LOGON_FAILURE))
                 for n, user in enumerate(users)]
        return _found(t.save(tmp_path / name, *talks))

    def test_failures_are_graded_like_ldaps(self, tmp_path) -> None:
        assert self._tries(tmp_path, ["bob"] * 2, "few.pcap")["SMB logons refused"][0] == "LOW"
        assert self._tries(tmp_path, ["bob"] * 10, "guess.pcap")["SMB password guessing"][0] == "HIGH"
        assert self._tries(tmp_path, ["a1", "b2", "c3", "d4", "e5"], "spray.pcap")["SMB password spraying"][0] == "HIGH"

    def test_refused_null_sessions_are_neither_guessing_nor_sessions(self, tmp_path) -> None:
        talks = [t.Talk(sport=50000 + n).answer(t.negotiated()).ask(t.logon("")).answer(t.logon_reply(ACCESS_DENIED))
                 for n in range(12)]
        summary = analyze_smb(t.save(tmp_path / "null.pcap", *talks), show_status=False)
        assert [(a.severity, a.title) for a in summary.anomalies] == [("INFO", "Anonymous session refused")]
        assert not summary.sessions

    def test_an_accepted_null_session_is_reported_once_where_it_happened(self, tmp_path) -> None:
        talk = t.Talk().answer(t.negotiated()).ask(t.logon("")).answer(t.logon_reply(flags=2))
        talk.ask(*[t.smb2(13, bytes(4), mid=n) for n in range(5, 25)], mss=100)
        [found] = analyze_smb(t.save(tmp_path / "open.pcap", talk), show_status=False).anomalies
        assert (found.severity, found.title, found.packet_index) == ("LOW", "Anonymous session accepted", 5)

    def test_many_servers_stand_out_from_a_few(self, tmp_path) -> None:
        def reach(count: int) -> list[t.Talk]:
            return [t.Talk(server=f"10.0.1.{n}").logged_on(share="data") for n in range(1, count + 1)]
        assert "Many SMB servers contacted" not in _found(t.save(tmp_path / "eleven.pcap", *reach(11)))
        assert "12 servers" in _found(t.save(tmp_path / "twelve.pcap", *reach(12)))["Many SMB servers contacted"][1]


class TestSmb1:
    def _talk(self) -> t.Talk:
        """A plain-string logon, a mount, a file written: ids come from the replies."""
        def wide(text: str) -> bytes:
            return text.encode("utf-16le") + b"\0\0"
        setup = struct.pack("<BBHHHHIHHII", 0xFF, 0, 0, 4356, 10, 0, 0, 0, 0, 0, 0)
        tree = struct.pack("<BBHHH", 0xFF, 0, 0, 0, 1)
        opened = struct.pack("<BBHBHIIIQIIIIB", 0xFF, 0, 0, 0, 0, 0, 0, 0x12019F, 0, 0, 7, 5, 0, 2)
        opened = opened[:5] + struct.pack("<H", len("run.bat") * 2) + opened[7:]
        reply = struct.pack("<BBHBHI", 0xFF, 0, 0, 0, 0x4001, 2) + bytes(57)
        put = struct.pack("<BBHHIIHHHHH", 0xFF, 0, 0, 0x4001, 0, 0, 0, 5, 0, 5, 64)
        return (t.Talk(dport=139)
                .ask(t.smb1(0x73, setup, b"\0" + wide("carol") + wide("PLANT") + wide("Unix") + wide("Samba")))
                .answer(t.smb1(0x73, struct.pack("<BBHH", 0xFF, 0, 0, 0), wide("Unix"), reply=True, uid=100))
                .ask(t.smb1(0x75, tree, b"\0" + wide("\\\\PLC-SRV\\recipes") + b"?????\0", uid=100, mid=2))
                .answer(t.smb1(0x75, struct.pack("<BBHH", 0xFF, 0, 0, 0), b"A:\0", reply=True, uid=100, tid=7, mid=2))
                .ask(t.smb1(0xA2, opened, b"\0" + wide("run.bat"), uid=100, tid=7, mid=3))
                .answer(t.smb1(0xA2, reply, reply=True, uid=100, tid=7, mid=3))
                .ask(t.smb1(0x2F, put, b"\0" + b"hello", uid=100, tid=7, mid=4))
                .answer(t.smb1(0x2F, struct.pack("<BBHHHI", 0xFF, 0, 0, 5, 0, 0), reply=True, uid=100, tid=7, mid=4)))

    def test_a_reply_is_a_reply_and_the_client_is_the_client(self, tmp_path) -> None:
        summary = analyze_smb(t.save(tmp_path / "one.pcap", self._talk()), show_status=False)
        assert sum(summary.requests.values()) == sum(summary.responses.values()) == 4
        assert [(c.client_ip, c.server_ip) for c in summary.conversations] == [(CLIENT, SERVER)]
        assert summary.versions == {"SMB1": 8} and not summary.errors

    def test_names_come_through_the_ids_of_the_replies(self, tmp_path) -> None:
        summary = analyze_smb(t.save(tmp_path / "names.pcap", self._talk()), show_status=False)
        [session] = summary.sessions
        assert (session.username, session.domain, session.smb_version) == ("carol", "PLANT", "SMB1")
        assert [s.name for s in summary.shares] == ["\\\\PLC-SRV\\recipes"]
        assert [(o.action, o.filename, o.share, o.size) for o in summary.files] == [
            ("Create", "run.bat", "\\\\PLC-SRV\\recipes", 0), ("Write", "run.bat", "\\\\PLC-SRV\\recipes", 5)]

    def test_files_deleted_and_renamed(self, tmp_path) -> None:
        def wide(text: str) -> bytes:
            return text.encode("utf-16le") + b"\0\0"
        talk = (self._talk().ask(t.smb1(0x06, b"\x16\0", b"\x04" + wide("old.txt"), uid=100, tid=7, mid=5)).answer(t.smb1(0x06, reply=True, uid=100, tid=7, mid=5))
                .ask(t.smb1(0x07, b"\x16\0", b"\x04" + wide("a.txt") + b"\x04\0" + wide("b.txt"), uid=100, tid=7, mid=6))
                .answer(t.smb1(0x07, reply=True, status=ACCESS_DENIED, uid=100, tid=7, mid=6)))
        summary = analyze_smb(t.save(tmp_path / "gone.pcap", talk), show_status=False)
        assert [(o.action, o.filename) for o in summary.files[2:]] == [("Delete", "old.txt"), ("Rename to b.txt refused", "a.txt")] and not summary.errors

    @pytest.mark.parametrize("mid, severity, title", [
        (0x51, "CRITICAL", "DoublePulsar implant answered"), (0x41, "HIGH", "DoublePulsar implant command")])
    def test_doublepulsar_is_named_by_its_answer(self, tmp_path, mid, severity, title) -> None:
        call = struct.pack("<HHHHBBHIHHHHHBBH", 15, 12, 1, 0, 0, 0, 0, 0xC1A60000, 0, 12, 66, 0, 78, 1, 0, 0x000E)
        talk = (t.Talk().ask(t.smb1(0x32, call, bytes(13), mid=0x41))
                .answer(t.smb1(0x32, reply=True, status=0xC0000002, mid=mid)))
        found = _found(t.save(tmp_path / f"dp{mid}.pcap", talk))
        assert found[title][0] == severity and ("DoublePulsar implant answered" in found) == (mid == 0x51)

    @pytest.mark.parametrize("status, severity", [(0xC0000205, "HIGH"), (0xC0000008, "MEDIUM")])
    def test_the_ms17_010_probe_reads_the_patch_level(self, tmp_path, status, severity) -> None:
        peek = struct.pack("<HHHHBBHIHHHHHBBHH", 0, 0, 0xFFFF, 0xFFFF, 0, 0, 0, 0, 0, 0, 74, 0, 74, 2, 0, 0x23, 0)
        talk = t.Talk().ask(t.smb1(0x25, peek, b"\\PIPE\\\0", mid=9)).answer(t.smb1(0x25, reply=True, status=status, mid=9))
        assert _found(t.save(tmp_path / "probe.pcap", talk))["MS17-010 vulnerability probe"][0] == severity


def test_smbghost_is_an_offset_that_overflows(tmp_path) -> None:
    def compressed(size: int, offset: int) -> bytes:
        return b"\xfcSMB" + struct.pack("<IHHI", size, 1, 0, offset) + bytes(80)
    normal = t.save(tmp_path / "normal.pcap", t.Talk().ask(compressed(4096, 64)))
    attack = t.save(tmp_path / "ghost.pcap", t.Talk().ask(compressed(0xFFFFFFFF, 16)))
    assert not _found(normal)
    assert _found(attack)["SMBGhost exploit attempt (CVE-2020-0796)"][0] == "HIGH"


class TestNtlmNames:
    def test_the_character_set_flag_is_followed(self) -> None:
        assert ntlm_names(b"junk" + t.ntlm3("dave", "SHOP", "HMI-1")) == ("dave", "SHOP", "HMI-1")
        assert ntlm_names(t.ntlm3("dave", "SHOP", "HMI-1", unicode=False)) == ("dave", "SHOP", "HMI-1")

    def test_an_anonymous_logon_is_told_from_no_logon(self) -> None:
        assert ntlm_names(t.ntlm3("")) == ("", "LAB", "WS01")
        assert ntlm_names(b"NTLMSSP\0\x01\0\0\0" + bytes(60)) is None and ntlm_names(b"") is None


def test_a_java_class_is_not_a_macos_program() -> None:
    assert detect_file_type_bytes(b"\xca\xfe\xba\xbe\0\0\0\x34" + bytes(20)) == "Java class"
    assert detect_file_type_bytes(b"\xca\xfe\xba\xbe\0\0\0\x02" + bytes(20)) == "MACHO"


class TestMalware:
    def _titles(self, path) -> Counter:
        return Counter((str(d["severity"]).upper().replace("WARNING", "MEDIUM"), d["summary"]) for d in analyze_malware(path, show_status=False).detections)

    def test_a_program_copied_to_an_admin_share_is_told_once(self, tmp_path) -> None:
        titles = self._titles(t.save(tmp_path / "psexec.pcap", _copy("PSEXESVC.exe")))
        assert titles == {("MEDIUM", "Administrative share opened"): 1, ("HIGH", "Program copied to an administrative share"): 1}

    def test_a_program_on_a_file_share_is_no_payload_until_it_is_disguised(self, tmp_path) -> None:
        def fetched(name: str) -> t.Talk:
            return (t.Talk().logged_on(share="public").ask(t.create(name)).answer(t.created(FID, size=len(PROGRAM)))
                    .ask(t.read(FID, len(PROGRAM))).answer(t.returned(PROGRAM)))
        plain, renamed = (t.save(tmp_path / f"{n}.pcap", fetched(n)) for n in ("setup.exe", "report.pdf"))
        assert self._titles(plain) == {("MEDIUM", "Executable moved between internal hosts"): 1}
        assert self._titles(renamed) == {("HIGH", "Executable disguised as another file type"): 1}
        assert [(p.name, p.hidden) for p in analyze_malware(renamed, show_status=False).programs] == [("report.pdf", "a .pdf name")]

    def test_a_macos_program_over_http_is_a_payload(self, tmp_path) -> None:
        body = b"\xcf\xfa\xed\xfe" + bytes(range(256)) * 4
        request = b"GET /update HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n"
        reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/octet-stream\r\n\r\n" % len(body) + body
        ends = dict(src="10.0.0.5", dst="93.184.216.34"), dict(src="93.184.216.34", dst="10.0.0.5")
        packets = [Ether() / IP(**ends[0]) / TCP(sport=50001, dport=80, flags="PA", seq=1, ack=1) / Raw(request),
                   Ether() / IP(**ends[1]) / TCP(sport=80, dport=50001, flags="PA", seq=1, ack=1 + len(request)) / Raw(reply)]
        for n, packet in enumerate(packets):
            packet.time = t.T0 + n
        wrpcap(str(tmp_path / "mac.pcap"), packets)
        assert self._titles(tmp_path / "mac.pcap") == {("HIGH", "Executable received from a public host"): 1}
