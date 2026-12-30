"""--rpc: every call with its answer, and what the calls did: services and tasks
made, the directory replicated, accounts listed, passwords set, servers told to
log on elsewhere. What was refused or sealed is told apart."""

from __future__ import annotations

import struct
from uuid import UUID

import ot_talk
import pytest
import rpc_talk as t
from scapy.all import rdpcap

from pcapper.pcap_cache import load_packets
from pcapper.reporting import render_rpc_summary, set_verbose_output
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.rpc import analyze_rpc
from pcapper.rpc_names import interface, operation
from pcapper.rpc_wire import RpcReader
from pcapper.utils import transport_of

CLIENT, SERVER, OTHER = "10.0.0.5", "10.0.0.9", "10.0.0.66"


def _analyze(tmp_path, *conversations, name: str = "talk.pcap"):
    return analyze_rpc(ot_talk.save(tmp_path, *conversations, name=name), show_status=False)


def _found(summary) -> list[tuple]:
    return [(item["severity"], item["summary"], item.get("attack")) for item in summary.detections]


def _details(summary) -> str:
    only, = summary.detections
    return only["details"]


def _service(name: str, command: str, answer: bytes = bytes(4) + t.handle(2) + t.OK) -> tuple:
    return 12, t.handle(1) + t.text(name) + t.optional(name) + struct.pack("<4I", 0xF01FF, 0x10, 3, 0) + t.text(command) + bytes(24), answer


# ---- services and tasks -------------------------------------------------------


def test_a_service_made_and_started_is_one_story(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL).call(15, t.optional("\\\\10.0.0.9") + bytes(8), t.handle(1) + t.OK)
    calls = calls.call(*_service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe"))
    calls.call(19, t.handle(2) + bytes(8)).call(2, t.handle(2)).call(0, t.handle(2), bytes(20) + t.OK)
    summary = _analyze(tmp_path, calls.pipe("svcctl", "bob"))
    finding, = summary.detections
    assert (finding["severity"], finding["summary"], finding["attack"]) == ("high", "Service created and started over RPC", "T1569.002")
    assert (finding["src"], finding["dst"], finding["details"]) == (CLIENT, SERVER, '"PSEXESVC": %SystemRoot%\\PSEXESVC.exe (as LAB\\bob)')
    act, = summary.acts
    assert (act.what, act.outcome, act.account) == ("Service created and started", "accepted, deleted", "LAB\\bob")
    talk, = summary.talks
    assert (talk.interface, talk.purpose, talk.call_count, dict(talk.ways)) == ("SVCCTL", "services", 5, {"pipe svcctl": 5})


def test_a_program_that_is_no_service_was_started_all_the_same(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL).call(*_service("x", "cmd /c whoami")).call(19, t.handle(2) + bytes(8), struct.pack("<I", 1053))
    assert _found(_analyze(tmp_path, calls.tcp())) == [("high", "Service created and started over RPC", "T1569.002")]


def test_a_refused_service_is_one_grade_lower(tmp_path) -> None:
    summary = _analyze(tmp_path, t.Rpc(t.SVCCTL).call(*_service("x", "cmd /c whoami", bytes(24) + t.DENIED)).tcp())
    assert _found(summary) == [("warning", "Service created over RPC refused", "T1543.003")]
    assert _details(summary).endswith("refused (access denied)") and summary.refused_count == 1


def test_a_service_that_was_there_is_started_and_stopped(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL).call(16, t.handle(1) + t.text("Spooler") + bytes(4), t.handle(3) + t.OK)
    calls.call(19, t.handle(3) + bytes(8)).call(1, t.handle(3) + struct.pack("<I", 1), bytes(28) + t.OK).call(6, t.handle(3), bytes(28) + t.OK)
    summary = _analyze(tmp_path, calls.tcp())
    assert [row[1] for row in _found(summary)] == ["Service started over RPC", "Service stopped over RPC"]
    assert all(item["details"] == '"Spooler"' for item in summary.detections)


def test_asking_for_a_service_is_no_finding(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL).call(16, t.handle(1) + t.text("Spooler") + bytes(4), t.handle(3) + t.OK).call(6, t.handle(3), bytes(28) + t.OK)
    summary = _analyze(tmp_path, calls.tcp())
    assert not summary.detections and not summary.acts and summary.call_count == 2


def test_sealed_calls_are_judged_by_their_numbers(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL, account="bob").call(15, bytes(40), bytes(24), sealed=True).call(45, bytes(200), bytes(28), sealed=True)
    summary = _analyze(tmp_path, calls.call(19, bytes(28), sealed=True).tcp())
    assert _details(summary) == "its name and command are sealed (as LAB\\bob)"
    assert (summary.call_count, summary.sealed_count) == (3, 3)
    assert "3 sealed: only the operation is in clear" in render_rpc_summary(summary)


def test_a_scheduled_task_shows_what_it_runs(tmp_path) -> None:
    xml = "<Task><Actions><Exec><Command>cmd.exe</Command><Arguments>/C whoami &gt; x.tmp</Arguments></Exec></Actions></Task>"
    calls = t.Rpc(t.TASKS).call(1, t.optional("\\Job") + t.text(xml) + bytes(16), t.optional("\\Job") + bytes(4) + t.OK)
    summary = _analyze(tmp_path, calls.call(12, t.text("\\Job") + bytes(20), bytes(16) + t.OK).pipe("atsvc"))
    assert _found(summary) == [("high", "Scheduled task created and run over RPC", "T1053.005")]
    assert _details(summary) == '"\\Job": cmd.exe /C whoami > x.tmp (as LAB\\alice)'


# ---- the domain ---------------------------------------------------------------


def _replication(sealed: bool = True) -> t.Rpc:
    calls = t.Rpc(t.DRSUAPI)
    for opnum, size in ((0, 48), (16, 90), (12, 80), (0, 48), (3, 4_000), (1, 24)):
        calls.call(opnum, bytes(40), bytes(size), sealed=sealed)
    return calls


@pytest.mark.parametrize("bound", [True, False])
def test_dcsync_with_and_without_the_bind(tmp_path, bound) -> None:
    calls = _replication()
    calls.said = calls.said if bound else calls.said[2:]
    summary = _analyze(tmp_path, calls.tcp())
    assert _found(summary) == [("high", "Directory replicated (DCSync)", "T1003.006")]
    assert _details(summary).startswith("DsGetNCChanges answered with 3.91 KB: password hashes for 10.0.0.5")
    assert summary.talks[0].interface == "DRSUAPI"


def test_two_domain_controllers_replicate(tmp_path) -> None:
    answer = ot_talk.udp(88, [("c", b"\x6a\x10"), ("d", b"\x6b\x82\x05\x00" + bytes(40))], client=OTHER, device=CLIENT)
    assert not _analyze(tmp_path, _replication().tcp(), answer).detections


def test_a_name_looked_up_is_no_replication(tmp_path) -> None:
    calls = t.Rpc(t.DRSUAPI).call(0, bytes(40), bytes(48), sealed=True).call(12, bytes(40), bytes(80), sealed=True)
    calls = calls.call(1, bytes(20), bytes(24), sealed=True)
    assert not _analyze(tmp_path, calls.tcp()).detections


def test_calls_of_an_unknown_interface_are_only_counted(tmp_path) -> None:
    calls = t.Rpc(t.DRSUAPI)
    for opnum in (0, 5, 3, 7):
        calls.call(opnum, bytes(40), struct.pack("<I", 0x12345678))
    calls.said = calls.said[2:]
    summary = _analyze(tmp_path, calls.tcp())
    talk, = summary.talks
    assert (talk.interface, talk.call_count, talk.refused_count) == ("bind not captured", 4, 0) and not summary.detections


def test_a_controller_that_is_none(tmp_path) -> None:
    asked_back = t.Rpc(t.EPM).call(3, bytes(8) + t.tower(t.DRSUAPI) + bytes(30), bytes(48) + struct.pack("<I", 0x16C9A0D6))
    summary = _analyze(tmp_path, t.Rpc(t.DRSUAPI).call(5, bytes(90), sealed=True).tcp(),
                       asked_back.tcp(135, client=SERVER, device=CLIENT, sport=41_000, at=ot_talk.T0 + 60))
    assert _found(summary) == [("high", "Rogue domain controller (DCShadow)", "T1207")]
    assert _details(summary).endswith("10.0.0.9 then looked for its directory service")


@pytest.mark.parametrize("credential,status,severity", [(bytes(8), 0, "critical"), (bytes(8), 0xC0000022, "high"), (b"\x01" * 8, 0, "")])
def test_zerologon_is_told_from_an_ordinary_logon(tmp_path, credential, status, severity) -> None:
    calls = t.Rpc(t.NETLOGON).call(26, bytes(range(1, 9)) + credential + b"\xff\xff\x2f\x21", bytes(16) + struct.pack("<I", status))
    summary = _analyze(tmp_path, calls.tcp())
    assert [(item["severity"], item["src"], item["dst"]) for item in summary.detections] == ([(severity, CLIENT, SERVER)] if severity else [])


@pytest.mark.parametrize("tries, sets, found", [(40, 1, "critical"), (40, 0, "high"), (19, 1, ""), (2, 0, "")])
def test_zerologon_with_every_call_sealed(tmp_path, tries, sets, found) -> None:
    """The credentials don't show, but a computer proves only once who it is."""
    calls = t.Rpc(t.NETLOGON)
    for _ in range(tries):
        calls.call(4, bytes(40), bytes(16), sealed=True).call(15, bytes(60), bytes(20), sealed=True)
    for _ in range(sets):
        calls.call(30, bytes(600), bytes(20), sealed=True)
    packets = calls.tcp()
    for number, packet in enumerate(packets):
        packet.time = ot_talk.T0 + number / 50
    summary = _analyze(tmp_path, packets)
    assert [item[0] for item in _found(summary)] == ([found] if found else [])
    if found:
        assert _details(summary).startswith("40 sealed Netlogon authentications within 3.1 s, where a computer needs one")
        assert ("the password of a machine account was then set" in _details(summary)) == bool(sets)
    slowly = [packet.copy() for packet in packets]  # the same over an hour: a server whose logons are renewed
    for number, packet in enumerate(slowly):
        packet.time = ot_talk.T0 + 30 * number
    assert not _analyze(tmp_path, slowly, name="slowly.pcap").detections


# ---- accounts and secrets -------------------------------------------------------


def _domain() -> t.Rpc:
    return t.Rpc(t.SAMR).call(7, t.handle(1) + bytes(4) + t.sid(9), t.handle(2) + t.OK)


def test_members_of_a_group_by_name(tmp_path) -> None:
    calls = _domain().call(17, t.handle(2) + t.names("Domain Admins"), t.numbers(512) + t.numbers(2) + t.OK)
    calls.call(19, t.handle(2) + struct.pack("<II", 0x10, 512), t.handle(3) + t.OK)
    calls.call(25, t.handle(3), struct.pack("<5I", 1, 2, 3, 4, 2) + struct.pack("<2I", 500, 1106) + struct.pack("<3I", 2, 7, 7) + t.OK)
    told = struct.pack("<III", 2, 1, 2) + struct.pack("<HHIHHI", 26, 26, 1, 6, 6, 2) + t.text("Administrator") + t.text("eve")
    calls.call(18, t.handle(2) + struct.pack("<4I", 2, 1000, 0, 2) + struct.pack("<2I", 500, 1106), told + t.numbers(1, 1) + t.OK)
    summary = _analyze(tmp_path, calls.pipe("samr"))
    assert _found(summary) == [("warning", "Members of an important group listed", "T1069.002")]
    assert _details(summary) == "Domain Admins: Administrator, eve (as LAB\\alice)"


def test_accounts_listed_and_an_ordinary_logon_question(tmp_path) -> None:
    entries = struct.pack("<6I", 0, 1, 2, 3, 2, 500) + struct.pack("<HHI", 26, 26, 1) + struct.pack("<IHHI", 1000, 10, 10, 2)
    calls = _domain().call(13, t.handle(2) + bytes(12), entries + t.text("Administrator") + t.text("alice") + struct.pack("<I", 2) + t.OK)
    assert _details(_analyze(tmp_path, calls.tcp())) == "2 accounts: Administrator, alice"
    own = _domain().call(17, t.handle(2) + t.names("alice"), t.numbers(1106) + t.numbers(1) + t.OK)
    own = own.call(34, t.handle(2) + struct.pack("<II", 1, 1106), t.handle(4) + t.OK)
    assert not _analyze(tmp_path, own.call(36, t.handle(4) + b"\x15\0", bytes(200) + t.OK).tcp(), name="own.pcap").detections


def test_a_password_is_set_for_somebody(tmp_path) -> None:
    calls = _domain().call(17, t.handle(2) + t.names("DC01$"), t.numbers(1000) + t.numbers(1) + t.OK)
    calls.call(34, t.handle(2) + struct.pack("<II", 1, 1000), t.handle(4) + t.OK).call(58, t.handle(4) + b"\x12\0\x12\0" + bytes(40))
    summary = _analyze(tmp_path, calls.tcp())
    assert _found(summary) == [("high", "Password reset over RPC", "T1098")] and _details(summary) == "DC01$"


@pytest.mark.parametrize("kind,found", [
    (0x80, ("low", "Computer account created over RPC", None)), (0x10, ("high", "Account created over RPC", "T1136.002"))])
def test_a_computer_joins_or_a_user_is_made(tmp_path, kind, found) -> None:
    calls = _domain().call(50, t.handle(2) + t.unicode("PC01$") + struct.pack("<II", kind, 0), t.handle(5) + bytes(8) + t.OK)
    assert _found(_analyze(tmp_path, calls.tcp())) == [found]


@pytest.mark.parametrize("bound", [True, False])
def test_the_backup_key_of_a_domain(tmp_path, bound) -> None:
    calls = t.Rpc(t.LSARPC).call(43, t.handle(1) + t.unicode("G$BCKUPKEY_PREFERRED") + bytes(4), bytes(40) + t.OK)
    calls.said = calls.said if bound else calls.said[2:]
    summary = _analyze(tmp_path, calls.tcp())
    assert _found(summary) == [("high", "LSA secret read over RPC", "T1003.004")]
    assert "G$BCKUPKEY_PREFERRED (a backup key of DPAPI" in _details(summary)


def test_account_numbers_tried_one_after_another(tmp_path) -> None:
    def ask(*numbers: int) -> t.Rpc:
        calls = t.Rpc(t.LSARPC)
        for number in numbers:
            calls.call(15, t.handle(1) + struct.pack("<III", 1, 2, 1) + t.sid(number), bytes(40) + t.OK)
        return calls

    summary = _analyze(tmp_path, ask(*range(500, 530)).tcp())
    assert _found(summary) == [("warning", "Accounts looked up by number over RPC", "T1087.002")]
    assert _details(summary) == "30 numbers one after another, 500 to 529"
    assert not _analyze(tmp_path, ask(500, 512, 1104, 1120, 2210).tcp(), name="few.pcap").detections


def test_the_registry_of_another_host(tmp_path) -> None:
    calls = t.Rpc(t.WINREG).call(2, bytes(8), t.handle(1) + t.OK)
    lsa = "SYSTEM\\CurrentControlSet\\Control\\Lsa\\"
    for key in ("JD", "Skew1", "GBG", "Data"):
        calls.call(15, t.handle(1) + t.unicode(lsa + key) + bytes(8), t.handle(9) + t.OK)
    calls.call(15, t.handle(1) + t.unicode("SAM") + bytes(8), t.handle(2) + t.OK).call(20, t.handle(2) + t.unicode("C:\\x.tmp") + bytes(4))
    calls.call(15, t.handle(1) + t.unicode("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run") + bytes(8), t.handle(3) + t.OK)
    data = "C:\\up.exe\0".encode("utf-16le")
    calls.call(22, t.handle(3) + t.unicode("Up") + struct.pack("<II", 1, len(data)) + data + struct.pack("<I", len(data)))
    summary = _analyze(tmp_path, calls.pipe("winreg"))
    assert _found(summary) == [("high", "Boot key read over RPC", "T1003.002"), ("high", "Registry hive saved over RPC", "T1003.002"),
                               ("high", "Autorun entry written over RPC", "T1547.001")]
    assert [act.detail for act in summary.acts][1:] == [
        "HKLM\\SAM to C:\\x.tmp", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run: Up = C:\\up.exe"]


# ---- servers that are told to do something -----------------------------------------


def _change_notice(name: str, *, opened: int = 1, printer: str = "\\\\10.0.0.9") -> t.Rpc:
    return t.Rpc(t.SPOOLSS).call(opened, t.optional(printer) + bytes(12), t.handle(1) + t.OK).call(
        65, t.handle(1) + struct.pack("<II", 0x100, 0) + t.optional(name) + bytes(8), t.DENIED)


def test_a_server_logs_on_where_it_was_told_to(tmp_path) -> None:
    back = t.Rpc(t.SRVSVC).pipe("srvsvc", "DC01$", client=SERVER, server=OTHER, sport=50_700, at=ot_talk.T0 + 0.5)
    summary = _analyze(tmp_path, _change_notice("\\\\10.0.0.66").pipe("spoolss"), back)
    assert _found(summary) == [("high", "Server told to log on to another host", "T1187")]
    details = _details(summary)
    assert details.startswith("RemoteFindFirstPrinterChangeNotificationEx names \\\\10.0.0.66, and ")
    assert details.endswith("later the server connected to 10.0.0.66 and logged on as LAB\\DC01$ (as LAB\\alice)")


def test_a_windows_client_asks_to_be_told_of_print_jobs(tmp_path) -> None:
    assert not _analyze(tmp_path, _change_notice("\\\\PC01", opened=69, printer="\\\\SRV\\Office").pipe("spoolss")).detections


@pytest.mark.parametrize("path,titles", [("\\\\10.0.0.66\\share\\x", ["Server told to log on to another host"]), ("\\\\10.0.0.9\\share\\x", [])])
def test_an_encrypted_file_on_another_host(tmp_path, path, titles) -> None:
    summary = _analyze(tmp_path, t.Rpc(t.EFSRPC).call(0, t.text(path) + bytes(4), bytes(20) + struct.pack("<I", 53)).pipe("lsarpc"))
    assert [item["summary"].removesuffix(" refused") for item in summary.detections] == titles


@pytest.mark.parametrize("breaks,title", [(False, "Event log cleared over RPC"), (True, "Event log service crashed over RPC")])
def test_an_event_log_is_cleared(tmp_path, breaks, title) -> None:
    calls = t.Rpc(t.EVENTLOG).call(7, bytes(4) + t.unicode("Security") + bytes(16), t.handle(1) + t.OK)
    summary = _analyze(tmp_path, calls.call(0, t.handle(1) + bytes(4), None if breaks else t.OK).pipe("eventlog", breaks=breaks))
    assert [(row[0], row[1]) for row in _found(summary)] == [("high", title)] and _details(summary).startswith('"Security"')


def test_attacks_on_old_faults(tmp_path) -> None:
    path = "\\" + "A" * 80 + "\\..\\..\\" + "B" * 60
    calls = t.Rpc(t.SRVSVC).call(31, t.optional("SRV") + t.text(path) + bytes(20), None)
    summary = _analyze(tmp_path, calls.pipe("browser", ""))
    assert _found(summary) == [("high", "Attack on the server service (MS08-067)", "T1210")]
    fine = t.Rpc(t.SRVSVC).call(31, t.optional("SRV") + t.text("\\a\\b\\..\\c" * 9)).pipe("srvsvc")
    assert not _analyze(tmp_path, fine, name="fine.pcap").detections
    sled = t.Rpc(t.ACTIVATOR).call(4, bytes(60) + t.text("\\\\FX")[:-2] + b"\x90" * 40, fault=0x1C010003)
    summary = _analyze(tmp_path, sled.tcp(135), name="dcom.pcap")
    assert _found(summary) == [("warning", "Attack on DCOM activation (MS03-026) refused", "T1210")]


def test_a_program_run_through_a_dcom_object(tmp_path) -> None:
    def argument(value: str) -> bytes:
        return struct.pack("<III", len(value), 2 * len(value), len(value)) + t._padded(value.encode("utf-16le"))

    head = b"\x05\0\x07\0" + bytes(28)
    calls = t.Rpc(t.ACTIVATOR).call(3, head + UUID("49b2791a-b1ae-4c90-9b8e-e860ba07f889").bytes_le, bytes(80) + t.OK)
    given = head + argument("7") + argument("/c calc.exe") + argument("cmd.exe")
    invoke = t.Rpc("00020400-0000-0000-c000-000000000046").call(6, given, bytes(100) + t.OK)
    summary = _analyze(tmp_path, calls.tcp(135), invoke.tcp(50_111, sport=40_001, at=ot_talk.T0 + 30))
    assert _found(summary) == [("high", "Program run through a DCOM object", "T1021.003")]
    assert _details(summary) == "MMC20.Application: cmd.exe /c calc.exe"


# ---- who asks and who answers --------------------------------------------------------


def test_the_endpoint_mapper(tmp_path) -> None:
    asked = t.Rpc(t.EPM).call(3, bytes(8) + t.tower(t.SVCCTL) + bytes(30), bytes(32) + t.tower(t.SVCCTL, 49_668) + t.OK)
    summary = _analyze(tmp_path, asked.tcp(135))
    row, = summary.endpoints
    assert (row.interface, row.query_count, dict(row.ports)) == ("SVCCTL", 1, {"port 49668": 1}) and not summary.detections
    many = b"".join(t.tower(str(UUID(int=n)), 100 + n) for n in range(1, 13))
    summary = _analyze(tmp_path, t.Rpc(t.EPM).call(2, bytes(40), many + t.OK).tcp(135), name="all.pcap")
    assert _found(summary) == [("low", "RPC services of a host listed", None)] and "told of 12 interfaces" in _details(summary)


def test_a_sealed_answer_of_the_endpoint_mapper_is_no_empty_one(tmp_path) -> None:
    sealed = _analyze(tmp_path, t.Rpc(t.EPM, account="ann").call(3, bytes(80), bytes(80), sealed=True).tcp(135))
    assert "0 interfaces" not in render_rpc_summary(sealed)


def test_a_host_that_answers_the_internet(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL).call(6, t.handle(3), bytes(28) + t.OK)
    assert _found(_analyze(tmp_path, calls.tcp(client="93.184.216.34"))) == [("warning", "RPC answers the internet", None)]


def test_pop_ups_from_the_internet(tmp_path) -> None:
    body = t.text("SYSTEM", narrow=True) + t.text("USER", narrow=True) + t.text("BUY THIS", narrow=True)
    head = b"\x04\x00\x28\x00\x10\0\0\0" + bytes(16) + UUID("5a7b91f8-ff00-11d0-a9b2-00c04fb6e6fc").bytes_le + b"A" * 16
    message = head + struct.pack("<III", 0, 1, 0) + struct.pack("<HHHHHBB", 0, 0xFFFF, 0xFFFF, len(body), 0, 0, 0) + body
    summary = _analyze(tmp_path, ot_talk.udp(1026, [("c", message)], client="93.184.216.34"))
    assert _found(summary) == [("low", "Pop-up message from the internet", None)] and _details(summary) == 'from "SYSTEM" to "USER": BUY THIS'
    assert not _analyze(tmp_path, ot_talk.udp(1026, [("c", message)]), name="inside.pcap").detections


def test_an_interface_hidden_among_made_up_ones(tmp_path) -> None:
    said = [("c", t.bind(*(str(UUID(int=2**90 + n)) for n in range(10)), t.SVCCTL)), ("d", t.bind_ack(*[2] * 10, 0))]
    summary = _analyze(tmp_path, ot_talk.tcp(49_668, said))
    assert _found(summary) == [("warning", "RPC interface hidden among made-up ones", None)]
    assert summary.detections[0]["details"].startswith("SVCCTL asked for among 10 interfaces that no server has")


# ---- the wire ----------------------------------------------------------------------------


def test_a_call_in_fragments_and_segments_out_of_order(tmp_path) -> None:
    command = "C:\\" + "x" * 600 + ".exe"
    calls = t.Rpc(t.SVCCTL)
    stub = _service("Long", command)[1]
    calls.said += [("c", t.pdu(0, struct.pack("<IHH", len(stub), 0, 12) + stub[:500], 5, 1)),
                   ("c", t.pdu(0, struct.pack("<IHH", 0, 0, 12) + stub[500:], 5, 2)),
                   ("d", t.pdu(2, struct.pack("<IHH", 28, 0, 0) + bytes(4) + t.handle(2) + t.OK, 5))]
    packets = calls.tcp()
    packets[5].time, packets[6].time = packets[6].time, packets[5].time  # the two fragments change places
    summary = _analyze(tmp_path, packets)
    assert summary.acts[0].detail.startswith('"Long": C:\\xxx') and summary.call_count == 1


def test_64_bit_parameters_and_the_calls_of_wmi(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL, wide=True).call(16, t.handle(1) + bytes(4) + t.text("Spooler", wide=True) + bytes(4), t.handle(3) + t.OK)
    calls = calls.call(19, t.handle(3) + bytes(8))
    wmi = t.Rpc(t.IWBEM, account="bob").call(24, b"q" * 5_000, b"a" * 40).call(6, bytes(10), sealed=True).call(6, bytes(5_000), None)
    summary = _analyze(tmp_path, calls.tcp(), wmi.tcp(49_700, sport=40_001, at=ot_talk.T0 + 60))
    assert _details(summary) == '"Spooler"'
    first, second, third = summary.wmi_calls
    assert (first.opnum, first.outcome, len(first.request), first.request_size) == (24, "answered", 5_000, 5_000)
    assert (first.response, first.account) == (b"a" * 40, "LAB\\bob")
    assert (second.sealed, second.request, second.response, third.outcome) == (True, b"", b"", "no answer captured")
    assert len(third.request) == 4_096  # only a method's values stand at the end


def test_names_of_interfaces_and_operations() -> None:
    assert interface(t.SVCCTL).name == "SVCCTL" and operation(t.SVCCTL, 45) == "CreateServiceWOW64W" and operation(t.DRSUAPI, 3) == "DsGetNCChanges"
    # MS-PAR, the print system: this UUID once passed for the task scheduler's.
    assert interface("76f03f96-cdfd-44fc-a22c-64950a001209").purpose == "printers"
    assert (interface("00000000-1111-2222-3333-444444444444").purpose, operation(t.SVCCTL, 99)) == ("", "operation 99")


def test_other_traffic_is_not_followed() -> None:
    reader = RpcReader()
    packets = ot_talk.tcp(1080, [("c", b"\x05\x01\x00"), ("d", b"\x05\x00"), ("c", b"\x05\x00\x00\x03" + b"x" * 60)])
    for packet in packets:
        found = transport_of(packet)
        assert not reader.feed(*found[1:6], found[7], flags=found[6])
    assert not reader.finish() and reader.messages == 0


def test_the_report_names_what_was_done(tmp_path) -> None:
    calls = t.Rpc(t.SVCCTL).call(*_service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe")).call(19, t.handle(2) + bytes(8))
    path = ot_talk.save(tmp_path, calls.pipe("svcctl"))
    summary = analyze_rpc(path, show_status=False)
    report = render_rpc_summary(summary)
    assert "HIGH      Service created and started over RPC  10.0.0.5 -> 10.0.0.9  T1569.002" in report
    assert "What the calls did" in report and "pipe svcctl" in report and "--timeline -ip 10.0.0.5" in report
    set_verbose_output(True)
    assert max(map(len, report.splitlines())) <= 120 and "CreateServiceW (1), StartServiceW (1)" in render_rpc_summary(summary)
    set_verbose_output(False)
    later = _analyze(tmp_path, calls.pipe("svcctl", at=ot_talk.T0 + 900), name="two.pcap")
    merged = merge_generic_rollup_summaries([summary, later])
    assert (merged.call_count, merged.talks[0].call_count, len(merged.acts)) == (4, 4, 2)
    assert "all captures (2)" in render_rpc_summary(merged)
    packets, meta = load_packets(path, show_status=False)
    assert packets and analyze_rpc(path, show_status=False, packets=list(rdpcap(str(path))), meta=meta) == summary
    assert "no DCE/RPC traffic" in render_rpc_summary(_analyze(tmp_path, ot_talk.tcp(80, [("c", b"GET / HTTP/1.1\r\n\r\n")]), name="web.pcap"))


def test_account_numbers_from_zero_on(tmp_path) -> None:
    """Impacket's lookupsid.py starts there; the report stopped at that."""
    calls = t.Rpc(t.LSARPC)
    for number in range(40):
        calls.call(15, t.handle(1) + struct.pack("<III", 1, 2, 1) + t.sid(number), bytes(40) + t.OK)
    summary = _analyze(tmp_path, calls.tcp())
    assert _found(summary) == [("warning", "Accounts looked up by number over RPC", "T1087.002")] and not summary.errors
    assert _details(summary) == "40 numbers one after another, 0 to 39"
