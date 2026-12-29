"""--wmic: what somebody has another computer do over WMI, by the calls that
rpc.py reads: methods with their parameters and results, objects written and
deleted, queries, and who did it."""

from __future__ import annotations

import base64
import random
import struct
import zlib
from pathlib import Path
from uuid import UUID

import ot_talk
import pytest
import rpc_talk as t

from pcapper.reporting import render_wmic_summary
from pcapper.wmi_objects import WmiObject, objects_in
from pcapper.wmic import WmicSummary, analyze_wmic

LOGIN, LOGIN_ID = "f309ad18-d86a-11d0-a075-00c04fb68820", "d4781cd6-e5d3-44df-ad94-930efe48a887"
THIS = struct.pack("<HHII", 5, 7, 0, 0) + bytes(20)  # what each call of DCOM begins with
CLIENT, SERVER = ot_talk.CLIENT, ot_talk.DEVICE
DONE, DENIED = bytes(12), bytes(8) + struct.pack("<I", 0x80041003)
# ExecMethod of Win32_Process.Create, as impacket's client sent it: "ipconfig", its output to a file.
_SENT = zlib.decompress(base64.b85decode((
    'c-rliPiWIn9LIkznX{;yq%sduF^C9NaIO^x1qY?gpx9zvr$vy(EKO@<eJL;LP$)PLf`SJRp2V9VD0&b)iQwIf9t1%I!J`PC1aI~Cl63jASa#P}etF4z-|u_h_klD!U?+^4'
    'm0y4K_3dHh@h9@|`}F)%K6b%2*cA2$uz24D6DZ^%2P)Kofdx7kVB^ozPGY|Yi}xj*H$VdiuR#;w2Tt;;Dd(CKICASr`pZrGy>zDr&*1EdBkAAwmBPUf(%nPeGk3i~{q>8d'
    '(yy==8k7E7JP}`EFV-|4*o`$Dig-PSHA4VwtaSn4Bi2itm>GszdIB~;RqMs2Voh0AmKp%ss_igMcOV7f#&>~|)$MAuRW&Id2xTVi#AFiIE`SY@56|<F3XMrJamfmY;swX7'
    '@PLb&Ce7!H^~#{mEZwke8Ml>}uQEex$%}oeJEleL!CEhrNJgMquZNi$ZZbQzZ+6VS@Az#BSGea!F2}5=!`4g0vqFMZ!Z}GC*+PVf2XGT)pD}|vWs@1YW3d~5(MD+ACIQVr'
    'l8H;6lL*akWZN`L`0N<IgtLu>Oa>f8$&QI~T<|G<CIR5U8Ug%T@T`zvWr7cwgaA*uZ&fM`*gr+X(U{ZkRcPB{U5y_T-}2RKc%GOkLi(rRk&a3-amju$Lb}RhHEWfDOIwX5'
    '*n%#)c6Q9#ZP7n}S@h6Ftr2v;M9&Hd))%6WPH_M0TndHctpD3T*RG6iPVO6hOZ<0<oPjMLiBjP*fZlD%v*+bmT{e5VMcZaaUXXD{RjWqFbQaAuL(VN6o%2@`HaGhNi6;0a'
)))
_ANSWERED = zlib.decompress(base64.b85decode((
    'c-muNfB_~379dV#VE|)aSO0Jz#n8A+=uUm{dBF}}hE)vSdMZLcCb(M3UJ&e*hwwo<O@Rt4!c2s8fix2n3)DPLAO^AdftU{@zzxLz|1$weEg&{wWMG&C#Fv3s^gk5*Wn^ez'
    'h>s6&407~!4RH+$W?)E6DlREXOfF#%W<UmDTLOymlT(X}JyRGMN;C6HjE&F~2?8+}149Ed2gsEm5&u$jgJjUv#DKyA;#Q#37$$=hg=gj&8#xAe)<A7kNX$!72+1f)O-xa6'
    'E6qzT$;{6yu5kwPOH!dqYH|u-&dW>7FUm~>si{dRM{=`oVnIP>UV3mz5s)lKbC)I_cfABLITRQex<M*EUC^|eA#1H*glJ{JqSXK>C&&zBfG~0pGBU6rhjUPBNoi4DSYl3T'
    'Dh_2RA$^PyVH!g|G{g~VWzf~0V}v`8VH6B`pb2M95Je;+Mqn9$p0|+z09dGa9{'
)))


def _text(value: str) -> bytes:
    return b"\0" + value.encode("latin-1") + b"\0"


def wmi(name: str, *parents: str, server: str = "", **values: object) -> bytes:
    """An object with these properties, as MS-WMIO writes it."""
    count = len(values)
    marks, heap, places = (2 * count + 7) // 8, bytearray(_text(name)), b""
    own, table, bits = bytearray(_text(name)), b"", 0
    for number, (key, value) in enumerate(values.items()):
        places += struct.pack("<I", len(heap))
        heap += _text(key)
        places += struct.pack("<I", len(heap))
        heap += struct.pack("<IHII", 19 if isinstance(value, int) else 8, number, 4 * number, 0) + struct.pack("<I", 4)
        if value is None:
            bits |= 1 << 2 * number
        table += struct.pack("<I", value if isinstance(value, int) else len(own) if value is not None else 0)
        own += _text(str(value)) if isinstance(value, str) else b""
    line = b"".join(_text(parent) + struct.pack("<I", len(parent) + 2) for parent in parents)
    about = b"\0" + struct.pack("<II", 0, marks + 4 * count) + struct.pack("<I", len(line) + 4) + line + struct.pack("<II", 4, count) + places
    about += bytes(marks + 4 * count) + struct.pack("<I", len(heap) | 0x80000000) + heap
    mine = b"\0" + bytes(4) + bits.to_bytes(marks, "little") + table + struct.pack("<I", 4) + b"\1" + struct.pack("<I", len(own) | 0x80000000) + own
    block = (b"\6" + _text(server) + _text("ROOT\\CIMV2") if server
             else b"\2") + struct.pack("<I", len(about) + 4) + about + struct.pack("<I", len(mine) + 4) + mine
    return b"\x78\x56\x34\x12" + struct.pack("<I", len(block)) + block


def bstr(value: str) -> bytes:
    raw = value.encode("utf-16le")
    return b"User" + struct.pack("<III", len(value), len(raw), len(value)) + raw + bytes(-len(raw) % 4)


def method(path: str, name: str, parameters: bytes = b"") -> bytes:
    return THIS + bstr(path) + bstr(name) + bytes(8) + struct.pack("<I", 0x20000 if parameters else 0) + parameters + bytes(-len(parameters) % 4)


def result(number: int, code: int) -> bytes:
    return bytes(8) + wmi("__PARAMETERS", ProcessId=number, ReturnValue=code) + bytes(4)


def login(space: str = "root\\cimv2", answer: bytes = DONE, *, server: str = SERVER, account: str = "ann") -> t.Rpc:
    return t.Rpc(LOGIN, account=account).call(6, THIS + t.optional(f"\\\\{server}\\{space}") + t.optional("en-US") + bytes(8), answer)


def handed(number: int) -> bytes:
    """An answer that hands out the object of a namespace."""
    return bytes(8) + b"MEOW\1\0\0\0" + UUID(t.IWBEM).bytes_le + bytes(24) + UUID(int=number).bytes_le + bytes(4)


def run(folder: Path, *talks: object, name: str = "talk.pcap", **ends: object) -> WmicSummary:
    packets = [talk.tcp(sport=40_000 + n, at=ot_talk.T0 + 10 * n, **ends) if isinstance(talk, t.Rpc) else talk for n, talk in enumerate(talks)]
    return analyze_wmic(ot_talk.save(folder, *packets, name=name), show_status=False)


def told(summary: WmicSummary) -> list[tuple]:
    return [(item["severity"], item["summary"], item["src"], item["dst"], item.get("attack", "")) for item in summary.detections]


def services(**how: object) -> t.Rpc:
    return t.Rpc(t.IWBEM, account="ann", **how)  # type: ignore[arg-type]


def test_a_process_with_its_command_account_and_number(tmp_path: Path) -> None:
    computer = t.Rpc(LOGIN_ID, account="ann").call(3, THIS + t.optional("PC-7") + struct.pack("<II", 77, 0))
    summary = run(tmp_path, computer, login(), services().call(6, THIS + bstr("Win32_Process") + bytes(16), DONE).call(24, _SENT, _ANSWERED))
    assert told(summary) == [("high", "Process started over WMI", CLIENT, SERVER, "T1047")]
    assert summary.detections[0]["details"] == '"cmd /Q /c ipconfig > C:\\__LegitFile 2>&1", started as process 5520; as LAB\\ann'
    read, did = summary.acts
    assert (read.what, read.text, read.asks, read.outcome) == ("read", "Win32_Process", True, "done")
    assert (did.what, did.outcome, did.namespace, did.account, did.asks) == ("Win32_Process.Create", "started as process 5520", "root\\cimv2",
        "LAB\\ann", False)
    row, = summary.sessions
    assert (row.client, row.server, row.account, row.computer, row.namespaces,
            row.call_count) == (CLIENT, SERVER, "LAB\\ann", "PC-7", ["root\\cimv2"], 4)
    text = render_wmic_summary(summary)
    assert "started as process 5520" in text and "PC-7" in text and "read" in text and "--ntlm" in text


CREATE = method("Win32_Process", "Create", wmi("__PARAMETERS", CommandLine="notepad.exe", CurrentDirectory=None))


@pytest.mark.parametrize("answer, fault, outcome, finding", [
    (result(7, 0), 0, "started as process 7", ("high", "Process started over WMI")),
    (result(0, 2), 0, "failed (access denied)", ("warning", "Process started over WMI, failed")),
    (result(0, 77), 0, "failed (error 77)", ("warning", "Process started over WMI, failed")),
    (DENIED, 0, "refused (access denied)", ("warning", "Process started over WMI, refused")),
    (bytes(8) + struct.pack("<I", 0x80041099), 0, "failed (0x80041099)", ("warning", "Process started over WMI, failed")),
    (t.OK, 5, "refused (access denied)", ("warning", "Process started over WMI, refused")),
    (None, 0, "no answer captured", ("high", "Process started over WMI")),
])
def test_what_came_of_it(tmp_path: Path, answer: bytes | None, fault: int, outcome: str, finding: tuple[str, str]) -> None:
    summary = run(tmp_path, login(), services().call(24, CREATE, answer, fault=fault))
    assert [(act.text, act.outcome) for act in summary.acts] == [("notepad.exe", outcome)] and told(summary)[0][:2] == finding


def test_a_sealed_method(tmp_path: Path) -> None:
    summary = run(tmp_path, login(), services().call(24, bytes(5360), bytes(1160), sealed=True))
    assert told(summary) == [("warning", "WMI method called, sealed", CLIENT, SERVER, "T1047")]
    assert summary.detections[0]["details"] == "5,360 bytes in root\\cimv2, answered with 1,160 bytes, as Win32_Process.Create is; as LAB\\ann"
    assert "a method, sealed" in render_wmic_summary(summary)
    summary = run(tmp_path, login(), services().call(24, bytes(160), bytes(60), sealed=True))
    assert summary.detections[0]["details"] == "160 bytes in root\\cimv2, answered, sealed; as LAB\\ann"


def test_an_event_subscription(tmp_path: Path) -> None:
    def put(thing: bytes) -> bytes:
        return THIS + struct.pack("<I", 0x20000) + thing + bytes(12)

    consumer = put(wmi("CommandLineEventConsumer", "__EventConsumer", Name="updater", CommandLineTemplate="notepad.exe"))
    watch = put(wmi("__EventFilter", "__IndicationRelated", Name="updater", Query="SELECT * FROM __InstanceModificationEvent"))
    talk = services().call(14, watch, DONE).call(14, consumer, DONE).call(14, put(wmi("__FilterToConsumerBinding", Consumer="updater")), DONE)
    summary = run(tmp_path, login("root\\subscription"), talk)
    assert told(summary) == [("high", "WMI event subscription written", CLIENT, SERVER, "T1546.003")]
    assert [(act.what, act.text) for act in summary.acts][1] == ("CommandLineEventConsumer written", "notepad.exe")
    sealed = run(tmp_path, login("root\\subscription"), services().call(14, bytes(900), bytes(8), sealed=True))
    assert told(sealed) == [("high", "WMI event subscription written", CLIENT, SERVER, "T1546.003")]
    elsewhere = run(tmp_path, login(), services().call(14, put(wmi("Win32_Environment", Name="PATH")), DONE))
    assert elsewhere.detections == [] and elsewhere.acts[0].what == "Win32_Environment written"


@pytest.mark.parametrize("opnum, request_, finding", [
    (24, method("Win32_Service", "Create", wmi("__PARAMETERS", Name="svc", PathName="c:\\a.exe")), ("high", "Service made over WMI", "T1543.003")),
    (24, method("StdRegProv", "SetStringValue", wmi("__PARAMETERS", sSubKeyName="Software\\X")), ("warning", "Registry written over WMI", "T1112")),
    (24, method("Win32_OperatingSystem=@", "Reboot"), ("warning", "Computer shut down over WMI", "T1529")),
    (16, THIS + bstr('\\\\PC\\root\\cimv2:Win32_ShadowCopy.ID="{1}"') + bytes(16), ("high", "Shadow copies deleted over WMI", "T1490")),
    (24, method("StdRegProv", "GetStringValue", wmi("__PARAMETERS", sSubKeyName="Software")), None),
    (24, method('Win32_Process.Handle="7"', "Terminate"), None),
    (20, THIS + bstr("WQL") + bstr("SELECT * FROM Win32_ShadowCopy") + bytes(12), None),
])
def test_other_calls(tmp_path: Path, opnum: int, request_: bytes, finding: tuple[str, str, str] | None) -> None:
    summary = run(tmp_path, login(), services().call(opnum, request_, DONE))
    assert [(severity, title, attack) for severity, title, _src, _dst, attack in told(summary)] == ([finding] if finding else [])
    assert summary.acts[0].what and summary.acts[0].outcome == "done"


def test_namespaces_that_are_open_at_the_same_time(tmp_path: Path) -> None:
    """Each call names the object that the login handed out."""
    talk = services()
    for number, thing in ((2, "AntiVirusProduct"), (1, "Win32_Process"), (2, "FirewallProduct")):
        stub = UUID(int=number).bytes_le + THIS + bstr(thing) + bytes(16)
        talk.said += [("c", t.pdu(0, struct.pack("<IHH", len(stub), 0, 6) + stub, 50 + number, flags=0x83)),
                      ("d", t.pdu(2, struct.pack("<IHH", 12, 0, 0) + DONE, 50 + number))]
    summary = run(tmp_path, login(answer=handed(1)), login("root\\SecurityCenter2", handed(2)), talk)
    assert [(act.text, act.namespace) for act in summary.acts] == [
        ("AntiVirusProduct", "root\\SecurityCenter2"), ("Win32_Process", "root\\cimv2"), ("FirewallProduct", "root\\SecurityCenter2")]


def test_from_the_internet_refused_and_to_many(tmp_path: Path) -> None:
    assert told(run(tmp_path, login(), client="45.77.1.2")) == [("high", "WMI calls from the internet", "45.77.1.2", SERVER, "T1133")]
    assert told(run(tmp_path, login(answer=DENIED))) == [("low", "WMI calls refused", CLIENT, SERVER, "")]
    talks = [login(server=f"10.0.1.{n}").tcp(sport=41_000 + n, at=ot_talk.T0 + n, device=f"10.0.1.{n}") for n in range(12)]
    many = run(tmp_path, *talks)
    assert told(many) == [("warning", "WMI calls to many computers", CLIENT, "", "T1047")] and len(many.sessions) == 12
    assert run(tmp_path, *talks[:11]).detections == []


def test_command_lines_that_name_wmic(tmp_path: Path) -> None:
    summary = run(tmp_path, ot_talk.tcp(4444, [("d", b"wmic /node:10.0.0.7 process call create notepad.exe\r\n"),
                                               ("c", b"a page about wmic and WMI\r\n")]))
    assert [(item["summary"], item["from"], item["src"]) for item in summary.detections] == [("WMI process creation command", "Commands", SERVER)]
    assert len(summary.commands) == 1 and "wmic /node:10.0.0.7" in render_wmic_summary(summary)
    assert "no WMI traffic" in render_wmic_summary(run(tmp_path, ot_talk.tcp(135, [("c", b"wmic Win32_Process root\\cimv2")]), name="none.pcap"))


def test_objects() -> None:
    one, = objects_in(_SENT)
    assert one == WmiObject("__PARAMETERS", [], {"CommandLine": "cmd /Q /c ipconfig > C:\\__LegitFile 2>&1", "CurrentDirectory": "C:\\",
                                                 "ProcessStartupInformation": None})
    assert objects_in(_ANSWERED)[0].values == {"ProcessId": 5520, "ReturnValue": 0}
    made = wmi("Child", "Parent", "Grandparent", server="PC-9", Text="a", Number=3, Nothing=None)
    assert objects_in(b"xx" + made + made) == [WmiObject("Child", ["Parent", "Grandparent"], {"Text": "a", "Number": 3, "Nothing": None}, False,
                                                         "PC-9", "ROOT\\CIMV2")] * 2
    assert objects_in(made[:120]) == [WmiObject("", server="PC-9", namespace="ROOT\\CIMV2")] and objects_in(b"\x78\x56\x34\x12") == []


def test_objects_that_are_broken() -> None:
    chance = random.Random(3)
    for source in (_SENT, _ANSWERED, wmi("Child", "Parent", Text="a", Number=3)):
        for _ in range(400):
            data = bytearray(source)
            for _ in range(chance.randrange(1, 6)):
                data[chance.randrange(len(data))] = chance.choice((0, 1, 0x7F, 0xFF, chance.randrange(256)))
            objects_in(bytes(data[: chance.randrange(1, len(data) + 1)]))


def test_several_captures_together(tmp_path: Path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    both = merge_generic_rollup_summaries([run(tmp_path, login(), services().call(24, _SENT, _ANSWERED), name=f"{name}.pcap") for name in "ab"])
    assert [row.call_count for row in both.sessions] == [4] and "2 captures" not in str(both.errors)
    assert "Process started over WMI" in render_wmic_summary(both)
