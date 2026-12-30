"""--wmi: what somebody has another computer do over WMI, by the calls that
rpc.py reads: methods with their parameters and results, objects written and
deleted, questions with the rows they got, who did it, and what followed.
_CHILD, _SERVICES, _REGISTRY and _DEFENDER are what Windows itself writes."""

from __future__ import annotations

import base64
import random
import re
import struct
import zlib
from pathlib import Path
from uuid import UUID

import ot_talk
import pytest
import rpc_talk as t
import smb_talk

from pcapper import wmi as wmi_module
from pcapper.command_lines import analyze_command_lines
from pcapper.reporting import render_wmi_summary
from pcapper.threats import analyze_threats
from pcapper.timeline import analyze_timeline
from pcapper.wmi import WmiAct, WmiSummary, analyze_wmi
from pcapper.wmi_objects import WmiObject, objects_in, packed_objects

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

# A class derived from CIM_LogicalElement with a property of its own, Data.
_CHILD = zlib.decompress(base64.b85decode((
    'c-rlhO=}ZT6o$_vsifM4DW!t=5vnK!QzorxLtSVxNia0iR@<~Isbg}9V>2^hW?Cz@7)7XxprGz7f>=Q}qW{8`f=hMPg}6`@5$dYGcQUbQi4?8UO)oq%_v@TF=iK{_oE#YS5z*z'
    'x&F?N*uL9R(dP;pA`<oYUCwq6l4qV?`8Dk6GY$Tc*Iox~|Z{eYrDy<c?@s5<1$7DrU3M@Z#!Lpf_EHaJhHtob>J80p%wt=OkJ$MS-LnA(ZfDin590Cns7@Pu+z;mzwz5pf=je|'
    'KbFK|Egn$JsRCzy;;P;*ML8V1GAShlI;(90N@XGGa-Ize<X8WB6CNH`jbq~h^VIGpGV#bQ!8B#Pal7?paWaj9np2`VL9HFWYHqngGu+e%d4$1}JK?(>51-1s)U%WajM313(B0+'
    'FmtWtdKsU{=mlmwgK4bA9fr_4)QUZqmACE5%|$u^BO#d&pleq=P6_7_|9=D1orjS02W;sxcl^sRXw}j&lpK-~;?2r&ApXc{nvK8CuEEQOI;+S`@<_5u$ztmOOGVHPws!o=`vXA'
    'zQI0EXUGE+g;1<TFZ|sEx!tGNwI-`RFm;~Fj`&I5v4f6kc<;i4|W^@agYI7a2lKgHkbjk;0}1ey$$pcB~8;X`RNo)CC~D((#Lh<JbVwDEFVlMYSBr-wB2M3r*h~qb5hMQK4mh?'
    ';->wEev;*kNoMkXP%?Dey?~aDk*3lAYfa1D@=GqO5oE}<*jrWWDuJ}DsbYRVx41s>6QF5$ya5JX!QOJOe*j0cL#W)K6I`g@>IwA;EMIuISl1R7UpfAdg*CfAVZ8zG$-Rr8=nsV'
    'Toz^L=*k224l_ckCg*9Il)-z!(VJ%?C2k;pz0s%+a1X@85w1X~i6!dM7utrtAt8*+{;zwahXVqffImZU)o_pNeOgLrbSF$VD18(8GeEJHX(GYiNqC}f*vu#YP{i**1hoX6+'
)))
# The parameters of StdRegProv.SetStringValue; that the key is one of HKLM stands in their class only.
_REGISTRY = zlib.decompress(base64.b85decode((
    'c-rlhze>YU6o*ez3!<W=I!0V{&_P6<1d-CFP^BuVv>*YA?bQZqQt}5|7we`V;@|@~IXF0oqnm@HK7c-eZVrM@_1rcwy|?rQ!~?(N+{?$gUm)C!vX<`wfTOF}%c1im9cSPgR;I^'
    'eU+2og=(BV()><P1_fddqZa#L0Z*d|Dt&%Ww!VqSVZuDas4Z1ajImNtU5(2=o2ylzJ!2TOEf_=T=R}B{*BGh4PYdx;UGs=ddW&!kV$F=o>3&YS}bUc)jWM_rc06fEV=Vm#CiuK'
    '_EkzQ=(=uUc-Lu4M=3_k$UNsgXuryp4Qm>w7jNZ*HYLQ6GJcCy|!DzEB$1Q)Jtn7bUtXutc~EF$xWBrw`6&1fG8480`y+Coz<^bwoSP&=oWJ<?$vQjGN_oo1LEBJ;>&r*%j()-'
    'xhQe+JefXB~loPU|iNW319iB~mV1zv3Y&^JHD@5D#fa{Eek=L|;78CjMW4w$6g4`J>X?aS@a9|4#w0H~zZIuBA5eaaGYWM!~imYsb~{hFP@s9WCM6HZk2Cu^q!QHPtimqNx;hm'
    ')HQN<&uhCoF-M$Rp$pEc9dH'
)))
# The parameters of MSFT_MpPreference.Add with a list of two folders.
_DEFENDER = zlib.decompress(base64.b85decode((
    'c-rlm+iM(k6vxl*Wbc<;=!4d&28qFlN~1B<DB_xI%Tkwy-C7kA;$(KxT{_NgXJ<*Gltv0_@m9qLUwr6`4?a{hUjBoEinRzTh!2YNLGVqXJ}B$??aubh`OR(<h>vsN?Ci{Z&Tqc'
    'o-<-K5Tg)GOdI$hs`e5wmv(0ZuUoFCiaP<C(vA-|m=MG#QJ%2}c9TC_#fO%qOtbxn$6&1R11XGMKjF}Z1Qkd=bD1JT|0r&*-N)%u_2B6^b4CXV4T*F*X0>p3`%>bOm9Ek(Gi+K'
    '%mEdlTwj<Fa5SPlbxg?SIIzk_)Zx219YD%MQnF=x{NpJ9H1HIq2zFABg9sOdIbzJ>V|#=q@7$LTC=!OF^Fu9Pe0kLOEe0ByDD*qZJ@d>lL><^%E@y4h;h>eiy>Q~?mIStlh>%n'
    '}OTQqVCxEVdLZ2~lO_IhtfBEJ*Z}m;RE|Z;AsdJ<_8m)D`R#p5Jf`OMDqXGxgU!>IqS0<o1wHJ<&}4D<MWd8FJN!B=up4_n&sVt{ctf0G4Ur4v}_3R2linubpV7eLl?Sc-Yk*m'
    'b5F7?yJ4f$W<z~te$A5{&bks6Qat<dtsk?qM7=T!syFA^@>ORzHy;>#H;>z)iyMzu&`jPX)V*q=?*$sDO7}sn&r&SNJY%VtkN~X5miQ(6=s6d%*16*zoxh*I#OLdqgWn+eLI`z'
    'F3?B|3lB+k%tzbx!4XwP?i!-zz|VDDeF5_f<`(8T%$G6GW4<BKX@CdthKiE_aHw-1m_CS!n@?zF%P49M>4;M|IpW*+H7w45S!}~;<fXIT(*2RarQZ#?a~ct4-Ki1#qHv3MN^_2'
    '*>8Hvqdri}gl2K`OCi9qOZr<p3-se=$ruNwg^*JG`jBG`GeNHr+mftyjDdO6RN>^zN)Sdm5TBgx-yS-m2voaASD}<;ray06*LNv4TDW^B1u9cX_ia5)07~idxK0Qy>%*~%s>Ul'
    'y`8M!rfL!X%R6<l4#G%%}}r^N1qy;gsy(}%3NY3Qk&3~j~S4m}d1=B85C+}C4+OFxRaQyAyXoq!4N49?dr$F7^EQ8`>UD~6rZ#X~1&n)P*~l4~@~nyxv%4yQrbL_QLywje~6k='
    '3}bEr@1w^EIb0#9dDbsl$_S_s*v9f$A8#)7#h_FamRwNsuE#R2i8`_#6?<9KFx!)r9LP>2=iEeXrM1xvJSlrCd8{X-*3tto)sf@l5|W;!rh9LR1;~OVZD1rhhrf=sT0H{*-h^('
    '&AFs-GwSX%MC-Xt<`k8qvEY-z<|u)r6ipoLR1;~KIuC_L^Ferr5LTGT!U%JU<PLPW^ll0%-!oLaz}_NBikvTJEEC8HO=T>d+sulyR3Lhle?1fJYG9_OSd;0PWRnZTuPmH?7n`e'
    'p7~iylOIA<89A5s`5~J5`GeCRr(Hi;$<Hu6>h<%4-Exe>bz3)fbV8NP$z+C{5TeRRG2?SWG;{Jfr(evtPKG^B#I6x|-0P%c0&kM_x@l;ZL@>oax{5iX%1E0l<}_1W%`*DFtgE>'
    '5I@=QzL=Zs)5kwF{1QA3KK?D)R{}~s1U;e@0`IPLQ#}j{Ah9*J&y-@t7vLCba&&c_?r44|ExuwlrjQAf=a(%)'
)))
# SELECT Name, Started, StartMode FROM Win32_Service: two rows of three, then the last; the class comes with the first one only.
_SERVICES = tuple(zlib.decompress(base64.b85decode(text)) for text in (
    'c-n1JO=}ZT6unbxn_3~@Laek@svs@~CaG!CFYJ6oC}b2GV^&gLlSdsooj1(91Vjqi6?ErPTy<3_Zv74Z0Nsgue?>fZG7YKr!I^jFzWZ_BeV2%+?bLnGer4YW|20L~GK>PgKk#='
    'O`*-YoFb8y*-veoYw7<N4^mXZ5{p0ERcCzVwxKqsIX&#scY+#mXV6b60oMFnTi@?IA<8b(dYu?}z2rBUpJ5>QT?gJ7y11^Byz#rfljn^lG2GkCs)$)E*CjFoTe|Oi<EJV#-9IH'
    'g9t+*>RP8zBsLhP;9u1EB~R<X+NQ*Yg@Ja-(kRPxHEZM!AYveqoC=2mNtTRkCqA&w;#c4%Tf25#X_4_WT#k=((`=uQUc>WEURlOQ^T5G@idyEKn1M%Ey1*y3cCpI5Wcfl{FqQ6'
    'B57?nuKF&E(N*lhG!sR)Cel1N6tZlIkS0gPwwnCA}75Px>OJn>-6Rc>_q`2uRt}QA(ryyHv|#yl77=B40#35fXVpDh@*2h+g((k_1pUA#`ipsA8sIA)g9knf`ySdS6Dmp$_vBJ'
    'ZyX13m&!&x@Oqc|H*#$GW+5++4tg3GtJfi1@N(nrT',
    'c-muNU|<M$a`km_3~`hKvI`j?fRT{{NM-^t4-m(KM1YtRh(mywSprDdfV9rZP+2Rx&9%FIg>8|wQ<so60}Sv3@&ErIg)AW5atsU&4B?r1#zyhMsYPX($*Bw=Zf<&R2?K*;X-Pf'
    '<0O%7JY5',
))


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


def run(folder: Path, *talks: object, name: str = "talk.pcap", **ends: object) -> WmiSummary:
    packets = [talk.tcp(sport=40_000 + n, at=ot_talk.T0 + 10 * n, **ends) if isinstance(talk, t.Rpc) else talk for n, talk in enumerate(talks)]
    return analyze_wmi(ot_talk.save(folder, *packets, name=name), show_status=False)


def told(summary: WmiSummary) -> list[tuple]:
    return [(item["severity"], item["summary"], item["src"], item["dst"], item.get("attack", "")) for item in summary.detections]


def services(**how: object) -> t.Rpc:
    return t.Rpc(t.IWBEM, account="ann", **how)  # type: ignore[arg-type]


def test_a_process_with_its_command_account_and_number(tmp_path: Path) -> None:
    computer = t.Rpc(LOGIN_ID, account="ann").call(3, THIS + t.optional("PC-7") + struct.pack("<II", 77, 0))
    summary = run(tmp_path, computer, login(), services().call(6, THIS + bstr("Win32_Process") + bytes(16), DONE).call(24, _SENT, _ANSWERED))
    assert told(summary) == [("high", "Process started over WMI", CLIENT, SERVER, "T1047")]
    assert summary.detections[0]["details"] == 'started as process 5520: "ipconfig"; as LAB\\ann'  # what the tool wrapped around it says nothing
    read, did = summary.acts
    assert (read.what, read.text, read.asks, read.outcome) == ("read", "Win32_Process", True, "done")
    assert (did.what, did.outcome, did.namespace, did.account, did.asks) == ("Win32_Process.Create", "started as process 5520", "root\\cimv2",
        "LAB\\ann", False)
    row, = summary.sessions
    assert (row.client, row.server, row.account, row.computer, row.namespaces,
            row.call_count) == (CLIENT, SERVER, "LAB\\ann", "PC-7", ["root\\cimv2"], 4)
    text = render_wmi_summary(summary)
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
    assert "a method, sealed" in render_wmi_summary(summary)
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
    (24, method("Win32_Service", "Create", wmi("__PARAMETERS", Name="svc", PathName="c:\\a.exe")), ("high", "Service created over WMI", "T1543.003")),
    (24, method("StdRegProv", "SetStringValue", wmi("__PARAMETERS", sSubKeyName="Software\\X")), ("warning", "Registry changed over WMI", "T1112")),
    (24, method("Win32_OperatingSystem=@", "Reboot"), ("high", "Shutdown ordered over WMI", "T1529")),
    (16, THIS + bstr('\\\\PC\\root\\cimv2:Win32_ShadowCopy.ID="{1}"') + bytes(16), ("high", "Shadow copies deleted over WMI", "T1490")),
    (24, method("StdRegProv", "GetStringValue", wmi("__PARAMETERS", sSubKeyName="Software")), None),
    (24, method('Win32_Process.Handle="7"', "Terminate"), None),
    (24, method('Win32_Service.Name="Spooler"', "StopService"), ("warning", "Service stopped over WMI", "T1489")),
    (24, method('Win32_BaseService.Name="Spooler"', "StopService"), ("warning", "Service stopped over WMI", "T1489")),
    (24, method('Win32_Service.Name="Spooler"', "ChangeStartMode", wmi("__PARAMETERS", StartMode="Disabled")), ("warning", "Service disabled over WMI", "T1489")),
    (24, method('Win32_Service.Name="Spooler"', "Change", wmi("__PARAMETERS", PathName="c:\\a.exe")), ("high", "Service command changed over WMI", "T1543.003")),
    (24, method("Win32_NTEventlogFile", "ClearEventLog"), ("high", "Event log cleared over WMI", "T1685.005")),
    (24, method("Win32_OperatingSystem=@", "Win32Shutdown", wmi("__PARAMETERS", Flags=6)), ("high", "Shutdown ordered over WMI", "T1529")),
    (24, method("Win32_OperatingSystem=@", "Win32Shutdown", wmi("__PARAMETERS", Flags=4)), None),  # logs the user off
    (24, method("Win32_TerminalServiceSetting", "SetAllowTSConnections", wmi("__PARAMETERS", AllowTSConnections=1)),
     ("warning", "Remote Desktop switched on over WMI", "T1021.001")),
    (24, method("Win32_TerminalServiceSetting", "SetAllowTSConnections", wmi("__PARAMETERS", AllowTSConnections=0)), None),
    (24, method("PS_ScheduledTask", "RegisterByXml"), ("high", "Scheduled task created over WMI", "T1053.005")),
    (24, method("MSFT_NetFirewallRule", "Disable"), ("warning", "Firewall changed over WMI", "T1686.003")),
    (24, method("MSFT_MpPreference", "Set", wmi("__PARAMETERS", ScanScheduleDay=1)), None),
    (24, method("Win32_Share", "Create", wmi("__PARAMETERS", Name="x$", Path="c:\\")), ("warning", "Share created over WMI", "")),
    (24, method("StdRegProv", "GetStringValue", wmi("__PARAMETERS", sSubKeyName="Software", sValueName="DefaultPassword")),
     ("warning", "Password read from the registry over WMI", "T1552.002")),
    (20, THIS + bstr("WQL") + bstr("SELECT * FROM Win32_UserAccount") + bytes(12), ("warning", "Accounts listed over WMI", "T1087.001")),
    (20, THIS + bstr("WQL") + bstr("SELECT * FROM Win32_UserAccount WHERE Name='ann'") + bytes(12), None),
    (20, THIS + bstr("WQL") + bstr("SELECT displayName FROM AntiVirusProduct") + bytes(12),
     ("warning", "Security software asked for over WMI", "T1518.001")),
    (18, THIS + bstr("Win32_Group") + bytes(12), ("warning", "Accounts listed over WMI", "T1087.001")),
    (20, THIS + bstr("WQL") + bstr("SELECT * FROM Win32_ShadowCopy") + bytes(12), None),
])
def test_other_calls(tmp_path: Path, opnum: int, request_: bytes, finding: tuple[str, str, str] | None) -> None:
    summary = run(tmp_path, login(), services().call(opnum, request_, DONE))
    assert [(severity, title, attack) for severity, title, _src, _dst, attack in told(summary)] == ([finding] if finding else [])
    assert summary.acts[0].what and summary.acts[0].outcome == "done"


def test_a_call_names_the_thing_it_is_about(tmp_path: Path) -> None:
    calls = services().call(24, method('\\\\PC\\root\\cimv2:Win32_Service.Name="Spooler"', "StopService"), bytes(8) + wmi("__PARAMETERS", ReturnValue=5) + bytes(4))
    calls.call(24, method("StdRegProv", "SetDWORDValue", wmi("__PARAMETERS", sSubKeyName="SYSTEM\\Lsa", sValueName="LimitBlankPasswordUse", uValue=0)), DONE)
    calls.call(24, method('Win32_Product.IdentifyingNumber="{1}",Name="Endpoint Guard",Version="1"', "Uninstall"), DONE)
    summary = run(tmp_path, login(), calls)
    assert [(act.what, act.text, act.outcome) for act in summary.acts] == [
        ("Win32_Service.StopService", "Spooler", "failed (it takes no such order now)"),
        ("StdRegProv.SetDWORDValue", "HKLM\\SYSTEM\\Lsa: LimitBlankPasswordUse = 0", "done"), ("Win32_Product.Uninstall", "Endpoint Guard", "done")]
    assert ("low", "Service stopped over WMI, failed", CLIENT, SERVER, "") in told(summary)
    assert ("warning", "Program removed over WMI", CLIENT, SERVER, "") in told(summary)


def test_what_windows_itself_writes(tmp_path: Path) -> None:
    """The class is Win32_UpdaterChild, not the one that it is derived from."""
    child, = objects_in(_CHILD)
    assert (child.name, child.parents[:1], child.is_class, "Data" in child.values) == ("Win32_UpdaterChild", ["CIM_LogicalElement"], True, True)
    calls = services().call(8, THIS + struct.pack("<I", 0x20000) + _CHILD + bytes(12), DONE)
    calls.call(24, method("StdRegProv", "SetStringValue", _REGISTRY), DONE).call(24, method("MSFT_MpPreference", "Add", _DEFENDER), DONE)
    summary = run(tmp_path, login(), calls)
    run_key = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run: updater = notepad.exe"
    assert [(act.what, act.text) for act in summary.acts] == [
        ("Win32_UpdaterChild class written", "derived from CIM_LogicalElement"), ("StdRegProv.SetStringValue", run_key),
        ("MSFT_MpPreference.Add", "ExclusionPath C:\\x, D:\\y")]
    assert [row[:2] + row[4:] for row in told(summary)] == [
        ("warning", "Class written over WMI", "T1027.011"), ("high", "Autorun entry written over WMI", "T1547.001"),
        ("high", "Defender weakened over WMI", "T1685")]


def test_rows_that_are_packed_together() -> None:
    known: dict = {}
    assert [one.values for data in _SERVICES for one in packed_objects(data, known)] == [
        {"Name": name, "Started": True, "StartMode": "Auto"} for name in ("EventLog", "RpcSs", "Winmgmt")]
    assert packed_objects(_SERVICES[1], {}) == []  # its class came with a packet that isn't there
    assert [len(packed_objects(_SERVICES[0][:cut], {})) for cut in (0, 40, 200, len(_SERVICES[0]) - 1, len(_SERVICES[0]))] == [0, 0, 0, 1, 2]


ENUM, FETCH, SMART = "027947e1-d731-11ce-a357-000000000001", "1c1c45ee-4395-11d2-b60b-00104b703efd", "423ec01e-2e35-11d2-b604-00104b703efd"


def query(text: str) -> bytes:
    return THIS + bstr("WQL") + bstr(text) + bytes(12)


def on(talk: t.Rpc, number: int, opnum: int, body: bytes, answer: bytes) -> t.Rpc:
    """A call of the object that was handed out under this number."""
    stub = UUID(int=number).bytes_le + THIS + body
    talk.number += 1
    talk.said += [("c", t.pdu(0, struct.pack("<IHH", len(stub), 0, opnum) + stub, talk.number, flags=0x83)),
                  ("d", t.pdu(2, struct.pack("<IHH", len(answer), 0, 0) + answer, talk.number))]
    return talk


def test_the_rows_of_an_answer(tmp_path: Path) -> None:
    """One by one, as the object of the first question hands them out, and
    packed together, as Windows' own client has them sent."""
    asked = services().call(20, query("SELECT * FROM AntiVirusProduct"), handed(21)).call(20, query("SELECT Name FROM Win32_Service"), handed(22))
    single = wmi("AntiVirusProduct", displayName="Made-up Guard", productState=397568)
    rows = on(t.Rpc(ENUM, account="ann"), 21, 4, struct.pack("<iI", -1, 5), bytes(8) + struct.pack("<III", 5, 0, 1) + single + struct.pack("<II", 1, 1))
    packed = t.Rpc(SMART, account="ann")
    for data in _SERVICES:
        count = data[42]
        packed.call(3, THIS + bytes(24), bytes(8) + struct.pack("<IIII", count, len(data), 0x20000, len(data)) + data + bytes(4))
    summary = run(tmp_path, login(), asked, rows, packed)
    assert [(act.text, act.about, act.row_count, act.rows) for act in summary.acts] == [
        ("SELECT * FROM AntiVirusProduct", "security software", 1, ["displayName Made-up Guard, productState 397568"]),
        ("SELECT Name FROM Win32_Service", "services", 3, [f"Name {name}, Started yes, StartMode Auto" for name in ("EventLog", "RpcSs", "Winmgmt")])]
    assert summary.detections[0]["details"] == 'done, 1 row: "SELECT * FROM AntiVirusProduct"; as LAB\\ann'
    text = render_wmi_summary(summary)
    assert "security software" in text and "ROWS" in text and "Made-up Guard" not in text


def test_the_details_of_an_answer_stand_in_the_long_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pcapper.reporting._style.verbose", lambda: True)
    packed = t.Rpc(SMART, account="ann").call(3, THIS + bytes(24), bytes(8) + struct.pack("<IIII", 40, 758, 0x20000, 758) + _SERVICES[0] + bytes(4))
    text = render_wmi_summary(run(tmp_path, login(), services().call(20, query("SELECT Name FROM Win32_Service"), DONE), packed))
    assert "Name EventLog, Started yes" in text and "+38 more" in text


def test_a_result_that_is_fetched_later(tmp_path: Path) -> None:
    """The client doesn't wait: IWbemCallResult.GetResultObject brings it."""
    later = on(t.Rpc("44aca675-e8fc-11d0-a07c-00c04fb68820", account="ann"), 31, 3, bytes(4), result(4711, 0))
    summary = run(tmp_path, login(), services().call(24, CREATE, handed(31)), later)
    assert [act.outcome for act in summary.acts] == ["started as process 4711"]


def test_who_the_client_says_it_is_and_the_server(tmp_path: Path) -> None:
    old = t.Rpc(LOGIN_ID, account="ann").call(3, THIS + t.optional("PC-7") + struct.pack("<II", 3836, 0))
    started = int((ot_talk.T0 - 60 + 11_644_473_600) * 10_000_000)
    new = t.Rpc("9f6c78ef-fce5-42fa-abea-3e7df91921dc", account="bob").call(
        3, THIS + t.optional("PC-8") + t.optional("pc-8.lab.example") + struct.pack("<IQI", 512, started, 0))
    bindings = b"".join(b"\x07\0" + name.encode("utf-16le") + b"\0\0" for name in ("HMI-1", SERVER, "192.168.7.9")) + b"\0\0"
    answer = (bytes(8) + b"MEOW\1\0\0\0" + UUID(t.IWBEM).bytes_le + bytes(24) + UUID(int=5).bytes_le
              + struct.pack("<HH", len(bindings) // 2 + 4, len(bindings) // 2) + bindings + bytes(24))
    summary = run(tmp_path, old, login(answer=answer), new, login("//./root/cimv2", account="bob"))
    first, second = summary.sessions
    assert (first.computer, first.process, first.server_name, first.server_addresses) == ("PC-7", 3836, "HMI-1", ["192.168.7.9"])
    assert first.namespaces == ["root\\cimv2"] and (second.computer, second.process) == ("PC-8", 512)
    assert second.process_started == pytest.approx(ot_talk.T0 - 60)
    text = render_wmi_summary(summary)
    assert "PC-7, process 3836" in text and "the server calls itself HMI-1 and is also at 192.168.7.9" in text


def fetched(name: str, *, share: str = "ADMIN$", delete: bool = True, written: bool = False, at: float) -> list:
    """The client reads a file over SMB, and deletes it."""
    talk, number = smb_talk.Talk().logged_on("eve", share), b"G" * 16
    talk.ask(smb_talk.create(name)).answer(smb_talk.created(number))
    if written:
        talk.ask(smb_talk.write(number, b"made-up", mid=5)).answer(smb_talk.written(7, mid=5))
    talk.ask(smb_talk.read(number, 100, mid=6)).answer(smb_talk.returned(b"output", mid=6))
    if delete:
        gone = struct.pack("<HBBIHHI", 33, 1, 13, 1, 96, 0, 0) + number + b"\1"
        talk.ask(smb_talk.smb2(17, gone, mid=7, tree=5)).answer(smb_talk.smb2(17, bytes(2), reply=True, mid=7, tree=5))
    for step, packet in enumerate(talk.packets):
        packet.time = at + step / 100
    return talk.packets


OUTPUT = "cmd.exe /Q /c whoami 1> \\\\127.0.0.1\\ADMIN$\\__1700000000.25 2>&1"


def test_the_output_that_the_client_fetches(tmp_path: Path) -> None:
    started = services().call(24, method("Win32_Process", "Create", wmi("__PARAMETERS", CommandLine=OUTPUT)), result(7, 0))
    summary = run(tmp_path, login(), started, fetched("__1700000000.25", at=ot_talk.T0 + 16))
    assert summary.acts[0].followed == [
        "1.1 s later the client read and deleted its output over SMB, as Impacket's wmiexec does: ADMIN$\\__1700000000.25, 6 B, as LAB\\eve"]
    assert "as Impacket's wmiexec does" in summary.detections[0]["details"]
    alone = run(tmp_path, login(), started, name="alone.pcap")
    assert "its output sent to a share, as Impacket's wmiexec does" in alone.detections[0]["details"]
    text = render_wmi_summary(summary)
    assert "its output over SMB" in text and "--files" in text and max(map(len, text.splitlines())) <= 120


@pytest.mark.parametrize("name, how, seen", [
    ("__1700000000.25", {"delete": False}, True),  # nothing else is named like this
    ("Temp\\qZkfTrvb", {}, True),  # read and deleted
    ("Temp\\qZkfTrvb", {"delete": False}, False),
    ("notes.txt", {"written": True}, False),  # the client's own
    ("__1700000000.25", {"share": "data"}, False),
])
def test_a_sealed_call_whose_output_is_fetched(tmp_path: Path, name: str, how: dict, seen: bool) -> None:
    summary = run(tmp_path, login(), services().call(24, bytes(5360), bytes(1160), sealed=True), fetched(name, at=ot_talk.T0 + 16, **how))
    assert [row[:2] for row in told(summary)] == [("high", "Process started over WMI") if seen else ("warning", "WMI method called, sealed")]
    assert bool(summary.acts[0].followed) == seen


def test_a_pipe_that_the_command_names(tmp_path: Path) -> None:
    script = base64.b64encode('$pn = "madeuppipe"; made-up'.encode("utf-16le")).decode()
    started = services().call(24, method("Win32_Process", "Create", wmi("__PARAMETERS", CommandLine=f"powershell -e {script}")), result(7, 0))
    piped = fetched("madeuppipe", share="IPC$", delete=False, written=True, at=ot_talk.T0 + 16)
    summary = run(tmp_path, login(), started, piped)
    assert summary.acts[0].decoded.startswith('$pn = "madeuppipe"')
    assert summary.acts[0].followed == ["1.1 s later the client opened the pipe madeuppipe that the command names: 7 B written, 6 B read"]
    assert summary.detections[0]["details"].startswith('started as process 7: "powershell -e … that is: $pn = "madeuppipe"')


def test_the_connections_that_the_computer_opens_next(tmp_path: Path) -> None:
    def dialled(peer: str, port: int, after: float, answer: bool = True) -> list:
        packets = ot_talk.tcp(port, [("c", b"x")], client=SERVER, device=peer, sport=50_000 + int(after * 10) % 5_000 + port % 1_000, at=ot_talk.T0 + after)
        return packets if answer else packets[:1]

    started = services().call(24, CREATE, result(7, 0))  # 15 s after the beginning
    summary = run(tmp_path, login(), started, dialled("45.77.1.2", 4444, 15.5), dialled("10.0.0.20", 80, 2), dialled("10.0.0.20", 80, 16),
                  dialled("10.0.0.30", 88, 15.6), dialled("10.0.0.30", 49_155, 15.7), dialled("45.77.1.3", 443, 17, False), dialled("45.77.1.4", 443, 40))
    assert summary.acts[0].followed == [
        f"500.0 ms later {SERVER} opened a connection to 45.77.1.2:4444, the first one there",
        f"2.0 s later {SERVER} opened a connection to 45.77.1.3:443, the first one there, silent"]


def test_dcom_does_not_even_start_it(tmp_path: Path) -> None:
    starts = t.Rpc(t.ACTIVATOR, account="ann").call(4, THIS + UUID("8bc3f05e-d86b-11d0-a075-00c04fb68820").bytes_le + bytes(40), t.OK, fault=5)
    assert told(run(tmp_path, starts)) == [("low", "WMI calls refused", CLIENT, SERVER, "")]
    other = t.Rpc(t.ACTIVATOR, account="ann").call(4, THIS + bytes(56), t.OK, fault=5)
    assert run(tmp_path, other, name="other.pcap").sessions == []


def test_a_session_older_than_the_capture(tmp_path: Path) -> None:
    """Without the bind the object that a call carries tells what it is."""
    talk = services().call(24, _SENT, _ANSWERED)
    talk.said = talk.said[2:]
    summary = run(tmp_path, talk)
    assert [(act.what, act.outcome) for act in summary.acts] == [("Win32_Process.Create", "started as process 5520")]


def _posted(action: str, resource: str, inside: str, selectors: str = "") -> tuple[str, bytes]:
    """As Windows' client writes it (winrm.exe and the CIM cmdlets)."""
    body = (f'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><w:ResourceURI s:mustUnderstand="true">{resource}</w:ResourceURI>'
            f'<a:Action s:mustUnderstand="true">{action}</a:Action><w:SelectorSet>{selectors}</w:SelectorSet></s:Header><s:Body>{inside}</s:Body></s:Envelope>')
    raw = body.encode("utf-16") if "wsman/1/wmi" in resource else body.encode()
    kind = "UTF-16" if "wsman/1/wmi" in resource else "UTF-8"
    return "c", (f"POST /wsman HTTP/1.1\r\nContent-Type: application/soap+xml;charset={kind}\r\nAuthorization: Basic "
                 f"{base64.b64encode(b'ops:made-up').decode()}\r\nContent-Length: {len(raw)}\r\n\r\n").encode() + raw


def test_requests_over_winrm(tmp_path: Path) -> None:
    process, any_ = "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process", "http://schemas.dmtf.org/wbem/wscim/1/*"
    given = "<p:Create_OUTPUT><p:ProcessId>964</p:ProcessId><p:ReturnValue>0</p:ReturnValue></p:Create_OUTPUT>"

    def answered(inside: str = "") -> tuple[str, bytes]:
        return "d", f"HTTP/1.1 200 \r\nContent-Type: application/soap+xml;charset=UTF-8\r\nContent-Length: {len(inside)}\r\n\r\n{inside}".encode()

    space = '<w:Selector Name="__cimnamespace">root/SecurityCenter2</w:Selector>'
    query_ = '<n:Enumerate><w:Filter Dialect="WQL">SELECT * FROM AntiVirusProduct</w:Filter></n:Enumerate>'
    summary = run(tmp_path, ot_talk.tcp(5985, [
        _posted(process + "/Create", process, "<p:Create_INPUT><p:CommandLine>notepad.exe</p:CommandLine></p:Create_INPUT>"), answered(given),
        _posted("http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate", any_, query_, space), answered("<n:EnumerateResponse/>")]))
    assert [(act.what, act.text, act.outcome, act.namespace, act.account, act.over) for act in summary.acts] == [
        ("Win32_Process.Create", "notepad.exe", "started as process 964", "root\\cimv2", "ops", "WinRM"),
        ("query", "SELECT * FROM AntiVirusProduct", "done", "root\\SecurityCenter2", "ops", "WinRM")]
    # What WinRM tells of itself is told once: here for the reader, not for --threats.
    assert [(item["summary"], item.get("from", "")) for item in summary.detections] == [
        ("Process started over WMI", "WinRM"), ("Security software asked for over WMI", "")]
    assert [(row.over, row.call_count, row.namespaces) for row in summary.sessions] == [("WinRM", 2, ["root\\cimv2", "root\\SecurityCenter2"])]
    text = render_wmi_summary(summary)
    assert "over WinRM" in text and "--winrm" in text


def test_the_timeline_has_them(tmp_path: Path) -> None:
    path = ot_talk.save(tmp_path, *(talk.tcp(sport=40_000 + n, at=ot_talk.T0 + 10 * n) for n, talk in enumerate((login(), services().call(24, CREATE, result(7, 0))))))
    events = [event for event in analyze_timeline(path, SERVER, show_status=False).events if event.category == "WMI"]
    assert [(event.what, event.peer, event.inbound) for event in events] == [("Win32_Process.Create", CLIENT, True)]
    assert "notepad.exe; started as process 7" in events[0].detail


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


def test_command_lines_that_use_wmi(tmp_path: Path) -> None:
    summary = run(tmp_path, ot_talk.tcp(4444, [("d", b"wmic /node:10.0.0.7 process call create notepad.exe\r\n"),
                                               ("c", b"a page about wmic and WMI\r\n")]))
    assert [(item["summary"], item["from"], item["src"]) for item in summary.detections] == [("WMI process creation command", "Commands", SERVER)]
    assert len(summary.commands) == 1 and "wmic /node:10.0.0.7" in render_wmi_summary(summary)
    # One that a call of WMI itself carries is told once, by --wmi.
    called = method("Win32_Process", "Create", wmi("__PARAMETERS", CommandLine="powershell -enc " + "QQBCAEMA" * 8))
    path = ot_talk.save(tmp_path, *[talk.tcp(sport=41_000 + n, at=ot_talk.T0 + n) for n, talk in enumerate((login(), services().call(24, called, result(7, 0))))])
    assert [row["summary"] for row in analyze_command_lines(path, show_status=False).detections]
    assert {row["source"] for row in analyze_threats(path, show_status=False).detections if row["severity"] != "low"} == {"WMI"}
    assert "no WMI traffic" in render_wmi_summary(run(tmp_path, ot_talk.tcp(135, [("c", b"wmic Win32_Process root\\cimv2")]), name="none.pcap"))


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
    assert "Process started over WMI" in render_wmi_summary(both)


def test_output_that_comes_back_through_the_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """NetExec's way: one command writes a file, a second makes text of it, a
    third puts that into the registry, where WMI reads it. That is one command."""
    monkeypatch.setattr(wmi_module, "_TO_BASE64", re.compile("made into text"))
    begun = "Win32_Process.Create"

    def act(packet: int, what: str, text: str, **more: object) -> WmiAct:
        return WmiAct(CLIENT, SERVER, "LAB\\ann", what, text, packet=packet, ts=ot_talk.T0 + packet, starts=what == begun, **more)

    acts = [act(1, begun, "cmd.exe /Q /c hostname 1> C:\\out.txt 2>&1"), act(2, begun, "made into text C:\\out.txt C:\\text.txt"),
            act(3, begun, "put C:\\text.txt into HKLM\\SOFTWARE\\Made"),
            act(4, "StdRegProv.GetStringValue", "", values={"sSubKeyName": "SOFTWARE\\Made"}, results={"sValue": "UEMtNw=="})]
    wmi_module._through_the_registry(acts)
    assert [one.serves for one in acts] == [0, 1, 1, 1]
    assert acts[0].followed == ['its output "PC-7" was read from the registry 3.0 s later, as NetExec does'] and not acts[1].followed


def test_many_commands_with_output_take_no_long_time(monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    monkeypatch.setattr(wmi_module, "_TO_BASE64", re.compile("made into text"))
    acts = [WmiAct(CLIENT, SERVER, "", "Win32_Process.Create", f"cmd.exe /Q /c hostname 1> C:\\a\\{n}.txt made into text", packet=n + 1, ts=ot_talk.T0 + n / 100,
                   starts=True) for n in range(5_000)]
    began = time.process_time()
    wmi_module._through_the_registry(acts)
    assert time.process_time() - began < 5
