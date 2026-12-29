"""--opc-classic: which client uses which server, the items it reads and
writes, by their names, and what became of each write."""

from __future__ import annotations

import struct

import pytest
import rpc_talk
from opc_talk import (
    NO_RIGHTS,
    OK,
    UNKNOWN_ITEM,
    Dcom,
    add_items,
    back,
    callback,
    changed,
    completed,
    deferred,
    group,
    grouped,
    handles,
    items_added,
    one_client,
    optional,
    part,
    results,
    text,
    texts,
    u32,
    write,
)
from ot_talk import CLIENT, DEVICE, OTHER, T0, asked, done, save, told

from pcapper import opc_classic
from pcapper.opc_classic import analyze_opc_classic
from pcapper.reporting.opc_classic import render_opc_classic_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.threats import analyze_threats

WRITTEN = ("MEDIUM", "Values written over OPC Classic", CLIENT, DEVICE)


def _read(folder, *conversations: list, name: str = "talk.pcap"):
    return analyze_opc_classic(save(folder, *conversations, name=name), show_status=False)


def _with_items(*interfaces: str, items=(("Valve", 0xA1), ("Label", 0xA2))) -> Dcom:
    """A client whose group holds two items, which the server calls 10 and 11."""
    talk = Dcom("IOPCServer", "IOPCItemMgt", *interfaces)
    talk.call("IOPCServer::AddGroup", group("Fast", 7), grouped(part(1), 500))
    return talk.call("IOPCItemMgt::AddItems", add_items(*items), items_added(*((10 + n, 3, 0) for n in range(len(items)))), to=part(1))


def test_a_client_at_its_server(tmp_path) -> None:
    analysis = _read(tmp_path, *one_client())
    (session,) = analysis.opc_sessions
    assert (session.client, session.server, session.application, session.groups, session.request_count, session.refused_count) == (
        CLIENT, DEVICE, "Line HMI", ["Fast"], 6, 0)
    assert {row.item: (row.kind, row.access, row.read_count, row.report_count, row.write_count, list(row.said)) for row in analysis.items} == {
        "Plant.Valve1.Cmd": ("I4", "read, write", 0, 1, 1, ["1111", "0"]), "Plant.Label": ("text", "read, write", 0, 0, 1, ['"hello"']),
        "Plant.Tank1.Level": ("R8", "read, write", 1, 1, 0, ["42.5", "43.25"])}
    assert told(analysis) == [WRITTEN] and analysis.anomalies[0].attack == "T0836"
    assert done(analysis) == [("Values written", 'Plant.Valve1.Cmd: 1111, Plant.Label: "hello"', "2 accepted")]
    assert analysis.targets == {f"{DEVICE} Plant.Valve1.Cmd": 1, f"{DEVICE} Plant.Label": 1}
    assert [(row.place, row.last_value, row.write_count) for row in analysis.values] == [("Plant.Valve1.Cmd", 0.0, 1),
        ("Plant.Tank1.Level", 43.25, 0)]
    assert asked(analysis)["IOPCSyncIO::Write"] == ("write", 1, 0, 0)
    assert [item.detail for item in analysis.artifacts] == ["ACME OPC Server 5.21.112, running"] and not analysis.errors
    assert [(flow.client, flow.server, flow.port) for flow in analysis.flows] == [(CLIENT, DEVICE, 1249), (CLIENT, DEVICE, 1043)]
    text_ = render_opc_classic_summary(analysis)
    for piece in ("Line HMI", "Plant.Tank1.Level", "read, write", "ACME OPC Server"):
        assert piece in text_


def test_what_became_of_a_write(tmp_path) -> None:
    talk = _with_items("IOPCSyncIO")
    talk.call("IOPCSyncIO::Write", write((10, 1), (11, 2)), results(0, NO_RIGHTS))
    talk.call("IOPCSyncIO::Write", write((10, 3)), fault=5).call("IOPCSyncIO::Write", write((10, 4)), None)
    analysis = _read(tmp_path, talk.tcp())
    assert done(analysis) == [("Values written", "Valve: 1, Label: 2, Valve: 3 +1",
                               "1 accepted, 2 refused (access rights, access denied), 1 unanswered")]
    assert asked(analysis)["IOPCSyncIO::Write"] == ("write", 3, 2, 1)
    assert [row.item for row in analysis.items if row.write_count == 2] == ["Valve"] and [write_.new for write_ in analysis.value_writes] == [1.0,
        4.0]
    refused = _read(tmp_path, _with_items("IOPCSyncIO").call("IOPCSyncIO::Write", write((10, 1)), results(NO_RIGHTS)).tcp(), name="refused.pcap")
    assert told(refused) == [("LOW", "Values written over OPC Classic refused", CLIENT, DEVICE)] and not refused.value_writes


def _queued(*, answer: bytes = u32(77) + results(0, 0)) -> Dcom:
    return _with_items("IOPCAsyncIO2").call("IOPCAsyncIO2::Write", write((10, 1), (11, 2), transaction=9), answer)


def test_a_server_tells_later_what_became_of_a_write(tmp_path) -> None:
    said = back(callback().call("IOPCDataCallback::OnWriteComplete", completed(7, 9, (0xA1, 0), (0xA2, NO_RIGHTS))), at=T0 + 60)
    analysis = _read(tmp_path, _queued().tcp(), said)
    assert done(analysis) == [("Values written", "Valve: 1, Label: 2", "1 accepted, 1 refused (access rights)")]
    before = back(callback().call("IOPCDataCallback::OnWriteComplete", completed(7, 9, (0xA1, NO_RIGHTS), (0xA2, NO_RIGHTS))), at=T0 + 0.1)
    assert done(_read(tmp_path, _queued().tcp(), before, name="before.pcap")) == [("Values written", "Valve: 1, Label: 2",
        "2 refused (access rights)")]
    assert done(_read(tmp_path, _queued().tcp(), name="none.pcap")) == [("Values written", "Valve: 1, Label: 2", "2 accepted")]


def test_each_group_numbers_its_items_for_itself(tmp_path) -> None:
    def two(*, whole: bool) -> list:
        talk = Dcom("IOPCServer", "IOPCItemMgt", "IOPCSyncIO", "IRemUnknown")
        for number, item in enumerate(("Pump", "Fan"), 1):
            if whole:
                talk.call("IOPCServer::AddGroup", group(item, number), grouped(part(number), 500 + number))
                talk.call("IRemUnknown::RemQueryInterface", bytes(40), u32(0x20000, 1, 0, 0, 0, 5) + struct.pack("<QQ", 99, 500 + number)
                          + struct.pack(
                    "<IHH8s", 10 + number, 0, 0, bytes(8)) + OK)
            talk.call("IOPCItemMgt::AddItems", add_items((item, 0xA0)), items_added((10, 3, 0)), to=part(number))
        return talk.call("IOPCSyncIO::Write", write((10, 1)), results(0), to=part(11)).call("IOPCSyncIO::Write", write((10, 0)), results(0),
            to=part(12)).tcp()

    assert done(_read(tmp_path, two(whole=True)))[0][1] == "Pump: 1, Fan: 0"
    assert done(_read(tmp_path, two(whole=False), name="late.pcap"))[0][1] == "item 10: 1, item 10: 0"  # a guess would be wrong half of the time


def test_a_client_gives_its_items_new_numbers(tmp_path) -> None:
    talk = _with_items().call("IOPCItemMgt::SetClientHandles", u32(1) + handles(11) + handles(0xB2), results(0), to=part(1))
    news = back(callback().call("IOPCDataCallback::OnDataChange", changed(7, (0xB2, 5))), at=T0 + 60)
    assert [(row.item, row.report_count) for row in _read(tmp_path, talk.tcp(), news).items if row.report_count] == [("Label", 1)]


@pytest.mark.parametrize("value, shown", [
    (True, "true"), (-7, "-7"), (2.5, "2.5"), ((4, struct.pack("<f", 1.1), 3), "1.1"), ((2, struct.pack("<h", -3), 3), "-3"),
    ((6, bytes(4) + struct.pack("<q", 12_345), 4), "1.2345"), ((7, bytes(4) + struct.pack("<d", 36_526.5), 4), "2000-01-01T12:00:00"),
    ((10, u32(0x80020005), 3), "wrong type"), ((0, b"", 3), "empty"), ((0x2004, u32(1, 2, 3, 4, 5), 5), "a value of type array of R4"),
    ("x" * 90, '"' + "x" * 60 + '…"')])
def test_the_kinds_of_values(tmp_path, value, shown) -> None:
    talk = _with_items("IOPCSyncIO").call("IOPCSyncIO::Write", write((10, value), (11, 5)), results(0, 0))
    assert done(_read(tmp_path, talk.tcp()))[0][1] == f"Valve: {shown}, Label: 5"


def test_writes_with_quality_and_time_and_by_name(tmp_path) -> None:
    more = struct.pack("<IHHII8s", 0, 0, 0, 0, 0, bytes(8))
    names = u32(1) + texts("Plant.Speed") + u32(1) + b"User" + more
    talk = Dcom("IOPCItemIO").call("IOPCItemIO::WriteVQT", names + deferred(32 + len(names), 9.5), results(0))
    talk.call("IOPCItemIO::Read", u32(1) + texts("Plant.Speed") + u32(1, 0), u32(0x20000, 1) + b"User" + deferred(8 + 12, 9.5) + u32(
        0x20000, 1) + bytes(4) + u32(0x20000, 1) + bytes(8) + results(0))
    analysis = _read(tmp_path, talk.tcp())
    assert done(analysis) == [("Values written", "Plant.Speed: 9.5", "accepted")]
    assert [(row.item, row.read_count, row.write_count, list(row.said)) for row in analysis.items] == [("Plant.Speed", 1, 1, ["9.5"])]


def test_stored_history_that_is_deleted(tmp_path) -> None:
    talk = Dcom("IOPCHDA_Server", "IOPCHDA_SyncUpdate")
    talk.call("IOPCHDA_Server::GetItemHandles", u32(2) + texts("Flow", "Level") + handles(1, 2), u32(0x20000, 2, 31, 32) + results(0, 0))
    times = u32(0, 0) + bytes(8) + u32(1, 0x20000) + bytes(8) + text("NOW")
    talk.call("IOPCHDA_SyncUpdate::DeleteRaw", times + u32(2) + handles(31, 32), times + results(0, 0xC0040006))
    analysis = _read(tmp_path, talk.tcp())
    assert done(analysis) == [("Stored history changed", "Flow: values deleted, Level: values deleted", "1 accepted, 1 refused (access rights)")]
    assert told(analysis) == [("MEDIUM", "Stored history changed over OPC Classic", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0832"


def test_alarms(tmp_path) -> None:
    talk = Dcom("IOPCEventServer")
    talk.call("IOPCEventServer::DisableConditionBySource", u32(1) + texts("Tank1.Level")).call("IOPCEventServer::EnableConditionByArea", u32(1)
        + texts("Area 4"))
    talk.call("IOPCEventServer::AckCondition", u32(1) + text("operator") + text("seen") + texts("Tank1.Level") + texts("HiHi"), results(0))
    head = struct.pack("<HHI8sIIII", 0, 3, 0x20000, bytes(8), 0x20004, 4, 1, 900) + u32(0x20008, 0x2000C) + struct.pack("<HHI8sIIII", 0xC0, 0, 1,
        bytes(8), 5, 0, 0, 0)
    event = u32(1, 0, 0, 1, 1) + head + text("Tank1.Level") + text("Tank level too high") + text("Level") + text("HiHi")
    analysis = _read(tmp_path, talk.tcp(), back(Dcom("IOPCEventSink").call("IOPCEventSink::OnEvent", event)))
    assert done(analysis) == [("Alarm suppressed", "source Tank1.Level", "accepted"), ("Alarm suppression ended", "area Area 4", "accepted"),
                              ("Alarm acknowledged", 'Tank1.Level/HiHi by "operator"', "accepted")]
    assert told(analysis) == [("MEDIUM", "Alarms suppressed over OPC Classic", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0878"
    assert [(row.source, row.text, row.condition, row.max_severity, row.event_count) for row in analysis.events] == [
        ("Tank1.Level", "Tank level too high", "Level/HiHi", 900, 1)]
    assert "Tank level too high" in render_opc_classic_summary(analysis)


def test_encrypted_calls(tmp_path) -> None:
    talk = Dcom("IOPCSyncIO", account="alice").call("IOPCSyncIO::Write", write((10, 1)), results(0), sealed=True)
    analysis = _read(tmp_path, talk.tcp())
    assert analysis.errors == [f"1 call between {CLIENT} and {DEVICE} not read: encrypted."]
    assert done(analysis) == [("Values written", "1 request, encrypted",
                               "answered, but what the server said is encrypted, too")] and told(analysis) == [WRITTEN]
    assert [row.account for row in analysis.opc_sessions] == ["LAB\\alice"] and not analysis.items


def test_a_client_that_only_looks(tmp_path) -> None:
    def look(device: str) -> list:
        talk = Dcom("IOPCServerList", "IOPCBrowseServerAddressSpace", "IEnumString")
        talk.call("IOPCServerList::GetClassDetails", bytes(16), optional("Matrikon.OPC.Simulation.1") + optional("Simulation Server") + OK)
        talk.call("IOPCBrowseServerAddressSpace::BrowseOPCItemIDs", struct.pack("<HH", 3, 0) + text("") + u32(0, 0), u32(0) + OK)
        return talk.call("IEnumString::Next", u32(100), u32(100, 0, 2, 0x20000, 0x20004) + text("Random.Int4") + text("Random.Real8")
                         + u32(2, 1)).tcp(device=device)

    analysis = _read(tmp_path, look(DEVICE), look(OTHER))
    (finding,) = analysis.anomalies
    assert (finding.severity, finding.title, finding.src, finding.dst, finding.attack) == ("MEDIUM", "OPC Classic servers identified", CLIENT, "",
        "T0861")
    assert finding.description == "4 requests for what they offer, 4 names listed; this client read and wrote nothing"
    assert sorted(finding.top_destinations) == [(OTHER, 2), (DEVICE, 2)]
    assert {item.detail for item in analysis.artifacts} == {"Matrikon.OPC.Simulation.1 (Simulation Server)"}
    used = _read(tmp_path, look(DEVICE), _with_items().tcp(sport=40_001), name="used.pcap")
    assert not used.anomalies  # an operator's client looks first, too


def test_items_that_a_server_does_not_have(tmp_path) -> None:
    names = [(f"Tag{n}", n) for n in range(12)]
    talk = Dcom("IOPCItemMgt").call("IOPCItemMgt::AddItems", add_items(*names), items_added(*((0, 0, UNKNOWN_ITEM) for _name in names)))
    analysis = _read(tmp_path, talk.tcp())
    assert told(analysis) == [("MEDIUM", "OPC Classic addresses tried in vain", CLIENT, DEVICE)] and not analysis.items
    assert "12 addresses that the device does not have: Tag0, Tag1, Tag2 +9" in analysis.anomalies[0].description


def test_a_server_that_shuts_down_and_one_that_lets_anybody_in(tmp_path) -> None:
    analysis = _read(tmp_path, back(Dcom("IOPCShutdown").call("IOPCShutdown::ShutdownRequest", text("update"))))
    assert told(analysis) == [("LOW", "OPC Classic server shut down", DEVICE, CLIENT)]
    assert done(analysis) == [("Server shut down", 'told its client: "update"', "the client was asked to leave")]


def test_a_call_with_an_extension_and_one_whose_interface_nobody_named(tmp_path) -> None:
    extension = u32(0x20000, 1, 0, 0x20004, 2, 0x20008, 0, 8) + bytes(16) + u32(5) + bytes(8)
    given = write((10, 3))
    talk = Dcom("IOPCSyncIO").call("IOPCSyncIO::Write", given[:12] + given[12:20] + bytes(-(32 + len(extension) - 4 + 20) % 8) + given[24:],
                                   results(0), extension=extension)
    assert "Values written" in str(done(_read(tmp_path, talk.tcp())))
    unknown = Dcom("IOPCSyncIO")
    unknown.said.append(("c", rpc_talk.pdu(0, u32(32) + struct.pack("<HH", 9, 4) + bytes(32), 50)))
    assert _read(tmp_path, unknown.tcp(), name="unknown.pcap").errors == [
        f"1 call between {CLIENT} and {DEVICE} not read: what they call was named before the capture began."]


def test_a_call_in_several_segments_and_one_cut_short(tmp_path) -> None:
    from scapy.all import rdpcap, wrpcap

    names = [(f"Plant.Unit{n:04}.Value", n) for n in range(900)]
    talk = Dcom("IOPCItemMgt", "IOPCSyncIO").call("IOPCItemMgt::AddItems", add_items(*names), items_added(*((n, 5, 0) for n in range(900))))
    talk.call("IOPCSyncIO::Write", write((899, 2.5)), results(0))
    path = save(tmp_path, talk.tcp())
    assert done(analyze_opc_classic(path, show_status=False))[0][1] == "Plant.Unit0899.Value: 2.5"
    packets = rdpcap(str(path))
    for packet in packets:
        packet.wirelen = len(packet)
    cut = tmp_path / "cut.pcap"
    wrpcap(str(cut), [packet.__class__(bytes(packet)[:300]) for packet in packets])
    analyze_opc_classic(cut, show_status=False)  # nothing may break


def test_other_dcom_traffic_is_no_opc(tmp_path) -> None:
    analysis = _read(tmp_path, rpc_talk.Rpc(rpc_talk.IWBEM).call(6, bytes(60)).tcp())
    assert not analysis.protocol_packets and not analysis.errors and "OPC Classic" in render_opc_classic_summary(analysis)


def test_many_items(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(opc_classic, "_MOST_ITEMS", 1)
    analysis = _read(tmp_path, *one_client())
    assert len(analysis.items) == 1 and "PCAPPER_MAX_OPC_ITEMS" in analysis.errors[0]


def test_merged_and_among_the_threats(tmp_path) -> None:
    path = save(tmp_path, *one_client(), name="first.pcap")
    rows = [row for row in analyze_threats(path, show_status=False).detections if row["source"] == "OPC Classic"]
    assert [(row["severity"], row["summary"], row["src"], row["dst"]) for row in rows] == [("warning", *WRITTEN[1:])]
    first = analyze_opc_classic(path, show_status=False)
    merged = merge_generic_rollup_summaries([first, _read(tmp_path, *one_client(), name="second.pcap")])
    assert [(row.application, row.request_count) for row in merged.opc_sessions] == [("Line HMI", 12)]
    assert {row.item: row.write_count for row in merged.items} == {"Plant.Valve1.Cmd": 2, "Plant.Label": 2, "Plant.Tank1.Level": 0}
