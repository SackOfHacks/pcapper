"""OPC Classic over DCOM (Data Access, Alarms & Events, Historical Data
Access): which client uses which server, the items that it reads, what it
writes and which alarms it suppresses there, and what the server says to it.

A server numbers the items of each group for itself, and the client does so
too. What such a number stands for is known from the call that added the item,
and a group is told from the next by the object that DCOM calls."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, NamedTuple, Optional

from . import opc_classic_wire as wire
from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, IndustrialFlow, exposure_anomaly
from .lite import UNSUPPORTED, LitePacket
from .ot_acts import SENT, Act, Exchanges, Identities, Tally, Talk
from .pcap_cache import PassStats, PcapMeta, frame_number, iter_packets
from .rpc_wire import ANSWERED, NOT_ASKED, SMB_PORTS, RpcBind, RpcCall, RpcReader
from .utils import env_int, memoize_analysis, packet_length, plural, safe_float, tcp_ack_of, transport_of

_LONGEST = 1 << 20  # bytes of a call: a client adds thousands of items at once
_MOST_ITEMS = env_int("PCAPPER_MAX_OPC_ITEMS", 20_000, minimum=1)
_MANY = 500_000  # numbers of items
_SAID = 20  # different values of an item that are kept

_WRITTEN = Act("MEDIUM", "Values written over OPC Classic", "Values written", "T0836")
_HISTORY = Act("MEDIUM", "Stored history changed over OPC Classic", "Stored history changed", "T0832")
_SUPPRESSED = Act("MEDIUM", "Alarms suppressed over OPC Classic", "Alarm suppressed", "T0878")
_AGAIN, _ACKNOWLEDGED = Act("", "", "Alarm suppression ended"), Act("", "", "Alarm acknowledged")
_UPDATES = {"Insert": "values added", "Replace": "values replaced", "InsertReplace": "values added or replaced", "DeleteRaw": "values deleted",
            "DeleteAtTime": "values deleted"}
_ACTS = {
    **dict.fromkeys(("Write", "WriteVQT"), _WRITTEN), **dict.fromkeys(_UPDATES, _HISTORY), "AckCondition": _ACKNOWLEDGED,
    **{f"{verb}ConditionBy{what}{more}": act for verb, act in (("Disable", _SUPPRESSED), ("Enable", _AGAIN)) for what in ("Area", "Source")
       for more in ("", "2")},
}
_ARRANGES = frozenset(  # the conversation itself
    "AddGroup RemoveGroup SetState SetName CloneGroup MoveToPublic RemovePublicGroup Cancel Cancel2 SetEnable SetKeepAlive AddItems RemoveItems "
    "SetActiveState SetClientHandles SetDatatypes CreateGroupEnumerator CreateEnumerator SetItemDeadband ClearItemDeadband SetItemSamplingRate "
    "ClearItemSamplingRate SetItemBufferEnable SetLocaleID SetClientName SetFilter SelectReturnedAttributes Refresh Refresh2 RefreshMaxAge "
    "CancelRefresh CreateEventSubscription CreateAreaBrowser CreateBrowse ChangeBrowsePosition GetItemHandles ReleaseItemHandles AdviseRaw "
    "AdviseProcessed Skip Reset Clone".split())
_LOOKS = frozenset({"IOPCServerList", "IOPCServerList2", "IOPCEnumGUID", "IOPCBrowseServerAddressSpace", "IOPCBrowse", "IOPCItemProperties",
                    "IOPCHDA_Browser",
                    "IOPCEventAreaBrowser"})  # what there is, not what it stands at
_USES = frozenset({"AddItems", "Read", "ReadMaxAge", "Write", "WriteVQT", "GetItemHandles", "CreateEventSubscription"})


@dataclass
class OpcClassicSession:
    """What a client did at a server under one name and one account."""

    client: str
    server: str
    application: str  # what the client calls itself
    account: str
    connection_count: int = 0
    request_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    groups: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class OpcClassicItem:
    """A point of the process that a server offers."""

    server: str
    item: str
    kind: str = ""  # "R4", "BOOL"
    access: str = ""  # "read, write"
    read_count: int = 0
    report_count: int = 0  # sent by the server because it had changed
    write_count: int = 0  # and not refused
    clients: Counter[str] = field(default_factory=Counter)
    said: Counter[str] = field(default_factory=Counter)  # its values, by how often


@dataclass
class OpcClassicEvent:
    """An event or alarm that a server reported."""

    server: str
    source: str
    text: str
    condition: str
    event_count: int = 0
    max_severity: int = 0  # 1 to 1,000
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class OpcClassicAnalysis(IndustrialAnalysis):
    opc_sessions: list[OpcClassicSession] = field(default_factory=list)
    items: list[OpcClassicItem] = field(default_factory=list)
    events: list[OpcClassicEvent] = field(default_factory=list)


class _Handles:
    """What numbers stand for that stand for items."""

    def __init__(self) -> None:
        self.known: dict[tuple[Any, str], dict[int, str]] = {}  # by client and server, and group
        self.names: dict[tuple[Any, int], set[str]] = {}

    def learn(self, pair: Any, group: str, handle: int, item: str) -> None:
        if len(self.names) < _MANY:
            self.known.setdefault((pair, group), {})[handle] = item
            self.names.setdefault((pair, handle), set()).add(item)

    def item(self, pair: Any, group: str, handle: int) -> str:
        """Where nothing is known of the group, a number that only one item
        ever had tells enough."""
        group_items = self.known.get((pair, group))
        if group_items is not None:
            return group_items.get(handle, f"item {handle}")
        names = self.names.get((pair, handle), ())
        return next(iter(names)) if len(names) == 1 else f"item {handle}"


class _Write(NamedTuple):
    item: str
    value: Optional[wire.Value]
    queued: bool = False  # the server took it, and tells later what became of it


class _Part(NamedTuple):
    """What a call does to one item."""

    detail: str
    refusal: Optional[str]
    about: Optional[_Write] = None
    transaction: int = 0


class _Reader(Exchanges):
    protocol = "OPC Classic"
    unknown = frozenset({"not implemented", "no such interface", "no such operation"})
    absent = frozenset({"unknown item", "invalid item name"})

    def __init__(self) -> None:
        super().__init__()
        self.messages: Counter[str] = Counter()
        self.links: dict[Talk, bool] = {}  # connections with OPC, and whether the server opened them to call its client
        self.pairs: set[tuple[str, str]] = set()
        self.objects: dict[str, str] = {}  # what a call names: the object it belongs to
        self.groups: dict[tuple[Any, int], set[str]] = {}  # by the number that the client gave them
        self.by_server, self.by_client = _Handles(), _Handles()
        self.early: dict[tuple[Any, int], wire.News] = {}  # what became of writes whose own answer has not come yet
        self.rows: dict[tuple[str, str], OpcClassicItem] = {}
        self.full = False
        self.alarms: dict[tuple[str, ...], OpcClassicEvent] = {}
        self.names: dict[Talk, tuple[str, str]] = {}  # a connection's application and account
        self.lines: dict[Talk, Tally] = {}
        self.group_names: dict[Talk, dict[str, None]] = {}
        self.known = Identities()
        self.looked: dict[str, tuple[Tally, Counter[str], list[int]]] = {}  # clients that asked what there is
        self.used: set[str] = set()
        self.hidden: dict[tuple[tuple[str, str], Act, str], Tally] = {}
        self.sealed: Counter[tuple[str, str]] = Counter()
        self.nameless: Counter[tuple[str, str]] = Counter()
        self.anonymous: dict[tuple[str, str], Tally] = {}
        self.goodbyes: dict[tuple[str, str, str], Tally] = {}

    # ---- calls ----

    def bound(self, bind: RpcBind) -> None:
        known = wire.INTERFACES.get(bind.interface)
        if known is not None:
            self.messages[f"{known.name}: bind"] += 1
            self._link(bind, known)

    def _link(self, seen: Any, known: wire.Interface) -> Talk:
        link = Talk(seen.client, seen.client_port, seen.server, seen.server_port)
        self.links[link] = known.of_client
        talk = link.turned() if known.of_client else link
        self.pairs.add(talk.pair)
        return talk

    def heard(self, call: RpcCall) -> None:
        known = wire.INTERFACES.get(call.interface)
        try:
            if known is None:
                self._around(call)
                return
            talk, method = self._link(call, known), known.method(call.opnum)
            name = f"{known.name}::{method}"
            self.messages[name] += 1
            self.messages[f"{name} (answer)"] += call.outcome == ANSWERED
            if call.sealed:
                self.sealed[talk.pair] += 1
            elif known.of_client:
                self._reported(call, method, talk)
            if not known.of_client:
                self._asked_for(call, known.name, method, talk)
        except IndexError:
            pass  # cut short: counted all the same

    def _around(self, call: RpcCall) -> None:
        """Calls that are not OPC's own, but between the same two."""
        if not call.interface:
            self.nameless[call.client, call.server] += 1
        elif call.interface in wire.REFERENCES and call.opnum == 3 and call.outcome == ANSWERED and not call.sealed:
            for interface, number in wire.references(call):
                self._belongs(interface, number)
        elif call.interface == wire.NAMES and call.opnum == 3 and (call.client, call.server) in self.pairs and call.client in self.looked:
            self.looked[call.client][2][0] += wire.listed(call, "", "Next")

    def _belongs(self, interface: str, number: int) -> None:
        if len(self.objects) < _MANY:
            self.objects[interface] = str(number)

    def _group(self, call: RpcCall) -> str:
        return self.objects.get(call.object, call.object)

    def _asked_for(self, call: RpcCall, interface: str, method: str, talk: Talk) -> None:
        origin, answered = (call.packet, call.ts), call.outcome == ANSWERED
        refusal: Optional[str] = (wire.result(call) if answered and not call.sealed else "" if answered else SENT if call.outcome == NOT_ASKED else
                                  call.outcome[7:] if call.outcome.startswith("fault: ") else None)
        act = _ACTS.get(method)
        kind = ("other" if method.startswith("operation") else "setup" if method in _ARRANGES else "read" if act is None else
                "write" if act in (_WRITTEN, _HISTORY) else "control")
        parts: list[_Part] = []
        if not call.sealed:
            try:
                parts = list(self._content(call, interface, method, talk, refusal))
            except IndexError:
                pass
        if act is not None and not parts:
            self.hidden.setdefault((talk.pair, act, "encrypted" if call.sealed else "not readable"), Tally()).add(origin, refusal)
        said = refusal or next((part.refusal for part in parts if part.refusal), refusal)
        for part in parts:
            if part.about is not None and part.about.queued and not part.refusal:
                self.asked(self._line(talk), (part.transaction, part.about.item), "", kind, origin, act, part.detail, part.about)
            else:
                self.done(talk, "", kind, origin, act, part.detail, part.refusal, part.about)
        for transaction in {part.transaction for part in parts if part.transaction}:
            told = self.early.pop((talk.pair, transaction), None)
            if told is not None:
                self._completed(told, talk)
        self.done(talk, f"{interface}::{method}", kind, origin, refusal=said)
        self._noted(call, interface, method, talk, said)

    def _noted(self, call: RpcCall, interface: str, method: str, talk: Talk, refusal: Optional[str]) -> None:
        """What a request tells about its client."""
        origin = call.packet, call.ts
        self.lines.setdefault(talk, Tally()).add(origin, refusal)
        application, account = self.names.get(talk, ("", ""))
        self.names[talk] = application, call.account or account
        if call.account == "anonymous" and refusal == "":
            self.anonymous.setdefault(talk.pair, Tally()).add(origin, refusal)
        if interface in _LOOKS:
            tally, servers, names = self.looked.setdefault(talk.client, (Tally(), Counter(), [0]))
            tally.add(origin, refusal)
            servers[talk.server] += 1
            if refusal == "" and not call.sealed and method == "Browse":
                names[0] += wire.listed(call, interface, method)
        if method in _USES or interface.startswith("IOPCHDA_") and interface not in _LOOKS:
            self.used.add(talk.client)

    @staticmethod
    def _line(talk: Talk) -> Talk:
        """Client and server, whatever the connection: a server calls back over another one."""
        return Talk(talk.client, 0, talk.server, 0)

    # ---- what a call says ----

    def _content(self, call: RpcCall, interface: str, method: str, talk: Talk, refusal: Optional[str]) -> Iterator[_Part]:
        pair, origin, fine = talk.pair, (call.packet, call.ts), call.outcome == ANSWERED and not refusal
        if method in ("Write", "WriteVQT"):
            yield from self._written(call, interface, method, talk, refusal, fine)
        elif method in ("Read", "ReadMaxAge") and "Async" not in interface and "HDA" not in interface:
            if fine:
                for place, (value, no) in zip(wire.asked_for(call, interface, method), wire.got(call, interface, method)):
                    if value is not None and not no:
                        self._saw(talk, self._item(call, pair, place), value, "read_count", call.answered_ts)
        elif method == "AddItems" and fine:
            for item, row in zip(wire.items(call), wire.added(call)):
                if row.refusal in self.absent:
                    self.nowhere(talk, item.name, row.refusal, origin)
                if row.refusal or not item.name:
                    continue
                self.by_server.learn(pair, self._group(call), row.handle, item.name)
                self.by_client.learn(pair, self._group(call), item.handle, item.name)
                entry = self._row(talk.server, item.name)
                if entry is not None:
                    entry.kind, entry.access = row.kind, row.access
                    entry.clients[talk.client] += 1
        elif method == "SetClientHandles" and fine:
            for theirs, new in wire.renamed(call):
                self.by_client.learn(pair, self._group(call), new, self.by_server.item(pair, self._group(call), theirs))
        elif method in ("AddGroup", "GetGroupByName", "CloneGroup") and fine:
            found = wire.objects(call)
            for part, number in found:
                self._belongs(part, number)
            if method == "AddGroup":
                name, given = wire.group(call)
                if name:
                    self.group_names.setdefault(talk, {})[name] = None
                if found:
                    self.groups.setdefault((pair, given), set()).add(str(found[0][1]))
        elif method == "SetState" and interface.startswith("IOPCGroup") and fine:
            given = wire.regrouped(call)
            if given is not None and self._group(call):
                self.groups.setdefault((pair, given), set()).add(self._group(call))
        elif method == "SetClientName":
            self.names[talk] = wire.text(call), self.names.get(talk, ("", ""))[1]
        elif method == "GetStatus" and interface == "IOPCServer" and fine:
            software = wire.status(call)
            self.known.learn(talk.server, software.rpartition(", ")[0] or software, software, talk.client, origin)
        elif method == "GetClassDetails" and fine:
            self.artifact("server", wire.offered(call), talk.server, talk.client, origin)
        elif method == "GetItemHandles" and fine:
            for name, handle in zip(wire.places(call), wire.history_handles(call)):
                self.by_server.learn(pair, "history", handle, name)
        elif method in _UPDATES and "Update" in interface or interface.endswith("Annotations") and method == "Insert":
            what = "remarks added" if interface.endswith("Annotations") else _UPDATES[method]
            said = wire.results(call, interface, method) if fine else []
            for index, handle in enumerate(wire.updated(call, interface, method)):
                yield _Part(f"{self.by_server.item(pair, 'history', handle)}: {what}", _of(said, index, refusal))
        elif method == "AckCondition":
            yield _Part(wire.acknowledged(call), refusal)
        elif "ableCondition" in method:
            yield from (_Part(f"{'area' if 'Area' in method else 'source'} {place}", refusal) for place in wire.places(call))

    def _written(self, call: RpcCall, interface: str, method: str, talk: Talk, refusal: Optional[str], fine: bool) -> Iterator[_Part]:
        places, values, transaction = wire.written(call, interface, method)
        said = wire.results(call, interface, method) if fine else []
        for index, place in enumerate(places):
            item, value = self._item(call, talk.pair, place), values[index] if index < len(values) else None
            yield _Part(f"{item}: {value.text}" if value is not None else item, _of(said, index, refusal),
                        _Write(item, value, bool(fine and transaction)), transaction)

    def _item(self, call: RpcCall, pair: Any, place: int | str) -> str:
        return place if isinstance(place, str) else self.by_server.item(pair, self._group(call), place)

    def _row(self, server: str, item: str) -> Optional[OpcClassicItem]:
        row = self.rows.get((server, item))
        if row is None:
            if len(self.rows) >= _MOST_ITEMS:
                self.full = True
                return None
            row = self.rows[server, item] = OpcClassicItem(server, item)
        return row

    def _saw(self, talk: Talk, item: str, value: wire.Value, how: str, ts: Optional[float]) -> None:
        """What an item stands at."""
        self._count(talk, item, value, how)
        if value.number is not None:
            self.values.saw((talk.server, item), value.number, ts)

    def _count(self, talk: Talk, item: str, value: Optional[wire.Value], how: str) -> None:
        row = self._row(talk.server, item)
        if row is not None:
            setattr(row, how, getattr(row, how) + 1)
            row.clients[talk.client] += 1
            if value is not None and (value.text in row.said or len(row.said) < _SAID):
                row.said[value.text] += 1

    # ---- what a server tells its client ----

    def _reported(self, call: RpcCall, method: str, talk: Talk) -> None:
        origin = call.packet, call.ts
        if call.interface.startswith("39c13a70") and method in ("OnDataChange", "OnReadComplete"):
            news = wire.news(call)
            for handle, value, no in news.items:
                if value is not None and not no:
                    self._saw(talk, self._of_client(talk, news.group, handle), value, "report_count" if method == "OnDataChange" else "read_count",
                              call.ts)
        elif method == "OnWriteComplete":
            news = wire.completed(call)
            if any(number == news.transaction for number, _item in self.open_numbers(self._line(talk))):
                self._completed(news, talk)
            elif len(self.early) < _MANY:
                self.early[talk.pair, news.transaction] = news
        elif method == "OnEvent":
            for event in wire.events(call):
                key = talk.server, event.source, event.text, event.condition
                row = self.alarms.get(key)
                if row is None:
                    if len(self.alarms) >= _MOST_ITEMS:
                        self.full = True
                        continue
                    row = self.alarms[key] = OpcClassicEvent(*key, first_seen=call.ts)
                row.event_count += 1
                row.max_severity = max(row.max_severity, event.severity)
                row.last_seen = call.ts
        elif method == "ShutdownRequest":
            self.goodbyes.setdefault((*talk.pair, wire.text(call)), Tally()).add(origin, SENT)

    def _of_client(self, talk: Talk, group: int, handle: int) -> str:
        groups = self.groups.get((talk.pair, group), ())
        return self.by_client.item(talk.pair, next(iter(groups)) if len(groups) == 1 else "", handle)

    def _completed(self, news: wire.News, talk: Talk) -> None:
        for handle, _value, no in news.items:
            self.answered(self._line(talk), (news.transaction, self._of_client(talk, news.group, handle)), no)

    # ---- the end ----

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        about = request.about
        if isinstance(about, _Write):
            if refusal is None and about.queued:
                refusal = ""
            if not refusal:
                self._count(talk, about.item, about.value, "write_count")
                if about.value is not None and about.value.number is not None:
                    self.values.wrote((talk.server, about.item), about.value.number, talk.client, request.origin)
        super()._settle(talk, request, refusal)

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        for (pair, act, why), tally in self.hidden.items():
            hidden = "answered, but what the server said is encrypted, too" if why == "encrypted" and not tally.failed and tally.accepted else ""
            self.acts.tell(*pair, tally, act.severity, act.title, act.action, f"{plural(tally.asked, 'request')}, {why}", act.attack, outcome=hidden)
        for (client, server, reason), tally in self.goodbyes.items():
            self.acts.tell(server, client, tally, "LOW", "OPC Classic server shut down", "Server shut down", f"told its client: {wire.shown(reason)}",
                           "",
                           outcome="the client was asked to leave")
        for (client, server), tally in self.anonymous.items():
            self.acts.anomalies.append(IndustrialAnomaly(
                "LOW", "OPC Classic server open to anyone", f"{plural(tally.asked, 'request')} by an anonymous user accepted", client, server,
                tally.first or 0.0, evidence=[f"packet {tally.packet}"]))
        for client, (tally, servers, names) in self.looked.items():
            if client not in self.used and not tally.failed:
                listed = f", {plural(names[0], 'name')} listed" if names[0] else ""
                self.acts.anomalies.append(IndustrialAnomaly(
                    "MEDIUM", "OPC Classic servers identified",
                    f"{plural(tally.asked, 'request')} for what they offer{listed}; this client read and wrote nothing",
                    client, "" if len(servers) > 1 else next(iter(servers)), tally.first or 0.0, attack="T0861" if names[0] else "T0888",
                    evidence=[f"packet {tally.packet}"], top_destinations=servers.most_common() if len(servers) > 1 else []))

    def sessions(self) -> list[OpcClassicSession]:
        """By client, server, application and account. A client gives its name
        once, on one of its connections."""
        named: dict[tuple[str, str], set[str]] = {}
        for talk, (application, _account) in self.names.items():
            if application:
                named.setdefault(talk.pair, set()).add(application)
        found: dict[tuple[str, str, str, str], tuple[Tally, list[int], dict[str, None]]] = {}
        for talk, tally in self.lines.items():
            application, account = self.names[talk]
            names = named.get(talk.pair, set())
            total, count, groups = found.setdefault((*talk.pair, application or (next(iter(names)) if len(names) == 1 else ""), account),
                                                    (Tally(), [0], {}))
            total.join(tally)
            count[0] += 1
            groups.update(self.group_names.get(talk, {}))
        return [OpcClassicSession(*key, count[0], tally.asked, sum(tally.refused.values()), tally.unanswered, list(groups), tally.first, tally.last)
                for key, (tally, count, groups) in sorted(found.items(), key=lambda row: row[1][0].packet)]

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.commands.update(+self.messages)
        for rows, why in ((self.sealed, "encrypted"), (self.nameless, "what they call was named before the capture began")):
            analysis.errors += [f"{plural(count, 'call')} between {client} and {server} not read: {why}." for (client, server), count in rows.items()
                                if {(client, server), (server, client)} & self.pairs]
        if self.full:
            analysis.errors.append(f"More than {_MOST_ITEMS:,} items or events: the others are not listed (PCAPPER_MAX_OPC_ITEMS).")


def _of(said: list[str], index: int, refusal: Optional[str]) -> Optional[str]:
    """What the server said to one item of several."""
    return refusal or (said[index] if index < len(said) else refusal)


def _keep(record: LitePacket) -> bool:
    l4 = record.lite_ports()
    return l4 is UNSUPPORTED or l4 is not None and l4[0] and l4[1] not in SMB_PORTS and l4[2] not in SMB_PORTS


@memoize_analysis
def analyze_opc_classic(path: Path, show_status: bool = True, packets: Optional[list[object]] = None,
                        meta: Optional[PcapMeta] = None) -> OpcClassicAnalysis:
    reader, rpc, stats = _Reader(), RpcReader(_LONGEST), PassStats()
    seen = IndustrialAnalysis(path=path, protocol=reader.protocol)
    sent: dict[tuple[str, int, str, int], IndustrialFlow] = {}  # what went each way of a connection that speaks RPC
    first = last = None
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True, prefilter=_keep, stats=stats):
        seen.total_packets += 1
        seen.total_bytes += packet_length(pkt)
        ts = safe_float(getattr(pkt, "time", None))
        if ts is not None:
            first, last = ts if first is None else min(first, ts), ts if last is None else max(last, ts)
        if type(pkt) is LitePacket:
            l4 = pkt.lite_ports()
            if l4 is None or l4 is not UNSUPPORTED and not rpc.wants(l4[1], l4[2], pkt.original, l4[7]):
                continue
        found = transport_of(pkt)
        if found is None or not found[0] or found[3] in SMB_PORTS or found[4] in SMB_PORTS:
            continue
        _tcp, src, dst, sport, dport, seq, flags, data, lost = found
        if data:
            way = sent.setdefault((src, sport, dst, dport), IndustrialFlow(src, dst, dport, "TCP", first_seen=ts, last_seen=ts))
            way.packets += 1
            way.bytes += packet_length(pkt)
            way.last_seen = ts
        for event in rpc.feed(src, dst, sport, dport, seq, data, lost=lost, flags=flags, ack=tcp_ack_of(pkt),
                              packet=frame_number(pkt, stats.position(seen.total_packets)), ts=ts):
            (reader.bound if isinstance(event, RpcBind) else reader.heard)(event)  # type: ignore[arg-type]
    for event in rpc.finish():
        (reader.bound if isinstance(event, RpcBind) else reader.heard)(event)  # type: ignore[arg-type]

    if stats.active:
        seen.total_packets, seen.total_bytes = stats.packets, stats.bytes
        if stats.earliest is not None:
            first, last = (safe_float(getattr(record, "time", None)) for record in (stats.earliest, stats.latest))
    if first is not None and last is not None:
        seen.first_seen, seen.last_seen, seen.duration = first, last, last - first
    _packets(seen, reader.links, sent)
    exposed = exposure_anomaly(reader.protocol, [(row.client, row.server, row.packets, row.first_seen) for row in seen.flows])
    seen.anomalies += [exposed] if exposed is not None else []
    reader.finish(seen)
    if rpc.full:
        seen.errors.append("More RPC connections at a time than are followed: some calls are missing (PCAPPER_MAX_RPC_CONNECTIONS).")
    return OpcClassicAnalysis(
        **{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)}, opc_sessions=reader.sessions(),
        items=sorted(reader.rows.values(), key=lambda row: (-row.write_count, -row.report_count - row.read_count, row.server, row.item)),
        events=list(reader.alarms.values()))


def _packets(seen: IndustrialAnalysis, links: dict[Talk, bool], sent: dict[tuple[str, int, str, int], IndustrialFlow]) -> None:
    """The packets of the connections that carried OPC."""
    flows: dict[tuple[str, str, int], IndustrialFlow] = {}
    for link, turned in links.items():
        client, server = link.pair[::-1] if turned else link.pair
        for ends in ((link.client, link.client_port, link.server, link.port), (link.server, link.port, link.client, link.client_port)):
            way = sent.get(ends)
            if way is None:
                continue
            flow = flows.setdefault((client, server, link.port), IndustrialFlow(client, server, link.port, "TCP", first_seen=way.first_seen,
                last_seen=way.last_seen))
            flow.packets += way.packets
            flow.bytes += way.bytes
            flow.first_seen = min((ts for ts in (flow.first_seen, way.first_seen) if ts is not None), default=None)
            flow.last_seen = max((ts for ts in (flow.last_seen, way.last_seen) if ts is not None), default=None)
            seen.protocol_packets += way.packets
            seen.protocol_bytes += way.bytes
            seen.src_ips[way.client] += way.packets
            seen.dst_ips[way.server] += way.packets
            seen.client_ips[client] += way.packets
            seen.server_ips[server] += way.packets
            seen.ports[link.port] += way.packets
            if way.client == client:
                seen.requests += way.packets
            else:
                seen.responses += way.packets
    seen.flows = sorted(flows.values(), key=lambda row: (-row.packets, row.client, row.server, row.port))
