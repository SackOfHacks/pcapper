"""KNXnet/IP, the way of programs to the KNX bus of a building: which group
addresses (lights, blinds, heating) were written and read, which devices were
programmed or restarted, and whether the interface sent it to the bus.

A tunnel or a management connection carries the client's telegrams to the bus
(``.req``) and the interface's word on each (``.con``). Routers send each
other what is on the bus: there the sender is no client, and only what
programs or restarts a device is told. Names and codes are Wireshark's
(packet-knxnetip.c, packet-cemi.c)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, IndustrialAnomaly, analyze_port_protocol
from .ot_acts import SENT, Act, Exchanges, Identities, Lookers, Tally, Talk
from .utils import env_int, memoize_analysis, plural, some

KNX_PORT = 3671
_MOST = env_int("PCAPPER_MAX_KNX_GROUPS", 20_000, minimum=1)
_FLOOD, _FAST, _SCAN, _SAID = 64, 5.0, 10, 20  # group addresses; telegrams a second; devices; values of a group that are kept

SERVICES = {
    0x0201: "SEARCH_REQUEST", 0x0202: "SEARCH_RESPONSE", 0x0203: "DESCRIPTION_REQUEST", 0x0204: "DESCRIPTION_RESPONSE", 0x0205: "CONNECT_REQUEST",
    0x0206: "CONNECT_RESPONSE", 0x0207: "CONNECTIONSTATE_REQUEST", 0x0208: "CONNECTIONSTATE_RESPONSE", 0x0209: "DISCONNECT_REQUEST",
    0x020A: "DISCONNECT_RESPONSE", 0x020B: "SEARCH_REQUEST_EXT", 0x020C: "SEARCH_RESPONSE_EXT", 0x0310: "DEVICE_CONFIGURATION_REQUEST",
    0x0311: "DEVICE_CONFIGURATION_ACK", 0x0420: "TUNNELLING_REQUEST", 0x0421: "TUNNELLING_ACK", 0x0422: "TUNNELLING_FEATURE_GET",
    0x0423: "TUNNELLING_FEATURE_RESPONSE", 0x0424: "TUNNELLING_FEATURE_SET", 0x0425: "TUNNELLING_FEATURE_INFO", 0x0530: "ROUTING_INDICATION",
    0x0531: "ROUTING_LOST_MESSAGE", 0x0532: "ROUTING_BUSY", 0x0533: "ROUTING_SYSTEM_BROADCAST", 0x0740: "REMOTE_DIAGNOSTIC_REQUEST",
    0x0741: "REMOTE_DIAGNOSTIC_RESPONSE", 0x0742: "REMOTE_BASIC_CONFIGURATION_REQUEST", 0x0743: "REMOTE_RESET_REQUEST", 0x0950: "SECURE_WRAPPER",
    0x0951: "SESSION_REQUEST", 0x0952: "SESSION_RESPONSE", 0x0953: "SESSION_AUTHENTICATE", 0x0954: "SESSION_STATUS", 0x0955: "TIMER_NOTIFY",
}
_ANSWERED_BY = {0x0201: 0x0202, 0x0203: 0x0204, 0x0205: 0x0206, 0x0207: 0x0208, 0x0209: 0x020A, 0x020B: 0x020C, 0x0740: 0x0741, 0x0951: 0x0952,
                0x0953: 0x0954}
_ASKS = {answer: request for request, answer in _ANSWERED_BY.items()}
_SECURE, _ROUTING, _RESET, _TUNNEL, _MANAGE = 0x0950, 0x0530, 0x0743, 0x0420, 0x0310
_CONNECT, _DISCONNECT, _DISCONNECTED = 0x0205, 0x0209, 0x020A
_CROWDED, _HASTE = "no more connections", 5.0  # requests a second: a client that waits for its turn asks less often
_ERRORS = {
    0x21: "unknown connection", 0x22: "connection type not supported", 0x23: "connection option not supported", 0x24: _CROWDED,
    0x26: "data connection error", 0x27: "KNX connection error", 0x29: "tunnelling layer not supported",
}
_PROPERTY_ERRORS = {  # of cEMI
    0: "no reason given", 1: "out of range", 2: "above the range", 3: "below the range", 4: "memory error", 5: "read only", 6: "illegal command",
    7: "no such property", 8: "wrong type", 9: "no such index", 10: "not to be written now",
}
_ORDERS, _TO_BUS, _FROM_BUS, _CONFIRMS = frozenset({0x11, 0x10, 0xF6, 0xFC, 0xF1, 0xF8, 0xF9}), 0x11, 0x29, 0x2E  # message codes (cEMI)
_FAMILIES = {  # the upper four of the ten bits that say what a telegram is for
    0x000: "GroupValueRead", 0x040: "GroupValueResponse", 0x080: "GroupValueWrite", 0x0C0: "IndividualAddressWrite", 0x100: "IndividualAddressRead",
    0x140: "IndividualAddressResponse", 0x180: "ADCRead", 0x1C0: "ADCResponse", 0x200: "MemoryRead", 0x240: "MemoryResponse", 0x280: "MemoryWrite",
    0x2C0: "UserMessage", 0x300: "DeviceDescriptorRead", 0x340: "DeviceDescriptorResponse", 0x380: "Restart",
}
_ESCAPED = {
    0x1CE: "PropertyExtValueWrite", 0x1D0: "PropertyExtValueWrite", 0x1D4: "FunctionPropertyCommand", 0x1FB: "MemoryExtendedWrite",
    0x2C0: "UserMemoryRead", 0x2C1: "UserMemoryResponse", 0x2C2: "UserMemoryWrite", 0x2C4: "UserMemoryBitWrite", 0x2C7: "FunctionPropertyCommand",
    0x3C3: "RoutingTableWrite", 0x3CA: "RouterMemoryWrite", 0x3CF: "RouterStatusWrite", 0x3D0: "MemoryBitWrite", 0x3D1: "AuthorizeRequest",
    0x3D2: "AuthorizeResponse", 0x3D3: "KeyWrite", 0x3D4: "KeyResponse", 0x3D5: "PropertyValueRead", 0x3D6: "PropertyValueResponse",
    0x3D7: "PropertyValueWrite", 0x3D8: "PropertyDescriptionRead", 0x3D9: "PropertyDescriptionResponse", 0x3DC: "IndividualAddressSerialNumberRead",
    0x3DD: "IndividualAddressSerialNumberResponse", 0x3DE: "IndividualAddressSerialNumberWrite", 0x3E0: "DomainAddressWrite",
    0x3E1: "DomainAddressRead", 0x3E2: "DomainAddressResponse", 0x3E4: "NetworkParameterWrite", 0x3E7: "LinkWrite",
}
_CONTROL = {0x80: "T_Connect", 0x81: "T_Disconnect", 0xC2: "T_ACK", 0xC3: "T_NAK"}

_WRITTEN = Act("MEDIUM", "Values written over KNXnet/IP", "Values written", "T0836")
_PROGRAMMED = Act("HIGH", "Device programmed over KNXnet/IP", "Device programmed", "T0836")
_KEY = Act("HIGH", "Device access key written over KNXnet/IP", "Access key written", "T0892")
_RESTARTED = Act("HIGH", "Device restarted over KNXnet/IP", "Device restarted", "T0816")


def individual_address(value: int) -> str:
    return f"{value >> 12}.{value >> 8 & 15}.{value & 255}"


def group_address(value: int) -> str:
    return f"{value >> 11 & 31}/{value >> 8 & 7}/{value & 255}"


class Telegram(NamedTuple):
    """What a cEMI message says."""

    code: int
    name: str  # "GroupValueWrite", "M_PropWrite"
    source: str = ""
    destination: str = ""
    group: bool = False
    value: str = ""
    number: Optional[float] = None
    failed: str = ""  # why it isn't on the bus, or why a property doesn't take it
    damaged: bool = False


class Frame(NamedTuple):
    service: int
    body: bytes
    telegram: Optional[Telegram]

    @property
    def name(self) -> str:
        return SERVICES.get(self.service, f"Service 0x{self.service:04X}")


def _telegram(data: bytes) -> Telegram:
    code = data[0] if data else 0
    if code in (0xF6, 0xF5, 0xFC, 0xFB) and len(data) >= 7:  # a property of the interface itself
        name = f"property {data[4]} of object type {int.from_bytes(data[1:3], 'big')}"
        return Telegram(code, "M_PropWrite" if code in (0xF6, 0xF5) else "M_PropRead", destination=name,
                        failed=_PROPERTY_ERRORS.get(reason := data[7] if len(data) > 7 else 0, f"error {reason}")
                        if code in (0xF5, 0xFB) and data[5] >> 4 == 0 else "")
    if code in (0xF1, 0xF0):
        return Telegram(code, "M_Reset")
    if code not in (_TO_BUS, _FROM_BUS, _CONFIRMS):
        return Telegram(code, f"cEMI 0x{code:02X}")
    at = 2 + data[1] if len(data) > 1 else 2
    if len(data) < at + 8:
        return Telegram(code, "Damaged telegram", damaged=True)
    group, size, said = bool(data[at + 1] & 0x80), data[at + 6], data[at + 7 :]
    target = int.from_bytes(data[at + 4 : at + 6], "big")
    ends = individual_address(int.from_bytes(data[at + 2 : at + 4], "big")), group_address(target) if group else individual_address(target)
    failed, damaged = "not sent to the bus" if code == _CONFIRMS and data[at] & 1 else "", len(said) != size + 1
    if size == 0 or len(said) < 2:
        return Telegram(code, _CONTROL.get(said[0] & 0xC3, "Control telegram"), *ends, group, failed=failed, damaged=damaged)
    purpose = (said[0] & 3) << 8 | said[1]
    name = _ESCAPED.get(purpose) or (_FAMILIES.get(purpose & 0x3C0) if purpose < 0x2C0 or purpose & 0x3C0 in (0x300, 0x340, 0x380)
                                     else None) or f"Telegram 0x{purpose:03X}"
    value, number = "", None
    if name in ("GroupValueWrite", "GroupValueResponse"):
        number = float(said[1] & 63) if size == 1 else float(said[2]) if size == 2 and not damaged else None
        value = f"{number:g}" if number is not None else said[2:18].hex()
    return Telegram(code, name, *ends, group, value, number, failed, damaged)


def parse_knx(payload: bytes) -> Optional[Frame]:
    """A KNXnet/IP frame, None when the header doesn't frame the payload."""
    if len(payload) < 6 or payload[0] != 6 or payload[1] not in (0x10, 0x20) or int.from_bytes(payload[4:6],
        "big") != len(payload) or not 2 <= payload[2] <= 9:
        return None
    service, body = int.from_bytes(payload[2:4], "big"), payload[6:]
    if service in (_TUNNEL, _MANAGE):
        return Frame(service, body, _telegram(body[body[0] :] if body and body[0] >= 4 else b""))
    return Frame(service, body, _telegram(body) if service == _ROUTING else None)


@dataclass
class KnxGroup:
    """A group address, and what went to it."""

    interface: str
    group: str
    write_count: int = 0  # by the clients of the interface
    read_count: int = 0
    report_count: int = 0  # by devices on the bus
    clients: Counter[str] = field(default_factory=Counter)
    said: Counter[str] = field(default_factory=Counter)


@dataclass
class KnxAnalysis(IndustrialAnalysis):
    groups: list[KnxGroup] = field(default_factory=list)


class _Reader(Exchanges):
    shared = frozenset({KNX_PORT})
    protocol = "KNXnet/IP"

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.rows: dict[tuple[str, str], KnxGroup] = {}
        self.full = False
        self.sent: dict[tuple[Talk, int, int], Any] = {}  # by channel and sequence number: the request that a frame carried
        self.fast: dict[tuple[str, str], tuple[Tally, dict[str, None]]] = {}  # the groups that a sender wrote to
        self.questions: dict[tuple[str, str], tuple[Tally, dict[str, None], set[str]]] = {}  # ... read, and which of them somebody answered for
        self.called: dict[tuple[str, str], tuple[Tally, dict[str, None], set[str]]] = {}  # the devices that a client called
        self.looked = Lookers()
        self.crowded: dict[tuple[str, str], Tally] = {}  # connections that the interface had none left for
        self.properties: dict[tuple[str, str], Tally] = {}  # of the device itself, asked for one by one
        self.damaged: dict[tuple[str, str], Tally] = {}
        self.sealed: Counter[tuple[str, str]] = Counter()

    def size(self, data: bytes) -> Optional[int]:
        if data[:1] != b"\6" or data[1:2] not in (b"", b"\x10", b"\x20"):
            return 0
        if len(data) < 6:
            return None
        return int.from_bytes(data[4:6], "big") if 2 <= data[2] <= 9 and data[4:6] >= b"\0\6" else 0

    def role(self, payload: bytes) -> Optional[bool]:
        said = parse_knx(payload[: self.size(payload) or 0])
        if said is None:
            return None
        if said.service in (_TUNNEL, _MANAGE) and said.telegram is not None:
            return said.telegram.code in _ORDERS
        if said.service in (_DISCONNECT, _DISCONNECTED):  # either end may: the ports tell
            return None
        return True if said.service in (*_ANSWERED_BY, _RESET, _ROUTING) else False if said.service in _ASKS else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = parse_knx(raw)
        if said is None:
            return ["Damaged message"]
        service, body = said.service, said.body
        if service == _SECURE:
            self.sealed[talk.pair] += 1
        elif said.telegram is not None:
            return [said.name, self._bus(said, said.telegram, talk, origin)]
        elif service in (0x0421, 0x0311) and len(body) >= 4:
            number = self.sent.pop((talk if not asks else talk.turned(), body[1], body[2]), None)
            if number is not None and body[3]:
                self.answered(talk, number, _ERRORS.get(body[3], f"error 0x{body[3]:02X}"))
        elif service == _RESET:
            self.done(talk, said.name, "control", origin, _RESTARTED, "the interface itself")
        elif asks != (service in _ANSWERED_BY):
            pass  # the interface ends a connection itself
        elif asks:
            self.asked(talk, service, said.name, "read" if service in (0x0201, 0x0203, 0x020B, 0x0740) else "setup", origin)
            if service in (0x0201, 0x0203, 0x020B):
                self.looked.ask(talk, origin)
            elif service in (_CONNECT, _DISCONNECT):  # a scan tries that, too: work is what goes through the connection
                self.looked.besides[talk.client] = "it used none of the connections that it opened"
            else:
                self.looked.busy.add(talk.client)
        elif service in _ASKS:
            code = body[1] if service in (0x0206, 0x0208, 0x020A) and len(body) > 1 else 0
            self.answered(talk, _ASKS[service], _ERRORS.get(code, f"error 0x{code:02X}") if code else "")
            self._described(service, body, talk, origin)
        return [said.name]

    def _described(self, service: int, body: bytes, talk: Talk, origin: Any) -> None:
        """What an interface says of itself: its name on the bus and to people."""
        device = body[8:] if service in (0x0202, 0x020C) else body
        if service in (0x0202, 0x0204, 0x020C) and device[1:2] == b"\1" and len(device) >= 54:
            name = device[24:54].split(b"\0", 1)[0].decode("latin-1").strip()
            facts = [name, individual_address(int.from_bytes(device[4:6], "big")), f"serial {device[8:14].hex()}"]
            self.known.learn(talk.server, "device", ", ".join(filter(None, facts)), talk.client, origin)

    # ---- the bus ----

    def _bus(self, said: Frame, telegram: Telegram, talk: Talk, origin: Any) -> str:
        name, routed = telegram.name, said.service == _ROUTING
        if telegram.damaged:
            self.damaged.setdefault(talk.pair, Tally()).add(origin, SENT)
        number = telegram.destination, name, telegram.value
        if telegram.code == _FROM_BUS and not routed:
            self._reported(telegram, talk, origin)
            return name
        if telegram.code in (_CONFIRMS, 0xF5, 0xFB, 0xF0):
            self.answered(talk, number, telegram.failed)
            return f"{name} (answer)"
        self.looked.busy.add(talk.client)
        act, detail = self._order(telegram)
        kind = ("write" if act is _WRITTEN else "control" if act is not None else "setup" if name.startswith("T_") or name == "AuthorizeRequest" else
                "other" if name.startswith(("Telegram", "cEMI", "UserMessage", "FunctionProperty")) else "read")
        self._followed(telegram, talk, origin)
        if routed:
            if act is not None and act is not _WRITTEN:
                self.done(talk, name, kind, origin, act, detail)
            elif telegram.group:
                self._reported(telegram, talk, origin)
            return name
        if telegram.group:
            row = self._row(talk.server, telegram.destination)
            if row is not None:
                row.write_count += name == "GroupValueWrite"
                row.read_count += name == "GroupValueRead"
                row.clients[talk.client] += 1
                self._said(row, telegram.value)
        self.asked(talk, number, name, kind, origin, act, detail, telegram if act is _WRITTEN else None)
        if len(said.body) >= 3 and len(self.sent) < 100_000:
            self.sent[talk, said.body[1], said.body[2]] = number
        return name

    @staticmethod
    def _order(telegram: Telegram) -> tuple[Optional[Act], str]:
        name = telegram.name
        if name == "GroupValueWrite":
            return _WRITTEN, f"{telegram.destination}: {telegram.value}"
        if name in ("Restart", "M_Reset"):
            return _RESTARTED, telegram.destination or "the interface itself"
        if name == "KeyWrite":
            return _KEY, telegram.destination
        if name.endswith("Write"):
            words = "".join(f" {letter.lower()}" if letter.isupper() else letter for letter in name.removeprefix("M_")).strip()
            where = "whichever is in programming mode" if name == "IndividualAddressWrite" else telegram.destination
            return _PROGRAMMED, f"{where}: {words.replace('prop write', 'written')}"
        return None, telegram.destination

    def _followed(self, telegram: Telegram, talk: Talk, origin: Any) -> None:
        """Who writes to, reads from or calls how many."""
        if telegram.group and telegram.name in ("GroupValueWrite", "GroupValueRead"):
            if telegram.name == "GroupValueWrite":
                tally, groups = self.fast.setdefault(talk.pair, (Tally(), {}))
            else:
                tally, groups, _said = self.questions.setdefault(talk.pair, (Tally(), {}, set()))
            tally.add(origin, SENT)
            groups[telegram.destination] = None
        elif not telegram.group and telegram.name in ("T_Connect", "DeviceDescriptorRead", "PropertyValueRead"):
            tally, devices, _said = self.called.setdefault(talk.pair, (Tally(), {}, set()))
            tally.add(origin, SENT)
            devices[telegram.destination] = None

    def _reported(self, telegram: Telegram, talk: Talk, origin: Any) -> None:
        if not telegram.group:
            if talk.pair in self.called:
                self.called[talk.pair][2].add(telegram.source)
            return
        if telegram.name == "GroupValueResponse" and talk.pair in self.questions:
            self.questions[talk.pair][2].add(telegram.destination)
        if telegram.name in ("GroupValueWrite", "GroupValueResponse"):
            row = self._row(talk.server, telegram.destination)
            if row is not None:
                row.report_count += 1
                self._said(row, telegram.value)
            if telegram.number is not None:
                self.values.saw((talk.server, telegram.destination), telegram.number, origin[1])

    def _row(self, interface: str, group: str) -> Optional[KnxGroup]:
        row = self.rows.get((interface, group))
        if row is None:
            if len(self.rows) >= _MOST:
                self.full = True
                return None
            row = self.rows[interface, group] = KnxGroup(interface, group)
        return row

    @staticmethod
    def _said(row: KnxGroup, value: str) -> None:
        if value and (value in row.said or len(row.said) < _SAID):
            row.said[value] += 1

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        if refusal == _CROWDED:
            self.crowded.setdefault(talk.pair, Tally()).add(request.origin, refusal)
        if request.name == "M_PropRead":
            self.properties.setdefault(talk.pair, Tally()).add(request.origin, refusal)
        if isinstance(request.about, Telegram) and request.about.number is not None and not refusal:
            self.values.wrote((talk.server, request.about.destination), request.about.number, talk.client, request.origin)

    # ---- the end ----

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        for pair, (tally, groups) in self.fast.items():
            seconds = (tally.last or 0.0) - (tally.first or 0.0)
            if tally.asked >= _FLOOD and seconds > 0 and tally.asked / seconds >= _FAST and len(groups) >= _FLOOD:
                self._note(pair, tally, "HIGH", "Many group addresses written over KNXnet/IP",
                           f"{len(groups):,} of them, {tally.asked / seconds:,.0f} telegrams a second", "T0806")
        for pair, tally in self.crowded.items():
            seconds = max((tally.last or 0.0) - (tally.first or 0.0), 1.0)
            if tally.asked >= _FLOOD and tally.asked / seconds >= _HASTE:
                self._note(pair, tally, "HIGH", "KNX interface flooded with connections",
                           f"{tally.asked:,} asked for in vain, {tally.asked / seconds:,.0f} a second: it has none left for anybody else", "T0814")
        for pair, tally in self.properties.items():
            no = sum(tally.refused.values())
            if no >= _FLOOD and 2 * no > tally.asked:
                self._note(pair, tally, "MEDIUM", "KNX device searched for its properties",
                           f"{tally.asked:,} asked for, {no:,} refused: {some(tally.refused, 2)}", "T0888")
        for pair, (tally, groups, answered) in self.questions.items():
            silent = [group for group in groups if group not in answered]
            if len(silent) >= _FLOOD and 2 * len(silent) > len(groups):
                self._note(pair, tally, "MEDIUM", "KNX group addresses tried in vain", f"{len(silent):,} that nobody answers for: {some(silent)}",
                           "T0861")
        for pair, (tally, devices, answered) in self.called.items():
            if len(devices) >= _SCAN:
                self._note(pair, tally, "MEDIUM", "KNX bus scanned",
                           f"{len(devices):,} devices called, {len(answered & set(devices)):,} answered: {some(devices)}", "T0846")
        self.looked.tell(self.acts, "KNX devices identified")
        for pair, tally in self.damaged.items():
            self._note(pair, tally, "LOW", "Malformed KNX telegrams", f"{plural(tally.asked, 'telegram')} not as long as they say", "")

    def _note(self, pair: tuple[str, str], tally: Tally, severity: str, title: str, text: str, attack: str) -> None:
        self.acts.anomalies.append(IndustrialAnomaly(severity, title, text, *pair, tally.first or 0.0, attack=attack,
                                                     evidence=[f"packet {tally.packet}"]))

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.errors += [f"{plural(count, 'frame')} between {client} and {device} not read: KNX IP Secure is encrypted." for (client, device),
                            count in self.sealed.items()]
        if self.full:
            analysis.errors.append(f"More than {_MOST:,} group addresses: the others are not listed (PCAPPER_MAX_KNX_GROUPS).")


@memoize_analysis
def analyze_knx(path: Path, show_status: bool = True) -> KnxAnalysis:
    reader = _Reader()
    seen = analyze_port_protocol(port_key="knx", path=path, protocol_name="KNXnet/IP", tcp_ports={KNX_PORT}, udp_ports={KNX_PORT}, reader=reader,
                                 show_status=show_status)
    return KnxAnalysis(
        **{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
        groups=sorted(reader.rows.values(), key=lambda row: (-row.write_count, -row.report_count - row.read_count, row.interface,
            [int(part) for part in row.group.split("/")])))
