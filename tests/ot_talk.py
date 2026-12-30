"""Conversations between a client and a device, for the tests of the OT
protocols."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Any, Iterable, Optional

from scapy.all import IP, TCP, UDP, Dot1Q, Ether, Raw, wrpcap

from pcapper.dnp3_wire import checksum
from pcapper.opcua_names import ANSWERS, REQUESTS
from pcapper.rocplus import crc16_modbus

CLIENT, DEVICE, OTHER = "10.0.0.5", "10.0.0.9", "10.0.0.6"
T0 = 1_600_000_000.0
CLIENT_MAC, DEVICE_MAC, OTHER_MAC = "02:00:00:00:00:05", "02:00:00:00:00:09", "02:00:00:00:00:77"
_MACS = {CLIENT: CLIENT_MAC, DEVICE: DEVICE_MAC}


def _frame(src: str, dst: str) -> object:
    return Ether(src=_MACS.get(src, "02:00:00:00:00:77"), dst=_MACS.get(dst, "02:00:00:00:00:88")) / IP(src=src, dst=dst)


def tcp(port: int, said: Iterable[tuple[str, bytes]], *, client: str = CLIENT, device: str = DEVICE, sport: int = 40_000,
        at: float = T0, opened: bool = True, first: int = 1_000) -> list:
    """A connection from its handshake on. Each ("c" or "d", bytes) is one
    segment of the client or the device, a second after the one before;
    ``first`` is the client's first sequence number."""
    number = {"c": first, "d": first + 4_000}
    packets: list = []

    def send(side: str, payload: bytes, flags: str) -> None:
        other = "d" if side == "c" else "c"
        ends = (client, device, sport, port) if side == "c" else (device, client, port, sport)
        packet = _frame(*ends[:2]) / TCP(sport=ends[2], dport=ends[3], seq=number[side], ack=number[other] if "A" in flags else 0, flags=flags)
        if payload:
            packet = packet / Raw(load=payload)
        packet.time = at + len(packets)
        number[side] += len(payload) + ("S" in flags or "F" in flags)
        packets.append(packet)

    if opened:
        for side, flags in (("c", "S"), ("d", "SA"), ("c", "A")):
            send(side, b"", flags)
    for side, payload in said:
        send(side, payload, "PA")
    return packets


def udp(port: int, said: Iterable[tuple[str, bytes]], *, client: str = CLIENT, device: str = DEVICE, sport: int = 40_000,
        answers_from: int = 0, at: float = T0, every: float = 1.0) -> list:
    """Datagrams between a client and a device's port, a second apart."""
    packets = []
    for index, (side, payload) in enumerate(said):
        ends = (client, device, sport, port) if side == "c" else (device, client, answers_from or port, sport)
        packet = _frame(*ends[:2]) / UDP(sport=ends[2], dport=ends[3]) / Raw(load=payload)
        packet.time = at + index * every
        packets.append(packet)
    return packets


def ether(ethertype: int, said: Iterable[tuple[str, bytes]], *, client: str = CLIENT_MAC, device: str = DEVICE_MAC,
          group: str = "01:0e:cf:00:00:00", at: float = T0, every: float = 1.0, vlan: bool = False) -> list:
    """Frames right on Ethernet: of the client, the device, or ("*") of the
    client to all of a group."""
    packets = []
    for index, (side, payload) in enumerate(said):
        src, dst = {"c": (client, device), "d": (device, client), "*": (client, group)}[side]
        head = Ether(src=src, dst=dst, type=ethertype) if not vlan else Ether(src=src, dst=dst) / Dot1Q(vlan=0, prio=6, type=ethertype)
        packet = head / Raw(load=payload.ljust(46, b"\0"))
        packet.time = at + index * every
        packets.append(packet)
    return packets


def save(folder: Path, *conversations: list, name: str = "talk.pcap") -> Path:
    """All of them in one capture, in order of time."""
    path = Path(folder) / name
    wrpcap(str(path), sorted((packet for packets in conversations for packet in packets), key=lambda packet: float(packet.time)))
    return path


def recorded(path: Path, linktype: int, *records: bytes, wirelen: int = 0) -> Path:
    """Records as they are, a second apart, in a capture of that link type."""
    body = b"".join(struct.pack("<IIII", int(T0) + number, 0, len(data), wirelen or len(data)) + data for number, data in enumerate(records))
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262_144, linktype) + body)
    return path


def dnp3(user: bytes, *, to: int = 4, by: int = 1, control: int = 0xC4) -> bytes:
    """A DNP3 link frame around a transport segment; ``control`` 0x44 is that
    of an outstation."""
    head = bytes((0x05, 0x64, 5 + len(user), control)) + to.to_bytes(2, "little") + by.to_bytes(2, "little")
    blocks = [user[at:at + 16] for at in range(0, len(user), 16)]
    return head + checksum(head) + b"".join(block + checksum(block) for block in blocks)


def dnp3_ask(number: int, function: int, objects: bytes = b"", station: int = 4) -> tuple[str, bytes]:
    """A master's request in one segment."""
    return "c", dnp3(bytes((0xC0, 0xC0 | number, function)) + objects, to=station)


def dnp3_say(number: int, objects: bytes = b"", indications: int = 0, station: int = 4, function: int = 129) -> tuple[str, bytes]:
    """An outstation's answer, or with function 130 a report of its own."""
    return "d", dnp3(bytes((0xC0, 0xC0 | number, function)) + indications.to_bytes(2, "big") + objects, to=1, by=station, control=0x44)


def umas(function: int, data: bytes = b"", *, number: int = 1, key: int = 0, modbus: int = 0x5A) -> bytes:
    """A message of Schneider's UMAS inside Modbus/TCP; an answer has 0xFE or
    0xFD for the function. Another ``modbus`` function makes it plain Modbus."""
    pdu = bytes((modbus, key, function)) + data if modbus == 0x5A else bytes((modbus,)) + data
    return number.to_bytes(2, "big") + b"\0\0" + (len(pdu) + 1).to_bytes(2, "big") + b"\0" + pdu


def dcp(service: int, *blocks: tuple[int, int, bytes], answer: bool = False, number: int = 1) -> bytes:
    """A PROFINET DCP message; each block is an option, a suboption and what
    stands in it."""
    data = b"".join(bytes((option, sub)) + len(value).to_bytes(2, "big") + value + b"\0" * (len(value) % 2) for option, sub, value in blocks)
    frame = 0xFEFC if service == 6 else 0xFEFD if service != 5 else 0xFEFF if answer else 0xFEFE
    return frame.to_bytes(2, "big") + bytes((service, int(answer))) + number.to_bytes(4, "big") + b"\0\0" + len(data).to_bytes(2, "big") + data


def pn_block(kind: int, body: bytes) -> bytes:
    return kind.to_bytes(2, "big") + (len(body) + 2).to_bytes(2, "big") + b"\x01\x00" + body


def pn_call(operation: int, data: bytes, *, number: int = 0, answer: bool = False, status: bytes = bytes(4), to_device: bool = True,
            little: bool = False, part: Optional[int] = None, last: bool = True, raw: bool = False) -> bytes:
    """An RPC message of PROFINET's connection management; ``raw`` data is a
    part of a longer message."""
    order = "little" if little else "big"

    def uuid(text: str) -> bytes:
        value = bytes.fromhex(text)
        return value[3::-1] + value[5:3:-1] + value[7:5:-1] + value[8:] if little else value

    if raw:
        body = data
    else:
        size = len(data).to_bytes(4, order)
        body = ((status[::-1] if little else status) if answer else (4_096).to_bytes(4, order)) + size + (4_096).to_bytes(4,
            order) + bytes(4) + size + data
    flags = 0x20 | (4 if part is not None else 0) | (2 if part is not None and last else 0)
    head = bytes((4, 2 if answer else 0, flags, 0, 0x10 if little else 0, 0, 0, 0))
    head += uuid("dea000006c9711d18271"
                 + "00010003015a") + uuid(f"dea0000{1 if to_device else 2}6c9711d1827100a02442df7d") + uuid("35fda90000001000a00000000000abcd")
    head += bytes(4) + (1).to_bytes(4, order) + number.to_bytes(4, order) + operation.to_bytes(2, order) + b"\xff\xff\xff\xff"
    return head + len(body).to_bytes(2, order) + (part or 0).to_bytes(2, order) + b"\0\0" + body


_RELATION = bytes.fromhex("11112222333344445555666677778888")


def pn_connect(number: int = 0, *, kind: int = 1, name: str = "plc-1", relation: bytes = _RELATION, **how: Any) -> bytes:
    """A Connect request of a controller (1) or a supervisor (6)."""
    body = kind.to_bytes(2, "big") + relation + b"\0\1" + bytes.fromhex(CLIENT_MAC.replace(":", "")) + bytes(16) + b"\0\0\0\x11" + b"\x02\x58"
    return pn_call(0, pn_block(0x0101, body + b"\x88\x92" + len(name).to_bytes(2, "big") + name.encode()), number=number, **how)


def pn_connected(number: int = 0, *, refused: bytes = b"", relation: bytes = _RELATION, **how: Any) -> bytes:
    """Its answer, or with a status the refusal."""
    if refused:
        return pn_call(0, b"", number=number, answer=True, status=refused, **how)
    body = b"\0\1" + relation + b"\0\1" + bytes.fromhex(DEVICE_MAC.replace(":", "")) + b"\x88\x92"
    return pn_call(0, pn_block(0x8101, body), number=number, answer=True, **how)


def pn_record(kind: int, index: int, data: bytes = b"", *, slot: int = 1, subslot: int = 1, relation: bytes = _RELATION,
              status: bytes = bytes(4), length: Optional[int] = None) -> bytes:
    """The header of a record that is read (0x0009) or written (0x0008), or of
    the answer (with bit 0x8000), and the record."""
    head = b"\0\1" + relation + bytes(4) + slot.to_bytes(2, "big") + subslot.to_bytes(2, "big") + b"\0\0" + index.to_bytes(2, "big")
    head += (len(data) if length is None else length).to_bytes(4, "big") + bytes(4)
    return pn_block(kind, head + (status if kind == 0x8008 else bytes(4)) + bytes(16)) + data


def pn_control(command: int, number: int, *, relation: bytes = _RELATION, **how: Any) -> bytes:
    """"End of parameters" (0x0110), "Application ready" (0x0112), "Release"
    (0x0114), or their answers (with bit 0x8000)."""
    body = b"\0\0" + relation + b"\0\1" + b"\0\0" + (1 << (command & 0xF) // 2).to_bytes(2, "big") + b"\0\0"
    return pn_call(1 if command & 0xFF == 0x14 else 4, pn_block(command, body), number=number, answer=bool(command & 0x8000), **how)


def pn_cyclic(running: bool = True, healthy: bool = True, frame: int = 0x8001, cycle: int = 0) -> bytes:
    """A frame of cyclic data."""
    return frame.to_bytes(2, "big") + bytes(40) + (cycle & 0xFFFF).to_bytes(2, "big") + bytes((0x05 | running << 4 | healthy << 5, 0))


def pn_alarm(kind: int, *, slot: int = 1, subslot: int = 1) -> bytes:
    """A device's notification of an alarm."""
    body = kind.to_bytes(2, "big") + bytes(4) + slot.to_bytes(2, "big") + subslot.to_bytes(2, "big") + bytes(8) + b"\x88\0"
    block = pn_block(0x0002, body)
    return b"\xfe\x01\0\1\0\1\x11\x11\xff\xff\xff\xfe" + len(block).to_bytes(2, "big") + block


def pn_end(reason: int) -> bytes:
    """The error by which one side ends a connection."""
    return b"\xfe\x01\0\1\0\1\x14\x01\xff\xff\xff\xfe\0\4\xcf\x81\xfd" + bytes((reason,))


def ber(tag: int, *content: bytes) -> bytes:
    """A BER element; 0xBF48 is a tag of two bytes."""
    value = b"".join(content)
    length = bytes((len(value),)) if len(value) < 0x80 else b"\x82" + len(value).to_bytes(2, "big")
    return tag.to_bytes(1 if tag < 0x100 else 2, "big") + length + value


def osi(unit: bytes, last: bool = True) -> bytes:
    """A COTP data unit in its TPKT frame."""
    return b"\x03\x00" + (len(unit) + 7).to_bytes(2, "big") + (b"\x02\xf0\x80" if last else b"\x02\xf0\x00") + unit


def mms(pdu: bytes) -> bytes:
    """An MMS message in its layers: presentation, session, transport."""
    return osi(b"\x01\x00\x01\x00" + ber(0x61, ber(0x30, ber(0x02, b"\x03"), ber(0xA0, pdu))))


def mms_ask(number: int, service: bytes, side: str = "c") -> tuple[str, bytes]:
    return side, mms(ber(0xA0, ber(0x02, bytes((number,))), service))


def mms_say(number: int, service: bytes, side: str = "d") -> tuple[str, bytes]:
    return side, mms(ber(0xA1, ber(0x02, bytes((number,))), service))


def mms_refuse(number: int, error_class: int = 7, code: int = 3) -> tuple[str, bytes]:
    """By default "object access denied"."""
    return "d", mms(ber(0xA2, ber(0x80, bytes((number,))), ber(0xA2, ber(0xA0, ber(0x80 | error_class, bytes((code,)))))))


def mms_names(*names: str) -> bytes:
    """Variables: "LD0/LLN0$SP$x" belongs to a domain, "mu" to the device."""
    specs = []
    for name in names:
        domain, slash, item = name.partition("/")
        spec = ber(0xA1, ber(0x1A, domain.encode()), ber(0x1A, item.encode())) if slash else ber(0x80, name.encode())
        specs.append(ber(0x30, ber(0xA0, spec)))
    return ber(0xA0, *specs)


def mms_write(number: int, *pairs: tuple[str, bytes], side: str = "c") -> tuple[str, bytes]:
    return mms_ask(number, ber(0xA5, mms_names(*(name for name, _value in pairs)), ber(0xA0, *(value for _name, value in pairs))), side)


def mms_written(number: int, *codes: int, side: str = "d") -> tuple[str, bytes]:
    """The answer to a write: -1 for a success, else why not."""
    return mms_say(number, ber(0xA5, *(ber(0x81) if code < 0 else ber(0x80, bytes((code,))) for code in codes)), side)


def mms_read(number: int, *names: str, side: str = "c") -> tuple[str, bytes]:
    return mms_ask(number, ber(0xA4, ber(0xA1, mms_names(*names))), side)


def mms_got(number: int, *values: bytes, side: str = "d") -> tuple[str, bytes]:
    return mms_say(number, ber(0xA4, ber(0xA1, *values)), side)


def mms_report(names: bytes, *values: bytes, side: str = "d") -> tuple[str, bytes]:
    return side, mms(ber(0xA3, ber(0xA0, names, ber(0xA0, *values))))


GOOSE_GROUP = "01:0c:cd:01:00:01"


def goose(state: int, number: int, *values: bytes, block: str = "IED1/LLN0$GO$gcb1", app_id: int = 1, ttl: int = 2_000, simulated: bool = False,
          revision: int = 1, uncommissioned: bool = False) -> bytes:
    """A GOOSE message behind its EtherType; ``values`` as BER elements, by
    default one that is off."""
    data = b"".join(values) or ber(0x83, b"\0")
    pdu = ber(0x61, ber(0x80, block.encode()), ber(0x81, ttl.to_bytes(3, "big")), ber(0x82, b"IED1/LLN0$ds1"), ber(0x83, b"IED1"),
              ber(0x84, bytes(8)),
              ber(0x85, state.to_bytes(4, "big")), ber(0x86, number.to_bytes(4, "big")), ber(0x87, bytes((simulated,))),
              ber(0x88, bytes((revision,))), ber(0x89, bytes((uncommissioned,))), ber(0x8A, bytes((len(values) or 1,))), ber(0xAB, data))
    return app_id.to_bytes(2, "big") + (8 + len(pdu)).to_bytes(2, "big") + bytes(4) + pdu


def rgoose(count: int, *messages: bytes, signed: bool = True, kind: int = 0x81, own_length: bool = True, vector: bytes = b"") -> bytes:
    """A datagram of IEC 61850-90-5 around GOOSE messages (0x81), sampled
    values (0x82) or whole frames (0x83); ``count`` is its number."""
    held = b"".join(bytes((kind, 0, 0, 1)) + (len(message) + 2 * own_length).to_bytes(2, "big") + message for message in messages)
    head = b"\x80\x12" + (128).to_bytes(4, "big") + count.to_bytes(4, "big") + b"\0\2" + bytes(6) + (7).to_bytes(4,
        "big") + bytes((len(vector),)) + vector
    return b"\x01\x40\xa1\x18" + head + len(held).to_bytes(4, "big") + held + (b"\x85\x10" + bytes(range(16)) if signed else b"")


SV_GROUP = "01:0c:cd:04:00:01"


def sv(count: int, *values: int, stream: str = "MU01", app_id: int = 0x4000, sync: int = 2, revision: int = 1, simulated: bool = False) -> bytes:
    """A frame of sampled values behind its EtherType, with one sample."""
    data = b"".join(struct.pack(">iI", value, 0) for value in values or (100, -50))
    unit = ber(0x30, ber(0x80, stream.encode()), ber(0x82, count.to_bytes(2, "big")), ber(0x83, revision.to_bytes(4, "big")),
               ber(0x85, bytes((sync,))),
               ber(0x87, data))
    pdu = ber(0x60, ber(0x80, b"\1"), ber(0xA2, unit))
    return app_id.to_bytes(2, "big") + (8 + len(pdu)).to_bytes(2, "big") + bytes((0x80 * simulated, 0, 0, 0)) + pdu


PTP_GROUP = "224.0.1.129"


def ptp(kind: int, body: bytes = b"", *, clock: str = "0011223344550001", number: int = 1, domain: int = 0, flags: int = 0,
        version: int = 2) -> bytes:
    """A PTP message by its type, from port 1 of a clock."""
    head = bytes((kind, version)) + (34 + len(body)).to_bytes(2, "big") + bytes((domain, 0)) + flags.to_bytes(2, "big") + bytes(12)
    return head + bytes.fromhex(clock) + b"\0\1" + number.to_bytes(2, "big") + bytes(2) + body


def ptp_time(seconds: float) -> bytes:
    return int(seconds).to_bytes(6, "big") + int(seconds % 1 * 1e9).to_bytes(4, "big")


def ptp_announce(clock: str = "0011223344550001", priority: int = 128, grade: int = 6, *, source: int = 0x20, offset: int = 37, **how: Any) -> bytes:
    """An Announce of the grandmaster itself, whose time goes by atomic clocks."""
    body = bytes(10) + offset.to_bytes(2, "big") + bytes((0, priority, grade, 0x21, 0, 1, 128)) + bytes.fromhex(clock) + b"\0\0" + bytes((source,))
    return ptp(0xB, body, clock=clock, flags=0x0008, **how)


def ptp_manage(action: int, setting: int, value: bytes = b"", *, clock: str = "00000000000000aa", to: str = "ff" * 8, error: int = -1,
               **how: Any) -> bytes:
    """A management message: 1 SET, 2 the answer, 3 COMMAND, 4 its
    acknowledgement; with an error the refusal."""
    held = (error.to_bytes(2, "big") + setting.to_bytes(2, "big") if error >= 0 else setting.to_bytes(2, "big")) + value
    body = bytes.fromhex(to) + b"\0\1" + bytes((0, 0, action, 0)) + (2 if error >= 0 else 1).to_bytes(2, "big") + len(held).to_bytes(2, "big") + held
    return ptp(0xD, body, clock=clock, **how)


Net = tuple[int, bytes]  # a network behind a router, and an address there


def bac(data: bytes, *, to: Optional[Net] = None, sender: Optional[Net] = None, link: int = 0x0A, asks: bool = False, origin: bytes = b"",
        length: Optional[int] = None) -> bytes:
    """A BACnet/IP datagram around what the application says; ``origin`` is
    who sent a broadcast that is passed on, ``length`` a wrong length field."""
    ends = b"".join(net.to_bytes(2, "big") + bytes((len(address),)) + address for net, address in (end for end in (to, sender) if end is not None))
    control = 0x20 * (to is not None) | 0x08 * (sender is not None) | 0x04 * asks
    return bac_link(4 if origin else link, origin + bytes((1, control)) + ends + b"\xff" * (to is not None) + data, length)


def bac_link(function: int, body: bytes = b"", length: Optional[int] = None) -> bytes:
    """A message of BACnet/IP's own link layer."""
    return bytes((0x81, function)) + (4 + len(body) if length is None else length).to_bytes(2, "big") + body


def bac_id(kind: int, instance: int, place: Optional[int] = None) -> bytes:
    """An object: a value of its own, or what stands at a ``place`` of a service."""
    return bytes((0xC4 if place is None else place << 4 | 0x0C,)) + (kind << 22 | instance).to_bytes(4, "big")


def bac_ask(service: int, body: bytes = b"", number: int = 1, **around: Any) -> tuple[str, bytes]:
    return "c", bac(bytes((0, 5, number, service)) + body, asks=True, **around)


def bac_say(service: int, body: bytes = b"", number: int = 1, **around: Any) -> tuple[str, bytes]:
    """The device's answer: carried out, or with what was asked for."""
    return "d", bac(bytes((0x30 if body else 0x20, number, service)) + body, **around)


def bac_refuse(service: int, error_class: int, code: int, number: int = 1, **around: Any) -> tuple[str, bytes]:
    return "d", bac(bytes((0x50, number, service, 0x91, error_class, 0x91, code)), **around)


def bac_tell(side: str, service: int, body: bytes = b"", **around: Any) -> tuple[str, bytes]:
    """Something that nobody answers, or a device's news."""
    return side, bac(bytes((0x10, service)) + body, **around)


def bac_item(value: bytes, prop: int = 85, *, index: Optional[int] = None, priority: int = 0) -> bytes:
    """A property with the value that WriteProperty gives it or ReadProperty finds."""
    return bytes((0x19, prop)) + (b"" if index is None else bytes((0x29, index))) + b"\x3e" + value + b"\x3f" + (bytes((0x49, priority)) if priority
        else b"")


def real(value: float) -> bytes:
    return b"\x44" + struct.pack(">f", value)


def ua_text(text: str | bytes) -> bytes:
    data = text.encode() if isinstance(text, str) else text
    return len(data).to_bytes(4, "little") + data if data else b"\xff\xff\xff\xff"


def ua_node(name: str) -> bytes:
    """ "i=2253", "ns=2;i=77", "ns=2;s=Pump.Speed"."""
    space, _semi, rest = name.rpartition(";")
    where, value = int(space[3:] or 0), rest[2:]
    if rest[0] == "s":
        return b"\x03" + where.to_bytes(2, "little") + ua_text(value)
    if not where and int(value) < 256:
        return bytes((0, int(value)))
    return b"\x01" + bytes((where,)) + int(value).to_bytes(2, "little")


def ua_value(value: Any) -> bytes:
    """A number, a text or an array of numbers, as a method is given one."""
    if isinstance(value, bool):
        return bytes((1, value))
    if isinstance(value, int):
        return b"\x06" + struct.pack("<i", value)
    if isinstance(value, float):
        return b"\x0b" + struct.pack("<d", value)
    if isinstance(value, list):
        return b"\x86" + ua_array(struct.pack("<i", one) for one in value)
    return b"\x0c" + ua_text(value)


def ua_array(items: Iterable[bytes]) -> bytes:
    items = list(items)
    return len(items).to_bytes(4, "little") + b"".join(items)


def ua_frame(kind: bytes, body: bytes = b"", chunk: bytes = b"F") -> bytes:
    return kind + chunk + (8 + len(body)).to_bytes(4, "little") + body


def ua_message(number: int, body: bytes, chunk: bytes = b"F") -> bytes:
    """What a channel carries; the sequence number doesn't matter here."""
    return ua_frame(b"MSG", struct.pack("<IIII", 7, 1, number + 50, number) + body, chunk)


def ua_request(service: str, body: bytes = b"") -> bytes:
    kind = next(number for number, name in REQUESTS.items() if name == service)
    return ua_node(f"i={kind}") + b"\x00\x00" + struct.pack("<qII", 0, 1, 0) + ua_text("") + bytes(4) + b"\x00\x00\x00" + body


def ua_answer(service: str, body: bytes = b"", status: int = 0) -> bytes:
    kind = 397 if service == "Fault" else next(number for number, name in ANSWERS.items() if name == service)
    return ua_node(f"i={kind}") + struct.pack("<qII", 0, 1, status) + b"\x00" + bytes(4) + b"\x00\x00\x00" + body


def ua_ask(service: str, body: bytes = b"", number: int = 1) -> tuple[str, bytes]:
    return "c", ua_message(number, ua_request(service, body))


def ua_say(service: str, body: bytes = b"", number: int = 1, status: int = 0) -> tuple[str, bytes]:
    return "d", ua_message(number, ua_answer(service, body, status))


def ua_open(policy: str = "None", mode: int = 1, certificate: bytes = b"") -> list[tuple[str, bytes]]:
    """A connection and its channel. What a channel with a policy says of
    itself is encrypted."""
    def channel(body: bytes) -> bytes:
        head = bytes(4) + ua_text(f"http://opcfoundation.org/UA/SecurityPolicy#{policy}") + ua_text(certificate) + ua_text(certificate and b"x" * 20)
        return ua_frame(b"OPN", head + (struct.pack("<II", 51, 1) + body if policy == "None" else bytes(range(200, 256)) * 4))
    return [
        ("c", ua_frame(b"HEL", struct.pack("<IIIII", 0, 65535, 65535, 0, 0) + ua_text("opc.tcp://10.0.0.9:4840"))),
        ("d", ua_frame(b"ACK", struct.pack("<IIIII", 0, 65535, 65535, 0, 0))),
        ("c", channel(ua_request("OpenSecureChannel", struct.pack("<III", 0, 0, mode) + ua_text("") + struct.pack("<I", 3_600_000)))),
        ("d", channel(ua_answer("OpenSecureChannel", struct.pack("<IIIqI", 0, 7, 1, 0, 3_600_000) + ua_text("")))),
    ]


def ua_application(name: str, kind: int = 0) -> bytes:
    return ua_text(f"urn:{name}") + ua_text("") + b"\x02" + ua_text(name) + struct.pack("<I", kind) + ua_text("") + ua_text("") + ua_array([])


def ua_endpoint(url: str, mode: int = 1, policy: str = "None", logons: Iterable[int] = (0,), name: str = "Line 4") -> bytes:
    tokens = [ua_text(f"way {kind}") + struct.pack("<I", kind) + ua_text("") * 3 for kind in logons]
    return (ua_text(url) + ua_application(name) + ua_text("") + struct.pack("<I", mode)
            + ua_text(f"http://opcfoundation.org/UA/SecurityPolicy#{policy}")
            + ua_array(tokens) + ua_text("") + b"\x00")


def ua_session(name: str) -> bytes:
    """What CreateSession says of the client."""
    return ua_application(name, 1) + ua_text("") + ua_text("opc.tcp://10.0.0.9:4840") + ua_text("a session") + ua_text("") * 2 + struct.pack("<dI",
        6e4, 0)


def ua_logon(user: str = "", password: str | bytes = "", method: str = "") -> bytes:
    """What ActivateSession says of the user; ``method`` is what the password
    is encrypted with."""
    token = ua_text("a way") + (ua_text(user) + ua_text(password) + ua_text(method) if user else b"")
    return (ua_text("") * 2 + ua_array([]) * 2 + ua_node(f"i={324 if user else 321}") + b"\x01" + len(token).to_bytes(4, "little") + token
            + ua_text("") * 2)


def ua_spot(node: str, attribute: int = 13, part: str = "") -> bytes:
    return ua_node(node) + struct.pack("<I", attribute) + ua_text(part)


def ua_write(*items: tuple[str, Any]) -> bytes:
    return ua_array(ua_spot(node) + b"\x01" + ua_value(value) for node, value in items)


def ua_read(*nodes: str) -> bytes:
    return struct.pack("<dI", 0.0, 2) + ua_array(ua_spot(node) + b"\x00\x00" + ua_text("") for node in nodes)


def ua_got(*values: Any) -> bytes:
    """The values of a Read answer; a status instead of one that is refused
    is given as (status,)."""
    return ua_array(b"\x02" + struct.pack("<I", one[0]) if isinstance(one, tuple) else b"\x01" + ua_value(one) for one in values) + ua_array([])


def ua_results(*codes: int) -> bytes:
    return ua_array(struct.pack("<I", code) for code in codes) + ua_array([])


def ua_call(*calls: tuple[Any, ...]) -> bytes:
    """(object, method, what it is given …) each."""
    return ua_array(ua_node(thing) + ua_node(method) + ua_array(ua_value(value) for value in given) for thing, method, *given in calls)


def ua_called(*codes: int) -> bytes:
    return ua_array(struct.pack("<I", code) + ua_array([]) * 3 for code in codes) + ua_array([])


def tri(kind: int, block: bytes = b"") -> bytes:
    """A TriStation message; those about the connection itself have no block."""
    return bytes((kind, 0)) + len(block).to_bytes(2, "little") + block + b"\xbe\xef"


def tri_ask(code: int, number: int = 1, data: bytes = b"") -> tuple[str, bytes]:
    """A command of the engineering station."""
    return "c", tri(5, bytes((0, 0, code, number, 0, 0, 0, 0)) + (10 + len(data)).to_bytes(2, "little") + data)


def tri_say(code: int, number: int = 1, data: bytes = b"") -> tuple[str, bytes]:
    """A controller's answer, which names the connection: a request has 0 there."""
    return "d", tri(5, bytes((1, 3, code, number, 0, 0, 0, 0)) + (10 + len(data)).to_bytes(2, "little") + data)


def tri_status(key: int = 2, state: int = 0, project: str = "PLANT", disabled: int = 0, *, user: str = "engineer", password: str = "",
               size: int = 184) -> bytes:
    """What a controller says about its program; ``size`` other than 184 makes
    it a structure that nobody has described."""
    out = bytearray(size)
    out[5], out[6] = key, state
    out[56:64] = struct.pack("<HHI", 4, 11, 1_600_000_000)
    out[64:74], out[76:78] = project.encode().ljust(10, b"\0"), disabled.to_bytes(2, "little")
    out[152:162], out[162:182] = password.encode().ljust(10, b"\0"), user.encode().ljust(20, b"\0")
    return bytes(out[:size])


def tri_code(ident: int, code: bytes, words: int = 0) -> list[bytes]:
    """A program or function as the pieces of ``words`` words that carry it."""
    total = len(code) // 4
    step = words or total
    return [struct.pack("<5H", ident, 0, total, at, min(step, total - at)) + code[4 * at:4 * (at + step)] for at in range(0, total, step)]


def triton(code: bytes) -> bytes:
    """Code that is signed as the TRITON malware signs its own."""
    return code + (zlib.crc32(code) ^ 0x7B5241D3).to_bytes(4, "little") + bytes(4)


def tsaa(kind: int, data: bytes = b"", number: int = 1) -> bytes:
    """A TSAA message of node 1."""
    return bytes((kind, 1, 0, 0, 3, number)) + (8 + len(data)).to_bytes(2, "big") + data + bytes(4)


def tsaa_write(*blocks: tuple[int, int, str, list]) -> bytes:
    """What a TSAA "Write data" carries: bin, offset, form and values of each block."""
    return len(blocks).to_bytes(2, "big") + bytes(2) + b"".join(
        bytes((number, 0, 0, 0)) + struct.pack(">HH", offset, len(values)) + struct.pack(f"<{len(values)}{form}", *values)
        for number, offset, form, values in blocks)


def fox(command: str, *fields: str | bytes, kind: str = "s", number: int = 1, reply: int = -1) -> bytes:
    """A Niagara Fox message; ``command`` with its channel, a field as "key=s:text"."""
    lines = [field if isinstance(field, bytes) else field.encode() for field in fields]
    return f"fox {kind} {number} {reply} {command}\n{{\n".encode() + b"".join(line + b"\n" for line in lines) + b"};;\n"


def fox_hello(*fields: str, station: bool = False) -> tuple[str, bytes]:
    """What either end opens a session with."""
    return ("d", fox("fox hello", "fox.version=s:1.0.1", "id=i:2", *fields, kind="a", number=0)) if station else (
        "c", fox("fox hello", "fox.version=s:1.0.1", "id=i:1", *fields, kind="a"))


def fins(command: int, data: bytes = b"", *, end: int = -1, number: int = 1, silent: bool = False, node: int = 0, tcp: bool = False) -> tuple[str,
    bytes]:
    """A FINS command, or with an end code the controller's answer to it;
    ``silent`` asks for none."""
    answer = end >= 0
    icf = 0xC0 if answer else 0x81 if silent else 0x80
    ends = bytes((0, 5, 0, 0, node or 9, 0)) if answer else bytes((0, node, 0, 0, 5, 0))
    frame = bytes((icf, 0, 2)) + ends + bytes((number,)) + command.to_bytes(2, "big") + (end.to_bytes(2, "big") if answer else b"") + data
    if tcp:
        frame = b"FINS" + (len(frame) + 8).to_bytes(4, "big") + (2).to_bytes(4, "big") + bytes(4) + frame
    return "d" if answer else "c", frame


def slmp(command: int, data: bytes = b"", *, sub: int = 0, end: int = -1, number: int = -1, ascii_form: bool = False) -> tuple[str, bytes]:
    """An SLMP request to a MELSEC controller, or with an end code the answer;
    in the 3E frame, or with a number in the 4E frame. ``data`` as it stands
    behind the subcommand (or the end code)."""
    answer = end >= 0
    words = (end,) if answer else (16, command, sub)
    if ascii_form:
        body = "".join(f"{word:04X}" for word in words).encode() + data
        head = (b"D" if answer else b"5") + (b"000" if number < 0 else b"400" + f"{number:04X}0000".encode())
        return "d" if answer else "c", head + b"00FF03FF00" + f"{len(body):04X}".encode() + body
    body = b"".join(word.to_bytes(2, "little") for word in words) + data
    head = bytes((0x80 * answer | (0x50 if number < 0 else 0x54), 0)) + (b"" if number < 0 else number.to_bytes(2, "little") + b"\0\0")
    return "d" if answer else "c", head + b"\0\xff\xff\x03\0" + len(body).to_bytes(2, "little") + body


def melsoft(command: int, data: bytes = b"", *, number: int = 1, end: int = -1) -> tuple[str, bytes]:
    """A request of GX Works to an iQ-F controller, or with an end code the
    controller's answer."""
    answer = end >= 0
    head = b"\x9c\x0a\x18\x14" + end.to_bytes(2, "little") + bytes(20) if answer else b"\x1c\x0a\x16\x14" + bytes(20)
    body = head + command.to_bytes(2, "big") + number.to_bytes(2, "little") + data
    route = b"\0\0\x11\x11\x7f\0\0\0\xa8\x03\0\xff\xff\x03\0\0" if answer else b"\0\0\x11\x11\x07\0\0\xff\xff\x03\0\0\xfe\x03\0\0"
    return "d" if answer else "c", (b"\xd7\1\0" if answer else b"\x57\1\0") + route + len(body).to_bytes(2, "little") + body


def cds(service: int, body: bytes, *, framed: bool = True) -> bytes:
    """A datagram of CODESYS version 3, ``framed`` as on TCP."""
    data = bytes((0xC5, 0x73, 0x40, service, 0, 0x11)) + b"\0\1\0\xaf\0\0" + body
    return (b"\x00\x01\x17\xe8" + struct.pack("<I", len(data) + 8) if framed else b"") + data


def cds_name(*texts: str, version: bytes = b"\x14\x0e\x05\x03", serial: str = "", number: int = 0) -> bytes:
    """The answer of the name service: node, product and maker."""
    lengths = struct.pack("<3H", *(len(text) for text in texts))
    head = struct.pack("<HHIHBBH", 0xC280, 0x400, number, 4, 1, 0, 0) + lengths + bytes(8) + version + bytes(4) + bytes((len(serial),)) + bytes(11)
    return head + b"".join(text.encode("utf-16le") + b"\0\0" for text in texts) + serial.encode()


def cds_tag(number: int, *content: bytes) -> bytes:
    """A piece of a request; one from 0x80 on holds others."""
    def varied(value: int) -> bytes:
        return bytes((value,)) if value < 0x80 else bytes((value & 0x7F | 0x80, value >> 7))

    data = b"".join(content)
    return varied(number) + varied(len(data)) + data


def cds_service(group: int, command: int, *tags: bytes, answer: bool = False, sealed: bool = False, session: int = 7) -> bytes:
    content = b"".join(tags)
    return struct.pack("<HHHHII", 0x7557 if sealed else 0xCD55, 12, group | 0x80 * answer, command, session, len(content)) + content


def cds_blocks(said: bytes, *, asks: bool, channel: int = 1, number: int = 1, most: int = 480) -> list[bytes]:
    """The blocks of a channel that a request or an answer takes."""
    parts = [said[at : at + most] for at in range(0, len(said), most)]
    return [cds(0x40, struct.pack("<BBHII", 1, 0x80 * asks | (not n), channel, number + n, 0) + (struct.pack("<II", len(said), 0) if not n else b"")
                + part)
            for n, part in enumerate(parts)]


def cds_ask(group: int, command: int, *tags: bytes, **how: Any) -> tuple[str, bytes]:
    number = how.pop("number", 1)
    return "c", b"".join(cds_blocks(cds_service(group, command, *tags, **how), asks=True, number=number))


def cds_say(group: int, command: int, *tags: bytes, **how: Any) -> tuple[str, bytes]:
    number = how.pop("number", 1)
    return "d", b"".join(cds_blocks(cds_service(group, command, *tags, answer=True, **how), asks=False, number=number))


def cds_logon(user: str, *, refused: bytes = b"") -> list[tuple[str, bytes]]:
    """A logon at the device; its password goes as a hash."""
    said = cds_tag(0x82, cds_tag(0x20, refused)) if refused else cds_tag(0x82, cds_tag(0x20, b"\0\0"), cds_tag(0x21, b"\7\0\0\0"))
    return [cds_ask(1, 2, cds_tag(0x22, b"\1\0\0\0"), cds_tag(0x81, cds_tag(0x10, user.encode() + b"\0"), cds_tag(0x11, bytes(range(32))))),
            cds_say(1, 2, said)]


def mqtt(kind: int, body: bytes = b"", flags: int = 0) -> bytes:
    """An MQTT packet by its type."""
    length, size = b"", len(body)
    while True:
        length += bytes((size & 0x7F | 0x80 * (size > 0x7F),))
        size >>= 7
        if not size:
            return bytes((kind << 4 | flags,)) + length + body


def mqtt_text(text: str | bytes) -> bytes:
    data = text.encode() if isinstance(text, str) else text
    return len(data).to_bytes(2, "big") + data


def mqtt_connect(client_id: str = "pump-7", user: str = "", password: str = "", *, level: int = 4, will: str = "") -> tuple[str, bytes]:
    flags = 0x80 * bool(user) | 0x40 * bool(password) | 0x04 * bool(will)
    none = b"\0" * (level == 5)  # of the properties
    body = mqtt_text("MQTT") + bytes((level, flags, 0, 60)) + none + mqtt_text(client_id)
    body += none + mqtt_text(will) + mqtt_text("gone") if will else b""
    return "c", mqtt(1, body + b"".join(mqtt_text(text) for text in (user, password) if text))


def mqtt_connected(code: int = 0, *, level: int = 4) -> tuple[str, bytes]:
    return "d", mqtt(2, bytes((0, code)) + b"\0" * (level == 5))


def mqtt_publish(topic: str, payload: bytes, *, side: str = "c", quality: int = 0, number: int = 1, retained: bool = False, alias: int = 0,
                 level: int = 4) -> tuple[str, bytes]:
    properties = (b"\3\x23" + alias.to_bytes(2, "big") if alias else b"\0") if level == 5 else b""
    return side, mqtt(3, mqtt_text(topic) + (number.to_bytes(2, "big") if quality else b"") + properties + payload, quality << 1 | retained)


def mqtt_subscribe(*filters: str, number: int = 1) -> tuple[str, bytes]:
    return "c", mqtt(8, number.to_bytes(2, "big") + b"".join(mqtt_text(one) + b"\0" for one in filters), 2)


def mqtt_subscribed(*codes: int, number: int = 1) -> tuple[str, bytes]:
    return "d", mqtt(9, number.to_bytes(2, "big") + bytes(codes))


def iec_unit(kind: int, cause: int, *points: tuple[int, bytes], station: int = 3, count: int = 0) -> bytes:
    """A data unit of IEC 60870-5-104 about points with their elements;
    ``count`` claims another number of them."""
    return bytes((kind, count or len(points), cause, 0)) + station.to_bytes(2, "little") + b"".join(
        address.to_bytes(3, "little") + element for address, element in points)


def iec104(kind: int, cause: int, *points: tuple[int, bytes], station: int = 3, count: int = 0) -> bytes:
    """The same in its frame. Causes: 6 activation, 7 its confirmation (0x47
    a negative one), 8 deactivation, 3 a value that changed."""
    unit = iec_unit(kind, cause, *points, station=station, count=count)
    return bytes((0x68, len(unit) + 4, 0, 0, 0, 0)) + unit


def ft12(control: int, *data: int) -> bytes:
    """A frame of IEC 60870-5-101 or -103: link address, data unit."""
    user = bytes((control, *data))
    return bytes((0x68, len(user), len(user), 0x68)) + user + bytes((sum(user) & 0xFF, 0x16))


def enip(command: int, data: bytes = b"", *, session: int = 1, status: int = 0, number: int = 1) -> bytes:
    """An EtherNet/IP message; ``number`` stands in the sender's context, by
    which an answer finds its request."""
    return struct.pack("<HHII8sI", command, len(data), session, status, number.to_bytes(8, "little"), 0) + data


def enip_items(*items: tuple[int, bytes]) -> bytes:
    return bytes(6) + len(items).to_bytes(2, "little") + b"".join(struct.pack("<HH", kind, len(data)) + data for kind, data in items)


def cip_path(cls: int, instance: int = 1, attribute: int = 0) -> bytes:
    """The object that a request is about."""
    path = bytes((0x20, cls)) if cls < 256 else b"\x21\0" + cls.to_bytes(2, "little")
    path += bytes((0x24, instance)) if instance < 256 else b"\x25\0" + instance.to_bytes(2, "little")
    return path + (bytes((0x30, attribute)) if attribute else b"")


def cip_tag(*names: str) -> bytes:
    """A tag of a controller, with the member of a structure after it."""
    return b"".join(bytes((0x91, len(name))) + name.encode() + b"\0" * (len(name) % 2) for name in names)


def cip_request(service: int, path: bytes, data: bytes = b"") -> bytes:
    return bytes((service, len(path) // 2)) + path + data


def cip_answer(service: int, data: bytes = b"", status: int = 0, extended: int = 0) -> bytes:
    return bytes((service | 0x80, 0, status, 1 if extended else 0)) + (extended.to_bytes(2, "little") if extended else b"") + data


def cip_bundle(*messages: bytes) -> bytes:
    """What a Multiple Service Packet holds."""
    at, offsets = 2 + 2 * len(messages), []
    for message in messages:
        offsets.append(at)
        at += len(message)
    return len(messages).to_bytes(2, "little") + b"".join(offset.to_bytes(2, "little") for offset in offsets) + b"".join(messages)


def cip_ask(service: int, path: bytes, data: bytes = b"", *, number: int = 1, slot: int = -1) -> tuple[str, bytes]:
    """A request without a connection; with ``slot`` it is sent on to the
    module there."""
    message = cip_request(service, path, data)
    if slot >= 0:
        message = cip_request(0x52, cip_path(6), b"\x05\x9d" + len(message).to_bytes(2, "little") + message + b"\0" * (len(message) % 2)
                              + bytes((1, 0, 1, slot)))
    return "c", enip(0x6F, enip_items((0, b""), (0xB2, message)), number=number)


def cip_say(service: int, data: bytes = b"", *, status: int = 0, extended: int = 0, number: int = 1) -> tuple[str, bytes]:
    return "d", enip(0x6F, enip_items((0, b""), (0xB2, cip_answer(service, data, status, extended))), number=number)


_PCCC_FROM = b"\x07" + bytes(6)


def pccc_ask(function: int, data: bytes = b"", *, command: int = 0x0F, number: int = 1) -> tuple[str, bytes]:
    """A command of the older Allen-Bradley controllers, carried by CIP."""
    return cip_ask(0x4B, cip_path(0x67), _PCCC_FROM + bytes((command, 0)) + number.to_bytes(2, "little") + bytes((function,)) + data, number=number)


def pccc_say(data: bytes = b"", *, command: int = 0x0F, status: int = 0, number: int = 1) -> tuple[str, bytes]:
    return cip_say(0x4B, _PCCC_FROM + bytes((command | 0x40, status)) + number.to_bytes(2, "little") + data, number=number)


def df1(function: int, data: bytes = b"", *, command: int = 0x0F, number: int = 1, to: int = 1, by: int = 0, status: int = 0,
        crc: bool = False) -> bytes:
    """A DF1 frame with a command, or with the answer to one (0x40 added to it)."""
    body = bytes((to, by, command, status)) + number.to_bytes(2, "little") + (bytes((function,)) if not command & 0x40 else b"") + data
    check = crc16_modbus(body + b"\x03", 0).to_bytes(2, "little") if crc else bytes((-sum(body) & 0xFF,))
    return b"\x10\x02" + body.replace(b"\x10", b"\x10\x10") + b"\x10\x03" + check


def srtp(service: int, data: bytes = b"", *, number: int = 1, answer: bool = False, refused: bytes = b"", state: int = 0,
         more: bytes = b"") -> tuple[str, bytes]:
    """A GE SRTP request by its service, or its answer; ``more`` stands behind the header."""
    kind = (0xD1 if refused else 0x94 if more else 0xD4) if answer else 0x80 if more else 0xC0
    head = bytes((2 + answer, 0, number, 0)) + len(more).to_bytes(2, "little") + bytes(3) + b"\1" + bytes(7) + b"\1" + bytes(12) + bytes((number,
        kind))
    head += bytes(8) + b"\1\1" + ((refused or b"\0\0") if answer else bytes((service,))) + data
    return "d" if answer else "c", head.ljust(54, b"\0") + (bytes((0, state << 4)) if answer else b"\0\0") + more


def c1222(*services: bytes, number: int = 1, answers: int = 0, control: int = 0x80, to: bytes = b"\x2b\x06\1", by: bytes = b"\x2b\x06\2") -> bytes:
    """A C12.22 message with its services, each a code with what follows it."""
    epsem = bytes((control,)) + b"".join(bytes((len(service),)) + service for service in services)
    to, by = (by, to) if answers else (to, by)
    parts = [ber(0xA2, ber(6, to)), ber(0xA6, ber(6, by))] + ([ber(0xA4, ber(2, bytes((answers,))))] if answers
        else []) + [ber(0xA8, ber(2, bytes((number,))))]
    return ber(0x60, *parts, ber(0xBE, ber(0x28, ber(0x81, epsem))))


def coap(code: float, path: str = "", payload: bytes = b"", *, number: int = 1, token: bytes = b"t", kind: int = 0, observe: int = -1,
         shape: int = -1) -> bytes:
    """A CoAP message by its code (0.03 is PUT, 2.04 an answer)."""
    options = [(6, bytes((observe,)))] if observe >= 0 else []
    options += [(11, part.encode()) for part in path.split("/") if part] + ([(12, bytes((shape,)))] if shape >= 0 else [])
    out, last = b"", 0
    for option, value in options:
        size = bytes((13, len(value) - 13)) if len(value) > 12 else bytes((len(value),))
        out += bytes((option - last << 4 | size[0],)) + size[1:] + value
        last = option
    group, detail = int(code), round(code % 1 * 100)
    return bytes((0x40 | kind << 4 | len(token), group << 5 | detail)) + number.to_bytes(2, "big") + token + out + (b"\xff" + payload if payload
        else b"")


def dlms(apdu: bytes, *, answer: bool = False, client: int = 16) -> bytes:
    """A DLMS/COSEM message behind the wrapper of TCP and UDP."""
    ends = (1, client) if answer else (client, 1)
    return b"\0\1" + b"".join(end.to_bytes(2, "big") for end in ends) + len(apdu).to_bytes(2, "big") + apdu


def dlms_ask(tag: int, kind: int, code: str, index: int, value: bytes = b"\0", *, number: int = 1) -> tuple[str, bytes]:
    """Get (0xC0), Set (0xC1) or Action (0xC3) for one object; ``value``
    begins with the byte that says whether a selection, or data, follow."""
    return "c", dlms(bytes((tag, 1, 0xC0 | number)) + kind.to_bytes(2, "big") + bytes(int(part) for part in code.split(".")) + bytes((index,))
                     + value)


def dlms_say(tag: int, said: bytes = b"\0", *, number: int = 1) -> tuple[str, bytes]:
    return "d", dlms(bytes((tag, 1, 0xC0 | number)) + said, answer=True)


def knx(service: int, body: bytes = b"") -> bytes:
    return b"\6\x10" + service.to_bytes(2, "big") + (6 + len(body)).to_bytes(2, "big") + body


def knx_bus(code: int, purpose: int, to: str, data: bytes = b"", *, small: int = -1, by: str = "1.1.250", failed: bool = False) -> bytes:
    """A telegram for the bus (cEMI): 0x11 asks, 0x2E confirms, 0x29 reports;
    ``to`` a group ("1/2/3") or a device ("1.1.5")."""
    group = "/" in to
    parts, mine = [int(part) for part in to.replace("/", ".").split(".")], [int(part) for part in by.split(".")]
    target = parts[0] << 11 | parts[1] << 8 | parts[2] if group else parts[0] << 12 | parts[1] << 8 | parts[2]
    said = (purpose | max(small, 0)).to_bytes(2, "big") + data
    return bytes((code, 0, 0xBC | failed, 0x60 | 0x80 * group)) + (mine[0] << 12 | mine[1] << 8 | mine[2]).to_bytes(2, "big") + target.to_bytes(2,
        "big") + bytes((len(said) - 1,)) + said


def knx_tunnel(telegram: bytes, number: int = 0, *, service: int = 0x0420) -> bytes:
    return knx(service, bytes((4, 1, number & 255, 0)) + telegram)


def lon(shape: int, kind: int, number: int, data: bytes, *, by: int = 42, to: int = 41) -> bytes:
    """A LonTalk packet over IP between two nodes of subnet 1; ``shape``: 0 a
    message, 1 a request, 3 one that nobody acknowledges; ``kind`` 2 answers."""
    packet = bytes((1, shape << 4 | 9, 1, 0x80 | by, 1, 0x80 | to, 1)) + (bytes((kind << 4 | number,)) if shape < 3 else b"") + data
    return (20 + len(packet)).to_bytes(2, "big") + b"\1\1" + bytes(16) + packet


def roc(opcode: int, data: bytes = b"", *, to: bytes = b"\1\2", by: bytes = b"\1\0") -> bytes:
    """A ROC Plus frame of the host (unit 1 of group 0) for unit 1 of group 2."""
    body = to + by + bytes((opcode, len(data))) + data
    return body + crc16_modbus(body).to_bytes(2, "little")


def xgt(command: int, *pieces: bytes, kind: int = 2, number: int = 1, refused: int = 0, state: int = 1) -> tuple[str, bytes]:
    """An XGT FEnet request, its names and data each behind its length, or (an
    odd command) the answer."""
    answer = command % 2 == 1
    count = max(sum(piece[:1] == b"%" for piece in pieces), 1) if not answer else max(len(pieces), 1)
    said = struct.pack("<HHH", command, kind, 0) + (struct.pack("<HH", 0xFFFF, refused) if refused else bytes(2 * answer)
                                                    + count.to_bytes(2, "little"))
    said += b"".join(len(piece).to_bytes(2, "little") + piece for piece in pieces)
    head = b"LSIS-XGT\0\0" + struct.pack("<HBBHHBB", (state << 8 | 1) * answer, 0xA0, 0x11 if answer else 0x33, number, len(said), 3, 0)
    return "d" if answer else "c", head + said


def bsap(said: bytes, *, number: int = 1, answer: bool = False, task: int = 0xA0) -> tuple[str, bytes]:
    """A BSAP datagram: a request to a task (the database), or its answer."""
    said = struct.pack("<IBI", len(said) + (9 if answer else 11), 12, number) + (b"" if answer else bytes((task, 0))) + said
    return "d" if answer else "c", struct.pack("<HHHII", 14, 1, 5 if answer else 6, number, 0) + said


def bsap_line(said: bytes) -> bytes:
    """A frame of a BSAP serial line."""
    from pcapper.bsap import ccitt_checksum

    return b"\x10\2" + said.replace(b"\x10", b"\x10\x10") + b"\x10\3" + ccitt_checksum(said + b"\3").to_bytes(2, "little")


def epl(kind: int, to: int, by: int, data: bytes = b"") -> bytes:
    """A POWERLINK frame behind its EtherType, or in a datagram."""
    return bytes((kind, to, by)) + data


def epl_object(command: int, data: bytes = b"", *, number: int = 1, to: int = 17, by: int = 240, answer: bool = False,
               refused: bool = False) -> bytes:
    """A request for an object, or its answer."""
    return epl(6, to, by, b"\5" + bytes(5) + bytes((number, 0x80 * answer | 0x40 * refused, command)) + len(data).to_bytes(2, "little") + bytes(2)
               + data)


EC_MASTER = "00:00:00:00:00:05"
EC_MOVING = frozenset({1, 2, 3, 7, 8, 9, 13})  # every slave adds one to the position in these commands


def ec_part(command: int, place: int, offset: int, data: bytes, counter: int = 0) -> bytes:
    """One datagram of an EtherCAT frame."""
    return bytes((command, 0)) + place.to_bytes(2, "little") + offset.to_bytes(2, "little") + len(data).to_bytes(2, "little") + bytes(2) + data + (
        counter.to_bytes(2, "little"))


def ecat(*parts: bytes, kind: int = 1) -> bytes:
    """An EtherCAT frame around its datagrams."""
    body = b"".join(part if index == len(parts) - 1 else part[:7] + bytes((part[7] | 0x80,)) + part[8:] for index, part in enumerate(parts))
    return (len(body) | kind << 12).to_bytes(2, "little") + body


class Ring:
    """An EtherCAT master and its slaves, captured at the master: a frame
    goes out, and 20 microseconds later it is back, with the answers in it
    and the first slave's mark in the source address."""

    def __init__(self, slaves: int = 2, *, at: float = T0, master: str = EC_MASTER, vlan: bool = False) -> None:
        self.slaves, self.at, self.master, self.vlan = slaves, at, master, vlan
        self.packets: list = []

    def frame(self, payload: bytes, back: bool = False, at: float = 0.0) -> None:
        source = f"{int(self.master[:2], 16) | 2:02x}{self.master[2:]}" if back else self.master
        self.packets += ether(0x88A4, [("*", payload)], client=source, group="ff:ff:ff:ff:ff:ff", at=at or self.at, vlan=self.vlan)

    def send(self, *asked: tuple, back: bool = True, wait: float = 0.01) -> "Ring":
        """Each datagram as (command, place, offset, data), if need be with
        the answer that comes back in it and its working counter."""
        self.frame(ecat(*[ec_part(*one[:4]) for one in asked]))
        if back:
            parts = []
            for command, place, offset, data, *rest in asked:
                answer = rest[0] if rest and rest[0] is not None else data
                counter = rest[1] if len(rest) > 1 else self.slaves if command in (7, 8, 9) else 1
                parts.append(ec_part(command, place + (self.slaves if command in EC_MOVING else 0) & 0xFFFF, offset, answer, counter))
            self.frame(ecat(*parts), True, self.at + 0.00002)
        self.at += wait
        return self

    def address(self, *stations: int) -> "Ring":
        """The master gives the slaves their station addresses, by their
        places in the ring."""
        for place, station in enumerate(stations):
            self.send((2, -place & 0xFFFF, 0x0010, station.to_bytes(2, "little")))
        return self

    def order(self, station: int, value: int, counter: int = 1) -> "Ring":
        """A slave, or with 0 all of them, is to go to a state."""
        return self.send((8, 0, 0x0120, value.to_bytes(2, "little")) if not station else (5, station, 0x0120, value.to_bytes(2, "little"), None,
            counter))

    def status(self, station: int, value: int, code: int = 0) -> "Ring":
        """What the slave says of its state; with 0 all of them together."""
        said = value.to_bytes(2, "little") + bytes(2) + code.to_bytes(2, "little")
        return self.send((7, 0, 0x0130, bytes(2), said[:2]) if not station else (4, station, 0x0130, bytes(6), said))

    def boxes(self, station: int, size: int = 128) -> "Ring":
        """The master sets up the two mailboxes of a slave."""
        length = size.to_bytes(2, "little")
        return self.send((5, station, 0x0800, b"\x00\x10" + length + b"\x26\x00\x01\x00" + b"\x00\x12" + length + b"\x22\x00\x01\x00"))

    def post(self, station: int, mail: bytes, counter: int = 1, size: int = 128) -> "Ring":
        """A message into the slave's mailbox."""
        return self.send((5, station, 0x1000, mail.ljust(size, b"\0"), None, counter))

    def fetch(self, station: int, mail: bytes, size: int = 128) -> "Ring":
        """A message out of the slave's mailbox."""
        return self.send((4, station, 0x1200, bytes(size), mail.ljust(size, b"\0")))


def ec_mail(kind: int, data: bytes, number: int = 1) -> bytes:
    """A mailbox message: 0 error, 1 AoE, 2 EoE, 3 CoE, 4 FoE, 5 SoE."""
    return len(data).to_bytes(2, "little") + bytes(3) + bytes((number << 4 | kind,)) + data


def ec_sdo(command: int, index: int, sub: int = 0, value: bytes = b"", *, answer: bool = False, number: int = 1) -> bytes:
    """A CoE message about an object."""
    return ec_mail(3, bytes((0, 0x30 if answer else 0x20, command)) + index.to_bytes(2, "little") + bytes((sub,)) + value, number)


def ec_foe(operation: int, number: int = 0, data: bytes = b"", count: int = 1) -> bytes:
    """A FoE message: 1 read, 2 write, 3 data, 4 acknowledge, 5 error, 6 busy."""
    return ec_mail(4, bytes((operation, 0)) + number.to_bytes(4, "little") + data, count)


def told(analysis: object) -> list[tuple[str, str, str, str]]:
    """The findings as (grade, title, source, destination)."""
    return [(row.severity, row.title, row.src, row.dst) for row in analysis.anomalies]  # type: ignore[attr-defined]


def done(analysis: object) -> list[tuple[str, str, str]]:
    """The changes as (what, detail, outcome)."""
    return [(row.action, row.detail, row.outcome) for row in analysis.actions]  # type: ignore[attr-defined]


def asked(analysis: object) -> dict[str, tuple[str, int, int, int]]:
    """The requests as {name: (kind, asked, refused, unanswered)}."""
    return {row.name: (row.kind, row.request_count, row.refused_count, row.unanswered_count)
            for row in analysis.operations}  # type: ignore[attr-defined]
