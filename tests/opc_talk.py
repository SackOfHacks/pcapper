"""OPC Classic conversations for the tests: DCOM calls with their answers, and
the parameters as NDR writes them. The layouts of AddItems, Write, Read and
OnDataChange are those of a real capture (ICSC 2021)."""

from __future__ import annotations

import struct
from uuid import UUID

import rpc_talk
from ot_talk import CLIENT, DEVICE, T0, tcp

from pcapper.opc_classic_wire import INTERFACES, NAMES

IDS = {known.name: number for number, known in INTERFACES.items()} | {"IEnumString": NAMES, "IRemUnknown": "00000131-0000-0000-c000-000000000046"}
OK = bytes(4)
UNKNOWN_ITEM, NO_RIGHTS = 0xC0040007, 0xC0040006


def u32(*numbers: int) -> bytes:
    return struct.pack(f"<{len(numbers)}I", *numbers)


def part(number: int) -> str:
    """The address of one of an object's interfaces (IPID)."""
    return f"{number:08x}-0000-0000-0000-000000000000"


class Dcom:
    """What a client and a server say over one connection: the interfaces are
    bound first, each call names one of them, and the object it belongs to."""

    def __init__(self, *interfaces: str, account: str = "") -> None:
        self.interfaces = interfaces
        whole = rpc_talk.Rpc(IDS[interfaces[0]], account=account)
        self.logon, self.number = whole.logon, 1
        self.said: list[tuple[str, bytes]] = [
            ("c", rpc_talk.bind(*(IDS[name] for name in interfaces), auth=self.logon)), ("d", rpc_talk.bind_ack(*[0] * len(interfaces)))]

    def call(self, name: str, given: bytes = b"", answer: bytes | None = OK, *, to: str = "", sealed: bool = False, fault: int = 0,
             extension: bytes = b"") -> "Dcom":
        """``name``: "IOPCSyncIO::Write"; ``to``: the interface of the object;
        without an ``answer`` the capture has none."""
        interface, _colon, method = name.partition("::")
        context = self.interfaces.index(interface)
        number = 3 + (("Next", "Skip", "Reset", "Clone") if interface == "IEnumString" else ("RemQueryInterface",) if interface == "IRemUnknown" else
                      INTERFACES[IDS[interface]].methods).index(method)
        self.number += 1
        auth = b"\x0a\x06" + bytes(16) if sealed else b"\x0a\x02" + bytes(16) if self.logon else b""
        stub = struct.pack("<HHII", 5, 7, 0, 0) + b"\x11" * 16 + (extension or bytes(4)) + given
        self._say("c", 0, struct.pack("<HH", context, number) + (UUID(to).bytes_le if to else b""), stub, 0x80 * bool(to), auth)
        if fault:
            self.said.append(("d", rpc_talk.pdu(3, struct.pack("<IHHII", 0, context, 0, fault, 0), self.number)))
        elif answer is not None:
            self._say("d", 2, struct.pack("<HH", context, 0), bytes(8) + answer, 0, auth)
        return self

    def _say(self, side: str, kind: int, head: bytes, stub: bytes, flags: int, auth: bytes) -> None:
        """A long one in several fragments."""
        for at in range(0, len(stub), 4_000):
            which = (at == 0) | (at + 4_000 >= len(stub)) << 1
            self.said.append((side, rpc_talk.pdu(kind, u32(len(stub) - at) + head + stub[at : at + 4_000], self.number, flags | which, auth)))

    def tcp(self, port: int = 1249, **how: object) -> list:
        return tcp(port, self.said, **how)  # type: ignore[arg-type]


def callback(*interfaces: str) -> Dcom:
    return Dcom(*(interfaces or ("IOPCDataCallback",)))


def back(talk: Dcom, *, client: str = CLIENT, server: str = DEVICE, at: float = T0 + 0.5, sport: int = 1252) -> list:
    """The connection that a server opens to its client."""
    return tcp(1043, talk.said, client=server, device=client, sport=sport, at=at)


# ---- parameters ----


def text(value: str) -> bytes:
    return rpc_talk.text(value)


def optional(value: str) -> bytes:
    return rpc_talk.optional(value)


def texts(*values: str) -> bytes:
    return u32(len(values)) + b"".join(u32(0x20000 + 4 * n) for n in range(len(values))) + b"".join(map(text, values))


def handles(*numbers: int) -> bytes:
    return u32(len(numbers), *numbers)


def results(*codes: int) -> bytes:
    """What a server says to each item, and to the whole."""
    return u32(0x20000, len(codes), *codes) + u32(1 if any(codes) else 0)


def value(what: object) -> bytes:
    """A VARIANT: a number, a truth, a text, or (type, content, length in units of 8 bytes)."""
    if isinstance(what, tuple):
        kind, data, size = what
    elif isinstance(what, bool):
        kind, data, size = 11, struct.pack("<h", -what), 3
    elif isinstance(what, int):
        kind, data, size = 3, struct.pack("<i", what), 3
    elif isinstance(what, float):
        kind, data, size = 5, bytes(4) + struct.pack("<d", what), 4
    else:
        raw = str(what).encode("utf-16le")
        data = u32(0x200008, len(raw) // 2, len(raw), len(raw) // 2) + raw
        kind, size = 8, (20 + len(data) + 7) // 8
    return struct.pack("<IIHHHHI", size, 0, kind, 0, 0x5C, 0x50, kind & 0x6000 or kind) + data  # what stands in the reserved words is garbage


def deferred(start: int, *values: object) -> bytes:
    """The values themselves, each on a multiple of 8 bytes; ``start``: where
    the first may begin, from the beginning of the parameters."""
    out = b""
    for one in values:
        out += bytes(-(start + len(out)) % 8) + value(one)
    return out + bytes(-len(out) % 4)


def values(before: int, *many: object) -> bytes:
    """An array of VARIANTs behind ``before`` bytes of parameters."""
    head = u32(len(many)) + b"User" * len(many)
    return head + deferred(before + len(head), *many)


def write(*items: tuple[int, object], transaction: int = 0) -> bytes:
    """IOPCSyncIO::Write, and with a transaction that of IOPCAsyncIO2."""
    head = u32(len(items)) + handles(*(handle for handle, _value in items))
    return head + values(32 + len(head), *(one for _handle, one in items)) + (u32(transaction) if transaction else b"")


def add_items(*items: tuple[str, int]) -> bytes:
    heads = b"".join(struct.pack("<IIIIIIHH", 0x20000 + 8 * n, 0x20004 + 8 * n, 1, handle, 0, 0, 0, 0) for n, (_name, handle) in enumerate(items))
    return u32(len(items), len(items)) + heads + b"".join(text("") + text(name) for name, _handle in items)


def items_added(*rows: tuple[int, int, int]) -> bytes:
    """The answer, by handle, type and refusal."""
    return u32(0x20000, len(rows)) + b"".join(struct.pack("<IHHIII", handle, kind, 0, 3, 0, 0) for handle, kind,
                                              _no in rows) + results(*(no for *_row, no in rows))


def items_read(*many: object) -> bytes:
    """The answer to IOPCSyncIO::Read."""
    head = u32(0x20000, len(many)) + b"".join(struct.pack("<IIIHH", 0xA3, 0, 0, 0xC0, 0) + b"User" for _one in many)
    return head + deferred(8 + len(head), *many) + results(*[0] * len(many))


def changed(group: int, *items: tuple[int, object], transaction: int = 0) -> bytes:
    """IOPCDataCallback::OnDataChange."""
    head = u32(transaction, group, 0, 0, len(items)) + handles(*(handle for handle, _value in items))
    body = head + values(32 + len(head), *(one for _handle, one in items))
    count = len(items)
    return body + u32(count) + struct.pack("<H", 0xC0) * count + bytes(2 * count % 4) + u32(count) + bytes(8 * count) + u32(count, *[0] * count)


def completed(group: int, transaction: int, *items: tuple[int, int]) -> bytes:
    """IOPCDataCallback::OnWriteComplete, by the client's handle and refusal."""
    return u32(transaction, group, 1 if any(no for _handle, no in items) else 0, len(items)) + handles(*(handle for handle, _no in items)) + handles(
        *(no for _handle, no in items))


def group(name: str, number: int) -> bytes:
    return text(name) + u32(1, 1000, number, 0, 0, 1033) + UUID(IDS["IOPCItemMgt"]).bytes_le


def reference(address: str, number: int) -> bytes:
    """A pointer to an interface of object ``number`` (OBJREF)."""
    raw = b"MEOW" + u32(1) + UUID(IDS["IOPCItemMgt"]).bytes_le + u32(0, 5) + struct.pack("<QQ", 99, number) + UUID(address).bytes_le + bytes(8)
    return u32(0x20000, len(raw), len(raw)) + raw


def grouped(address: str, number: int) -> bytes:
    """The answer to AddGroup."""
    return u32(7, 1000) + reference(address, number) + OK


def further(*parts: tuple[str, int]) -> bytes:
    """The answer to RemQueryInterface."""
    return u32(0x20000, len(parts)) + b"".join(u32(0, 0, 0, 5) + struct.pack("<QQ", 99, number) + UUID(address).bytes_le for address,
                                               number in parts) + OK


def status(vendor: str, *version: int, state: int = 1) -> bytes:
    """The answer to IOPCServer::GetStatus."""
    return u32(0x20000) + bytes(24) + struct.pack("<HHII4H", state, 0, 2, 0, *version, 0) + optional(vendor) + OK


def one_client(name: str = "Line HMI") -> list[list]:
    """A client that adds three items, writes two, reads one and is told of
    changes, over the two connections that this takes."""
    talk = Dcom("IOPCServer", "IOPCItemMgt", "IOPCSyncIO", "IOPCCommon", "IRemUnknown")
    talk.call("IOPCCommon::SetClientName", text(name)).call("IOPCServer::GetStatus", b"", status("ACME OPC Server", 5, 21, 112))
    talk.call("IOPCServer::AddGroup", group("Fast", 7), grouped(part(1), 500))
    talk.call("IRemUnknown::RemQueryInterface", UUID(part(1)).bytes_le + u32(5) + struct.pack("<HH", 1, 0) + u32(1)
              + UUID(IDS["IOPCSyncIO"]).bytes_le,
              further((part(2), 500)))
    talk.call("IOPCItemMgt::AddItems", add_items(("Plant.Valve1.Cmd", 0xA1), ("Plant.Label", 0xA2), ("Plant.Tank1.Level", 0xA3)),
              items_added((10, 3, 0), (11, 8, 0), (12, 5, 0)), to=part(1))
    talk.call("IOPCSyncIO::Write", write((10, 1111), (11, "hello")), results(0, 0), to=part(2))
    talk.call("IOPCSyncIO::Read", struct.pack("<HHI", 1, 0, 1) + handles(12), items_read(42.5), to=part(2))
    news = callback().call("IOPCDataCallback::OnDataChange", changed(7, (0xA3, 43.25), (0xA1, 0)))
    return [talk.tcp(), back(news, at=T0 + 30)]
