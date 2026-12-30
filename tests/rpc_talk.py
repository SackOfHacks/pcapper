"""DCE/RPC conversations for the tests: the parameters of a call as NDR writes
them, and a client that binds an interface and calls it, over a TCP port of its
own or through a named pipe of SMB2."""

from __future__ import annotations

import struct
from uuid import UUID

import ot_talk
import smb_talk

NDR, NDR64, NEGOTIATION = ("8a885d04-1ceb-11c9-9fe8-08002b104860", "71710533-beba-4937-8319-b5dbef9ccc36", "6cb71c2c-9812-4540-0300-000000000000")
SVCCTL = "367abb81-9844-35f1-ad32-98f038001003"
TASKS = "86d35949-83c9-4044-b424-db363231fd0c"
WINREG = "338cd001-2244-31f1-aaaa-900038001003"
SAMR = "12345778-1234-abcd-ef00-0123456789ac"
LSARPC = "12345778-1234-abcd-ef00-0123456789ab"
NETLOGON = "12345678-1234-abcd-ef00-01234567cffb"
DRSUAPI = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"
SPOOLSS = "12345678-1234-abcd-ef00-0123456789ab"
EFSRPC = "c681d488-d850-11d0-8c52-00c04fd90f7e"
EVENTLOG = "82273fdc-e32a-18c3-3f78-827929dc23ea"
SRVSVC = "4b324fc8-1670-01d3-1278-5a47bf6ee188"
EPM = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
ACTIVATOR = "000001a0-0000-0000-c000-000000000046"
IWBEM = "9556dc99-828c-11cf-a37e-00aa003240c7"
OK, DENIED = bytes(4), struct.pack("<I", 5)
NT_DENIED = struct.pack("<I", 0xC0000022)
FILE_ID = b"P" * 16


def handle(number: int = 1) -> bytes:
    return bytes(4) + bytes([number]) * 16


def _padded(data: bytes, to: int = 4) -> bytes:
    return data + bytes(-len(data) % to)


def text(value: str, *, wide: bool = False, narrow: bool = False) -> bytes:
    """A string parameter with its end mark; ``wide``: in 64-bit NDR."""
    raw = (value + "\0").encode("latin-1" if narrow else "utf-16le")
    count = len(value) + 1
    return struct.pack("<QQQ" if wide else "<III", count, 0, count) + _padded(raw, 8 if wide else 4)


def optional(value: str, **form: bool) -> bytes:
    """A pointer and the string it points to."""
    return struct.pack("<Q" if form.get("wide") else "<I", 0x20000) + text(value, **form)


def unicode(value: str) -> bytes:
    """An RPC_UNICODE_STRING that is a parameter of its own."""
    raw = value.encode("utf-16le")
    return struct.pack("<HHI", len(raw), len(raw), 0x20000) + struct.pack("<III", len(value), 0, len(value)) + _padded(raw)


def names(*values: str) -> bytes:
    """The array of names of a lookup: their number, headers, then the texts."""
    raws = [value.encode("utf-16le") for value in values]
    head = b"".join(struct.pack("<HHI", len(raw), len(raw), 0x20000 + 4 * n) for n, raw in enumerate(raws))
    texts = b"".join(struct.pack("<III", len(raw) // 2, 0, len(raw) // 2) + _padded(raw) for raw in raws)
    return struct.pack("<IIII", len(values), 1000, 0, len(values)) + head + texts


def numbers(*values: int) -> bytes:
    """A counted array of numbers behind a pointer."""
    return struct.pack("<III", len(values), 0x20000, len(values)) + struct.pack(f"<{len(values)}I", *values)


def sid(number: int, domain: tuple[int, int, int] = (1111, 2222, 3333)) -> bytes:
    return struct.pack("<I", 5) + b"\x01\x05\0\0\0\0\0\x05" + struct.pack("<5I", 21, *domain, number)


def tower(uuid: str, port: int = 0) -> bytes:
    """An endpoint as the mapper writes it."""
    floors = [b"\x13\0\x0d" + UUID(uuid).bytes_le + b"\x01\0\x02\0\0\0", b"\x13\0\x0d" + UUID(NDR).bytes_le + b"\x02\0\x02\0\0\0",
              b"\x01\0\x0b\x02\0\0\0",
              b"\x01\0\x07\x02\0" + port.to_bytes(2, "big"), b"\x01\0\x09\x04\0" + bytes(4)]
    return struct.pack("<H", len(floors)) + b"".join(floors)


def pdu(kind: int, body: bytes, call: int = 1, flags: int = 3, auth: bytes = b"") -> bytes:
    """``auth``: type, level and value of the security trailer."""
    trailer = b""
    if auth:
        body = _padded(body)
        trailer = auth[:2] + b"\0\0" + struct.pack("<I", 7) + auth[2:]
    return struct.pack("<BBBBIHHI", 5, 0, kind, flags, 0x10, 16 + len(body) + len(trailer), len(auth[2:]), call) + body + trailer


def bind(*uuids: str, call: int = 1, wide: bool = False, auth: bytes = b"", kind: int = 11) -> bytes:
    """A Windows client's offers: NDR, with ``wide`` its 64-bit form too, and the negotiation of features."""
    offers = [(uuid, syntax) for uuid in uuids for syntax in ((NDR, NDR64, NEGOTIATION) if wide else (NDR,))]
    contexts = b"".join(struct.pack("<HBB", n, 1, 0) + UUID(uuid).bytes_le + struct.pack("<I", 1) + UUID(syntax).bytes_le + struct.pack("<I", 1)
                        for n, (uuid, syntax) in enumerate(offers))
    return pdu(kind, struct.pack("<HHIBxxx", 5840, 5840, 0, len(offers)) + contexts, call, auth=auth)


def bind_ack(*results: int, call: int = 1) -> bytes:
    port = b"135\0"
    body = struct.pack("<HHIH", 5840, 5840, 1, len(port)) + port
    body += bytes(-(16 + len(body)) % 4) + struct.pack("<Bxxx", len(results))
    return pdu(12, body + b"".join(struct.pack("<HH", result, 1 if result else 0) + bytes(20) for result in results), call)


class Rpc:
    """What a client and a server say, from the bind on."""

    def __init__(self, uuid: str, *, wide: bool = False, account: str = "") -> None:
        self.context, self.number = 1 if wide else 0, 1
        logon = b"\x0a\x06" + smb_talk.ntlm3(account, "LAB") if account else b""
        self.said: list[tuple[str, bytes]] = [("c", bind(uuid, wide=wide, auth=logon)), ("d", bind_ack(*((2, 0, 3) if wide else (0,))))]
        self.logon = logon

    def call(self, opnum: int, stub: bytes = b"", answer: bytes | None = OK, *, sealed: bool = False, fault: int = 0) -> "Rpc":
        """``answer`` None: the capture has none."""
        self.number += 1
        auth = b"\x0a\x06" + bytes(16) if sealed else b"\x0a\x02" + bytes(16) if self.logon else b""
        self.said.append(("c", pdu(0, struct.pack("<IHH", len(stub), self.context, opnum) + stub, self.number, auth=auth)))
        if fault:
            self.said.append(("d", pdu(3, struct.pack("<IHHII", 0, self.context, 0, fault, 0), self.number)))
        elif answer is not None:
            self.said.append(("d", pdu(2, struct.pack("<IHH", len(answer), self.context, 0) + answer, self.number, auth=auth)))
        return self

    def tcp(self, port: int = 49668, **ends: object) -> list:
        return ot_talk.tcp(port, self.said, **ends)  # type: ignore[arg-type]

    def pipe(self, name: str, account: str = "alice", *, breaks: bool = False, at: float = ot_talk.T0, **ends: object) -> list:
        """The same through a named pipe; ``breaks``: the last call gets none
        but the news that the pipe is gone."""
        talk = smb_talk.Talk(**ends)  # type: ignore[arg-type]
        server = talk.ends[1][0]
        talk.answer(smb_talk.negotiated()).ask(smb_talk.logon(account)).answer(smb_talk.logon_reply())
        talk.ask(smb_talk.mount(f"\\\\{server}\\IPC$")).answer(
            smb_talk.smb2(3, struct.pack("<HBBIII", 16, 2, 0, 0, 0, 0x1F01FF), reply=True, mid=3, tree=5))
        talk.ask(smb_talk.create(name)).answer(smb_talk.created(FILE_ID))
        for number, (side, data) in enumerate(self.said, 10):
            if side == "c":
                talk.ask(smb_talk.write(FILE_ID, data, mid=2 * number)).answer(smb_talk.written(len(data), mid=2 * number))
            else:
                talk.ask(smb_talk.read(FILE_ID, 4280, mid=2 * number)).answer(smb_talk.returned(data, mid=2 * number))
        if breaks:
            talk.ask(smb_talk.read(FILE_ID, 4280, mid=99)).answer(smb_talk.smb2(8, bytes(9), reply=True, status=0xC000014B, mid=99, tree=5))
        for number, packet in enumerate(talk.packets):
            packet.time = at + number / 100
        return talk.packets
