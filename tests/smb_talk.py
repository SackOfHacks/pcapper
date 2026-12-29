"""SMB conversations for the tests: messages by command, framed and cut into
TCP segments between a client and a server."""

from __future__ import annotations

import struct

from scapy.all import IP, TCP, Ether, Raw, wrpcap

T0 = 1_600_000_000.0


def smb2(command: int, body: bytes = b"", *, reply: bool = False, status: int = 0, mid: int = 1, tree: int = 0,
         session: int = 0x11, signed: bool = False, following: int = 0) -> bytes:
    flags = (1 if reply else 0) | (8 if signed else 0)
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, status, command, 1, flags, following, mid, 0, tree, session)
            + bytes(16) + body)


def smb1(command: int, words: bytes = b"", data: bytes = b"", *, reply: bool = False, status: int = 0, tid: int = 0,
         uid: int = 0, mid: int = 1, flags2: int = 0xC001) -> bytes:
    return (b"\xffSMB" + struct.pack("<BIBHH8sHHHHH", command, status, 0x98 if reply else 0x18, flags2, 0, bytes(8), 0,
                                     tid, 0xFEFF, uid, mid)
            + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data)


def ntlm3(user: str, domain: str = "LAB", workstation: str = "WS01", *, unicode: bool = True) -> bytes:
    """An NTLM AUTHENTICATE message; no user is an anonymous logon."""
    parts = [bytes(24), bytes(24)] + [
        text.encode("utf-16le" if unicode else "cp1252") for text in (domain, user, workstation)] + [b""]
    head, at = b"NTLMSSP\0" + struct.pack("<I", 3), 64
    for part in parts:
        head += struct.pack("<HHI", len(part), len(part), at)
        at += len(part)
    return head + struct.pack("<I", 0x201 if unicode else 0x202) + b"".join(parts)


def negotiated(dialect: int = 0x0311, *, signing_required: bool = True, mid: int = 0) -> bytes:
    body = struct.pack("<HHHH", 65, 3 if signing_required else 1, dialect, 0) + b"G" * 16 + bytes(40)
    return smb2(0, body, reply=True, mid=mid, session=0)


def logon(user: str, *, mid: int = 2, session: int = 0x11, **names: object) -> bytes:
    token = ntlm3(user, **names)  # type: ignore[arg-type]
    return smb2(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(token), 0) + token, mid=mid, session=session)


def logon_reply(status: int = 0, *, mid: int = 2, session: int = 0x11, flags: int = 0) -> bytes:
    return smb2(1, struct.pack("<HHHH", 9, flags, 72, 0), reply=True, status=status, mid=mid, session=session)


def mount(path: str, *, mid: int = 3, session: int = 0x11) -> bytes:
    raw = path.encode("utf-16le")
    return smb2(3, struct.pack("<HHHH", 9, 0, 72, len(raw)) + raw, mid=mid, session=session)


def mount_reply(status: int = 0, *, tree: int = 5, mid: int = 3, session: int = 0x11) -> bytes:
    return smb2(3, struct.pack("<HBBIII", 16, 1, 0, 0, 0, 0x1F01FF), reply=True, status=status, mid=mid, tree=tree, session=session)


def create(name: str, *, mid: int = 4, tree: int = 5, disposition: int = 1, options: int = 0) -> bytes:
    raw = name.encode("utf-16le")
    body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x12019F, 0, 7, disposition, options, 120, len(raw), 0, 0)
    return smb2(5, body + raw, mid=mid, tree=tree)


def created(file_id: bytes, *, size: int = 0, action: int = 1, status: int = 0, mid: int = 4, tree: int = 5) -> bytes:
    body = struct.pack("<HBBI", 89, 0, 0, action) + bytes(40) + struct.pack("<QII", size, 0x20, 0) + file_id + bytes(8)
    return smb2(5, body if not status else bytes(9), reply=True, status=status, mid=mid, tree=tree)


def write(file_id: bytes, data: bytes, offset: int = 0, *, mid: int = 5, tree: int = 5) -> bytes:
    return smb2(9, struct.pack("<HHIQ", 49, 112, len(data), offset) + file_id + bytes(16) + data, mid=mid, tree=tree)


def written(count: int, *, mid: int = 5, tree: int = 5) -> bytes:
    return smb2(9, struct.pack("<HHIIHH", 17, 0, count, 0, 0, 0), reply=True, mid=mid, tree=tree)


def read(file_id: bytes, size: int, offset: int = 0, *, mid: int = 6, tree: int = 5) -> bytes:
    return smb2(8, struct.pack("<HBBIQ", 49, 80, 0, size, offset) + file_id + bytes(17), mid=mid, tree=tree)


def returned(data: bytes, *, mid: int = 6, tree: int = 5) -> bytes:
    return smb2(8, struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data, reply=True, mid=mid, tree=tree)


class Talk:
    """A TCP connection between two hosts, each send() one or more framed messages."""

    def __init__(self, client: str = "10.0.0.5", server: str = "10.0.0.9", sport: int = 50000, dport: int = 445) -> None:
        self.ends = ((client, sport), (server, dport))
        self.seq = [1000, 5000]
        self.packets: list = []
        self._tcp(0, b"", "S")
        self._tcp(1, b"", "SA")

    def _tcp(self, side: int, data: bytes, flags: str = "PA") -> None:
        (src, sport), (dst, dport) = self.ends[side], self.ends[1 - side]
        packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=self.seq[side],
                                                      ack=self.seq[1 - side])
        self.packets.append(packet / Raw(data) if data else packet)
        self.seq[side] += len(data) + (1 if "S" in flags else 0)

    def _send(self, side: int, messages: tuple, mss: int) -> "Talk":
        stream = b"".join(b"\0" + len(m).to_bytes(3, "big") + m for m in messages)
        for at in range(0, len(stream), mss):
            self._tcp(side, stream[at : at + mss])
        return self

    def ask(self, *messages: bytes, mss: int = 1400) -> "Talk":
        return self._send(0, messages, mss)

    def answer(self, *messages: bytes, mss: int = 1400) -> "Talk":
        return self._send(1, messages, mss)

    def logged_on(self, user: str = "alice", share: str = "ADMIN$") -> "Talk":
        """Negotiated, logged on and with ``share`` mounted as tree 5."""
        self.answer(negotiated()).ask(logon(user)).answer(logon_reply())
        return self.ask(mount(f"\\\\{self.ends[1][0]}\\{share}")).answer(mount_reply())


def save(path, *talks: Talk):
    packets = [packet for talk in talks for packet in talk.packets]
    for number, packet in enumerate(packets):
        packet.time = T0 + number / 100
    wrpcap(str(path), packets)
    return path
