"""DNS messages for tests, made byte by byte, and the packets that carry them."""

from __future__ import annotations

from ipaddress import ip_address

from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

T0 = 1_700_000_000.0
CLIENT, OTHER, RESOLVER, PUBLIC = "10.0.0.5", "10.0.0.6", "10.0.0.53", "93.184.216.34"
A, CNAME, SOA, NULL, PTR, MX, TXT, SIG, AAAA, SRV, HTTPS, AXFR, ANY = 1, 5, 6, 10, 12, 15, 16, 24, 28, 33, 65, 252, 255


def name_bytes(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode("latin-1") for label in name.split(".") if label) + b"\0"


def data_of(kind: int, value: object) -> bytes:
    if isinstance(value, bytes):
        return value if kind != TXT else b"".join(bytes([len(value[at : at + 255])]) + value[at : at + 255] for at in range(0, len(value), 255)) or b"\0"
    if kind in (A, AAAA):
        return ip_address(str(value)).packed
    return name_bytes(str(value))


def message(number: int, questions: list, answers: list = (), *, reply: bool = False, result: int = 0, operation: int = 0, authority: list = (),
            more: list = (), flags: int = 0) -> bytes:
    """``questions``: (name, type); records: (name, type, value[, ttl])."""
    head = (0x8000 if reply else 0) | operation << 11 | result | flags | 0x0100
    out = b"".join(value.to_bytes(2, "big") for value in (number, head, len(questions), len(answers), len(authority), len(more)))
    out += b"".join(name_bytes(name) + kind.to_bytes(2, "big") + b"\0\1" for name, kind in questions)
    for name, kind, value, *ttl in (*answers, *authority, *more):
        data = data_of(kind, value)
        out += name_bytes(name) + kind.to_bytes(2, "big") + b"\0\1" + (ttl[0] if ttl else 300).to_bytes(4, "big") + len(data).to_bytes(2, "big") + data
    return out


class Talk:
    """Packets of a capture in the order they are said, 0.1 s apart."""

    def __init__(self) -> None:
        self.packets: list = []
        self.number = 0

    def udp(self, src: str, dst: str, sport: int, dport: int, data: bytes) -> "Talk":
        pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(data)
        pkt.time = T0 + len(self.packets) / 10
        self.packets.append(pkt)
        return self

    def tcp(self, src: str, dst: str, sport: int, dport: int, data: bytes, seq: int, cut: int = 1400) -> "Talk":
        for at in range(0, len(data), cut):
            pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq + at, ack=1) / Raw(data[at : at + cut])
            pkt.time = T0 + len(self.packets) / 10
            self.packets.append(pkt)
        return self

    def lookup(self, name: str, answers: list = (), *, kind: int = A, result: int = 0, client: str = CLIENT, server: str = RESOLVER, lost: bool = False,
               asked: bool = True) -> "Talk":
        """A question and its answer; ``answers`` as values of the type asked for."""
        self.number += 1
        port, question = 40000 + self.number, [(name, kind)]
        if asked:
            self.udp(client, server, port, 53, message(self.number, question))
        if not lost:
            records = [answer if isinstance(answer, tuple) else (name, kind, answer) for answer in answers]
            self.udp(server, client, 53, port, message(self.number, question, records, reply=True, result=result))
        return self

    def save(self, folder, name: str = "dns.pcap"):
        path = folder / name
        wrpcap(str(path), self.packets)
        return path
