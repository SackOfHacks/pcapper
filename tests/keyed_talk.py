"""TLS and SSH conversations made in memory, with the keys to open them."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import ssl
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

T0 = 1_767_225_600.0
CLIENT, WEB, SHELL = "10.0.0.5", "192.0.2.7", "192.0.2.9"


class Wire:
    """One TCP connection as captured, a packet every 10 ms."""

    def __init__(self, server: str, port: int, sport: int, at: float) -> None:
        self.ends, self.clock = {True: (CLIENT, sport), False: (server, port)}, at
        self.seq = {True: 1000, False: 9000}
        self.packets: list = []
        self.send(True, flags="S")
        self.send(False, flags="SA")
        self.send(True, flags="A")

    def send(self, up: bool, data: bytes = b"", flags: str = "PA") -> None:
        for start in range(0, max(1, len(data)), 1400):
            part = data[start : start + 1400]
            (src, sport), (dst, dport) = self.ends[up], self.ends[not up]
            packet = (Ether(src=f"02:00:00:00:00:0{1 if up else 2}", dst=f"02:00:00:00:00:0{2 if up else 1}") / IP(src=src, dst=dst)
                      / TCP(sport=sport, dport=dport, flags=flags, seq=self.seq[up], ack=0 if flags == "S" else self.seq[not up]))
            if part:
                packet = packet / Raw(part)
            packet.time = self.clock
            self.clock += 0.01
            self.packets.append(packet)
            self.seq[up] += len(part) + ("S" in flags or "F" in flags)


def plain(sport: int, at: float) -> list:
    wire = Wire(WEB, 80, sport, at)
    wire.send(True, b"GET /plain HTTP/1.0\r\n\r\n")
    wire.send(False, b"HTTP/1.0 200 OK\r\n\r\n")
    return wire.packets


def _server(folder: Path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example")])
    start = datetime.datetime(2026, 1, 1)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
                   .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650)).sign(key, hashes.SHA256()))
    chain = folder / "server.pem"
    chain.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                      + certificate.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain)
    chain.unlink()
    return context


def tls(folder: Path, sport: int, at: float, asked: bytes, answer: bytes, keylog: Path | None, version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3) -> list:
    """The packets of a TLS connection that carries one request and one answer;
    its keys go to ``keylog``, if there is one."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    if keylog:
        context.keylog_filename = str(keylog)
    wire = Wire(WEB, 443, sport, at)
    to_client, from_client, to_server, from_server = (ssl.MemoryBIO() for _ in range(4))
    client = context.wrap_bio(to_client, from_client, server_hostname="test.example")
    server = _server(folder).wrap_bio(to_server, from_server, server_side=True)

    def pass_on() -> bool:
        passed = False
        for up, source, sink in ((True, from_client, to_server), (False, from_server, to_client)):
            if data := source.read():
                wire.send(up, data)
                sink.write(data)
                passed = True
        return passed

    for _ in range(10):
        for side in (client, server):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
        if not pass_on():
            break
    client.write(asked)
    pass_on()
    server.read(65536)
    server.write(answer)
    pass_on()
    wire.send(True, flags="FA")
    return wire.packets


def string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def number(value: int) -> bytes:
    return struct.pack(">I", value)


class Ssh(Wire):
    """An SSH connection (RFC 4253) with curve25519, aes128-ctr and
    hmac-sha2-256; ``key`` is its line for a key log."""

    def __init__(self, sport: int, at: float) -> None:
        super().__init__(SHELL, 22, sport, at)
        self.count, self.keys = {True: 0, False: 0}, None
        mine, its = b"SSH-2.0-OpenSSH_9.6", b"SSH-2.0-OpenSSH_9.2p1"
        self.send(True, mine + b"\r\n")
        self.send(False, its + b"\r\n")

        def offer(cookie: bytes) -> bytes:
            names = [b"curve25519-sha256", b"ssh-ed25519", b"aes128-ctr", b"aes128-ctr", b"hmac-sha2-256", b"hmac-sha2-256", b"none", b"none", b"", b""]
            return b"\x14" + cookie + b"".join(map(string, names)) + b"\0" + number(0)

        cookie = hashlib.sha256(b"client %d" % sport).digest()[:16]
        offers = offer(cookie), offer(hashlib.sha256(b"server %d" % sport).digest()[:16])
        self.say(True, offers[0])
        self.say(False, offers[1])
        one, two, host = X25519PrivateKey.generate(), X25519PrivateKey.generate(), Ed25519PrivateKey.generate()

        def public(key: X25519PrivateKey | Ed25519PrivateKey) -> bytes:
            return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        secret = one.exchange(two.public_key())
        shared = secret.lstrip(b"\0")
        shared = string(b"\0" + shared if shared[0] & 0x80 else shared)
        host_key = string(b"ssh-ed25519") + string(public(host))
        digest = hashlib.sha256(b"".join(map(string, (mine, its, *offers, host_key, public(one), public(two)))) + shared).digest()
        self.say(True, b"\x1e" + string(public(one)))
        self.say(False, b"\x1f" + string(host_key) + string(public(two)) + string(string(b"ssh-ed25519") + string(host.sign(digest))))
        self.say(False, b"\x15")
        self.say(True, b"\x15")

        def derived(letter: bytes, size: int) -> bytes:
            return hashlib.sha256(shared + digest + letter + digest).digest()[:size]

        self.keys = {up: (Cipher(algorithms.AES(derived(key, 16)), modes.CTR(derived(start, 16))).encryptor(), derived(check, 32))
                     for up, key, start, check in ((True, b"C", b"A", b"E"), (False, b"D", b"B", b"F"))}
        self.key = f"{cookie.hex()} SHARED_SECRET {secret.hex()}\n"

    def say(self, up: bool, message: bytes) -> None:
        block = 16 if self.keys else 8
        pad = block - (5 + len(message)) % block
        pad += block if pad < 4 else 0
        packet = struct.pack(">IB", len(message) + pad + 1, pad) + message + bytes(pad)
        if self.keys:
            cipher, check = self.keys[up]
            packet = cipher.update(packet) + hmac.new(check, number(self.count[up]) + packet, hashlib.sha256).digest()
        self.count[up] += 1
        self.send(up, packet)


def logon(user: bytes, secret: bytes, accepted: bool) -> list[tuple[bool, bytes]]:
    return [(True, b"\x32" + string(user) + string(b"ssh-connection") + string(b"password") + b"\0" + string(secret)),
            (False, b"\x34" if accepted else b"\x33" + string(b"password") + b"\0")]


def opened(channel: int, kind: bytes = b"session", more: bytes = b"") -> list[tuple[bool, bytes]]:
    return [(True, b"\x5a" + string(kind) + number(channel) + number(1 << 21) + number(32768) + more),
            (False, b"\x5b" + number(channel) + number(channel + 40) + number(0) + number(32768))]


def asked(channel: int, what: bytes, more: bytes = b"") -> tuple[bool, bytes]:
    return True, b"\x62" + number(channel + 40) + string(what) + b"\1" + more


def session() -> list[tuple[bool, bytes]]:
    """What a stay on a host looks like: a wrong password, the right one, a
    command, a shell, a connection passed on."""
    typed = [(up, b"\x5e" + number(41 if up else 1) + string(bytes([key]) if up or key != 13 else b"\r\n")) for key in b"whoami\r" for up in (True, False)]
    return [
        (True, b"\x32" + string(b"tester") + string(b"ssh-connection") + string(b"none")), (False, b"\x33" + string(b"password") + b"\0"),
        *logon(b"tester", b"wrong", False), *logon(b"tester", b"made-up", True),
        *opened(0), asked(0, b"exec", string(b"uname -a")), (False, b"\x63" + number(0)),
        (False, b"\x5e" + number(0) + string(b"Linux box 6.1\n")), (False, b"\x5f" + number(0) + number(1) + string(b"a warning\n")),
        (False, b"\x62" + number(0) + string(b"exit-status") + b"\0" + number(3)),
        *opened(1), asked(1, b"pty-req", string(b"xterm") + bytes(16) + string(b"\0")), asked(1, b"shell"),
        (False, b"\x5e" + number(1) + string(b"\x1b]0;box\x07\x1b[32m$\x1b[0m ")), *typed, (False, b"\x5e" + number(1) + string(b"tester\r\n")),
        *opened(2, b"direct-tcpip", string(b"10.1.1.1") + number(3389) + string(b"127.0.0.1") + number(50123)),
        (True, b"\x5e" + number(42) + string(b"\x03\x00\x00\x13\x0e\xe0")),
    ]
