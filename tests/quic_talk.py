"""QUIC packets for tests, sealed as RFC 9001, section 5, says."""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pcapper.quic_wire import V1, V2, initial_keys

FIRST_ID, SERVER_ID = bytes.fromhex("8394c8f03e515708"), bytes.fromhex("f067a5502a4262b5")
CLIENT_SIDE, SERVER_SIDE = b"client in", b"server in"


def _ext(kind: int, data: bytes) -> bytes:
    return kind.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def hello(name: str | None, alpn: list[str]) -> bytes:
    exts = b""
    if name:
        entry = b"\0" + len(name).to_bytes(2, "big") + name.encode()
        exts += _ext(0, len(entry).to_bytes(2, "big") + entry)
    protos = b"".join(bytes([len(item)]) + item.encode() for item in alpn)
    exts += _ext(16, len(protos).to_bytes(2, "big") + protos)
    exts += _ext(43, b"\x02\x03\x04")  # TLS 1.3
    exts += _ext(13, b"\x00\x04\x04\x03\x08\x04") + _ext(10, b"\x00\x02\x00\x1d") + _ext(57, b"\x01\x02\x40\x64")
    body = b"\x03\x03" + b"\x11" * 32 + b"\0\0\x06\x13\x01\x13\x02\x13\x03\x01\0" + len(exts).to_bytes(2, "big") + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def crypto(offset: int, data: bytes, frame: int = 0x06) -> bytes:
    return bytes([frame]) + (0x4000 | offset).to_bytes(2, "big") + (0x4000 | len(data)).to_bytes(2, "big") + data


def initial(frames: bytes, number: int = 0, *, version: int = V1, first_id: bytes = FIRST_ID, to: bytes | None = None, sender: bytes = b"",
            side: bytes = CLIENT_SIDE, token: bytes = b"", size: int = 1150) -> bytes:
    """An Initial packet with these frames, padded to a full datagram."""
    key, iv, protection = initial_keys(version, first_id, side)
    first = 0xC1 | (0x10 if version == V2 else 0)  # with a packet number of two bytes
    plain = frames.ljust(size, b"\0")
    to = first_id if to is None else to
    header = (bytes([first]) + version.to_bytes(4, "big") + bytes([len(to)]) + to + bytes([len(sender)]) + sender + bytes([len(token)]) + token
              + (0x4000 | (2 + len(plain) + 16)).to_bytes(2, "big") + number.to_bytes(2, "big"))
    nonce = bytes(a ^ b for a, b in zip(iv, number.to_bytes(12, "big")))
    sealed = AESGCM(key).encrypt(nonce, plain, header)
    mask = Cipher(algorithms.AES(protection), modes.ECB()).encryptor().update(sealed[2:18])
    return bytes([first ^ mask[0] & 0x0F]) + header[1:-2] + bytes(a ^ b for a, b in zip(header[-2:], mask[1:3])) + sealed


def asks(name: str | None, alpn: list[str] = ["h3"], **how: object) -> bytes:  # noqa: B006
    """The packet that opens a connection."""
    return initial(crypto(0, hello(name, alpn)), **how)  # type: ignore[arg-type]


def answers(frames: bytes = b"\x02\0\0\0\0" + b"\x06\0\x04\x02\0\0\0", **how: object) -> bytes:
    """The server's first packet: an ACK and a message of the handshake."""
    return initial(frames, side=SERVER_SIDE, to=b"", sender=SERVER_ID, **how)  # type: ignore[arg-type]


def long_header(kind: int, version: int, rest: bytes = b"", *, to: bytes = b"", sender: bytes = SERVER_ID) -> bytes:
    return bytes([0xC0 | kind << 4]) + version.to_bytes(4, "big") + bytes([len(to)]) + to + bytes([len(sender)]) + sender + rest
