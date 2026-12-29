"""QUIC packets as far as anybody can read them (RFC 8999, 9000, 9001, 9369).

QUIC encrypts even its first packets, but with keys that anyone can derive: the
Initial keys come from the first connection ID that the client picked and a
salt that the version fixes. Wireshark and Zeek read the hello out of them the
same way -- the server name, the application protocol and the client's
fingerprint -- and that a packet opens with them proves that it is QUIC, on
whatever port. What comes after the Initial packets stays sealed."""

from __future__ import annotations

import re
from typing import Iterator, NamedTuple, Optional

try:
    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover - cryptography is a dependency
    AESGCM = None  # type: ignore[assignment]

from .tls_names import alert_name

V1, V2 = 0x00000001, 0x6B3343CF
INITIAL, ZERO_RTT, HANDSHAKE, RETRY, NEGOTIATION = "initial", "0-RTT", "handshake", "retry", "version negotiation"
_LABELS, _LABELS_V2 = (b"quic key", b"quic iv", b"quic hp"), (b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
_DRAFT_22, _DRAFT_23, _DRAFT_29, _V1 = (bytes.fromhex(salt) for salt in (
    "7fbcdb0e7c66bbe9193a96cd21519ebd7a02644a", "c3eef712c72ebb5a11a7d2432bb46365bef9f502",
    "afbfec289993d24c9e9786f19c6111e04390a899", "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"))
# Each of them opens the packets of its versions in captures from 2019 to 2026.
_SALTS = {
    V1: _V1, V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    **dict.fromkeys((0xFF000015, 0xFF000016, 0xFACEB001), _DRAFT_22),
    **dict.fromkeys((*range(0xFF000017, 0xFF00001D), 0xFACEB002, 0xFACEB00E), _DRAFT_23),
    **dict.fromkeys(range(0xFF00001D, 0xFF000021), _DRAFT_29), **dict.fromkeys((0xFF000021, 0xFF000022), _V1),
    0x51303530: bytes.fromhex("504574efd066fe2f9d945cfcdbd3a7f0d3b56b45"), 0x54303530: bytes.fromhex("7ff579e5acd072915580304c43a2367c60488310"),
    0x54303531: bytes.fromhex("7a4edef4e7ccee5fa4506c19124fc8ccda6e033d"),
}
_KINDS, _KINDS_V2 = (INITIAL, ZERO_RTT, HANDSHAKE, RETRY), (RETRY, INITIAL, ZERO_RTT, HANDSHAKE)
_ERRORS = (  # RFC 9000, 20.1
    "no error", "internal error", "connection refused", "flow control error", "stream limit error", "stream state error", "final size error",
    "frame encoding error", "transport parameter error", "connection ID limit error", "protocol violation", "invalid token",
    "application error", "crypto buffer exceeded", "key update error", "AEAD limit reached", "no viable path")
_KEYS: dict[tuple[int, bytes, bytes], tuple[bytes, bytes, bytes]] = {}


def version_name(version: int) -> str:
    """A version as the RFCs and its makers name it: "v1", "draft-29", "Q050"."""
    if version >> 8 == 0xFF0000:
        return f"draft-{version & 0xFF}"
    if version >> 8 == 0xFACEB0:
        return f"Facebook's {version:08x}"
    if version & 0x0F0F0F0F == 0x0A0A0A0A:  # to try out what the other side does with a version it can't know (RFC 9000, 15)
        return f"reserved (0x{version:08x})"
    text = version.to_bytes(4, "big")
    if text[:1] in b"QT" and text[1:].isdigit():
        return f"Google's {text.decode()}"
    return {V1: "v1", V2: "v2"}.get(version, f"0x{version:08x}")


def is_version(version: int) -> bool:
    return version in _SALTS or version >> 8 == 0xFF0000 or version >> 8 == 0xFACEB0 or version & 0x0F0F0F0F == 0x0A0A0A0A


class Packet(NamedTuple):
    """One packet with a long header; a datagram may hold several."""

    version: int
    kind: str
    to: bytes  # connection IDs: the receiver's, the sender's
    sender: bytes
    begin: int
    number_at: int  # where the sealed part begins, with the packet's number
    end: int


def _varint(data: bytes, at: int) -> tuple[int, int]:
    """A number of variable length (RFC 9000, 16) and where it ends."""
    size = 1 << (data[at] >> 6)
    if at + size > len(data):
        raise IndexError("a number that runs past the end")
    return int.from_bytes(data[at : at + size], "big") & (1 << (8 * size - 2)) - 1, at + size


def packets(datagram: bytes) -> list[Packet]:
    """The packets with a long header that a datagram opens with."""
    out: list[Packet] = []
    begin = 0
    try:
        while len(datagram) - begin > 6 and datagram[begin] & 0x80:
            first, version, at = datagram[begin], int.from_bytes(datagram[begin + 1 : begin + 5], "big"), begin + 5
            ids = []
            for _id in range(2):
                size = datagram[at]
                ids.append(datagram[at + 1 : at + 1 + size])
                at += 1 + size
            if at > len(datagram) or not version and len(datagram) - at < 4:
                break
            if not version:
                out.append(Packet(0, NEGOTIATION, *ids, begin, at, len(datagram)))
                break
            if not is_version(version) or not first & 0x40:
                break
            kind = (_KINDS_V2 if version == V2 else _KINDS)[first >> 4 & 3]
            if version not in _SALTS or kind == RETRY:
                out.append(Packet(version, kind if version in _SALTS else "", *ids, begin, at, len(datagram)))
                break
            if kind == INITIAL:
                size, at = _varint(datagram, at)  # of the token
                at += size
            size, at = _varint(datagram, at)
            if at + size > len(datagram):
                break
            out.append(Packet(version, kind, *ids, begin, at, at + size))
            begin = at + size
    except IndexError:
        pass
    return out


def _expand(secret: bytes, label: bytes, length: int) -> bytes:
    """HKDF-Expand-Label (RFC 8446, 7.1) without context; one round is enough
    for these lengths."""
    label = b"tls13 " + label
    mac = hmac.HMAC(secret, hashes.SHA256())
    mac.update(length.to_bytes(2, "big") + bytes([len(label)]) + label + b"\0\1")
    return mac.finalize()[:length]


def initial_keys(version: int, first_id: bytes, side: bytes = b"client in") -> tuple[bytes, bytes, bytes]:
    """(key, IV, header protection key) of one side's Initial packets."""
    found = _KEYS.get((version, first_id, side))
    if found is None:
        mac = hmac.HMAC(_SALTS[version], hashes.SHA256())
        mac.update(first_id)
        secret = _expand(mac.finalize(), side, 32)
        labels = _LABELS_V2 if version == V2 else _LABELS
        found = (_expand(secret, labels[0], 16), _expand(secret, labels[1], 12), _expand(secret, labels[2], 16))
        if len(_KEYS) > 4096:
            _KEYS.clear()
        _KEYS[version, first_id, side] = found
    return found


def opened(datagram: bytes, packet: Packet, first_id: bytes, by_client: bool) -> Optional[bytes]:
    """What an Initial packet carries; None when these keys don't fit, which
    the seal of AES-GCM proves."""
    sample = datagram[packet.number_at + 4 : packet.number_at + 20]
    if AESGCM is None or packet.kind != INITIAL or len(sample) < 16:
        return None
    key, iv, protection = initial_keys(packet.version, first_id, b"client in" if by_client else b"server in")
    mask = Cipher(algorithms.AES(protection), modes.ECB()).encryptor().update(sample)
    first = datagram[packet.begin] ^ mask[0] & 0x0F
    size = (first & 3) + 1
    number = bytes(byte ^ hide for byte, hide in zip(datagram[packet.number_at : packet.number_at + size], mask[1:]))
    nonce = bytes(byte ^ other for byte, other in zip(iv, number.rjust(12, b"\0")))
    header = bytes([first]) + datagram[packet.begin + 1 : packet.number_at] + number
    try:
        return AESGCM(key).decrypt(nonce, datagram[packet.number_at + size : packet.end], header)
    except Exception:  # noqa: BLE001 -- InvalidTag, or a length that no seal has
        return None


class Frame(NamedTuple):
    offset: int  # of the handshake's bytes; -1 for the end of the connection
    data: bytes
    reason: str = ""


def frames(plain: bytes) -> Iterator[Frame]:
    """The handshake's bytes in an opened Initial packet, and why a side ends
    the connection."""
    at = 0
    try:
        while at < len(plain):
            kind, at = _varint(plain, at)
            if kind in (0x02, 0x03):  # ACK, with counts of congestion
                for _number in range(2):
                    _value, at = _varint(plain, at)
                ranges, at = _varint(plain, at)
                for _number in range(1 + 2 * min(ranges, 1024) + 3 * (kind == 3)):
                    _value, at = _varint(plain, at)
            elif kind in (0x06, 0x08):  # CRYPTO, and Google's own number for it
                offset, at = _varint(plain, at)
                size, at = _varint(plain, at)
                yield Frame(offset, plain[at : at + size])
                at += size
            elif kind in (0x1C, 0x1D):
                code, at = _varint(plain, at)
                yield Frame(-1, b"", _reason(code) if kind == 0x1C else f"application error {code}")
                return
            elif kind > 1:  # not PADDING or PING: no other belongs in here
                return
    except IndexError:
        return


def _reason(code: int) -> str:
    if code >> 8 == 1:  # the handshake's: a TLS alert
        return alert_name(code & 0xFF)
    return _ERRORS[code] if code < len(_ERRORS) else f"error 0x{code:x}"


class Handshake:
    """The bytes of one side's handshake, put in order as they come."""

    __slots__ = ("_pieces", "done")

    def __init__(self) -> None:
        self._pieces: dict[int, bytes] = {}
        self.done = False

    def add(self, offset: int, data: bytes) -> Optional[bytes]:
        """The first message, once it is whole."""
        if self.done or not data or len(self._pieces) >= 64:
            return None
        if len(self._pieces.get(offset, b"")) < len(data):
            self._pieces[offset] = data
        stream = b""
        for start in sorted(self._pieces):
            if start > len(stream):
                break
            stream += self._pieces[start][len(stream) - start :]
        if stream[:4] == b"CHLO":  # Google's own: the first piece holds the name
            return stream
        if len(stream) < 4 or len(stream) < 4 + int.from_bytes(stream[1:4], "big"):
            return None
        self.done = True
        self._pieces.clear()
        return stream[: 4 + int.from_bytes(stream[1:4], "big")]


_GOOGLE = re.compile(rb"[\x08-\x0f\x18-\x1f\x28-\x2f\x38-\x3f].{8}(Q0\d\d)", re.DOTALL)


def google_version(datagram: bytes) -> int:
    """The version of Google's own QUIC, before the IETF's, in a client's
    first packets; 0 when it is none."""
    found = _GOOGLE.match(datagram)
    return int.from_bytes(found[1], "big") if found else 0


def google_name(hello: bytes) -> str:
    """The server's name in a hello of Google's own QUIC: "CHLO", the number
    of its values, their tags and ends, then the values."""
    at = hello.find(b"CHLO")
    count = int.from_bytes(hello[at + 4 : at + 6], "little") if at >= 0 else 0
    begin, values = 0, at + 8 + 8 * count
    for entry in range(min(count, 128)):
        tag, end = hello[at + 8 + 8 * entry : at + 12 + 8 * entry], int.from_bytes(hello[at + 12 + 8 * entry : at + 16 + 8 * entry], "little")
        if tag == b"SNI\0":
            return hello[values + begin : values + end].decode("ascii", "replace")[:255]
        begin = end
    return ""
