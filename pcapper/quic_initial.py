"""QUIC Initial packets, decrypted: the ClientHello a QUIC connection opens with.

QUIC encrypts even its first packets, but with keys anyone can derive: the
Initial keys come from the client's Destination Connection ID and a salt the
version fixes (RFC 9001 section 5.2; RFC 9369 for QUIC v2). Zeek and
Wireshark read the TLS ClientHello out of them the same way -- the server
name (SNI), the ALPN and the client's fingerprint -- which is all a capture
shows of a QUIC connection, and what tells HTTP/3 to Google from C2 over
QUIC.

Only client Initial packets are read (the ClientHello is the client's); the
CRYPTO frames they carry are returned as (offset, data) fragments for the
caller to reassemble, since a large ClientHello spans several datagrams.
"""

from __future__ import annotations

from typing import Optional

try:
    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover - cryptography is a dependency
    AESGCM = None  # type: ignore[assignment]

QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF
_SALTS = {
    QUIC_V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    QUIC_V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}
_LABELS = {
    QUIC_V1: (b"quic key", b"quic iv", b"quic hp"),
    QUIC_V2: (b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
}
# The long-header packet type an Initial carries: 0 in v1, 1 in v2.
_INITIAL_TYPE = {QUIC_V1: 0, QUIC_V2: 1}
_KEY_CACHE: dict[tuple[int, bytes], tuple[bytes, bytes, bytes]] = {}


def varint(buf: bytes, pos: int) -> tuple[int, int]:
    """A QUIC variable-length integer at ``pos`` (RFC 9000 section 16):
    (value, position after it). Raises IndexError past the end."""
    first = buf[pos]
    length = 1 << (first >> 6)
    if pos + length > len(buf):
        raise IndexError("varint runs past the buffer")
    value = first & 0x3F
    for byte in buf[pos + 1 : pos + length]:
        value = (value << 8) | byte
    return value, pos + length


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    mac = hmac.HMAC(salt, hashes.SHA256())
    mac.update(ikm)
    return mac.finalize()


def _expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    """HKDF-Expand-Label (RFC 8446 section 7.1) with an empty context."""
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    out, block, counter = b"", b"", 1
    while len(out) < length:
        mac = hmac.HMAC(secret, hashes.SHA256())
        mac.update(block + info + bytes([counter]))
        block = mac.finalize()
        out += block
        counter += 1
    return out[:length]


def _client_keys(version: int, dcid: bytes) -> tuple[bytes, bytes, bytes]:
    """(key, iv, header-protection key) of a client's Initial packets."""
    cached = _KEY_CACHE.get((version, dcid))
    if cached is not None:
        return cached
    initial = _hkdf_extract(_SALTS[version], dcid)
    client = _expand_label(initial, b"client in", 32)
    key_label, iv_label, hp_label = _LABELS[version]
    keys = (_expand_label(client, key_label, 16), _expand_label(client, iv_label, 12),
            _expand_label(client, hp_label, 16))
    if len(_KEY_CACHE) > 4096:
        _KEY_CACHE.clear()
    _KEY_CACHE[(version, dcid)] = keys
    return keys


def client_initials(datagram: bytes) -> list[tuple[bytes, bytes]]:
    """(destination connection id, decrypted payload) of each client Initial
    packet in a UDP datagram (a datagram may coalesce several packets)."""
    if AESGCM is None:
        return []
    out: list[tuple[bytes, bytes]] = []
    pos = 0
    try:
        while pos + 7 <= len(datagram):
            first = datagram[pos]
            if not first & 0x80:
                break  # a short header ends the long-header packets
            version = int.from_bytes(datagram[pos + 1 : pos + 5], "big")
            if version not in _SALTS:
                break  # version negotiation, a draft, or not QUIC
            p = pos + 5
            dcid_len = datagram[p]
            dcid = bytes(datagram[p + 1 : p + 1 + dcid_len])
            p += 1 + dcid_len
            scid_len = datagram[p]
            p += 1 + scid_len
            packet_type = (first & 0x30) >> 4
            is_initial = packet_type == _INITIAL_TYPE[version]
            if packet_type == (3 if version == QUIC_V1 else 0):
                break  # Retry: no Length field, and nothing of the client's
            if is_initial:
                token_len, p = varint(datagram, p)
                p += token_len
            length, p = varint(datagram, p)
            end = p + length
            if end > len(datagram):
                break
            if is_initial:
                key, iv, hp = _client_keys(version, dcid)
                sample = datagram[p + 4 : p + 20]
                if len(sample) < 16:
                    break
                mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)
                first_plain = first ^ (mask[0] & 0x0F)
                pn_len = (first_plain & 0x03) + 1
                pn = bytes(b ^ m for b, m in zip(datagram[p : p + pn_len], mask[1 : 1 + pn_len]))
                header = bytes([first_plain]) + bytes(datagram[pos + 1 : p]) + pn
                nonce = bytes(a ^ b for a, b in zip(iv, int.from_bytes(pn, "big").to_bytes(12, "big")))
                try:
                    plain = AESGCM(key).decrypt(nonce, bytes(datagram[p + pn_len : end]), header)
                except Exception:
                    plain = None  # a server Initial, or not ours to read
                if plain is not None:
                    out.append((dcid, plain))
            pos = end
    except IndexError:
        pass
    return out


def crypto_fragments(plain: bytes) -> list[tuple[int, bytes]]:
    """(offset, data) of the CRYPTO frames in a decrypted Initial payload."""
    out: list[tuple[int, bytes]] = []
    pos = 0
    try:
        while pos < len(plain):
            frame, pos = varint(plain, pos)
            if frame in (0x00, 0x01):  # PADDING, PING
                continue
            if frame in (0x02, 0x03):  # ACK (with ECN counts)
                for _ in range(2):
                    _, pos = varint(plain, pos)
                ranges, pos = varint(plain, pos)
                _, pos = varint(plain, pos)
                for _ in range(ranges * 2):
                    _, pos = varint(plain, pos)
                if frame == 0x03:
                    for _ in range(3):
                        _, pos = varint(plain, pos)
            elif frame == 0x06:  # CRYPTO
                offset, pos = varint(plain, pos)
                size, pos = varint(plain, pos)
                out.append((offset, bytes(plain[pos : pos + size])))
                pos += size
            elif frame in (0x1C, 0x1D):  # CONNECTION_CLOSE
                _, pos = varint(plain, pos)
                if frame == 0x1C:
                    _, pos = varint(plain, pos)
                reason, pos = varint(plain, pos)
                pos += reason
            else:
                break  # no other frame belongs in an Initial
    except IndexError:
        pass
    return out


class CryptoStream:
    """CRYPTO fragments of one connection, reassembled: ``client_hello()``
    returns the whole ClientHello handshake message once it is complete."""

    __slots__ = ("_fragments", "_done")

    def __init__(self) -> None:
        self._fragments: dict[int, bytes] = {}
        self._done = False

    def add(self, offset: int, data: bytes) -> None:
        if not self._done and data and len(self._fragments) < 64:
            self._fragments.setdefault(offset, data)

    def client_hello(self) -> Optional[bytes]:
        if self._done or 0 not in self._fragments:
            return None
        stream = b""
        for offset in sorted(self._fragments):
            if offset > len(stream):
                break  # a gap: the rest has not arrived
            stream += self._fragments[offset][len(stream) - offset:]
        if len(stream) < 4 or stream[0] != 0x01:
            return None
        need = 4 + int.from_bytes(stream[1:4], "big")
        if len(stream) < need:
            return None
        self._done = True
        return stream[:need]
