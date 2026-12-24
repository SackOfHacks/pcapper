"""QUIC Initial decryption: the ClientHello --quic reads (server name, ALPN,
JA4) and the finding for a client that dials a bare IP.

The key schedule is pinned to the RFC test vectors; the packets are
protected here by an encryptor of the test's own (RFC 9001 section 5), so a
ClientHello round-trips through header protection, AEAD and CRYPTO-frame
reassembly. On real captures (Chromium, curl, Firefox, quic-go/Merlin, QUIC
v2) the server names, ALPN and JA4 match Wireshark 4.6's."""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from scapy.all import IP, UDP, Ether, Raw, wrpcap

from pcapper.quic import analyze_quic
from pcapper.quic_initial import QUIC_V1, QUIC_V2, _client_keys

_DCID = bytes.fromhex("8394c8f03e515708")


def test_initial_keys_match_the_rfc_vectors() -> None:
    # RFC 9001 Appendix A.1 and RFC 9369 Appendix A.1, client Initial keys.
    key, iv, hp = _client_keys(QUIC_V1, _DCID)
    assert (key.hex(), iv.hex(), hp.hex()) == (
        "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2")
    key, iv, hp = _client_keys(QUIC_V2, _DCID)
    assert (key.hex(), iv.hex(), hp.hex()) == (
        "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9")


def _ext(kind: int, data: bytes) -> bytes:
    return kind.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _client_hello(sni: str | None, alpn: list[str]) -> bytes:
    exts = b""
    if sni:
        name = sni.encode()
        entry = b"\x00" + len(name).to_bytes(2, "big") + name
        exts += _ext(0, len(entry).to_bytes(2, "big") + entry)
    protos = b"".join(bytes([len(a)]) + a.encode() for a in alpn)
    exts += _ext(16, len(protos).to_bytes(2, "big") + protos)
    exts += _ext(43, b"\x02\x03\x04")  # supported_versions: TLS 1.3
    exts += _ext(13, b"\x00\x04\x04\x03\x08\x04")  # signature_algorithms
    exts += _ext(10, b"\x00\x02\x00\x1d")  # supported_groups: x25519
    exts += _ext(57, b"\x01\x02\x40\x64")  # quic_transport_parameters
    ciphers = b"\x13\x01\x13\x02\x13\x03"
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + len(ciphers).to_bytes(2, "big") + ciphers + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _crypto(offset: int, data: bytes) -> bytes:
    return b"\x06" + (0x4000 | offset).to_bytes(2, "big") + (0x4000 | len(data)).to_bytes(2, "big") + data


def _initial(frames: bytes, pn: int, version: int = QUIC_V1) -> bytes:
    """A client Initial carrying ``frames``, protected as RFC 9001 section 5
    says: AEAD over the payload, then the header-protection mask."""
    key, iv, hp = _client_keys(version, _DCID)
    first = 0xC0 | ((0 if version == QUIC_V1 else 1) << 4) | 0x01  # 2-byte packet number
    payload = frames + b"\x00" * max(0, 1150 - len(frames))  # PADDING to a full-size datagram
    header = (bytes([first]) + version.to_bytes(4, "big") + bytes([len(_DCID)]) + _DCID + b"\x00" + b"\x00"
              + (0x4000 | (2 + len(payload) + 16)).to_bytes(2, "big") + pn.to_bytes(2, "big"))
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    sealed = AESGCM(key).encrypt(nonce, payload, header)
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sealed[2:18])
    pn_at = len(header) - 2
    return (bytes([first ^ (mask[0] & 0x0F)]) + header[1:pn_at]
            + bytes(b ^ m for b, m in zip(header[pn_at:], mask[1:3])) + sealed)


def _capture(tmp_path, datagrams: list[bytes], server: str = "24.199.110.233"):
    # One file per server: analyses are memoized by file, and two captures of
    # one size written to one path in the same tick would share a result.
    path = tmp_path / f"quic-{server}.pcap"
    pkts = []
    for i, data in enumerate(datagrams):
        pkt = Ether() / IP(src="10.0.0.4", dst=server) / UDP(sport=53241, dport=443) / Raw(data)
        pkt.time = 1_700_000_000 + i
        pkts.append(pkt)
    wrpcap(str(path), pkts)
    return analyze_quic(path, show_status=False)


def test_client_hello_read_from_the_initial(tmp_path) -> None:
    summary = _capture(tmp_path, [_initial(_crypto(0, _client_hello("www.example.org", ["h3"])), 0)])
    (conn,) = summary.connections
    assert (conn["sni"], conn["alpn"], conn["version"]) == ("www.example.org", ["h3"], "v1")
    assert str(conn["ja4"]).startswith("q13d0306h3_")  # q = QUIC; 3 ciphers, 6 extensions
    assert not summary.detections  # a named site is what browsers send


def test_client_hello_reassembled_across_initials_out_of_order(tmp_path) -> None:
    hello = _client_hello("cdn.example.net", ["h3", "h3-29"])
    head, tail = hello[:300], hello[300:]
    # Chromium's "chaos protection" scatters CRYPTO frames among PING and
    # PADDING, out of order and across datagrams.
    first = b"\x00" * 5 + _crypto(300, tail[:100]) + b"\x01" + _crypto(400, tail[100:])
    summary = _capture(tmp_path, [_initial(first, 0), _initial(_crypto(0, head), 1)])
    (conn,) = summary.connections
    assert (conn["sni"], conn["alpn"]) == ("cdn.example.net", ["h3", "h3-29"])


def test_quic_v2_initial(tmp_path) -> None:
    summary = _capture(tmp_path, [_initial(_crypto(0, _client_hello("v2.example.org", ["h3"])), 0, QUIC_V2)])
    (conn,) = summary.connections
    assert (conn["sni"], conn["version"]) == ("v2.example.org", "v2")


def test_bare_ip_quic_is_a_finding_only_to_a_public_server(tmp_path) -> None:
    datagram = _initial(_crypto(0, _client_hello(None, ["h3"])), 0)
    summary = _capture(tmp_path, [datagram])
    (det,) = summary.detections
    assert det["summary"].startswith("QUIC to a bare IP") and det["severity"] == "warning"
    assert (det["src"], det["dst"]) == ("10.0.0.4", "24.199.110.233")
    assert str(det["details"]).startswith("JA4 q13i0305h3_")  # the pivot leads, whole
    # The same tool against an internal test server is not the finding.
    assert not _capture(tmp_path, [datagram], server="10.0.0.9").detections
