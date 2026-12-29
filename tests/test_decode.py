"""--decode: one text against the usual encodings. What reads comes first, with
the way there; a key is asked for only by XOR, AES and RSA."""

from __future__ import annotations

import base64
import bz2
import gzip
import lzma
import zlib

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pcapper.decode import MAX_DECOMPRESSED_BYTES, _bounded_zlib, analyze_decode
from pcapper.reporting import render_decode_summary, set_verbose_output

TEXT = "meet me behind the old station"


def _readable(source: str, **keys: str) -> list[tuple[str, str]]:
    return [(row.encoding, row.text) for row in analyze_decode(source, **keys).results if row.readable]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@pytest.mark.parametrize(("source", "encoding"), [
    (_b64(TEXT.encode()), "Base64"), (base64.urlsafe_b64encode(TEXT.encode()).decode().rstrip("="), "Base64"), (TEXT.encode().hex(), "hex"),
    (TEXT.encode().hex(" "), "hex"), ("".join(f"\\x{byte:02x}" for byte in TEXT.encode()), "escapes"),
    (base64.b32encode(TEXT.encode()).decode(), "Base32"),
    (base64.b85encode(TEXT.encode()).decode(), "Base85"), (base64.a85encode(TEXT.encode(), adobe=True).decode(), "Ascii85"),
    (" ".join(map(str, TEXT.encode())), "decimal numbers"), (" ".join(f"{byte:08b}" for byte in TEXT.encode()), "binary numbers"),
    (TEXT.replace(" ", "%20"), "percent signs"), ("&#109;eet me behind the old stati&#111;n", "HTML entities"),
    ("meet=20me behind the old station", "quoted-printable"),
    (_b64(gzip.compress(TEXT.encode())), "gzip in Base64"), (zlib.compress(TEXT.encode()).hex(), "zlib in hex"),
    (_b64(bz2.compress(TEXT.encode())), "bzip2 in Base64"),
    (_b64(lzma.compress(TEXT.encode())), "xz in Base64"), (_b64(TEXT.encode("utf-16-le")), "Base64"),
    (_b64(_b64(TEXT.encode()).encode()), "Base64 in Base64"),
    (_b64(TEXT.encode().hex().encode()), "hex in Base64"),
])
def test_encodings(source: str, encoding: str) -> None:
    assert (encoding, TEXT) in _readable(source)


def test_ciphers_that_move_letters() -> None:
    assert ("ROT13", TEXT) in _readable("zrrg zr oruvaq gur byq fgngvba")
    assert ("Caesar, 3 letters on", TEXT) in _readable("phhw ph ehklqg wkh rog vwdwlrq")
    assert ("backwards", TEXT) in _readable(TEXT[::-1])
    assert _readable(TEXT) == []  # it reads as it is


def test_xor_with_and_without_the_key() -> None:
    assert ("XOR with 0x5a in hex", TEXT) in _readable(bytes(byte ^ 0x5A for byte in TEXT.encode()).hex())
    key = b"made-up"
    sealed = bytes(byte ^ key[at % len(key)] for at, byte in enumerate(TEXT.encode()))
    assert ("XOR in Base64", TEXT) in _readable(_b64(sealed), xor_key="made-up")


def test_aes_and_rsa() -> None:
    key, start = b"sixteen-made-up!", b"another start..!"
    padded = TEXT.encode() + bytes([2]) * 2
    seal = Cipher(algorithms.AES(key), modes.CBC(start)).encryptor()
    assert ("AES (CBC, start value in front) in Base64", TEXT) in _readable(_b64(start + seal.update(padded) + seal.finalize()), aes_key=key.decode())
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    way = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    assert ("RSA (OAEP, SHA-256) in hex", TEXT) in _readable(private.public_key().encrypt(TEXT.encode(), way).hex(), rsa_key=pem)


def test_a_key_that_is_none_is_said() -> None:
    assert analyze_decode("00" * 16, aes_key="short").errors == ["AES: an AES key has 16, 24 or 32 bytes, as text, hex or Base64."]
    assert "no RSA private key" in analyze_decode("00" * 16, rsa_key="nothing").errors[0]
    assert analyze_decode("00" * 5, aes_key="sixteen-made-up!").errors == ["The input has no length that AES makes."]


def test_a_web_token_with_its_header_and_claims() -> None:
    token = ".".join(base64.urlsafe_b64encode(part).rstrip(b"=").decode() for part in (b'{"alg":"HS256"}', b'{"sub":"bob"}', b"signature"))
    assert ("JSON web token", '{"alg":"HS256"} {"sub":"bob"}') in _readable(token)


def test_a_file_is_named() -> None:
    program = b"MZ\x90\0\3\0\0\0\4\0\0\0\xff\xff\0\0" + bytes(48)
    summary = analyze_decode(_b64(program))
    assert (summary.results[0].file_type, summary.results[0].encoding, summary.results[0].size) == ("EXE/DLL", "Base64", 64)
    assert "a file (EXE/DLL) behind Base64" in render_decode_summary(summary)


def test_an_encoded_word_in_a_text() -> None:
    command = "Write-Host hello world"
    text = "powershell%20-enc%20" + _b64(command.encode("utf-16-le"))
    assert _readable(text)[1] == ("Base64, one word in percent signs", command)
    assert "fla\\xcf{made" in [row.text[:12] for row in analyze_decode("Zmxhz3ttYWRlX3VwfQ==").results]  # one letter wrong


def test_what_reads_as_it_is() -> None:
    assert "reads as it is" in render_decode_summary(analyze_decode(TEXT))
    assert ("ROT13", "flag{made_up_one}") in _readable("synt{znqr_hc_bar}") and _readable("flag{made_up_one}") == []


def test_unpacking_is_bounded() -> None:
    assert _bounded_zlib(zlib.compress(b"hello world" * 100), zlib.MAX_WBITS) == b"hello world" * 100
    with pytest.raises(ValueError):
        _bounded_zlib(zlib.compress(b"\0" * (MAX_DECOMPRESSED_BYTES + 1024)), zlib.MAX_WBITS)


def test_the_report_leads_with_what_reads() -> None:
    text = render_decode_summary(analyze_decode(_b64(TEXT.encode())))
    assert "readable text behind Base64" in text and TEXT in text and "Not readable" not in text.split("-v adds")[0]
    nothing = render_decode_summary(analyze_decode("q8$zz"))
    assert "nothing readable comes out" in nothing
    set_verbose_output(True)
    assert "Not readable" in render_decode_summary(analyze_decode(_b64(TEXT.encode())))
