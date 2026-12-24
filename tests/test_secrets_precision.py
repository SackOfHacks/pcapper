"""--secrets keeps a decode only when it reads as something people wrote.

On a Hancitor capture 34 "secrets" were decoded: an LDAP policy name
("MaxTempTableSize") and certificate validity times read as Base64 into
garbage, and random runs of a web page's script. Any four letters counted as
a word, control characters passed, and "MajCFy=" counted as key=value.
"""

from __future__ import annotations

import base64

from pcapper.secrets import _IDENTIFIER_RE, _is_meaningful_text


def test_random_decodes_are_not_secrets() -> None:
    for garbage in ("1SzjSi\x0a,", "m6m}wgNuM", "l}7MajCFy=#", "hhy<Qxs7Ska", "yuk3O8iClFy",
                    "]\x18M1vcZoyr,KBM\x19<C|F9"):
        assert not _is_meaningful_text(garbage), garbage


def test_written_text_and_structure_are() -> None:
    for text in ("user=alice&pass=hunter2", "admin:Password1", '{"user": "bob", "token": "x"}', "pwd=secret1",
                 "Hello world, this is text"):
        assert _is_meaningful_text(text), text


def test_an_identifier_is_not_base64() -> None:
    assert _IDENTIFIER_RE.fullmatch("MaxTempTableSize")
    assert _IDENTIFIER_RE.fullmatch("contentEncodingType")
    token = base64.b64encode(b"user=alice&pass=hunter2").decode()
    assert not _IDENTIFIER_RE.fullmatch(token)
