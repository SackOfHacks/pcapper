"""--strings flags what is suspicious, and says it once.

On a Hancitor capture every HTTP request line was "suspicious", a Group
Policy template's "ClearTextPassword = 0" was a credential exposure, random
text was an OT marker ("sv=$"), and certificate URLs ended in DER bytes
("http://ocsp.digicert.com0:"), a hundred of them leading the URL list.
"""

from __future__ import annotations

from pcapper.strings import OT_PROTO_PATTERN, _match_suspicious, clean_url


def test_suspicious_means_more_than_a_request_line() -> None:
    assert _match_suspicious("GET /index.html HTTP/1.1") is None
    assert _match_suspicious("GET /6huy67tgk.exe HTTP/1.1") == "Executable requested"
    assert _match_suspicious("POST /x/update.ps1?id=4 HTTP/1.1") == "Executable requested"


def test_a_password_needs_a_value() -> None:
    assert _match_suspicious("ClearTextPassword = 0") is None
    assert _match_suspicious("RequireLogonToChangePassword = 0") is None
    assert _match_suspicious("password=0") is None
    assert _match_suspicious("password=Winter2024!") == "Credential exposure"
    assert _match_suspicious("passwd: hunter22") == "Credential exposure"


def test_certificate_urls_lose_their_der_tail() -> None:
    assert clean_url("http://ocsp.digicert.com0:") == "http://ocsp.digicert.com"
    assert clean_url("http://crl3.digicert.com/DigiCertGlobalRootCA.crl07") == "http://crl3.digicert.com/DigiCertGlobalRootCA.crl"
    assert clean_url("https://www.digicert.com/CPS0") == "https://www.digicert.com/CPS"
    assert clean_url("http://example.com/api/v20") == "http://example.com/api/v20"
    assert clean_url("http://ww") == ""  # cut by a segment boundary


def test_ot_markers_are_protocol_names() -> None:
    assert not OT_PROTO_PATTERN.search("sv=$ +[sV|.")
    assert not OT_PROTO_PATTERN.search("the goose and the mms")
    assert OT_PROTO_PATTERN.search("Modbus/TCP write to holding register")
