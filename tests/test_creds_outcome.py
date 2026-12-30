"""--creds says which service a credential went to and whether it worked.

The service was named from the source port when neither port was known, so
an LDAP Global Catalog bind read "TCP/25936" (the client's ephemeral port);
and nothing said whether a credential was accepted -- the first question
after "which credentials crossed".
"""

from __future__ import annotations


from pcapper.creds import CredentialHit, _auth_outcome, _service_name


def test_service_is_the_servers_port() -> None:
    assert _service_name(25936, 3268, "TCP") == "LDAP-GC"
    assert _service_name(3268, 25936, "TCP") == "LDAP-GC"
    assert _service_name(50123, 4444, "TCP") == "TCP/4444"
    assert _service_name(587, 50123, "TCP") == "SMTP-Submission"


def test_the_servers_reply_says_whether_a_login_worked() -> None:
    cases = {
        b"230 Login successful.\r\n": "ok",
        b"530 Login incorrect.\r\n": "failed",
        b"331 Please specify the password.\r\n": "",
        b"235 2.7.0 Authentication successful\r\n": "ok",
        b"535 5.7.8 Authentication credentials invalid\r\n": "failed",
        b"+OK Logged in.\r\n": "ok",
        b"-ERR [AUTH] Authentication failed.\r\n": "failed",
        b"* CAPABILITY IMAP4rev1\r\na001 OK LOGIN completed\r\n": "ok",
        b"a001 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n": "failed",
        b"HTTP/1.1 401 Unauthorized\r\n\r\n": "HTTP 401",
        b"HTTP/1.1 200 OK\r\n\r\n": "HTTP 200",  # a status, not a verdict
        b"\r\nLogin incorrect\r\n": "failed",
        b"Last login: Thu Dec  2 21:32:59 on ttyp1\r\n": "ok",
    }
    for reply, expected in cases.items():
        assert _auth_outcome(reply, reply.decode("latin-1")) == expected, reply


def _hit(outcome: str) -> CredentialHit:
    return CredentialHit(packet_number=4, ts=None, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=50000, dst_port=21,
                         protocol="FTP", kind="FTP PASS", username="bob", secret="hunter2", evidence="PASS",
                         outcome=outcome)


def Counter_():  # noqa: N802 - a fresh Counter per summary
    from collections import Counter

    return Counter()
