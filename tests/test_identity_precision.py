"""The identity layer reads what the protocols say.

--domain judged Kerberos ciphers by scanning for 02 01 xx (any one-byte
INTEGER: pvno, msg-type, kvno, nonce), so "legacy DES etype observed" fired
on every Kerberos capture; took the base domain of every DNS query for the
AD domain; and called a DC that did not announce itself over NetBIOS "role
drift". --ldap dropped every SASL bind whose token ran past one segment and
named no account inside an NTLM bind.
"""

from __future__ import annotations

import struct

from pcapper.domain import _dc_locator_domain, _dn_domain, _extract_kerberos_message_types, _issued_ticket
from pcapper.ldap import _bind_failure, _sasl_identity
from pcapper.ldap_ber import iter_ldap_messages
from pcapper.ntlm import ntlm_authenticate_identity


def _tlv(tag: int, value: bytes, declared: int | None = None) -> bytes:
    """A BER/DER element; ``declared`` claims a longer value than given."""
    n = len(value) if declared is None else declared
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = b"\x81" + bytes([n])
    else:
        length = b"\x82" + n.to_bytes(2, "big")
    return bytes([tag]) + length + value


def _int(value: int) -> bytes:
    return _tlv(0x02, bytes([value]))


def _ticket(etype: int, *service: str) -> bytes:
    realm = _tlv(0xA1, _tlv(0x1B, b"CORP.EXAMPLE"))
    names = b"".join(_tlv(0x1B, part.encode()) for part in service)
    sname = _tlv(0xA2, _tlv(0x30, _tlv(0xA0, _int(2)) + _tlv(0xA1, _tlv(0x30, names))))
    enc = _tlv(0xA3, _tlv(0x30, _tlv(0xA0, _int(etype)) + _tlv(0xA2, _tlv(0x04, b"\x00" * 16))))
    return _tlv(0x61, _tlv(0x30, _tlv(0xA0, _int(5)) + realm + sname + enc))


def test_kerberos_message_type_is_the_application_tag() -> None:
    tgs_rep = _tlv(0x6D, _tlv(0x30, _tlv(0xA0, _int(5)) + _tlv(0xA1, _int(13))))
    assert _extract_kerberos_message_types(tgs_rep) == ["TGS-REP"]
    assert _extract_kerberos_message_types(struct.pack(">I", len(tgs_rep)) + tgs_rep, tcp=True) == ["TGS-REP"]
    # A kvno of 11 looked like an AS-REP to the old context-tag scan; a
    # continuation segment has no message type at all.
    assert _extract_kerberos_message_types(b"\x30\x10" + _tlv(0xA1, _int(11))) == []
    assert _extract_kerberos_message_types(b"\x30\x82\x01\x00" + _tlv(0xA1, _int(11)), tcp=True) == []


def test_ticket_cipher_is_what_the_kdc_issued() -> None:
    assert _issued_ticket(_tlv(0x6D, _tlv(0x30, _ticket(23, "MSSQLSvc", "db01:1433")))) == (
        "RC4-HMAC", "MSSQLSvc/db01:1433")
    assert _issued_ticket(_ticket(18, "krbtgt", "CORP.EXAMPLE")) == ("AES256", "krbtgt/CORP.EXAMPLE")
    # A request listing DES among its offers (02 01 03) issues nothing.
    as_req = _tlv(0x6A, _tlv(0x30, _tlv(0xA8, _tlv(0x30, _int(18) + _int(23) + _int(3)))))
    assert _issued_ticket(as_req) is None


def test_ad_domain_comes_from_dc_locator_and_naming_contexts() -> None:
    assert _dc_locator_domain("_ldap._tcp.dc._msdcs.corp.example") == "corp.example"
    assert _dc_locator_domain("_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.corp.example") == "corp.example"
    assert _dc_locator_domain("_ldap._tcp.Default-First-Site-Name._sites.corp.example") == "corp.example"
    assert _dc_locator_domain("_kerberos._tcp.corp.example") == "corp.example"
    assert _dc_locator_domain("_ldap._tcp.DomainDnsZones.corp.example") == "corp.example"
    assert _dc_locator_domain("www.microsoft.com") == ""
    assert _dn_domain("CN=Users,DC=corp,DC=example") == "corp.example"
    assert _dn_domain("DC=ForestDnsZones,DC=corp,DC=example") == "corp.example"
    assert _dn_domain("CN=Schema,CN=Configuration") == ""


def _ntlm_authenticate(domain: str, user: str) -> bytes:
    payload = (domain + user).encode("utf-16le")
    base = 64
    dom = domain.encode("utf-16le")
    usr = user.encode("utf-16le")

    def buf(length: int, offset: int) -> bytes:
        return struct.pack("<HHI", length, length, offset)

    header = (b"NTLMSSP\x00" + struct.pack("<I", 3) + buf(0, base) + buf(0, base)
              + buf(len(dom), base) + buf(len(usr), base + len(dom)) + buf(0, base + len(payload))
              + buf(0, base + len(payload)) + struct.pack("<I", 0x00000001))
    return header + payload


def test_ntlm_bind_names_its_account() -> None:
    token = b"\xa1\x82\x01\x00" + _ntlm_authenticate("CORP", "alice")
    assert ntlm_authenticate_identity(token) == "CORP\\alice"
    assert _sasl_identity(token) == "CORP\\alice (NTLM)"
    assert _sasl_identity(b"\x60\x10NTLMSSP\x00\x01\x00\x00\x00") == ""  # NEGOTIATE: no account yet
    krb = b"\x60\x82\x05\x00\x06\x06\x2b\x06\x01\x05\x05\x02" + b"\x06\x09\x2a\x86\x48\x82\xf7\x12\x01\x02\x02"
    assert _sasl_identity(krb) == "(Kerberos ticket)"


def test_bind_failure_reads_the_ad_sub_code() -> None:
    diagnostic = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563"
    assert _bind_failure(49, diagnostic) == "bad password (52e)"
    assert _bind_failure(49, "... data 775, v4563") == "account locked out (775)"
    assert _bind_failure(49, "") == "invalidCredentials"


def test_sasl_bind_cut_by_the_segment_still_decodes() -> None:
    """A Kerberos bind (AP-REQ with its PAC) runs into the next segment; its
    mechanism is in the first, and the bind was dropped whole."""
    sasl = _tlv(0xA3, _tlv(0x04, b"GSS-SPNEGO") + _tlv(0x04, b"\x60\x82" + b"\x00" * 60, declared=2000),
                declared=2014)
    bind = _tlv(0x60, _int(3) + _tlv(0x04, b"") + sasl, declared=2021)
    message = _tlv(0x30, _int(7) + bind, declared=2026)
    decoded = list(iter_ldap_messages(message))
    assert [(m.op, m.auth, m.message_id, m.truncated) for m in decoded] == [("BindRequest", "sasl:GSS-SPNEGO", 7, True)]


def _nbns_capture(tmp_path, responses):
    """A broadcast NBNS query from 10.0.0.5 for each name, answered as given."""
    pytest = __import__("pytest")
    pytest.importorskip("scapy")
    from scapy.all import IP, UDP, Ether, wrpcap
    from scapy.layers.netbios import NBNSHeader, NBNSQueryRequest, NBNSQueryResponse

    packets = []
    for t, (name, responder) in enumerate(responses):
        query = (Ether(dst="ff:ff:ff:ff:ff:ff") / IP(src="10.0.0.5", dst="10.0.0.255") / UDP(sport=137, dport=137)
                 / NBNSHeader() / NBNSQueryRequest(QUESTION_NAME=name))
        query.time = 1_700_000_000 + t
        packets.append(query)
        if responder:
            answer = (Ether() / IP(src=responder, dst="10.0.0.5") / UDP(sport=137, dport=137)
                      / NBNSHeader(RESPONSE=1, ANCOUNT=1) / NBNSQueryResponse(RR_NAME=name))
            answer.time = query.time + 0.01
            packets.append(answer)
    path = tmp_path / "nbns.pcap"
    wrpcap(str(path), [Ether(bytes(pkt)) for pkt in packets])
    return path


def test_one_host_answering_for_others_is_nbns_poisoning(tmp_path) -> None:
    from pcapper.netbios import analyze_netbios

    poisoned = analyze_netbios(_nbns_capture(tmp_path, [("FILESRV", "10.0.0.66"), ("WPAD", "10.0.0.66")]),
                               show_status=False)
    hits = [a for a in poisoned.anomalies if a.type == "NBNS poisoning"]
    assert len(hits) == 1 and hits[0].severity == "HIGH" and hits[0].src_ip == "10.0.0.66"
    assert "WPAD" in hits[0].details and poisoned.queried_names and not poisoned.observed_users


def test_a_host_answering_for_its_own_name_is_not_poisoning(tmp_path) -> None:
    from pcapper.netbios import analyze_netbios

    normal = analyze_netbios(_nbns_capture(tmp_path, [("FILESRV", "10.0.0.20"), ("PRINTSRV", "10.0.0.30")]),
                             show_status=False)
    assert not [a for a in normal.anomalies if a.type == "NBNS poisoning"]


def test_chromium_probe_names_are_three_random_ones() -> None:
    from pcapper.netbios import chromium_probe_names

    assert chromium_probe_names(["IYTXHJXLFC", "JBQPSXVQBJZY", "NGGPUEXJCCJLEOH"]) == [
        "IYTXHJXLFC", "JBQPSXVQBJZY", "NGGPUEXJCCJLEOH"]
    assert chromium_probe_names(["IYTXHJXLFC", "WPAD"]) == []  # fewer than three
    assert chromium_probe_names(["FILESERVER", "WORKSTATION", "PRINTERS"]) == []  # real names have vowels
