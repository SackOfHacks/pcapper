from __future__ import annotations

from .utils import is_public_ip as _is_public_ip, extract_ascii_strings as _extract_ascii_strings
from .utils import extract_utf16le_strings as _extract_utf16le_strings
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import extract_packet_endpoints, memoize_analysis, safe_float

try:
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    IPv6 = None  # type: ignore


KERBEROS_PORTS = {88, 464}
# A source port equal to a KDC port only identifies the KDC when the other
# side is an ephemeral port; otherwise a flow whose ephemeral source happens
# to be 88 would be reported as a KDC serving some unrelated service.
_EPHEMERAL_MIN = 1024


def _kerberos_roles(
    src_ip: str, dst_ip: str, sport: int, dport: int
) -> tuple[str, str, int] | None:
    """(client_ip, kdc_ip, kdc_port) for a packet, or None if not Kerberos."""
    if dport in KERBEROS_PORTS:
        return src_ip, dst_ip, dport
    if sport in KERBEROS_PORTS and dport >= _EPHEMERAL_MIN:
        return dst_ip, src_ip, sport
    return None

UPN_RE = re.compile(r"\b([A-Za-z0-9._$-]{3,255})@([A-Za-z0-9.-]{3,255})\b")
SPN_RE = re.compile(
    r"\b([A-Za-z0-9._-]{3,255}/[A-Za-z0-9._:-]{3,255})(?:@([A-Za-z0-9.-]{3,255}))?\b"
)
ERR_RE = re.compile(r"\bKDC_ERR_[A-Z0-9_]+\b")
REQ_RE = re.compile(
    r"\b(AS-REQ|AS-REP|TGS-REQ|TGS-REP|KRB_ERROR|S4U2SELF|S4U2PROXY|PA-ENC-TIMESTAMP)\b",
    re.IGNORECASE,
)

# Kerberos message types and error codes are ASN.1 *integers*, not ASCII text,
# so the string regexes above never match real binary Kerberos. The msg-type is
# the outer [APPLICATION n] tag (RFC 4120 §5.4) and KRB-ERROR carries the error
# as an INTEGER. These helpers recover both from the raw payload so the attack
# heuristics (kerberoasting, AS-REP roasting, password spray, pass-the-ticket)
# actually have data to work with.
_KRB_APP_TAGS = {
    0x6A: "AS-REQ",     # [APPLICATION 10]
    0x6B: "AS-REP",     # [APPLICATION 11]
    0x6C: "TGS-REQ",    # [APPLICATION 12]
    0x6D: "TGS-REP",    # [APPLICATION 13]
    0x6E: "AP-REQ",     # [APPLICATION 14]
    0x6F: "AP-REP",     # [APPLICATION 15]
    0x7E: "KRB-ERROR",  # [APPLICATION 30]
}
_KRB_ERROR_CODE_NAMES = {
    6: "KDC_ERR_C_PRINCIPAL_UNKNOWN",
    7: "KDC_ERR_S_PRINCIPAL_UNKNOWN",
    18: "KDC_ERR_CLIENT_REVOKED",
    23: "KDC_ERR_KEY_EXPIRED",
    24: "KDC_ERR_PREAUTH_FAILED",
    25: "KDC_ERR_PREAUTH_REQUIRED",
}


def _krb_der_len_ok(payload: bytes, off: int) -> bool:
    if off + 1 >= len(payload):
        return False
    length_byte = payload[off + 1]
    return length_byte < 0x80 or length_byte in (0x81, 0x82, 0x83, 0x84)


def _krb_msgtype_from_payload(payload: bytes) -> Optional[str]:
    """Kerberos message name from the outer APPLICATION tag, or None.

    On UDP/88 the tag is at offset 0; on TCP/88 a 4-byte length prefix precedes
    it. A plausible DER length byte must follow the tag to avoid false matches.
    """
    if len(payload) < 2:
        return None
    for off in (0, 4):
        if (
            len(payload) > off + 1
            and payload[off] in _KRB_APP_TAGS
            and _krb_der_len_ok(payload, off)
        ):
            return _KRB_APP_TAGS[payload[off]]
    return None


def _krb_error_code_from_payload(payload: bytes) -> Optional[str]:
    """Error name from a KRB-ERROR's error-code field ([6] INTEGER -> A6 03 02 01 cc)."""
    idx = payload.find(b"\xa6\x03\x02\x01")
    if idx >= 0 and idx + 4 < len(payload):
        return _KRB_ERROR_CODE_NAMES.get(payload[idx + 4])
    return None


def _der_len(payload: bytes, pos: int) -> tuple[int, int] | None:
    """(length, offset of first content byte) for the DER length at ``pos``."""
    if pos >= len(payload):
        return None
    first = payload[pos]
    if first < 0x80:
        return first, pos + 1
    count = first & 0x7F
    if count == 0 or count > 2 or pos + 1 + count > len(payload):
        return None
    return int.from_bytes(payload[pos + 1 : pos + 1 + count], "big"), pos + 1 + count


def _der_children(buf: bytes, start: int, end: int):
    """(tag, content start, content end) of each DER element in buf[start:end]."""
    pos = start
    while pos < end:
        item = _der_len(buf, pos + 1)
        if item is None:
            return
        length, content = item
        if content + length > end:
            return
        yield buf[pos], content, content + length
        pos = content + length


def _der_seq(buf: bytes, pos: int, end: int) -> tuple[int, int] | None:
    """(content start, content end) of the SEQUENCE at ``pos``, inside ``end``."""
    if pos >= end or buf[pos] != 0x30:
        return None
    item = _der_len(buf, pos + 1)
    if item is None or item[1] + item[0] > end:
        return None
    return item[1], item[1] + item[0]


def _der_small_int(buf: bytes, start: int, end: int) -> int | None:
    """The INTEGER inside a context tag's content buf[start:end]."""
    if end - start >= 3 and buf[start] == 0x02 and 1 <= buf[start + 1] <= 4 and start + 2 + buf[start + 1] <= end:
        return int.from_bytes(buf[start + 2 : start + 2 + buf[start + 1]], "big", signed=True)
    return None


def _krb_ticket_info(payload: bytes) -> tuple[int, str] | None:
    """(etype, service name) of the first Ticket in a KDC-REP: the encryption
    the KDC issued it under and the principal it is for ("MSSQLSvc/db01:1433").
    A Ticket is [APPLICATION 1] SEQUENCE { tkt-vno [0] 5, realm [1], sname [2],
    enc-part [3] EncryptedData { etype [0] ... } }; tkt-vno 5 anchors it."""
    idx = payload.find(b"\x61")
    while idx >= 0:
        app = _der_len(payload, idx + 1)
        if app is not None and app[1] + app[0] <= len(payload):
            seq = _der_seq(payload, app[1], app[1] + app[0])
            if seq is not None:
                fields = {tag: (c0, c1) for tag, c0, c1 in _der_children(payload, seq[0], seq[1])}
                vno = fields.get(0xA0)
                if vno is not None and _der_small_int(payload, *vno) == 5 and 0xA3 in fields:
                    etype = None
                    enc = _der_seq(payload, fields[0xA3][0], fields[0xA3][1])
                    if enc is not None:
                        for tag, c0, c1 in _der_children(payload, *enc):
                            if tag == 0xA0:
                                etype = _der_small_int(payload, c0, c1)
                                break
                    name = ""
                    sname = _der_seq(payload, *fields[0xA2]) if 0xA2 in fields else None
                    if sname is not None:
                        for tag, c0, c1 in _der_children(payload, *sname):
                            strings = _der_seq(payload, c0, c1) if tag == 0xA1 else None
                            if strings is not None:
                                name = "/".join(payload[d0:d1].decode("latin-1", "ignore")
                                                for t, d0, d1 in _der_children(payload, *strings) if t == 0x1B)
                    if etype is not None:
                        return etype, name
        idx = payload.find(b"\x61", idx + 1)
    return None


def _kdc_rep_enc_etype(payload: bytes) -> int | None:
    """etype of a KDC-REP's enc-part [6]: the part sealed with the client's
    key, which an AS-REP roast cracks (not the ticket's, which is the
    service's). AS-REP is [APPLICATION 11], TGS-REP [APPLICATION 13]:
    SEQUENCE { pvno [0] 5, msg-type [1], ..., ticket [5], enc-part [6] }."""
    for app_tag, msg_type in ((0x6B, 11), (0x6D, 13)):
        idx = payload.find(bytes([app_tag]))
        while idx >= 0:
            app = _der_len(payload, idx + 1)
            if app is not None and app[1] + app[0] <= len(payload):
                seq = _der_seq(payload, app[1], app[1] + app[0])
                if seq is not None:
                    fields = {tag: (c0, c1) for tag, c0, c1 in _der_children(payload, seq[0], seq[1])}
                    if (0xA0 in fields and 0xA1 in fields and 0xA6 in fields
                            and _der_small_int(payload, *fields[0xA0]) == 5
                            and _der_small_int(payload, *fields[0xA1]) == msg_type):
                        enc = _der_seq(payload, *fields[0xA6])
                        if enc is not None:
                            for tag, c0, c1 in _der_children(payload, *enc):
                                if tag == 0xA0:
                                    return _der_small_int(payload, c0, c1)
            idx = payload.find(bytes([app_tag]), idx + 1)
    return None


# hashcat's mode for an AS-REP by its enc-part etype (AES since hashcat
# 7.0.0: module_32100/module_32200). 18200 rejects an AES reply outright.
_ASREP_HASHCAT_MODES = {23: (18200, "RC4"), 17: (32100, "AES128"), 18: (32200, "AES256")}


def asrep_crack_hint(etypes: Counter) -> str:
    """The hashcat mode(s) for the AS-REPs seen, by their etype."""
    known = [(e, n) for e, n in etypes.most_common() if e in _ASREP_HASHCAT_MODES]
    if not known:
        return "hashcat -m 18200 for RC4, -m 32100/32200 for AES128/AES256"
    return "hashcat " + ", ".join(f"-m {_ASREP_HASHCAT_MODES[e][0]} ({_ASREP_HASHCAT_MODES[e][1]})" for e, _ in known)


# PrincipalName ::= SEQUENCE { name-type [0] Int32, name-string [1] SEQUENCE OF
# KerberosString }. The names on the wire are *separate* GeneralStrings
# ("HTTP", "web01.corp.example"), never the "HTTP/web01.corp.example" text the
# SPN regex expects, so the regexes below only ever matched captures of tool
# output. The walker below is what actually recovers cname/sname from real
# AS-REQ/TGS-REQ/AS-REP/TGS-REP/KRB-ERROR PDUs. name-type 1 = user principal,
# 2 = service instance (SPN, krbtgt/REALM), 3 = host, 10 = enterprise (UPN).
_PRINCIPAL_ANCHOR = b"\xa0\x03\x02\x01"


def _krb_principal_names(payload: bytes) -> list[tuple[int, list[str]]]:
    """Every PrincipalName in a Kerberos PDU as (name-type, components)."""
    out: list[tuple[int, list[str]]] = []
    n = len(payload)
    start = 0
    while True:
        idx = payload.find(_PRINCIPAL_ANCHOR, start)
        if idx < 0:
            break
        start = idx + 1
        if idx + 6 > n or payload[idx + 5] != 0xA1:
            continue
        name_type = payload[idx + 4]
        outer = _der_len(payload, idx + 6)
        if outer is None:
            continue
        _outer_len, seq_pos = outer
        if seq_pos >= n or payload[seq_pos] != 0x30:
            continue
        seq = _der_len(payload, seq_pos + 1)
        if seq is None:
            continue
        seq_len, pos = seq
        end = min(n, pos + seq_len)
        components: list[str] = []
        ok = True
        while pos < end:
            if payload[pos] != 0x1B:
                ok = False
                break
            item = _der_len(payload, pos + 1)
            if item is None:
                ok = False
                break
            item_len, val_pos = item
            if val_pos + item_len > end or item_len == 0:
                ok = False
                break
            components.append(
                payload[val_pos : val_pos + item_len].decode("latin-1", errors="ignore")
            )
            pos = val_pos + item_len
        if ok and components:
            out.append((name_type, components))
    return out


# Realm ::= KerberosString carried as a tagged field: KDC-REQ-BODY realm [2],
# AS-REP/TGS-REP crealm [3], Ticket realm [1], KRB-ERROR crealm [7] / realm [9].
_REALM_TAGS = {0xA1, 0xA2, 0xA3, 0xA7, 0xA9}


def _krb_realms(payload: bytes) -> list[str]:
    """Realm strings in a Kerberos PDU, in wire order, plausibility-filtered."""
    out: list[str] = []
    n = len(payload)
    idx = payload.find(b"\x1b", 0)
    while 0 <= idx < n - 1:
        item = _der_len(payload, idx + 1)
        if item is not None:
            length, val_pos = item
            # ETYPE-INFO2's salt [1] (REALM + "host" + FQDN for a computer)
            # shares the Ticket realm's [1] tag; it follows an etype [0]
            # INTEGER, where a Ticket's realm follows tkt-vno [0] 5.
            is_salt = (
                idx >= 7
                and payload[idx - 2] == 0xA1
                and payload[idx - 7 : idx - 3] == b"\xa0\x03\x02\x01"
                and payload[idx - 3] != 0x05
            )
            if (
                2 <= length < 0x80
                and idx >= 2
                and payload[idx - 2] in _REALM_TAGS
                and payload[idx - 1] == length + 2
                and val_pos + length <= n
                and not is_salt
            ):
                realm = _normalize_realm(
                    payload[val_pos : val_pos + length].decode("latin-1", errors="ignore")
                )
                if _is_plausible_realm(realm) and realm not in out:
                    out.append(realm)
        idx = payload.find(b"\x1b", idx + 1)
    return out


# PA-DATA padata-type [1] Int32 values that prove the client pre-authenticated:
# 2 PA-ENC-TIMESTAMP, 16 PA-PK-AS-REQ (PKINIT), 138 PA-ENCRYPTED-CHALLENGE (FAST).
# PA-PAC-REQUEST (128) is in every Windows AS-REQ, including the first one
# sent without pre-authentication, so it must not count.
_PREAUTH_MARKERS = (
    b"\xa1\x03\x02\x01\x02",
    b"\xa1\x03\x02\x01\x10",
    b"\xa1\x04\x02\x02\x00\x8a",
)


def _krb_preauth_present(payload: bytes) -> bool:
    return any(marker in payload for marker in _PREAUTH_MARKERS)


# ATT&CK technique of each Kerberos attack row.
_ATTACK_TECHNIQUES = {
    "Kerberoasting (TGS ticket harvesting)": "T1558.003 Kerberoasting",
    "AS-REP roasting": "T1558.004 AS-REP Roasting",
    "Password spray / brute-force": "T1110.003 Password Spraying",
    "Delegation abuse (S4U)": "T1558 Steal or Forge Kerberos Tickets",
    "Ticket forgery / pass-the-ticket": "T1550.003 Pass the Ticket",
    "User/service enumeration via KDC errors": "T1087.002 Domain Account",
    "Cross-realm spray/anomalous realm targeting": "T1110.003 Password Spraying",
}

# RFC 3961/4120 + Microsoft etype numbers. AES (17/18) is the modern default;
# RC4-HMAC (23/24) and the single-DES types (1/2/3) are crackable offline and a
# client that requests *only* those is downgrading — the kerberoast / AS-REP
# roast signature (Rubeus, Impacket, etc. force RC4 to harvest crackable tickets).
_KRB_ETYPE_NAMES = {
    1: "des-cbc-crc",
    2: "des-cbc-md4",
    3: "des-cbc-md5",
    16: "des3-cbc-sha1",
    17: "aes128-cts-hmac-sha1",
    18: "aes256-cts-hmac-sha1",
    19: "aes128-cts-hmac-sha256",
    20: "aes256-cts-hmac-sha384",
    23: "rc4-hmac",
    24: "rc4-hmac-exp",
    25: "camellia128-cts-cmac",
    26: "camellia256-cts-cmac",
}
_KRB_WEAK_ETYPES = {1, 2, 3, 23, 24}  # single-DES + RC4: crackable offline
_KRB_STRONG_ETYPES = {16, 17, 18, 19, 20, 25, 26}  # AES / 3DES / Camellia


def _krb_reqbody_etypes(payload: bytes) -> list[int]:
    """Encryption types a KDC-REQ offers, from the req-body [8] etype list.

    DER for the field is ``A8 ll 30 ll (02 ll ee...)+`` ([8] SEQUENCE OF Int32).
    Each element is a DER INTEGER of variable length — Windows lists the AES/RC4
    etypes as one-byte values but also Microsoft-proprietary negative etypes as
    two-byte values (e.g. ``02 02 FF 7B`` = -133), so a fixed 1-byte assumption
    drops the whole list. The whole SEQUENCE is parsed as INTEGER TLVs that must
    exactly fill it, which keeps the ``A8`` anchor unambiguous against unrelated
    context tags. Returns the (signed) etypes in request/preference order, or
    ``[]`` if no valid etype SEQUENCE is found.
    """
    n = len(payload)
    for idx in range(n - 5):
        if (
            payload[idx] == 0xA8
            and payload[idx + 2] == 0x30
            and payload[idx + 4] == 0x02
        ):
            seq_len = payload[idx + 3]
            seq_start = idx + 4
            seq_end = seq_start + seq_len
            if seq_len == 0 or seq_end > n:
                continue
            etypes: list[int] = []
            ok = True
            pos = seq_start
            while pos < seq_end:
                if (
                    pos + 1 >= seq_end
                    or payload[pos] != 0x02
                ):  # every element must be a complete INTEGER TLV
                    ok = False
                    break
                int_len = payload[pos + 1]
                val_start = pos + 2
                val_end = val_start + int_len
                if int_len == 0 or int_len > 4 or val_end > seq_end:
                    ok = False
                    break
                etypes.append(
                    int.from_bytes(payload[val_start:val_end], "big", signed=True)
                )
                pos = val_end
            if ok and pos == seq_end and etypes:
                return etypes
    return []

CNAME_SUFFIXES = (
    ".local",
    ".lan",
    ".corp",
    ".internal",
    ".intra",
    ".private",
    ".home",
    ".lab",
    ".test",
    ".example",
    ".com",
    ".net",
    ".org",
    ".edu",
    ".gov",
    ".mil",
    ".int",
    ".co.uk",
    ".org.uk",
    ".gov.uk",
    ".ac.uk",
)
CNAME_USER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._$-]{2,63}$")
_ARTIFACT_TOKEN_RE = re.compile(r"^[A-Za-z0-9@._:/$-]{4,200}$")
_REALM_TOKEN_RE = re.compile(r"^[A-Za-z0-9.-]{3,128}$")
_PRINCIPAL_LOCAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{2,63}$")
_SPN_SERVICE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,31}$")
_SPN_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$")
_KNOWN_SPN_SERVICES = {
    "HOST",
    "CIFS",
    "HTTP",
    "LDAP",
    "MSSQLSVC",
    "RPCSS",
    "WSMAN",
    "TERMSRV",
    "DNS",
    "NFS",
    "FTP",
    "SMTP",
    "IMAP",
    "POP",
    "RPC",
    "GC",
    "KADMIN",
    "KPASSWD",
    "RESTRICTEDKRBHOST",
    "KRBTGT",
}
_KERBEROS_TEXT_MARKERS = (
    "krb",
    "kdc_err_",
    "as-req",
    "as-rep",
    "tgs-req",
    "tgs-rep",
    "s4u2self",
    "s4u2proxy",
    "pa-enc-timestamp",
    "krbtgt",
)


def _clean_identity_token(value: str) -> str:
    text = str(value or "").strip()
    text = text.strip(" \t\r\n\"'`[]{}()<>,;:!|&*?^%")
    return text


def _normalize_realm(value: str) -> str:
    return _clean_identity_token(value).upper()


def _is_plausible_realm(value: str) -> bool:
    realm = _normalize_realm(value)
    if not realm or not _REALM_TOKEN_RE.fullmatch(realm):
        return False
    if not realm[0].isalnum() or not realm[-1].isalnum():
        return False
    if sum(1 for ch in realm if ch.isalpha()) < 3:
        return False
    if ".." in realm or "--" in realm:
        return False
    if "." in realm:
        labels = realm.split(".")
        if len(labels) < 2:
            return False
        for label in labels:
            if len(label) < 2 or not re.fullmatch(r"[A-Z0-9-]+", label):
                return False
            if label[0] == "-" or label[-1] == "-":
                return False
            if label.isdigit():
                return False
        return True
    if len(realm) < 5:
        return False
    return realm == realm.upper() and re.fullmatch(r"[A-Z0-9-]+", realm) is not None


def _normalize_principal_local(value: str) -> str:
    return _clean_identity_token(value)


def _is_plausible_principal_local(value: str) -> bool:
    local = _normalize_principal_local(value)
    if not local or not _PRINCIPAL_LOCAL_RE.fullmatch(local):
        return False
    if local.isdigit():
        return False
    if sum(1 for ch in local if ch.isalpha()) < 2:
        return False
    if local.count(".") > 3:
        return False
    return True


def _normalize_spn(value: str) -> str:
    return _clean_identity_token(value)


def _is_plausible_spn(value: str) -> bool:
    spn = _normalize_spn(value)
    if "/" not in spn:
        return False
    service, host_part = spn.split("/", 1)
    host_only = host_part.split("@", 1)[0].split(":", 1)[0]
    if not _SPN_SERVICE_RE.fullmatch(service):
        return False
    if not _SPN_HOST_RE.fullmatch(host_only):
        return False
    if host_only.count(".") > 6:
        return False
    if sum(1 for ch in host_only if ch.isalpha()) < 2:
        return False
    service_upper = service.upper()
    if (
        "." not in host_only
        and "-" not in host_only
        and service_upper not in _KNOWN_SPN_SERVICES
    ):
        if len(host_only) < 8:
            return False
    return True


def _is_useful_kerberos_artifact(value: str) -> bool:
    text = _clean_identity_token(value)
    if len(text) < 4:
        return False
    if not _ARTIFACT_TOKEN_RE.fullmatch(text):
        return False
    lower = text.lower()
    if any(marker in lower for marker in _KERBEROS_TEXT_MARKERS):
        return True
    if UPN_RE.search(text):
        return True
    if SPN_RE.search(text):
        return True
    if "." in text and sum(1 for ch in text if ch.isalpha()) >= 4:
        return True
    return False


def _artifact_sort_key(value: str) -> tuple[int, int, int, str]:
    text = str(value)
    lower = text.lower()
    marker_rank = 0 if any(marker in lower for marker in _KERBEROS_TEXT_MARKERS) else 1
    identity_rank = 0 if ("@" in text or "/" in text or "." in text) else 1
    return (marker_rank, identity_rank, -len(text), text)


def _split_cname_concat(value: str) -> Optional[tuple[str, str]]:
    text = _clean_identity_token(value)
    if len(text) < 6 or "@" in text or "\\" in text:
        return None
    lower = text.lower()
    best: tuple[int, str, str] | None = None
    for suffix in CNAME_SUFFIXES:
        start = 0
        while True:
            idx = lower.find(suffix, start)
            if idx == -1:
                break
            end = idx + len(suffix)
            if end >= len(text):
                start = idx + 1
                continue
            realm = text[:end]
            user = text[end:]
            user = _normalize_principal_local(user)
            realm = _normalize_realm(realm)
            if not CNAME_USER_RE.fullmatch(user):
                start = idx + 1
                continue
            if realm.count(".") < 1:
                start = idx + 1
                continue
            if not _is_plausible_realm(realm):
                start = idx + 1
                continue
            if not _is_plausible_principal_local(user):
                start = idx + 1
                continue
            score = 0
            if user.islower():
                score += 3
            if user.isalpha():
                score += 1
            if "." not in user:
                score += 2
            if realm.isupper():
                score += 2
            if any(ch.isdigit() for ch in user):
                score -= 1
            if (
                best is None
                or score > best[0]
                or (score == best[0] and len(realm) > len(best[1]))
            ):
                best = (score, realm, user)
            start = idx + 1
    if not best:
        return None
    return best[2], best[1]


@dataclass(frozen=True)
class KerberosConversation:
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    packets: int


@dataclass(frozen=True)
class KerberosAnalysis:
    path: Path
    duration: float
    first_seen: Optional[float]
    last_seen: Optional[float]
    total_packets: int
    servers: Counter[str]
    clients: Counter[str]
    service_counts: Counter[str]
    request_types: Counter[str]
    error_codes: Counter[str]
    realms: Counter[str]
    principals: Counter[str]
    spns: Counter[str]
    conversations: List[KerberosConversation]
    session_stats: Dict[str, int]
    tcp_packets: int
    udp_packets: int
    public_endpoints: Counter[str]
    suspicious_attributes: Counter[str]
    bind_bursts: Counter[str]
    principal_evidence: List[Dict[str, object]]
    artifacts: List[str]
    anomalies: List[str]
    detections: List[Dict[str, object]]
    errors: List[str]
    deterministic_checks: Dict[str, List[str]] = field(default_factory=dict)
    attack_matrix: List[Dict[str, str]] = field(default_factory=list)
    etype_counts: Counter[int] = field(default_factory=Counter)
    # What the KDC issued: tickets by their enc-part etype, and per client the
    # service tickets it received under RC4/DES (crackable: a Kerberoast).
    ticket_etype_counts: Counter[int] = field(default_factory=Counter)
    weak_service_tickets: dict[str, dict[str, int]] = field(default_factory=dict)
    # Accounts whose AS-REP answered an AS-REQ without pre-authentication:
    # {"account", "client", "server", "ts"}. Their encrypted part is
    # offline-guessable, so --creds lists them with the other exposures.
    asrep_roastable: List[Dict[str, object]] = field(default_factory=list)


def _build_kerberos_attack_overview(
    *,
    request_types: Counter[str],
    error_codes: Counter[str],
    spns: Counter[str],
    public_endpoints: Counter[str],
    bind_bursts: Counter[str],
    request_types_by_client: dict[str, Counter[str]],
    spns_by_client: dict[str, set[str]],
    realms_by_client: dict[str, set[str]],
    error_by_client: dict[str, Counter[str]],
    asrep_without_preauth: Counter[str] | None = None,
    asrep_roastable_accounts: set[str] | None = None,
    weak_etype_clients: set[str] | None = None,
) -> tuple[Dict[str, List[str]], List[Dict[str, str]]]:
    checks: Dict[str, List[str]] = {
        "kerberoasting": [],
        "asrep_roasting": [],
        "password_spray_bruteforce": [],
        "delegation_abuse": [],
        "ticket_forgery_ptt": [],
        "user_enumeration": [],
        "public_kdc_exposure": [],
        "cross_realm_or_realm_spray": [],
        "kdc_error_saturation": [],
    }
    matrix: List[Dict[str, str]] = []

    def _status_row(attack: str, status: str, severity: str, evidence: str, clients: object = None) -> None:
        row: Dict[str, object] = {
            "attack": attack,
            "status": status,
            "severity": severity,
            "evidence": evidence,
        }
        if clients:
            row["clients"] = list(clients)
        matrix.append(row)  # type: ignore[arg-type]

    tgs_req = int(request_types.get("TGS-REQ", 0))
    unique_spn = len(spns)
    kerberoast_clients: list[str] = []
    roast_ips: Counter[str] = Counter()
    for client_ip, reqs in request_types_by_client.items():
        client_tgs = int(reqs.get("TGS-REQ", 0))
        client_spns = len(spns_by_client.get(client_ip, set()))
        if client_tgs >= 20 and client_spns >= 8:
            kerberoast_clients.append(
                f"{client_ip}(tgs={client_tgs},spn={client_spns})"
            )
            roast_ips[client_ip] = client_tgs
    downgraded = sorted(ip for ip in roast_ips if ip in (weak_etype_clients or set()))
    if (tgs_req >= 50 and unique_spn >= 15) or kerberoast_clients:
        checks["kerberoasting"].append(f"TGS-REQ={tgs_req}, unique SPNs={unique_spn}")
        if kerberoast_clients:
            checks["kerberoasting"].append(
                f"Top clients: {', '.join(kerberoast_clients[:5])}"
            )
        if downgraded:
            checks["kerberoasting"].append(f"RC4/DES-only requests from: {', '.join(downgraded[:5])}")
        _status_row(
            "Kerberoasting (TGS ticket harvesting)",
            "suspicious" if downgraded else "watch",
            "high" if downgraded else "warning",
            "; ".join(checks["kerberoasting"])
            or f"TGS-REQ={tgs_req}, unique SPNs={unique_spn}",
            clients=roast_ips.most_common(3),
        )
    elif tgs_req >= 15 and unique_spn >= 8:
        checks["kerberoasting"].append(f"TGS-REQ={tgs_req}, unique SPNs={unique_spn}")
        _status_row(
            "Kerberoasting (TGS ticket harvesting)",
            "watch",
            "warning",
            checks["kerberoasting"][0],
        )
    else:
        _status_row(
            "Kerberoasting (TGS ticket harvesting)",
            "not observed",
            "info",
            f"TGS-REQ={tgs_req}, unique SPNs={unique_spn}",
        )

    # AS-REP roasting is an AS-REP issued for an AS-REQ that carried no
    # pre-authentication: the KDC hands out an encrypted blob for an account
    # with "Do not require Kerberos preauthentication" set, and that blob is
    # crackable offline. The evidence is therefore the AS-REQ/AS-REP pairing,
    # not the AS-REP count — a normal domain logon produces an AS-REP too.
    as_rep = int(request_types.get("AS-REP", 0))
    as_req = int(request_types.get("AS-REQ", 0))
    preauth_required = int(error_codes.get("KDC_ERR_PREAUTH_REQUIRED", 0))
    no_preauth = asrep_without_preauth or Counter()
    no_preauth_total = int(sum(no_preauth.values()))
    roastable = sorted(asrep_roastable_accounts or set())
    if no_preauth_total:
        checks["asrep_roasting"].append(
            f"AS-REP issued without pre-authentication={no_preauth_total} "
            f"(accounts={len(roastable)})"
        )
        if roastable:
            checks["asrep_roasting"].append(
                f"Roastable accounts: {', '.join(roastable[:5])}"
            )
        checks["asrep_roasting"].append(
            "Requesting clients: "
            + ", ".join(f"{ip}({count})" for ip, count in no_preauth.most_common(5))
        )
        severe = no_preauth_total >= 5 or len(roastable) >= 3
        _status_row(
            "AS-REP roasting",
            "suspicious" if severe else "watch",
            "high" if severe else "warning",
            "; ".join(checks["asrep_roasting"]),
        )
    elif as_req == 0 and as_rep >= 10 and preauth_required == 0:
        # One-directional capture: replies without the requests that would
        # prove or disprove pre-authentication.
        checks["asrep_roasting"].append(
            f"AS-REP={as_rep} with no AS-REQ visible (one-directional capture)"
        )
        _status_row("AS-REP roasting", "watch", "warning", checks["asrep_roasting"][0])
    else:
        _status_row(
            "AS-REP roasting",
            "not observed",
            "info",
            f"AS-REP={as_rep}, without pre-auth=0, KDC_ERR_PREAUTH_REQUIRED={preauth_required}",
        )

    preauth_failed = int(error_codes.get("KDC_ERR_PREAUTH_FAILED", 0))
    peak_burst = int(max(bind_bursts.values()) if bind_bursts else 0)
    spray_clients = [
        f"{client_ip}({int(codes.get('KDC_ERR_PREAUTH_FAILED', 0))})"
        for client_ip, codes in error_by_client.items()
        if int(codes.get("KDC_ERR_PREAUTH_FAILED", 0)) >= 10
    ]
    failing = Counter({
        client_ip: int(codes.get("KDC_ERR_PREAUTH_FAILED", 0))
        for client_ip, codes in error_by_client.items()
        if int(codes.get("KDC_ERR_PREAUTH_FAILED", 0))
    })
    if preauth_failed >= 30 or len(spray_clients) >= 2 or (peak_burst >= 20 and preauth_failed >= 10):
        checks["password_spray_bruteforce"].append(
            f"Preauth failures={preauth_failed}, peak AS/TGS req/min={peak_burst}"
        )
        if spray_clients:
            checks["password_spray_bruteforce"].append(
                f"Top clients: {', '.join(spray_clients[:5])}"
            )
        _status_row(
            "Password spray / brute-force",
            "suspicious",
            "high",
            "; ".join(checks["password_spray_bruteforce"]),
            clients=failing.most_common(3),
        )
    elif preauth_failed >= 10:
        checks["password_spray_bruteforce"].append(
            f"Preauth failures elevated ({preauth_failed})"
        )
        _status_row(
            "Password spray / brute-force",
            "watch",
            "warning",
            checks["password_spray_bruteforce"][0],
            clients=failing.most_common(3),
        )
    else:
        _status_row(
            "Password spray / brute-force",
            "not observed",
            "info",
            f"KDC_ERR_PREAUTH_FAILED={preauth_failed}, peak/min={peak_burst}",
        )

    s4u2self = int(request_types.get("S4U2SELF", 0))
    s4u2proxy = int(request_types.get("S4U2PROXY", 0))
    s4u_total = s4u2self + s4u2proxy
    if s4u_total >= 10:
        checks["delegation_abuse"].append(f"S4U2SELF={s4u2self}, S4U2PROXY={s4u2proxy}")
        _status_row(
            "Delegation abuse (S4U)",
            "suspicious",
            "high",
            checks["delegation_abuse"][0],
        )
    elif s4u_total > 0:
        checks["delegation_abuse"].append(f"S4U2SELF={s4u2self}, S4U2PROXY={s4u2proxy}")
        _status_row(
            "Delegation abuse (S4U)", "watch", "warning", checks["delegation_abuse"][0]
        )
    else:
        _status_row(
            "Delegation abuse (S4U)",
            "not observed",
            "info",
            "No S4U2Self/S4U2Proxy observed",
        )

    krbtgt_hits = int(spns.get("krbtgt", 0))
    tgs_rep = int(request_types.get("TGS-REP", 0))
    as_req = int(request_types.get("AS-REQ", 0))
    ptt_like_clients: list[str] = []
    for client_ip, reqs in request_types_by_client.items():
        client_tgs = int(reqs.get("TGS-REQ", 0))
        client_as = int(reqs.get("AS-REQ", 0))
        if client_tgs >= 20 and client_as <= 2:
            ptt_like_clients.append(f"{client_ip}(tgs={client_tgs},as={client_as})")
    if krbtgt_hits > 0 and tgs_rep >= 20 and as_req <= max(2, tgs_rep // 20):
        checks["ticket_forgery_ptt"].append(
            f"krbtgt={krbtgt_hits}, TGS-REP={tgs_rep}, AS-REQ={as_req}"
        )
    if ptt_like_clients:
        checks["ticket_forgery_ptt"].append(
            f"TGS-heavy clients: {', '.join(ptt_like_clients[:5])}"
        )
    if checks["ticket_forgery_ptt"]:
        severity = "high" if krbtgt_hits > 0 else "warning"
        _status_row(
            "Ticket forgery / pass-the-ticket",
            "suspicious" if severity == "high" else "watch",
            severity,
            "; ".join(checks["ticket_forgery_ptt"]),
        )
    else:
        _status_row(
            "Ticket forgery / pass-the-ticket",
            "not observed",
            "info",
            f"krbtgt={krbtgt_hits}, TGS-REP={tgs_rep}, AS-REQ={as_req}",
        )

    unknown_user_errors = int(error_codes.get("KDC_ERR_C_PRINCIPAL_UNKNOWN", 0))
    unknown_service_errors = int(error_codes.get("KDC_ERR_S_PRINCIPAL_UNKNOWN", 0))
    enum_total = unknown_user_errors + unknown_service_errors
    enum_clients = [
        f"{client_ip}({int(codes.get('KDC_ERR_C_PRINCIPAL_UNKNOWN', 0) + codes.get('KDC_ERR_S_PRINCIPAL_UNKNOWN', 0))})"
        for client_ip, codes in error_by_client.items()
        if int(
            codes.get("KDC_ERR_C_PRINCIPAL_UNKNOWN", 0)
            + codes.get("KDC_ERR_S_PRINCIPAL_UNKNOWN", 0)
        )
        >= 10
    ]
    if enum_total >= 20:
        checks["user_enumeration"].append(
            f"Unknown principal errors user={unknown_user_errors}, service={unknown_service_errors}"
        )
        if enum_clients:
            checks["user_enumeration"].append(
                f"Top clients: {', '.join(enum_clients[:5])}"
            )
        _status_row(
            "User/service enumeration via KDC errors",
            "suspicious",
            "warning",
            "; ".join(checks["user_enumeration"]),
        )
    else:
        _status_row(
            "User/service enumeration via KDC errors",
            "not observed",
            "info",
            f"KDC_ERR_C_PRINCIPAL_UNKNOWN={unknown_user_errors}, KDC_ERR_S_PRINCIPAL_UNKNOWN={unknown_service_errors}",
        )

    if public_endpoints:
        checks["public_kdc_exposure"].append(
            f"Public Kerberos endpoints: {', '.join(ip for ip, _ in public_endpoints.most_common(5))}"
        )
        _status_row(
            "Kerberos over public network exposure",
            "suspicious",
            "high",
            checks["public_kdc_exposure"][0],
        )
    else:
        _status_row(
            "Kerberos over public network exposure",
            "not observed",
            "info",
            "No public Kerberos endpoints observed",
        )

    realm_spray_clients: list[str] = []
    for client_ip, realms_seen in realms_by_client.items():
        as_req_client = int(
            request_types_by_client.get(client_ip, Counter()).get("AS-REQ", 0)
        )
        if as_req_client >= 20 and len(realms_seen) >= 4:
            realm_spray_clients.append(
                f"{client_ip}(as-req={as_req_client},realms={len(realms_seen)})"
            )
    if realm_spray_clients:
        checks["cross_realm_or_realm_spray"].append(
            f"Clients spanning many realms: {', '.join(realm_spray_clients[:5])}"
        )
        _status_row(
            "Cross-realm spray/anomalous realm targeting",
            "watch",
            "warning",
            checks["cross_realm_or_realm_spray"][0],
        )
    else:
        _status_row(
            "Cross-realm spray/anomalous realm targeting",
            "not observed",
            "info",
            "No high-volume multi-realm spray pattern observed",
        )

    kdc_error_total = sum(int(v) for v in error_codes.values())
    auth_req_total = int(request_types.get("AS-REQ", 0)) + int(
        request_types.get("TGS-REQ", 0)
    )
    ratio = (
        (float(kdc_error_total) / float(auth_req_total)) if auth_req_total > 0 else 0.0
    )
    if kdc_error_total >= 40 and ratio >= 0.35:
        checks["kdc_error_saturation"].append(
            f"KDC error saturation errors={kdc_error_total} auth_requests={auth_req_total} ratio={ratio:.2f}"
        )
        _status_row(
            "KDC error saturation",
            "suspicious",
            "warning",
            checks["kdc_error_saturation"][0],
        )
    elif kdc_error_total >= 20 and ratio >= 0.20:
        checks["kdc_error_saturation"].append(
            f"Elevated KDC error ratio errors={kdc_error_total} auth_requests={auth_req_total} ratio={ratio:.2f}"
        )
        _status_row(
            "KDC error saturation",
            "watch",
            "warning",
            checks["kdc_error_saturation"][0],
        )
    else:
        _status_row(
            "KDC error saturation",
            "not observed",
            "info",
            f"errors={kdc_error_total}, auth_requests={auth_req_total}, ratio={ratio:.2f}",
        )

    return checks, matrix


@memoize_analysis
def analyze_kerberos(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> KerberosAnalysis:
    errors: List[str] = []
    detections: List[Dict[str, object]] = []
    anomalies: List[str] = []

    total_packets = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    servers = Counter()
    clients = Counter()
    service_counts = Counter()
    request_types = Counter()
    error_codes = Counter()
    realms = Counter()
    principals = Counter()
    spns = Counter()
    artifacts: set[str] = set()
    public_endpoints = Counter()
    convos: Dict[Tuple[str, str, int, str], int] = defaultdict(int)
    tcp_packets = 0
    udp_packets = 0
    bind_buckets: Dict[Tuple[str, int], int] = defaultdict(int)
    suspicious_attributes = Counter()
    principal_evidence: List[Dict[str, object]] = []
    principal_seen: set[tuple[str, str, int, str, str]] = set()
    request_types_by_client: dict[str, Counter[str]] = defaultdict(Counter)
    spns_by_client: dict[str, set[str]] = defaultdict(set)
    realms_by_client: dict[str, set[str]] = defaultdict(set)
    error_by_client: dict[str, Counter[str]] = defaultdict(Counter)
    der_realms: set[str] = set()  # realms the DER parse read: exact
    etype_counts: Counter[int] = Counter()  # encryption types offered across all KDC-REQs
    ticket_etype_counts: Counter[int] = Counter()  # encryption tickets were issued under
    weak_service_tickets: dict[str, Counter[str]] = defaultdict(Counter)  # client -> RC4/DES service tickets
    weak_only_etype_clients: Dict[str, list[int]] = {}  # client -> RC4/DES-only request list
    # (client, kdc) -> whether the last AS-REQ carried pre-authentication data;
    # an AS-REP answering a False entry is a roastable ticket hand-out.
    last_asreq_preauth: Dict[Tuple[str, str], bool] = {}
    asrep_without_preauth: Counter[str] = Counter()
    asrep_roastable_accounts: set[str] = set()
    asrep_roastable: List[Dict[str, object]] = []
    asrep_enc_etypes: Counter[int] = Counter()

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total_packets += 1
        src_ip, dst_ip = extract_packet_endpoints(pkt)
        if not src_ip or not dst_ip:
            continue

        if type(pkt) is LitePacket:
            # Only Kerberos-port traffic goes further. The ports are those of
            # the record's first TCP header (TCP is looked at first, whatever
            # scapy builds behind it), else of its only UDP header.
            l4 = pkt.lite_ports()
            if l4 is None:
                continue
            if l4 is not UNSUPPORTED and _kerberos_roles(src_ip, dst_ip, l4[1], l4[2]) is None:
                continue
            pkt = pkt.materialize()

        payload = b""
        proto = None
        roles = None
        if TCP is not None and pkt.haslayer(TCP):  # type: ignore[truthy-bool]
            tcp_layer = pkt[TCP]  # type: ignore[index]
            sport = int(getattr(tcp_layer, "sport", 0) or 0)
            dport = int(getattr(tcp_layer, "dport", 0) or 0)
            roles = _kerberos_roles(src_ip, dst_ip, sport, dport)
            if roles is not None:
                proto = "TCP"
                tcp_packets += 1
                payload = bytes(getattr(tcp_layer, "payload", b""))
        elif UDP is not None and pkt.haslayer(UDP):  # type: ignore[truthy-bool]
            udp_layer = pkt[UDP]  # type: ignore[index]
            sport = int(getattr(udp_layer, "sport", 0) or 0)
            dport = int(getattr(udp_layer, "dport", 0) or 0)
            roles = _kerberos_roles(src_ip, dst_ip, sport, dport)
            if roles is not None:
                proto = "UDP"
                udp_packets += 1
                payload = bytes(getattr(udp_layer, "payload", b""))

        if proto is None or roles is None:
            continue

        # The report window spans Kerberos traffic, not every packet in scope.
        ts = safe_float(getattr(pkt, "time", None))
        if ts is not None:
            if first_seen is None or ts < first_seen:
                first_seen = ts
            if last_seen is None or ts > last_seen:
                last_seen = ts

        # Roles come from the KDC port, not from packet direction: a KDC reply
        # is still the KDC's traffic and must be attributed to the client that
        # asked, otherwise every spray/enumeration check names the KDC itself.
        client_ip, server_ip, server_port = roles
        servers[server_ip] += 1
        clients[client_ip] += 1
        service_counts[f"{proto}/{server_port}"] += 1
        convos[(client_ip, server_ip, server_port, proto)] += 1

        if _is_public_ip(src_ip):
            public_endpoints[src_ip] += 1
        if _is_public_ip(dst_ip):
            public_endpoints[dst_ip] += 1

        if not payload:
            continue

        extracted = _extract_ascii_strings(payload) + _extract_utf16le_strings(
            payload
        )
        candidate_strings: set[str] = set()
        for text in extracted:
            normalized = _clean_identity_token(text)
            if normalized:
                candidate_strings.add(normalized)
        packet_req_tokens: set[str] = set()
        packet_err_tokens: set[str] = set()
        packet_krbtgt = False
        saw_asrep_preauth = False
        saw_pa_enc_timestamp = False
        packet_realms: list[str] = []  # this packet's DER-parsed realms

        def _record_principal(principal: str, realm: str, kind: str) -> None:
            principals[principal] += 1
            realms[realm] += 1
            realms_by_client[client_ip].add(realm)
            key = (src_ip, dst_ip, server_port, proto, principal)
            if key not in principal_seen:
                principal_seen.add(key)
                principal_evidence.append(
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": server_port,
                        "protocol": proto,
                        "principal": principal,
                        "kind": kind,
                    }
                )

        # Recover msg-type / error-code from the binary ASN.1 (the ASCII
        # regexes never match real Kerberos). This is what feeds the attack
        # heuristics below.
        binary_msgtype = _krb_msgtype_from_payload(payload)
        if binary_msgtype:
            packet_req_tokens.add(
                "KRB_ERROR" if binary_msgtype == "KRB-ERROR" else binary_msgtype
            )
            if binary_msgtype == "KRB-ERROR":
                err_name = _krb_error_code_from_payload(payload)
                if err_name:
                    packet_err_tokens.add(err_name)
            elif binary_msgtype in ("AS-REQ", "TGS-REQ"):
                req_etypes = _krb_reqbody_etypes(payload)
                if req_etypes:
                    # Only count recognized cryptographic etypes; Windows
                    # also lists Microsoft-proprietary negative markers that
                    # are not session-crypto choices.
                    crypto_etypes = [
                        e for e in req_etypes if e in _KRB_ETYPE_NAMES
                    ]
                    etype_counts.update(crypto_etypes)
                    # A request offering ONLY single-DES/RC4 (no AES) is an
                    # encryption downgrade — the kerberoast / AS-REP-roast
                    # signature. Normal Windows clients list AES first and
                    # only fall back to RC4, so a mixed list is benign.
                    if crypto_etypes and all(
                        e in _KRB_WEAK_ETYPES for e in crypto_etypes
                    ):
                        weak_only_etype_clients.setdefault(
                            client_ip, crypto_etypes
                        )
            if binary_msgtype in ("AS-REP", "TGS-REP"):
                ticket = _krb_ticket_info(payload)
                if ticket is not None:
                    issued, service = ticket
                    ticket_etype_counts[issued] += 1
                    if (binary_msgtype == "TGS-REP" and issued in _KRB_WEAK_ETYPES
                            and service and not service.lower().startswith("krbtgt")):
                        weak_service_tickets[client_ip][service] += 1
            if binary_msgtype == "AS-REQ":
                last_asreq_preauth[(client_ip, server_ip)] = _krb_preauth_present(
                    payload
                )
            elif binary_msgtype == "AS-REP":
                if last_asreq_preauth.get((client_ip, server_ip)) is False:
                    asrep_without_preauth[client_ip] += 1
                    enc_etype = _kdc_rep_enc_etype(payload)
                    if enc_etype is not None:
                        asrep_enc_etypes[enc_etype] += 1
                    packet_realms = _krb_realms(payload)
                    for name_type, components in _krb_principal_names(payload):
                        if name_type in (1, 10) and len(components) == 1:
                            account = _normalize_principal_local(components[0])
                            if account.lower() != "krbtgt":
                                roastable_name = (
                                    f"{account}@{packet_realms[0]}"
                                    if packet_realms
                                    else account
                                )
                                if (
                                    roastable_name not in asrep_roastable_accounts
                                    and len(asrep_roastable) < 1000
                                ):
                                    asrep_roastable.append(
                                        {
                                            "account": roastable_name,
                                            "client": client_ip,
                                            "server": server_ip,
                                            "ts": ts,
                                            "etype": enc_etype,
                                        }
                                    )
                                asrep_roastable_accounts.add(roastable_name)

            # Binary cname/sname/realm: the only source that works on real
            # Kerberos (see _krb_principal_names).
            packet_realms = _krb_realms(payload)
            der_realms.update(packet_realms)
            for realm in packet_realms:
                realms_by_client[client_ip].add(realm)
            for name_type, components in _krb_principal_names(payload):
                if components[0].lower() == "krbtgt":
                    packet_krbtgt = True
                    continue
                if len(components) >= 2:
                    spn = "/".join(components)
                    if _is_plausible_spn(spn):
                        spns[spn] += 1
                        spns_by_client[client_ip].add(spn)
                        artifacts.add(spn)
                    continue
                local = components[0]
                if name_type == 10 and "@" in local:
                    user, _, realm = local.partition("@")
                    user = _normalize_principal_local(user)
                    realm = _normalize_realm(realm)
                    if _is_plausible_principal_local(user) and _is_plausible_realm(realm):
                        _record_principal(f"{user}@{realm}", realm, "UPN")
                    continue
                user = _normalize_principal_local(local)
                if packet_realms and _is_plausible_principal_local(user):
                    realm = packet_realms[0]
                    _record_principal(f"{user}@{realm}", realm, "CNameString")

        def _string_realm_ok(realm: str, _known: tuple = tuple(packet_realms)) -> bool:
            # The DER parse is exact; a realm read out of the printable
            # strings must be one of the packet's own (a DER length byte 0x36
            # reads as "6", and adjacent strings run together:
            # "SUNBATTLEAXES.COMHOSTDESKTOP-X").
            return not _known or realm in _known

        for value in candidate_strings:
            if _is_useful_kerberos_artifact(value):
                artifacts.add(value)

            for match in UPN_RE.finditer(value):
                user = _normalize_principal_local(match.group(1))
                realm = _normalize_realm(match.group(2))
                if not _is_plausible_principal_local(
                    user
                ) or not _is_plausible_realm(realm) or not _string_realm_ok(realm):
                    continue
                _record_principal(f"{user}@{realm}", realm, "UPN")

            cname = _split_cname_concat(value)
            if cname:
                user, realm = cname
                user = _normalize_principal_local(user)
                realm = _normalize_realm(realm)
                if _is_plausible_principal_local(user) and _is_plausible_realm(
                    realm
                ) and _string_realm_ok(realm):
                    _record_principal(f"{user}@{realm}", realm, "CNameString")

            for match in SPN_RE.finditer(value):
                spn = _normalize_spn(match.group(1))
                if not _is_plausible_spn(spn):
                    continue
                spns[spn] += 1
                spns_by_client[client_ip].add(spn)
                realm = match.group(2)
                if realm:
                    normalized_realm = _normalize_realm(realm)
                    if _is_plausible_realm(normalized_realm) and _string_realm_ok(normalized_realm):
                        realms[normalized_realm] += 1
                        realms_by_client[client_ip].add(normalized_realm)

            lower = value.lower()
            if "krbtgt" in lower:
                packet_krbtgt = True
            for req in REQ_RE.findall(value):
                packet_req_tokens.add(req.upper())
            for err in ERR_RE.findall(value):
                packet_err_tokens.add(err)
            if "as-rep" in lower and "preauth" in lower:
                saw_asrep_preauth = True
            if "pa-enc-timestamp" in lower:
                saw_pa_enc_timestamp = True

        if packet_krbtgt:
            spns["krbtgt"] += 1
            spns_by_client[client_ip].add("krbtgt")

        for req_name in packet_req_tokens:
            request_types[req_name] += 1
            request_types_by_client[client_ip][req_name] += 1
            if ts is not None and req_name in {"AS-REQ", "TGS-REQ"}:
                bind_buckets[(client_ip, int(ts // 60))] += 1

        for err in packet_err_tokens:
            error_codes[err] += 1
            error_by_client[client_ip][err] += 1

        if saw_asrep_preauth:
            suspicious_attributes["AS-REP (preauth)"] += 1
        if saw_pa_enc_timestamp:
            suspicious_attributes["PA-ENC-TIMESTAMP"] += 1

    duration = 0.0
    if first_seen is not None and last_seen is not None:
        duration = max(0.0, last_seen - first_seen)

    conversations = [
        KerberosConversation(src, dst, port, proto, count)
        for (src, dst, port, proto), count in convos.items()
    ]
    conversations.sort(
        key=lambda c: (-c.packets, c.src_ip, c.dst_ip, c.dst_port, c.proto)
    )

    session_stats = {
        "total_sessions": len(conversations),
        "unique_clients": len(clients),
        "unique_servers": len(servers),
        "tcp_sessions": sum(1 for convo in conversations if convo.proto == "TCP"),
        "udp_sessions": sum(1 for convo in conversations if convo.proto == "UDP"),
    }

    if public_endpoints:
        anomalies.append("Kerberos traffic to public IPs detected.")
        detections.append(
            {
                "severity": "warning",
                "summary": "Kerberos traffic to public IPs",
                "details": ", ".join(
                    [ip for ip, _ in public_endpoints.most_common(10)]
                ),
                "source": "Kerberos",
            }
        )

    tgs_req = request_types.get("TGS-REQ", 0)
    if tgs_req and len(spns) >= 10:
        detections.append(
            {
                "severity": "warning",
                "summary": "Possible Kerberoasting indicators",
                "details": f"TGS-REQ observed ({tgs_req}) with {len(spns)} unique SPNs.",
                "source": "Kerberos",
            }
        )

    for client_ip, tickets in sorted(weak_service_tickets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        services = sorted(tickets)
        many = len(services) >= 3
        detections.append(
            {
                "severity": "high" if many else "warning",
                "summary": ("Kerberoasting: RC4/DES service tickets issued for several SPNs" if many
                            else "Service ticket issued with RC4/DES (crackable offline)"),
                "details": (
                    f"{client_ip} received {sum(tickets.values())} service ticket(s) under RC4/DES for "
                    f"{len(services)} SPN(s): {', '.join(services[:5])}{' +' + str(len(services) - 5) if len(services) > 5 else ''}. "
                    "The ticket is encrypted with the service account's password hash: crackable offline "
                    "(hashcat -m 13100)."
                ),
                "source": "Kerberos",
                "attack": "T1558.003 Kerberoasting",
                "top_sources": [(client_ip, sum(tickets.values()))],
            }
        )

    if weak_only_etype_clients:
        sample_client = next(iter(weak_only_etype_clients))
        sample_etypes = weak_only_etype_clients[sample_client]
        etype_label = ", ".join(
            _KRB_ETYPE_NAMES.get(e, str(e)) for e in sample_etypes
        )
        detections.append(
            {
                "severity": "high",
                "summary": "Kerberos encryption downgrade (weak-only etype request)",
                "details": (
                    f"{len(weak_only_etype_clients)} client(s) requested only "
                    f"crackable encryption (no AES) — e.g. {sample_client} offered "
                    f"[{etype_label}]. RC4/DES-only requests are the kerberoast / "
                    f"AS-REP-roast downgrade signature (Rubeus, Impacket)."
                ),
                "source": "Kerberos",
                "attack": "T1558.003 Kerberoasting",
                "top_sources": [(ip, 1) for ip in sorted(weak_only_etype_clients)[:3]],
            }
        )

    if asrep_without_preauth:
        roastable = sorted(asrep_roastable_accounts)
        detections.append(
            {
                "severity": "high",
                "summary": "AS-REP issued without pre-authentication (AS-REP roastable)",
                "details": (
                    f"{sum(asrep_without_preauth.values())} AS-REP(s) answered an AS-REQ "
                    "that carried no pre-authentication data; the encrypted part is "
                    f"crackable offline ({asrep_crack_hint(asrep_enc_etypes)}). "
                    + (
                        f"Accounts: {', '.join(roastable[:10])}. "
                        if roastable
                        else ""
                    )
                    + "Clients: "
                    + ", ".join(
                        f"{ip}({count})"
                        for ip, count in asrep_without_preauth.most_common(5)
                    )
                ),
                "source": "Kerberos",
            }
        )

    if spns.get("krbtgt"):
        detections.append(
            {
                "severity": "info",
                "summary": "krbtgt service activity observed",
                "details": "TGT-related service principal observed (heuristic for ticket activity).",
                "source": "Kerberos",
            }
        )

    # Golden/silver tickets are forged tickets *used* without a preceding AS
    # exchange, so the signal is TGS activity disproportionate to AS-REQ — not
    # the mere presence of krbtgt+TGS traffic, which is every normal session.
    tgs_rep_total = int(request_types.get("TGS-REP", 0))
    as_req_total = int(request_types.get("AS-REQ", 0))
    if (
        spns.get("krbtgt")
        and tgs_rep_total >= 20
        and as_req_total <= max(2, tgs_rep_total // 10)
    ):
        detections.append(
            {
                "severity": "warning",
                "summary": "Potential golden/silver ticket indicators (heuristic)",
                "details": (
                    f"TGS traffic (TGS-REP={tgs_rep_total}) with disproportionately "
                    f"few AS-REQ ({as_req_total}); tickets used without AS exchange."
                ),
                "source": "Kerberos",
            }
        )

    if request_types.get("S4U2SELF", 0) or request_types.get("S4U2PROXY", 0):
        detections.append(
            {
                "severity": "warning",
                "summary": "Kerberos delegation activity observed",
                "details": "S4U2Self/S4U2Proxy usage can indicate delegation abuse.",
                "source": "Kerberos",
            }
        )

    if error_codes.get("KDC_ERR_PREAUTH_FAILED"):
        detections.append(
            {
                "severity": "warning",
                "summary": "Kerberos pre-authentication failures",
                "details": f"KDC_ERR_PREAUTH_FAILED seen {error_codes['KDC_ERR_PREAUTH_FAILED']} times.",
                "source": "Kerberos",
            }
        )

    bind_bursts = Counter()
    for (client_ip, _minute), count in bind_buckets.items():
        if count > bind_bursts.get(client_ip, 0):
            bind_bursts[client_ip] = count
    # A burst of requests is what a logon does (a Windows host asks for twenty
    # service tickets in its first minute); it is brute force only when the
    # bursting client's pre-authentication fails.
    burst_failures = {
        client_ip: int(error_by_client.get(client_ip, Counter()).get("KDC_ERR_PREAUTH_FAILED", 0))
        for client_ip, peak in bind_bursts.items() if peak >= 20
    }
    brute = sorted((ip for ip, failed in burst_failures.items() if failed >= 5),
                   key=lambda ip: (-burst_failures[ip], ip))
    if brute:
        top_burst = max(bind_bursts[ip] for ip in brute)
        detections.append(
            {
                "severity": "warning",
                "summary": "Potential Kerberos brute-force (high AS/TGS request rate)",
                "details": (f"Peak AS/TGS requests per minute: {top_burst}, with "
                            f"{sum(burst_failures[ip] for ip in brute)} failed pre-authentications"),
                "source": "Kerberos",
                "attack": "T1110 Brute Force",
                "top_sources": [(ip, burst_failures[ip]) for ip in brute[:3]],
            }
        )

    if der_realms:
        for realm in [r for r in realms if r not in der_realms]:
            del realms[realm]
        for client_realms in realms_by_client.values():
            client_realms.intersection_update(der_realms)

    deterministic_checks, attack_matrix = _build_kerberos_attack_overview(
        request_types=request_types,
        error_codes=error_codes,
        spns=spns,
        public_endpoints=public_endpoints,
        bind_bursts=bind_bursts,
        request_types_by_client=request_types_by_client,
        spns_by_client=spns_by_client,
        realms_by_client=realms_by_client,
        error_by_client=error_by_client,
        asrep_without_preauth=asrep_without_preauth,
        asrep_roastable_accounts=asrep_roastable_accounts,
        weak_etype_clients=set(weak_only_etype_clients),
    )

    attack_detection_map = {
        "Kerberoasting (TGS ticket harvesting)": "Potential Kerberoasting activity",
        "AS-REP roasting": "Potential AS-REP roasting activity",
        "Password spray / brute-force": "Potential Kerberos password spray/brute-force",
        "Delegation abuse (S4U)": "Potential Kerberos delegation abuse",
        "Ticket forgery / pass-the-ticket": "Potential Kerberos ticket abuse",
        "User/service enumeration via KDC errors": "Potential Kerberos principal enumeration",
        "Kerberos over public network exposure": "Kerberos exposure to public endpoints",
        "Cross-realm spray/anomalous realm targeting": "Potential cross-realm Kerberos spray",
    }
    for item in attack_matrix:
        status = str(item.get("status", ""))
        if status not in {"suspicious", "watch"}:
            continue
        summary_text = attack_detection_map.get(
            str(item.get("attack", "")),
            str(item.get("attack", "Kerberos attack indicator")),
        )
        details = str(item.get("evidence", ""))
        severity = str(item.get("severity", "warning"))
        if status == "watch" and severity == "high":
            severity = "warning"
        detection: dict[str, object] = {
            "severity": severity,
            "summary": summary_text,
            "details": details,
            "source": "Kerberos",
        }
        technique = _ATTACK_TECHNIQUES.get(str(item.get("attack", "")))
        if technique:
            detection["attack"] = technique
        top_clients = item.get("clients")
        if isinstance(top_clients, list) and top_clients:
            detection["top_sources"] = [(str(ip), int(n)) for ip, n in top_clients]
        detections.append(detection)

    return KerberosAnalysis(
        path=path,
        duration=duration,
        first_seen=first_seen,
        last_seen=last_seen,
        total_packets=total_packets,
        servers=servers,
        clients=clients,
        service_counts=service_counts,
        request_types=request_types,
        error_codes=error_codes,
        realms=realms,
        principals=principals,
        spns=spns,
        conversations=conversations,
        session_stats=session_stats,
        tcp_packets=tcp_packets,
        udp_packets=udp_packets,
        public_endpoints=public_endpoints,
        suspicious_attributes=suspicious_attributes,
        bind_bursts=bind_bursts,
        principal_evidence=principal_evidence,
        artifacts=sorted(artifacts, key=_artifact_sort_key),
        anomalies=anomalies,
        detections=detections,
        errors=errors,
        deterministic_checks=deterministic_checks,
        attack_matrix=attack_matrix,
        etype_counts=etype_counts,
        ticket_etype_counts=ticket_etype_counts,
        weak_service_tickets={client: dict(tickets) for client, tickets in weak_service_tickets.items()},
        asrep_roastable=asrep_roastable,
    )
