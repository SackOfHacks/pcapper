"""Host names: which name belongs to which address, and who says so.

A name counts only where the wire ties it to an address: the host gives it itself
(DHCP, NetBIOS, NTLM, LLDP ...), a name server answers with it, its peers ask the
address for it (HTTP Host, TLS server name, SMB path), or its certificate carries
it. A name that somebody looked up in vain belongs to no address and is told apart."""

from __future__ import annotations

import base64
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from . import dns_wire
from .certificates import is_tor_certificate, read_certificate
from .dhcp import analyze_dhcp
from .lldp_dcp import CDP, DCP, announcement
from .niagara import hello_host
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .quic import analyze_quic
from .small_segments import WholeSegments
from .tls_wire import analyze_tls_sessions
from .utils import env_int, is_private_ip, memoize_analysis, ntlm_names, plural, time_of, transport_of

MAX_HOSTNAMES = env_int("PCAPPER_MAX_HOSTNAMES", 200_000, minimum=1)
_MOST_CERTIFICATE_NAMES = 100

ITSELF, NAME_SERVER, PEERS, CERTIFICATE, LOOKUP = "itself", "name server", "peers", "certificate", "lookup"


class _Method(NamedTuple):
    protocol: str
    basis: str  # who says so
    confidence: str
    rank: int  # which name of an address comes first


_METHODS: Dict[str, _Method] = {
    "DHCP": _Method("DHCP", ITSELF, "HIGH", 0),
    "NetBIOS registration": _Method("NetBIOS", ITSELF, "HIGH", 0),
    "NetBIOS answer": _Method("NetBIOS", ITSELF, "HIGH", 0),
    "NetBIOS datagram": _Method("NetBIOS", ITSELF, "HIGH", 0),
    "NetBIOS session": _Method("NetBIOS", ITSELF, "HIGH", 0),
    "NTLM challenge": _Method("NTLM", ITSELF, "HIGH", 0),
    "NTLM logon": _Method("NTLM", ITSELF, "MEDIUM", 1),
    "Kerberos logon": _Method("Kerberos", ITSELF, "HIGH", 0),
    "LDAP ping": _Method("LDAP", ITSELF, "HIGH", 0),
    "LDAP answer": _Method("LDAP", ITSELF, "HIGH", 0),
    "mDNS": _Method("mDNS", ITSELF, "HIGH", 0),
    "LLMNR": _Method("LLMNR", ITSELF, "HIGH", 0),
    "DNS update": _Method("DNS", ITSELF, "HIGH", 0),
    "LLDP": _Method("LLDP", ITSELF, "HIGH", 0),
    "CDP": _Method("CDP", ITSELF, "HIGH", 0),
    "PROFINET DCP": _Method("PROFINET", ITSELF, "HIGH", 0),
    "SNMP": _Method("SNMP", ITSELF, "HIGH", 0),
    "UPnP description": _Method("SSDP", ITSELF, "MEDIUM", 1),
    "TwinCAT": _Method("ADS", ITSELF, "HIGH", 0),
    "TwinCAT route": _Method("ADS", ITSELF, "LOW", 2),
    "OPC UA": _Method("OPC UA", ITSELF, "HIGH", 0),
    "Fox": _Method("Fox", ITSELF, "HIGH", 0),
    "RDP client name": _Method("RDP", ITSELF, "HIGH", 0),
    "RDP certificate": _Method("RDP", ITSELF, "HIGH", 0),
    "TLS client certificate": _Method("TLS", ITSELF, "MEDIUM", 1),
    "Mail greeting": _Method("Mail", ITSELF, "MEDIUM", 1),
    "FTP greeting": _Method("FTP", ITSELF, "MEDIUM", 1),
    "SIP": _Method("SIP", ITSELF, "MEDIUM", 1),
    "Syslog": _Method("Syslog", ITSELF, "MEDIUM", 1),
    "DNS answer": _Method("DNS", NAME_SERVER, "HIGH", 2),
    "WINS answer": _Method("NetBIOS", NAME_SERVER, "HIGH", 2),
    "Reverse DNS": _Method("DNS", NAME_SERVER, "HIGH", 4),
    "DNS alias": _Method("DNS", NAME_SERVER, "HIGH", 5),
    "TLS server name": _Method("TLS", PEERS, "MEDIUM", 3),
    "QUIC server name": _Method("QUIC", PEERS, "MEDIUM", 3),
    "HTTP Host": _Method("HTTP", PEERS, "MEDIUM", 3),
    "SMB path": _Method("SMB", PEERS, "MEDIUM", 3),
    "NetBIOS call": _Method("NetBIOS", PEERS, "MEDIUM", 3),
    "OPC UA call": _Method("OPC UA", PEERS, "MEDIUM", 3),
    "TLS certificate": _Method("TLS", CERTIFICATE, "MEDIUM", 6),
    "DNS lookup": _Method("DNS", LOOKUP, "LOW", 9),
    "mDNS lookup": _Method("mDNS", LOOKUP, "LOW", 9),
    "LLMNR lookup": _Method("LLMNR", LOOKUP, "LOW", 9),
    "Proxy request": _Method("HTTP", LOOKUP, "LOW", 9),
}


@dataclass
class HostnameFinding:
    """One name of one address by one method; without an address, a lookup in vain."""

    hostname: str
    mapped_ip: str
    protocol: str
    method: str
    confidence: str
    details: str
    src_ip: str  # of the first packet that tells it
    dst_ip: str
    first_seen: Optional[float]
    last_seen: Optional[float]
    first_packet: Optional[int]
    last_packet: Optional[int]
    count: int = 1
    basis: str = ""  # who says so: itself, name server, peers, certificate; or lookup
    port: int = 0  # the service it was seen at
    in_traffic: bool = False  # the address sent or was sent packets, it isn't only named


@dataclass
class HostnameSummary:
    path: Path
    target_ip: Optional[str]
    hostname_query: Optional[str] = None
    port_filter: Optional[int] = None
    search_query: Optional[str] = None
    total_packets: int = 0
    findings: List[HostnameFinding] = field(default_factory=list)
    protocol_counts: Counter[str] = field(default_factory=Counter)
    method_counts: Counter[str] = field(default_factory=Counter)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _rank(row: HostnameFinding) -> Tuple[int, int, str]:
    method = _METHODS.get(row.method)
    rank = method.rank if method else 7
    return (rank + (2 if row.hostname.startswith("*.") else 0), -row.count, row.hostname)


def names_by_address(findings: Iterable[HostnameFinding]) -> Dict[str, List[str]]:
    """The names of every address, the best first: its own, then those a name
    server or its peers know it by, then those of its certificate. A short name
    that starts a full one is left out."""
    rows: Dict[str, List[HostnameFinding]] = {}
    for row in findings:
        if row.mapped_ip:
            rows.setdefault(row.mapped_ip, []).append(row)
    named: Dict[str, List[str]] = {}
    for address, group in rows.items():
        names = list(dict.fromkeys(row.hostname for row in sorted(group, key=_rank)))
        full = {name.split(".", 1)[0] for name in names if "." in name}
        named[address] = [name for name in names if "." in name or name not in full]
    return named


_NOT_A_HOST = frozenset({"localhost", "localhost.localdomain", "localdomain", "unknown", "none", "null", "workgroup", "default"})


def _clean(name: str) -> str:
    """The name in small letters, "" if no host can be called that."""
    name = name.strip().strip(".\x00").lower()
    bare = name[2:] if name.startswith("*.") else name
    if not bare or len(bare) > 253 or bare in _NOT_A_HOST or bare[0] == "_" or not any(ch.isalpha() for ch in bare):
        return ""
    for label in bare.split("."):
        if not 0 < len(label) < 64 or label[0] == "-" or label[-1] == "-" or not label.replace("-", "a").replace("_", "a").isalnum():
            return ""
    if ":" in name:
        return ""
    return name


class _Names:
    """The rows found so far, one per name, address and method."""

    def __init__(self) -> None:
        self.rows: Dict[Tuple[str, str, str], HostnameFinding] = {}
        self.full = False

    def add(self, name: str, address: str, method: str, src: str, dst: str, port: int, ts: Optional[float],
            packet: Optional[int], details: str = "", confidence: str = "", count: int = 1, last: Optional[float] = None) -> None:
        name = _clean(name)
        if not name:
            return
        row = self.rows.get((name, address, method))
        if row is not None:
            row.count += count
            _widen(row, ts, last if last is not None else ts, packet)
            if confidence == "HIGH":
                row.confidence = confidence
            return
        if len(self.rows) >= MAX_HOSTNAMES:
            self.full = True
            return
        kind = _METHODS[method]
        self.rows[name, address, method] = HostnameFinding(
            name, address, kind.protocol, method, confidence or kind.confidence, details, src, dst,
            ts, last if last is not None else ts, packet, packet, count, kind.basis, port)


def _widen(row: HostnameFinding, first: Optional[float], last: Optional[float], packet: Optional[int]) -> None:
    if first is not None and (row.first_seen is None or first < row.first_seen):
        row.first_seen = first
    if last is not None and (row.last_seen is None or last > row.last_seen):
        row.last_seen = last
    if packet is not None:
        row.first_packet = packet if row.first_packet is None else min(row.first_packet, packet)
        row.last_packet = packet if row.last_packet is None else max(row.last_packet, packet)


# --- names as single protocols write them -----------------------------------

_FULL_NAME = rb"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})"
_GREETING = re.compile(rb"(?:220[ -]|\+OK |\* OK (?:\[[^\]\r\n]{0,400}\] )?)" + _FULL_NAME + rb"[ \r\n]")
_APOP = re.compile(rb"\+OK [^\r\n]{0,200}<[^@>\r\n]{1,100}@" + _FULL_NAME + rb">")
_HELO = re.compile(rb"(?:EHLO|HELO|LHLO) ([A-Za-z0-9._-]{1,253})[ \t]*\r?\n", re.I)
_REQUEST = re.compile(rb"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|REPORT|MKCOL|LOCK|SEARCH) ([^ \r\n]{1,2048}) HTTP/1")
_REQUEST_STARTS = frozenset({b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC", b"CONN", b"TRAC", b"PROP", b"REPO", b"MKCO", b"LOCK", b"SEAR"})
_HOST = re.compile(rb"\r\nHost:[ \t]*([^\r\n]{1,300})", re.I)
_HTTP_NTLM = re.compile(rb"(?:NTLM|Negotiate) (TlRMTVNTUAA[CD][A-Za-z0-9+/]{40,4000}={0,2})")
_VIA = re.compile(rb"\r\n(?:Via|v)[ \t]*:[ \t]*SIP/2\.0/[A-Z]{2,4}[ \t]+" + _FULL_NAME, re.I)
_SYSLOG = re.compile(rb"<\d{1,3}>(?:1 [0-9TZ:.+-]{10,40}|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) ([A-Za-z0-9._-]{1,253}) ")
_DESCRIPTION = re.compile(rb"\r\nLOCATION:[ \t]*https?://([A-Za-z0-9._-]{1,253}(?::\d{1,5})?)/", re.I)  # of a UPnP device
_OPC_UA = re.compile(rb"opc\.tcp://([A-Za-z0-9._-]{1,253})")
_SYS_NAME = bytes.fromhex("06082b06010201010500") + b"\x04"  # sysName.0 and a string
_KERBEROS_NETBIOS = bytes.fromhex("a003020114a112") + b"\x04\x10"  # an address of type NetBIOS
_KERBEROS_MACHINE = re.compile(rb"\x1b([\x02-\x40])([A-Za-z0-9_-]{1,63}\$)")
_LDAP_HOST = re.compile(rb"\x04\x04Host\x04(.)", re.S)
_MAIL_PORTS = frozenset({25, 110, 143, 587, 2525})


def _netbios_name(data: bytes, at: int) -> Tuple[str, int, int]:
    """(name, suffix, offset behind it) of an encoded NetBIOS name (RFC 1001 14.1)."""
    if data[at] >= 0xC0:
        return "", -1, at + 2
    letters = data[at + 1 : at + 33]
    if data[at] != 32 or len(letters) != 32 or not all(65 <= ch <= 80 for ch in letters):
        raise IndexError("no NetBIOS name")
    raw = bytes((letters[i] - 65) << 4 | letters[i + 1] - 65 for i in range(0, 32, 2))
    at += 33
    while data[at]:  # a scope
        at += 1 + data[at]
    return raw[:15].decode("cp437").strip(" \x00"), raw[15], at + 1


def _is_machine(name: str, suffix: int) -> bool:
    """<00> and <20> are the machine's own names; <1B> to <1E> are its domain's, <03> can be its user's."""
    return suffix in (0x00, 0x20) and bool(name) and not name.startswith("*")


def _netbios_names(data: bytes) -> List[Tuple[str, str]]:
    """``(name, address)`` that a name service message claims; "" is its sender."""
    found: List[Tuple[str, str]] = []
    try:
        operation = data[2] >> 3 & 15
        questions, answers = data[4] << 8 | data[5], data[6] << 8 | data[7]
        if not data[2] & 0x80:
            if operation not in (5, 8, 9, 15) or questions != 1:  # not a registration or refresh
                return found
            name, suffix, at = _netbios_name(data, 12)
            _pointer, _suffix, at = _netbios_name(data, at + 4)
        elif answers and not data[3] & 15:
            name, suffix, at = _netbios_name(data, 12)
        else:
            return found
        kind, size = data[at] << 8 | data[at + 1], data[at + 8] << 8 | data[at + 9]
        body = data[at + 10 : at + 10 + size]
        if kind == 0x20 and _is_machine(name, suffix):
            for start in range(0, len(body) - 5, 6):
                if not body[start] & 0x80:  # not a group's name
                    found.append((name, ".".join(map(str, body[start + 2 : start + 6]))))
        elif kind == 0x21:  # the answer to "who are you"
            for start in range(1, 1 + 18 * body[0], 18):
                entry = body[start : start + 18]
                if len(entry) == 18 and not entry[16] & 0x80 and _is_machine(entry[:15].decode("cp437").strip(" \x00"), entry[15]):
                    found.append((entry[:15].decode("cp437").strip(" \x00"), ""))
    except IndexError:
        pass
    return found


def _challenge_names(data: bytes) -> List[str]:
    """What the server calls itself in an NTLM challenge (MS-NLMP 2.2.1.2)."""
    at = data.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if at < 0 or len(data) < at + 48:
        return []
    size, start = int.from_bytes(data[at + 40 : at + 42], "little"), int.from_bytes(data[at + 44 : at + 48], "little")
    pairs, found = data[at + start : at + start + size], {}
    where = 0
    while where + 4 <= len(pairs):
        kind, length = int.from_bytes(pairs[where : where + 2], "little"), int.from_bytes(pairs[where + 2 : where + 4], "little")
        if not kind:
            break
        found[kind] = pairs[where + 4 : where + 4 + length].decode("utf-16le", "replace").strip("\x00 ").lower()
        where += 4 + length
    full, short = found.get(3, ""), found.get(1, "")
    if full and full.split(".")[0][:15] == short:
        return [full]
    return [name for name in (full, short) if name]


def _ldap_value(data: bytes, name: bytes) -> bytes:
    """The value of an attribute that a server returns about itself: in an entry without a name."""
    at = data.lower().find(bytes((4, len(name))) + name + b"1")  # "1": the tag of a set
    if at < 0 or b"\x04\x00\x30" not in data[:at]:
        return b""
    at += 2 + len(name)
    size = 0
    for tag in b"1\x04":
        if data[at] != tag:
            return b""
        size = data[at + 1]
        at += 2
        if size & 0x80:
            at, size = at + (size & 0x7F), int.from_bytes(data[at : at + (size & 0x7F)], "big")
    return data[at : at + size]


def _domain_controller(value: bytes) -> str:
    """The host's full name in a domain controller's answer to an LDAP ping (MS-ADTS 6.3.1.9)."""
    try:
        if value[:2] != b"\x17\x00":
            return ""
        at = 24
        for _name in ("forest", "domain"):
            _text, at = dns_wire.read_name(value, at)
        return dns_wire.read_name(value, at)[0]
    except IndexError:
        return ""


def _remote_desktop_client(data: bytes) -> str:
    """The computer's name in the core data of a client (MS-RDPBCGR 2.2.1.3.2)."""
    at = data.find(b"\x01\xc0", data.find(b"Duca"))
    if at < 0 or data[at + 6 : at + 8] != b"\x08\x00":
        return ""
    return data[at + 24 : at + 56].decode("utf-16le", "ignore").split("\x00")[0]


def _tree_server(data: bytes) -> str:
    """The server as the path of an SMB tree connect calls it."""
    if data[4:8] == b"\xfeSMB" and data[16:18] == b"\x03\x00" and not data[20] & 1:
        start, size = int.from_bytes(data[72:74], "little"), int.from_bytes(data[74:76], "little")
        path = data[4 + start : 4 + start + size].decode("utf-16le", "ignore")
    elif data[4:8] == b"\xffSMB" and data[8:9] == b"\x75" and not data[13] & 0x80:
        wide, narrow = data.find(b"\\\x00\\\x00", 36), data.find(b"\\\\", 36)
        if wide < 0 and narrow < 0:
            return ""
        path = data[wide : wide + 512].decode("utf-16le", "ignore") if wide >= 0 else data[narrow : narrow + 256].decode("cp437")
    else:
        return ""
    parts = path.split("\\", 3)
    return parts[2] if len(parts) > 3 and not parts[0] else ""


# --- the reader --------------------------------------------------------------


class _Reader:
    def __init__(self) -> None:
        self.names = _Names()
        self.seen: Set[str] = set()  # addresses with traffic
        self.proxies: Dict[Tuple[str, int, str, int], str] = {}
        self._asked: Dict[Tuple[str, str], List[Any]] = {}  # (name, method) -> asker, server, port, count, first, last, packet, result
        self._answered: Set[str] = set()
        self._opc_servers: Set[Tuple[str, int]] = set()
        self._behind: Dict[bytes, Set[str]] = {}  # MAC -> the addresses that send with it
        self._macs: Set[bytes] = set()
        self._nameless: List[Tuple[str, bytes, str, Optional[float], int]] = []  # LLDP and CDP without an address
        self._ts: Optional[float] = None
        self._packet = 0
        self._by_port: Dict[int, Callable[..., None]] = {
            53: self._dns, 5353: self._dns, 5355: self._dns, 137: self._name_service, 138: self._datagram, 139: self._smb, 445: self._smb,
            88: self._kerberos, 389: self._ldap, 3268: self._ldap, 161: self._snmp, 162: self._snmp, 1900: self._ssdp, 48899: self._twincat,
            514: self._syslog,
            5060: self._sip, 3389: self._rdp, 21: self._greeting, 25: self._greeting, 110: self._greeting, 143: self._greeting,
            587: self._greeting, 2525: self._greeting,
        }

    def _add(self, name: str, address: str, method: str, src: str, dst: str, port: int, details: str = "", confidence: str = "") -> None:
        self.names.add(name, address, method, src, dst, port, self._ts, self._packet, details, confidence)

    def frame(self, raw: bytes, ts: Optional[float], packet: int) -> None:
        """A frame without TCP or UDP: the discovery protocols of layer 2."""
        self._ts, self._packet = ts, packet
        told = announcement(raw)
        if told is None:
            return
        if told.protocol == DCP:
            for address in told.addresses:
                self._add(told.name, address, "PROFINET DCP", address, "", 0, "name of station")
            return
        name = told.name.split("(")[0] if told.protocol == CDP else told.name  # a serial number may follow
        self._neighbour(told.protocol, name if _clean(name) else "", list(told.addresses), raw)

    def _neighbour(self, method: str, name: str, addresses: List[str], raw: bytes) -> None:
        for address in addresses:
            self._add(name, address, method, address, "", 0, "management address")
        if name and not addresses:
            self._nameless.append((method, raw[6:12], name, self._ts, self._packet))

    def segment(self, found: tuple, raw: bytes, ts: Optional[float], packet: int) -> None:
        is_tcp, src, dst, sport, dport, _seq, _flags, data, _lost = found
        self.seen.add(src)
        self.seen.add(dst)
        if raw[12:14] in (b"\x08\x00", b"\x86\xdd"):
            sender = raw[6:12] + raw[26:30]
            if sender not in self._macs and len(self._macs) < 100_000:
                self._macs.add(sender)
                self._behind.setdefault(raw[6:12], set()).add(src)
        if len(data) < 8:
            return
        self._ts, self._packet = ts, packet
        read = self._by_port.get(dport) or self._by_port.get(sport)
        if read is not None:
            try:
                read(is_tcp, src, dst, sport, dport, data)
            except (IndexError, ValueError):
                pass  # cut short, or not what its port says
        if is_tcp:
            start = data[:4]
            if start in _REQUEST_STARTS:
                self._http(src, dst, sport, dport, data)
            elif start == b"fox ":
                name = hello_host(data)
                if name:
                    self._add(name, src, "Fox", src, dst, min(sport, dport))
            elif start[:3] in (b"HEL", b"MSG", b"OPN") and start[3:4] in b"FCA":
                self._opc_ua(src, dst, sport, dport, data)
        if b"NTLMSSP\x00" in data:
            self._ntlm(src, dst, sport, dport, data)
        elif is_tcp and b" TlRMTVNTUAA" in data:
            told = _HTTP_NTLM.search(data)
            if told:
                self._ntlm(src, dst, sport, dport, base64.b64decode(told[1][: len(told[1]) // 4 * 4]))

    # one reader per protocol

    def _dns(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        message = dns_wire.read(data[2:] if is_tcp else data)
        if message is None:
            return
        local = {5353: "mDNS", 5355: "LLMNR"}.get(dport) or {5353: "mDNS", 5355: "LLMNR"}.get(sport)
        if local:  # the owner answers
            for record in message.records:
                if record.kind in (dns_wire.A, dns_wire.AAAA) and record.value:
                    self._add(record.name, record.value, local, src, dst, dport if local == "mDNS" else 5355)
                    self._answered.add(record.name)
                elif record.kind == dns_wire.PTR and dns_wire.host_of_pointer(record.name):
                    self._add(record.value, dns_wire.host_of_pointer(record.name), local, src, dst, 5353 if local == "mDNS" else 5355)
        elif message.operation == dns_wire.UPDATE:
            if not message.answers:
                for record in message.records:
                    if record.section == 2 and record.kind in (dns_wire.A, dns_wire.AAAA) and record.value:
                        self._add(record.name, record.value, "DNS update", src, dst, 53)
        elif message.answers:
            for named in dns_wire.named_addresses(message):
                self._answered.add(named.name)
                self._add(named.name, named.address, "DNS alias" if named.alias else "DNS answer", src, dst, 53)
            for record in message.records:
                address = dns_wire.host_of_pointer(record.name) if record.kind == dns_wire.PTR else ""
                if address:
                    self._add(record.value, address, "Reverse DNS", src, dst, 53)
        for name, kind in message.questions:
            if kind not in (dns_wire.A, dns_wire.AAAA) or message.operation:
                continue
            entry = self._asked.get((name, local or "DNS"))
            if message.answers:
                if entry is not None and (message.result or not message.records):
                    entry[7] = "no such name" if message.result == 3 else "no address" if not message.result else "the name server fails"
            elif entry is not None:
                entry[3] += 1
                entry[5] = self._ts
                entry[8].add(src)
            elif len(self._asked) < MAX_HOSTNAMES:
                self._asked[name, local or "DNS"] = [src, dst, dport, 1, self._ts, self._ts, self._packet, "no answer", {src}]

    def _name_service(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        asked = not data[2] & 0x80
        for name, address in _netbios_names(data):
            if address == "0.0.0.0":
                continue
            method = "NetBIOS registration" if asked else "NetBIOS answer" if address in ("", src) else "WINS answer"
            self._add(name, address or src, method, src, dst, 137)

    def _datagram(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        if is_tcp or data[0] not in (0x10, 0x11, 0x12):
            return
        name, suffix, _at = _netbios_name(data, 14)
        address = ".".join(map(str, data[4:8]))
        if _is_machine(name, suffix) and address == src:
            self._add(name, src, "NetBIOS datagram", src, dst, 138)

    def _smb(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        if data[0] == 0x81 and data[4] == 32:
            called, _suffix, at = _netbios_name(data, 4)
            calling, suffix, _at = _netbios_name(data, at)
            if _is_machine(calling, suffix):
                self._add(calling, src, "NetBIOS session", src, dst, dport)
            if not called.startswith("*"):  # "*SMBSERVER": whoever you are
                self._add(called, dst, "NetBIOS call", src, dst, dport)
            return
        server = _tree_server(data)
        if server:
            self._add(server, dst, "SMB path", src, dst, dport)

    def _kerberos(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        if dport != 88:
            return
        at = data.find(_KERBEROS_NETBIOS)
        if at >= 0:
            self._add(data[at + 9 : at + 24].decode("cp437"), src, "Kerberos logon", src, dst, 88, "NetBIOS name")
        if data[0] == 0x6A or data[4] == 0x6A:  # a logon, not a request for a service's ticket
            account = _KERBEROS_MACHINE.search(data)
            if account and account[1][0] == len(account[2]):
                self._add(account[2][:-1].decode(), src, "Kerberos logon", src, dst, 88, "machine account")

    def _ldap(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        told = _LDAP_HOST.search(data)
        if told:
            self._add(data[told.end() : told.end() + told[1][0]].decode("utf-8", "replace"), src, "LDAP ping", src, dst, dport)
        if sport in (389, 3268):
            self._add(_domain_controller(_ldap_value(data, b"netlogon")), src, "LDAP answer", src, dst, sport, "domain controller")
            self._add(_ldap_value(data, b"dnshostname").decode("utf-8", "replace"), src, "LDAP answer", src, dst, sport, "root entry")

    def _snmp(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        at = data.find(_SYS_NAME)
        if at >= 0 and (sport == 161 or dport == 162):
            size = data[at + len(_SYS_NAME)]
            text = data[at + len(_SYS_NAME) + 1 : at + len(_SYS_NAME) + 1 + size]
            if len(text) == size < 128:
                self._add(text.decode("utf-8", "replace"), src, "SNMP", src, dst, 161, "sysName")

    def _ssdp(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        """Where a device keeps its description: at itself."""
        told = _DESCRIPTION.search(data)
        if told and data.startswith((b"NOTIFY ", b"HTTP/")):
            self._add(_without_port(told[1]), src, "UPnP description", src, dst, 1900)

    def _twincat(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        from .ads import parse_udp

        told = parse_udp(data)
        if told is None:
            return
        service, response, tags = told
        host, netid = str(tags.get("host/address", "") or "").strip(), str(tags.get("AMS NetId", "") or "").strip()
        about = f"AMS NetId {netid}" if netid else ""
        if response:
            self._add(host, src, "TwinCAT", src, dst, 48899, about)
        elif service == "AddRoute":  # the station's name by default, but its user can choose another
            self._add(str(tags.get("route name", "") or ""), src, "TwinCAT route", src, dst, 48899, about)
            self._add(host, src, "TwinCAT", src, dst, 48899, about)

    def _syslog(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        told = _SYSLOG.match(data) if dport == 514 else None
        if told:
            self._add(told[1].decode(), src, "Syslog", src, dst, 514)

    def _sip(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        told = _VIA.search(data) if not data.startswith(b"SIP/") else None
        if told:
            self._add(told[1].decode(), src, "SIP", src, dst, dport, "Via")

    def _rdp(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        if b"Duca" in data:
            self._add(_remote_desktop_client(data), src, "RDP client name", src, dst, dport)

    def _greeting(self, is_tcp: bool, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        if sport in self._by_port:
            told = _GREETING.match(data) or _APOP.match(data)
            if told:
                self._add(told[1].decode(), src, "Mail greeting" if sport in _MAIL_PORTS else "FTP greeting", src, dst, sport)
        elif dport in _MAIL_PORTS:
            told = _HELO.match(data)
            if told:
                self._add(told[1].decode(), src, "Mail greeting", src, dst, dport, "HELO")

    def _http(self, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        request = _REQUEST.match(data)
        if not request:
            return
        target = request[1]
        if data.startswith(b"CONNECT ") or target[:7].lower() == b"http://" or target[:8].lower() == b"https://":
            proxy = f"{dst}:{dport}"
            if data.startswith(b"CONNECT "):
                self.proxies[src, sport, dst, dport] = proxy
                name = target
            else:
                name = target.split(b"//", 1)[1].split(b"/", 1)[0].rpartition(b"@")[2]
            self._add(_without_port(name), "", "Proxy request", src, dst, dport, f"through the proxy {proxy}")
            return
        told = _HOST.search(data, request.end(), request.end() + 8192)
        if told:
            self._add(_without_port(told[1]), dst, "HTTP Host", src, dst, dport)

    def _ntlm(self, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        for name in _challenge_names(data):
            self._add(name, src, "NTLM challenge", src, dst, sport)
        told = ntlm_names(data)
        if told and told[2]:
            self._add(told[2], src, "NTLM logon", src, dst, dport)

    def _opc_ua(self, src: str, dst: str, sport: int, dport: int, data: bytes) -> None:
        told = _OPC_UA.search(data)
        if data.startswith(b"HEL"):
            self._opc_servers.add((dst, dport))
            if told:
                self._add(told[1].decode(), dst, "OPC UA call", src, dst, dport)
        elif told and (sport == 4840 or (src, sport) in self._opc_servers):
            self._add(told[1].decode(), src, "OPC UA", src, dst, sport, "endpoint")

    # what the other readers know

    def tls(self, sessions: Iterable[Any]) -> None:
        for session in sessions:
            client, server, port = session.client, session.server, session.server_port
            proxy = self.proxies.get((client, session.client_port, server, port))
            own = read_certificate(session.chain[0]) if session.chain else None
            if own is not None and is_tor_certificate(own):
                continue  # it names itself and its peer at random
            self._ts, self._packet = session.first, session.hello_packet or session.packet
            if proxy:
                self._add(session.name, "", "Proxy request", client, server, port, f"through the proxy {proxy}")
                continue
            fits = own is not None and not own.self_signed and bool(session.name) and own.names_host(session.name)
            self._add(session.name, server, "TLS server name", client, server, port, "its certificate fits" if fits else "", "HIGH" if fits else "")
            self._ts, self._packet = session.chain_ts or session.first, session.chain_packet or session.packet
            if own is not None:
                self._certificate(own, server, client, port, "TLS certificate")
            if session.client_chain:
                shown = read_certificate(session.client_chain[0])
                for name in shown.names if shown else ():
                    self._add(name, client, "TLS client certificate", client, server, port, f"issued by {shown.authority}")

    def _certificate(self, own: Any, server: str, client: str, port: int, method: str) -> None:
        if own.self_signed and port == 3389:
            method = "RDP certificate"  # Windows makes it, with the computer's name
        issuer = "self-signed" if own.self_signed else f"issued by {own.authority}"
        for name in own.names[:_MOST_CERTIFICATE_NAMES]:
            if "." not in name and not own.self_signed:
                continue
            doubtful = name.startswith("*.") or own.self_signed and not is_private_ip(server)
            self._add(name, server, method, server, client, port, issuer, "LOW" if doubtful else "")

    def quic(self, connections: Iterable[Dict[str, Any]]) -> None:
        for row in connections:
            self._ts, self._packet = row.get("ts"), 0
            self.names.add(str(row.get("sni") or ""), str(row["server"]), "QUIC server name", str(row["client"]), str(row["server"]),
                           int(row.get("server_port") or 443), row.get("ts"), None)

    def dhcp(self, summary: Any) -> None:
        for row in [*summary.clients, *summary.host_leases]:
            if row.hostname and row.client_ip:
                self.names.add(row.hostname, row.client_ip, "DHCP", row.client_ip, row.server, 67, row.first_seen, None,
                               f"client {row.client_mac}" if row.client_mac else "", last=row.last_seen)

    def finish(self) -> List[HostnameFinding]:
        """Every row: also neighbours by their MAC and what nobody answered."""
        for method, mac, name, ts, packet in self._nameless:
            behind = self._behind.get(mac, ())
            if len(behind) <= 3:  # more: a router, with others behind it
                for address in behind:
                    self.names.add(name, address, method, address, "", 0, ts, packet, "by its MAC address")
        for (name, kind), entry in self._asked.items():
            src, dst, port, count, first, last, packet, result, askers = entry
            if name not in self._answered:
                about = result if len(askers) == 1 else f"{result}, asked by {plural(len(askers), 'host')}"
                self.names.add(name, "", f"{kind} lookup", src, dst, port, first, packet, about, count=count, last=last)
        relays = Counter(row.mapped_ip for row in self.names.rows.values() if row.method == "Syslog")
        rows = [row for row in self.names.rows.values() if row.method != "Syslog" or relays[row.mapped_ip] < 3]
        for row in rows:
            row.in_traffic = row.mapped_ip in self.seen
        return rows


def _without_port(value: bytes) -> str:
    text = value.decode("latin-1").strip()
    if text.startswith("["):
        return ""  # an IPv6 address
    return text.split(":", 1)[0]


def _filtered(rows: List[HostnameFinding], address: str, name: str, port: Optional[int], text: str) -> List[HostnameFinding]:
    name, text = name.lower(), text.lower()
    return [row for row in rows if (not address or row.mapped_ip == address) and (not name or name in row.hostname)
            and (not port or row.port == port)
            and (not text or text in " ".join((row.hostname, row.mapped_ip, row.protocol, row.method, row.details, row.src_ip, row.dst_ip)).lower())]


def _finished(summary: HostnameSummary, rows: List[HostnameFinding]) -> HostnameSummary:
    summary.findings = sorted(rows, key=lambda row: (_rank(row)[0], -row.count, row.hostname, row.mapped_ip))
    for row in rows:
        summary.protocol_counts[row.protocol] += row.count
        summary.method_counts[row.method] += row.count
    times = [ts for row in rows for ts in (row.first_seen, row.last_seen) if ts is not None]
    summary.first_seen, summary.last_seen = min(times, default=None), max(times, default=None)
    return summary


def merge_hostname_summaries(summaries: Sequence[HostnameSummary]) -> HostnameSummary:
    """Several captures as one: a name of an address counts once, however many show it."""
    rows: Dict[Tuple[str, str, str], HostnameFinding] = {}
    merged = replace(summaries[0], path=Path("ALL_PCAPS"), total_packets=0, findings=[], protocol_counts=Counter(), method_counts=Counter(),
                     errors=[]) if summaries else HostnameSummary(Path("ALL_PCAPS"), None)
    for summary in summaries:
        merged.total_packets += summary.total_packets
        merged.errors += [error for error in summary.errors if error not in merged.errors]
        for row in summary.findings:
            known = rows.get((row.hostname, row.mapped_ip, row.method))
            if known is None:
                rows[row.hostname, row.mapped_ip, row.method] = replace(row)
                continue
            known.count += row.count
            known.in_traffic = known.in_traffic or row.in_traffic
            known.confidence = "HIGH" if "HIGH" in (known.confidence, row.confidence) else known.confidence
            _widen(known, row.first_seen, row.last_seen, None)
    answered = {row.hostname for row in rows.values() if row.mapped_ip}
    return _finished(merged, [row for row in rows.values() if row.mapped_ip or row.hostname not in answered])


@memoize_analysis
def analyze_hostname(
    path: Path,
    target_ip: Optional[str],
    show_status: bool = True,
    hostname_query: Optional[str] = None,
    port_filter: Optional[int] = None,
    search_query: Optional[str] = None,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> HostnameSummary:
    """Every name in a capture that the wire ties to an address. ``target_ip``
    limits the rows to the names of one host, the queries to a name, the port of
    the service that told it, or any text."""
    summary = HostnameSummary(path, target_ip, str(hostname_query or "").strip() or None, port_filter, str(search_query or "").strip() or None)
    if target_ip:
        try:
            target_ip = str(ipaddress.ip_address(target_ip))
        except ValueError:
            summary.errors.append(f"Invalid target IP: {target_ip}")
            return summary
    reader = _Reader()
    skipped, first_error = 0, ""
    segments = WholeSegments(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True))
    try:
        for pkt in segments:
            try:
                found = transport_of(pkt)
                raw = getattr(pkt, "original", None) or b""
                ts, number = time_of(pkt), frame_number(pkt, segments.position)
                if found is not None:
                    reader.segment(found, raw, ts, number)
                elif raw[12:14] in (b"\x88\xcc", b"\x88\x92", b"\x81\x00") or raw[:4] == b"\x01\x00\x0c\xcc":
                    reader.frame(raw, ts, number)
            except Exception as exc:  # noqa: BLE001 — one malformed packet must not hide the others
                skipped += 1
                first_error = first_error or f"{type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001 — a damaged file: what was read counts
        summary.errors.append(f"{type(exc).__name__}: {exc}")
    summary.total_packets = segments.count
    view: Dict[str, Any] = {"show_status": False, "packets": packets, "meta": meta}
    tls, quic, dhcp = analyze_tls_sessions(path, **view), analyze_quic(path, **view), analyze_dhcp(path, **view)
    reader.tls(tls.sessions)
    reader.quic(quic.connections)
    reader.dhcp(dhcp)
    if skipped:
        summary.errors.append(f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); names may be missing.")
    if reader.names.full:
        summary.errors.append(f"More than {MAX_HOSTNAMES:,} names (PCAPPER_MAX_HOSTNAMES): the rest is left out.")
    rows = reader.finish()
    return _finished(summary, _filtered(rows, target_ip or "", summary.hostname_query or "", port_filter, summary.search_query or ""))
