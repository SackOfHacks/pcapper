"""The certificates that TLS handshakes show: whose they are, who vouches for
them, and which clients went on although nobody does. A browser stops at a
certificate that is signed by itself, has expired or names another host; a
program that sends its data all the same does not look, as malware does not.

TLS 1.3 encrypts certificates: a capture shows those of older versions only."""

from __future__ import annotations

import functools
import hashlib
import re
import warnings
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple, Union

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .pcap_cache import PcapMeta
from .tls_wire import OtherTalk, TlsSession, analyze_tls_sessions
from .utils import env_int, ip_object, memoize_analysis, plural, x509_names

MAX_CERTIFICATES = env_int("PCAPPER_MAX_CERTIFICATES", 10_000, minimum=1)

# Certificates that attack tools bring along, by SHA-256 and serial number.
_TOOL_SHA256 = {"87f2085c32b6a2cc709b365f55873e207a9caa10bffecf2fd16d3cf9d94d390c": "Cobalt Strike's default certificate"}
_TOOL_SERIALS = {146473198: "Cobalt Strike's default certificate"}
# Authorities that machines came with, private key included (CERT/CC VU#529496
# and VU#870761): anybody can sign in their name.
_PUBLIC_KEYS = {"Superfish, Inc.": "Superfish", "eDellRoot": "eDellRoot"}
# A Tor relay's certificate: a made-up name in base32, issued by another one.
_TOR_NAMED = re.compile(r"www\.[a-z2-7]{4,25}\.net")
_TOR_ISSUER = re.compile(r"www\.[a-z2-7]{4,25}\.com")
# Where a self-signed certificate says nothing: mail between servers, remote
# desktops, chat, databases and VPNs take what they get or know it already.
_LENIENT_PORTS = frozenset({
    21, 25, 110, 143, 389, 465, 587, 636, 990, 993, 995, 1194, 3306, 3389, 5061, 5222, 5269, 5432, 6667, 6697,
})
_OWN_CURVE = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x30"  # an EC key whose curve is spelled out, not named
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SHA1_ENDED = datetime(2016, 1, 1, tzinfo=timezone.utc).timestamp()  # authorities stopped signing with it


@dataclass
class CertificateInfo:
    """One certificate, whoever showed it."""

    subject: str
    issuer: str
    serial: str
    not_before: str
    not_after: str
    sig_algo: str
    pubkey_type: str
    pubkey_size: int
    san: str
    sha1: str
    sha256: str
    is_ca: bool = False
    transport: str = "TLS"
    role: str = "server"  # or "client", or "authority": sent along to vouch for one of them
    holder: str = ""  # subject and issuer in short
    authority: str = ""
    servers: Counter[str] = field(default_factory=Counter)  # address:port
    clients: Counter[str] = field(default_factory=Counter)
    names: Counter[str] = field(default_factory=Counter)  # the hosts that clients asked for
    flags: List[str] = field(default_factory=list)
    session_count: int = 0
    accepted_count: int = 0  # sessions in which the client sent data afterwards
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def src_ip(self) -> str:
        """Who showed it."""
        ends = self.clients if self.role == "client" else self.servers
        return next(iter(ends), "").rsplit(":", 1)[0] if self.role != "client" else next(iter(ends), "")

    @property
    def dst_ip(self) -> str:
        ends = self.servers if self.role == "client" else self.clients
        return next(iter(ends), "").rsplit(":", 1)[0] if self.role == "client" else next(iter(ends), "")

    @property
    def sni(self) -> Optional[str]:
        return next((name for name, _n in self.names.most_common(1)), None)


@dataclass
class CertificateSummary:
    path: Path
    total_packets: int = 0
    tls_packets: int = 0
    sessions: int = 0  # that showed a certificate
    hidden: int = 0  # sessions of TLS 1.3, which encrypts them
    artifacts: List[CertificateInfo] = field(default_factory=list)
    issuers: Counter[str] = field(default_factory=Counter)  # of the servers' own
    detections: List[Dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def cert_count(self) -> int:
        return len(self.artifacts)

    def flagged(self, flag: str) -> List[CertificateInfo]:
        """The servers' and clients' own certificates with this flag."""
        return [row for row in self.artifacts if row.role != "authority" and flag in row.flags]


# ---- one certificate -----------------------------------------------------


class _Certificate(NamedTuple):
    subject: str
    issuer: str
    holder: str
    authority: str
    serial: int
    start: float
    end: float
    signature: str
    key_type: str
    key_size: int
    names: Tuple[str, ...]
    is_ca: bool
    own_curve: bool

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    def names_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        bare = host.removeprefix("www.")
        for name in self.names:
            name = name.lower().rstrip(".")
            if name in (host, bare, f"www.{bare}"):
                return True
            if name.startswith("*.") and host.partition(".")[2] == name[2:]:
                return True
        return False


def _in_short(name: x509.Name) -> str:
    """ "R3 (Let's Encrypt)": the common name and the organization."""
    def value(oid: x509.ObjectIdentifier) -> str:
        return next((str(a.value).strip() for a in name.get_attributes_for_oid(oid) if str(a.value).strip()), "")

    common, organization = value(x509.NameOID.COMMON_NAME), value(x509.NameOID.ORGANIZATION_NAME)
    if common and organization and organization.lower() not in common.lower():
        return f"{common} ({organization})"
    return common or organization or value(x509.NameOID.ORGANIZATIONAL_UNIT_NAME) or name.rfc4514_string() or "nobody"


def _key_of(certificate: x509.Certificate) -> Tuple[str, int]:
    try:
        key = certificate.public_key()
    except Exception:  # noqa: BLE001 — a key cryptography does not know
        return "unknown", 0
    for kind, name in ((rsa.RSAPublicKey, "RSA"), (ec.EllipticCurvePublicKey, "EC")):
        if isinstance(key, kind):
            return name, key.key_size
    # By its name: cryptography is about to drop DSA and warns whoever mentions the class.
    return type(key).__name__.strip("_").replace("PublicKey", ""), int(getattr(key, "key_size", 0) or 0)


@functools.lru_cache(maxsize=2048)
def _read(der: bytes) -> Optional[_Certificate]:
    """The certificate, or None if it cannot be read."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            certificate = x509.load_der_x509_certificate(der)
            start, end = certificate.not_valid_before_utc.timestamp(), certificate.not_valid_after_utc.timestamp()
    except Exception:  # noqa: BLE001 — malformed on purpose, or cut
        return None
    names: List[str] = []
    is_ca = False
    signature = ""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        short = []
        for name in ("subject", "issuer"):
            try:
                short.append(_in_short(getattr(certificate, name)))
            except Exception:  # noqa: BLE001 — a name that is no text
                short.append("unreadable")
        try:
            for extension in certificate.extensions:
                if isinstance(extension.value, x509.SubjectAlternativeName):
                    names = [str(getattr(entry, "value", "")) for entry in extension.value
                             if isinstance(entry, (x509.DNSName, x509.IPAddress))]
                elif isinstance(extension.value, x509.BasicConstraints):
                    is_ca = bool(extension.value.ca)
        except Exception:  # noqa: BLE001 — an extension that cannot be read
            pass
        try:
            names = names or [str(a.value) for a in certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
            signature = getattr(certificate.signature_hash_algorithm, "name", "") or ""
        except Exception:  # noqa: BLE001
            pass
        subject, issuer = x509_names(certificate)
        key_type, key_size = _key_of(certificate)
        serial = certificate.serial_number
    own_curve = _OWN_CURVE in der
    return _Certificate(subject, issuer, short[0], short[1], serial, start, end, signature,
                        "EC, own curve" if own_curve else key_type, key_size, tuple(names), is_ca, own_curve)


def read_certificate(der: bytes) -> Optional[_Certificate]:
    """What a certificate says, or None if it cannot be read."""
    return _read(der)


def is_tor_certificate(certificate: _Certificate) -> bool:
    """A Tor relay makes up both names: ``www.<random>.net`` by ``www.<random>.com``."""
    return bool(_TOR_NAMED.fullmatch(certificate.holder) and _TOR_ISSUER.fullmatch(certificate.authority))


def certificate_names(der: bytes) -> Tuple[str, str]:
    """Whom a certificate is for and who issued it, in short."""
    certificate = _read(der)
    if certificate is None:
        return "unreadable", ""
    return certificate.holder, "itself" if certificate.self_signed else certificate.authority


def _breakable(certificate: _Certificate) -> int:
    """0: a key that holds; 1: shorter than it should be; 2: breakable."""
    if certificate.key_type in ("RSA", "DSA") and certificate.key_size:
        return 2 if certificate.key_size < 1024 else int(certificate.key_size < 2048)
    return int(certificate.key_type == "EC" and 0 < certificate.key_size < 224)


def _flags_of(certificate: _Certificate, ts: Optional[float]) -> List[str]:
    """What is wrong with a certificate whoever shows it."""
    flags = ["self-signed"] if certificate.self_signed else []
    if ts is not None and not certificate.start <= ts <= certificate.end:
        flags.append("expired" if ts > certificate.end else "not valid yet")
    if certificate.own_curve:
        flags.append("own curve")
    if _breakable(certificate):
        flags.append(f"{certificate.key_type} {certificate.key_size}")
    if certificate.signature in ("md5", "md2") and not certificate.self_signed:
        flags.append("MD5")
    if certificate.signature == "sha1" and certificate.start >= _SHA1_ENDED and not certificate.self_signed:
        flags.append("SHA-1")
    return flags


def _iso(ts: float) -> str:
    # Not datetime.fromtimestamp(): on Windows that ends with the year 3000,
    # and certificates that never run out say 9999.
    return (_EPOCH + timedelta(seconds=int(ts))).strftime("%Y-%m-%dT%H:%M:%SZ")


def _day(ts: float) -> str:
    try:
        return _iso(ts)[:10]
    except OverflowError:  # a file can claim any time for a packet
        return f"in the year {1970 + ts / 31_556_952:,.0f}"


# ---- findings ------------------------------------------------------------


class _Shown(NamedTuple):
    """A session in which the server showed a certificate."""

    session: TlsSession
    own: _Certificate

    @property
    def accepted(self) -> bool:
        return self.session.data[True] > 0

    @property
    def names_another(self) -> bool:
        return bool(self.session.wanted) and not self.own.names_host(self.session.wanted)

    @property
    def when(self) -> Optional[float]:
        return self.session.chain_ts

    @property
    def public(self) -> bool:
        """A server on the internet that a client should not trust blindly."""
        return self.session.carrier == "TCP" and self.session.public and self.session.place[1] not in _LENIENT_PORTS


def _tool_of(shown: _Shown) -> str:
    for der in shown.session.chain:
        certificate = _read(der)
        label = _TOOL_SHA256.get(hashlib.sha256(der).hexdigest()) or _TOOL_SERIALS.get(certificate.serial if certificate else 0)
        if label:
            return label
    return ""


def _forged_curve(shown: _Shown) -> bool:
    return any(_OWN_CURVE in der for der in shown.session.chain)


def _public_key_of(shown: _Shown) -> str:
    return next((label for name, label in _PUBLIC_KEYS.items() if name in shown.own.authority), "")


def _is_tor(shown: _Shown) -> bool:
    return is_tor_certificate(shown.own)


def _outside_validity(shown: _Shown) -> bool:
    return shown.when is not None and not shown.own.start <= shown.when <= shown.own.end


def _outcome(group: List[_Shown]) -> str:
    refusals = Counter(s.session.refusal.name for s in group if s.session.certificate_refused and s.session.refusal)
    if refusals:
        return f"the client refused it ({refusals.most_common(1)[0][0]})"
    return "the client went on" if any(s.accepted for s in group) else "the client did not go on"


def session_finding(severity: str, title: str, details: str, group: Sequence[Union[TlsSession, OtherTalk]], evidence: List[str],
                    attack: str = "", ts: Optional[float] = None) -> Dict[str, object]:
    """A finding on some sessions, client -> server."""
    first = group[0]
    out: Dict[str, object] = {
        "severity": severity, "summary": title, "details": details, "src": first.client, "dst": first.server,
        "ts": first.first if ts is None else ts, "evidence": evidence,
    }
    clients, servers = Counter(s.client for s in group), Counter(s.server for s in group)
    if len(clients) > 1:
        out["top_sources"] = clients.most_common(10)
    if len(servers) > 1:
        out["top_destinations"] = servers.most_common(10)
    if attack:
        out["attack"] = attack
    if getattr(first, "asked", None):
        out["proxy"] = first.server  # which only connected them
    return out


def _finding(severity: str, title: str, details: str, group: List[_Shown], attack: str = "") -> Dict[str, object]:
    first = group[0]
    different = {shown.session.chain[0]: shown.own for shown in reversed(group)}
    evidence = [
        f"{own.holder}: valid {_day(own.start)} to {_day(own.end)}, sha1 {hashlib.sha1(der, usedforsecurity=False).hexdigest()}"
        for der, own in list(reversed(different.items()))[:8]
    ] + [f"first in packet {first.session.chain_packet:,}, from port {first.session.server_port}"]
    return session_finding(severity, title, details, [shown.session for shown in group], evidence, attack, first.when)


def _connections(group: List[_Shown]) -> str:
    different = len({shown.session.chain[0] for shown in group})
    return plural(len(group), "connection") + (f", {different:,} different certificates" if different > 1 else "")


def certificate_findings(sessions: Iterable[TlsSession]) -> Tuple[List[Dict[str, object]], List[TlsSession]]:
    """What is wrong with the servers' certificates, and the sessions that this
    explains. Each is told of once, by the first rule that fits."""
    groups: Dict[tuple, List[_Shown]] = {}
    seen: Dict[tuple, bool] = {}
    alike: Dict[object, Tuple[str, int]] = {}  # behind a proxy
    for session in sessions:
        own = _read(session.chain[0]) if session.chain else None
        if own is None:
            continue
        item = _Shown(session, own)
        server = session.place
        if session.asked:  # nobody sees its address: the same name or the same certificate is the same server
            server = alike.get(server) or alike.get(session.chain[0]) or server
            alike[session.place] = alike[session.chain[0]] = server
        tool = _tool_of(item)
        if tool:
            key: tuple = ("tool", tool, *server)
        elif _forged_curve(item):
            key = ("curve", *server)
        elif _public_key_of(item):
            key = ("authority", _public_key_of(item), *server)
        elif _is_tor(item):
            key = ("tor", session.client)
        elif own.self_signed and item.public:
            key = ("self-signed", session.client, *server)
        elif session.certificate_refused:
            key = ("refused", session.client, *server)
        elif item.names_another and item.public and item.accepted:
            key = ("another", session.client, *server)
        elif _outside_validity(item) and item.accepted:
            key = ("validity", session.client, *server)
        else:
            key = ("weak", *server)
            if not _breakable(own) and not {"MD5", "SHA-1"} & set(_flags_of(own, None)):
                continue
        groups.setdefault(key, []).append(item)
        seen[server] = seen.get(server, False) or key[0] != "weak"
    out, told = [], []
    for key, group in groups.items():
        if key[0] != "weak" or not seen[key[1:]]:
            out += _RULES[key[0]](group)
        if key[0] not in ("weak", "refused"):
            told += [item.session for item in group]
    return out, told


def _tell_tool(group: List[_Shown]) -> List[Dict[str, object]]:
    return [_finding("critical", "Certificate of an attack tool", f"{_tool_of(group[0])}; {_connections(group)}", group,
                     "T1573.002")]


def _tell_curve(group: List[_Shown]) -> List[Dict[str, object]]:
    text = (f"signed with a curve of its own, which an unpatched Windows takes for a known authority's; {_outcome(group)}: "
            f"{group[0].own.holder}, issued by {group[0].own.authority}")
    return [_finding("high" if any(s.accepted for s in group) else "warning", "Forged certificate (CVE-2020-0601)", text, group,
                     "T1557")]


def _tell_authority(group: List[_Shown]) -> List[Dict[str, object]]:
    text = f"anybody can sign as {_public_key_of(group[0])}; {_outcome(group)}: {group[0].own.holder}, {_connections(group)}"
    severity = "high" if any(s.accepted for s in group) else "warning"
    return [_finding(severity, "Certificate signed with a leaked key", text, group, "T1557")]


def _tell_tor(group: List[_Shown]) -> List[Dict[str, object]]:
    relays = len({shown.session.place for shown in group})
    text = (f"{plural(relays, 'relay')}, {plural(len(group), 'connection')}: certificates with made-up names such as "
            f"{group[0].own.holder}, issued by {group[0].own.authority}")
    return [_finding("warning", "Tor connection", text, group, "T1090.003")]


def _tell_self_signed(group: List[_Shown]) -> List[Dict[str, object]]:
    accepted = [shown for shown in group if shown.accepted]
    if not accepted:
        return [_finding("low", "Self-signed certificate on a public server", f"{group[0].own.holder}; {_outcome(group)}", group)]
    own, session = accepted[0].own, accepted[0].session
    name = session.wanted
    others = len({shown.session.wanted for shown in accepted if shown.names_another}) - 1
    asked = (f"asked for {name}" + (f" and {plural(others, 'other name')}" if others > 0 else "") if accepted[0].names_another else f"asked for by its address, {session.asked[0]}" if session.asked and not name
             else "no name asked for" if not name else "asked for by its address" if ip_object(name) else "")
    text = "; ".join(part for part in (f"issued by {own.holder} to itself", asked, _connections(accepted)) if part)
    severity = "high" if asked else "warning"
    return [_finding(severity, "Self-signed certificate accepted", text, accepted,
                     "T1573.002")]


def _tell_refused(group: List[_Shown]) -> List[Dict[str, object]]:
    own, refusal = group[0].own, group[0].session.refusal
    faults = _flags_of(own, group[0].when) + (["for another name"] if group[0].names_another else [])
    text = f"{refusal.name if refusal else 'refused'}: {own.holder}, issued by {own.authority}"
    text += f" ({', '.join(faults)}); " if faults else "; "
    return [_finding("low", "Certificate refused by the client", text + _connections(group), group)]


def _tell_another(group: List[_Shown]) -> List[Dict[str, object]]:
    own = group[0].own
    names = own.names[0] + (f" and {len(own.names) - 1:,} more" if len(own.names) > 1 else "") if own.names else own.holder
    text = f"asked for {group[0].session.wanted}, got the one of {names}, issued by {own.authority}; {_connections(group)}"
    return [_finding("warning", "Certificate for another name accepted", text, group)]


def _tell_validity(group: List[_Shown]) -> List[Dict[str, object]]:
    shown, own = group[0], group[0].own
    when = shown.when or 0.0
    late = when > own.end
    text = (f"{'ran out ' + _day(own.end) if late else 'starts ' + _day(own.start)}, used {_day(when)}: {own.holder}, "
            f"issued by {own.authority}; {_connections(group)}")
    title = "Expired certificate accepted" if late else "Certificate accepted before its time"
    return [_finding("warning" if late and shown.public else "low", title, text, group)]


def _tell_weak(group: List[_Shown]) -> List[Dict[str, object]]:
    own = group[0].own
    text = f"{own.holder}, issued by {own.authority}; {_connections(group)}"
    if _breakable(own):
        severity, kind = ("warning", "breakable") if _breakable(own) == 2 else ("low", "short")
        return [_finding(severity, f"Certificate with a {kind} key", f"{own.key_type} {own.key_size} bits: {text}", group)]
    old = own.signature in ("md5", "md2")
    return [_finding("warning" if old else "low", f"Certificate signed with {'MD5' if old else 'SHA-1'}", text, group)]


_RULES: Dict[str, Callable[[List[_Shown]], List[Dict[str, object]]]] = {
    "tool": _tell_tool, "curve": _tell_curve, "authority": _tell_authority, "tor": _tell_tor, "self-signed": _tell_self_signed,
    "refused": _tell_refused, "another": _tell_another, "validity": _tell_validity, "weak": _tell_weak,
}


# ---- the capture ---------------------------------------------------------


def _row_of(der: bytes, role: str, transport: str) -> CertificateInfo:
    certificate = _read(der)
    hashes = {"sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest(), "sha256": hashlib.sha256(der).hexdigest()}
    if certificate is None:
        return CertificateInfo("", "", "", "", "", "", "", 0, "", **hashes, transport=transport, role=role,
                               holder="unreadable", flags=["unreadable"])
    return CertificateInfo(
        certificate.subject, certificate.issuer, f"0x{certificate.serial:x}", _iso(certificate.start), _iso(certificate.end),
        certificate.signature, certificate.key_type, certificate.key_size, ", ".join(certificate.names), **hashes,
        is_ca=certificate.is_ca, transport=transport, role=role, holder=certificate.holder, authority=certificate.authority,
    )


def _rows(sessions: Iterable[TlsSession]) -> List[CertificateInfo]:
    rows: Dict[tuple, CertificateInfo] = {}
    for session in sessions:
        transport = session.protocol
        for chain, own_role in ((session.chain, "server"), (session.client_chain, "client")):
            for place, der in enumerate(chain):
                role = "authority" if place else own_role
                key = (der, role, transport)
                row = rows.get(key)
                if row is None:
                    if len(rows) >= MAX_CERTIFICATES:
                        continue
                    row = rows[key] = _row_of(der, role, transport)
                certificate, ts = _read(der), session.chain_ts or session.first
                for flag in _flags_of(certificate, ts) if certificate and role != "authority" else ():
                    if flag not in row.flags:
                        row.flags.append(flag)
                if role == "server" and certificate and session.wanted and not certificate.names_host(session.wanted):
                    row.flags += [flag for flag in ("other name",) if flag not in row.flags]
                row.servers["{}:{}".format(*session.place)] += 1
                row.clients[session.client] += 1
                if session.wanted and role == "server":
                    row.names[session.wanted] += 1
                row.session_count += 1
                row.accepted_count += session.data[True] > 0
                if ts is not None:
                    row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
                    row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
    order = {"server": 0, "client": 1, "authority": 2}
    return sorted(rows.values(), key=lambda row: (order[row.role], not row.flags, -row.session_count))


@memoize_analysis
def analyze_certificates(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> CertificateSummary:
    """Every certificate of a capture's TLS, DTLS and OpenVPN handshakes."""
    reading = analyze_tls_sessions(path, show_status=show_status, packets=packets, meta=meta)
    summary = CertificateSummary(path, reading.total_packets, reading.tls_packets, errors=list(reading.errors))
    showed = [session for session in reading.sessions if session.chain or session.client_chain]
    summary.sessions = len(showed)
    summary.hidden = sum(1 for session in reading.sessions if session.answer and session.answer.version in (0x0304, 0xFEFC))
    summary.artifacts = _rows(showed)
    if len(summary.artifacts) >= MAX_CERTIFICATES:
        summary.errors.append(f"Only the first {MAX_CERTIFICATES:,} certificates are listed (PCAPPER_MAX_CERTIFICATES raises the limit).")
    for row in summary.artifacts:
        if row.role == "server" and row.authority:
            summary.issuers[row.authority] += 1
    summary.detections, _told = certificate_findings(showed)
    times = [ts for session in showed for ts in (session.chain_ts or session.first,) if ts is not None]
    summary.first_seen, summary.last_seen = min(times, default=None), max(times, default=None)
    return summary
