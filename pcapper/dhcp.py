"""DHCP, DHCPv6 and BOOTP: which client got which address, name and settings
from which server; and how the protocol is turned against a network: a second
server that hands out another router, one card that uses up the leases, routes
that pull a VPN's traffic out of its tunnel, a command inside an option."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, NamedTuple, Optional

from .ipmac import mac_manufacturer
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import frame_number, iter_packets
from .tunnels import innermost_frame
from .utils import format_duration, memoize_analysis, plural, shannon_entropy, time_of, transport_of

_V4_PORTS = frozenset((67, 68, 4011))  # 4011: a PXE boot server
_V6_PORTS = frozenset((546, 547))
_COOKIE = b"\x63\x82\x53\x63"
_NO_ADDRESS = ("", "0.0.0.0", "::")
# RFC 2132, 3203, 4388, 6926, 7724
_KINDS = {
    1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM", 9: "FORCERENEW",
    10: "LEASEQUERY", 11: "LEASEUNASSIGNED", 12: "LEASEUNKNOWN", 13: "LEASEACTIVE", 14: "BULKLEASEQUERY", 15: "LEASEQUERYDONE",
    16: "ACTIVELEASEQUERY", 17: "LEASEQUERYSTATUS", 18: "TLS",
}
_DHCP6_MESSAGE_TYPES = {
    1: "SOLICITv6", 2: "ADVERTISEv6", 3: "REQUESTv6", 4: "CONFIRMv6", 5: "RENEWv6", 6: "REBINDv6", 7: "REPLYv6", 8: "RELEASEv6",
    9: "DECLINEv6", 10: "RECONFIGUREv6", 11: "INFO-REQUESTv6", 12: "RELAY-FORWv6", 13: "RELAY-REPLv6",
}
_FROM_SERVER = frozenset(("OFFER", "ACK", "NAK", "FORCERENEW", "BOOTP reply", "ADVERTISEv6", "REPLYv6", "RECONFIGUREv6"))
_WANTS_A_LEASE = frozenset(("DISCOVER", "REQUEST", "BOOTP request", "SOLICITv6", "REQUESTv6", "RENEWv6", "REBINDv6", "CONFIRMv6"))
_ONLY_ASKS = frozenset(("INFORM", "INFO-REQUESTv6"))
_NO_CLIENT = frozenset(("LEASEQUERY", "LEASEUNASSIGNED", "LEASEUNKNOWN", "LEASEACTIVE", "BULKLEASEQUERY", "LEASEQUERYDONE",
                        "ACTIVELEASEQUERY", "LEASEQUERYSTATUS", "TLS"))  # a relay asks the server about its leases

# Option -> (name, how its value reads)
_OPTIONS = {
    1: ("Subnet mask", "ip"), 2: ("Time offset", "int"), 3: ("Router", "ip"), 4: ("Time server", "ip"), 6: ("DNS server", "ip"),
    7: ("Log server", "ip"), 12: ("Host name", "text"), 15: ("Domain", "text"), 17: ("Root path", "text"), 26: ("MTU", "int"),
    28: ("Broadcast address", "ip"), 33: ("Static routes", "ip"), 42: ("NTP server", "ip"), 43: ("Vendor-specific data", "hex"),
    44: ("WINS server", "ip"), 46: ("NetBIOS node type", "int"), 47: ("NetBIOS scope", "text"), 50: ("Requested address", "ip"),
    51: ("Lease time", "time"), 52: ("Overload", "int"), 54: ("Server", "ip"), 55: ("Asked-for options", "list"), 56: ("Message", "text"),
    57: ("Largest message", "int"), 58: ("Renewal time", "time"), 59: ("Rebinding time", "time"), 60: ("Vendor class", "text"),
    61: ("Client identifier", "hex"), 66: ("Boot server", "text"), 67: ("Boot file", "text"), 77: ("User class", "text"),
    81: ("Client's full name", "fqdn"), 82: ("Relay agent information", "hex"), 90: ("Authentication", "hex"),
    93: ("Client architecture", "hex"), 94: ("Client network interface", "hex"), 97: ("Client machine identifier", "hex"),
    100: ("Time zone", "text"), 101: ("Time zone name", "text"), 114: ("Captive portal", "text"), 116: ("Auto-configuration", "int"),
    119: ("Search domains", "names"), 121: ("Routes", "routes"), 125: ("Vendor-specific data (by vendor)", "hex"),
    150: ("TFTP server", "ip"), 249: ("Routes (Microsoft)", "routes"), 252: ("Proxy script", "text"),
}
_TEXT_OPTIONS = frozenset(code for code, (_name, kind) in _OPTIONS.items() if kind == "text") | {81}

# Which options a client asks for, and in which order, tells its system
# (option 55, https://github.com/karottc/fingerbank; the Windows lists checked
# against the version that the same hosts announce over NetBIOS).
_SYSTEMS: tuple[tuple[tuple[int, ...], str], ...] = (
    ((1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252), "Windows 10 or newer"),
    ((1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 121, 249, 252), "Windows 10 or newer"),
    ((1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 252, 43), "Windows 8"),
    ((1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43), "Windows Vista to 8.1"),
    ((1, 15, 3, 6, 44, 46, 47, 31, 33, 249, 43), "Windows XP"),
    ((1, 121, 3, 6, 15, 108, 114, 119, 252, 95, 44, 46), "macOS"),
    ((1, 121, 3, 6, 15, 119, 252, 95, 44, 46), "macOS"),
    ((1, 3, 6, 15, 119, 95, 252, 44, 46), "macOS"),
    ((1, 121, 3, 6, 15, 108, 114, 119, 252), "Apple device"),
    ((1, 121, 3, 6, 15, 114, 119, 252), "iPhone or iPad"),
    ((1, 3, 6, 15, 119, 252), "iPhone or iPad"),
    ((1, 3, 6, 15, 26, 28, 51, 58, 59), "Android"),
    ((1, 33, 3, 6, 15, 28, 51, 58, 59), "Android"),
    ((1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42), "Linux (Debian family)"),
    ((1, 28, 2, 3, 15, 6, 12), "Linux (Debian family)"),
    ((1, 3, 6, 15, 42, 66, 150), "Cisco IP phone"),
)

_FLOOD = 100  # messages of one client within ten seconds
_STARVES = 20  # client MACs that one network card asks leases for
_NEW_CLIENTS = 50  # client MACs of unknown makers, first seen within a minute
_REFUSALS = 3
_HIDDEN = 3  # different long or random-looking values of one client's option
_MAX_ROWS = 50_000
_MAX_TIMES = 5_000
_COMMAND_RE = re.compile(r"\(\)\s*\{|\$\([^)]|`[^`]{2,}`|'\s*[;&|]{1,2}\s*\w")


@dataclass
class DhcpClient:
    client_mac: str
    client_ip: str = ""  # the address it was given or uses, never one that it only asked for
    wanted: str = ""  # the address it asked for
    hostname: str = ""
    server: str = ""
    result: str = "unanswered"  # leased, offered, informed, refused, released, declined
    lease_seconds: Optional[int] = None
    system: str = ""
    vendor_class: str = ""
    fingerprint: str = ""
    messages: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DhcpHostLease:
    client_mac: str
    client_ip: str
    hostname: str = ""
    server: str = ""
    lease_seconds: Optional[int] = None
    lease_start: Optional[float] = None  # the first acknowledgement
    lease_end: Optional[float] = None  # as of the last one
    released: Optional[float] = None
    messages: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DhcpServer:
    server: str
    macs: list[str] = field(default_factory=list)
    settings: dict[str, Counter[str]] = field(default_factory=dict)  # router, dns, domain, lease, ntp, proxy, routes, boot
    clients: list[str] = field(default_factory=list)
    messages: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DhcpSummary:
    path: Path
    total_packets: int = 0
    dhcp_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration: float = 0.0
    message_types: Counter[str] = field(default_factory=Counter)
    clients: list[DhcpClient] = field(default_factory=list)
    servers: list[DhcpServer] = field(default_factory=list)
    host_leases: list[DhcpHostLease] = field(default_factory=list)
    relays: Counter[str] = field(default_factory=Counter)
    domains: Counter[str] = field(default_factory=Counter)
    vendor_classes: Counter[str] = field(default_factory=Counter)
    vendor_classes_by_mac: dict[str, Counter[str]] = field(default_factory=dict)
    vendor_classes_by_ip: dict[str, Counter[str]] = field(default_factory=dict)
    client_hostnames_by_mac: dict[str, list[str]] = field(default_factory=dict)
    option_counts: Counter[str] = field(default_factory=Counter)
    option_values: dict[str, Counter[str]] = field(default_factory=dict)
    conversations: list[dict[str, object]] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class _Message(NamedTuple):
    kind: str
    client: str
    xid: int
    src: str
    dst: str
    src_mac: str
    ts: Optional[float]
    packet: int
    server: str = ""  # who answers, or whom the client asks
    leased: str = ""
    own: str = ""  # the client's address, as it says itself
    wanted: str = ""
    lease_seconds: Optional[int] = None
    relay: str = ""
    hostname: str = ""
    domain: str = ""
    vendor_class: str = ""
    asked_options: tuple[int, ...] = ()
    settings: dict[str, str] = {}
    routes: tuple[tuple[str, str], ...] = ()
    note: str = ""
    refused: bool = False
    options: tuple[tuple[str, str], ...] = ()  # (name, value) of every option


# --- reading the bytes ------------------------------------------------------


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw[:6])


def _address(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def _text(raw: bytes) -> str:
    """An option's text, or its hex when it is none."""
    raw = raw.rstrip(b"\0 ").lstrip(b"\0")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    text = text.strip()
    return text if not text or text.isprintable() else f"0x{raw.hex()}"


def _decode_dns_names(data: bytes) -> list[str]:
    """A sequence of uncompressed DNS names (RFC 1035 §3.1), as the search
    list and the client's full name carry them."""
    names: list[str] = []
    labels: list[str] = []
    pos = 0
    while pos < len(data):
        length = data[pos]
        pos += 1
        if length == 0:
            if labels:
                names.append(".".join(labels))
            labels = []
            continue
        if length >= 0xC0 or pos + length > len(data):
            break  # a compression pointer, or cut short
        labels.append(data[pos:pos + length].decode("latin-1", errors="ignore"))
        pos += length
    if labels:  # a name without the terminating zero label
        names.append(".".join(labels))
    return [name for name in names if name]


def _routes(raw: bytes) -> tuple[tuple[str, str], ...]:
    """Classless static routes (RFC 3442): the network's length, only as many
    of its bytes as that needs, and the router."""
    rows = []
    pos = 0
    while pos < len(raw) and raw[pos] <= 32:
        size = (raw[pos] + 7) // 8
        if pos + 1 + size + 4 > len(raw):
            break
        network = raw[pos + 1:pos + 1 + size].ljust(4, b"\0")
        rows.append((f"{_address(network)}/{raw[pos]}", _address(raw[pos + 1 + size:pos + 5 + size])))
        pos += 5 + size
    return tuple(rows)


def _spoken_routes(routes: Iterable[tuple[str, str]]) -> str:
    return ", ".join(f"{network} via {router}" for network, router in routes)


def _full_name(raw: bytes) -> str:
    """Option 81 (RFC 4702): flags, two result codes, the name."""
    if len(raw) < 3:
        return ""
    if raw[0] & 0x04:
        return next(iter(_decode_dns_names(raw[3:])), "")
    return _text(raw[3:])


def _value(code: int, raw: bytes) -> str:
    """How an option's value reads."""
    kind = _OPTIONS.get(code, ("", "hex"))[1]
    if kind == "ip" and raw and len(raw) % 4 == 0:
        return ", ".join(_address(raw[at:at + 4]) for at in range(0, len(raw), 4))
    if kind == "int" and 0 < len(raw) <= 4:
        return str(int.from_bytes(raw, "big", signed=code == 2))
    if kind == "time" and len(raw) == 4:
        seconds = int.from_bytes(raw, "big")
        return "unlimited" if seconds == 0xFFFFFFFF else format_duration(seconds)
    if kind == "list":
        return ",".join(str(byte) for byte in raw)
    if kind == "text":
        return _text(raw)
    if kind == "fqdn":
        return _full_name(raw)
    if kind == "names":
        return ", ".join(_decode_dns_names(raw)) or f"0x{raw.hex()}"
    if kind == "routes":
        return _spoken_routes(_routes(raw)) or f"0x{raw.hex()}"
    return f"0x{raw.hex()}"


def _read_options(data: bytes, into: dict[int, bytes]) -> None:
    """Options of one field; an option that comes in pieces is one (RFC 3396)."""
    pos = 0
    while pos < len(data) and data[pos] != 255:
        code = data[pos]
        if code == 0:
            pos += 1
            continue
        if pos + 2 > len(data) or pos + 2 + data[pos + 1] > len(data):
            break
        into[code] = into.get(code, b"") + data[pos + 2:pos + 2 + data[pos + 1]]
        pos += 2 + data[pos + 1]


def _read_v4(data: bytes, src: str, dst: str, src_mac: str, ts: Optional[float], packet: int) -> _Message:
    options: dict[int, bytes] = {}
    names: dict[int, bytes] = {}
    if data[236:240] == _COOKIE:
        _read_options(data[240:], options)
        overload = options.get(52, b"\0")[0] if options.get(52) else 0
        if overload & 1:
            _read_options(data[108:236], options)
        if overload & 2:
            _read_options(data[44:108], options)
        if not overload & 1 and data[108:109] not in (b"", b"\0"):
            names[67] = data[108:236].split(b"\0")[0]
        if not overload & 2 and data[44:45] not in (b"", b"\0"):
            names[66] = data[44:108].split(b"\0")[0]
    elif len(data) >= 236 and data[108] != 0:
        names[67] = data[108:236].split(b"\0")[0]
    for code, raw in names.items():
        options.setdefault(code, raw)
    code = options.get(53, b"\0")[0] if options.get(53) else 0
    kind = _KINDS.get(code, f"type {code}") if code else ("BOOTP request" if data[0] == 1 else "BOOTP reply")
    from_server = kind in _FROM_SERVER

    identifier = options.get(61, b"")
    client = _mac(data[28:34]) if any(data[28:34]) else ""
    if not client and len(identifier) == 7 and identifier[0] == 1:
        client = _mac(identifier[1:])
    if not client:
        client = f"0x{identifier.hex()}" if identifier else (src_mac if not from_server else "")

    def ip(code: int) -> str:
        raw = options.get(code, b"")
        return _address(raw[:4]) if len(raw) >= 4 else ""

    def said(code: int) -> str:
        return _value(code, options[code]) if options.get(code) else ""

    own, leased, boot_server, relay = (_address(data[at:at + 4]) for at in (12, 16, 20, 24))
    routes = _routes(options.get(121) or options.get(249) or b"")
    boot = said(67)
    if boot and not from_server:
        boot = ""
    elif boot:
        boot += f" from {said(66) or ip(150) or boot_server}" if said(66) or ip(150) or boot_server not in _NO_ADDRESS else ""
    settings = {}
    if from_server:
        settings = {"router": said(3), "dns": said(6), "domain": said(15).lower(), "lease": said(51), "ntp": said(42), "proxy": said(252),
                    "routes": _spoken_routes(routes), "boot": boot, "tftp": "" if boot else said(150) or said(66)}
    lease = options.get(51, b"")
    if own in _NO_ADDRESS and not from_server and src not in _NO_ADDRESS and relay in _NO_ADDRESS:
        own = src
    return _Message(
        kind, client, int.from_bytes(data[4:8], "big"), src, dst, src_mac, ts, packet,
        server=ip(54) or (src if from_server else ""), leased=leased if from_server and leased not in _NO_ADDRESS else "",
        own=own if own not in _NO_ADDRESS else "", wanted=ip(50), lease_seconds=int.from_bytes(lease, "big") if len(lease) == 4 else None,
        relay=relay if relay not in _NO_ADDRESS else "", hostname=(said(12) or said(81)).lower() if not from_server else "",
        domain=said(15).lower(), vendor_class=said(60) if not from_server else "", asked_options=tuple(options.get(55, b"")),
        settings={key: value for key, value in settings.items() if value}, routes=routes if from_server else (), note=said(56),
        refused=kind == "NAK",
        options=tuple((_OPTIONS.get(code, (f"Option {code}", ""))[0], _value(code, raw)) for code, raw in sorted(options.items()) if code != 53),
    )


def _parse_dhcp6_options(payload: bytes) -> tuple[str, dict[str, object], int]:
    if not payload:
        return "UNKNOWNv6", {}, 0
    code = int(payload[0])
    kind = _DHCP6_MESSAGE_TYPES.get(code, f"TYPE{code}v6")
    options: dict[str, object] = {}
    xid = 0
    offset = 4
    if code in (12, 13):  # a relay's envelope: hop count, two addresses
        offset = 34
    elif len(payload) >= 4:
        xid = int.from_bytes(payload[1:4], "big")

    while offset + 4 <= len(payload):
        code = int.from_bytes(payload[offset:offset + 2], "big")
        length = int.from_bytes(payload[offset + 2:offset + 4], "big")
        offset += 4
        if offset + length > len(payload):
            break
        value = payload[offset:offset + length]
        offset += length
        if code == 1:
            options["client_id"] = value.hex()
        elif code == 2:
            options["server_id"] = value.hex()
        elif code == 9:
            options["relayed"] = value
        elif code == 13 and len(value) >= 2:
            options["status"] = int.from_bytes(value[:2], "big")
        elif code == 23 and len(value) >= 16:
            options["name_server"] = [_address(value[at:at + 16]) for at in range(0, len(value) - 15, 16)]
        elif code == 24:
            names = _decode_dns_names(value)
            if names:
                options["domain_name"] = names
        elif code == 59:
            options["bootfile_name"] = _text(value)
        elif code == 60:
            options["bootfile_params"] = _text(value)
        elif code == 5 and len(value) >= 24:
            options["requested_addr"], options["lease_time"] = _address(value[:16]), int.from_bytes(value[20:24], "big")
        elif code in (3, 4):  # addresses inside an identity association
            at = 12 if code == 3 else 4
            while at + 4 <= len(value):
                inner, size = int.from_bytes(value[at:at + 2], "big"), int.from_bytes(value[at + 2:at + 4], "big")
                body = value[at + 4:at + 4 + size]
                at += 4 + size
                if inner == 5 and len(body) >= 16:
                    options["requested_addr"] = _address(body[:16])
                    if len(body) >= 24:
                        options["lease_time"] = int.from_bytes(body[20:24], "big")
                elif inner == 13 and len(body) >= 2:
                    options["status"] = int.from_bytes(body[:2], "big")
        elif code == 6:
            options["asked_options"] = [int.from_bytes(value[at:at + 2], "big") for at in range(0, len(value) - 1, 2)]
        elif code == 16 and len(value) > 6:  # enterprise number, then strings with their length
            options["vendor_class"] = _text(value[6:])
        elif code == 15:
            options["user_class"] = _text(value[2:]) if len(value) > 2 else ""
        elif code == 39 and len(value) >= 2:  # flags, then the name (RFC 4704)
            names = _decode_dns_names(value[1:]) or _decode_dns_names(value[3:])
            if value[1:3] == b"\0\0":  # the IPv4 option's layout, as some clients send it
                names = _decode_dns_names(value[3:]) or names
            if names:
                options["hostname"] = names[0]
    return kind, options, xid


def _duid_mac(duid: str) -> str:
    """The MAC inside a client's or server's identifier (RFC 8415 §11), else
    the identifier: with it, the IPv4 and IPv6 side of a host are one."""
    try:
        raw = bytes.fromhex(duid)
    except ValueError:
        return duid
    if raw[:4] == b"\0\1\0\1" and len(raw) == 14:
        return _mac(raw[8:])
    if raw[:4] == b"\0\3\0\1" and len(raw) == 10:
        return _mac(raw[4:])
    return f"0x{duid}" if duid else ""


def _read_v6(data: bytes, src: str, dst: str, src_mac: str, ts: Optional[float], packet: int) -> _Message:
    relay = ""
    for _depth in range(32):  # RFC 8415: at most 32 relays
        kind, options, xid = _parse_dhcp6_options(data)
        inner = options.get("relayed")
        if data[:1] not in (b"\x0c", b"\x0d") or not isinstance(inner, bytes) or not inner:
            break
        link = _address(data[2:18]) if len(data) >= 18 else ""
        relay, data = link if link not in _NO_ADDRESS else (src if data[0] == 12 else dst), inner
    from_server = kind in _FROM_SERVER
    client = _duid_mac(str(options.get("client_id") or "")) or (src_mac if not from_server else "")
    address, seconds = str(options.get("requested_addr") or ""), options.get("lease_time")
    dns, search = options.get("name_server") or [], options.get("domain_name") or []
    settings = {"dns": ", ".join(dns), "domain": ", ".join(search), "boot": str(options.get("bootfile_name") or ""),  # type: ignore[arg-type]
                "lease": format_duration(seconds) if isinstance(seconds, int) and seconds else ""}
    return _Message(
        kind, client, xid, src, dst, src_mac, ts, packet, server=src if from_server and not relay else _duid_mac(str(options.get("server_id") or "")),
        leased=address if from_server else "", own=src if not from_server and not relay else "", wanted=address if not from_server else "",
        lease_seconds=seconds if from_server and isinstance(seconds, int) else None, relay=relay,
        hostname=str(options.get("hostname") or "").lower() if not from_server else "", domain=str(search[0]).lower() if search else "",  # type: ignore[index]
        vendor_class=str(options.get("vendor_class") or "") if not from_server else "",
        settings={key: value for key, value in settings.items() if value} if from_server else {},
        refused=bool(from_server and options.get("status") and not address),
        options=tuple((f"{key.replace('_', ' ')} (v6)", ", ".join(map(str, value)) if isinstance(value, list) else str(value))
                      for key, value in sorted(options.items()) if key != "relayed"),
    )


def _source_mac(pkt: object) -> str:
    frame, linktype = innermost_frame(pkt)
    if linktype == 1:
        return _mac(frame[6:12])
    if type(pkt) is LitePacket:
        pkt = pkt.materialize()
    return str(getattr(pkt, "src", "") or "").lower() if hasattr(pkt, "src") and ":" in str(getattr(pkt, "src", "")) else ""


# --- judging ------------------------------------------------------------------


def _named(mac: str) -> str:
    maker = _maker(mac)
    return f"{mac} ({maker})" if maker else mac


def _maker(mac: str) -> str:
    return (mac_manufacturer(mac) or "").split(",")[0].strip("- ")


def _system(asked: tuple[int, ...], vendor_class: str) -> str:
    named = next((label for head, label in _SYSTEMS if asked[:len(head)] == head), "")
    if named:
        return named
    if vendor_class.upper().startswith("MSFT"):
        return "Windows"
    if vendor_class.lower().startswith("android-dhcp-"):
        return f"Android {vendor_class[13:]}"
    if vendor_class.startswith("PXEClient"):
        return "network boot (PXE)"
    return ""


def _and(parts: Iterable[str], most: int = 4) -> str:
    rows = list(parts)
    text = ", ".join(rows[:most])
    return f"{text} and {len(rows) - most:,} more" if len(rows) > most else text


class _Reader:
    """What the messages say, by client, server and transaction."""

    def __init__(self) -> None:
        self.clients: dict[str, DhcpClient] = {}
        self.leases: dict[tuple[str, str, str], DhcpHostLease] = {}
        self.servers: dict[str, DhcpServer] = {}
        self.served: set[tuple[str, str]] = set()  # (server, client) that are listed
        self.talks: dict[tuple[str, str, str, str], dict[str, object]] = {}
        # (client, transaction) -> (server, its MAC) -> what it answered
        self.answers: dict[tuple[str, int], dict[tuple[str, str], dict[str, str]]] = defaultdict(dict)
        self.when: dict[tuple[str, int], tuple[Optional[float], int]] = {}
        self.cards: dict[str, dict[str, float]] = defaultdict(dict)  # network card -> client MACs it asks for -> when first
        self.appeared: dict[str, float] = {}  # client MAC -> when its first wish for a lease came
        self.times: dict[str, list[float]] = defaultdict(list)
        self.sources: dict[str, set[str]] = defaultdict(set)
        self.refusals: dict[str, dict[str, object]] = {}  # server -> clients, when, why
        self.declined: list[_Message] = []
        self.wide_routes: dict[str, _Message] = {}
        self.link_local: dict[str, tuple[_Message, set[str]]] = {}
        self.commands: dict[tuple[str, str, str], _Message] = {}
        self.odd: dict[tuple[str, str], dict[str, tuple[Optional[float], int]]] = defaultdict(dict)  # (client, option) -> value -> where
        self.full = False

    def _room(self, table: dict, key: object) -> bool:
        if key in table or len(table) < _MAX_ROWS:
            return True
        self.full = True
        return False

    def feed(self, m: _Message, summary: DhcpSummary) -> None:
        summary.dhcp_packets += 1
        summary.message_types[m.kind] += 1
        if m.ts is not None:
            summary.first_seen = m.ts if summary.first_seen is None else min(summary.first_seen, m.ts)
            summary.last_seen = m.ts if summary.last_seen is None else max(summary.last_seen, m.ts)
        if m.relay:
            summary.relays[m.relay] += 1
        if m.domain:
            summary.domains[m.domain] += 1
        for name, value in m.options:
            summary.option_counts[name] += 1
            values = summary.option_values.setdefault(name, Counter())
            if value and (value[:200] in values or len(values) < 200):
                values[value[:200]] += 1
        self._talk(m)
        if m.vendor_class:
            summary.vendor_classes[m.vendor_class] += 1
        if m.kind in _NO_CLIENT:
            return
        self._payloads(m)
        if m.client and self._room(self.clients, m.client):
            self._client(m)
        if m.kind in _FROM_SERVER:
            self._server(m)
        elif m.kind == "DECLINE" or m.kind == "DECLINEv6":
            self.declined.append(m)

    def _talk(self, m: _Message) -> None:
        key = (m.src, m.dst, m.src_mac, m.kind)
        if not self._room(self.talks, key):
            return
        row = self.talks.setdefault(key, {"src_ip": m.src, "dst_ip": m.dst, "src_mac": m.src_mac, "message": m.kind, "packets": 0,
                                          "first_seen": m.ts, "last_seen": m.ts})
        row["packets"] = int(row["packets"]) + 1  # type: ignore[call-overload]
        row["last_seen"] = m.ts

    def _payloads(self, m: _Message) -> None:
        """Commands, and values that look like smuggled data."""
        texts = {_OPTIONS[code][0] for code in _TEXT_OPTIONS}
        for name, value in m.options:
            if (name not in texts and not name.endswith("(v6)")) or value.startswith("0x"):
                continue
            if _COMMAND_RE.search(value) and len(self.commands) < 100:
                self.commands.setdefault((m.src, name, value), m)
            if m.kind not in _FROM_SERVER and (len(value) >= 80 or shannon_entropy(value) >= 3.8) and " (v6)" not in name:
                values = self.odd[(m.client, name)]
                if len(values) < 1_000:
                    values.setdefault(value, (m.ts, m.packet))

    def _client(self, m: _Message) -> None:
        row = self.clients.setdefault(m.client, DhcpClient(m.client))
        row.messages += 1
        if m.ts is not None:
            row.first_seen = m.ts if row.first_seen is None else min(row.first_seen, m.ts)
            row.last_seen = m.ts if row.last_seen is None else max(row.last_seen, m.ts)
        if m.kind in _FROM_SERVER:
            return
        row.hostname = m.hostname or row.hostname
        row.vendor_class = m.vendor_class or row.vendor_class
        if m.asked_options and not (row.system and row.fingerprint):
            row.fingerprint = ",".join(map(str, m.asked_options))
        named = _system(m.asked_options, m.vendor_class)
        if named and (m.asked_options or not row.system):  # DHCPv6 only says "MSFT 5.0"
            row.system = named
        if m.own and (not row.client_ip or ":" in row.client_ip or (m.kind == "INFORM" and row.result != "leased")):
            row.client_ip = m.own
        row.wanted = m.wanted or row.wanted
        if m.kind in ("RELEASE", "RELEASEv6", "DECLINE", "DECLINEv6"):
            row.result = "released" if m.kind.startswith("RELEASE") else "declined"
            row.server = m.server or row.server
            for (client, _ip, _server), lease in self.leases.items():
                if client == m.client and lease.released is None:
                    lease.released = m.ts
        if m.ts is not None and len(self.times[m.client]) < _MAX_TIMES:
            self.times[m.client].append(m.ts)
        if len(self.sources[m.client]) < 1_000:
            self.sources[m.client].add(m.src)
        if m.kind in _WANTS_A_LEASE and m.ts is not None:
            self.appeared.setdefault(m.client, m.ts)
            if not m.relay and m.src_mac and m.src_mac != m.client and self._room(self.cards, m.src_mac):
                self.cards[m.src_mac].setdefault(m.client, m.ts)

    def _server(self, m: _Message) -> None:
        if not self._room(self.servers, m.server):
            return
        row = self.servers.setdefault(m.server, DhcpServer(m.server))
        row.messages += 1
        if m.ts is not None:
            row.first_seen = m.ts if row.first_seen is None else min(row.first_seen, m.ts)
            row.last_seen = m.ts if row.last_seen is None else max(row.last_seen, m.ts)
        if m.src_mac and m.src_mac not in row.macs and not m.relay and len(row.macs) < 20:
            row.macs.append(m.src_mac)
        if m.client and (m.server, m.client) not in self.served and len(row.clients) < 10_000:
            self.served.add((m.server, m.client))
            row.clients.append(m.client)
        for key, value in m.settings.items():
            row.settings.setdefault(key, Counter())[value] += 1
        client = self.clients.get(m.client)
        if m.refused:
            refusal = self.refusals.setdefault(m.server, {"clients": Counter(), "ts": m.ts, "why": m.note, "packets": []})
            refusal["clients"][m.client] += 1  # type: ignore[index]
            refusal["packets"].append(m.packet)  # type: ignore[attr-defined]
            if client is not None and client.result not in ("leased", "informed"):
                client.result, client.server = "refused", m.server
            return
        if any(1 <= int(network.rpartition("/")[2]) <= 7 for network, _router in m.routes):
            self.wide_routes.setdefault(m.server, m)
        if m.leased.lower().startswith("fe80:"):
            self.link_local.setdefault(m.server, (m, set()))[1].add(m.client)
        if m.client and m.xid and self._room(self.answers, (m.client, m.xid)):
            self.when.setdefault((m.client, m.xid), (m.ts, m.packet))
            self.answers[(m.client, m.xid)].setdefault((m.server, m.src_mac if not m.relay else ""), {}).update(m.settings)
        if client is None:
            return
        given = m.kind in ("ACK", "REPLYv6", "BOOTP reply")
        if given and m.leased:
            client.client_ip, client.result, client.server = m.leased, "leased", m.server
            client.lease_seconds = m.lease_seconds
            lease = self.leases.setdefault((m.client, m.leased, m.server), DhcpHostLease(m.client, m.leased, server=m.server, first_seen=m.ts))
            lease.messages += 1
            lease.hostname = client.hostname
            lease.last_seen, lease.released = m.ts, None
            lease.lease_start = lease.lease_start if lease.lease_start is not None else m.ts
            if m.lease_seconds and m.ts is not None and m.lease_seconds != 0xFFFFFFFF:
                lease.lease_seconds, lease.lease_end = m.lease_seconds, m.ts + m.lease_seconds
        elif given and client.result != "leased":
            client.result, client.server = "informed", m.server
        elif m.leased and client.result in ("unanswered", "refused"):
            client.result, client.server, client.wanted = "offered", m.server, m.leased


_COMPARED = (("router", "router"), ("dns", "DNS server"), ("proxy", "proxy script"), ("routes", "routes"), ("boot", "boot file"))


def _spoken_settings(settings: dict[str, str]) -> str:
    return ", ".join(f"{label} {settings[key]}" for key, label in _COMPARED if settings.get(key)) or "no settings"


def _two_servers(read: _Reader) -> list[dict[str, object]]:
    """Two servers that answer one and the same question. When their router,
    DNS server or proxy differ, one of them can read the client's traffic."""
    pairs: dict[tuple, dict[str, object]] = {}
    for question, answers in read.answers.items():
        given = sorted((server, mac, settings) for (server, mac), settings in answers.items() if settings)
        for index, one in enumerate(given):
            for other in given[index + 1:]:
                differ = [label for key, label in _COMPARED
                          if one[2].get(key) != other[2].get(key) and ((one[2].get(key) and other[2].get(key)) or key in ("proxy", "routes"))]
                if one[0] == other[0] and not differ:
                    continue  # one server, seen on two sides of a relay
                row = pairs.setdefault((one[:2], other[:2], bool(differ)), {"clients": Counter(), "first": question, "one": one, "other": other,
                                                                            "differ": differ})
                row["clients"][question[0]] += 1  # type: ignore[index]
    found = []
    for (one_id, other_id, differ), row in pairs.items():
        ts, packet = read.when[row["first"]]  # type: ignore[index]
        one, other = row["one"], row["other"]
        to_itself = any(server and server in settings.get(key, "") for (server, _mac), settings in ((one[:2], one[2]), (other[:2], other[2]))  # type: ignore[index]
                        for key, label in _COMPARED if label in row["differ"])  # type: ignore[operator]
        who = [f"{server or 'a server'}{f' ({mac})' if mac else ''}" for server, mac in (one_id, other_id)]
        found.append({
            "severity": "high" if to_itself else "medium" if differ else "info",
            "summary": "Two DHCP servers hand out different settings" if differ else "Two DHCP servers answer the same clients",
            "top_sources": [(one_id[0] or one_id[1], 1), (other_id[0] or other_id[1], 1)],
            "top_destinations": row["clients"].most_common(5), "ts": ts,  # type: ignore[attr-defined]
            "details": (f"both answer {plural(len(row['clients']), 'client')}, with "  # type: ignore[arg-type]
                        + (f"another {_and(row['differ'])}" if differ else "the same settings, as a failover pair does")  # type: ignore[arg-type]
                        + ("; one of them may not belong here" if differ and not to_itself else "")
                        + (": a server that names itself there gets to read the client's traffic" if to_itself else "")),
            "attack": "T1557.003" if differ else "",
            "evidence": [f"{who[0]}: {_spoken_settings(one[2])}", f"{who[1]}: {_spoken_settings(other[2])}",  # type: ignore[index]
                         f"first in packet {packet:,}"],
        })
    return found


def _most_within(times: list[float], seconds: float) -> int:
    most = start = 0
    for end, ts in enumerate(times):
        while ts - times[start] > seconds:
            start += 1
        most = max(most, end - start + 1)
    return most


def _exhaustion(read: _Reader) -> list[dict[str, object]]:
    """Leases used up, or a server kept busy."""
    found = []
    for mac, clients in read.cards.items():
        if len(clients) < _STARVES:
            continue
        times = sorted(clients.values())
        found.append({
            "severity": "high", "summary": "DHCP starvation", "src": mac, "ts": times[0], "attack": "T1499.002",
            "details": f"one network card asks for leases in the name of {len(clients):,} client MACs"
                       + (f" within {format_duration(times[-1] - times[0])}" if times[-1] > times[0] else "")
                       + ": the server runs out of addresses, and a second one can take its place",
            "evidence": [f"client MACs: {_and(clients, 5)}"],
        })
    if not found:
        strangers = sorted(ts for mac, ts in read.appeared.items() if ":" in mac and not _maker(mac))
        most = _most_within(strangers, 60.0)
        if most >= _NEW_CLIENTS:
            found.append({
                "severity": "medium", "summary": "Many new DHCP clients at once", "ts": strangers[0], "attack": "T1499.002",
                "src": next(mac for mac, ts in read.appeared.items() if ts == strangers[0]),
                "details": f"{most:,} clients whose MACs belong to no known maker ask for their first lease within a minute: a tool that "
                           "uses up the leases, or a crowd of phones with random MACs",
            })
    for client, times in read.times.items():
        most = _most_within(times, 10.0)
        if most < _FLOOD:
            continue
        sources = read.sources[client] - set(_NO_ADDRESS)
        forged = len(sources) >= 10
        found.append({
            "severity": "high" if forged else "medium", "summary": "DHCP flood", "src": client, "ts": times[0], "attack": "T1499.002",
            "details": f"{len(times):,} messages from one client, {most:,} of them within ten seconds"
                       + (f", under {len(sources):,} different source addresses (forged)" if forged else ": a flood, or a broken client"),
        })
    return found


def _hostile_answers(read: _Reader) -> list[dict[str, object]]:
    found = []
    for server, m in read.wide_routes.items():
        found.append({
            "severity": "high", "summary": "DHCP routes pull traffic out of a VPN", "src": server, "dst": m.client, "ts": m.ts, "attack": "T1557.003",
            "details": f"{_spoken_routes(m.routes)}: such wide routes win over the default route of a VPN, whose traffic then leaves "
                       f"unencrypted (TunnelVision, CVE-2024-3661); packet {m.packet:,}",
        })
    for server, (m, clients) in read.link_local.items():
        dns = m.settings.get("dns", "")
        found.append({
            "severity": "high", "summary": "DHCPv6 server leases link-local addresses", "src": server, "ts": m.ts, "attack": "T1557.003",
            "top_destinations": [(client, 1) for client in sorted(clients)[:5]],
            "details": f"it gives {m.leased} to {_named(m.client)}" + (f" and names {'itself' if dns == server else dns} as DNS server" if dns else "")
                       + ": no real server leases such addresses, mitm6 does, to answer the DNS queries of Windows hosts",
        })
    for (_src, name, value), m in read.commands.items():
        shown = value if len(value) <= 70 else f"{value[:67]}..."
        found.append({
            "severity": "high", "summary": "Command in a DHCP option", "src": m.server or m.src if m.kind in _FROM_SERVER else m.client,
            "dst": m.client if m.kind in _FROM_SERVER else m.server or m.dst, "ts": m.ts, "attack": "T1203",
            "details": f'{name} holds "{shown}"' + (" (Shellshock, CVE-2014-6271)" if "() {" in value else "") + f"; packet {m.packet:,}",
        })
    return found


def _smuggled(read: _Reader) -> list[dict[str, object]]:
    """A client keeps its host name, vendor class and user class; data hidden
    in them changes from message to message."""
    found = []
    for (client, name), values in read.odd.items():
        if len(values) < _HIDDEN:
            continue
        where = list(values.values())
        found.append({
            "severity": "high" if len(values) >= 10 else "medium", "summary": "Data hidden in DHCP options", "src": client, "ts": where[0][0],
            "attack": "T1048.003",
            "details": f"{len(values):,} different values of {name}, {sum(map(len, values)):,} characters in all: a client keeps this value",
            "evidence": [f'"{value[:80]}" in packet {packet:,}' for value, (_ts, packet) in list(values.items())[:3]],
        })
    return found


def _troubles(read: _Reader) -> list[dict[str, object]]:
    """Refusals, addresses in use, and leases that two clients hold at once."""
    found = []
    for server, row in read.refusals.items():
        clients: Counter[str] = row["clients"]  # type: ignore[assignment]
        if sum(clients.values()) < _REFUSALS:
            continue
        found.append({
            "severity": "low", "summary": "DHCP server refuses leases", "src": server, "top_destinations": clients.most_common(5), "ts": row["ts"],
            "details": f"{plural(sum(clients.values()), 'refusal')} to {plural(len(clients), 'client')}"
                       + (f' ("{row["why"]}")' if row["why"] else "") + ": clients with an address of another network, or two servers at odds",
        })
    for m in read.declined[:20]:
        found.append({
            "severity": "low", "summary": "Leased address already in use", "src": m.client, "ts": m.ts,
            "details": f"the client declines {m.wanted or 'its address'}" + (f" from {m.server}" if m.server else "")
                       + f": another host answered for it; packet {m.packet:,}",
        })
    held: dict[str, list[DhcpHostLease]] = defaultdict(list)
    for lease in read.leases.values():
        held[lease.client_ip].append(lease)
    for address, leases in held.items():
        leases.sort(key=lambda lease: lease.lease_start or 0.0)
        for one, other in zip(leases, leases[1:]):
            ends = one.released if one.released is not None else one.lease_end
            if one.client_mac == other.client_mac or ends is None or other.lease_start is None or other.lease_start >= ends:
                continue
            if one.server != other.server and one.server.rpartition(".")[0] != other.server.rpartition(".")[0]:
                continue  # two networks in one capture
            found.append({
                "severity": "low", "summary": "Address leased to two clients", "src": other.server, "ts": other.lease_start,
                "top_destinations": [(one.client_mac, 1), (other.client_mac, 1)],
                "details": f"{address} went to {_named(other.client_mac)} while {_named(one.client_mac)} still held it"
                           + (f" from {one.server}" if one.server != other.server else ""),
            })
            break
    return found


def _judge(read: _Reader, summary: DhcpSummary) -> None:
    for client in read.clients.values():
        if client.hostname:
            summary.client_hostnames_by_mac[client.client_mac] = [client.hostname]
        if client.vendor_class:
            summary.vendor_classes_by_mac[client.client_mac] = Counter({client.vendor_class: client.messages})
            if client.client_ip:
                summary.vendor_classes_by_ip.setdefault(client.client_ip, Counter())[client.vendor_class] += client.messages
    summary.clients = sorted(read.clients.values(), key=lambda row: (row.first_seen or 0.0, row.client_mac))
    summary.servers = sorted(read.servers.values(), key=lambda row: (-row.messages, row.server))
    summary.host_leases = sorted(read.leases.values(), key=lambda row: (row.lease_start or 0.0, row.client_ip))
    summary.conversations = sorted(read.talks.values(), key=lambda row: (-int(row["packets"]), str(row["src_ip"])))  # type: ignore[call-overload]
    detections = _two_servers(read) + _exhaustion(read) + _hostile_answers(read) + _smuggled(read) + _troubles(read)
    for server in summary.servers:
        for url in server.settings.get("proxy", ()):
            detections.append({
                "severity": "info", "summary": "Proxy script handed out by DHCP", "src": server.server, "ts": server.first_seen,
                "details": f"{plural(len(server.clients), 'client')} told to take proxy settings from {url}",
            })
    rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    summary.detections = sorted(detections, key=lambda item: (rank[str(item["severity"])], float(item.get("ts") or 0.0)))  # type: ignore[arg-type]


@memoize_analysis
def analyze_dhcp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> DhcpSummary:
    summary = DhcpSummary(path=path)
    read = _Reader()
    skipped = cut = 0
    first_skip = ""
    try:
        for number, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), 1):
            summary.total_packets += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or (l4 is not UNSUPPORTED and (l4[0] or not {l4[1], l4[2]} & (_V4_PORTS | _V6_PORTS))):
                    continue
            try:
                found = transport_of(pkt)
                if found is None or found[0]:
                    continue
                _tcp, src, dst, sport, dport, _seq, _flags, data, lost = found
                ports = {sport, dport}
                about = (src, dst, _source_mac(pkt), time_of(pkt), frame_number(pkt, number))
                if ports & _V6_PORTS and ":" in src:
                    if data and data[0] in _DHCP6_MESSAGE_TYPES:
                        read.feed(_read_v6(data, *about), summary)
                        cut += bool(lost)
                elif ports & _V4_PORTS and len(data) >= 44 and data[0] in (1, 2) and data[2] <= 16 and len(data) + lost >= 236:
                    if 4011 in ports and not ports & {67, 68} and data[236:240] != _COOKIE:
                        continue
                    read.feed(_read_v4(data, *about), summary)
                    cut += bool(lost)
            except Exception as exc:  # noqa: BLE001 — one malformed message must not end the pass
                skipped += 1
                first_skip = first_skip or f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        summary.errors.append(f"Error reading pcap: {type(exc).__name__}: {exc}")
    if skipped:
        summary.errors.append(f"{plural(skipped, 'DHCP message')} skipped after a parse error (first: {first_skip}); counts are lower bounds.")
    if cut:
        summary.errors.append(f"{plural(cut, 'DHCP message')} cut short by the capture: options are missing.")
    if read.full:
        summary.errors.append(f"More than {_MAX_ROWS:,} clients, servers or transactions: the rest is counted but not listed.")
    if summary.first_seen is not None and summary.last_seen is not None:
        summary.duration = summary.last_seen - summary.first_seen
    _judge(read, summary)
    return summary


def merge_dhcp_summaries(summaries: Iterable[DhcpSummary]) -> DhcpSummary:
    """Several captures as one report. Each was judged by itself: an address
    that belongs to somebody else in another capture is no conflict."""
    from .rollup import merge_records, rollup_path

    rows = list(summaries)
    merged = DhcpSummary(path=rollup_path(len(rows)))
    for item in rows:
        merged.total_packets += item.total_packets
        merged.dhcp_packets += item.dhcp_packets
        for name in ("message_types", "relays", "domains", "vendor_classes", "option_counts"):
            getattr(merged, name).update(getattr(item, name))
        for name in ("vendor_classes_by_mac", "vendor_classes_by_ip", "option_values"):
            for key, values in getattr(item, name).items():
                getattr(merged, name).setdefault(key, Counter()).update(values)
        for mac, names in item.client_hostnames_by_mac.items():
            known = merged.client_hostnames_by_mac.setdefault(mac, [])
            known.extend(name for name in names if name not in known)
        merged.errors += [error for error in item.errors if error not in merged.errors]
    for name in ("clients", "servers", "host_leases", "conversations", "detections"):
        setattr(merged, name, merge_records([list(getattr(item, name)) for item in rows]))
    starts = [item.first_seen for item in rows if item.first_seen is not None]
    ends = [item.last_seen for item in rows if item.last_seen is not None]
    if starts and ends:
        merged.first_seen, merged.last_seen = min(starts), max(ends)
        merged.duration = merged.last_seen - merged.first_seen
    return merged
