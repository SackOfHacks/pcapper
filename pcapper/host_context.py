"""Host-scoped context for --hostdetails: what the host talks to, by name; the
network it sits on; what it looked up; what a scan by it found; what its
packets say about its OS; its TLS fingerprints; CTF flags. (Its chronology is
--timeline -ip's.)

Pure functions over summaries the host view already built (plus one lite
packet pass for header-level OS signals), so each is testable on its own.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Iterable, Optional

from .utils import extract_packet_endpoints, is_public_ip, memoize_analysis, shannon_entropy


def _ts(value: object) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) else None


# --- names for the peers -----------------------------------------------------

def peer_name_map(
    peers: Iterable[str], ips_summary: object, tls_summary: object, target_ip: str, per_peer: int = 2
) -> dict[str, list[str]]:
    """Names the capture gives each peer: DNS answers / hostname findings /
    browser names (``ips_summary.ip_hostnames``) and the SNI this host sent it."""
    wanted = {str(p) for p in peers if p}
    names: dict[str, Counter[str]] = {p: Counter() for p in wanted}
    for ip_value, counter in (getattr(ips_summary, "ip_hostnames", None) or {}).items():
        if str(ip_value) in names:
            names[str(ip_value)].update({str(k).strip(".").lower(): int(v) for k, v in dict(counter).items() if str(k).strip()})
    for conv in getattr(tls_summary, "conversations", None) or []:
        server = str(getattr(conv, "server_ip", "") or "")
        sni = str(getattr(conv, "sni", "") or "").strip(".").lower()
        if server in names and sni and str(getattr(conv, "client_ip", "")) == target_ip:
            names[server][sni] += 5  # the name this host itself asked for wins
    return {ip: [n for n, _c in c.most_common(per_peer)] for ip, c in names.items() if c}


# --- network context ---------------------------------------------------------

_MULTICAST_RESOLVER_PROTOCOLS = {"mDNS", "LLMNR"}


def network_context(
    target_ip: str,
    mac_addresses: Iterable[str],
    dns_queries: Iterable[dict],
    arp_summary: object,
    dhcp_summary: object,
    ips_summary: object,
    gateway_macs_fn=None,
) -> dict[str, object]:
    """Gateway, DNS resolvers and DHCP lease for the host: where its traffic
    leaves, who answers its names, and what the network told it at join time."""
    out: dict[str, object] = {}
    macs = {str(m).lower() for m in mac_addresses if m}

    # Gateway: the MAC that frames pair with many public IPs (a router), named
    # by the private IP that answered ARP from it; else the ARP analyzer's guess.
    gw_macs: set[str] = set()
    if gateway_macs_fn is not None:
        try:
            gw_macs = set(gateway_macs_fn(getattr(ips_summary, "ip_mac_counts", {}) or {}))
        except Exception:
            gw_macs = set()
    gw_ip, gw_mac = "", ""
    for conv in getattr(arp_summary, "conversations", None) or []:
        if str(getattr(conv, "src_mac", "")).lower() in gw_macs and str(getattr(conv, "opcode", "")) == "Reply":
            gw_ip, gw_mac = str(conv.src_ip), str(conv.src_mac).lower()
            break
    if not gw_ip and getattr(arp_summary, "gateway_ip", ""):
        gw_ip = str(arp_summary.gateway_ip)
        cands = getattr(arp_summary, "gateway_mac_candidates", None) or Counter()
        gw_mac = cands.most_common(1)[0][0] if cands else ""
    if gw_ip and gw_ip != target_ip:
        out["gateway"] = gw_ip
        out["gateway_mac"] = gw_mac

    resolvers: Counter[str] = Counter()
    for q in dns_queries:
        if str(q.get("src_ip", "")) != target_ip or str(q.get("protocol", "")) in _MULTICAST_RESOLVER_PROTOCOLS:
            continue
        dst = str(q.get("dst_ip", "") or "")
        if dst and not dst.startswith(("224.", "ff0", "255.")):
            resolvers[dst] += 1
    if resolvers:
        out["resolvers"] = resolvers.most_common(6)
        out["public_resolvers"] = [ip for ip, _ in resolvers.most_common() if is_public_ip(ip)]

    for lease in getattr(dhcp_summary, "host_leases", None) or []:
        if str(getattr(lease, "client_ip", "")) == target_ip or str(getattr(lease, "client_mac", "")).lower() in macs:
            out["dhcp_server"] = str(getattr(lease, "server", "-") or "-")
            out["lease_seconds"] = getattr(lease, "lease_seconds", None)
            out["lease_start"] = getattr(lease, "lease_start", None)
            out["dhcp_hostname"] = str(getattr(lease, "hostname", "-") or "-")
            break
    vendor: Counter[str] = Counter()
    vendor.update((getattr(dhcp_summary, "vendor_classes_by_ip", None) or {}).get(target_ip, Counter()))
    for mac in macs:
        vendor.update((getattr(dhcp_summary, "vendor_classes_by_mac", None) or {}).get(mac, Counter()))
    if vendor:
        out["vendor_class"] = [v for v, _ in vendor.most_common(3)]
    return out


# --- DNS lookups -------------------------------------------------------------

SUSPICIOUS_TLDS = (".ru", ".cn", ".top", ".xyz", ".gq", ".tk", ".ml", ".ga", ".cf", ".zip", ".mov", ".su", ".onion")
_SKIP_SUFFIXES = (".arpa", ".local")


def dns_flags(name: str) -> list[str]:
    """Why a looked-up name deserves a look: DGA-like randomness, tunnel-like
    length, a cheap/abused TLD, deep nesting or a raw-IP-shaped label."""
    flags: list[str] = []
    labels = [label for label in name.split(".") if label]
    if not labels:
        return flags
    longest = max(labels, key=len)
    # DGA output is one unbroken run of letters/digits with few vowels or
    # scattered digits; hyphenated words ("evoke-windowsservices-tas") are not.
    if (len(longest) >= 12 and "-" not in longest and shannon_entropy(longest) >= 3.5
            and (sum(ch in "aeiou" for ch in longest) / len(longest) < 0.3
                 or sum(ch.isdigit() for ch in longest) >= 3)):
        flags.append("random-looking")
    if len(longest) >= 40 or len(name) >= 100:
        flags.append("long (tunnel?)")
    if name.endswith(SUSPICIOUS_TLDS):
        flags.append("abused TLD")
    # Service labels ("_ldap", "_tcp", "_msdcs") are structure: the DC
    # locator's names are seven labels deep by design.
    if len([label for label in labels if not label.startswith("_")]) >= 7:
        flags.append("deep subdomain")
    if sum(ch.isdigit() for ch in longest) >= max(6, len(longest) // 2):
        flags.append("digit-heavy")
    return flags


def dns_lookup_profile(dns_queries: Iterable[dict], target_ip: str) -> list[dict[str, object]]:
    """One row per name the host looked up: count, record types, first time and
    flags; flagged names first, then the most-asked."""
    rows: dict[str, dict[str, object]] = {}
    for q in dns_queries:
        if str(q.get("src_ip", "")) != target_ip:
            continue
        name = str(q.get("name", "") or "").strip(".").lower()
        if not name:
            continue
        row = rows.setdefault(name, {"name": name, "count": 0, "qtypes": [], "first": None,
                                     "protocol": str(q.get("protocol", "DNS") or "DNS")})
        row["count"] = int(row["count"]) + 1
        qtype = str(q.get("qtype", "") or "").split(" ")[0]
        if qtype and qtype not in row["qtypes"]:
            row["qtypes"].append(qtype)
        ts = _ts(q.get("ts"))
        if ts is not None and (row["first"] is None or ts < row["first"]):
            row["first"] = ts
    for row in rows.values():
        name = str(row["name"])
        row["flags"] = [] if name.endswith(_SKIP_SUFFIXES) else dns_flags(name)
    return sorted(rows.values(), key=lambda r: (not r["flags"], -int(r["count"]), str(r["name"])))


# --- what a scan by this host found ------------------------------------------

def discovered_hosts(target_ip: str, arp_summary: object, conversations: Iterable[dict]) -> dict[str, object]:
    """Hosts that answered this host: ARP replies to it, and peers that
    completed a TCP handshake on a port it reached. With how many addresses it
    asked for, that is a scan's result -- the attacker's target list."""
    asked: set[str] = set()
    arp_asked: set[str] = set()
    found: dict[str, dict[str, object]] = {}
    for conv in getattr(arp_summary, "conversations", None) or []:
        opcode = str(getattr(conv, "opcode", ""))
        if opcode == "Request" and str(conv.src_ip) == target_ip:
            asked.add(str(conv.dst_ip))
            arp_asked.add(str(conv.dst_ip))
        elif opcode == "Reply" and str(conv.dst_ip) == target_ip and str(conv.src_ip) != target_ip:
            row = found.setdefault(str(conv.src_ip), {"ip": str(conv.src_ip), "mac": "", "via": [], "ports": []})
            row["mac"] = row["mac"] or str(conv.src_mac).lower()
            if "ARP reply" not in row["via"]:
                row["via"].append("ARP reply")
    for conv in conversations:
        peer = str(conv.get("peer", "") or "")
        ports = [int(p) for p in (conv.get("remote_service_ports") or [])]
        if not peer or not ports or str(conv.get("src_ip", "")) != target_ip:
            continue
        asked.add(peer)
        row = found.setdefault(peer, {"ip": peer, "mac": "", "via": [], "ports": []})
        if "TCP open" not in row["via"]:
            row["via"].append("TCP open")
        row["ports"] = sorted(set(row["ports"]) | set(ports))
    return {"asked": len(asked), "arp_asked": len(arp_asked),
            "hosts": sorted(found.values(), key=lambda r: _ip_sort_key(str(r["ip"])))}


# An ARP request to this many distinct addresses is a sweep, not a host
# resolving its gateway and a few neighbours.
ARP_SWEEP_MIN = 20


def _ip_sort_key(value: str) -> tuple:
    parts = value.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts))
    return (1, value)


# --- OS from packet headers --------------------------------------------------

def _initial_ttl(ttl: int) -> int:
    for start in (32, 64, 128, 255):
        if ttl <= start:
            return start
    return 255


_TTL_FAMILY = {64: "Linux/Unix/macOS/iOS/Android", 128: "Windows", 255: "Network device/embedded", 32: "Embedded/legacy"}
# MAC vendors whose OUI names the OS family outright.
_VENDOR_OS = {"apple": "Apple (macOS/iOS)", "microsoft": "Windows", "raspberry": "Linux (Raspberry Pi)"}


@memoize_analysis
def analyze_host_os_signals(
    path: Path,
    target_ip: str,
    show_status: bool = False,
    packets: list[object] | None = None,
    meta: object | None = None,
    max_packets: int = 2000,
):
    """``(ttl_counts, syn_hints, evidence)`` from the packets the host SENT: the
    initial TTL family of every IPv4/IPv6 packet (read from the header bytes,
    no dissect) and the SYN option fingerprint of its TCP SYNs. Memoised, so a
    shared pass (pcapper.sharedpass) feeds it from the one read of the capture."""
    from .hosts import _fingerprint_os_hint
    from .lite import UNSUPPORTED, LitePacket
    from .pcap_cache import iter_packets

    try:
        from scapy.layers.inet import IP, TCP  # type: ignore
        from scapy.layers.inet6 import IPv6  # type: ignore
    except Exception:  # pragma: no cover - scapy is a hard dependency
        return Counter(), Counter(), []
    ttl_counts: Counter[int] = Counter()
    syn_hints: Counter[str] = Counter()
    evidence: list[str] = []
    seen = 0
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        # Read to the end (no early break): a shared-pass consumer must take
        # every record it subscribed to; the cap only stops the work.
        if seen >= max_packets:
            continue
        try:
            src, _dst = extract_packet_endpoints(pkt, include_arp=False)
        except Exception:
            continue
        if src != target_ip:
            continue
        seen += 1
        is_syn = False
        if type(pkt) is LitePacket:
            l3 = pkt.headers()[1]
            l4 = pkt.lite_l4()
            if l3 is not None and l3 is not UNSUPPORTED:
                kind, off = l3[0], l3[1]
                data = pkt.original
                hops = data[off - 4] if kind == 4 else data[off - 1]
                if hops:
                    ttl_counts[int(hops)] += 1
                if l4 is not None and l4 is not UNSUPPORTED and l4[0] and l4[4] is not None and (int(l4[4]) & 0x02):
                    is_syn = True
                if not is_syn:
                    continue
            pkt = pkt.materialize()
        ip4 = pkt.getlayer(IP)
        ip6 = pkt.getlayer(IPv6) if ip4 is None else None
        hops = int(ip4.ttl) if ip4 is not None else (int(ip6.hlim) if ip6 is not None else 0)
        if not is_syn and hops:
            ttl_counts[hops] += 1
        tcp = pkt.getlayer(TCP)
        if tcp is None or not (int(tcp.flags) & 0x02) or sum(syn_hints.values()) >= 24:
            continue
        mss = wscale = None
        sack = ts = False
        for opt in getattr(tcp, "options", []) or []:
            if not isinstance(opt, tuple) or not opt:
                continue
            name = str(opt[0])
            try:
                if name == "MSS":
                    mss = int(opt[1])
                elif name in {"WScale", "WS"}:
                    wscale = int(opt[1])
            except (TypeError, ValueError, IndexError):
                pass
            if name in {"SAckOK", "SACK"}:
                sack = True
            elif name == "Timestamp":
                ts = True
        hint, weight = _fingerprint_os_hint(hops, int(tcp.window), mss, wscale, sack, ts)
        if hint:
            syn_hints[hint] += weight
            line = (f"TCP SYN ttl={hops} win={int(tcp.window)} mss={mss or '-'} ws={wscale if wscale is not None else '-'} "
                    f"sack={int(sack)} ts={int(ts)} -> {hint}")
            if len(evidence) < 4 and line not in evidence:
                evidence.append(line)
    return ttl_counts, syn_hints, evidence


def os_from_signals(ttl_counts: Counter, syn_hints: Counter, mac_vendors: Iterable[str]) -> tuple[str, list[str]]:
    """An OS label from header-level signals, with the evidence for it. The SYN
    fingerprint is the most specific; the MAC vendor names Apple/Microsoft
    hardware; the TTL family alone only splits Windows from Unix-likes."""
    evidence: list[str] = []
    label = ""
    if ttl_counts:
        ttl, n = ttl_counts.most_common(1)[0]
        family = _TTL_FAMILY.get(_initial_ttl(ttl), "")
        evidence.append(f"IP TTL {ttl} (initial {_initial_ttl(ttl)}) in {n} sent packet(s) -> {family}")
        label = family
    if syn_hints:
        hint = syn_hints.most_common(1)[0][0]
        label = hint
    for vendor in mac_vendors:
        low = str(vendor or "").lower()
        for key, os_name in _VENDOR_OS.items():
            if key in low:
                evidence.append(f"MAC vendor {vendor} -> {os_name}")
                if not label or label.startswith("Linux/Unix/macOS") or (key == "apple" and label in ("Linux/Unix", "macOS")):
                    label = os_name
                break
    return label, evidence


# --- TLS client fingerprints -------------------------------------------------

def tls_client_fingerprints(tls_summary: object, target_ip: str) -> list[dict[str, object]]:
    """Per server name this host opened TLS to: sessions, server, JA3 and JA4.
    A rare JA3/JA4 on a workstation is a C2-implant tell."""
    rows: dict[str, dict[str, object]] = {}
    for conv in getattr(tls_summary, "conversations", None) or []:
        if str(getattr(conv, "client_ip", "")) != target_ip:
            continue
        sni = str(getattr(conv, "sni", "") or "") or "(no SNI)"
        row = rows.setdefault(sni, {"sni": sni, "count": 0, "servers": [], "ja3": [], "ja4": []})
        row["count"] = int(row["count"]) + max(1, int(getattr(conv, "client_hellos", 0) or 0))
        server = f"{conv.server_ip}:{conv.server_port}"
        if server not in row["servers"]:
            row["servers"].append(server)
        for key in ("ja3", "ja4"):
            for value in getattr(conv, key, ()) or ():
                if value and value not in row[key]:
                    row[key].append(str(value))
    return sorted(rows.values(), key=lambda r: -int(r["count"]))


# --- CTF ---------------------------------------------------------------------

def ctf_findings(ctf_summary: object, target_ip: str) -> list[dict[str, object]]:
    """Flag-shaped candidates in this host's traffic, best first."""
    out = [
        {k: f.get(k) for k in ("candidate", "confidence", "score", "decode_chain", "protocol", "src", "dst", "packet", "ts")}
        for f in getattr(ctf_summary, "candidate_findings", None) or []
        if target_ip in (str(f.get("src", "")), str(f.get("dst", "")))
    ]
    return sorted(out, key=lambda f: -int(f.get("score") or 0))[:50]
