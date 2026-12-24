"""Rendered output for --hostdetails (-ip TARGET): everything about one
host. The default view is its identity (names, MACs and vendor, OS, browser
roles, accounts), its network (gateway, DNS resolvers, DHCP lease), the
detections it is part of (as actor or target) and what a scan by it found,
the services it hosts, the remote access into it and the services it reached
(TCP and UDP, with the names the capture gives each peer), its
authentication and SMB share access, an activity digest, the files it sent
out and CTF flags in its traffic (DNS lookups are summarised, flagged names
inline; --dnsqueries -ip lists them; its chronology is --timeline -ip). Full web/download/TLS
(JA3/JA4)/e-mail/peer-intel tables, an indicator block for SIEM/EDR
searches, the scored assessment and the traffic counters are -v detail."""

from __future__ import annotations

import re
from collections import Counter
from typing import Optional

from ..host_context import ARP_SWEEP_MIN
from ..hostdetails import HostDetailsSummary
from ..ipmac import mac_manufacturer
from ..services import COMMON_PORTS
from ..utils import format_duration, format_ts
from ..utils import is_public_ip as _is_public_ip
from . import _style as st
from ._common import _redact_in_text


def _packet_number_hint(record: object) -> str:
    if not isinstance(record, dict):
        return "-"

    def _normalize_packet(value: object) -> str | None:
        if value is None:
            return None
        if isinstance(value, int):
            return str(value) if value > 0 else None
        if isinstance(value, float):
            if value.is_integer() and value > 0:
                return str(int(value))
            return None
        if isinstance(value, (list, tuple, set)):
            numeric_values = sorted(
                int(v)
                for v in value
                if isinstance(v, int) and int(v) > 0
            )
            if numeric_values:
                return str(numeric_values[0])
            for item in value:
                normalized = _normalize_packet(item)
                if normalized:
                    return normalized
            return None
        text = str(value).strip()
        if not text or text == "-":
            return None
        if text.isdigit() and int(text) > 0:
            return text
        return None

    for key in (
        "packet",
        "packet_index",
        "packet_number",
        "pkt",
        "frame",
        "first_packet",
        "first_pkt",
        "syn_packet",
        "syn_packet_number",
        "last_packet",
    ):
        normalized = _normalize_packet(record.get(key))
        if normalized:
            return normalized

    for key in ("packet_refs", "packet_examples"):
        normalized = _normalize_packet(record.get(key))
        if normalized:
            return normalized

    packets_value = record.get("packets")
    if isinstance(packets_value, (list, tuple, set)):
        normalized = _normalize_packet(packets_value)
        if normalized:
            return normalized

    return "-"


_HD_REMOTE_ACCESS_PORTS = {
    22: "SSH",
    23: "Telnet",
    135: "RPC/DCOM",
    139: "SMB/NetBIOS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5901: "VNC",
    5985: "WinRM",
    5986: "WinRM-TLS",
    5938: "TeamViewer",
    6379: "Redis",
}


_ADMIN_SHARE_RE = re.compile(r"(?i)\\(?:ADMIN|[A-Z])\$")


_HD_REMOTE_ACCESS_NAMES = frozenset(_HD_REMOTE_ACCESS_PORTS.values())


def _hd_service_name(port: object, names: Optional[dict] = None) -> str:
    """The service on ``port``: what --services proved from the payload
    (``names``), else the port table, else "-"."""
    name = str((names or {}).get(str(port), "") or "")
    if name and not name.startswith(("TCP/", "UDP/")):
        return name
    try:
        p = int(port)
    except Exception:
        return "-"
    return _HD_REMOTE_ACCESS_PORTS.get(p) or COMMON_PORTS.get(p) or "-"


def _hd_remote_access_flag(port: object, byte_count: int, peer_external: bool, service: str = ""):
    """Classify an outbound service the host reached: interactive/admin remote
    access (RDP/SSH/VNC/...), or a suspected C2/reverse-shell (a sustained
    session to a non-standard high port). Returns (flag_text, paint_fn)."""
    try:
        p = int(port)
    except Exception:
        return "-", (lambda t: t)
    if service in _HD_REMOTE_ACCESS_NAMES:
        return f"REMOTE-ACCESS ({service})", st.caution
    if p in _HD_REMOTE_ACCESS_PORTS:
        return f"REMOTE-ACCESS ({_HD_REMOTE_ACCESS_PORTS[p]})", st.caution
    # Non-standard high port with sustained traffic = suspected C2 / reverse shell.
    if p >= 1024 and p not in COMMON_PORTS and byte_count >= 50_000:
        return ("SUSP-C2" if peer_external else "SUSP-SHELL"), st.bad
    return "-", (lambda t: t)


def _grouped(items: list[dict], key, *, first: str = "ts", last: str = "ts", size: str = "") -> list[tuple[tuple, dict]]:
    """Records grouped by ``key(item)``: count, first and last time, the
    first packet number and (with ``size``) the total size."""
    groups: dict[tuple, dict] = {}
    for item in items:
        bucket = groups.setdefault(key(item), {"count": 0, "first": None, "last": None, "packet": "-", "bytes": 0})
        bucket["count"] += 1
        for name, field_name, pick in (("first", first, min), ("last", last, max)):
            value = item.get(field_name)
            if isinstance(value, (int, float)):
                bucket[name] = value if bucket[name] is None else pick(bucket[name], value)
        if bucket["packet"] == "-":
            bucket["packet"] = _packet_number_hint(item)
        if size:
            bucket["bytes"] += int(item.get(size) or item.get("bytes") or 0)
    return list(groups.items())


def render_hostdetails_summary(summary: HostDetailsSummary, limit: int = 20, verbose: bool = False) -> str:
    target = str(summary.target_ip)
    rep = st.Report(f"Host {target}", summary.path)
    detections = list(summary.detections or [])
    actor = [d for d in detections if str(d.get("host_role", "")) == "actor"]
    victim = [d for d in detections if str(d.get("host_role", "")) == "target"]
    verdict = str(getattr(summary, "host_verdict", "") or "")
    # The badge rates what the verdict and the role line count: detections in
    # which this host is the actor or the target. One that only mentions it
    # (an ARP storm naming every requester) put HIGH over "low signal".
    rated = (actor + victim) or detections
    worst = max((d.get("severity", "info") for d in rated), key=st.sev_rank, default=None)
    if verdict.startswith(("LIKELY COMPROMISED", "HIGH RISK")):
        severity = "high" if st.sev_rank(worst) <= st.sev_rank("high") else worst
    elif verdict.startswith("SUSPICIOUS"):
        severity = worst if st.sev_rank(worst) >= st.sev_rank("medium") else "medium"
    else:
        severity = worst if st.sev_rank(worst) >= st.sev_rank("low") else None
    role = (f"actor in {len(actor)} and target in {len(victim)} detections" if actor and victim else
            f"source of {st.plural(len(actor), 'detection')}" if actor else f"target of {st.plural(len(victim), 'detection')}" if victim else "")
    # One entry per name: NBNS/Browser report DESKTOP-X, DHCP/mDNS desktop-x.
    names: list[str] = []
    for h in summary.hostnames or []:
        if (h := str(h).strip()) and h.lower() not in {n.lower() for n in names}:
            names.append(h)
    rep.headline(severity if detections or verdict else False,
                 st.join([verdict.split(" - ")[0].lower() if verdict else "", role]) or "host profile",
                 st.join([", ".join(names[:2]), summary.operating_system if summary.operating_system not in ("", "-", "Unknown") else "",
                          f"{st.size(summary.bytes_sent)} out / {st.size(summary.bytes_recv)} in",
                          st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else ""]))
    filters = st.join([f"hostname {summary.hostname_query}" if str(summary.hostname_query or "").strip() else "",
                       f"port {summary.port_filter}" if summary.port_filter else "",
                       f"search {summary.search_query!r}" if str(summary.search_query or "").strip() else ""])
    if filters:
        rep.scope(f"filtered by {filters}")
    if summary.errors:
        rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])

    roles = list(getattr(summary, "netbios_roles", None) or [])
    role_text = ", ".join(roles)
    users = sorted({str(u.get("username", "")).strip() for u in (summary.user_evidence or []) if str(u.get("username", "")).strip()})
    uas = list(summary.user_agents or [])
    rep.section("Identity", st.kv([
        # Always shown: an absent row reads as "not looked for", not "none found".
        ("Hostnames", st.listing(names, 6) if names else st.dim("none observed")),
        ("MACs", st.listing([f"{m} ({v})" if (v := mac_manufacturer(m)) and v != "-" else m for m in (summary.mac_addresses or [])], 4)),
        ("OS / device", str(summary.operating_system or "")),
        ("Browser roles", st.bad(role_text) if any(r in role_text for r in ("Domain Controller", "Master Browser", "SQL Server")) else role_text),
        ("Domain / workgroup", str(getattr(summary, "netbios_domain", "") or "")),
        ("Comment", str(getattr(summary, "netbios_comment", "") or "")),
        ("Users", st.listing([_redact_in_text(u) for u in users], 8)),
        ("User-Agents", (f"{len(uas)}: " if len(uas) > 1 else "") + st.listing([st.cut(u, 44) for u in uas], 2) if uas else ""),
    ]))

    net = dict(getattr(summary, "network", None) or {})
    public_resolvers = set(net.get("public_resolvers") or [])
    gw_mac = str(net.get("gateway_mac", "") or "")
    gw_vendor = mac_manufacturer(gw_mac) if gw_mac else "-"
    lease_seconds = net.get("lease_seconds")
    rep.section("Network", st.kv([
        ("Gateway", st.join([net.get("gateway", ""), f"({gw_mac}{', ' + gw_vendor if gw_vendor not in ('', '-') else ''})" if gw_mac else ""], " ")),
        ("DNS resolvers", ", ".join(
            (st.caution(f"{ip} (public)") if ip in public_resolvers else str(ip)) + f" ×{n}"
            for ip, n in (net.get("resolvers") or []))),
        ("DHCP lease", st.join([
            f"from {net.get('dhcp_server')}" if net.get("dhcp_server") not in (None, "", "-") else "",
            f"for {format_duration(float(lease_seconds))}" if isinstance(lease_seconds, (int, float)) else "",
            f"granted {st.ts(net.get('lease_start'))}" if net.get("lease_start") else "",
        ], " ") if any(k in net for k in ("dhcp_server", "lease_seconds")) else ""),
        ("DHCP vendor class", ", ".join(str(v) for v in net.get("vendor_class") or [])),
    ]) + ([st.dim("  a public resolver bypasses internal DNS logging: check for DoH/tunnelling, "
                  "a hard-coded resolver (malware) or an unmanaged host")] if public_resolvers else []))

    merged: dict[tuple[int, str, str], dict] = {}
    for d in detections:  # the same detection from two analyzers is one row
        row = merged.setdefault((st.sev_rank(d.get("severity")), str(d.get("host_role", "-")), str(d.get("summary", "-")).lower()),
                                {"det": d, "sources": []})
        if str(d.get("source", "-")) not in row["sources"]:
            row["sources"].append(str(d.get("source", "-")))
    rep.section("Detections", st.table(
        ["Severity", "Role", "Detection", "Source", "Detail"],
        [[st.badge(r["det"].get("severity", "info")), r["det"].get("host_role", "-"), _redact_in_text(str(r["det"].get("summary", "-"))),
          ", ".join(r["sources"]), _redact_in_text(str(r["det"].get("details", "-")))]
         for _k, r in sorted(merged.items(), key=lambda kv: -kv[0][0])],
        widths=(None, None, 38, 12, 44), max_rows=10, noun="detection",
    ))

    # What a scan by this host found: the hosts that answered it are the
    # attacker's target list (and the next hosts to check for follow-on access).
    peer_names = dict(getattr(summary, "peer_names", None) or {})
    disc = dict(getattr(summary, "discovery", None) or {})
    found = list(disc.get("hosts") or [])
    asked = int(disc.get("asked", 0) or 0)
    scan_actor = any(re.search(r"scan|sweep|probe|enumerat|recon", str(d.get("summary", "")), re.I) for d in actor)
    if not scan_actor:
        # Without a scan detection, only an ARP sweep makes this a scan result:
        # a browsing host "found" every web server it connected to.
        found = [h for h in found if "ARP reply" in (h.get("via") or [])]
        asked = int(disc.get("arp_asked", 0) or 0)
    if scan_actor or int(disc.get("arp_asked", 0) or 0) >= ARP_SWEEP_MIN:
        rep.section("Found by this host's scan", [
            f"  asked {st.plural(asked, 'address', 'addresses')}; {st.plural(len(found), 'host')} answered"
            + (st.dim(" -- no reply to it is in the capture") if not found else "")
        ] + st.table(
            ["Host", "MAC", "Answered by", "Open ports", "Name"],
            [[h.get("ip", "-"),
              (f"{h.get('mac')} ({v})" if (v := mac_manufacturer(str(h.get("mac", "")))) not in ("", "-") else h.get("mac")) if h.get("mac") else "-",
              ", ".join(h.get("via") or []) or "-",
              ",".join(str(p) for p in h.get("ports") or []) or "-",
              ", ".join(peer_names.get(str(h.get("ip")), [])[:2]) or "-"] for h in found],
            max_rows=st.TOP_ROWS, noun="host",
        ))

    grouped_users: dict[tuple[str, str], dict] = {}
    for u in summary.user_evidence or []:
        name = str(u.get("username", "")).strip()
        if not name:
            continue
        entry = grouped_users.setdefault((name.lower(), str(u.get("domain", "")).strip().lower()),
                                         {"username": name, "domain": str(u.get("domain", "")).strip(), "methods": [], "where": ""})
        method = str(u.get("method", "")).strip()
        if method and method not in entry["methods"]:
            entry["methods"].append(method)
        entry["where"] = entry["where"] or str(u.get("location", "")).strip()
    rep.section("Accounts", st.table(
        ["Username", "Domain", "Seen via", "Where"],
        [[_redact_in_text(e["username"]), e["domain"] or "-", ", ".join(e["methods"]) or "-", e["where"] or "-"]
         for e in sorted(grouped_users.values(), key=lambda e: e["username"].lower())],
        widths=(None, None, None, 44), max_rows=10, noun="account",
    ) if grouped_users else [st.dim("  no user account recovered: no authenticated protocol carried a username for this host")])

    hosted = [i for i in (summary.services or []) if str(i.get("role", "")).lower() == "server" and str(i.get("asset", "")).startswith(f"{target}:")]
    rep.section("Services hosted", st.table(
        ["Service", "Port", "Proto", "Confirmed by", "Software", "Packets", "Bytes", "Clients"],
        [[i.get("service", "-"), i.get("port", "-"), i.get("protocol", "-"),
          "SYN/ACK" if i.get("handshake_confirmed") else str(i.get("discovery_method", "observed") or "observed"), i.get("software") or "-",
          st.count(i.get("packets", 0)), st.size(int(i.get("bytes", 0) or 0)), i.get("peers") or "-"] for i in hosted],
        align="lrlllrrl", widths=(None, None, None, None, 32, None, None, 36), max_rows=10, noun="service",
    ))

    inbound: dict[tuple[str, str, str], dict] = {}
    outbound: dict[tuple[str, str, str], dict] = {}
    for conv in summary.conversations or []:
        peer = str(conv.get("peer", "") or "")
        if not peer or peer == target:
            continue
        proto = str(conv.get("protocol", "-") or "-")
        names = conv.get("service_names") or {}
        inbound_ports = [p for p in (conv.get("local_service_ports") or [])
                         if int(p) in _HD_REMOTE_ACCESS_PORTS or names.get(str(p)) in _HD_REMOTE_ACCESS_NAMES]
        for store, ports in ((inbound, inbound_ports), (outbound, conv.get("remote_service_ports") or [])):
            for port in ports:
                row = store.setdefault((peer, str(int(port)), proto), {"packets": 0, "bytes": 0, "first": None, "last": None})
                if names.get(str(port)):
                    row["service"] = names[str(port)]
                row["packets"] += int(conv.get("packets", 0) or 0)
                row["bytes"] += int(conv.get("bytes", 0) or 0)
                for name, field_name, pick in (("first", "first_seen", min), ("last", "last_seen", max)):
                    value = conv.get(field_name)
                    if isinstance(value, (int, float)):
                        row[name] = value if row[name] is None else pick(row[name], value)
    rep.section("Remote access into this host", st.table(
        ["Peer", "Scope", "Port", "Service", "Proto", "Packets", "Bytes", "First", "Last"],
        [[st.bad(peer) if _is_public_ip(peer) else peer, st.bad("EXTERNAL") if _is_public_ip(peer) else "internal", port,
          _hd_service_name(port, {port: d.get("service", "")}), proto, st.count(d["packets"]), st.size(d["bytes"]), st.ts(d["first"]), st.ts(d["last"])]
         for (peer, port, proto), d in sorted(inbound.items(), key=lambda kv: -kv[1]["bytes"])],
        align="llrllrrll", max_rows=st.TOP_ROWS, tail=st.TOP_ROWS, noun="session",
    ) + ([st.dim("  confirm each is authorized (jump box / admin session) vs. lateral movement or unauthorized access")] if inbound else []))

    # UDP (and other handshake-less) services the host reached: the services
    # analyzer saw them (DNS, QUIC, NTP, syslog, SNMP, tunnels), but only TCP
    # with a SYN/ACK makes a "remote service" of a conversation, so UDP C2 and
    # DNS tunnelling never appeared here.
    for svc in summary.services or []:
        if str(svc.get("role", "")).lower() != "client":
            continue
        peer, _, port_text = str(svc.get("asset", "")).rpartition(":")
        proto = str(svc.get("protocol", "-") or "-")
        if not peer or not port_text.isdigit() or (peer, port_text, proto) in outbound:
            continue
        row = {"packets": 0, "bytes": 0, "first": None, "last": None}
        for conv in summary.conversations or []:
            if str(conv.get("peer", "")) != peer or str(conv.get("protocol", "")) != proto:
                continue
            if port_text not in str(conv.get("ports", "")).split(","):
                continue
            row["packets"] += int(conv.get("packets", 0) or 0)
            row["bytes"] += int(conv.get("bytes", 0) or 0)
            for name, field_name, pick in (("first", "first_seen", min), ("last", "last_seen", max)):
                value = conv.get(field_name)
                if isinstance(value, (int, float)):
                    row[name] = value if row[name] is None else pick(row[name], value)
        if not row["packets"]:
            row["packets"], row["bytes"] = int(svc.get("packets", 0) or 0), int(svc.get("bytes", 0) or 0)
        outbound[(peer, port_text, proto)] = row

    # Per-port counts where the services list has them: a conversation is a
    # host pair, and every port row of the pair carried the pair's totals.
    per_port = {}
    for svc in summary.services or []:
        if str(svc.get("role", "")).lower() != "client":
            continue
        peer_text, _, port_text = str(svc.get("asset", "")).rpartition(":")
        if peer_text and port_text.isdigit() and int(svc.get("packets", 0) or 0):
            per_port[(peer_text, port_text, str(svc.get("protocol", "-") or "-"))] = (
                int(svc.get("packets", 0) or 0), int(svc.get("bytes", 0) or 0))
    for key, row in outbound.items():
        if key in per_port:
            row["packets"], row["bytes"] = per_port[key]

    # The host's domain controller: a peer it reached on Kerberos and LDAP.
    reached = {}
    for peer_text, port_text, _proto in outbound:
        reached.setdefault(peer_text, set()).add(port_text)
    dcs = {peer_text for peer_text, ports in reached.items() if {"88", "389"} <= ports}

    def _access(peer: str, port: str, nbytes: int, service: str) -> str:
        if peer in dcs and port in ("88", "135", "139", "389", "445", "464", "593", "636", "3268", "3269"):
            return st.dim("domain controller")
        flag, paint = _hd_remote_access_flag(port, nbytes, _is_public_ip(peer), service)
        return paint(flag) if flag != "-" else "-"

    def _service(port: str, d: dict) -> str:
        return _hd_service_name(port, {port: d.get("service", "")}) if port.isdigit() else "-"

    wide = st.verbose()
    rep.section("Services reached", st.table(
        ["Remote host", "Name", "Port", "Service", "Access", "Bytes", "First"] + (["Proto", "Packets", "Last"] if wide else []),
        [[peer, ", ".join(peer_names.get(peer, [])[:2]) or "-", port if proto in ("TCP", "-") else f"{port}/{proto.lower()}",
          _service(port, d), _access(peer, port, d["bytes"], _service(port, d)), st.size(d["bytes"]),
          st.ts(d["first"])] + ([proto, st.count(d["packets"]), st.ts(d["last"])] if wide else [])
         for (peer, port, proto), d in sorted(outbound.items(), key=lambda kv: -kv[1]["bytes"])],
        align="llrllrl" + ("lrl" if wide else ""), widths=(None, 30, None, None, 19), max_rows=st.TOP_ROWS, tail=st.TOP_ROWS,
        noun="service",
    ))
    auth = list(getattr(summary, "auth_events", None) or [])
    auth_rows: dict[tuple, int] = {}
    for e in auth:  # identical events (same second, peer, account, kind) fold to one row
        key = (st.ts(e.get("ts")), str(e.get("protocol", "-")), str(e.get("direction", "-")), str(e.get("peer", "-")),
               _redact_in_text(str(e.get("username", "-"))), bool(e.get("secret_exposed")), str(e.get("kind", "-")))
        auth_rows[key] = auth_rows.get(key, 0) + 1
    rep.section("Authentication", st.table(
        ["Time", "Proto", "Direction", "Peer", "Account", "Secret", "Kind", "Times"],
        [[k[0], k[1], k[2], k[3], k[4], st.bad("EXPOSED") if k[5] else "-", k[6], n] for k, n in auth_rows.items()],
        align="lllllllr", max_rows=8, noun="event",
    ) + ([f"  {st.bad('!')} cleartext credential material exposed for this host: rotate the affected accounts"]
         if any(e.get("secret_exposed") for e in auth) else []))
    smb = list(getattr(summary, "smb_access", None) or [])

    def _admin(sa: dict) -> bool:
        # ADMIN$ and the drive shares (C$, D$ ...): what PsExec-style tools
        # write to. "C$" matched inside "IPC$", every named-pipe session.
        return bool(_ADMIN_SHARE_RE.search(str(sa.get("shares", ""))))

    rep.section("SMB share access", st.table(
        ["Role", "Peer", "Shares", "Account", "SMB", "Signing"],
        [[sa.get("role", "-"), sa.get("peer", "-"), st.bad(str(sa.get("shares", "-"))) if _admin(sa) else sa.get("shares", "-"),
          _redact_in_text(str(sa.get("user", "-"))), sa.get("version", "-"),
          st.bad("no") if str(sa.get("signing", "-")) == "no" else sa.get("signing", "-")] for sa in smb],
        widths=(None, None, 52), max_rows=6, noun="share session",
    ) + ([st.dim("  administrative-share access: review for PsExec-style lateral movement")] if any(_admin(sa) for sa in smb) else []))

    web = [i for i in (summary.web_requests or []) if str(i.get("src_ip", "")) == target]
    dns = [i for i in (summary.dns_queries or []) if str(i.get("src_ip", "")) == target]
    downloads = [i for i in (summary.file_transfers or []) if str(i.get("direction", "")).lower() == "download"
                 and str(i.get("dst_ip", "")) == target]
    # Files the host SENT: the exfiltration / staging / lateral-tool-transfer case.
    uploads = [i for i in (summary.file_transfers or []) if str(i.get("direction", "")).lower() == "upload"
               and str(i.get("src_ip", "")) == target]
    lookups = list(getattr(summary, "dns_lookups", None) or [])
    flagged_dns = [r for r in lookups if r.get("flags")]
    risky = sorted(web, key=lambda i: int(i.get("risk_score", 0) or 0), reverse=True)

    def _files_line(items: list[dict]) -> str:
        return (f"{st.plural(len(items), 'file')} ({st.size(sum(int(i.get('size_bytes') or i.get('bytes') or 0) for i in items))}): "
                + st.top(Counter(str(i.get("filename", "-")) for i in items), 4))

    rep.section("Activity", st.kv([
        ("Web", f"{st.plural(len(web), 'request')} to {st.plural(len({i.get('dst_ip') for i in web}), 'server')}"
         + (f" · riskiest: {i0.get('method', '-')} {st.cut(str(i0.get('host', '-')) + str(i0.get('uri', '')), 60)} "
            f"({i0.get('risk_level', '-')} {i0.get('risk_score', 0)})" if (i0 := (risky[0] if risky else None)) else "") if web else ""),
        # Flagged names inline; the full list stays --dnsqueries' job.
        ("DNS", (f"{st.plural(len(dns), 'lookup')} of {st.plural(len(lookups), 'name')}"
                 + st.dim(f" · --dnsqueries -ip {target} lists them")) if dns else ""),
        ("Flagged names", st.caution(f"{len(flagged_dns)}: ") + st.listing(
            [f"{st.cut(str(r.get('name')), 32)} ({', '.join(r.get('flags') or [])})" for r in flagged_dns], 2)
         if dns and flagged_dns else ""),
        ("Downloads", _files_line(downloads) if downloads else ""),
        ("Uploads", st.caution(_files_line(uploads)) if uploads else ""),
        ("TLS (as client)", st.top(Counter({str(f.get("sni", "-")): int(f.get("count", 0) or 0) for f in (summary.tls_fingerprints or [])}), 4)),
    ]))

    def _hashes(i: dict) -> str:
        return st.join([f"sha256={i.get('sha256')}" if i.get("sha256") else "", f"md5={i.get('md5')}" if i.get("md5") else ""], " ") or "-"

    rep.section("Uploads", st.table(
        ["File", "Destination", "Proto", "Type", "Hashes", "Events", "Size", "First", "Packet"],
        [[k[0], k[1], k[2], k[3], k[4], b["count"], st.size(b["bytes"]) if b["bytes"] else "-", format_ts(b["first"]), b["packet"]]
         for k, b in sorted(_grouped(uploads, lambda i: (str(i.get("filename", "-") or "-"),
                                                         f"{i.get('dst_ip', '-')}:{i.get('dst_port') if i.get('dst_port') is not None else '-'}",
                                                         str(i.get("protocol", "-")), str(i.get("file_type", "-") or "-"), _hashes(i)),
                                   first="first_seen", last="last_seen", size="size_bytes"), key=lambda kv: -kv[1]["bytes"])],
        max_rows=8, noun="upload",
    ) + ([st.dim("  files leaving this host: confirm the destination is sanctioned (exfiltration, staging or tool transfer)")] if uploads else []))

    ctf = list(getattr(summary, "ctf_findings", None) or [])
    rep.section("CTF flags", st.table(
        ["Candidate", "Confidence", "Decoded via", "Proto", "Flow", "Packet"],
        [[st.bad(str(f.get("candidate", "-"))) if str(f.get("confidence", "")).lower() == "high" else str(f.get("candidate", "-")),
          f.get("confidence", "-"), f.get("decode_chain", "-"), f.get("protocol", "-"),
          st.flow(f.get("src"), f.get("dst")), f.get("packet") or "-"] for f in ctf],
        widths=(60,), max_rows=8, noun="candidate",
    ))

    flagged_peers = [p for p in (getattr(summary, "peer_intel", None) or []) if str(p.get("intel", "-")) not in ("-", "")]
    rep.section("Peer intelligence", st.table(
        ["Peer", "Scope", "Geo / ASN / Org", "Flags", "Intel", "Packets"],
        [[st.bad(str(p.get("peer", "-"))), p.get("scope", "-"), p.get("geo", "-"), p.get("flags", "-"), st.bad(str(p.get("intel", "-"))),
          p.get("packets", "-")] for p in flagged_peers], max_rows=8, noun="peer",
    ))

    rep.section("Assessment", st.kv([
        ("Verdict", verdict), ("Confidence", f"{getattr(summary, 'host_confidence', 'low')} (score {int(getattr(summary, 'host_verdict_score', 0) or 0)})"),
        ("Role in detections", role),
    ]) + st.bullets([_redact_in_text(str(r)) for r in (getattr(summary, "host_verdict_reasons", None) or [])], max_items=None), detail=True)
    peer_risk = getattr(summary, "peer_risk", None) or Counter()
    rep.section("Traffic", st.kv([
        ("Packets", f"{summary.relevant_packets} relevant of {summary.total_packets} · {summary.packets_sent} sent / {summary.packets_recv} received"),
        ("Bytes", f"{summary.bytes_sent} sent / {summary.bytes_recv} received"),
        ("Window", f"{format_ts(summary.first_seen)} / {format_ts(summary.last_seen)}"),
        ("Duration", format_duration(summary.duration_seconds)),
        ("Peers", f"{len(peer_risk)} public of {len(summary.peer_counts or {})}" + (f" · top public: {st.top(peer_risk, None)}" if peer_risk else "")),
        ("All peers", st.top(Counter(summary.peer_counts or {}), None)),
        ("Protocols", st.top(Counter(summary.protocol_counts or {}), None)),
        ("Ports", st.top(Counter({str(k): v for k, v in (summary.port_counts or {}).items()}), None)),
        ("Attack categories", st.top(Counter(summary.attack_categories or {}), None)),
    ]), detail=True)
    rep.section("Web requests", st.table(
        ["Method", "Request", "Remote", "Status", "Risk", "Hits", "First", "Last", "Packet"],
        [[k[0], k[1], f"{k[2]}:{k[3]}", k[4], f"{k[5]} ({k[6]})", b["count"], format_ts(b["first"]), format_ts(b["last"]), b["packet"]]
         for k, b in sorted(_grouped(web, lambda i: (str(i.get("method", "-")), f"{i.get('host', '-')}{i.get('uri', '')}", str(i.get("dst_ip", "-")),
                                                     str(i.get("dst_port", "-")),
                                                     st.join([i.get("response_code"), i.get("response_name") if i.get("response_name") != "-" else ""], " ") or "-",
                                                     str(i.get("risk_level", "-")), str(i.get("risk_score", "-")))),
                            key=lambda kv: -kv[1]["count"])], max_rows=None,
    ), detail=True)

    rep.section("Downloads", st.table(
        ["File", "Source", "Proto", "Type", "Hashes", "Events", "Size", "First", "Last", "Packet"],
        [[k[0], k[1], k[2], k[3], k[4], b["count"], st.size(b["bytes"]) if b["bytes"] else "-", format_ts(b["first"]), format_ts(b["last"]), b["packet"]]
         for k, b in sorted(_grouped(downloads, lambda i: (str(i.get("filename", "-") or "-"),
                                                           f"{i.get('src_ip', '-')}:{i.get('src_port') if i.get('src_port') is not None else '-'}",
                                                           str(i.get("protocol", "-")), str(i.get("file_type", "-") or "-"), _hashes(i)),
                                     first="first_seen", last="last_seen", size="size_bytes"), key=lambda kv: -kv[1]["bytes"])], max_rows=None,
    ), detail=True)
    rep.section("TLS fingerprints", st.table(
        ["SNI", "Sessions", "Server", "JA3", "JA4"],
        [[f.get("sni", "-"), f.get("count", "-"), f.get("servers", "-"), f.get("ja3", "-"), f.get("ja4", "-")]
         for f in (summary.tls_fingerprints or [])], align="lrlll", max_rows=None,
    ), detail=True)
    emails = list(getattr(summary, "email_activity", None) or [])
    rep.section("E-mail", st.kv([("Role", str(emails[0].get("role", "-")) if emails else "")])
                + st.table(["Field", "Value", "Count"], [[e.get("field", "-"), st.bad(str(e.get("value", "-"))) if e.get("field") == "Password"
                                                          else _redact_in_text(str(e.get("value", "-"))), e.get("count", "-")] for e in emails],
                           align="llr", max_rows=None), detail=True)
    rep.section("Peers", st.table(
        ["Peer", "Scope", "Geo / ASN / Org", "Flags", "Intel", "Packets"],
        [[p.get("peer", "-"), p.get("scope", "-"), p.get("geo", "-"), p.get("flags", "-"), p.get("intel", "-"), p.get("packets", "-")]
         for p in (getattr(summary, "peer_intel", None) or [])], max_rows=None,
    ), detail=True)
    # One indicator per row, unshortened, for a SIEM / EDR / proxy-log sweep.
    iocs: dict[tuple[str, str], str] = {}

    def _ioc(kind: str, value: object, context: str = "") -> None:
        text = str(value or "").strip()
        if text and text != "-" and (kind, text) not in iocs:
            iocs[(kind, text)] = context

    for peer, pkts in Counter(summary.peer_counts or {}).most_common():
        if _is_public_ip(str(peer)):
            _ioc("ip", peer, st.join([", ".join(peer_names.get(str(peer), [])[:2]), f"{pkts} packets"]))
    internal_suffixes = (".local", ".arpa", ".localdomain", ".lan", ".home", ".internal", ".intranet", ".corp", ".localhost", ".home.arpa")
    for r in lookups:
        name = str(r.get("name", ""))
        if not name.endswith(internal_suffixes) and "." in name:
            _ioc("domain", name, st.join([f"{r.get('count')} lookups", ", ".join(r.get("flags") or [])]))
    for f in summary.tls_fingerprints or []:
        _ioc("domain", f.get("sni") if str(f.get("sni", "")).count(".") else "", "TLS SNI")
        for kind in ("ja3", "ja4"):
            for value in str(f.get(kind, "") or "").split(", "):
                _ioc(kind, value, f"TLS to {f.get('sni', '-')}")
    for i in web:
        if _is_public_ip(str(i.get("dst_ip", ""))):
            _ioc("url", f"{i.get('host', '')}{i.get('uri', '')}", f"{i.get('method', '-')} {i.get('response_code') or ''}".strip())
    for i in downloads + uploads:
        for kind in ("sha256", "md5"):
            _ioc(kind, i.get(kind), f"{i.get('direction', '-')} {i.get('filename', '-')}")
    for ua in uas:
        _ioc("user-agent", ua)
    rep.section("Indicators", st.table(
        ["Type", "Indicator", "Context"], [[k, v, c or "-"] for (k, v), c in iocs.items()], max_rows=None,
    ), detail=True)

    rep.section("Hostname evidence", st.table(
        ["Hostname", "Method", "Protocol", "Confidence", "Count", "Details"],
        [[h.get("hostname", "-"), h.get("method", "-"), h.get("protocol", "-"), h.get("confidence", "-"), h.get("count", "-"), h.get("details", "-")]
         for h in (summary.hostname_findings or []) if isinstance(h, dict)], max_rows=None,
    ) + st.bullets([str(e) for e in (summary.os_evidence or [])], max_items=None), detail=True)

    def _records(items: object) -> list[str]:
        return [_redact_in_text("  ".join(f"{k}={v}" for k, v in i.items()) if isinstance(i, dict) else str(i)) for i in (items or [])]

    for title, field_name in (("Attack path", "attack_path_steps"), ("Sequence violations", "sequence_violations"),
                              ("Evidence anchors", "evidence_anchors"), ("Artifacts", "artifacts")):
        rep.section(title, st.bullets(_records(getattr(summary, field_name, None)), max_items=None), detail=True)
    # The host's traffic, files and lookups in their own reports.
    rep.chain(
        (f"--timeline -ip {target}", "what it did, in order") if target else None,
        (f"--streams -ip {target}", "its sessions' content") if detections else None,
        (f"--files -ip {target}", "the files it fetched or sent, hashed") if downloads or uploads else None,
        (f"--dnsqueries -ip {target}", "every name it looked up") if dns else None,
    )
    return rep.render()
