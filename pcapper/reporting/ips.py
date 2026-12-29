"""Rendered output for --ips (IP intelligence): findings and threat-intel
hits first, then every host -- internal or external, its role (server,
client, scanner, DC ...), names, geo/ASN and the services it offered --
then top talkers, scanners, lateral movement and TLS reputation. Endpoint,
conversation and profile tables are -v."""

from __future__ import annotations


from ..ips import IpSummary, host_role
from ..utils import format_duration, format_ts, ip_object
from ..utils import is_public_ip as _is_public_ip
from . import _style as st
from ._kv import counter_line, findings_for

_CATEGORY_ORDER = ["public", "private", "multicast", "broadcast", "loopback", "link_local", "reserved", "unspecified", "invalid",
                   "unknown"]


def _intel_signal(item: dict) -> tuple[str, str]:
    source = str(item.get("source", ""))
    details: list[str] = []
    signal = "-"
    if source == "AbuseIPDB":
        if item.get("score") is not None:
            signal = f"score {item.get('score')}"
        for key in ("reports", "usage", "country"):
            if item.get(key):
                details.append(f"{key} {item.get(key)}")
    elif source == "OTX":
        if item.get("pulses") is not None:
            signal = f"pulses {item.get('pulses')}"
    elif source == "VirusTotal":
        signal = f"mal {item.get('malicious')} / sus {item.get('suspicious')}"
        if item.get("harmless") is not None:
            details.append(f"harmless {item.get('harmless')}")
    return signal, "; ".join(details) or "-"


def _group_address(text: str) -> str:
    """"multicast" or "broadcast" for an address that is no host."""
    address = ip_object(text)
    if address is None:
        return ""
    if address.is_multicast:
        return "multicast"
    if address.is_unspecified:
        return "no address yet"
    return "broadcast" if text == "255.255.255.255" or (address.version == 4 and address.is_private and text.endswith(".255")) else ""


def render_ips_summary(summary: IpSummary, limit: int = 12, verbose: bool = False) -> str:
    rep = st.Report("IP intelligence", summary.path)
    findings = findings_for(summary)
    if not summary.total_packets and not st.material(findings):
        return rep.absent("IP traffic", summary.errors)
    severity, text = st.verdict(findings, high="high-severity IP activity: investigate", medium="IP activity to review")
    rep.headline(severity, text, st.join([
        f"{st.plural(summary.unique_ips, 'IP')} ({summary.ipv4_count} v4, {summary.ipv6_count} v6)",
        f"{st.plural(summary.total_packets, 'packet')} · {st.size(summary.total_bytes)}",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([f"{st.plural(summary.unique_sources, 'source')} -> {st.plural(summary.unique_destinations, 'destination')}",
                       st.plural(summary.tls_client_hellos, "TLS session") if summary.tls_client_hellos else ""]))
    rep.errors(summary.errors)
    rep.findings(findings)

    intel = list(summary.intel_findings or [])
    rep.section("Threat intel", st.table(
        ["IP", "Source", "Signal", "Details"], [[i.get("ip", "-"), i.get("source", "-"), *_intel_signal(i)] for i in intel],
        max_rows=15, noun="hit",
    ))

    endpoints = {ep.ip: ep for ep in summary.endpoints}
    tcp_served, udp_served = summary.confirmed_tcp_service_ports, summary.confirmed_udp_service_ports
    scanners = set(summary.scanners)
    enrichment = getattr(summary, "ip_enrichment", {}) or {}
    os_by_ip = getattr(summary, "ip_os", {}) or {}
    host_rows = []
    ranked_ips = sorted(set(summary.ip_mac_counts) | set(endpoints),
                        # ties by address: a set's order changes from run to run
                        key=lambda ip: (-(endpoints[ip].bytes_total if ip in endpoints else 0), ip))
    for ip in ranked_ips:
        external = _is_public_ip(ip)
        ep = endpoints.get(ip)
        served = [str(port) for port in tcp_served.get(ip, [])[:8]] + [f"udp {port}" for port in udp_served.get(ip, [])[:4]]
        group = _group_address(ip)
        role = group or host_role(summary, ip)
        name_text = ", ".join((summary.ip_hostnames or {}).get(ip, [])[:2]) or "-"
        if os_by_ip.get(ip):
            name_text = f"{name_text} [{os_by_ip[ip].split(' (')[0]}]" if name_text != "-" else f"[{os_by_ip[ip].split(' (')[0]}]"
        enr = enrichment.get(ip, {})
        geo = [str(enr.get("country") or enr.get("geo") or "")] + [str(enr.get("asn") or enr.get("org") or "")]
        flags = [f for f in ("hosting", "proxy", "mobile") if enr.get(f)]
        geo_text = " · ".join(g for g in geo if g) + (f" [{','.join(flags)}]" if flags else "")
        macs = ", ".join(sorted((summary.ip_mac_counts or {}).get(ip, {}))) or "-"
        host_rows.append([
            st.bad(ip) if external and ip in scanners else ip, "-" if group else "public" if external else "internal", role, name_text,
            geo_text or "-", ", ".join(served) or "-",
            st.size(ep.bytes_sent) if ep else "-", st.size(ep.bytes_recv) if ep else "-",
        ] + ([st.count(ep.packets_sent) if ep else "-", st.count(ep.packets_recv) if ep else "-", macs] if st.verbose() else []))
    rep.section("Hosts", st.table(
        ["IP", "Side", "Role", "Names", "Geo / ASN", "Serves", "Sent", "Received"]
        + (["Packets sent", "Packets received", "MACs"] if st.verbose() else []), host_rows,
        widths=(None, None, None, 40, 40, 24), max_rows=st.TOP_ROWS, tail=st.TOP_ROWS, noun="host", align="llllllrrrrl",
        spare=("Geo / ASN", "Names", "Serves"),
    ))
    total = summary.total_packets or 1
    def _share(k: object, v: object) -> str:
        return f"{k} ({st.plural(v, 'packet')}, {v / total:.1%})" if st.verbose() else f"{k} ({v / total:.0%})"

    rep.section("Top talkers", st.kv([("Sources", st.top(summary.src_counts, 6, fmt=_share)),
                                      ("Destinations", st.top(summary.dst_counts, 6, fmt=_share))]))
    rep.section("Lateral movement", st.table(
        ["Client", "Internal hosts reached", "Services"],
        [[i["ip"], st.count(i["host_count"]), ", ".join(f"{name} ({len(hosts)})" for name, hosts in i["services"].items())]
         for i in sorted(summary.lateral_movement_scores or [], key=lambda x: x["host_count"], reverse=True)],
        align="lrl", max_rows=5, noun="host",
    ))
    rep.section("TLS reputation", st.table(
        ["Type", "Fingerprint", "Listed as", "Client", "Server", "Sessions"],
        [[hit["type"], hit["fingerprint"], st.bad(str(hit["label"])), st.several(hit["clients"]), st.several(hit["servers"]),
          st.count(hit["count"])] for hit in summary.ja_reputation_hits or []], align="lllllr", max_rows=10, noun="fingerprint",
    ))

    rep.section("Protocols and addressing", st.kv([
        ("Protocols", st.top(summary.protocol_counts, None, fmt=lambda k, v: f"{k} ({v}, {v / total:.1%})")),
        ("Addressing", ", ".join(f"{c.replace('_', ' ')} ({summary.ip_category_counts[c]})" for c in _CATEGORY_ORDER
                                 if summary.ip_category_counts.get(c, 0))),
        counter_line("Server names asked for", getattr(summary, "sni_counts", None), None),
        counter_line("JA3", getattr(summary, "ja3_counts", None), None),
        counter_line("JA4", getattr(summary, "ja4_counts", None), None),
        counter_line("JA4S", getattr(summary, "ja4s_counts", None), None),
    ]), detail=True)
    eps = sorted(summary.endpoints, key=lambda e: e.bytes_total, reverse=True)
    rep.section("Endpoints", st.table(
        ["IP", "Sent", "Received", "Total", "Peers", "Ports", "Protocols", "Geo", "ASN", "First", "Last", "Duration"],
        [[e.ip, st.size(e.bytes_sent), st.size(e.bytes_recv), st.size(e.bytes_total), len(e.peers),
          ",".join(str(p) for p in e.ports) or "-", ",".join(e.protocols) or "-", e.geo or "-", e.asn or "-", format_ts(e.first_seen),
          format_ts(e.last_seen), format_duration(e.last_seen - e.first_seen) if e.first_seen is not None and e.last_seen is not None else "-"]
         for e in eps], align="lrrrrlllllll", max_rows=None,
    ), detail=True)
    rep.section("Conversations", st.table(
        ["Source", "Destination", "Proto", "Packets", "Bytes", "Duration", "Ports"],
        [[c.src, c.dst, c.protocol, st.count(c.packets), st.size(c.bytes),
          format_duration(c.last_seen - c.first_seen) if c.first_seen is not None and c.last_seen is not None else "-",
          ",".join(str(p) for p in c.ports) or "-"] for c in sorted(summary.conversations, key=lambda c: c.bytes, reverse=True)],
        align="lllrrll", max_rows=None,
    ), detail=True)
    from ..utils import is_private_ip as _private

    busiest = next((ip for ip, _n in (summary.src_counts or {}).most_common() if _private(str(ip))), "")
    rep.chain(
        ("--compromised", "which hosts are victims, which the infrastructure they reached"),
        (f"--hostdetails -ip {busiest}", "the busiest internal host") if busiest else None,
        ("--certificates", "who the encrypted peers claim to be") if getattr(summary, "tls_client_hellos", 0) else None,
    )
    return rep.render()
