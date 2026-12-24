"""Rendered output for --ip (MAC -> IP).

Without ``-mac``: one row per MAC with its addresses and their names; a
gateway's row says what it fronts instead of listing every internet address
behind it. With ``-mac``: that MAC's addresses, and for a gateway the
addresses behind it, busiest first, with the names DNS gave them."""

from __future__ import annotations

from ..ipmac import IpLookupSummary, l2_inventory, mac_manufacturer
from . import _style as st


def _names(names: dict[str, list[str]], ips: list[str], width: int = 40) -> str:
    seen: list[str] = []
    for ip in ips:
        for name in names.get(ip, []):
            if name not in seen:
                seen.append(name)
    return st.cut(", ".join(seen), width) or "-"


def render_ip_lookup_summary(summary: IpLookupSummary) -> str:
    rep = st.Report("MAC -> IP", summary.path)
    inv = l2_inventory(list(summary.associations or []))
    names = summary.ip_hostnames or {}
    searched = f"{st.count(summary.total_packets)} packets searched"
    query = summary.query_mac

    if query:
        gateway = next((g for g in inv.gateways if g.mac == query), None)
        vendor = mac_manufacturer(query)
        label = f"{query} ({vendor})" if vendor != "-" else query
        if gateway is not None:
            rep.headline(False, f"{label}: a gateway fronting {st.plural(len(gateway.fronted), 'address', 'addresses')}", searched)
            if gateway.own_ips:
                own = f"it answers ARP for {', '.join(gateway.own_ips)}"
                rep.scope(st.caution(own + ": proxy ARP, aliases or ARP poisoning (--arp)") if len(gateway.own_ips) > 1 else own)
        else:
            pairs = [p for p in inv.hosts if p.mac == query]
            rep.headline(False, f"{label}: {st.plural(len(pairs), 'address', 'addresses')}" if pairs else f"no address seen for {query}",
                         searched)
        if summary.errors:
            rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])
        if gateway is not None:
            rep.section("Behind it", st.ranked(
                ["IP", "Names", "Frames"],
                [[ip, _names(names, [ip], 70), st.count(n)] for ip, n in gateway.fronted],
                align="llr", noun="address",
            ))
        else:
            rep.section("Addresses", st.table(
                ["IP", "Names", "Seen as", "Frames", "ARP claims"],
                [[p.ip, _names(names, [p.ip], 50), ", ".join(p.methods), st.count(p.frames), st.count(p.arp_claims)]
                 for p in inv.hosts if p.mac == query],
                align="lllrr", noun="address",
            ))
        first = gateway.own_ips[0] if gateway is not None and gateway.own_ips else next(
            (p.ip for p in inv.hosts if p.mac == query), "")
        rep.chain(*([(f"--hostdetails -ip {first}", "what that address did")] if first else []),
                  ("--arp", "who answers ARP for which address"))
        return rep.render()

    gw = {g.mac: g for g in inv.gateways}
    by_mac: dict[str, list] = {}
    for p in inv.hosts:
        by_mac.setdefault(p.mac, []).append(p)
    for mac in gw:
        by_mac.setdefault(mac, [])
    rows = []
    for mac, pairs in by_mac.items():
        ips = [p.ip for p in pairs]
        frames = gw[mac].frames if mac in gw else sum(p.frames for p in pairs)
        addresses = ", ".join(ips) or "-"
        if mac in gw:
            addresses = (", ".join(gw[mac].own_ips) + " + " if gw[mac].own_ips else "") + f"{len(gw[mac].fronted)} behind it"
        rows.append((frames, [mac, st.cut(mac_manufacturer(mac), 20), st.cut(addresses, 34), _names(names, ips), st.count(frames)]))
    rows.sort(key=lambda r: -r[0])
    rep.headline(False, st.join([st.plural(len(by_mac), "MAC"), st.plural(len(inv.gateways), "gateway")]), searched)
    if summary.errors:
        rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])
    rep.section("MACs", st.table(["MAC", "Manufacturer", "Addresses", "Names", "Frames"], [r for _, r in rows],
                                 align="llllr", noun="MAC"))
    rep.chain(*([(f"--ip -mac {inv.gateways[0].mac}", "the addresses behind the gateway, with their names")]
                if inv.gateways else []), ("--mac", "each address's MAC, and any address two MACs claim"))
    return rep.render()
