"""Rendered output for --mac (IP -> MAC).

Without ``-ip``: the segment's hosts with their MAC and maker, the gateways
(one MAC fronting many addresses: every internet address on a LAN carries
the router's MAC, which says nothing about the host) and any address two
MACs claim. With ``-ip``: that address's MACs. ARP and Ethernet sightings of
one pair are one row."""

from __future__ import annotations

from ..ipmac import MacLookupSummary, l2_inventory, mac_manufacturer
from ..utils import is_private_ip
from . import _style as st


def _vendor(mac: str) -> str:
    return st.cut(mac_manufacturer(mac), 20)


def render_mac_lookup_summary(summary: MacLookupSummary) -> str:
    rep = st.Report("IP -> MAC", summary.path)
    inv = l2_inventory(list(summary.associations or []))
    searched = f"{st.count(summary.total_packets)} packets searched"
    query = summary.query_ip

    if query:
        pairs = [p for p in inv.hosts if p.ip == query]
        if not pairs:
            rep.headline(False, f"no MAC seen for {query}", searched)
        else:
            text = f"{query}: {st.plural(len(pairs), 'MAC')}"
            rep.headline(False, st.caution(text + " claim it") if len(pairs) > 1 else text, searched)
        if not is_private_ip(query):
            rep.scope("a public address: its frames carry the next hop's MAC (the gateway), not the host's")
        if summary.errors:
            rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])
        rep.section("MACs", st.table(
            ["MAC", "Manufacturer", "Seen as", "Frames", "ARP claims"],
            [[p.mac, _vendor(p.mac), ", ".join(p.methods), st.count(p.frames), st.count(p.arp_claims)] for p in pairs],
            align="lllrr", noun="MAC",
        ))
        if len(pairs) > 1:
            rep.section("Note", [f"  {st.caution('!')} two MACs for one address: failover, a reassigned lease or ARP spoofing"])
        rep.chain(
            *([("--arp", "whether the second MAC is spoofing it")] if len(pairs) > 1 else []),
            (f"--hostdetails -ip {query}", "what the address did"),
            *([(f"--ip -mac {pairs[0].mac}", "every address that MAC carries")] if pairs else []),
        )
        return rep.render()

    gw_macs = {g.mac for g in inv.gateways}
    local = [p for p in inv.hosts if p.mac not in gw_macs or p.arp_claims]
    behind = sum(len(g.fronted) for g in inv.gateways)
    rep.headline(False, st.join([
        st.plural(len({p.ip for p in local}), "address", "addresses"),
        st.plural(len({p.mac for p in local}), "MAC"),
        st.plural(len(inv.gateways), "gateway"),
    ]), searched)
    scope = [f"{st.plural(behind, 'address', 'addresses')} behind the gateways (their MAC is the gateway's)"] if behind else []
    if inv.conflicts:
        scope.append(st.caution(f"{st.plural(len(inv.conflicts), 'address', 'addresses')} claimed by two MACs"))
    if inv.multi_claims:
        scope.append(st.caution(f"{st.plural(len(inv.multi_claims), 'MAC')} answering ARP for several addresses "
                                "(proxy ARP, aliases or ARP poisoning)"))
    if scope:
        rep.scope(st.join(scope))
    if summary.errors:
        rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])

    rep.section("Hosts", st.table(
        ["IP", "MAC", "Manufacturer", "Seen as", "Frames"],
        [[p.ip, st.caution(p.mac) if p.ip in inv.conflicts else p.mac, _vendor(p.mac), ", ".join(p.methods),
          st.count(p.frames)] for p in local],
        align="llllr", noun="host",
    ))
    rep.section("Gateways", st.table(
        ["MAC", "Manufacturer", "Own IP", "Fronts", "Frames"],
        [[g.mac, _vendor(g.mac), (st.caution if len(g.own_ips) > 1 else str)(", ".join(g.own_ips) or "-"),
          st.plural(len(g.fronted), "address", "addresses"), st.count(g.frames)] for g in inv.gateways],
        align="lllrr", noun="gateway",
    ))
    rep.section("Claimed by two MACs", st.table(
        ["IP", "MACs"], [[ip, ", ".join(f"{m} ({_vendor(m)})" for m in macs)] for ip, macs in inv.conflicts.items()],
        noun="address",
    ))
    busiest = next((p.ip for p in local if is_private_ip(p.ip)), "")
    rep.chain(
        *([("--arp", "whether a MAC is spoofing an address")] if inv.conflicts or inv.multi_claims else []),
        *([(f"--ip -mac {inv.gateways[0].mac}", "the addresses behind the gateway, with their names")] if inv.gateways else []),
        *([(f"--hostdetails -ip {busiest}", "the busiest local host")] if busiest else []),
    )
    return rep.render()
