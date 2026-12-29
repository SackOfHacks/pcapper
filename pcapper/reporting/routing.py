"""Rendered output for routing: what does not fit, then the routers with their
roles, the shared gateways, what changed, and the networks announced."""

from __future__ import annotations

from ..routing import BgpSession, Router, RoutingSummary
from . import _style as st
from ._kv import counter_line, findings_for


def _protection(text: str) -> str:
    return st.caution(text) if text.startswith("none") else text or "-"


def _knows(row: Router) -> str:
    return st.listing(sorted(row.neighbours), 2) or "-"


def _systems(row: BgpSession) -> str:
    return " <-> ".join(row.systems.get(peer, "?") for peer in (row.peer_a, row.peer_b)) if row.systems else "-"


def render_routing_summary(summary: RoutingSummary) -> str:
    rep = st.Report("Routing", summary.path)
    findings = findings_for(summary)
    if not summary.message_count:
        return rep.absent("routing protocol traffic", summary.errors)
    severity, text = st.verdict(findings, high="traffic can be drawn away by a routing protocol", medium="routing changes to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.message_count, "routing message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        st.top(summary.protocols, None),
        st.plural(len({row.address for row in summary.routers.values()}), "router") if summary.routers else "",
        st.plural(len({row.network for row in summary.networks.values()}), "network") + " announced" if summary.networks else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    routers = sorted(summary.routers.values(), key=lambda row: (row.protocol, row.area, row.address))
    rep.section("Routers", st.table(
        ["Protocol", "Router", "Identity", "Name", "Area or AS", "Role", "Priority", "Authentication", "Neighbours", "Messages", "First", "Last"],
        [[row.protocol, row.address, row.identity or "-", row.name or "-", row.area or "-", ", ".join(row.roles) or "-", row.priority or "-",
          _protection(row.protection), _knows(row), st.count(sum(row.messages.values())), st.ts(row.first_seen), st.ts(row.last_seen)]
         for row in routers],
        align="llllllrllrll", noun="router", spare=("Identity", "Name", "Role", "Priority", "Area or AS", "Neighbours"),
        below={"Last": (), "First": (), "Neighbours": [_knows(row) if row.neighbours else "" for row in routers],
               "Role": [", ".join(row.roles) for row in routers]},
    ))
    rep.section("Shared gateways", st.table(
        ["Protocol", "Group", "Address", "Router", "State", "Priority", "Authentication", "Messages", "First", "Last"],
        [[row.protocol, row.group, row.address or "-", row.router, st.strong(row.state) if row.state == "active" else row.state, row.priority,
          _protection(row.protection), st.count(row.message_count), st.ts(row.first_seen), st.ts(row.last_seen)]
         for row in sorted(summary.gateways.values(), key=lambda row: (row.protocol, row.group, row.address, row.state != "active", row.router))],
        align="lllllrlrll", noun="router", below={"Last": ()},
    ))
    rep.section("BGP sessions", st.table(
        ["Peers", "Systems", "Identities", "State", "Signed", "Messages", "First", "Last"],
        [[f"{row.peer_a} <-> {row.peer_b}", _systems(row), ", ".join(row.identities.values()) or "-", row.state,
          "yes" if row.signed else st.caution("no"), st.count(sum(row.messages.values())), st.ts(row.first_seen), st.ts(row.last_seen)]
         for row in summary.sessions.values()],
        align="lllllrll", noun="session", spare=("Systems", "Identities"), below={"Last": ()},
    ))
    rep.section("Changes", st.table(
        ["Time", "Packet", "Protocol", "Router", "Neighbour", "What"],
        [[st.ts(row.ts), st.count(row.packet), row.protocol, row.router, row.other or "-", row.what] for row in summary.changes],
        align="lrllll", noun="change",
    ))
    rep.section("Networks announced", st.table(
        ["Network", "Protocol", "Router", "Via", "Times", "Withdrawn", "First"],
        [[row.network, row.protocol, row.router, row.via or "-", st.count(row.announced_count),
          st.count(row.withdrawn_count) if row.withdrawn_count else "-", st.ts(row.first_seen)]
         for row in sorted(summary.networks.values(), key=lambda row: (row.protocol, row.network != "0.0.0.0/0", row.first_seen or 0, row.network))],
        align="llllrrl", noun="network", spare=("Withdrawn", "Via"),
    ))
    if summary.groups or summary.queriers:
        rep.section("Multicast groups", st.table(
            ["Group", "Members", "Left", "Reports"],
            [[row.group, st.listing(sorted(row.members), 3) or "-", st.listing(sorted(row.left), 2) or "-", st.count(row.report_count)]
             for row in sorted(summary.groups.values(), key=lambda row: (-len(row.members), row.group))],
            align="lllr", noun="group", spare=("Left",),
        ) + st.kv([counter_line("Asked for by", summary.queriers, 5)]), detail=bool(summary.routers or summary.gateways))
    rep.section("Messages", st.table(
        ["Protocol", "Router", "Messages"], [[row.protocol, row.address, st.top(row.messages, None)] for row in routers], noun="router",
    ), detail=True)

    host = st.focus_host(findings)
    rep.chain(
        (f"--timeline -ip {host}", "what it did before and after") if host and st.material(findings) else None,
        ("--arp", "who answers for the gateway's address on the wire") if summary.gateways else None,
        ("--icmp", "redirects, the other way to change a host's route") if summary.routers or summary.gateways else None,
        ("--creds", "the password that the routers show in clear") if summary.cleartext_auth else None,
    )
    return rep.render()
