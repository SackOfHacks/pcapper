"""Rendered output for DHCP: attacks on or through the protocol first; then the
servers with the settings they hand out, and every client with its name,
address, lease and system."""

from __future__ import annotations

from ..dhcp import DhcpClient, DhcpServer, DhcpSummary
from ..ipmac import mac_manufacturer
from ..utils import format_duration
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for

_MORE_SETTINGS = (("proxy", "proxy script"), ("routes", "routes"), ("boot", "boot file"), ("tftp", "TFTP server"), ("ntp", "NTP server"))


def _setting(server: DhcpServer, key: str) -> str:
    return ", ".join(value for value, _n in server.settings.get(key, {}).most_common(3)) if server.settings.get(key) else "-"


def _more(server: DhcpServer) -> str:
    return st.folded(_redact_in_text(" · ".join(f"{label} {_setting(server, key)}" for key, label in _MORE_SETTINGS if server.settings.get(key))))


def _system(client: DhcpClient) -> str:
    """What the client is: its system, what it calls itself, or who made it."""
    if client.system or client.vendor_class:
        return client.system or client.vendor_class
    return (mac_manufacturer(client.client_mac) or "-").split(",")[0]


def _lease(seconds: object) -> str:
    if not isinstance(seconds, int) or not seconds:
        return "-"
    return "unlimited" if seconds == 0xFFFFFFFF else format_duration(seconds)


def render_dhcp_summary(summary: DhcpSummary, limit: int = 15, verbose: bool = False) -> str:
    rep = st.Report("DHCP", summary.path)
    if not summary.dhcp_packets:
        return rep.absent("DHCP traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="DHCP turned against the network", medium="DHCP activity to review")
    rep.headline(severity, text, st.join([st.plural(summary.dhcp_packets, "DHCP message"), counter_line("", summary.message_types, 6)[1]]))
    unanswered = sum(client.result == "unanswered" for client in summary.clients)
    rep.scope(st.join([
        st.duration(summary.duration) if summary.duration else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
        st.plural(len(summary.clients), "client") + (f" ({unanswered:,} without an answer)" if unanswered else ""),
        st.plural(len(summary.servers), "server"), st.plural(len(summary.relays), "relay") if summary.relays else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rep.section("Servers", st.table(
        ["Server", "MAC", "Router", "DNS server", "Domain", "Lease", "Clients"],
        [[s.server or "-", ", ".join(s.macs[:2]) or "-", _setting(s, "router"), _setting(s, "dns"), _setting(s, "domain"),
          _setting(s, "lease"), st.count(len(s.clients))] for s in summary.servers],
        align="llllllr", noun="server", beneath=[_more(s) for s in summary.servers],
    ))
    rep.section("Clients", st.table(
        ["Client", "Host name", "Address", "Result", "Server", "Lease", "System or maker"] + (["Messages", "First", "Last"] if st.verbose() else []),
        [[c.client_mac, _redact_in_text(c.hostname) or "-", c.client_ip or (f"{c.wanted}?" if c.wanted else "-"),
          st.caution(c.result) if c.result in ("refused", "declined", "unanswered") else c.result, c.server or "-", _lease(c.lease_seconds), _system(c)]
         + ([st.count(c.messages), st.ts(c.first_seen), st.ts(c.last_seen)] if st.verbose() else []) for c in summary.clients],
        align="lllllllrll", widths=(None, 20, None, None, None, None, 24), max_rows=12, noun="client",
    ))

    # ---- reference (-v) --------------------------------------------------
    rep.section("Leases", st.table(
        ["Address", "Client", "Host name", "Server", "Lease", "Start", "End", "Released", "Renewals"],
        [[row.client_ip, row.client_mac, _redact_in_text(row.hostname) or "-", row.server or "-", _lease(row.lease_seconds), st.ts(row.lease_start),
          st.ts(row.lease_end), st.ts(row.released), st.count(row.messages - 1)] for row in summary.host_leases],
        align="llllllllr", max_rows=None,
    ), detail=True)
    rep.section("Option lists", st.table(
        ["Client", "Options it asks for", "Vendor class"],
        [[c.client_mac, c.fingerprint or "-", _redact_in_text(c.vendor_class) or "-"] for c in summary.clients if c.fingerprint or c.vendor_class],
        max_rows=None,
    ), detail=True)
    rep.section("Options", st.table(
        ["Option", "Messages", "Values"],
        [[name, st.count(n), _redact_in_text(st.top(summary.option_values.get(name) or {}, 12))] for name, n in summary.option_counts.most_common()],
        align="lrl", max_rows=None,
    ), detail=True)
    rep.section("Conversations", st.table(
        ["Flow", "Sender's MAC", "Message", "Packets", "First", "Last"],
        [[st.flow(row["src_ip"], row["dst_ip"]), row["src_mac"] or "-", row["message"], st.count(row["packets"]), st.ts(row["first_seen"]),
          st.ts(row["last_seen"])] for row in summary.conversations], align="lllrll", max_rows=None,
    ), detail=True)
    rep.section("Counters", st.kv([
        counter_line("Messages", summary.message_types, None),
        counter_line("Relays", summary.relays, None),
        counter_line("Domains", summary.domains, None),
    ]), detail=True)

    host = st.focus_host(findings)
    rep.chain(
        (f"--hostdetails -ip {host}", "the host behind the finding") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
        ("--arp", "whose MAC answers for the router") if any(f.severity in ("HIGH", "CRITICAL") for f in findings) else None,
        ("--dns", "who answered the clients' names") if any(f.title.startswith(("Two DHCP servers hand", "DHCPv6 server")) for f in findings) else None,
    )
    return rep.render()
