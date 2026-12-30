"""Rendered output for SSH: findings, who logged on where and how that went, the
servers with their programs and keys, and the clients' programs. What went on
inside is encrypted; how a logon went is read from the size of the answers."""

from __future__ import annotations

from ..ssh import SshSummary
from ..utils import is_public_ip
from . import _style as st
from ._kv import findings_for


def _place(address: str, port: int) -> str:
    return address if port == 22 else f"{address}:{port}"


def _name(text: str) -> str:
    """An algorithm without the domain of who thought it out."""
    return text if st.verbose() else text.replace("-cert-v01@openssh.com", " certificate").replace("@openssh.com", "").replace("@libssh.org", "")


def _logon(text: str) -> str:
    return st.caution(text) if text == "refused" else text


def render_ssh_summary(summary: SshSummary) -> str:
    rep = st.Report("SSH", summary.path)
    findings = findings_for(summary)
    if not summary.session_count and not summary.others and not findings:
        return rep.absent("SSH traffic", summary.errors)
    severity, text = st.verdict(findings, high="SSH used for an attack", medium="SSH activity to review", low="weak spots of the SSH servers")
    rep.headline(severity, text, st.join([
        st.plural(summary.session_count, "connection") if summary.session_count else "no connection of its own",
        f"{st.plural(len(summary.client_counts), 'client')} -> {st.plural(len(summary.server_counts), 'server')}" if summary.session_count else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"{st.plural(summary.ssh_packets, 'packet')} with data, {st.size(summary.client_bytes)} sent, {st.size(summary.server_bytes)} received",
    ]) if summary.session_count else "")
    rep.errors(summary.errors)
    rep.findings(findings)
    logons = st.table(
        ["First", "Client", "Server", "Logon", "Connections", "Refused", "Sent", "Received"] + (["Last"] if st.verbose() else []),
        [[st.ts(row.first_seen), row.client, _place(row.server, row.server_port), _logon(row.logon), st.count(row.session_count),
          st.count(row.refused_count) if row.refused_count else "-", st.size(row.client_bytes), st.size(row.server_bytes)]
         + ([st.ts(row.last_seen)] if st.verbose() else []) for row in summary.logons],
        align="llllrrrrl", noun="row", spare=("Refused",), keep=("Logon",),
    )
    if any(row.logon.startswith(("accepted", "refused")) for row in summary.logons):
        logons.append(st.dim("  the logon is encrypted: how it went is read from the size of the server's answers"))
    rep.section("Logons", logons)
    rep.section("Servers", st.table(
        ["Server", "Program", "Protocol", "Connections", "Key exchange", "Cipher"] + (["MAC", "Signature", "HASSH"] if st.verbose() else []),
        [[_place(row.address, row.port), row.software or "-", row.protocol if row.protocol != "2.0" or st.verbose() else "-", st.count(row.session_count),
          _name(st.several(row.kex)), _name(st.several(row.ciphers))]
         + ([st.several(row.macs), st.several(row.signatures), st.several(row.hassh)] if st.verbose() else []) for row in summary.servers],
        align="lllrlllll", noun="server", spare=("Protocol",), keep=("Program",),
    ))
    rep.section("Host keys", st.table(
        ["Server", "Kind", "Fingerprint", "Connections"] + (["First", "Last"] if st.verbose() else []),
        [[_place(row.server, row.port), _name(row.kind) + (f", {row.bits:,} bits" if row.bits else ""), row.fingerprint, st.count(row.session_count)]
         + ([st.ts(row.first_seen), st.ts(row.last_seen)] if st.verbose() else []) for row in summary.host_keys],
        align="lllrll", noun="key", keep=("Fingerprint",),
    ))
    rep.section("Client programs", st.table(
        ["Program", "HASSH", "Connections", "Clients"],
        [[row.software or "-", row.hassh, st.count(row.session_count), st.several(row.clients, 3)] for row in summary.clients],
        align="llrl", noun="program",
    ))
    rep.section("Something else on SSH's port", st.table(
        ["Client", "Server", "Spoke", "Connections", "Sent", "Received", "First"],
        [[row.client, f"{row.server}:{row.server_port}", row.spoken, st.count(row.connection_count), st.size(row.client_bytes), st.size(row.server_bytes),
          st.ts(row.first_seen)] for row in summary.others],
        align="lllrrrl", noun="row",
    ))
    rep.section("Connections", st.table(
        ["Start", "Client", "Server", "Logon", "Refused", "Sent", "Received", "Lasted", "Packet"],
        [[st.ts(row.first_seen), f"{row.client}:{row.client_port}", f"{row.server}:{row.server_port}", row.logon + (", server dialled" if row.dialled_out else ""),
          st.count(row.refused_count), st.size(row.client_bytes), st.size(row.server_bytes),
          st.duration((row.last_seen or 0.0) - (row.first_seen or 0.0)), st.count(row.packet)] for row in summary.connections],
        align="llllrrrlr", noun="connection",
    ), detail=True)
    host = st.focus_host(findings) or next((row.client for row in summary.logons), "")
    rep.chain(
        (f"--hostdetails -ip {host}", "the host behind it") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
        ("--exfil", "whether data left the network") if any(is_public_ip(row.server) and row.client_bytes for row in summary.logons) else None,
    )
    return rep.render()
