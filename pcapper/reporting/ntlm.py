"""Rendered output for NTLM: attacks on it, who logged on where, and what the
servers say about themselves."""

from __future__ import annotations

from ..ntlm import NtlmAnalysis
from . import _style as st
from ._kv import counter_line, findings_for

_FLAGS = {"SMB": "--smb", "RPC": "--rpc", "LDAP": "--ldap", "HTTP": "--http", "SMTP": "--email", "IMAP": "--email", "POP3": "--email"}


def _scheme(name: str) -> str:
    return name if name in ("NTLMv2", "") else st.caution(name)


def _number(count: int) -> str:
    return st.count(count) if count else "-"


def render_ntlm_summary(summary: NtlmAnalysis) -> str:
    rep = st.Report("NTLM", summary.path)
    findings = findings_for(summary)
    if not summary.message_counts:
        return rep.absent("NTLM authentication", summary.errors)
    severity, text = st.verdict(findings, high="NTLM logons attacked", medium="NTLM logons to review")
    counts = [(sum(getattr(row, name) for row in summary.logons), word) for name, word in (
        ("accepted_count", "let in"), ("refused_count", "refused"), ("unanswered_count", "without a captured answer"))]
    duration = (summary.last_seen or 0.0) - (summary.first_seen or 0.0)
    rep.headline(severity, text, st.join([
        st.plural(sum(summary.message_counts.values()), "NTLM message"), st.duration(duration) if duration else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    people = {row.account.lower() for row in summary.logons if row.account}
    clients, servers = {row.client for row in summary.handshakes}, {row.server for row in summary.handshakes}
    rep.scope(st.join([
        f"{st.plural(len(clients), 'client')} -> {st.plural(len(servers), 'server')}",
        st.plural(len(people), "account") if people else "no account named",
        f"{st.plural(sum(count for count, _word in counts), 'logon')}: " + ", ".join(f"{st.count(count)} {word}" for count, word in counts if count)
        if summary.logons else "no logon beyond the server's challenge",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Logons", st.table(
        ["Account", "Client", "Server", "Over", "Workstation", "Kind", "Let in", "Refused", "Why", "First"]
        + (["Last", "Client's system"] if st.verbose() else []),
        [[row.account or st.dim("(anonymous)"), row.client, f"{row.server}:{row.port}", row.carrier, row.workstation or "-",
          _scheme(row.scheme) or "-", _number(row.accepted_count), _number(row.refused_count),
          ", ".join([f"{why} ({st.count(count)})" if count > 1 or len(row.reasons) > 1 else why for why, count in row.reasons.most_common()]
                    + ([f"no answer captured ({st.count(row.unanswered_count)})"] if row.unanswered_count else [])) or "-",
          st.ts(row.first_seen)] + ([st.ts(row.last_seen), row.system or "-"] if st.verbose() else []) for row in summary.logons],
        align="llllllrrllll", noun="logon", spare=("Workstation", "Kind", "Refused", "Why"), keep=("Account",), below={"First": ()},
    ))
    rep.section("What the servers say", st.table(
        ["Server", "Name", "Domain", "System", "Over", "Challenges", "First"],
        [[row.address, row.name or "-", row.domain or "-", row.system or "-", st.listing(row.carriers, 3), st.count(row.challenge_count),
          st.ts(row.first_seen)] for row in summary.servers],
        align="lllllrl", noun="server", spare=("Name", "Domain", "System"), below={"First": ()},
    ))
    rep.section("Handshakes", st.table(
        ["Time", "Packet", "Client", "Server", "Over", "Account", "Workstation", "Kind", "Meant for", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), f"{row.client}:{row.client_port}", f"{row.server}:{row.port}", row.carrier, row.account or "-",
          row.workstation or "-", row.scheme or "-", row.meant_for or "-", row.outcome] for row in summary.handshakes],
        align="lrllllllll", noun="handshake",
    ), detail=True)
    rep.section("Messages", st.kv([counter_line("By type", summary.message_counts, None)]), detail=True)
    flags = list(dict.fromkeys(flag for carrier, flag in _FLAGS.items() if any(row.carrier == carrier for row in summary.logons)))
    host = st.focus_host(findings) or next((row.client for row in summary.logons if row.account), "")
    rep.chain(
        ("--creds", "from what these passwords can be guessed, as hashcat takes it") if people else None,
        (f"--hostdetails -ip {host}", "the host that logged on") if host else None,
        (" ".join(flags), "what was done after the logons") if flags and counts[0][0] else None,
    )
    return rep.render()
