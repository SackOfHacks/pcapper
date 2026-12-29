"""Rendered output for LDAP: attacks on the directory, who logged on to it, what
was changed, and what was searched for."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace

from ..ldap import CLEAR_TEXT, TLS, LdapAnalysis, LdapSearch, domain_of, leaf
from . import _style as st
from ._kv import counter_line, findings_for

_SCOPES = {"base": "this entry", "one": "directly below", "sub": "everything below", "children": "everything below"}


def _account(name: str) -> str:
    return leaf(name) if "=" in name and not st.verbose() else name


def _number(count: int) -> str:
    return st.count(count) if count else "-"


def _reasons(reasons: Counter[str], unanswered: int) -> str:
    told = [f"{reason} ({st.count(count)})" if count > 1 or len(reasons) > 1 else reason for reason, count in reasons.most_common()]
    return ", ".join(told + ([f"no answer captured ({st.count(unanswered)})"] if unanswered else [])) or "-"


def _together(rows: list[LdapSearch]) -> list[LdapSearch]:
    """The searches of the default view: one row for each question, whoever
    asked it on a client and whatever attributes he wanted. Single entries
    read by their names are left out: every client does that all the time."""
    found: dict[tuple, LdapSearch] = {}
    for row in rows:
        if row.scope == "base":
            continue
        key = (row.client, row.server, row.base.lower(), row.scope, row.filter.lower())
        first = found.get(key)
        if first is None:
            found[key] = replace(row, reasons=Counter(row.reasons))
            continue
        for name in ("asked_count", "entry_count", "failed_count", "unanswered_count"):
            setattr(first, name, getattr(first, name) + getattr(row, name))
        first.reasons.update(row.reasons)
        first.account = first.account if first.account == row.account else ""
        first.first_seen = min((ts for ts in (first.first_seen, row.first_seen) if ts is not None), default=None)
    return sorted(found.values(), key=lambda row: (-row.asked_count, row.first_seen or 0.0))


def _where(row: LdapSearch) -> str:
    if st.verbose():
        return row.base or ("(the server itself)" if row.scope == "base" else "(all)")
    return (domain_of(row.base) or leaf(row.base)) if row.base else "(all)"


def render_ldap_summary(summary: LdapAnalysis) -> str:
    rep = st.Report("LDAP", summary.path)
    findings = findings_for(summary)
    counts = summary.message_counts
    if not counts and not summary.connections:
        return rep.absent("LDAP traffic", summary.errors)
    attacked = any(st.sev_rank(item["severity"]) >= 3 and "from" not in item for item in summary.detections)
    severity, text = st.verdict(findings, high="directory attacked" if attacked else "passwords sent in clear text", medium="LDAP activity to review")
    duration = (summary.last_seen or 0.0) - (summary.first_seen or 0.0)
    rep.headline(severity, text, st.join([
        st.plural(sum(count for name, count in counts.items() if not name.startswith("(")), "LDAP message"),
        f"{st.count(counts['(sealed)'])} sealed ones" if counts["(sealed)"] else "",
        f"{st.count(summary.malformed_count)} malformed" if summary.malformed_count else "",
        st.duration(duration) if duration else "", st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    ways = ": " + ", ".join(f"{st.count(count)} {how}" for how, count in summary.connections.most_common())
    if len(summary.connections) == 1:
        ways = f", {next(iter(summary.connections))}"
    searched, returned = sum(row.asked_count for row in summary.searches), sum(row.entry_count for row in summary.searches)
    rep.scope(st.join([
        f"{st.plural(len(summary.clients), 'client')} -> {st.plural(len(summary.servers), 'server')}" if summary.clients else "",
        st.plural(sum(summary.connections.values()), "connection") + ways if summary.connections else "",
        f"{st.plural(searched, 'search', 'searches')}, {st.plural(returned, 'entry', 'entries')} returned" if searched else "",
        f"{st.plural(len(summary.changes), 'change')} asked for" if summary.changes else "",
        f"{st.plural(summary.ping_count, 'search', 'searches')} for a domain controller (UDP)" if summary.ping_count else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Logons", st.table(
        ["Account", "Client", "Server", "How", "Let in", "Refused", "Why", "First"] + (["Last"] if st.verbose() else []),
        [[_account(row.account) or (st.dim("(anonymous)") if row.how in ("anonymous", "no password") else "-"),
          row.client, f"{row.server}:{row.port}", st.caution(row.how) if row.how in (CLEAR_TEXT, "PLAIN") else row.how or "-",
          _number(row.accepted_count), _number(row.refused_count),
          _reasons(row.reasons, row.unanswered_count), st.ts(row.first_seen)] + ([st.ts(row.last_seen)] if st.verbose() else [])
         for row in summary.logons],
        align="llllrrlll", noun="logon", spare=("Refused", "Why"), keep=("Account",), below={"First": ()},
    ))
    rep.section("Changes to the directory", st.table(
        ["Time", "Client", "Account", "What", "Entry", "Detail", "Outcome"] + (["Packet", "Server"] if st.verbose() else []),
        [[st.ts(row.ts), row.client, _account(row.account) or "-", row.what, row.target if st.verbose() else leaf(row.target),
          row.detail or "-", row.outcome or "-"]
         + ([st.count(row.packet), row.server] if st.verbose() else []) for row in summary.changes],
        align="lllllllrl", noun="change", spare=("Account", "Detail"), keep=("What",), below={"Detail": [row.detail for row in summary.changes]},
    ))
    asked = summary.searches if st.verbose() else _together(summary.searches)
    table = st.table(
        ["Client", "Server", "Account", "Below", "For", "Asked", "Entries", "Failed", "First"]
        + (["How far", "Attributes", "Why"] if st.verbose() else []),
        [[row.client, row.server, _account(row.account) or "-", _where(row), row.filter, st.count(row.asked_count),
          st.count(row.entry_count), _number(row.failed_count + row.unanswered_count), st.ts(row.first_seen)]
         + ([_SCOPES.get(row.scope, row.scope), row.attributes or "(all)", _reasons(row.reasons, row.unanswered_count)] if st.verbose() else [])
         for row in asked],
        align="lllllrrrllll", noun="search", spare=("Account", "Failed", "Why"), keep=("For",), below={"First": (), "Server": (), "Account": ()},
    )
    single = 0 if st.verbose() else sum(row.asked_count for row in summary.searches if row.scope == "base")
    left_out = [st.dim(f"  … and {st.plural(single, 'read')} of single entries by their names (-v shows them)")] if single else []
    rep.section("Searches", table + left_out)
    rep.section("Returned by the directory", st.kv([
        (kind, st.top(names, 8, fmt=lambda name, _count: str(name))) for kind, names in summary.entries.items()]))
    rep.section("Messages", st.kv([counter_line("By type", counts, None)]), detail=True)

    host = st.focus_host(findings, exclude=summary.servers) or st.focus_host(findings)
    logged_on = {row.how for row in summary.logons}
    rep.chain(
        ("--creds", "the passwords themselves") if any(row.secret for row in summary.secrets) else None,
        (f"--hostdetails -ip {host}", "the host behind the finding") if host else None,
        ("--kerberos", "the tickets of these logons") if "Kerberos" in logged_on else None,
        ("--ntlm", "the NTLM logons in detail") if "NTLM" in logged_on else None,
        ("--tls", "the names of the servers behind TLS") if summary.connections.get(TLS) and not findings else None,
    )
    return rep.render()


