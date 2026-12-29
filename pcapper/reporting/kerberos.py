"""Rendered output for Kerberos: attacks on it, who logged on, which tickets for
services the accounts got, and where they were shown."""

from __future__ import annotations

from collections import Counter

from ..kerberos import PASSWORD, KerberosAnalysis, is_computer, local_name
from . import _style as st
from ._kv import findings_for

_CLOCK_OFF = 5.0  # seconds, from which on the KDC's clock is worth a word
_FLAGS = {"SMB": "--smb", "RPC": "--rpc", "LDAP": "--ldap", "HTTP": "--http", "DNS": "--dns"}


def _key(name: str) -> str:
    """The encryption, marked where passwords are quickly guessed from it."""
    return st.caution(name) if name.startswith(("RC4", "DES")) else name or "-"


def _number(count: int) -> str:
    return st.count(count) if count else "-"


def _reasons(reasons: Counter[str], unanswered: int = 0) -> str:
    told = [f"{reason} ({st.count(count)})" if count > 1 or len(reasons) > 1 else reason for reason, count in reasons.most_common()]
    return ", ".join(told + ([f"no answer captured ({st.count(unanswered)})"] if unanswered else []))


def _clock(seconds: float) -> str:
    return f"{st.duration(abs(seconds))} {'ahead' if seconds > 0 else 'behind'}" if abs(seconds) >= _CLOCK_OFF else "agrees"


def render_kerberos_summary(summary: KerberosAnalysis) -> str:
    rep = st.Report("Kerberos", summary.path)
    findings = findings_for(summary)
    counts = Counter(summary.message_counts)
    shown = counts.pop("ticket shown", 0)
    if not counts and not shown:
        return rep.absent("Kerberos traffic", summary.errors)
    severity, text = st.verdict(findings, high="Kerberos logons attacked", medium="Kerberos activity to review")
    messages = sum(counts.values())
    duration = (summary.last_seen or 0.0) - (summary.first_seen or 0.0)
    rep.headline(severity, text, st.join([
        st.plural(messages, "message") + " to and from KDCs" if messages else "no talk with a KDC captured",
        f"{st.plural(shown, 'ticket')} shown to services" if shown else "", st.duration(duration) if duration else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    # The realm is said once where all accounts are of the same.
    realms = list(summary.realms) or sorted({row.account.rpartition("@")[2] for row in summary.logons if "@" in row.account})
    one_realm = len(realms) == 1 and not st.verbose()

    def account(name: str) -> str:
        return (local_name(name) if one_realm else name) or "-"

    accounts = {row.account.lower() for row in (*summary.logons, *summary.tickets) if row.account and row.granted_count}
    computers = {name for name in accounts if is_computer(name)}
    holders = ((len(accounts) - len(computers), "user"), (len(computers), "computer"))
    clocks = {row.kdc: row.average_offset for row in summary.clocks}
    wrong = [seconds for seconds in clocks.values() if abs(seconds) >= _CLOCK_OFF]
    changes = [row for row in summary.exchanges if row.kind == PASSWORD]
    asking = {row.client for row in (*summary.logons, *summary.tickets, *changes)}
    rep.scope(st.join([
        ("realm " if len(realms) == 1 else "realms ") + st.listing(realms, 3) if realms else "",
        f"{st.plural(len(asking), 'client')} -> {st.plural(len({*summary.kdcs, *(row.kdc for row in changes)}), 'KDC')}" if messages else "",
        " and ".join(st.plural(count, noun) for count, noun in holders if count) + " got tickets" if accounts else "",
        f"the KDC's clock is {_clock(wrong[0])} the capture's".replace("ahead the", "ahead of the") if len(wrong) == len(clocks) == 1 else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    several = len(summary.kdcs) > 1 or st.verbose()
    logons = sorted(summary.logons, key=lambda row: (is_computer(row.account), not row.granted_count))
    rep.section("Logons", st.table(
        ["Account", "Client"] + (["KDC"] if several else []) + ["Proof", "Key", "Granted", "Refused", "Why", "First", "Last"],
        [[account(row.account), row.client] + ([row.kdc] if several else [])
         + [row.proof or "-", _key(row.encryption), _number(row.granted_count), _number(row.refused_count),
            _reasons(row.reasons, row.unanswered_count) or ("went no further" if row.asked_count and not row.granted_count else "-"),
            st.ts(row.first_seen), st.ts(row.last_seen)] for row in logons],
        align="llll" + "l" * several + "rrlll", noun="account", spare=("Refused", "Why"), keep=("Account",), below={"Last": ()},
    ))
    tickets = sorted(summary.tickets, key=lambda row: (is_computer(row.account), not row.refused_count))
    rep.section("Tickets for services", st.table(
        ["Account", "In the name of", "Client"] + (["KDC"] if several else []) + ["Service", "Key", "Granted", "Refused", "Why", "First"],
        [[account(row.account), account(row.behalf), row.client] + ([row.kdc] if several else [])
         + [row.service or "-", _key(row.encryption), _number(row.granted_count), _number(row.refused_count),
            _reasons(row.reasons, row.unanswered_count) or "-", st.ts(row.first_seen)] for row in tickets],
        align="lllll" + "l" * several + "rrll", noun="ticket", spare=("In the name of", "Refused", "Why"), keep=("Service",), below={"First": ()},
    ))
    uses = sorted(summary.uses, key=lambda row: (is_computer(row.account), not row.account, row.first_seen or 0.0))
    rep.section("Tickets shown to services", st.table(
        ["Account", "Client", "Server", "Over", "Service", "Key", "Let in", "Refused", "Why", "First"],
        [[account(row.account), row.client, f"{row.server}:{row.port}", row.carrier, row.service or "-", _key(row.encryption),
          _number(row.accepted_count), _number(row.refused_count), _reasons(row.reasons, row.unanswered_count) or "-", st.ts(row.first_seen)]
         for row in uses],
        align="llllllrrll", noun="ticket", spare=("Account", "Refused", "Why"), keep=("Service",), below={"First": ()},
    ))
    rep.section("Password changes", st.table(
        ["Time", "Client", "KDC", "Account", "Step", "Outcome"],
        [[st.ts(row.ts), row.client, row.kdc, account(row.account), "ticket for it" if row.service else "new password sent", row.outcome]
         for row in changes],
        align="llllll", noun="step",
    ))
    clients = {kdc: {row.client for row in (*summary.logons, *summary.tickets) if row.kdc == kdc} for kdc in summary.kdcs}
    rep.section("KDCs", st.table(
        ["KDC", "Clients", "Answers", "Clock"],
        [[kdc, st.count(len(clients[kdc])), st.count(count), _clock(clocks[kdc]) if kdc in clocks else "-"]
         for kdc, count in summary.kdcs.most_common()],
        align="lrrl", noun="KDC", spare=("Clock",),
    ), detail=not (len(summary.kdcs) > 1))
    rep.section("Messages", st.kv([("To and from KDCs", st.top(counts, None))]), detail=True)
    rep.section("Requests", st.table(
        ["Time", "Packet", "Client", "KDC", "For", "Account", "Service", "Proof", "Key", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.client, row.kdc, row.kind, row.account or "-", row.service or "-", row.proof or "-",
          row.encryption or "-", row.outcome] for row in summary.exchanges], align="lrllllllll", noun="request",
    ), detail=True)

    flags = [flag for carrier, flag in _FLAGS.items() if any(row.carrier == carrier for row in summary.uses)]
    people = [row.client for row in logons if row.granted_count and not is_computer(row.account)]
    host = st.focus_host(findings, exclude=summary.kdcs) or next(iter(people), "")
    rep.chain(
        ("--creds", "from what these passwords can be guessed, as hashcat takes it") if summary.guessable else None,
        (f"--hostdetails -ip {host}", "the host behind these logons") if host else None,
        (" ".join(flags), "what was done with the tickets") if flags else None,
    )
    return rep.render()
