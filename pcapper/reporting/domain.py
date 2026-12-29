"""Rendered output for --domain: the domains with their controllers, the
accounts and computers at work, and what was fetched from the controllers."""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection

from ..domain import DomainAccount, DomainAnalysis, roles_of
from . import _style as st

_WHY = {
    "--kerberos": "the logons and tickets", "--ldap": "what was searched for and changed in the directory", "--ntlm": "the logons with NTLM",
    "--netbios": "what the hosts say of themselves", "--rpc": "what was asked of the controllers by remote calls",
    "--smb": "the sessions, shares and files",
}


def _found(counts: Counter[str]) -> str:
    ranked = [(counts[grade], grade) for grade in ("critical", "high", "medium") if counts[grade]]
    return ", ".join(f"{count} {grade}" for count, grade in ranked)


def _tried(row: DomainAccount) -> str:
    return st.join([f"{st.count(row.accepted_count)} accepted" if row.accepted_count else "",
                    f"{st.count(row.refused_count)} refused" if row.refused_count else ""],
                   ", ") or "no answer captured"


def _some(values: Collection[str]) -> str:
    """"10.0.0.5 +2", with -v all of them."""
    ranked = sorted(values)
    return "-" if not ranked else ", ".join(ranked) if st.verbose() or len(ranked) == 1 else f"{ranked[0]} +{len(ranked) - 1}"


def render_domain_summary(summary: DomainAnalysis, limit: int = 25, verbose: bool = False) -> str:
    rep = st.Report("Domain", summary.path)
    if not summary.domains and not summary.controllers:
        return rep.absent("Active Directory domain", summary.errors)
    people = [one for one in summary.accounts if not one.name.endswith("$")]
    total = sum(sum(counts.values()) for counts in summary.elsewhere.values())
    found = [one.name for one in summary.domains if one.named_by]
    sought = [one.name for one in summary.domains if not one.named_by]
    rep.headline(False, st.join([
        ", ".join(found[:3]) + (f" +{len(found) - 3}" if len(found) > 3 else "") if found else f"{_some(sought)} looked for in vain" if sought
        else "a domain without a name here",
        f"{st.plural(total, 'finding')} in {st.plural(len(summary.elsewhere), 'report')} on its protocols" if total else ""]), st.join([
            st.plural(len(summary.controllers), "domain controller"), st.plural(len(people), "account"),
            st.plural(len(summary.computers), "computer"),
            st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
        ]))
    rep.errors(summary.errors)
    rep.section("Domains", st.table(
        ["Domain", "Short name", "Controllers", "Known from"],
        [[one.name, _some(one.short_names), _some(one.controllers), ", ".join(sorted(one.named_by)) or f"asked for in vain by {_some(one.sought_by)}"]
         for one in summary.domains], noun="domain", spare=("Short name", "Controllers"),
    ))
    several = len(summary.domains) > 1
    column = ["Domain"] if several else []

    def of(domain: str) -> list[str]:
        return [domain or "-"] if several else []

    rep.section("Domain controllers", st.table(
        ["Address", "Name", *column, "Answers for", "System", "Clients", "First"] + (["Known from"] if st.verbose() else []),
        [[one.address, one.names[0] if one.names else "-", *of(_some(one.domains)), ", ".join(roles_of(one)) or "-", _some(one.systems),
          st.count(len(one.clients)), st.ts(one.first_seen)] + ([", ".join(sorted(one.shown_by))] if st.verbose() else [])
         for one in summary.controllers],
        align="ll" + ("l" if several else "") + "llrll", noun="controller", spare=("Name", "System"), below={"First": ()},
        keep=("Name", "Answers for"),
    ))
    shown = summary.accounts if st.verbose() else people
    rep.section("Accounts", st.table(
        ["Account", *column, "Logged on by", "From", "To", "Outcome", "Why refused", "First"],
        [[one.name, *of(one.domain), st.several(one.ways, len(one.ways) if st.verbose() else 2), _some(one.hosts), _some(one.servers), _tried(one),
          st.several(one.reasons, 2), st.ts(one.first_seen)] for one in shown],
        noun="account", spare=("Why refused",), keep=("Account", "Outcome"),
        below={"First": (), "Why refused": [st.several(one.reasons, 3) if one.reasons else "" for one in shown]},
    ))
    rep.section("Computers", st.table(
        ["Computer", *column, "Address", "System", "Accounts at work", "Known from"],
        [[one.name, *of(one.domain), _some(one.addresses), _some(one.systems), _some(one.accounts), ", ".join(sorted(one.shown_by))]
         for one in summary.computers], noun="computer", spare=("Address", "System", "Accounts at work"),
    ))
    rep.section("Fetched from the controllers", st.table(
        ["Controller", "Kind", "What", "By", "Files", "Opened", "First"],
        [[one.server, one.kind, one.what if st.verbose() else one.what.partition(" {")[0], _some(one.clients),
          st.listing(sorted(one.files), 3) if one.files else "-",
          (st.count(one.connect_count) if one.connect_count else "-") + (f", {st.count(one.refused_count)} refused" if one.refused_count else ""),
          st.ts(one.first_seen)]
         for one in summary.fetched],
        noun="row", spare=("Files", "Opened"), below={"First": ()}, keep=("What",),
    ))
    ranked = sorted(summary.elsewhere.items(), key=lambda kv: tuple(-kv[1][grade] for grade in ("critical", "high", "medium")))
    steps = [(name.rpartition(" ")[2], f"{_WHY[name.rpartition(' ')[2]]}: {_found(counts)}") for name, counts in ranked]
    used = {way.partition(" ")[0] for one in summary.accounts for way in one.ways}
    rep.chain(
        *steps,
        ("--kerberos", _WHY["--kerberos"]) if "Kerberos" in used else None,
        ("--ntlm", _WHY["--ntlm"]) if "NTLM" in used else None,
        (f"--hostdetails -ip {summary.controllers[0].address}", "the domain controller") if summary.controllers else None,
        ("--ldap", _WHY["--ldap"]),
        ("--smb", _WHY["--smb"]) if summary.fetched else None,
    )
    return rep.render()
