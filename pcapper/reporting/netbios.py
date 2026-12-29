"""Rendered output for NetBIOS: impostors and name conflicts, then the hosts with
what they say of themselves, their workgroups, and the names that were looked up."""

from __future__ import annotations

from ..netbios import NameLookup, NetbiosHost, NetbiosSummary, chromium_probe_names, suffix_text
from . import _style as st
from ._kv import findings_for


def _asks_for(row: NameLookup) -> str:
    if row.name == "__MSBROWSE__":
        return "master browsers"
    if row.suffix in (0x1C, 0x1E):
        return suffix_text(row.suffix, True)
    return "computer or workgroup" if row.suffix == 0 else suffix_text(row.suffix) or f"<{row.suffix:02X}>"


def _answer(row: NameLookup, random: set[str]) -> str:
    if row.answers:
        first = min(row.answers, key=lambda address: (address not in row.answered_by, address))  # the host that answers, of its addresses
        return first + (f" +{len(row.answers) - 1}" if len(row.answers) > 1 else "")
    if row.denied_count:
        return "no such name"
    return st.dim("none: random, a Chromium browser's probe" if row.name in random else "none captured")


def _is(host: NetbiosHost) -> str:
    offers = [name.meaning for name in host.names if not name.group and name.meaning and name.suffix not in (0x00, 0x03, 0x1B, 0x1D)]
    if host.announcement_count:  # every Windows host shares files
        offers = [offer for offer in offers if offer != "shares files"]
    roles = [role for role in host.roles if role != "master browser" or "domain master browser" not in host.roles]
    return ", ".join(dict.fromkeys([*roles, *offers])) or "-"


def render_netbios_summary(summary: NetbiosSummary) -> str:
    rep = st.Report("NetBIOS", summary.path)
    findings = findings_for(summary)
    if not summary.message_count:
        return rep.absent("NetBIOS traffic", summary.errors)
    severity, text = st.verdict(findings, high="a host answers for the names of others", medium="NetBIOS answers to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.message_count, "NetBIOS message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    answered = sum(1 for row in summary.lookups if row.answers)
    rep.scope(st.join([
        st.plural(len(summary.hosts), "host") if summary.hosts else "no host gives its name",
        f"{st.plural(len(summary.lookups), 'name')} looked up, {st.count(answered)} answered" if summary.lookups else "",
        st.plural(summary.browser_message_count, "browser message") if summary.browser_message_count else "",
        f"name server (WINS) {st.top(summary.name_servers, 3)}" if summary.name_servers else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    hosts = sorted(summary.hosts.values(), key=lambda host: (
        not host.is_domain_controller, not host.is_master_browser, host.hostname == "", host.address))
    rep.section("Hosts", st.table(
        ["Address", "Name", "Workgroup", "Is", "System", "Comment", "Also has", "MAC"] + (["First", "Last"] if st.verbose() else []),
        [[host.address, host.hostname or "-", host.workgroup or "-", _is(host), host.os or "-", host.comment or "-", ", ".join(host.also) or "-",
          host.mac or "-"]
         + ([st.ts(host.first_seen), st.ts(host.last_seen)] if st.verbose() else []) for host in hosts],
        noun="host", spare=("Comment", "System", "Also has"), keep=("Name", "Is"), below={"MAC": (), "Comment": [host.comment for host in hosts]},
    ))
    rep.section("Workgroups", st.table(
        ["Name", "Kind", "Master browser", "Domain controller", "Hosts", "Election bids"],
        [[group.name, "domain" if group.is_domain else "workgroup", st.several(group.masters) or "-", ", ".join(sorted(group.controllers)) or "-",
          st.count(len(group.members)),
          st.count(group.election_count)] for group in summary.workgroups],
        align="llllrr", noun="workgroup",
    ))
    random = set(chromium_probe_names(row.name for row in summary.lookups if row.suffix == 0 and not row.answers))
    rep.section("Names looked up", st.table(
        ["Name", "Suffix", "Asks for", "Asked by", "Queries", "Answer", "Answered by"] + (["First", "Last"] if st.verbose() else []),
        [[row.name, f"<{row.suffix:02X}>", _asks_for(row), st.several(row.askers), st.count(row.query_count), _answer(row, random),
          st.several(row.answered_by) or "-"] + ([st.ts(row.first_seen), st.ts(row.last_seen)] if st.verbose() else []) for row in summary.lookups],
        align="llllrllll", noun="name", spare=("Suffix",),
    ))
    rep.section("Hosts asked for all their names", st.table(
        ["Asked by", "Host", "Queries", "Answers", "Names", "First"],
        [[row.client, row.host, st.count(row.query_count), st.count(row.answer_count),
          ", ".join(row.names) or st.dim("no answer captured"), st.ts(row.first_seen)] for row in summary.tables],
        align="llrrll", noun="host", spare=("First",), below={"Names": [", ".join(row.names) for row in summary.tables]},
    ))
    rep.section("Sessions on port 139", st.table(
        ["Client", "Calls itself", "Server", "Called", "Requests", "Outcome", "First"],
        [[row.client, row.caller or "-", row.server, row.called or "-", st.count(row.request_count),
          st.top(row.outcomes, None) or st.dim("no answer captured"), st.ts(row.first_seen)] for row in summary.sessions],
        align="llllrll", noun="session",
    ))
    rep.section("Domain controllers asked for", st.table(
        ["Client", "Computer", "Domain", "Account", "Queries", "Answered by", "Answer", "First"],
        [[row.client, row.computer or "-", row.domain or "-", row.account or "-", st.count(row.query_count), st.several(row.answered_by, 2) or "-",
          st.several(row.answers, 2) or st.dim("none captured"), st.ts(row.first_seen)] for row in summary.logons],
        align="llllrlll", noun="query", spare=("First",),
    ))
    rep.section("Names", st.table(
        ["Host", "Name", "Suffix", "Means", "Known by"],
        [[host.address, name.name, f"<{name.suffix:02X}>", name.meaning or "-", name.known_by] for host in hosts for name in host.names],
        noun="name",
    ), detail=True)

    posing = [finding for finding in findings if finding.title == "Host poses as any name over NetBIOS"]
    rep.chain(
        ("--ntlm", "the logons that the misled hosts then sent") if posing else None,
        (f"--hostdetails -ip {posing[0].src}", "what else the answering host did") if posing else None,
        ("--smb", "what the sessions were used for") if summary.sessions else None,
        ("--dns", "the same names asked of DNS, LLMNR and mDNS") if summary.lookups else None,
        ("--hosts", "the hosts with the names that other protocols give them") if summary.hosts and not posing else None,
    )
    return rep.render()
