"""Rendered output for SNMP: what was changed and given away, then the agents with
what they say of themselves, who read what from them, and their traps."""

from __future__ import annotations

from ..snmp import SnmpAgent, SnmpChange, SnmpSummary, SnmpTalk
from . import _style as st
from ._kv import findings_for


def _refused(talk: SnmpTalk) -> str:
    return f"{st.count(talk.refused_count)} ({st.several(talk.refusals)})" if talk.refused_count else "-"


def _read(talk: SnmpTalk, most: int = 3) -> str:
    sealed = f"{st.plural(talk.sealed_count, 'encrypted request')}" if talk.sealed_count else ""
    return st.join([st.several(talk.read, most) if talk.read else "", sealed], sep=", ") or st.dim("nothing")


def _outcome(change: SnmpChange) -> str:
    return st.dim(change.outcome) if change.outcome.startswith("no answer") else change.outcome


def _vendor(agent: SnmpAgent) -> str:
    return st.join([agent.vendor, agent.identity], sep=", ") or "-"


def render_snmp_summary(summary: SnmpSummary) -> str:
    rep = st.Report("SNMP", summary.path)
    findings = findings_for(summary)
    if not summary.message_count:
        return rep.absent("SNMP traffic", summary.errors)
    severity, text = st.verdict(findings, high="devices changed or given away over SNMP", medium="SNMP activity to review")
    rep.headline(severity, text, st.join([
        st.plural(summary.message_count, "SNMP message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    managers = {talk.manager for talk in summary.talks}
    rep.scope(st.join([
        f"{st.plural(len(managers), 'manager')} -> {st.plural(len({talk.agent for talk in summary.talks}), 'agent')}" if managers else "",
        st.top(summary.versions, None),
        st.plural(summary.trap_count, "trap") if summary.trap_count else "",
        f"{st.plural(summary.unanswered_count, 'request')} without a captured answer" if summary.unanswered_count else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    agents = sorted(summary.agents.values(), key=lambda row: (not row.name and not row.descr, row.address))
    rep.section("Agents", st.table(
        ["Address", "Name", "Says it is", "Location", "Contact", "Vendor", "Up for", "Version"] + (["First", "Last"] if st.verbose() else []),
        [[row.address, row.name or "-", row.descr or "-", row.location or "-", row.contact or "-", _vendor(row), row.uptime or "-",
          st.several(row.versions, 3)] + ([st.ts(row.first_seen), st.ts(row.last_seen)] if st.verbose() else []) for row in agents],
        noun="agent", spare=("Name", "Says it is", "Location", "Contact", "Vendor", "Up for"), keep=("Name",),
        below={"Contact": (), "Says it is": [row.descr for row in agents]},
    ))
    rep.section("Settings written", st.table(
        ["Time", "Packet", "Manager", "Agent", "Object", "Value", "Before", "Outcome"],
        [[st.ts(row.ts), st.count(row.packet), row.manager, row.agent, row.name, row.value or "(empty)", row.before or "-", _outcome(row)]
         for row in summary.changes],
        align="lrllllll", noun="setting", spare=("Before",), keep=("Object", "Value"),
    ))
    rep.section("What was read", st.table(
        ["Manager", "Agent", "Version", "Requests", "Answers", "Refused", "Read"] + (["First", "Last"] if st.verbose() else []),
        [[row.manager, row.agent, st.several(row.versions, 2) or "-", st.count(row.request_count), st.count(row.answer_count), _refused(row),
          _read(row)] + ([st.ts(row.first_seen), st.ts(row.last_seen)] if st.verbose() else []) for row in summary.talks],
        align="lllrrlll", noun="row", spare=("Refused",), below={"Read": [_read(row, 6) for row in summary.talks]},
    ))
    rep.section("Traps", st.table(
        ["Sender", "Receiver", "Trap", "Times", "About", "Says", "First"],
        [[row.sender, row.receiver, row.name, st.count(row.trap_count), row.device or "-", row.says or "-", st.ts(row.first_seen)]
         for row in summary.traps],
        align="lllrlll", noun="trap", spare=("About", "Says"), keep=("Trap",), below={"Says": [row.says for row in summary.traps]},
    ))
    rep.section("Users of version 3", st.table(
        ["User", "Protection", "Manager", "Agent", "Messages", "Refused", "First"],
        [[row.name, row.level, row.manager, row.agent, st.count(row.message_count), st.top(row.refusals, None) or "-", st.ts(row.first_seen)]
         for row in summary.users],
        align="llllrll", noun="user", spare=("Refused",),
    ))
    rep.section("Objects read", st.table(
        ["Object", "Part of", "Values", "Agents", "Example", "Number"],
        [[row.name, row.area, st.count(row.value_count), st.listing(sorted(row.agents), 2), row.example or "-", row.oid]
         for row in sorted(summary.objects.values(), key=lambda row: (-row.value_count, row.name))],
        align="llrlll", noun="object",
    ), detail=True)

    host = st.focus_host(findings)
    copied = any(finding.title.startswith("Configuration") for finding in findings)
    rep.chain(
        ("--creds", "the communities and users, and which of them were taken") if summary.talks else None,
        (f"--timeline -ip {host}", "what it did before and after") if host and st.material(findings) else None,
        ("--scan", "whether the same host asked others in vain") if summary.unanswered_count else None,
        ("--files", "the configuration on its way, by TFTP or FTP") if copied else None,
    )
    return rep.render()
