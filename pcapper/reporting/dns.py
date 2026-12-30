"""Rendered output for DNS, with mDNS and LLMNR: findings, the name servers with
what they answered, who asked, the domains with where they lead, and what was
asked of everybody on the network. -v adds every name and the counters;
--dnsqueries lists the lookups one by one."""

from __future__ import annotations

from ..dns import DnsSummary
from ..utils import is_public_ip
from . import _style as st
from ._kv import counter_line, findings_for


def _reputation(summary: DnsSummary, name: str) -> str:
    info = summary.vt_results.get(name)
    if info is None:
        return "-"
    bad, doubtful = (int(str(info.get(kind) or 0)) for kind in ("malicious", "suspicious"))
    text = f"{bad} malicious, {doubtful} suspicious"
    return st.bad(text) if bad else st.caution(text) if doubtful else text


def _some_count(value: int) -> str:
    return st.count(value) if value else "-"


def render_dns_summary(summary: DnsSummary, limit: int = 12, verbose: bool = False) -> str:
    rep = st.Report("DNS", summary.path)
    findings = findings_for(summary)
    if not summary.message_count and not findings:
        return rep.absent("DNS traffic", summary.errors)
    severity, text = st.verdict(findings, high="DNS that serves malware or an attack", medium="lookups to review", low="minor oddities in DNS")
    rep.headline(severity, text, st.join([
        st.plural(summary.message_count, "message"), st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    missing, refused = (sum(getattr(row, field) for row in summary.servers) for field in ("missing_count", "refused_count"))
    rep.scope(st.join([
        f"{st.plural(len(summary.clients), 'client')} -> {st.plural(len(summary.servers), 'name server')}" if summary.servers else "",
        f"{st.plural(summary.lookup_count, 'lookup')} of {st.plural(len(summary.qname_counts), 'name')}" if summary.lookup_count else "no query captured",
        f"{st.count(missing)} for names that don't exist" if missing else "",
        f"{st.count(refused)} refused or failed" if refused else "",
        f"{st.count(summary.unanswered_count)} without an answer" if summary.unanswered_count else "",
        ", ".join(f"{st.count(summary.protocol_counts[kind])} over {kind.removeprefix('over ')}" for kind in ("LLMNR", "mDNS", "over TCP")
                  if summary.protocol_counts[kind]),
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    times = ["First", "Last"] if st.verbose() else []
    rep.section("Name servers", st.table(
        ["Server", "Run by", "Clients", "Queries", "Answered", "No such name", "Refused", "Typical wait", *times],
        [[row.address, row.owner or ("on the internet" if is_public_ip(row.address) else "in the network"), st.count(len(row.clients)),
          st.count(row.query_count), st.count(row.answered_count), _some_count(row.missing_count), _some_count(row.refused_count),
          st.duration(row.waits["p50"] / 1000) if row.waits else "-", *([st.ts(row.first_seen), st.ts(row.last_seen)] if times else [])]
         for row in sorted(summary.servers, key=lambda row: (-row.query_count, row.address))],
        align="llrrrrrrll", noun="name server", spare=("No such name", "Refused"),
    ))
    rep.section("Clients", st.table(
        ["Client", "Queries", "Names", "No such name", "Refused", "No answer", "Name server", *times],
        [[row.address, st.count(row.query_count), st.count(row.name_count), _some_count(row.missing_count), _some_count(row.refused_count),
          _some_count(row.query_count - row.answered_count), st.several(row.servers), *([st.ts(row.first_seen), st.ts(row.last_seen)] if times else [])]
         for row in sorted(summary.clients, key=lambda row: (-row.query_count, row.address))],
        align="lrrrrrlll", noun="client", spare=("No such name", "Refused", "No answer"),
    ))
    several = len(summary.clients) > 1
    rep.section("Domains", st.ranked(
        ["Domain", "Queries", "Names", "Clients", "No such name", "Leads to", "VirusTotal"],
        [[row.domain, st.count(row.query_count), st.count(len(row.names)), st.count(len(row.clients)) if several else "-", _some_count(row.missing_count),
          st.several(row.addresses) or "-", _reputation(summary, row.domain)]
         for row in sorted(summary.domains, key=lambda row: (-row.query_count, row.domain))],
        align="lrrrrll", noun="domain", spare=("Clients", "No such name", "VirusTotal"),
    ))
    rep.section("Asked of the whole network", st.table(
        ["Name", "By", "Times", "Asked by", "Answered by"],
        [[row.name, row.protocol, st.count(row.query_count), st.several(row.clients), st.several(row.responders) if row.responders else st.dim("nobody")]
         for row in sorted(summary.local_names, key=lambda row: (-row.query_count, row.protocol, row.name))], align="llrll", noun="name",
    ))
    rep.section("Zones copied or changed", st.table(
        ["Time", "Client", "Server", "Zone", "What", "Outcome"],
        [[st.ts(row.ts), row.client, row.server, row.zone, row.what, row.outcome] for row in sorted(summary.zones, key=lambda row: row.ts or 0.0)],
        align="llllll", noun="change", keep=("Outcome",),
    ))

    # ---- reference (-v) --------------------------------------------------
    rep.section("Names", st.table(
        ["Name", "Queries", "Leads to", "VirusTotal"],
        [[name, st.count(n), ", ".join(sorted(summary.answers_by_qname.get(name, ()))) or "-", _reputation(summary, name)]
         for name, n in summary.qname_counts.most_common()], align="lrll", noun="name", spare=("VirusTotal",),
    ), detail=True)
    rep.section("Counters", st.kv([
        ("Packets", f"{st.count(summary.total_packets)} in the capture"),
        ("Messages", f"{st.plural(summary.query_count, 'query')}, {st.plural(summary.response_count, 'response')}, {st.size(summary.message_bytes)}"),
        counter_line("Protocols", summary.protocol_counts, None),
        counter_line("Record types", summary.type_counts, None),
        counter_line("Results", summary.result_counts, None),
        counter_line("Operations", summary.operation_counts, None),
    ]), detail=True)

    host = st.focus_host(findings, exclude={row.address for row in summary.servers} - {row.address for row in summary.clients})
    material = any(st.sev_rank(f.severity) >= 2 for f in findings)
    rep.chain(
        (f"--dnsqueries -ip {host}", "its lookups one by one, with the answers") if host and material
        else ("--dnsqueries", "the lookups one by one, with their answers"),
        (f"--hostdetails -ip {host}", "the host behind the finding") if host and material else None,
        ("--encrypted-dns", "lookups that are encrypted, and so missing here"),
    )
    return rep.render()
