"""Rendered output for host names: which name belongs to which address, and who
says so."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

from ..hostname import LOOKUP, HostnameFinding, HostnameSummary, names_by_address
from ..utils import is_private_ip
from . import _style as st
from ._common import _verbose_output, set_verbose_output
from ._kv import counter_line


def render_hostname_summary(summary: HostnameSummary) -> str:
    """The hosts of the network first, then the public ones. A question for one
    address or name is answered with every piece of evidence, as -v does."""
    asked = bool(summary.target_ip or summary.hostname_query)
    if not asked or _verbose_output():
        return _render(summary)
    set_verbose_output(True)
    try:
        return _render(summary)
    finally:
        set_verbose_output(False)


def _render(summary: HostnameSummary) -> str:
    rep = st.Report("Host names", summary.path)
    rows: Dict[str, List[HostnameFinding]] = defaultdict(list)
    for row in summary.findings:
        if row.mapped_ip:
            rows[row.mapped_ip].append(row)
    lookups = [row for row in summary.findings if row.basis == LOOKUP]
    limits = st.join([
        f"address {summary.target_ip}" if summary.target_ip else "", f"name {summary.hostname_query}" if summary.hostname_query else "",
        f"port {summary.port_filter}" if summary.port_filter else "", f"text {summary.search_query!r}" if summary.search_query else "",
    ])
    if not summary.findings:
        return rep.absent("host names" + (f" for {limits}" if limits else ""), summary.errors)
    met = [address for address in rows if any(row.in_traffic for row in rows[address])]
    inside, outside = [a for a in met if is_private_ip(a)], [a for a in met if not is_private_ip(a)]
    rep.headline(False, f"{st.plural(len(inside), 'host')} of the network and {st.plural(len(outside), 'other')} named", st.join([
        st.plural(len({row.hostname for row in summary.findings}), "name"),
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.scope(st.join([
        f"only {limits}" if limits else "",
        f"{st.plural(len(rows) - len(met), 'more address', 'more addresses')} named that the capture has no traffic with" if len(rows) > len(met) else "",
        f"{st.plural(len(lookups), 'name')} without an address" if lookups else "",
    ]))
    rep.errors(summary.errors)
    names = names_by_address(summary.findings)

    def _list(items: List[str], most: int) -> str:
        return ", ".join(items if st.verbose() else items[:most]) + (st.dim(f" +{len(items) - most}") if len(items) > most and not st.verbose() else "")

    def _sources(address: str) -> str:
        methods = list(dict.fromkeys(row.method for row in sorted(rows[address], key=lambda row: (row.basis != "itself", -row.count))))
        return _list(methods, 3)

    def _weight(address: str) -> int:
        return sum(row.count for row in rows[address])

    rep.section("Hosts of the network", st.ranked(
        ["Address", "Names", "Told by"],
        [[address, _list(names[address], 3), _sources(address)] for address in sorted(inside, key=lambda a: (-_weight(a), a))],
        noun="host",
    ))
    rep.section("Other hosts", st.ranked(
        ["Address", "Names", "Told by", "Seen"],
        [[address, _list(names[address], 2), _sources(address), st.count(_weight(address))] for address in sorted(outside, key=lambda a: (-_weight(a), a))],
        align="lllr", noun="host",
    ))
    lookups.sort(key=lambda row: (-row.count, row.hostname))
    rep.section("Names without an address", st.table(
        ["Name", "Asked by", "At", "Times", "Result"],
        [[row.hostname, row.src_ip, row.protocol, st.count(row.count), row.details or "-"] for row in lookups],
        align="lllrl", max_rows=5, noun="name",
    ))
    rep.section("Evidence", st.table(
        ["Name", "Address", "Told by", "Who says so", "Confidence", "Seen", "Packet", "First", "Details"],
        [[row.hostname, row.mapped_ip or "-", row.method, row.basis, row.confidence, st.count(row.count),
          st.count(row.first_packet) if row.first_packet else "-", st.ts(row.first_seen), row.details or "-"] for row in summary.findings],
        align="lllllrrll", max_rows=None,
    ), detail=True)
    rep.section("Sources", st.kv([counter_line("Protocols", summary.protocol_counts, None), counter_line("Methods", summary.method_counts, None)]),
                detail=True)
    protocols = {row.protocol for row in summary.findings}
    client = next((row.mapped_ip for row in summary.findings if row.basis == "itself" and is_private_ip(row.mapped_ip)), "")
    rep.chain(
        (f"--hostdetails -ip {client}", "everything about one host") if client and not summary.target_ip else None,
        ("--dnsqueries", "every lookup, answered or not") if protocols & {"DNS", "mDNS", "LLMNR"} else None,
        ("--certificates", "whose certificates the servers showed") if "TLS" in protocols else None,
        ("--dhcp", "the addresses that hosts were given") if "DHCP" in protocols else None,
    )
    return rep.render()
