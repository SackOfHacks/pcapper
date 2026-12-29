"""Rendered output for ARP: who poisons, sweeps or shares an address first; then
the hosts of the network with their network cards, and the addresses that are
asked for and never answer."""

from __future__ import annotations

from ..arp import ArpSummary
from ..ipmac import mac_manufacturer
from . import _style as st
from ._common import _redact_in_text
from ._kv import counter_line, findings_for


def _vendor(mac: object) -> str:
    return mac_manufacturer(str(mac)) or "-"


def render_arp_summary(summary: ArpSummary, limit: int = 15, verbose: bool = False) -> str:
    rep = st.Report("ARP", summary.path)
    if not summary.arp_packets:
        return rep.absent("ARP traffic", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="ARP poisoning: a host puts itself between others",
                                medium="ARP activity to review")
    addresses = {str(row["ip"]) for row in summary.hosts}
    rep.headline(severity, text, st.join([
        st.plural(summary.arp_packets, "ARP packet"),
        st.plural(summary.arp_requests, "request"),
        st.plural(summary.arp_replies, "reply", "replies"),
        st.caution(f"{st.count(summary.unsolicited_replies)} unasked") if summary.unsolicited_replies else "",
        st.plural(summary.gratuitous_arp, "announcement") if summary.gratuitous_arp else "",
        st.plural(summary.arp_probes, "probe") if summary.arp_probes else "",
    ]))
    rep.scope(st.join([
        st.duration(summary.duration) if summary.duration else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
        st.plural(len(addresses), "host"),
        f"gateway {summary.gateway_ip}" if summary.gateway_ip else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rep.section("Contested addresses", st.table(
        ["Address", "MAC", "Vendor", "Requests", "Replies", "Unasked", "Announced", "First", "Last"],
        [[r["ip"], st.bad(str(r["mac"])) if r["poisons"] else r["mac"], _vendor(r["mac"]), st.count(r["requests"]), st.count(r["replies"]),
          st.count(r["unasked"]), st.count(r["announced"]), st.ts(r["first_seen"]), st.ts(r["last_seen"])] for r in summary.contested],
        align="lllrrrrll", widths=(None, None, 18), noun="claim",
    ))
    rep.section("Sweeps", st.table(
        ["Asked by", "MAC", "Addresses", "Range", "Answered", "Requests", "First", "Last"],
        [[r["src"], r["mac"], st.count(r["targets"]), r["range"], st.count(r["answered"]), st.count(r["requests"]),
          st.ts(r["first_seen"]), st.ts(r["last_seen"])] for r in summary.sweeps], align="llrlrrll", widths=(None, None, None, 34), noun="sweep",
    ))
    rep.section("Hosts", st.table(
        ["Address", "MAC", "Vendor", "Requests", "Replies", "Asked for by", "First", "Last"],
        [[r["ip"], r["mac"], _vendor(r["mac"]), st.count(r["requests"]), st.count(r["replies"]), st.plural(len(r["asked_by"]), "host"),
          st.ts(r["first_seen"]), st.ts(r["last_seen"])] for r in summary.hosts],
        align="lllrrrll", widths=(None, None, 22), noun="host",
    ))
    rep.section("No answer", st.table(
        ["Address", "Asked for by", "Requests", "First", "Last"],
        [[r["ip"], ", ".join(r["asked_by"][:2]) + (f" +{len(r['asked_by']) - 2:,}" if len(r["asked_by"]) > 2 else ""),
          st.count(r["requests"]), st.ts(r["first_seen"]), st.ts(r["last_seen"])] for r in summary.silent],
        align="llrll", noun="address", max_rows=5,
    ))
    rep.section("Data in the padding", st.table(
        ["Text", "Times"], [[_redact_in_text(text), st.count(n)] for text, n in summary.plaintext_observed.most_common()],
        align="lr", max_rows=5, noun="string",
    ))

    # ---- reference (-v) --------------------------------------------------
    rep.section("Conversations", st.table(
        ["Flow", "Sender's MAC", "Target's MAC", "Operation", "Packets", "First", "Last"],
        [[st.flow(c.src_ip, c.dst_ip), c.src_mac, c.dst_mac, c.opcode, st.count(c.packets), st.ts(c.first_seen), st.ts(c.last_seen)]
         for c in summary.conversations], align="llllrll", max_rows=None,
    ), detail=True)
    latency = summary.reply_latency_summary
    rep.section("Counters", st.kv([
        counter_line("Operations", summary.operations, None),
        ("Busiest second", st.plural(summary.peak_pps, "packet")),
        ("Reply time", f"median {latency['median_s'] * 1000:,.2f} ms, 95% within {latency['p95_s'] * 1000:,.2f} ms "
                       f"({st.plural(int(latency['samples']), 'reply', 'replies')})" if latency else ""),
        counter_line("Senders", summary.src_ips, None),
        counter_line("Targets", summary.dst_ips, None),
        ("File names in the padding", ", ".join(summary.files_discovered)),
    ]), detail=True)

    liar = next((f.src for f in findings if f.title == "ARP poisoning" and "." in f.src), "")
    host = liar or st.focus_host(findings)
    rep.chain(
        (f"--hostdetails -ip {host}", "the host behind the finding") if host else None,
        (f"--timeline -ip {host}", "what it did before and after") if host else None,
        ("--creds", "what the host in between could read") if liar else None,
        ("--icmp", "redirects of a host that forwards for others") if liar else None,
        ("--scan", "what else the sweeping host looked for") if summary.sweeps and not liar else None,
    )
    return rep.render()
