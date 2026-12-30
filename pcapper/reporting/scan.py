"""Rendered output for --scan: who searched the network, by which method and
with what result; then the services each search found. The ports tried and the
hosts without an open port are -v."""

from __future__ import annotations

from ..scan import ScanSummary
from ..services import _OT_SERVICE_PORTS, port_name
from . import _style as st
from ._kv import findings_for


def _named_ports(ports: list[int], tcp: bool, width: int = 60) -> str:
    """``22 SSH, 80 HTTP, 8291``, OT services marked."""
    shown = [st.caution(text) if port in _OT_SERVICE_PORTS else text
             for port, text in ((port, f"{port} {port_name(port, tcp) or ''}".strip()) for port in ports)]
    return st.listing(shown, None, width)


def render_scan_summary(summary: ScanSummary, verbose: bool = False) -> str:
    rep = st.Report("Scan", summary.path)
    findings = findings_for(summary)
    if not summary.scans and not st.material(findings):
        rep.headline(None, "no scan found", f"{st.plural(summary.total_packets, 'packet')} read" if summary.total_packets else "")
        rep.errors(summary.errors)
        rep.chain(("--tcp", "connections that were refused or got no answer") if summary.total_packets else None)
        return rep.render()

    severity, text = st.verdict(findings, high="a search that points to an attacker or an infected host",
                                medium="somebody searched this network", low="searched, without a result that matters")
    scanners = summary.scanners
    rep.headline(severity, text, st.join([
        f"{st.plural(len(summary.scans), 'scan')} by {st.plural(len(scanners), 'host')}" if summary.scans else "",
        f"{st.count(summary.scan_packets)} of {st.plural(summary.total_packets, 'packet')}" if summary.scans else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rep.section("Scans", st.table(
        ["Source", "Method", "Tool", "Hosts", "Ports", "Open", "Refused", "Silent", "Packets", "Start", "Took"],
        [[scan.source, scan.method, scan.tool or "-", st.count(scan.hosts) if scan.hosts > 1 else scan.first_host,
          st.count(scan.ports) if scan.ports > 1 else str(scan.tried_ports[0]) + " only" if scan.ports else "-",
          st.count(scan.opened), st.count(scan.refused), st.count(scan.silent), st.count(scan.packets), st.ts(scan.first_seen),
          st.duration(scan.seconds) if scan.seconds else "-"] for scan in summary.scans],
        align="lllrrrrrrlr", max_rows=10, noun="scan", spare=("Tool",),
    ))
    by_host: dict[tuple[str, bool], tuple[set[int], list[str]]] = {}
    for scan in summary.scans:
        for host, ports in scan.found.items():
            row = by_host.setdefault((host, scan.method != "UDP"), (set(), []))
            row[0].update(ports)
            if scan.source not in row[1]:
                row[1].append(scan.source)
    rep.section("Services found", st.table(
        ["Host", "Over", "Open ports", "Found by"],
        [[host, "TCP" if tcp else "UDP", _named_ports(sorted(ports), tcp), st.listing(sources, 2)]
         for (host, tcp), (ports, sources) in sorted(by_host.items(), key=lambda item: (-len(item[1][0]), item[0]))],
        widths=(None, None, 60, None), max_rows=10, noun="host",
    ))
    rep.section("Ports tried", st.table(
        ["Source", "Method", "Ports"], [[scan.source, scan.method, ", ".join(map(str, scan.tried_ports))] for scan in summary.scans if scan.ports > 1],
        max_rows=None), detail=True)
    first = next((str(f.src) for f in findings if f.src and st.sev_rank(f.severity) >= st.sev_rank("medium")), scanners[0] if scanners else "")
    rep.chain(
        (f"--hostdetails -ip {first}", "the host that searched") if first else None,
        (f"--timeline -ip {first}", "what it did before and after") if first else None,
        ("--services", "what else these hosts offer") if by_host else None,
    )
    return rep.render()
