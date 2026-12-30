"""Rendered output for --beacon: who checks in with whom on a schedule and what
speaks against it, then the schedules that are to be expected."""

from __future__ import annotations

from ..beacon import Beacon, BeaconSummary, seconds
from ..utils import sparkline
from . import _style as st
from ._kv import findings_for

_BASIS = {"connection": "new connection", "request": "same connection", "datagram": "datagram", "ping": "ping", "lookup": "lookup"}


def _flow(beacon: Beacon) -> str:
    port = f":{beacon.port}" if beacon.port and beacon.proto != "DNS" else ""
    return st.flow(beacon.client, f"{beacon.through or beacon.server + port}{', …' if len(beacon.servers) > 1 else ''}")


def _name(beacon: Beacon) -> str:
    more = st.dim(f" +{len(beacon.names) - 1}") if len(beacon.names) > 1 else ""
    return beacon.names[0] + more if beacon.names else beacon.site or "-"


def _pace(beacon: Beacon) -> list[object]:
    return [seconds(beacon.interval), f"±{beacon.jitter:.0%}", st.count(beacon.count), st.duration(beacon.span)]


def _average(beacon: Beacon, size: int) -> str:
    return st.size(size) if beacon.proto != "DNS" else "-"


def render_beacon_summary(summary: BeaconSummary, limit: int = 12, verbose: bool = False) -> str:
    rep = st.Report("Beacons", summary.path)
    if not summary.beacons:
        return rep.absent("regular check-ins", summary.errors)
    findings = findings_for(summary)
    beacons = [b for b in summary.beacons if not b.expected]
    expected = [b for b in summary.beacons if b.expected]
    severity, text = st.verdict(findings, high="check-ins like those of an implant: investigate", medium="regular check-ins to review",
                                clean="nothing suspicious keeps a schedule")
    rep.headline(severity, text, st.join([
        st.plural(len(beacons), "beacon"), st.plural(len(expected), "expected schedule") if expected else "",
        st.plural(summary.total_packets, "packet"),
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)

    rep.section("Beacons", st.table(
        ["Severity", "Flow", "Name", "Check-in", "Every", "Jitter", "Times", "Over"],
        [[st.badge(b.severity), _flow(b), _name(b), b.what, *_pace(b)] for b in beacons],
        align="llllrrrr", widths=(None, None, 32, 34), noun="beacon",
        beneath=[sparkline(b.timeline) for b in beacons] if st.verbose() else (),
    ))
    rep.section("Expected", st.table(
        ["Flow", "Name", "Check-in", "Reason", "Every", "Jitter", "Times", "Over"],
        [[_flow(b), _name(b), b.what, b.expected, *_pace(b)] for b in expected],
        align="llllrrrr", widths=(None, 24, 24, 32), noun="schedule",
    ))

    # ---- reference (-v) --------------------------------------------------
    rep.section("Check-ins", st.table(
        ["Flow", "Protocol", "Each a", "On schedule", "Connections", "Answered", "Sent", "Received", "First", "Last", "Packets"],
        [[_flow(b), b.service, _BASIS[b.basis], f"{b.regular:,} of {b.intervals:,}", st.count(b.connections) if b.connections else "-",
          st.count(b.answered), _average(b, b.sent), _average(b, b.received), st.ts(b.first_seen), st.ts(b.last_seen),
          ", ".join(map(str, b.packets[:5])) + (", …" if len(b.packets) > 5 else "") or "-"] for b in summary.beacons],
        align="lllrrrrrlll", max_rows=None,
    ), detail=True)

    suspect = [b for b in beacons if st.sev_rank(b.severity) >= 2]
    client = suspect[0].client if suspect else ""
    spoken = " ".join(b.what for b in suspect if b.client == client)
    rep.chain(
        (f"--hostdetails -ip {client}", "the host that checks in") if client else None,
        (f"--timeline -ip {client}", "what it did before the first check-in") if client else None,
        (f"--http -ip {client}", "what it asks for, and what it gets") if "HTTP" in spoken else None,
        (f"--tls -ip {client}", "the server's certificate and the client's fingerprint") if "TLS" in spoken else None,
        (f"--dnsqueries -ip {client}", "the names it looked up") if client else None,
    )
    return rep.render()
