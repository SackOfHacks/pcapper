"""--dnsqueries: every DNS lookup in a capture with the response observed for
it -- who asked which resolver, for what name and type, and what came back
(the answers, NXDOMAIN or another error, or no response at all). LLMNR and
mDNS lookups use the same wire format and are included, labelled.

:class:`dns_lookups.Lookups` pairs questions and answers, in the pass that
--dns makes too."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .dns import _vt_lookup_domains, analyze_dns_traffic
from .pcap_cache import PcapMeta
from .utils import memoize_analysis, vt_api_key


@dataclass(frozen=True)
class DnsQuerySummary:
    path: Path
    total_packets: int = 0
    dns_packets: int = 0
    # One record per question: ts, packet, client, client_port, server,
    # server_port, transport, protocol, id, name, qtype, status ("answered",
    # "no response", "response only"), rcode, answers, rtt_ms, answer_packet.
    # Other analyses read them, too: a field may be added, none may go.
    queries: list[dict[str, object]] = field(default_factory=list)
    dropped: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None
    vt_results: dict[str, dict[str, object]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@memoize_analysis
def analyze_dns_queries(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    vt_lookup: bool = False,
) -> DnsQuerySummary:
    """Every question of DNS, LLMNR and mDNS in ``path``, with its response."""
    reading = analyze_dns_traffic(path, show_status=show_status, packets=packets, meta=meta)
    errors = list(reading.errors)
    if reading.unlisted:
        errors.append(f"{reading.unlisted:,} more lookups are counted by --dns, but not listed here (PCAPPER_MAX_DNS_QUERY_RECORDS).")
    vt_results: dict[str, dict[str, object]] = {}
    if vt_lookup and reading.rows:
        if key := vt_api_key():
            vt_results, vt_errors = _vt_lookup_domains(list(dict.fromkeys(row["name"] for row in reading.rows if row["protocol"] == "DNS")), key)
            errors += vt_errors
        else:
            errors.append("VT_API_KEY is not set; skipping VirusTotal lookups.")
    counted = reading.summary
    return DnsQuerySummary(
        path=path, total_packets=reading.total_packets, dns_packets=counted.message_count, queries=reading.rows, dropped=reading.unlisted,
        first_seen=counted.first_seen, last_seen=counted.last_seen, duration_seconds=counted.duration_seconds, vt_results=vt_results, errors=errors,
    )
