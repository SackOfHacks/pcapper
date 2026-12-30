"""Rendered output for --dnsqueries: a capture's DNS lookups as a simple list
-- who asked which resolver, for what name and type, and what came back. The
default view lists each distinct lookup once, at its first sighting, with
how often it repeated (×N); -v lists every query in time order with its
packet number, transaction ID and round-trip time. Under -summarize each
row names its capture; with -ip only that host's lookups are listed."""

from __future__ import annotations

from collections import Counter

from ..dnsqueries import DnsQuerySummary
from . import _style as st

_NO_RESPONSE = "no response"


def _response(record: dict) -> str:
    """What came back: the answers, the error code, or that nothing did."""
    if record.get("status") == _NO_RESPONSE:
        return st.dim(_NO_RESPONSE)
    rcode = str(record.get("rcode") or "")
    answers = [str(answer) for answer in record.get("answers") or []]
    addresses = [answer for answer in answers if " " not in answer]
    unasked = record.get("status") == "response only"
    if addresses and not st.verbose():  # one address says where it leads; -v lists them, and the aliases on the way
        return addresses[0] + (f" +{len(addresses) - 1}" if len(addresses) > 1 else "") + (st.dim(" (no query)") if unasked else "")
    text = st.caution(rcode) if rcode not in ("", "NOERROR") else ", ".join(answers) or "no such record"
    return text + (st.dim(" (query not captured)") if unasked else "")


def _vt(summary: DnsQuerySummary, name: str) -> str:
    info = summary.vt_results.get(name.strip(".").lower())
    if not info:
        return "-"
    bad, doubtful = (int(str(info.get(kind) or 0)) for kind in ("malicious", "suspicious"))
    text = f"{bad} malicious, {doubtful} suspicious"
    return st.bad(text) if bad else st.caution(text) if doubtful else text


def render_dnsqueries_summary(summary: DnsQuerySummary) -> str:
    rep = st.Report("DNS queries", summary.path)
    records = summary.queries
    if not records:
        return rep.absent("DNS lookups", summary.errors)
    clients = {str(row["client"]) for row in records}
    servers = {str(row["server"]) for row in records}
    results = Counter(str(row["rcode"]) for row in records if row["rcode"] not in ("", "NOERROR"))
    status = Counter(str(row["status"]) for row in records)
    asked = len(records) - status["response only"]
    protocols = Counter(str(row["protocol"]) for row in records)
    rep.headline(False, st.join([
        f"{st.plural(asked, 'query', 'queries')} for {st.plural(len({str(row['name']) for row in records}), 'name')}",
        f"{st.count(status[_NO_RESPONSE])} unanswered" if status[_NO_RESPONSE] else "",
        ", ".join(f"{st.count(n)} {name}" for name, n in results.most_common(3)),
        f"{st.plural(status['response only'], 'response')} without its query" if status["response only"] == 1 else
        f"{st.plural(status['response only'], 'response')} without their query" if status["response only"] else "",
    ]), st.join([
        f"{st.plural(len(clients), 'client')} -> {st.plural(len(servers), 'server')}",
        " · ".join(f"{name} {st.count(n)}" for name, n in sorted(protocols.items())) if set(protocols) != {"DNS"} else "",
        st.duration(summary.duration_seconds) if summary.duration_seconds else "",
        st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)

    if min(len(clients), len(servers)) == 1:
        rep.scope(" · ".join(f"{word} {next(iter(hosts))}" for word, hosts in (("client", clients), ("server", servers)) if len(hosts) == 1))

    ordered = sorted(records, key=lambda row: (str(row.get("capture", "")), row["ts"] is None, row["ts"] or 0.0, row["packet"]))
    spare = ("Capture", "Client", "Server", "By", "VirusTotal")

    def shared(row: dict) -> dict:
        """The columns of both views; those that no row needs are left out."""
        return {"Capture": row.get("capture", "-"), "Client": row["client"] if len(clients) > 1 else "-",
                "Server": row["server"] if len(servers) > 1 else "-",
                "By": row["protocol"] if set(protocols) != {"DNS"} else "-", "Type": row["qtype"], "Name": row["name"], "Response": _response(row),
                "VirusTotal": _vt(summary, str(row["name"])) if summary.vt_results else "-"}

    if st.verbose():
        header = ["Capture", "Time", "Packet", "Client", "Server", "By", "ID", "Type", "Name", "Response", "RTT ms", "VirusTotal"]
        rows = [[cells[name] for name in header] for row in ordered for cells in ({
            **shared(row), "Time": st.ts(row["ts"]), "Packet": st.count(row["packet"]), "ID": f"0x{int(row['id']):04x}",
            "RTT ms": f"{row['rtt_ms']:,.1f}" if row["rtt_ms"] is not None else "-"},)]
        rep.section("Queries", st.table(header, rows, align="llrlllllllrl", max_rows=None, noun="query", spare=spare))
        return rep.render()

    # Each distinct lookup once, at its first sighting, ×N.
    groups: dict[tuple, dict] = {}
    repeats: Counter[tuple] = Counter()
    for row in ordered:
        cells = shared(row)
        key = tuple(cells.values())
        groups.setdefault(key, {**cells, "First seen": st.ts(row["ts"])})
        repeats[key] += 1
    header = ["Capture", "First seen", "Client", "Server", "By", "Type", "Name", "×", "Response", "VirusTotal"]
    crowded = len(clients) > 1 and len(servers) > 1
    rep.section("Queries", st.table(
        header, [[{**cells, "×": st.count(repeats[key])}[name] for name in header] for key, cells in groups.items()],
        align="lllllllrll", max_rows=None, noun="query", spare=spare, widths=(None,) * 8 + (24 if crowded else 44,), keep=("Response", "Name"),
    ))
    rep.omitted("every query with its packet, ID and round-trip time")
    return rep.render()
