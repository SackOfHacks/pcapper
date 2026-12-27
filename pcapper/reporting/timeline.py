"""Rendered output for --timeline (-ip TARGET): one host's activity in time
order. The default view leads with what matters -- the notable events
(malicious- or suspicious-looking, VirusTotal hits, OT control actions) --
then the activity itself with consecutive repeats collapsed (×N), the
attack-stage sequence, beaconing / authentication abuse / lateral movement /
exfiltration / OT impact signals and downloaded files. Every
individual event, the event links and the counters are -v detail."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from typing import TYPE_CHECKING, Optional

from ..timeline import TimelineSummary
from ..utils import format_duration, format_ts, sparkline
from . import _style as st
from ._common import _redact_in_text, _render_deterministic_checks

if TYPE_CHECKING:
    from ..timeline import TimelineEvent

def _severity_for_event(item: "TimelineEvent") -> str:
    text = f"{item.summary} {item.details}".lower()
    # Inbound remote-access TO the target (SSH/RDP/etc.) is high-risk -- the
    # entry point for an IT->OT pivot. External source escalates to critical
    # (red); internal source is high (suspicious highlight).
    if item.category == "Remote IN":
        return "malicious" if "critical" in text else "suspicious"
    if "potential port scan" in text:
        return "suspicious"
    if "http post" in text:
        return "suspicious"
    if "file artifact" in text:
        if any(
            token in text
            for token in [
                "(exe/dll)",
                "(archive)",
                ".exe",
                ".dll",
                ".ps1",
                ".vbs",
                ".bat",
                ".scr",
                ".js",
            ]
        ):
            return "malicious"
        return "suspicious"
    if "tcp connect attempt" in text:
        # Remote administration; 135/139/445 are every domain member's
        # traffic to its DC (lateral movement has its own section).
        for port in (3389, 22, 23, 5985, 5986, 5900):
            if f":{port} " in text or text.endswith(f":{port}"):
                return "suspicious"
    if any(
        token in text
        for token in (
            "write",
            "control",
            "start",
            "stop",
            "setpoint",
            "program",
            "firmware",
            "writevar",
            "vartabwrite",
            "plcstop",
            "plchotstart",
            "plccoldstart",
            "requestdownload",
            "downloadblock",
            "startupload",
            "uploadblock",
            "cpupassword",
            "setclock",
        )
    ):
        if item.category in {
            "Modbus",
            "DNP3",
            "IEC-104",
            "S7",
            "CIP",
            "ENIP",
            "BACnet",
            "OPC UA",
            "PROFINET",
        }:
            return "suspicious"
    return "info"


def _dns_base_domain(name: str) -> str:
    parts = [part for part in str(name).strip(".").split(".") if part]
    if len(parts) >= 2:
        return ".".join(parts[-2:]).lower()
    return str(name).strip(".").lower()


def _extract_domains(text: str) -> list[str]:
    if not text:
        return []
    hits = re.findall(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,127}[a-zA-Z]{2,63}\b",
        text,
    )
    ordered: list[str] = []
    seen: set[str] = set()
    for value in hits:
        lowered = value.strip(".").lower()
        if not lowered or lowered in seen:
            continue
        seen.add(lowered)
        ordered.append(lowered)
    return ordered


_TAG_RULES: tuple[tuple[str, "re.Pattern[str]"], ...] = (
    ("Recon", re.compile(r"\b(?:port scan|host sweep|sweep|scann(?:ing|er)|enumerat(?:ion|e))\b")),
    ("Discovery", re.compile(r"\b(?:whoami|ipconfig|systeminfo|nltest|net (?:view|group|user|localgroup)|tasklist|arp -a)\b")),
    ("Credential", re.compile(r"\b(?:credential|password|passwd|login failed|logon failure|hash(?:es)? captured)\b")),
    # Admin shares end in "$", after which no word boundary can follow.
    ("Lateral", re.compile(r"\b(?:psexec|svcctl|atsvc|winrm|wsman|wmic|remote desktop|rdp session|lateral)\b"
                           r"|\\(?:admin|c)\$")),  # IPC$ is every named-pipe session
    ("Execution", re.compile(r"\b(?:powershell|cmd\.exe|rundll32|regsvr32|mshta|bitsadmin|schtasks|msiexec|certutil)\b")),
    ("C2", re.compile(r"\b(?:beacon(?:ing)?|command[- ]and[- ]control|check-?in)\b")),
    ("Exfil", re.compile(r"\b(?:exfil\w*|dns tunnel\w*|dns txt)\b")),
    ("Impact", re.compile(r"\b(?:denial of service|flood|disruption)\b")),
)
_OT_CONTROL_CATEGORIES = {"Modbus", "DNP3", "IEC-104", "S7", "CIP", "ENIP", "BACnet", "OPC UA", "PROFINET", "Triconex/SIS"}
_OT_CONTROL_RE = re.compile(
    r"\b(?:write\w*|writevar|vartabwrite|setpoint|operate|trip|shutdown|stop|start|plcstop|plchotstart|"
    r"plccoldstart|requestdownload|downloadblock|startupload|uploadblock|setclock)\b"
)
_PAYLOAD_FILE_RE = re.compile(r"\.(?:exe|dll|ps1|vbs|bat|scr|js|hta|msi)\b")


def _event_tags(item: "TimelineEvent") -> list[str]:
    """Phase tags for what an event's words say -- an execution tool named,
    a credential, a beacon -- not for the protocol it rode: every ARP was
    "Recon", every SMB or RPC exchange "Lateral", and "c2" inside a MAC
    address made an ARP reply "C2"."""
    text = f"{item.category} {item.summary} {item.details}".lower()
    tags = [name for name, pattern in _TAG_RULES if pattern.search(text)]
    if "Execution" in tags:
        tags.append("LOLBAS")
    if item.category in _OT_CONTROL_CATEGORIES and _OT_CONTROL_RE.search(text):
        tags.append("OT Control")
    if _PAYLOAD_FILE_RE.search(text):
        tags.append("Payload")
    return tags

def _is_high_value_ot_action(item: "TimelineEvent") -> bool:
    if item.category not in {
        "Modbus",
        "DNP3",
        "IEC-104",
        "S7",
        "CIP",
        "ENIP",
        "BACnet",
        "OPC UA",
        "PROFINET",
        "Triconex/SIS",
    }:
        return False
    text = f"{item.summary} {item.details}".lower()
    if any(
        token in text
        for token in (
            "write",
            "writevar",
            "vartabwrite",
            "setpoint",
            "operate",
            "trip",
            "shutdown",
            "plcstop",
            "plchotstart",
            "plccoldstart",
            "requestdownload",
            "downloadblock",
            "startupload",
            "uploadblock",
            "cpupassword",
            "setclock",
            "security",
            "error response",
            "failed",
            "disconnect request",
        )
    ):
        return True
    if "anomaly" in text:
        return True
    return False


class _VirusTotal:
    """VirusTotal results by domain (and registered domain)."""

    def __init__(self, results: object) -> None:
        self.results = dict(results or {})

    def info(self, name: str) -> Optional[dict]:
        key = str(name or "").strip(".").lower()
        if not key or not self.results:
            return None
        info = self.results.get(key) or self.results.get(_dns_base_domain(key))
        return info if isinstance(info, dict) else None

    def match(self, text: str) -> Optional[tuple[str, int, int, int, str]]:
        """The worst VirusTotal verdict among the domains in ``text``."""
        best = None
        for domain in _extract_domains(text):
            info = self.info(domain)
            if not info:
                continue
            candidate = (domain, int(info.get("score", 0) or 0), int(info.get("malicious", 0) or 0),
                         int(info.get("suspicious", 0) or 0), str(info.get("rating", "-") or "-"))
            if best is None or (candidate[2], candidate[3], candidate[1]) > (best[2], best[3], best[1]):
                best = candidate
        return best


def _ips_in_text(text: str) -> list[str]:
    found: list[str] = []
    for token in re.split(r"[\s,;()\[\]{}<>]", text):
        value = token.strip(".,;:|")
        if ":" in value and value.count(":") == 1:
            host, port = value.rsplit(":", 1)
            if port.isdigit():
                value = host
        try:
            ipaddress.ip_address(value.strip("[]"))
        except ValueError:
            continue
        found.append(value.strip("[]"))
    return found


# The inside of an exchange already on the list as its request: the default
# activity view leaves these to -v.
_HANDSHAKE_INTERNALS = {
    "TCP SYN-ACK", "TLS ServerHello", "TLS ClientKeyExchange", "TLS ChangeCipherSpec", "TLS Certificate",
    "TLS Finished", "TLS ServerHelloDone", "RPC bind_ack", "RPC response",
    # A label for a connection the protocol's own row already shows.
    "Domain service access",
}
_FLOW_RE = re.compile(r"^([0-9a-fA-F.:]+?)(?::\d+)? -> ([0-9a-fA-F.:]+?):(\d+)\b")


def _clock(ts: object) -> str:
    """HH:MM:SS of a timestamp (the date is the report's)."""
    text = st.ts(ts)
    return text[11:19] if len(text) >= 19 else text


def _paint(text: str, severity: str) -> str:
    return st.bad(text) if severity == "malicious" else st.caution(text) if severity == "suspicious" else text


def render_timeline_summary(summary: TimelineSummary, limit: int = 200, verbose: bool = False) -> str:
    del limit  # every event is kept; the default view collapses repeats instead
    rep = st.Report("Timeline", summary.path)
    vt = _VirusTotal(summary.vt_results)
    rows: list[dict] = []
    last_by_actor: dict[str, tuple[float, str, str]] = {}
    lookups = 0  # routine DNS / mDNS lookups: --dnsqueries lists them
    for event in summary.events:
        severity = _severity_for_event(event)
        text = event.summary
        hit = vt.match(f"{event.summary} {event.details}")
        if hit is not None:
            domain, score, malicious, suspicious, rating = hit
            text = f"[VT {domain}: {malicious} malicious, {suspicious} suspicious, {rating}] {text}"
            if malicious:
                severity = "malicious"
            elif suspicious or score:
                severity = "suspicious"
        if (event.category in ("DNS", "mDNS") or (event.category == "MS Domain" and event.summary == "Domain service discovery")) \
                and severity not in ("malicious", "suspicious"):
            lookups += 1  # a lookup VirusTotal flags stays: resolving a bad domain is an event
            continue
        detail = _redact_in_text(event.details or "")
        link = ""
        if event.ts is not None:
            ips = _ips_in_text(event.details or "")
            actor = next((ip for ip in ips if ip != summary.target_ip), None) if summary.target_ip in ips and len(ips) > 1 \
                else (ips[0] if ips else None)
            if actor:
                prev = last_by_actor.get(actor)
                if prev and 0 <= float(event.ts) - prev[0] <= 600:
                    link = f"linked to {prev[1]}: {st.cut(prev[2], 48)} (+{float(event.ts) - prev[0]:.0f}s)"
                last_by_actor[actor] = (float(event.ts), event.category, event.summary)
        rows.append({"ts": event.ts, "category": event.category, "text": text, "severity": severity, "tags": _event_tags(event),
                     "detail": detail, "link": link, "packet": event.packet_index,
                     "source": event.source if event.source and event.source != "timeline" else "",
                     "notable": severity in ("malicious", "suspicious") or _is_high_value_ot_action(event)})
    malicious = sum(1 for r in rows if r["severity"] == "malicious")
    suspicious = sum(1 for r in rows if r["severity"] == "suspicious")
    notable = [r for r in rows if r["notable"]]

    target = summary.target_ip or "all hosts"
    if malicious or suspicious:
        rep.headline("high" if malicious else "medium", st.join([
            f"{st.plural(len(rows), 'event')} for {target}",
            f"{malicious} malicious-looking" if malicious else "", f"{suspicious} suspicious" if suspicious else ""]))
    else:
        rep.headline(False, f"{st.plural(len(rows), 'event')} for {target}")
    rep.scope(st.join([st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
                       st.duration(summary.duration) if summary.duration else "",
                       f"{st.count(summary.total_packets)} packets" if summary.total_packets else "",
                       st.plural(len(summary.peer_counts or {}), "peer") if summary.peer_counts else ""]))
    if summary.ot_risk_score:
        posture = "HIGH" if summary.ot_risk_score >= 60 else "MEDIUM" if summary.ot_risk_score >= 25 else "LOW"
        rep.scope(f"OT risk {summary.ot_risk_score}/100 ({posture})")
    queried = len(summary.dns_queries or []) or lookups
    if queried:
        rep.note("DNS", f"{st.plural(queried, 'lookup')} not listed here: --dnsqueries"
                        + (f" -ip {summary.target_ip}" if summary.target_ip else "") + " lists them")
    if summary.errors:
        rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])

    rep.section("OT risk", [] if not (summary.ot_risk_score or summary.ot_protocol_counts) else st.bullets([_redact_in_text(str(f)) for f in (summary.ot_risk_findings or [])], max_items=None)
                + ([f"  {st.dim('storyline:')}"] + st.bullets([_redact_in_text(str(s)) for s in summary.ot_storyline], max_items=None, indent=4)
                   if summary.ot_storyline else []))

    def _event_cell(r: dict, width: Optional[int]) -> str:
        tags = st.dim("[" + "] [".join(r["tags"]) + "] ") if r["tags"] else ""
        return tags + _paint(st.cut(r["text"], width), r["severity"])

    # One row per thing that differs: each file, each POST target (grouping
    # by event alone showed 15 file transfers as the first one, x15).
    seen_notable: dict[tuple[str, str, str], list[dict]] = {}
    for r in notable:
        seen_notable.setdefault((r["category"], r["text"], r["detail"]), []).append(r)
    ordered = sorted(seen_notable.values(), key=lambda g: (g[0]["severity"] != "malicious", g[0]["ts"] or 0.0))
    rep.section("Notable events", st.table(
        ["First", "Category", "Event", "Details", "Packet"],
        [[st.ts(group[0]["ts"]), group[0]["category"],
          _event_cell(group[0], 26) + (st.dim(f" ×{len(group)}") if len(group) > 1 else ""),
          st.cut(group[0]["detail"], 41), group[0]["packet"] if group[0]["packet"] is not None else "-"] for group in ordered],
        align="llllr", max_rows=15, noun="event",
    ))

    activity_note: list[str] = []
    if st.verbose():
        activity = [[format_ts(r["ts"]), r["category"], _event_cell(r, None),
                     st.join([r["detail"], r["link"], f"[{r['source']}]" if r["source"] else ""], "  "),
                     r["packet"] if r["packet"] is not None else "-"] for r in rows]
        header = ["Time", "Category", "Event", "Details", "Packet"]
    else:
        # Default view: identical events (same category, event and details)
        # fold into one row at their first sighting -- polling and retries
        # collapse to ×N while every distinct event keeps its place in time.
        # Handshake internals and the reply that mirrors a request are the
        # same exchange again: -v keeps them.
        patterns: dict[tuple[str, str, str, str], list[dict]] = {}
        exchanges: set[tuple[str, str, str, str, str]] = set()
        for r in rows:
            if r["text"] in _HANDSHAKE_INTERNALS and r["severity"] not in ("malicious", "suspicious"):
                continue
            flow = _FLOW_RE.match(r["detail"] or "")
            if flow:
                key = (r["category"], r["text"], flow.group(1), flow.group(2), flow.group(3))
                if (r["category"], r["text"], flow.group(2), flow.group(1), flow.group(3)) in exchanges:
                    continue  # the reply to a request already listed
                exchanges.add(key)
            if r["text"] == "UDP flow" and flow and any(
                    o["text"] != "UDP flow" and (o["detail"] or "").startswith(f"{flow.group(1)} -> {flow.group(2)}:{flow.group(3)}")
                    for o in rows[:200]):
                continue  # the protocol's own row for the flow says more
            patterns.setdefault((r["category"], r["text"], r["severity"], r["detail"]), []).append(r)
        shown = sum(len(g) for g in patterns.values())
        def _brief(detail: str) -> str:
            # "(SYN)" repeats the event's name, and the room is the address's.
            return re.sub(r" \((?:SYN|SYN-ACK)\)$", "", detail or "")

        activity = [[st.ts(g[0]["ts"]), g[0]["category"],
                     _event_cell(g[0], 29) + (st.dim(f" ×{len(g)}") if len(g) > 1 else ""),
                     st.cut(_brief(g[0]["detail"]), 42 if len(g) == 1 else 32)
                     + (st.dim(f" …{_clock(g[-1]['ts'])}") if len(g) > 1 else ""),
                     g[0]["packet"] if g[0]["packet"] is not None else "-"] for g in patterns.values()]
        header = ["First", "Category", "Event", "Details", "Packet"]
        if len(patterns) < len(rows):
            activity_note = [st.dim(f"  {len(rows)} events as {len(patterns)} rows ({len(rows) - shown} handshake and "
                                    "reply events left out, repeats folded ×N; -v lists every event)")]
    rep.section("Activity", activity_note + st.table(header, activity, align="llllr", max_rows=60, noun="event"))

    rep.section("Stages", st.table(
        ["Stage", "First", "Last", "Events", "Dwell", "Evidence"],
        [[i.get("stage", "-"), st.ts(i.get("first_ts")), st.ts(i.get("last_ts")), i.get("count", "-"), format_duration(i.get("dwell")),
          _redact_in_text(" | ".join(str(v) for v in i.get("evidence", []) or []) if isinstance(i.get("evidence"), list) else str(i.get("evidence", "")))]
         for i in (summary.sequence_timeline or [])],
        align="lllrll", widths=(None, None, None, None, None, 70), max_rows=10, noun="stage",
    ))
    rep.section("Beaconing", st.table(
        ["Peer", "Category", "Signal", "Events", "Mean interval", "Jitter", "CV", "Confidence"],
        [[i.get("peer", "-"), i.get("category", "-"), i.get("summary", "-"), i.get("count", "-"), f"{i.get('mean_interval', '-')}s",
          f"{i.get('jitter', '-')}s", i.get("cv", "-"), str(i.get("confidence", "-")).upper()] for i in (summary.beacon_candidates or [])],
        align="lllrrrrl", widths=(None, None, 40), max_rows=5, noun="candidate",
    ))
    rep.section("Authentication abuse", st.table(
        ["Source", "Target", "Attempts", "Targets", "Confidence"],
        [[i.get("src", "-"), i.get("dst", "-"), i.get("attempts", "-"), i.get("target_count", "-"), str(i.get("confidence", "-")).upper()]
         for i in (summary.auth_abuse_profiles or [])], align="llrrl", max_rows=5, noun="profile",
    ))
    rep.section("Lateral movement", st.table(
        ["Source", "Peers", "Admin hits", "Top peers", "Confidence"],
        [[i.get("src", "-"), i.get("peer_count", "-"), i.get("admin_hits", "-"),
          st.listing(i.get("peers") or [], 4) if isinstance(i.get("peers"), list) else str(i.get("peers", "-")),
          str(i.get("confidence", "-")).upper()] for i in (summary.lateral_movement_paths or [])],
        align="lrrll", max_rows=5, noun="path",
    ))
    rep.section("Exfiltration signals", st.bullets([_redact_in_text(str(i.get("signal", "-"))) for i in (summary.exfiltration_chains or [])],
                                                   max_items=5, noun="signal"))
    rep.section("OT impact", st.table(
        ["Time", "Protocol", "Summary", "Details"],
        [[st.ts(i.get("ts")), i.get("protocol", "-"), i.get("summary", "-"), _redact_in_text(str(i.get("details", "-")))]
         for i in (summary.ot_impact_signals or [])], widths=(None, None, 40, 80), max_rows=5, noun="signal",
    ))

    downloads = [f for f in (summary.file_downloads or []) if str(getattr(f, "dst_ip", "") or "") == str(summary.target_ip)]
    # When and from where; the hashes are --files' (and -v's).
    wide = st.verbose()
    rep.section("Files downloaded", st.table(
        ["Time", "File", "Type", "Size", "From", "Host"] + (["SHA-256 / MD5"] if wide else []) + ["Packet"],
        [[st.ts(f.ts), st.bad(f.filename) if re.search(r"\.(?:exe|dll|scr|ps1|vbs|bat|js|msi|jar|elf)$", str(f.filename or ""), re.I)
          else f.filename, f.file_type or "-", st.size(f.size_bytes) if f.size_bytes is not None else "-", f"{f.src_ip} ({f.protocol})",
          f.hostname or "-"] + ([f.sha256 or f.md5 or "-"] if wide else []) + [f.packet_number if f.packet_number is not None else "-"]
         for f in downloads],
        widths=(None, 24, None, None, None, 20), max_rows=10, noun="file",
    ))
    if summary.vt_lookup_enabled or summary.vt_results or summary.vt_errors:
        vt_items = sorted((summary.vt_results or {}).items(), key=lambda kv: (int(kv[1].get("malicious", 0) or 0),
                                                                              int(kv[1].get("suspicious", 0) or 0),
                                                                              int(kv[1].get("score", 0) or 0)), reverse=True)
        flagged = [kv for kv in vt_items if int(kv[1].get("malicious", 0) or 0) or int(kv[1].get("suspicious", 0) or 0)]
        rep.section("VirusTotal", st.kv([("Lookups", f"{'enabled' if summary.vt_lookup_enabled else 'disabled'} · "
                                                     f"{st.plural(len(vt_items), 'domain')} enriched · {len(flagged)} flagged")])
                    + st.table(["Domain", "Score", "Rating", "Suspicious", "Malicious", "Reputation"],
                               [[d, i.get("score", "-"), i.get("rating", "-"), i.get("suspicious", "-"), i.get("malicious", "-"), i.get("reputation", "-")]
                                for d, i in (vt_items if st.verbose() else flagged)], align="lrlrrr", max_rows=10)
                    + [f"  {st.caution('!')} {e}" for e in (summary.vt_errors or [])])

    if summary.analyst_verdict:
        rep.section("Assessment", st.kv([("Verdict", summary.analyst_verdict),
                                         ("Confidence", (summary.analyst_confidence or "low").strip().lower())])
                    + st.bullets([_redact_in_text(str(r)) for r in (summary.analyst_reasons or [])], max_items=None), detail=True)
    rep.section("Sequence violations", st.bullets([_redact_in_text(str(v)) for v in (summary.sequence_violations or [])], max_items=None),
                detail=True)
    rep.section("Evidence anchors", st.bullets(["  ".join(f"{k}={v}" for k, v in a.items()) if isinstance(a, dict) else str(a)
                                                for a in (getattr(summary, "evidence_anchors", None) or [])], max_items=None), detail=True)
    tag_counts = Counter(t for r in rows for t in r["tags"])
    rep.section("Counters", st.kv([
        ("Window", f"{format_ts(summary.first_seen)} / {format_ts(summary.last_seen)}" if summary.first_seen is not None else ""),
        ("Duration", f"{summary.duration:.1f}s" if summary.duration is not None else ""),
        ("Categories", st.top(Counter(summary.category_counts or {}), None)),
        ("Kill-chain tags", st.top(tag_counts, None)),
        ("Peers", st.top(Counter(summary.peer_counts or {}), None)),
        ("Ports", st.top(Counter({str(k): v for k, v in (summary.port_counts or {}).items()}), None)),
        ("OT protocols", st.top(Counter(summary.ot_protocol_counts or {}), None)),
    ]), detail=True)
    rep.section("OT activity", [f"  {name:<18} {sparkline(bins)}  {sum(bins)}" for name, bins in
                                sorted((summary.ot_activity_bins or {}).items(), key=lambda kv: (-sum(kv[1]), kv[0]))], detail=True)
    rep.section("False-positive context", st.bullets([_redact_in_text(str(b)) for b in (summary.benign_context or [])], max_items=None),
                detail=True)
    if st.analysis_sections():
        legacy: list[str] = []
        _render_deterministic_checks(legacy, summary, "Deterministic Timeline Security Checks", [
            ("access_to_execution_sequence", "Access to Execution Sequence"), ("remote_execution_tooling", "Remote Execution Tooling"),
            ("cleartext_remote_admin", "Cleartext Remote Admin"), ("ot_impact_signal", "OT Impact Signal"),
            ("evidence_provenance", "Evidence Provenance"),
        ])
        rep.section("Deterministic checks", legacy[2:])
    host = summary.target_ip
    rep.chain(
        (f"--hostdetails -ip {host}", "the host's profile and findings") if host else None,
        (f"--dnsqueries -ip {host}", "the lookups left out here") if host and queried else None,
        ("--files", "the files in the notable events") if any(r["category"] == "File Transfer" for r in notable) else None,
        ("--beacon", "the periodic peers, scored") if summary.beacon_candidates else None,
    )
    return rep.render()
