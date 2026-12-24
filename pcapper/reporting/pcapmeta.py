"""Rendered output for --pcapmeta: the capture file itself -- format, size,
link type, snap length, the capturing interfaces (pcapng IDBs: name, OS,
hardware) and any drops the capturing host recorded."""

from __future__ import annotations

from ..pcapmeta import PcapMetaSummary
from ..utils import is_gzip_file
from . import _style as st

# The common DLT/LINKTYPE values (tcpdump.org/linktypes.html).
LINKTYPES = {
    0: "BSD loopback", 1: "Ethernet", 6: "Token Ring", 9: "PPP", 10: "FDDI", 12: "raw IP", 101: "raw IP", 104: "Cisco HDLC",
    105: "802.11", 108: "OpenBSD loopback", 113: "Linux cooked (SLL)", 119: "802.11 Prism", 127: "802.11 radiotap",
    143: "DOCSIS", 187: "Bluetooth HCI H4", 189: "USB (Linux)", 195: "802.15.4", 201: "Bluetooth HCI H4 + pseudo-header",
    220: "USB (Linux mmapped)", 228: "raw IPv4", 229: "raw IPv6", 230: "802.15.4 (no FCS)", 239: "Netlink", 249: "USBPcap",
    276: "Linux cooked v2 (SLL2)",
}
# pcapng IDB options in the order an analyst reads them; the rest follow.
_IDB_ORDER = ("id", "if_name", "if_description", "linktype", "snaplen", "if_os", "if_hardware", "if_speed", "if_tsresol",
              "if_filter", "dropcount")


def linktype_text(value: object, *, number: bool = True) -> str:
    """``Ethernet (1)``; scapy's table names the rarer link types."""
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value)
    if not isinstance(value, int):
        return str(value) if value not in (None, "") else "-"
    name = LINKTYPES.get(value)
    if name is None:
        try:
            from scapy.data import l2types  # type: ignore

            mapped = l2types.get(value)
            name = getattr(mapped, "__name__", None) or (str(mapped) if mapped is not None else None)
        except Exception:
            name = None
    if name is None:
        return f"LINKTYPE_{value}"
    return f"{name} ({value})" if number else name


def render_pcapmeta_summary(summary: PcapMetaSummary) -> str:
    """The capture file: which one exactly (hashes, format, link type),
    what it holds (packets, first and last packet) and whether it is whole
    (drops, truncation, time order, a capture filter); the capturing
    interfaces follow."""
    rep = st.Report("Capture file", summary.path)
    gzipped = " (gzip)" if is_gzip_file(summary.path) else ""
    packets = int(getattr(summary, "packet_count", 0) or 0)
    first, last = getattr(summary, "first_seen", None), getattr(summary, "last_seen", None)
    # Completeness: what limits what this capture can prove.
    findings = []
    if summary.dropcount:
        findings.append(st.finding({"severity": "warning", "title": "Packets dropped while capturing",
                                    "details": f"{summary.dropcount} packets the capturing host recorded as dropped: "
                                               "the evidence has holes, and an absence proves less."}))
    truncated = int(getattr(summary, "truncated", 0) or 0)
    if truncated:
        findings.append(st.finding({"severity": "warning", "title": "Packets truncated by the snap length",
                                    "details": f"{truncated} of {packets} packets were cut short on disk"
                                               + (f" (snaplen {summary.snaplen})" if summary.snaplen else "")
                                               + ": payloads and files in them are incomplete."}))
    disorder = int(getattr(summary, "out_of_order", 0) or 0)
    if disorder:
        # A few reordered packets are a NIC's queues; many are a merged or
        # edited file.
        findings.append(st.finding({"severity": "warning" if disorder > max(1, packets) * 0.001 else "info",
                                    "title": "Timestamps out of order",
                                    "details": f"{disorder} packets are earlier than the one before them: "
                                               + ("a merged or edited file, or a capture across interfaces."
                                                  if disorder > max(1, packets) * 0.001 else
                                                  "a handful, as capture queues reorder them.")}))
    if int(getattr(summary, "bad_times", 0) or 0):
        findings.append(st.finding({"severity": "warning", "title": "Implausible timestamps",
                                    "details": f"{summary.bad_times} packets dated before 1990 or in the future: "
                                               "the capturing clock was wrong; correlate by order, not time."}))
    filters = list(getattr(summary, "capture_filters", None) or [])
    if filters:
        findings.append(st.finding({"severity": "info", "title": "Captured through a filter",
                                    "details": f"{', '.join(filters)}: traffic outside it was never recorded."}))
    severity = next(f.severity for f in findings if st.sev_rank(f.severity) == st.worst(findings)) if findings else False
    rep.headline(severity, st.join([f"{summary.file_type}{gzipped}", st.size(summary.size_bytes), linktype_text(summary.linktype),
                                    f"snaplen {summary.snaplen}" if summary.snaplen else ""]),
                 st.join([f"{st.count(packets)} packets" if packets else "",
                          st.ts_range(first, last) if first is not None else "",
                          st.duration(last - first) if first is not None and last is not None else ""]))
    rep.scope(st.join([st.plural(summary.interface_count, "interface") if summary.interface_count else "",
                       (st.bad(f"{summary.dropcount} packets dropped") if summary.dropcount else "no drops recorded")
                       if summary.dropcount is not None else ""]))
    if summary.errors:
        rep.section("Errors", [f"  {st.bad('!')} {e}" for e in summary.errors])
    rep.findings(findings)
    rep.section("Identity", st.kv([
        ("SHA-256", getattr(summary, "sha256", None) or "-"),
        ("SHA-1", getattr(summary, "sha1", None) or "-"),
        ("Time order", "strict" if not disorder else st.caution(f"{disorder} packets out of order")),
        ("Truncated", st.caution(f"{truncated} packets") if truncated else "none"),
    ]))
    details = [d for d in (summary.interface_details or []) if isinstance(d, dict)]
    keys = [k for k in _IDB_ORDER if any(k in d for d in details)]
    keys += sorted({k for d in details for k in d} - set(keys))
    if not st.verbose():
        keys = [k for k in keys if k in ("if_name", "if_description", "linktype", "snaplen", "if_os", "if_hardware", "dropcount")]
    rep.section("Interfaces", st.table(
        [k.removeprefix("if_").replace("_", " ").capitalize() for k in keys],
        [[linktype_text(d.get(k)) if k == "linktype" else ("-" if d.get(k) in (None, "") else d.get(k)) for k in keys] for d in details],
        max_rows=10, noun="interface",
    ))
    rep.section("File", st.kv([st.path_field(summary), ("Size", f"{summary.size_bytes} bytes"),
                               ("Interface names", ", ".join(summary.interface_names))]), detail=True)
    return rep.render()
