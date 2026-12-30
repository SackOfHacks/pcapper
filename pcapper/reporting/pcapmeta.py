"""Rendered output for --pcapmeta: the capture file, what it holds, how it was
made, and what it can't prove."""

from __future__ import annotations

from ..pcapmeta import PcapMetaSummary, capture_length
from ..utils import is_gzip_file, noun_for, redact_sensitive_text
from . import _style as st
from ._kv import findings_for

# The common DLT/LINKTYPE values (tcpdump.org/linktypes.html).
LINKTYPES = {
    0: "BSD loopback", 1: "Ethernet", 6: "Token Ring", 8: "SLIP", 9: "PPP", 10: "FDDI", 12: "raw IP", 50: "PPP in HDLC", 101: "raw IP",
    104: "Cisco HDLC",
    105: "802.11", 107: "Frame Relay", 108: "OpenBSD loopback", 113: "Linux cooked (SLL)", 117: "OpenBSD pflog", 119: "802.11 Prism",
    127: "802.11 radiotap",
    143: "DOCSIS", 163: "802.11 AVS", 165: "BACnet MS/TP", 187: "Bluetooth HCI H4", 189: "USB (Linux)", 192: "PPI", 195: "802.15.4",
    201: "Bluetooth HCI H4 + pseudo-header", 220: "USB (Linux mmapped)", 227: "SocketCAN", 228: "raw IPv4", 229: "raw IPv6", 230: "802.15.4 (no FCS)",
    239: "NFLOG", 249: "USBPcap", 251: "Bluetooth LE", 253: "Netlink", 256: "Bluetooth LE + pseudo-header", 276: "Linux cooked v2 (SLL2)",
}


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
    rep = st.Report("Capture file", summary.path)
    if summary.file_type not in ("pcap", "pcapng"):
        return rep.absent("packets", summary.errors)
    findings = findings_for(summary)
    packets, seconds = summary.packet_count, capture_length(summary)
    linktypes = list(dict.fromkeys(linktype_text(row.get("linktype")) for row in summary.interfaces)) or [linktype_text(summary.linktype)]
    severity, text = st.verdict(findings, high="it can't prove much", medium="parts are missing or in doubt", clean="complete", low="complete")
    rep.headline(severity, text, st.join([
        summary.file_type + (" (gzip)" if is_gzip_file(summary.path) else ""), st.size(summary.size_bytes), ", ".join(linktypes),
        st.plural(packets, "packet"), st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen is not None else "",
        st.duration(seconds) if seconds else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("File", st.kv([
        ("SHA-256", summary.sha256 or "-"), ("SHA-1", summary.sha1 or "-"), ("Bytes", f"{summary.size_bytes:,}"),
        ("Times", f"in {summary.precision}" if summary.precision else ""),
        ("Order", "" if not packets else "by time" if not summary.out_of_order
         else f"{st.plural(summary.out_of_order, 'packet')} earlier than the one before"),
    ]))
    rep.section("Packets", st.kv([
        ("On the wire", f"{st.size(summary.wire_bytes)}, {summary.wire_bytes / packets:,.0f} bytes a packet" if packets else ""),
        ("In the file", f"{st.size(summary.captured_bytes)}, {st.size(summary.wire_bytes - summary.captured_bytes)} are missing"
         if summary.captured_bytes < summary.wire_bytes else "all of it" if packets else ""),
        ("Snap length", f"{summary.snaplen:,} bytes" if summary.snaplen else ""),
        ("Rate", f"{packets / seconds:,.1f} {noun_for(2, 'packet')} a second" if seconds and packets / seconds >= 0.1 else ""),
        ("Longest silence", f"{st.duration(summary.longest_silence)}, up to packet {summary.silence_packet:,}" if summary.longest_silence >= 1
         else ""),
        ("With a comment", st.plural(summary.commented_packets, "packet") if summary.commented_packets else ""),
    ]))
    comment = "holds session keys" if "CLIENT_RANDOM" in summary.comment else st.cut(redact_sensitive_text(" ".join(summary.comment.split())),
                                                                                     None if st.verbose() else 90)
    rep.section("Made with", st.kv([("Program", summary.application), ("System", summary.system), ("Hardware", summary.hardware),
                                    ("Comment", comment)]))
    rep.section("Interfaces", st.table(
        ["Name", "What", "Link", "Snap length", "System", "Received", "Dropped", "Packets", "Filter"],
        [[row.get("if_name") or "-", row.get("if_description") or "-", linktype_text(row.get("linktype")),
          f"{row['snaplen']:,}" if row.get("snaplen") else "-",
          row.get("if_os") or "-", st.count(row["received"]) if row.get("received") is not None else "-",
          st.count(row["dropcount"]) if row.get("dropcount") is not None else "-", st.count(row["packets"]) if row.get("packets") else "-",
          row.get("if_filter") or "-"] for row in summary.interfaces],
        align="lllrlrrrl", noun="interface", spare=("What", "System", "Received", "Dropped", "Packets", "Filter"), below={"System": ()},
    ))
    rep.chain(("--protocols", "what is in it"), ("--health", "whether the capture itself lost packets") if packets else None)
    return rep.render()
