"""Rendered output for VNC (RFB): sessions -- with reverse connections (the
desktop dialling a listening viewer, as backconnect malware does), the
UltraVNC repeater ID and how far each handshake got -- protocol versions and
the security types offered (None = no password). Client = viewer, server =
the desktop being controlled."""

from __future__ import annotations

from ..vnc import VncSummary
from . import _style as st
from ._remote import remote_report


def render_vnc_summary(summary: VncSummary, limit: int = 12, verbose: bool = False) -> str:
    if not summary:
        return ""
    return remote_report(
        "VNC", summary,
        packets=summary.vnc_packets,
        high="high-severity VNC activity: investigate",
        medium="VNC activity to review",
        ports=[("tcp", summary.server_ports)],
        sections=[
            ("Protocol", st.kv([
                ("Client RFB", st.top(summary.client_banners, 6)),
                ("Server RFB", st.top(summary.server_banners, 6)),
                ("Auth types", st.top(summary.auth_types, 6)),
                ("Duplicates", _duplicates(summary)),
            ]), False),
            ("Reverse links", _reverse_links(summary), False),
        ],
        files_default=False,  # names carved from encrypted payload are mostly noise
        session_cols=[
            ("Direction", lambda c: st.bad("reverse") if getattr(c, "reverse", False) else "-"),
            ("Handshake", lambda c: getattr(c, "handshake", "") or "-"),
            ("Repeater ID", lambda c: getattr(c, "repeater_id", "") or "-"),
            ("Keepalives", lambda c: _keepalive_cell(c)),
            ("Closed by", lambda c: getattr(c, "closed_by", "") or "-"),
            ("Client RFB", lambda c: c.client_banner or "-"),
            ("Server RFB", lambda c: c.server_banner or "-"),
        ],
    )


def _keepalive_cell(conv: object) -> str:
    probes = int(getattr(conv, "keepalives", 0) or 0)
    if not probes:
        return "-"
    interval = getattr(conv, "keepalive_interval", None)
    return f"{st.count(probes)}" + (f" /{interval:.0f}s" if interval else "")


def _reverse_links(summary: VncSummary) -> list[str]:
    """Each desktop -> listening viewer / repeater link: what it is, whether
    a viewer ever attached, and how it was kept alive and re-established."""
    links: dict[tuple[str, str, int], list] = {}
    for conv in summary.conversations:
        if getattr(conv, "reverse", False):
            links.setdefault((conv.server_ip, conv.client_ip, conv.client_port), []).append(conv)
    lines: list[str] = []
    for (desktop, peer, port), convs in sorted(links.items()):
        repeater_id = next((c.repeater_id for c in convs if c.repeater_id), "")
        strength = next((c.id_strength for c in convs if c.id_strength), "")
        role = next((c.peer_role for c in convs if c.peer_role), "listening viewer")
        standby = all(c.standby for c in convs)
        leak = max((c.hello_leak_bytes for c in convs), default=0)
        strings = sorted({item for c in convs for item in c.hello_strings})
        probes = sum(c.keepalives for c in convs)
        senders = sorted({c.keepalive_sender for c in convs if c.keepalive_sender})
        intervals = sorted(c.keepalive_interval for c in convs if c.keepalive_interval)
        closers = sorted({c.closed_by for c in convs if c.closed_by})
        if lines:
            lines.append("")
        lines.extend(st.kv([
            ("Link", f"{desktop} (desktop) -> {peer}:{port} ({role})"),
            ("Repeater ID", (repeater_id + (f"  {st.bad('guessable: ' + strength)}" if strength else "")) if repeater_id else ""),
            ("Viewer", st.good("never attached: standby, no remote control in this window") if standby
             else st.bad("attached")),
            ("Registrations", f"{len(convs)}" + ("  (first already open at capture start)"
                                                  if any(c.mid_stream for c in convs) else "")),
            ("Keepalives", (f"{st.count(probes)} from {', '.join(senders)}"
                            + (f" every ~{intervals[len(intervals) // 2]:.0f}s" if intervals else "")) if probes else ""),
            ("Closed by", ", ".join(closers)),
            ("Hello leak", (f"{leak} non-NUL padding bytes (uninitialised memory: Windows UltraVNC)"
                            + (f": {', '.join(strings[:4])}" if strings else "")) if leak else ""),
        ]))
    return lines


def _duplicates(summary: VncSummary) -> str:
    dup = int(getattr(summary, "duplicate_frames", 0) or 0)
    return f"{st.count(dup)} copied frames (same segment from more than one tap) counted once" if dup else ""
