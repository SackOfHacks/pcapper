"""Rendered output for Wi-Fi (802.11): networks, devices, logons, forced goodbyes."""

from __future__ import annotations

from ..ipmac import mac_manufacturer
from ..wlan import WlanSummary
from . import _style as st
from ._kv import counter_line, findings_for


def _maker(mac: str) -> str:
    """Whose device it is; phones make up an address for each network."""
    return "random address" if int(mac[:2], 16) & 2 else mac_manufacturer(mac)


def _signal(dbm: int | None) -> str:
    return f"{dbm} dBm" if dbm is not None else "-"


def _few(values: set[str]) -> str:
    return st.listing(sorted(values), 3, 34) if values else "-"


def render_wlan_summary(summary: WlanSummary) -> str:
    rep = st.Report("WLAN", summary.path)
    if not summary.wlan_packets:
        return rep.absent("802.11 frames", summary.errors)
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="attack on a Wi-Fi network", medium="weakly protected or copied networks", low="weaknesses of Wi-Fi networks")
    real = [net for net in summary.networks if not net.made_up]
    span = summary.last_seen - summary.first_seen if summary.first_seen is not None and summary.last_seen is not None else 0.0
    rep.headline(severity, text, st.join([
        st.plural(len(real), "network"), st.plural(len(summary.clients), "device"), st.plural(summary.wlan_packets, "frame"),
        st.duration(span) if span else "", st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.findings(findings)
    more = st.verbose()
    rep.section("Networks", st.table(
        ["Name", "Access point", *(["Maker", "Standard", "Made up"] if more else []), "Security", "Channel", "Devices", "Beacons", "WEP vectors", "Signal", "First", "Last"],
        [[net.ssid or "(hidden)", net.bssid, *(["-" if net.made_up else _maker(net.bssid), net.standard, "yes" if net.made_up else "-"] if more else []),
          net.security, net.channel if net.channel is not None else "-", st.count(len(net.clients)), st.count(net.beacon_count),
          st.count(net.iv_count) if net.security == "WEP" and net.iv_count else "-", _signal(net.max_signal_dbm), st.ts(net.first_seen), st.ts(net.last_seen)]
         for net in (summary.networks if more else real)],
        align="ll" + "lll" * more + "lrrrrrll", noun="network", spare=("Maker", "Standard", "Made up", "Channel", "WEP vectors", "Signal"),
    ))
    rep.section("Devices", st.table(
        ["Device", "Maker", "Network", "Also looks for", "IP", "Sent", "Received", "Signal", "First", "Last"],
        [[row.mac, _maker(row.mac), _few(row.networks), _few(row.looks_for - row.networks), _few(row.ips), st.size(row.sent_bytes), st.size(row.received_bytes),
          _signal(row.max_signal_dbm), st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.clients],
        align="lllllrrrll", noun="device", spare=("Maker", "Network", "Also looks for", "IP", "Signal"),
    ))
    rep.section("Logons", st.table(
        ["Device", "Network", "Method", "Account", "Tries", "Accepted", "Refused", "Handshake", "First", "Last"],
        [[row.client, row.ssid or row.bssid, row.method, _few(row.accounts), st.count(row.attempts), st.count(row.accepted_count), st.count(row.refused_count),
          " ".join([*(str(n) for n in sorted(row.messages)), *(["PMKID"] if row.pmkid else [])]) or "-", st.ts(row.first_seen), st.ts(row.last_seen)]
         for row in summary.logons],
        align="llllrrrlll", noun="logon", spare=("Account", "Handshake"),
    ))
    rep.section("Sent away", st.table(
        ["Network", "In the name of", "Told to leave", "Frames", "Reason", "First", "Last"],
        [[next((net.ssid for net in summary.networks if net.bssid == row.bssid and net.ssid), row.bssid), "the access point" if row.sender == row.bssid else row.sender,
          "every device" if row.target == "ff:ff:ff:ff:ff:ff" else "the access point" if row.target == row.bssid else row.target,
          st.count(row.packets), st.several(row.reasons), st.ts(row.first_seen), st.ts(row.last_seen)] for row in summary.goodbyes],
        align="lllrlll", noun="pair",
    ))
    rep.section("Frames", st.kv([
        counter_line("Kinds", summary.kind_counts, None), ("Damaged", st.count(summary.broken_packets)),
    ]), detail=True)
    crackable = sum(bool(row.hashes) for row in summary.logons)
    rep.chain(
        ("--creds", f"{st.plural(crackable, 'handshake')} as hashcat lines") if crackable else None,
        ("--arp", "what the devices do on the network, where its frames are readable") if any(row.ips for row in summary.clients) else None,
    )
    return rep.render()
