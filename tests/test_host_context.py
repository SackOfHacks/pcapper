"""--hostdetails investigation context (3.6.0): the hostname row, the network
the host sits on, what a scan by it found, UDP services with peer names, the
files it sent, CTF flags, a passive OS fingerprint, JA3/JA4, an indicator block, and a verdict that agrees with the
headline. host_context.py's pieces are pinned on their own, the whole view on
a crafted capture through the CLI."""

from __future__ import annotations

import dataclasses
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from pcapper import host_context as hc
from pcapper.reporting import set_verbose_output

HOST, HOST_MAC = "10.0.0.5", "3c:a6:f6:00:bb:13"  # an Apple OUI
GW, GW_MAC = "10.0.0.1", "00:0c:29:b9:a4:c1"
WEB, RESOLVER = "93.184.216.34", "8.8.8.8"
DGA = "xk7q2zvbn4mtr8wp.top"
FLAG = "flag{h0st_d3tails_s33s_it}"
T0 = 1609459200.0


def _capture(tmp_path: Path) -> Path:
    from scapy.all import wrpcap  # type: ignore
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import ARP, Ether

    pkts = []
    # An ARP sweep of 30 addresses; only the gateway answers.
    for i in range(1, 31):
        pkts.append(Ether(src=HOST_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=HOST_MAC, psrc=HOST, pdst=f"10.0.0.{i + 10}"))
    pkts.append(Ether(src=GW_MAC, dst=HOST_MAC) / ARP(op=2, hwsrc=GW_MAC, psrc=GW, hwdst=HOST_MAC, pdst=HOST))
    # Ordinary neighbours resolving the gateway: the baseline the sweep threshold adapts to.
    for n in (2, 3, 4):
        mac = f"02:00:00:00:00:0{n}"
        pkts.append(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc=f"10.0.0.{n}", pdst=GW))
    # A lookup of a random-looking name at a public resolver, answered.
    for name, addr in ((DGA, WEB), ("www.example.com", WEB)):
        pkts.append(Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=RESOLVER, ttl=64) / UDP(sport=53000, dport=53)
                    / DNS(id=7, rd=1, qd=DNSQR(qname=name)))
        pkts.append(Ether(src=GW_MAC, dst=HOST_MAC) / IP(src=RESOLVER, dst=HOST) / UDP(sport=53, dport=53000)
                    / DNS(id=7, qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=addr)))
    # UDP/443 both ways (QUIC-like): a service reached that no handshake confirms.
    for _ in range(3):
        pkts.append(Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=WEB, ttl=64) / UDP(sport=50000, dport=443) / (b"\x00" * 40))
        pkts.append(Ether(src=GW_MAC, dst=HOST_MAC) / IP(src=WEB, dst=HOST) / UDP(sport=443, dport=50000) / (b"\x01" * 40))
    # A macOS-shaped SYN, the handshake, and a request carrying a CTF flag.
    syn_opts = [("MSS", 1460), ("NOP", None), ("WScale", 6), ("NOP", None), ("NOP", None), ("Timestamp", (1, 0)), ("SAckOK", b"")]
    pkts.append(Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=WEB, ttl=64) / TCP(sport=51000, dport=80, flags="S", seq=100, window=65535, options=syn_opts))
    pkts.append(Ether(src=GW_MAC, dst=HOST_MAC) / IP(src=WEB, dst=HOST) / TCP(sport=80, dport=51000, flags="SA", seq=500, ack=101))
    pkts.append(Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=WEB, ttl=64) / TCP(sport=51000, dport=80, flags="A", seq=101, ack=501))
    request = f"GET /?q={FLAG} HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: hd-test/1.0\r\n\r\n".encode()
    pkts.append(Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST, dst=WEB, ttl=64) / TCP(sport=51000, dport=80, flags="PA", seq=101, ack=501) / request)
    for index, pkt in enumerate(pkts):
        pkt.time = T0 + index * 0.05
    path = tmp_path / "host.pcap"
    wrpcap(str(path), pkts)
    return path


def _run(*args: str) -> str:
    out = subprocess.run([sys.executable, "-m", "pcapper", *args, "--no-color", "--no-status"],
                         capture_output=True, text=True, encoding="utf-8", timeout=600, cwd=Path(__file__).resolve().parents[1])
    assert out.returncode == 0, out.stderr[-1500:]
    return re.sub(r"\x1b\[[0-9;]*m", "", out.stdout)


def _section(text: str, name: str) -> str:
    match = re.search(rf"^{re.escape(name)} ─+\n(.*?)(?=^\S.* ─+\n|\Z)", text, re.M | re.S)
    assert match, f"no {name} section in:\n{text}"
    return match.group(1)


# --- the whole view -----------------------------------------------------------

def test_hostdetails_tells_the_hosts_story(tmp_path: Path) -> None:
    out = _run(str(_capture(tmp_path)), "--hostdetails", "-ip", HOST)

    identity = _section(out, "Identity")
    assert re.search(r"Hostnames:\s+none observed", identity)  # always shown, never a silent gap
    assert re.search(r"OS / device:\s+Apple \(macOS/iOS\) \(passive fingerprint\)", identity)

    network = _section(out, "Network")
    assert re.search(rf"Gateway:\s+{re.escape(GW)} \({GW_MAC}", network)
    assert f"{RESOLVER} (public)" in network and "bypasses internal DNS logging" in network

    scan = _section(out, "Found by this host's scan")
    # 30 ARP targets + the web server it opened; with a scan detection both
    # the ARP answer and the open TCP port are the scan's result.
    assert "asked 31 addresses; 2 hosts answered" in scan
    assert re.search(rf"{re.escape(GW)}\s+{GW_MAC}.*ARP reply", scan)
    assert re.search(rf"{re.escape(WEB)}\s+-\s+TCP open\s+80\s", scan)

    reached = _section(out, "Services reached")
    udp = [line for line in reached.splitlines() if " 443/udp " in line]  # a UDP port says so
    assert udp and WEB in udp[0], reached  # UDP was invisible: only handshaked TCP counted
    assert "www.example.com" in reached or DGA in reached  # the peer is named

    activity = _section(out, "Activity")
    assert DGA in activity and "random-looking" in activity and f"--dnsqueries -ip {HOST} lists them" in activity

    assert FLAG in _section(out, "CTF flags")

    assert "Timeline ─" not in out  # the chronology is --timeline -ip's

    # The sweep is a MEDIUM detection by this host; the verdict may not read
    # "no strong signal" under the MEDIUM headline it sets.
    assert re.search(r"ARP Sweep Activity", _section(out, "Detections"))
    # The capture's ARP storm (HIGH) only mentions the host: it does not rate it.
    headline = out.splitlines()[4]
    assert "MEDIUM" in headline and "low signal" in headline and "no strong signal" not in headline


def test_verbose_adds_fingerprints_and_indicators(tmp_path: Path) -> None:
    out = _run(str(_capture(tmp_path)), "--hostdetails", "-ip", HOST, "-v")
    iocs = _section(out, "Indicators")
    assert re.search(rf"^\s+ip\s+{re.escape(WEB)}\s", iocs, re.M)
    assert re.search(rf"^\s+domain\s+{re.escape(DGA)}\s", iocs, re.M)
    assert re.search(r"^\s+user-agent\s+hd-test/1.0", iocs, re.M)
    evidence = _section(out, "Hostname evidence")
    assert "IP TTL 64 (initial 64)" in evidence and "MAC vendor" in evidence and "TCP SYN ttl=64" in evidence


# --- the pieces ---------------------------------------------------------------

def test_dns_flags_tell_dga_from_words() -> None:
    assert "random-looking" in hc.dns_flags(DGA)
    assert "abused TLD" in hc.dns_flags(DGA)
    assert hc.dns_flags("evoke-windowsservices-tas.msedge.net") == []  # hyphenated words
    assert hc.dns_flags("settings-win.data.microsoft.com") == []
    assert "long (tunnel?)" in hc.dns_flags("a" * 45 + ".example.com")


def test_network_context_finds_resolvers_and_lease() -> None:
    dhcp = SimpleNamespace(host_leases=[SimpleNamespace(client_ip=HOST, client_mac=HOST_MAC, server=GW, lease_seconds=1800,
                                                        lease_start=T0, hostname="mac-1")],
                           vendor_classes_by_ip={HOST: Counter({"MSFT 5.0": 2})}, vendor_classes_by_mac={})
    arp = SimpleNamespace(conversations=[], gateway_ip=GW, gateway_mac_candidates=Counter({GW_MAC: 3}))
    queries = [{"src_ip": HOST, "dst_ip": RESOLVER, "protocol": "DNS"}, {"src_ip": HOST, "dst_ip": "224.0.0.251", "protocol": "mDNS"}]
    net = hc.network_context(HOST, [HOST_MAC], queries, arp, dhcp, SimpleNamespace(ip_mac_counts={}))
    assert net["gateway"] == GW and net["gateway_mac"] == GW_MAC
    assert net["resolvers"] == [(RESOLVER, 1)] and net["public_resolvers"] == [RESOLVER]
    assert net["dhcp_server"] == GW and net["lease_seconds"] == 1800 and net["vendor_class"] == ["MSFT 5.0"]


def test_os_from_signals_prefers_the_syn_then_the_vendor() -> None:
    label, evidence = hc.os_from_signals(Counter({128: 40}), Counter(), ["Dell Inc."])
    assert label == "Windows" and "initial 128" in evidence[0]
    label, _ = hc.os_from_signals(Counter({64: 10}), Counter(), ["Apple, Inc."])
    assert label == "Apple (macOS/iOS)"
    label, _ = hc.os_from_signals(Counter({64: 10}), Counter({"Linux/Unix": 3}), ["Super Micro"])
    assert label == "Linux/Unix"


# --- render-only pieces -------------------------------------------------------

def _summary(tmp_path: Path):
    from pcapper.hostdetails import analyze_hostdetails

    return analyze_hostdetails(_capture(tmp_path), HOST, show_status=False)


def test_uploads_and_tls_fingerprints_render(tmp_path: Path) -> None:
    from pcapper.reporting.hostdetails import render_hostdetails_summary

    upload = {"direction": "upload", "kind": "artifact", "protocol": "FTP", "src_ip": HOST, "dst_ip": "190.0.2.9",
              "src_port": 50001, "dst_port": 57778, "filename": "PW_user1.html", "size_bytes": 743, "bytes": 743,
              "first_seen": None, "file_type": "BINARY", "sha256": "ab" * 32, "md5": "cd" * 16, "packet_index": 265}
    tls = {"sni": "c2.example.net", "count": 4, "servers": "198.51.100.7:443",
           "ja3": "72a589da586844d7f0818ce684948eea", "ja4": "t13d1516h2_8daaf6152771_02713d6af862"}
    summary = dataclasses.replace(_summary(tmp_path), file_transfers=[upload], tls_fingerprints=[tls])
    out = re.sub(r"\x1b\[[0-9;]*m", "", render_hostdetails_summary(summary))
    uploads = _section(out, "Uploads")
    assert "PW_user1.html" in uploads and "190.0.2.9:57778" in uploads and re.search(r"\s265\s*$", uploads.splitlines()[1])
    assert "Uploads:" in _section(out, "Activity")
    set_verbose_output(True)
    try:
        out = re.sub(r"\x1b\[[0-9;]*m", "", render_hostdetails_summary(summary, verbose=True))
    finally:
        set_verbose_output(False)
    fingerprints = _section(out, "TLS fingerprints")
    assert tls["ja3"] in fingerprints and tls["ja4"] in fingerprints  # JA3 was always "-"
    assert re.search(r"^\s+sha256\s+" + "ab" * 32, _section(out, "Indicators"), re.M)


def test_merge_keeps_the_context(tmp_path: Path) -> None:
    from pcapper.hostdetails import merge_hostdetails_summaries

    one = _summary(tmp_path)
    merged = merge_hostdetails_summaries([one, one])
    assert merged.network.get("gateway") == GW
    assert merged.discovery["arp_asked"] == 30
    assert [h["ip"] for h in merged.discovery["hosts"]] == [h["ip"] for h in one.discovery["hosts"]]
    assert GW in [h["ip"] for h in merged.discovery["hosts"]]
    assert merged.peer_names.get(WEB) == one.peer_names.get(WEB)
    assert merged.ctf_findings
    dga = next(r for r in merged.dns_lookups if r["name"] == DGA)
    assert dga["count"] == 2 * next(r for r in one.dns_lookups if r["name"] == DGA)["count"]
