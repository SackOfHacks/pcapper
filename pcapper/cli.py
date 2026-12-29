from __future__ import annotations

import argparse
import atexit
import contextlib
import errno
import functools
import difflib
import gc
import glob
import inspect
import ipaddress
import json
import os
import re
import sys
import textwrap
import tempfile
import traceback
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from . import pcap_cache
from . import sharedpass
from . import workers
from .aim import analyze_aim
from .analyzer import analyze_pcap, merge_pcap_summaries
from .packet_at import analyze_packet_at
from .arp import analyze_arp, merge_arp_summaries
from .bacnet import analyze_bacnet
from .baseline import (
    BaselineDelta,
    CaptureParts,
    baseline_file_name,
    build_baseline_from_parts,
    collect_capture_parts,
    compare_baseline,
    is_baseline_file,
    load_baseline,
    write_baseline,
)
from .baseline_profile import analyze_baseline_profile
from .beacon import analyze_beacons, merge_beacon_summaries, set_strict
from .carving import analyze_carving, merge_carve_summaries
from .certificates import analyze_certificates
from .cip import analyze_cip
from .coap import analyze_coap
from .coloring import (
    ANSI_BOLD,
    ANSI_CYAN,
    ANSI_DIM,
    ANSI_GREEN,
    ANSI_RESET,
    ANSI_YELLOW,
    set_color_override,
    use_color,
)
from .compromised import analyze_compromised, merge_compromised_summaries
from .config import EGRESS_KEYS, find_config, load_config
from .control_loop import analyze_control_loop, merge_control_loop_summaries
from .correlation import Appearance, appearance, correlate
from .creds import analyze_creds, merge_creds_summaries
from .crimson import analyze_crimson
from .bsap import analyze_bsap
from .genisys import analyze_genisys
from .csp import analyze_csp
from .ctf import analyze_ctf
from .decode import analyze_decode
from .decryption import (
    DecryptConfig,
    DecryptSummary,
    decrypt_capture,
    discard_decrypt_feeds,
    merge_decrypt_summaries,
    start_decrypt_feeds,
)
from .df1 import analyze_df1
from .dhcp import analyze_dhcp, merge_dhcp_summaries
from .capture_parts import capture_size, group_split_captures
from .ot_extra import BY_STEP as OT_EXTRA_BY_STEP, OT_EXTRA
from .port_heuristics import auto_decode, set_auto_decode_enabled
from .port_overrides import DecodeAsError, register_spec as register_decode_as
from .discovery import find_pcaps, is_supported_pcap
from .dnp3 import analyze_dnp3
from .dns import analyze_dns
from .dnsqueries import analyze_dns_queries
from .domain import analyze_domain
from .email import analyze_email
from .encrypted_dns import analyze_encrypted_dns
from .enip import analyze_enip
from .ethercat import analyze_ethercat
from .exfil import analyze_exfil
from .exporting import ExportBundle, export_csv, export_json, export_sqlite
from .files import analyze_files, merge_files_summaries
from .fins import analyze_fins
from .ftp import analyze_ftp
from .goose import analyze_goose
from .hart import analyze_hart
from .health import analyze_health, merge_health_summaries
from .honeywell import analyze_honeywell
from .hostdetails import analyze_hostdetails, merge_hostdetails_summaries
from .hosts import analyze_hosts
from .hostname import analyze_hostname, merge_hostname_summaries
from .http import analyze_http
from .hypothesis import set_active_lens
from .http2 import analyze_http2
from .iccp import analyze_iccp
from .icmp import analyze_icmp
from .iec101_103 import analyze_iec101_103
from .iec104 import analyze_iec104
from .ioc import analyze_iocs
from .ipmac import (
    analyze_ip_lookup,
    analyze_mac_lookup,
    merge_ip_lookup_summaries,
    merge_mac_lookup_summaries,
)
from .ips import analyze_ips, merge_ips_summaries
from .kerberos import analyze_kerberos
from .ldap import analyze_ldap
from .lldp_dcp import analyze_lldp_dcp
from .malware import analyze_malware, merge_malware_summaries
from .melsec import analyze_melsec
from .mitre import analyze_mitre, merge_mitre_summaries
from .mms import analyze_mms
from .modbus import analyze_modbus
from .modicon import analyze_modicon
from .mqtt import analyze_mqtt
from .netbios import analyze_netbios
from .nfs import analyze_nfs
from .niagara import analyze_niagara
from .ntlm import analyze_ntlm
from .ntp import analyze_ntp
from .obfuscation import analyze_obfuscation
from .codesys import analyze_codesys
from .opc import analyze_opc
from .opc_classic import analyze_opc_classic
from .overview import analyze_overview, merge_overview_summaries
from .ot_commands import OtControlConfig, analyze_ot_commands, load_ot_control_config
from . import progress
from .progress import display_session
from .pcap_cache import (
    capture_start_time,
    clear_forced_packet_view,
    estimated_packets,
    fits_in_memory,
    frame_number,
    get_cache_config,
    is_scapy_available,
    load_filtered_packets,
    load_packets_if_allowed,
    memory_admissible,
    max_cache_packets,
    set_forced_packet_view,
)
from .rollup import (  # noqa: F401 - the underscored names are imported from here by tests
    merge_generic_rollup_summaries,
    rollup_fix_duration as _rollup_fix_duration,
    rollup_numeric_kind as _rollup_numeric_kind,
    rollup_path,
    rollup_set as _rollup_set,
    rollup_time_mode as _rollup_time_mode,
    tag_capture_records as _tag_capture_records,
)
from .pcapmeta import analyze_pcapmeta
from .pccc import analyze_pccc
from .pcworx import analyze_pcworx
from .plugins import PluginSpec, load_plugins, plugin_map
from .powershell import analyze_powershell
from .prconos import analyze_prconos
from .profinet import analyze_profinet
from .protocols import analyze_protocols, merge_protocols_summaries
from .provenance import RECORD, add_run, files_in, run_record
from .ptp import analyze_ptp
from .synchrophasor import analyze_synchrophasor
from .qos import analyze_qos, merge_qos_summaries
from .quic import analyze_quic
from .rdp import analyze_rdp
from .reporting import (
    render_aim_summary,
    render_arp_summary,
    render_bacnet_summary,
    render_baseline_delta,
    render_baseline_profile,
    render_beacon_summary,
    render_carve_summary,
    render_certificates_summary,
    render_cip_summary,
    render_coap_summary,
    render_compromised_summary,
    render_control_loop_summary,
    render_correlation_summary,
    render_creds_summary,
    render_crimson_summary,
    render_bsap_summary,
    render_genisys_summary,
    render_csp_summary,
    render_ctf_summary,
    render_decode_summary,
    render_decrypt_summary,
    render_df1_summary,
    render_dhcp_summary,
    render_dnp3_summary,
    render_dns_summary,
    render_dnsqueries_summary,
    render_domain_summary,
    render_email_summary,
    render_encrypted_dns_summary,
    render_enip_summary,
    render_ethercat_summary,
    render_exfil_summary,
    render_files_summary,
    render_fins_summary,
    render_ftp_summary,
    render_generic,
    render_goose_summary,
    render_hart_summary,
    render_health_summary,
    render_honeywell_summary,
    render_hostdetails_summary,
    render_hostname_summary,
    render_http2_summary,
    render_http_summary,
    render_iccp_summary,
    render_icmp_summary,
    render_iec101_103_summary,
    render_iec104_summary,
    render_ioc_summary,
    render_ip_lookup_summary,
    render_ips_summary,
    render_kerberos_summary,
    render_ldap_summary,
    render_lldp_dcp_summary,
    render_malware_summary,
    render_melsec_summary,
    render_mitre_summary,
    render_mac_lookup_summary,
    render_mms_summary,
    render_modbus_summary,
    render_modicon_summary,
    render_mqtt_summary,
    render_netbios_summary,
    render_nfs_summary,
    render_niagara_summary,
    render_ntlm_summary,
    render_ntp_summary,
    render_obfuscation_summary,
    render_codesys_summary,
    render_opc_classic_summary,
    render_opc_summary,
    render_overview_summary,
    render_packet,
    render_ot_commands_summary,
    render_ot_extra_summary,
    render_pcapmeta_summary,
    render_pccc_summary,
    render_pcworx_summary,
    render_powershell_summary,
    render_prconos_summary,
    render_profinet_summary,
    render_protocols_summary,
    render_ptp_summary,
    render_synchrophasor_summary,
    render_qos_summary,
    render_quic_summary,
    render_rdp_summary,
    render_routing_summary,
    render_rpc_summary,
    render_rules_summary,
    render_s7_summary,
    render_safety_summary,
    render_scan_summary,
    render_search_rollup,
    render_search_summary,
    render_secrets_summary,
    render_services_summary,
    render_sizes_summary,
    render_smb_summary,
    render_snmp_summary,
    render_socks_summary,
    render_srtp_summary,
    render_ssdp_summary,
    render_ssh_summary,
    render_suricata_summary,
    render_streams_summary,
    render_strings_summary,
    render_summary,
    render_sv_summary,
    render_syslog_summary,
    render_tcp_summary,
    render_teamviewer_summary,
    render_telnet_summary,
    render_threats_summary,
    render_timeline_summary,
    render_tls_summary,
    render_udp_summary,
    render_vlan_summary,
    render_vnc_summary,
    render_voip_summary,
    render_vpn_summary,
    render_webrequests_summary,
    render_winrm_summary,
    render_wlan_summary,
    render_wmi_summary,
    render_yokogawa_summary,
    set_quiet_mode,
    set_report_limit,
    set_verbose_output,
)
from .routing import analyze_routing
from .rpc import analyze_rpc
from .rules import (
    Rule,
    apply_rules,
    collect_detections,
    load_rules,
    merge_rules_summaries,
)
from .s7 import analyze_s7
from .safety import analyze_safety
from .scan import analyze_scan
from .search import analyze_search
from .secrets import analyze_secrets, merge_secrets_summaries
from .services import analyze_services, merge_services_summaries
from .sizes import analyze_sizes
from .smb import analyze_smb
from .snmp import analyze_snmp
from .socks import analyze_socks
from .srtp import analyze_srtp
from .ssdp import analyze_ssdp
from .ssh import analyze_ssh
from .streams import analyze_streams, merge_streams_summaries
from .strings import analyze_strings, merge_strings_summaries
from .suricata import analyze_suricata, discard_suricata_feeds, start_suricata_feed
from .sv import analyze_sv
from .syslog import analyze_syslog
from .tcp import analyze_tcp
from .teamviewer import analyze_teamviewer
from .telnet import analyze_telnet
from .threats import analyze_threats, merge_threats_summaries
from .timeline import (
    EVENT_CATEGORIES,
    analyze_timeline,
    categories_named,
    merge_timeline_summaries,
    timeline_categories as known_timeline_categories,
)
from .tls import analyze_tls
from .udp import analyze_udp
from .utils import (
    detect_file_type,
    format_bytes_as_mb,
    format_ts,
    is_valid_ip,
    open_private,
    output_path_warnings,
    output_redaction_enabled,
    parse_time_arg,
    plural,
    redact_sensitive_text,
    restrict_dir_permissions,
    set_output_redaction,
    why_not_a_capture,
)
from .vlan import analyze_vlans
from .vnc import analyze_vnc
from .voip import analyze_voip
from .vpn import analyze_vpn
from .webrequests import analyze_webrequests, merge_webrequests_summaries
from .winrm import analyze_winrm
from .wlan import analyze_wlan
from .wmi import analyze_wmi
from .yokogawa import analyze_yokogawa

_PLUGIN_SPECS: list[PluginSpec] | None = None
_PLUGIN_ERRORS: list[str] = []


def _plugins_enabled_from_argv(argv: list[str]) -> bool:
    if os.environ.get("PCAPPER_ENABLE_PLUGINS", "").strip().lower() in {
        "1", "true", "yes", "on",
    }:
        return True
    return any(token in {"--enable-plugins", "--list-plugins"} for token in argv)


def _load_plugins_once() -> tuple[list[PluginSpec], list[str]]:
    global _PLUGIN_SPECS, _PLUGIN_ERRORS
    if _PLUGIN_SPECS is None:
        result = load_plugins()
        _PLUGIN_SPECS = result.plugins
        _PLUGIN_ERRORS = result.errors
    return list(_PLUGIN_SPECS), list(_PLUGIN_ERRORS)


def _builtin_flag_map() -> dict[str, str]:
    flags = _core_flag_map()
    flags.update({spec.flag: spec.step for spec in OT_EXTRA})
    return flags


def _core_flag_map() -> dict[str, str]:
    return {
        "--search": "search",
        "--decode": "decode",
        "--packet": "packet",
        "--creds": "creds",
        "--secrets": "secrets",
        "--vlan": "vlan",
        "--icmp": "icmp",
        "--dns": "dns",
        "--dnsqueries": "dnsqueries",
        "--http": "http",
        "--webrequests": "webrequests",
        "--ftp": "ftp",
        "--aim": "aim",
        "--tls": "tls",
        "--tlsm": "tls",
        "--ssh": "ssh",
        "--rdp": "rdp",
        "--telnet": "telnet",
        "--vnc": "vnc",
        "--voip": "voip",
        "--sip": "voip",
        "--teamviewer": "teamviewer",
        "--winrm": "winrm",
        "--wmi": "wmi",
        "--wmic": "wmi",
        "--powershell": "powershell",
        "--malware": "malware",
        "--syslog": "syslog",
        "--snmp": "snmp",
        "--email": "email",
        "--scan": "scan",
        "--rpc": "rpc",
        "--tcp": "tcp",
        "--udp": "udp",
        "--exfil": "exfil",
        "--sizes": "sizes",
        "--ips": "ips",
        "--ip": "ip_lookup",
        "--mac": "mac_lookup",
        "--beacon": "beacon",
        "--threats": "threats",
        "--mitre": "mitre",
        "--suricata": "suricata",
        "--quic": "quic",
        "--qos": "qos",
        "--wlan": "wlan",
        "--http2": "http2",
        "--encrypted-dns": "encrypted_dns",
        "--ntp": "ntp",
        "--ssdp": "ssdp",
        "--socks": "socks",
        "--vpn": "vpn",
        "--opc-classic": "opc_classic",
        "--streams": "streams",
        "--carve": "carve",
        "--obfuscation": "obfuscation",
        "--ctf": "ctf",
        "--ioc": "ioc",
        "--files": "files",
        "--overview": "overview",
        "--protocols": "protocols",
        "--routing": "routing",
        "--services": "services",
        "--smb": "smb",
        "--nfs": "nfs",
        "--strings": "strings",
        "--certificates": "certificates",
        "--timeline": "timeline",
        "--domain": "domain",
        "--ldap": "ldap",
        "--kerberos": "kerberos",
        "--health": "health",
        "--hostnames": "hostnames",
        "--hostdetails": "hostdetails",
        "--compromised": "compromised",
        "--ntlm": "ntlm",
        "--netbios": "netbios",
        "--arp": "arp",
        "--dhcp": "dhcp",
        "--modbus": "modbus",
        "--dnp3": "dnp3",
        "--iec104": "iec104",
        "--bacnet": "bacnet",
        "--enip": "enip",
        "--profinet": "profinet",
        "--s7": "s7",
        "--opc": "opc",
        "--ethercat": "ethercat",
        "--fins": "fins",
        "--crimson": "crimson",
        "--pcworx": "pcworx",
        "--melsec": "melsec",
        "--cip": "cip",
        "--codesys": "codesys",
        "--niagara": "niagara",
        "--mms": "mms",
        "--srtp": "srtp",
        "--df1": "df1",
        "--pccc": "pccc",
        "--csp": "csp",
        "--modicon": "modicon",
        "--yokogawa": "yokogawa",
        "--honeywell": "honeywell",
        "--mqtt": "mqtt",
        "--coap": "coap",
        "--hart": "hart",
        "--prconos": "prconos",
        "--iccp": "iccp",
        "--goose": "goose",
        "--sv": "sv",
        "--lldp": "lldp",
        "--ptp": "ptp",
        "--synchrophasor": "synchrophasor",
        "--bsap": "bsap",
        "--genisys": "genisys",
        "--pcapmeta": "pcapmeta",
        "--ot-commands": "ot_commands",
        "--ot-commands-fast": "ot_commands",
        "--control-loop": "control_loop",
        "--safety": "safety",
        "--iec101-103": "iec101_103",
    }


def _filtered_plugins(
    flag_map: dict[str, str], *, enabled: bool = False
) -> tuple[list[PluginSpec], list[str]]:
    if not enabled:
        return [], []
    plugins, errors = _load_plugins_once()
    seen_flags = set(flag_map.keys())
    seen_steps = set(flag_map.values())
    filtered: list[PluginSpec] = []
    for spec in plugins:
        if spec.flag in seen_flags:
            errors.append(f"{spec.name}: {spec.flag} is a flag already")
            continue
        if spec.name in seen_steps:
            errors.append(f"{spec.name}: {spec.flag} has the name of another report")
            continue
        filtered.append(spec)
        seen_flags.add(spec.flag)
        seen_steps.add(spec.name)
    return filtered, errors


def _ordered_steps(
    argv: list[str], plugins: list[PluginSpec] | None = None
) -> list[str]:
    flag_map = _builtin_flag_map()
    if plugins is None:
        plugins = []
    for spec in plugins:
        flag_map[spec.flag] = spec.name
    ordered: list[str] = []
    seen: set[str] = set()
    for arg in argv:
        step = flag_map.get(arg)
        if step and step not in seen:
            ordered.append(step)
            seen.add(step)
    return ordered


# Steps that read OT protocols by port, directly or by fanning out: worth one
# bounded payload-structure pass to find OT protocols on non-standard ports.
# Steps whose call in the step loop is exactly ``analyze_x(path, show_status=...,
# packets=..., meta=...)``: a shared pass (pcapper.sharedpass) can compute them
# under the memo key the step then looks up. tests/test_shared_pass.py derives
# this table from the step loop again and fails when it drifts.
_SIMPLE_STEP_ANALYZERS: dict[str, tuple[str, ...]] = {
    "aim": ("analyze_aim",),
    "arp": ("analyze_arp",),
    "bacnet": ("analyze_bacnet",),
    "beacon": ("analyze_beacons",),
    "bsap": ("analyze_bsap",),
    "certificates": ("analyze_certificates",),
    "cip": ("analyze_cip",),
    "coap": ("analyze_coap",),
    "codesys": ("analyze_codesys",),
    "control_loop": ("analyze_control_loop",),
    "creds": ("analyze_creds",),
    "crimson": ("analyze_crimson",),
    "csp": ("analyze_csp",),
    "ctf": ("analyze_ctf",),
    "df1": ("analyze_df1",),
    "dhcp": ("analyze_dhcp",),
    "dnp3": ("analyze_dnp3",),
    "domain": ("analyze_domain",),
    "email": ("analyze_email",),
    "encrypted_dns": ("analyze_encrypted_dns",),
    "enip": ("analyze_enip",),
    "ethercat": ("analyze_ethercat",),
    "exfil": ("analyze_exfil",),
    "fins": ("analyze_fins",),
    "ftp": ("analyze_ftp",),
    "genisys": ("analyze_genisys",),
    "goose": ("analyze_goose",),
    "hart": ("analyze_hart",),
    "health": ("analyze_health",),
    "honeywell": ("analyze_honeywell",),
    "http2": ("analyze_http2",),
    "iccp": ("analyze_iccp",),
    "icmp": ("analyze_icmp",),
    "iec101_103": ("analyze_iec101_103",),
    "iec104": ("analyze_iec104",),
    "kerberos": ("analyze_kerberos",),
    "ldap": ("analyze_ldap",),
    "lldp": ("analyze_lldp_dcp",),
    "malware": ("analyze_malware",),
    "melsec": ("analyze_melsec",),
    "mms": ("analyze_mms",),
    "modbus": ("analyze_modbus",),
    "modicon": ("analyze_modicon",),
    "mqtt": ("analyze_mqtt",),
    "netbios": ("analyze_netbios",),
    "nfs": ("analyze_nfs",),
    "niagara": ("analyze_niagara",),
    "ntlm": ("analyze_ntlm",),
    "ntp": ("analyze_ntp",),
    "obfuscation": ("analyze_obfuscation",),
    "opc": ("analyze_opc",),
    "opc_classic": ("analyze_opc_classic",),
    "pcapmeta": ("analyze_pcapmeta",),
    "pccc": ("analyze_pccc",),
    "pcworx": ("analyze_pcworx",),
    "powershell": ("analyze_powershell",),
    "prconos": ("analyze_prconos",),
    "profinet": ("analyze_profinet",),
    "protocols": ("analyze_protocols",),
    "ptp": ("analyze_ptp",),
    "quic": ("analyze_quic",),
    "rdp": ("analyze_rdp",),
    "routing": ("analyze_routing",),
    "rpc": ("analyze_rpc",),
    "s7": ("analyze_s7",),
    "safety": ("analyze_safety",),
    "scan": ("analyze_scan",),
    "secrets": ("analyze_secrets",),
    "sizes": ("analyze_sizes",),
    "smb": ("analyze_smb",),
    "snmp": ("analyze_snmp",),
    "socks": ("analyze_socks",),
    "srtp": ("analyze_srtp",),
    "ssdp": ("analyze_ssdp",),
    "ssh": ("analyze_ssh",),
    "strings": ("analyze_strings",),
    "sv": ("analyze_sv",),
    "synchrophasor": ("analyze_synchrophasor",),
    "syslog": ("analyze_syslog",),
    "tcp": ("analyze_tcp",),
    "teamviewer": ("analyze_teamviewer",),
    "telnet": ("analyze_telnet",),
    "udp": ("analyze_udp",),
    "vlan": ("analyze_vlans",),
    "vnc": ("analyze_vnc",),
    "vpn": ("analyze_vpn",),
    "winrm": ("analyze_winrm",),
    "wlan": ("analyze_wlan",),
    "wmi": ("analyze_wmi",),
    "yokogawa": ("analyze_yokogawa",),
}


# --split: one large capture analysed as N byte windows in N processes, each
# reported on its own (exactly what splitting it with editcap -c and running
# pcapper on every part gives, in parallel). Steps tied to packet positions or
# written files, and outputs that combine captures, need the whole capture.
_SPLIT_UNSAFE_STEPS = frozenset({"packet", "streams", "carve", "suricata", "pcapmeta"})
_MIN_WINDOW_PACKETS = 20_000
_SPLIT_JOB: tuple | None = None  # (call args, path, windows): inherited by forked workers


def _split_windows(
    path: Path,
    count: int,
    *,
    ordered_steps: list[str],
    filtered: bool,
    exclusive_options: bool,
) -> list | None:
    """The windows a --split run reports, or None to analyse ``path`` whole
    (a note on stderr says why)."""
    reason = None
    unsafe = sorted(set(ordered_steps) & _SPLIT_UNSAFE_STEPS)
    if filtered:
        reason = "packet filters (BPF, time window, IP scope) apply to the whole capture"
    elif unsafe:
        reason = "--" + ", --".join(unsafe) + " need the whole capture"
    elif exclusive_options:
        reason = (
            "--packet/--extract/--view/--decrypt, exports, baselines, -summarize and "
            "--correlate need the whole capture"
        )
    elif not sharedpass.parallel_available():
        reason = "parallel windows need fork() (Linux/macOS)"
    if reason is None:
        estimate = estimated_packets(path)
        if estimate is not None and estimate < 2 * _MIN_WINDOW_PACKETS:
            reason = f"it holds only ~{plural(estimate, 'packet')}"
        else:
            try:
                from .rawcap import plan_windows

                # The windows' reports give the capture's hashes: the walk
                # that indexes it reads every byte, and hashes them too.
                pcap_cache.want_hashes(path)

                windows = plan_windows(path, count, min_packets=_MIN_WINDOW_PACKETS)
            except Exception as exc:  # noqa: BLE001
                windows = None
                reason = f"the capture could not be indexed ({type(exc).__name__})"
            if windows and len(windows) >= 2:
                return windows
            reason = reason or "compressed or unrecognised captures cannot be split"
    _print_error(f"--split {count}: analysing {path.name} whole ({reason}).")
    return None


def _split_worker(index: int) -> tuple[str, str, tuple, int]:
    """Report one window in a forked worker: (stdout, stderr, time span, exit code)."""
    import io

    from . import pcap_cache, utils

    call_args, path, windows = _SPLIT_JOB  # type: ignore[misc]
    # Nothing the parent held in memory describes this window.
    pcap_cache._PACKET_CACHE.clear()
    pcap_cache._FORCED_PACKET_VIEWS.clear()
    pcap_cache._FORCED_VIEW_SERIALS.clear()
    pcap_cache.forget_primed()  # the parent's reader shares its file offset
    pcap_cache.forget_tees()
    utils.clear_analysis_memo()
    os.environ["PCAPPER_CACHE_MAX_PACKETS"] = str(
        max(_MIN_WINDOW_PACKETS, max_cache_packets() // max(1, call_args.get("split", 1)))
    )
    window = windows[index]
    pcap_cache.set_capture_window(path, window)
    args = dict(call_args)
    args.update(paths=[path], jobs=1, split=1, show_status=False, _window=window)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = _analyze_paths(**args)
    span: tuple = ()
    try:
        from .rawcap import LiteStream, window_span

        # The window's time span: noted by the read of it the analyses made,
        # else (nothing read it) a read of its own.
        noted = window_span(window)
        if noted is not None:
            span = noted
        else:
            stream = LiteStream(path, window)
            first = last = None
            for record in stream:
                if first is None:
                    first = record
                last = record
            stream.close()
            if first is not None:
                span = (float(first.time), float(last.time))
    except Exception:
        span = ()
    return out.getvalue(), err.getvalue(), span, code


def _run_split(path: Path, windows: list, call_args: dict, failed: list[str]) -> bool:
    """Analyse every window in parallel and print their reports in order.
    A window in which a report failed goes into ``failed``."""
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor, as_completed

    from .progress import build_statusbar

    global _SPLIT_JOB
    # Done once and inherited by every worker: the decode-as ports of the
    # whole capture and its hashes (each worker would read all of it).
    if call_args.get("auto_decode_enabled", True) and any(
        step in _AUTO_DECODE_STEPS for step in call_args.get("ordered_steps", [])
    ):
        for detection in auto_decode(path):
            _print_notice(
                f"Auto decode-as ({path.name}): {detection.describe()}. "
                f"Pass --no-auto-decode to disable, or --decode-as to force."
            )
    from .pcap_cache import capture_hashes

    capture_hashes(path)
    workers = min(len(windows), max(1, int(call_args.get("split") or 1)))
    progress.capture_plan(weights=[1.0])  # the windows are the whole bar
    _SPLIT_JOB = (call_args, path, windows)
    results: list = [None] * len(windows)
    status = build_statusbar(path, enabled=bool(call_args.get("show_status")))
    try:
        context = multiprocessing.get_context("fork")
        with ProcessPoolExecutor(max_workers=workers, mp_context=context) as pool:
            futures = {pool.submit(_split_worker, i): i for i in range(len(windows))}
            for done, future in enumerate(as_completed(futures), start=1):
                results[futures[future]] = future.result()
                status.update(int(done * 100 / len(windows)))
    except KeyboardInterrupt:
        raise
    except Exception as exc:  # noqa: BLE001
        _print_error(f"--split: parallel analysis of {path.name} failed ({type(exc).__name__}: {exc}); analysing it whole.")
        return False
    finally:
        status.finish()
        _SPLIT_JOB = None
    notes: list[str] = []
    for index, (text, errors, span, code) in enumerate(results):
        if code:
            failed.append(f"window {index + 1}")
        window = windows[index]
        first = window.first_packet + 1
        last = window.first_packet + window.packets
        from .reporting import _style as st

        rule = st.accent("━" * 80)
        print(rule)
        print(f"{st.strong(f'WINDOW {index + 1}/{len(windows)}')}  "
              + st.dim(st.join([path.name, f"packets ~{first:,}–{last:,}", st.ts_range(span[0], span[1]) if span else ""])))
        print(rule)
        sys.stdout.write(text)
        if index + 1 < len(windows):
            print()
        for line in errors.splitlines():
            if line.strip() and not line.startswith("Auto decode-as") and line not in notes:
                notes.append(line)
    for line in notes:
        _print_error(line)
    return True


_LARGE_CAPTURE_PACKETS = 1_000_000


def _seconds_per_dissection(path: Path, sample: int = 2000) -> float | None:
    """What scapy takes per packet on this machine, timed on the first records."""
    import itertools
    import time

    from .rawcap import LiteStream

    try:
        stream = LiteStream(path)
        try:
            records = list(itertools.islice(stream, sample))
        finally:
            stream.close()
        if len(records) < 200:
            return None
        started = time.perf_counter()
        for record in records:
            record.materialize()
        return (time.perf_counter() - started) / len(records)
    except Exception:
        return None


def _human_duration(seconds: float) -> str:
    if seconds >= 5400:
        return f"~{seconds / 3600:.1f} h"
    if seconds >= 90:
        return f"~{seconds / 60:.0f} min"
    return f"~{seconds:.0f} s"


def _memory_file_override(path: Path, multi_analyzer: bool) -> int | None:
    """A multi-analyzer run may keep a capture up to the whole cache budget in
    memory (each analyzer would otherwise read it again); one analyzer only up
    to the per-file cap."""
    enabled, max_cache, _max_file = get_cache_config()
    if enabled and max_cache > 0 and multi_analyzer:
        size_bytes = capture_size(path)
        if size_bytes and size_bytes <= max_cache:
            return max_cache
    return None


# A plan whose analyses all read lightweight records streams a capture that
# fits in memory only when most of its packets are payload-less (a scan):
# then they need no dissection at all, where loading would dissect every one
# (maccdc2010, 250k packets: 17.5 s streamed, 62.7 s in memory). When most
# carry data they are dissected either way -- once per --jobs worker when
# streamed -- and in one process the shared pass hands every record to a
# hundred analyses: loading is faster (a 3,400-packet Dridex capture's
# --overview: 27.3 s streamed, 8.6 s in memory). Below
# _LITE_STREAM_MIN_BYTES the capture is loaded without looking; above it the
# first 256 KiB of records are read to decide (a small fraction of it).
# Without fork (Windows) that has turned around since the analyses
# look at records without dissecting them: from 2 MB on streaming is never
# slower, and 40 captures of 2 to 30 MB took 513 s instead of 766 s, with the
# same --overview; and what is streamed can be spread over workers. Where
# workers are forked it was not measured again.
# PCAPPER_LITE_STREAM=1 always streams such a plan, =0 never does.
_LITE_STREAM_ALONE_BYTES = 2 * 1024 * 1024
_LITE_STREAM_MIN_BYTES = 8 * 1024 * 1024
_LITE_STREAM_MIN_QUIET = 0.6
_LITE_STREAM_DECISIONS: dict[tuple, bool] = {}


def _streams_lite_plan(path: Path, multi_analyzer: bool) -> bool:
    """Whether a plan whose analyses all read lightweight records streams
    ``path`` instead of loading it into memory (see _LITE_STREAM_MIN_QUIET)."""
    forced = os.environ.get("PCAPPER_LITE_STREAM", "").strip().lower()
    if forced in {"1", "true", "yes", "on"}:
        return True
    if forced in {"0", "false", "no", "off"}:
        return False
    if not memory_admissible(path, max_file_override=_memory_file_override(path, multi_analyzer)):
        return True  # streamed anyway: too large to hold
    try:
        size = capture_size(path)
        key = (str(path), size, Path(path).stat().st_mtime_ns)
    except OSError:
        return False
    decision = _LITE_STREAM_DECISIONS.get(key)
    if decision is None:
        if not sharedpass.parallel_available():
            decision = size >= _LITE_STREAM_ALONE_BYTES
        elif size < _LITE_STREAM_MIN_BYTES:
            decision = False
        else:
            from .rawcap import head_quiet_share

            share = head_quiet_share(path)
            decision = share is not None and share >= _LITE_STREAM_MIN_QUIET
        _LITE_STREAM_DECISIONS[key] = decision
    return decision


def _resolve_jobs(value: int | None) -> int | None:
    """--jobs as given: None (not given) chooses per capture, 0 one per CPU."""
    if value is None:
        return None
    return (os.cpu_count() or 1) if value == 0 else max(1, value)


def _note_large_capture(
    path: Path,
    *,
    jobs: int | None = None,
    split: int = 1,
    multi_analyzer: bool,
    lite_only: bool = False,
) -> None:
    """Large-capture guidance on stderr: how long one read takes here, whether
    the capture stays in memory, and how to make it faster. ``lite_only``: the
    run's analyses all read lightweight records, so it never dissects the
    whole capture."""
    try:
        threshold = int(os.environ.get("PCAPPER_LARGE_CAPTURE_PACKETS", _LARGE_CAPTURE_PACKETS))
    except ValueError:
        threshold = _LARGE_CAPTURE_PACKETS
    if not progress.detail_enabled():
        return  # shown with -v only: nothing to estimate for
    bound = pcap_cache.packets_at_most(path)
    if bound is not None and bound < threshold:
        return  # its size alone rules it out: no sampled estimate
    estimate = estimated_packets(path)
    if estimate is None or estimate < threshold:
        return
    if jobs is None:
        jobs = sharedpass.jobs_for(path) if sharedpass.parallel_available() else workers.usual_count() if workers.available() else 1
    size = format_bytes_as_mb(capture_size(path)) if capture_size(path) else "?"
    per_packet = _seconds_per_dissection(path)
    timing = ""
    if per_packet:
        timing = (
            f" Dissecting it once takes {_human_duration(estimate * per_packet)} on this machine "
            f"(~{per_packet * 1e6:.0f} µs/packet)"
            + (f", {_human_duration(estimate * per_packet / split)} per --split window" if split > 1 else "")
            + "."
        )
        if lite_only:
            timing = (
                timing.replace(" takes ", " would take ", 1)[:-1]
                + "; this run's analyses dissect only the packets they look at."
            )
    memory = ""
    if multi_analyzer and not fits_in_memory(path):
        memory = (
            f" Too large to keep in memory (limit {plural(max_cache_packets(), 'packet')}, "
            "PCAPPER_CACHE_MAX_PACKETS): analyzers share streaming reads instead."
        )
    tips = []
    from_disk = not memory_admissible(path, max_file_override=_memory_file_override(path, multi_analyzer))
    if multi_analyzer and from_disk and jobs > 1:
        tips_lead = f" Its analyses run in {jobs} processes (--jobs; same report)."
    else:
        tips_lead = ""
        if multi_analyzer and from_disk:
            tips.append("--jobs N runs its analyses in N processes (same report)")
    if split <= 1:
        tips.append("--split N reports N windows of it in parallel")
        tips.append("a single protocol flag reads only what it needs")
        tips.append(
            "or cut it first (editcap -A/-B for a time window, tcpdump -r IN -w OUT "
            "'tcp port 502' for one protocol)"
        )
    advice = tips_lead + (" Faster: " + "; ".join(tips) + "." if tips else "")
    _print_notice(f"Large capture: {path.name} holds ~{estimate / 1e6:.1f}M packets ({size}).{timing}{memory}{advice}")


# Steps (beyond _SIMPLE_STEP_ANALYZERS) whose analyzers the shared pass
# already dry-runs: the fan-out orchestrators (utils.fan_out), and analyzers
# inside their plans. The progress bar dry-runs them to count the analyses a
# step will run. Lookups, searches, Suricata, IOC files and stream exports
# are never dry-run: their steps count as one analysis.
_DRY_RUN_STEP_ROOTS: dict[str, tuple[str, ...]] = {
    "carve": ("analyze_carving",),
    "compromised": ("analyze_compromised",),
    "dns": ("analyze_dns",),
    "files": ("analyze_files",),
    "hostdetails": ("analyze_hostdetails",),
    "hostnames": ("analyze_hostname",),
    "http": ("analyze_http",),
    "ips": ("analyze_ips",),
    "mitre": ("analyze_mitre",),
    "ot_commands": ("analyze_ot_commands",),
    "overview": ("analyze_overview",),
    "services": ("analyze_services",),
    "threats": ("analyze_threats",),
    "timeline": ("analyze_timeline",),
    "tls": ("analyze_tls",),
    "voip": ("analyze_voip",),
}
# Costs on the capture bar, in units of one OT protocol analysis (port
# filtered: cheap unless the capture is OT traffic). Measured on a 14 s read
# and a 125 s --threats of the same capture: the read that loads the packets
# (scapy dissects each one) ~40, an IT analysis scanning payloads ~6.
_PROGRESS_READ_COST = 40.0
_PROGRESS_PLANS: dict[tuple, tuple[list[float], list[float]]] = {}
_PROGRESS_IT_COST = 6.0
_PROGRESS_OT_COST = 1.0


@functools.lru_cache(maxsize=1)
def _ot_analysis_modules() -> frozenset[str]:
    """Modules of the analyzers behind the OT/ICS/INDUSTRIAL flags."""
    flag_map = _builtin_flag_map()
    modules = {
        getattr(func, "__module__", "")
        for flag, _help in _ICS_FLAGS
        for func, _args, _kwargs in _dry_run_roots(flag_map.get(flag, ""))
    }
    return frozenset(m for m in modules if m)


def _analysis_cost(module: str) -> float:
    """What a finished analysis is worth on the bar, by its module."""
    return _PROGRESS_OT_COST if module in _ot_analysis_modules() else _PROGRESS_IT_COST


def _dry_run_roots(step: str) -> list[tuple[object, tuple, dict]]:
    """The analyzers a step starts that are safe to dry-run: the ones the
    shared pass dry-runs itself (plain step analyzers, OT table analyzers,
    fan-out orchestrators and what they run). Others are not run."""
    roots: list[tuple[object, tuple, dict]] = []
    for name in (*_SIMPLE_STEP_ANALYZERS.get(step, ()), *_DRY_RUN_STEP_ROOTS.get(step, ())):
        func = globals().get(name)
        if func is not None and hasattr(func, "__wrapped__"):
            roots.append((func, (), {}))
    spec = OT_EXTRA_BY_STEP.get(step)
    if spec is not None:
        roots.append((spec.analyzer(), (), {}))
    return roots


def _progress_plan(path: Path, ordered_steps: list[str], *, read: bool) -> tuple[list[float], list[float]]:
    """How a capture's bar divides: the read, then each step weighted by the
    cost of the analyses it will compute -- found by the shared pass's dry
    run (about 0.1 s for --threats), each analysis once, in the step that
    first runs it (later steps get it from the memo). The dry run sees an
    empty packet view, so the plan depends on the steps only: it is made
    once per run, not once per capture."""
    progress.set_analysis_weigher(_analysis_cost)
    cache_key = (tuple(ordered_steps), bool(read))
    cached = _PROGRESS_PLANS.get(cache_key)
    if cached is not None:
        return list(cached[0]), list(cached[1])
    seen: set = set()
    expected: list[float] = []
    for step in ordered_steps:
        roots = _dry_run_roots(step)
        try:
            keys = sharedpass.dry_run_keys(path, roots) if roots else []
        except Exception:  # noqa: BLE001 - an unplanned step still gets a share
            keys = []
        fresh = [key for key in keys if key not in seen]
        seen.update(fresh)
        if not roots:  # not dry-run: counted as one analysis
            expected.append(_PROGRESS_IT_COST)
            continue
        expected.append(sum(_analysis_cost(str(key[0])) for key in fresh))
    weights = [_PROGRESS_READ_COST if read else 0.0] + [max(_PROGRESS_OT_COST, cost) for cost in expected]
    _PROGRESS_PLANS[cache_key] = (weights, [0.0, *expected])
    return list(weights), [0.0, *expected]


_AUTO_DECODE_STEPS = {
    "overview", "threats", "mitre", "ot_commands", "control_loop", "timeline",
    "compromised", "hostdetails", "services", "protocols", "ctf", "safety",
    "modbus", "dnp3", "iec104", "bacnet", "enip", "profinet", "s7", "opc",
    "ethercat", "fins", "crimson", "pcworx", "melsec", "cip", "codesys",
    "niagara", "mms", "srtp", "df1", "pccc", "csp", "modicon", "yokogawa",
    "honeywell", "mqtt", "coap", "hart", "prconos", "iccp", "goose", "sv",
    "synchrophasor", "bsap", "genisys", "opc_classic", "iec101_103",
    "knx", "xgt", "rocplus", "ads", "dlms", "c1222", "lontalk", "powerlink",
}


# -ip, --bpf and a window of time limit every report, save these: the file
# itself, and a program of its own that reads it ...
_WHOLE_FILE_STEPS = frozenset({"pcapmeta", "suricata"})
# ... and those for which -ip is a question instead, about the whole capture.
_OWN_IP_STEPS = frozenset({"timeline", "hostdetails", "hostnames", "ip_lookup", "mac_lookup", "packet", "decode"})


def _primary_flag_for_step(step: str) -> str:
    for flag, mapped in _builtin_flag_map().items():
        if mapped == step:
            return flag
    return step


def _plugin_supports_packet_filters(spec: PluginSpec) -> bool:
    if spec.analyze is None:
        return True
    try:
        signature = inspect.signature(spec.analyze)
    except Exception:
        return False
    params = signature.parameters
    if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()):
        return True
    return "packets" in params and "meta" in params


def _collect_filter_incompatibilities(
    ordered_steps: list[str],
    plugins: list[PluginSpec],
) -> list[str]:
    plugin_lookup = plugin_map(plugins)
    unsupported: list[str] = []
    for step in ordered_steps:
        spec = plugin_lookup.get(step)
        if spec is not None:
            if not _plugin_supports_packet_filters(spec):
                unsupported.append(spec.flag)
            continue
    return list(dict.fromkeys(unsupported))


def _limit_text(address: str | None, bpf: str | None, time_start: float | None, time_end: float | None) -> str:
    """What a report is limited to, for its title."""
    window = f"{format_ts(time_start)} to {format_ts(time_end)}" if time_start is not None and time_end is not None else \
        f"from {format_ts(time_start)}" if time_start is not None else f"until {format_ts(time_end)}" if time_end is not None else ""
    return ", ".join(text for text in (f"only {address}" if address else "", f"filter {bpf}" if bpf else "", window) if text)


_OT_ICS_QUOTES = [
    "Safety before speed. Reliability before novelty.",
    "In OT, availability is the first control.",
    "A quiet control network is a healthy one.",
    "Know the process, not just the packets.",
    "What changes state can change safety.",
    "Latency is a signal. Jitter is a story.",
    "Every write is a decision; log it.",
    "Trust the physics, verify the traffic.",
    "Asset context turns alerts into action.",
    "A stable process leaves a stable trail.",
]


def _quote_of_the_day() -> str:
    """``PCAPPER_QUOTE``, or one of the quotes, chosen by the date (by
    ``PCAPPER_QUOTE_SEED`` when set; fixed under pytest)."""
    override = os.environ.get("PCAPPER_QUOTE", "").strip()
    if override:
        return override
    seed_raw = os.environ.get("PCAPPER_QUOTE_SEED", "").strip()
    if seed_raw:
        try:
            seed_value = int(seed_raw)
        except ValueError:
            seed_value = sum(ord(ch) for ch in seed_raw)
    elif os.environ.get("PYTEST_CURRENT_TEST"):
        seed_value = 0
    else:
        seed_value = datetime.now(timezone.utc).date().toordinal()
    return _OT_ICS_QUOTES[seed_value % len(_OT_ICS_QUOTES)]


def _build_run_header() -> str:
    """The line an analysis run starts with: the name and version. The quote
    of the day is shown only on the full ASCII-art banner (`pcapper` without
    arguments, and -h)."""
    from .coloring import ANSI_CYAN, ANSI_WHITE, colorize

    product = colorize("PCAPPER", ANSI_CYAN, bold=True)
    rest = colorize(f"v{__version__} · PCAP forensics and threat hunting for IT and OT/ICS", ANSI_WHITE, dim=True)
    return f"{product} {rest}"


def _build_banner() -> str:
    quote = _quote_of_the_day()
    banner = [
        "=====================================================================================",
        "   ██████╗  ██████╗  █████╗ ██████╗ ██████╗ ███████╗██████╗     ",
        "   ██╔══██╗██╔════╝ ██╔══██╗██╔══██╗██╔══██╗██╔════╝██╔══██╗    ",
        "   ██████╔╝██║      ███████║██████╔╝██████╔╝█████╗  ██████╔╝    ",
        "   ██╔═══╝ ██║      ██╔══██║██╔═══╝ ██╔═══╝ ██╔══╝  ██╔══██╗    ",
        "   ██║     ╚██████╗ ██║  ██║██║     ██║     ███████╗██║  ██║    ",
        "   ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝ ICS/OT",
        "=====================================================================================",
        f'  PCAPPER v{__version__}  ::  Quote of the Day: "{quote}"',
        "=====================================================================================",
    ]
    return "\n".join(banner)


@dataclass(frozen=True)
class LogConfig:
    path: Path | None
    json: bool
    stream: Any | None = None


def _collect_argv_options(argv: list[str]) -> set[str]:
    options: set[str] = set()
    for token in argv:
        if token.startswith("-"):
            options.add(token.split("=", 1)[0])
    return options


def _normalize_timeline_category_argv(argv: list[str]) -> list[str]:
    normalized = list(argv)
    category_flags = {"-categories", "--timeline-categories"}
    idx = 0
    while idx < len(normalized):
        token = normalized[idx]
        if token in category_flags and idx + 2 < len(normalized):
            if normalized[idx + 1] == "-not":
                candidate = normalized[idx + 2]
                if candidate and not candidate.startswith("-"):
                    normalized[idx + 1], normalized[idx + 2] = (
                        normalized[idx + 2],
                        normalized[idx + 1],
                    )
                    idx += 3
                    continue
        idx += 1
    return normalized


def _coerce_config_value(action: argparse.Action, value: Any) -> Any:
    if value is None:
        return None
    if isinstance(action, argparse._StoreTrueAction):
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)
    if isinstance(action, argparse._StoreFalseAction):
        if isinstance(value, str):
            return value.strip().lower() not in {"1", "true", "yes", "on"}
        return not bool(value)
    if action.dest == "timeline_categories" and isinstance(value, list):
        return ",".join(str(item) for item in value)
    if action.type:
        try:
            return action.type(value)
        except Exception:
            return value
    return value


def _extract_config_defaults(config: dict[str, Any]) -> dict[str, Any]:
    defaults: dict[str, Any] = {}
    if isinstance(config.get("defaults"), dict):
        defaults.update(config["defaults"])  # type: ignore[arg-type]
    for key in ("log_file", "log_json", "config"):
        if key in config:
            defaults[key] = config[key]
    logging_block = config.get("logging")
    if isinstance(logging_block, dict):
        for key in ("log_file", "log_json"):
            if key in logging_block:
                defaults[key] = logging_block[key]
    return defaults


@dataclass(frozen=True)
class ConfigApplication:
    """What a config file actually changed, so the CLI can say so."""

    applied: tuple[str, ...]
    unknown: tuple[str, ...]
    egress: tuple[str, ...]


def _apply_config_defaults(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    config: dict[str, Any],
    argv: list[str],
) -> ConfigApplication:
    """Fill argparse defaults from the config's ``[defaults]`` table.

    Explicit command-line options always win. Returns which keys were applied,
    which matched no option (a typo, or a key from another version — reported
    rather than dropped), and which enable network egress.
    """
    defaults = _extract_config_defaults(config)
    if not defaults:
        return ConfigApplication((), (), ())
    provided = _collect_argv_options(argv)
    known_dests = {a.dest for a in parser._actions if a.option_strings}
    applied: list[str] = []
    for action in parser._actions:
        if not action.option_strings:
            continue
        dest = action.dest
        if dest not in defaults:
            continue
        if any(opt in provided for opt in action.option_strings):
            continue
        value = _coerce_config_value(action, defaults[dest])
        setattr(args, dest, value)
        applied.append(dest)
    unknown = sorted(k for k in defaults if k not in known_dests and k != "config")
    egress = sorted(k for k in applied if k in EGRESS_KEYS and getattr(args, k, False))
    return ConfigApplication(tuple(applied), tuple(unknown), tuple(egress))


def _log_event(log_config: LogConfig | None, event: str, **fields: Any) -> None:
    if not log_config:
        return
    payload = {"ts": datetime.now(timezone.utc).isoformat(), "event": event}
    payload.update(fields)
    line = (
        json.dumps(payload, separators=(",", ":"))
        if log_config.json
        else " ".join(
            [payload["ts"], event] + [f"{key}={value}" for key, value in fields.items()]
        )
    )
    try:
        if log_config.path:
            restrict_dir_permissions(log_config.path.parent)
            with open_private(log_config.path, "a", encoding="utf-8") as handle:
                handle.write(f"{line}\n")
        elif log_config.stream:
            log_config.stream.write(f"{line}\n")
            log_config.stream.flush()
    except Exception:
        return


def _print_error(message: str) -> None:
    print(message, file=sys.stderr)


def _reader_gone(exc: BaseException) -> bool:
    """Whether the program that read our output has ended, as ``head`` does:
    then a print fails, on Windows with an "invalid argument", which a date
    before 1970 gives as well, but not from here."""
    if isinstance(exc, BrokenPipeError):
        return True
    if not isinstance(exc, OSError) or exc.errno != errno.EINVAL:
        return False
    package = Path(__file__).parent
    ours = [Path(frame.filename) for frame in traceback.extract_tb(exc.__traceback__) if package in Path(frame.filename).parents]
    return bool(ours) and ours[-1].name in ("cli.py", "progress.py")  # below them, wrappers of stdout such as colorama's


@contextlib.contextmanager
def _contained(step: str, name: str, failed: list[str]) -> Iterator[None]:
    """A report that crashes is named, with the place in the code, and costs no other report."""
    try:
        yield
    except Exception as exc:  # noqa: BLE001 - whatever it is, the other reports are worth having
        if _reader_gone(exc):
            raise
        place = traceback.extract_tb(exc.__traceback__)[-1]
        _print_error(f"{_primary_flag_for_step(step)} failed on {name}: {type(exc).__name__}: {exc} ({Path(place.filename).name}, line {place.lineno})")
        failed.append(step)


def _print_notice(message: str) -> None:
    """Guidance and information on stderr (large-capture tips, auto
    decode-as): detail, shown with -v. Errors stay on _print_error."""
    if progress.detail_enabled():
        _print_error(message)


_OUTPUT_WARNED_PATHS: set[str] = set()


def _warn_output_path(path: Path) -> None:
    key = str(path)
    if key in _OUTPUT_WARNED_PATHS:
        return
    for warning in output_path_warnings(path):
        _print_error(f"Output security: {warning}")
    _OUTPUT_WARNED_PATHS.add(key)


def _dump_profile_private(profiler: Any, out_path: Path) -> None:
    restrict_dir_permissions(out_path.parent)
    _warn_output_path(out_path.parent)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{out_path.name}.", suffix=".tmp", dir=str(out_path.parent)
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        try:
            os.chmod(tmp_path, 0o600)
        except Exception:
            pass
        profiler.dump_stats(str(tmp_path))
        try:
            os.chmod(tmp_path, 0o600)
        except Exception:
            pass
        os.replace(tmp_path, out_path)
        try:
            os.chmod(out_path, 0o600)
        except Exception:
            pass
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except Exception:
            pass


def _run_self_check(plugins: list[PluginSpec], plugin_errors: list[str], config_path: Path | None) -> int:
    from .reporting.self_check import render_self_check
    from .self_check import parts

    found = parts()
    print(render_self_check(found, __version__, str(config_path or ""), [f"{spec.flag}  {spec.help}" for spec in plugins], plugin_errors))
    return 1 if any(part.needed and part.fault for part in found) else 0


def _build_log_config(args: argparse.Namespace) -> LogConfig | None:
    path = Path(args.log_file).expanduser() if getattr(args, "log_file", None) else None
    log_json = bool(getattr(args, "log_json", False))
    if path is None and not log_json:
        return None
    stream = None if path else sys.stderr
    return LogConfig(path=path, json=log_json, stream=stream)


def _render_plugin_summary(
    spec: PluginSpec, summary: object, verbose: bool = False
) -> str:
    if spec.render:
        try:
            return spec.render(summary, verbose=verbose)  # type: ignore[arg-type]
        except TypeError:
            return spec.render(summary)
    return render_generic(spec.title or spec.name, summary)


def _has_glob_wildcards(value: str) -> bool:
    return any(ch in value for ch in "*?[]")


_CASE_NAME_SAFE_RE = re.compile(r"[^\w.()\[\]-]+")
_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def _sanitize_case_name(value: str) -> str:
    """The name of a case as that of a folder, on any system."""
    name = _CASE_NAME_SAFE_RE.sub("_", value.strip())[:80].strip("_. ") or "case"
    stem, dot, rest = name.partition(".")
    return f"{stem}_{dot}{rest}" if stem.upper() in _WINDOWS_RESERVED_NAMES else name


def _expand_target_wildcard(pattern: Path, recursive: bool) -> list[Path]:
    expanded_pattern = str(pattern.expanduser())
    matches = [
        Path(value) for value in glob.glob(expanded_pattern, recursive=recursive)
    ]

    paths: list[Path] = []
    seen: set[Path] = set()
    for matched in sorted(matches):
        candidates: list[Path]
        if matched.is_dir():
            candidates = find_pcaps(matched, recursive=recursive)
        elif is_supported_pcap(matched):
            candidates = [matched]
        else:
            candidates = []

        for candidate in candidates:
            if candidate not in seen:
                seen.add(candidate)
                paths.append(candidate)
    return paths


def _normalize_timeline_category(value: str) -> str:
    return " ".join(value.strip().lower().split())


def _has_packet_filters(
    bpf: str | None, time_start: float | None, time_end: float | None
) -> bool:
    return bool(bpf) or time_start is not None or time_end is not None


def _print_timeline_categories() -> None:
    known = known_timeline_categories()
    print("Supported timeline categories:")
    print("Events:")
    for name in EVENT_CATEGORIES:
        print(f"  - {name}")
    print("Findings, and what was asked of devices, by report:")
    for name in known:
        if name not in EVENT_CATEGORIES:
            print(f"  - {name}")


def _parse_timeline_categories(
    raw: str | None,
) -> tuple[set[str] | None, bool, list[str]]:
    """The kinds of events that ``-categories`` names, whether it asks for the
    list of them, and the words that name none."""
    if raw is None:
        return None, False, []
    words = [word for word in raw.split(",") if word.strip()]
    if not words or any(_normalize_timeline_category(word) in {"false", "no", "none", "0"} for word in words):
        return None, True, []
    categories: set[str] = set()
    invalid: list[str] = []
    for word in words:
        named = categories_named(_normalize_timeline_category(word))
        categories.update(named)
        if not named:
            invalid.append(word.strip())
    return categories, False, invalid


def _help_color_enabled() -> bool:
    # -h fires during parse_args, before --no-color is applied via
    # set_color_override, so consult argv/env/tty directly here.
    argv = sys.argv[1:]
    if "--no-color" in argv or "--quiet" in argv or "-q" in argv:
        return False
    return use_color()


# Flag tokens like -x / --foo (not bullets, paths, or negative numbers).
_HELP_FLAG_RE = re.compile(r"(?<![\w./-])(--?[A-Za-z][A-Za-z0-9-]*)")
# Group headings rendered at column 0 ending in a colon (e.g. "GENERAL FLAGS:",
# "options:", "positional arguments:").
_HELP_HEADING_RE = re.compile(r"^([A-Za-z][\w /&\-]*):$", re.MULTILINE)
_ANSI_STRIP_RE = re.compile(r"\x1b\[[0-9;]*m")


class ColorHelpFormatter(argparse.RawTextHelpFormatter):
    """RawTextHelpFormatter that colorizes the *finished* help text. Working on
    the already-laid-out string (rather than the invocation strings) keeps
    argparse's column alignment intact, because ANSI escapes are zero-width in
    the terminal. Section headings -> bold cyan, option flags -> bold green,
    the usage prefix/metavar hints -> dim/bold."""

    def _split_lines(self, text: str, width: int) -> list[str]:
        """A flag's help wrapped to the terminal; its own line breaks stay."""
        return [part for line in text.splitlines() for part in textwrap.wrap(line, width) or [""]]

    def format_help(self) -> str:  # type: ignore[override]
        text = super().format_help()
        if not _help_color_enabled():
            # Python 3.14+ argparse colorizes natively from NO_COLOR/isatty, which
            # doesn't know about our --no-color/--quiet flags. Strip any codes it
            # emitted so color-off requests are honored regardless of source.
            return _ANSI_STRIP_RE.sub("", text)
        # Python 3.14+ argparse colorizes help natively in a TTY. Defer to its
        # (coherent) theme rather than stacking a second pass of ANSI on top,
        # which would nest/garble codes. Our pass is the fallback for older
        # Pythons whose argparse emits plain text.
        if "\x1b[" in text:
            return text

        def _color_flags(segment: str) -> str:
            return _HELP_FLAG_RE.sub(
                lambda m: f"{ANSI_BOLD}{ANSI_GREEN}{m.group(1)}{ANSI_RESET}", segment
            )

        out_lines: list[str] = []
        for line in text.split("\n"):
            heading = _HELP_HEADING_RE.match(line)
            if heading:
                out_lines.append(
                    f"{ANSI_BOLD}{ANSI_CYAN}{heading.group(1)}{ANSI_RESET}:"
                )
                continue
            if line.startswith("usage:"):
                rest = _color_flags(line[len("usage:") :])
                out_lines.append(f"{ANSI_BOLD}{ANSI_YELLOW}usage:{ANSI_RESET}{rest}")
                continue
            out_lines.append(_color_flags(line))
        return "\n".join(out_lines)


_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
# The options that another one belongs to, as its help names them.
_BELONGS_TO_RE = re.compile(r"\bWith (--?[\w-]+)(?: and (--?[\w-]+))?[:,]|\bfor (--decrypt|--ioc)(?: and (--mitre))?\.")


class PcapperArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        if "unrecognized arguments:" in message:
            unknown = message.split("unrecognized arguments:", 1)[1].strip().split()
            options = list(self._option_string_actions)
            hints: list[str] = []
            for token in unknown:
                if matches := difflib.get_close_matches(token, options, n=1, cutoff=0.7):
                    hints.append(f"{token} -> {matches[0]}")
            if hints:
                message = f"{message}\nDid you mean:\n  " + "\n  ".join(hints)
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\nAll options: {self.prog} --help\n")

    def given(self, args: argparse.Namespace) -> set[str]:
        """The options that ``args`` has other values of than the usual ones."""
        return {action.dest for action in self._actions
                if (value := getattr(args, action.dest, None)) not in (None, False) and value != self.get_default(action.dest)}

    def in_vain(self, asked: set[str], given: set[str]) -> list[str]:
        """What to say about those of the options ``asked`` for that do nothing
        without another one, where none of those is ``given``."""
        told = []
        for action in self._actions:
            wanted = [name for found in _BELONGS_TO_RE.findall(" ".join((action.help or "").split())) for name in found if name]
            if action.dest in asked and wanted and not any(self._option_string_actions[name].dest in given for name in wanted):
                told.append(f"{action.option_strings[0]} requires {' or '.join(wanted)}.")
        return told


# The OT/ICS/INDUSTRIAL FUNCTIONS flags (help group, and the progress bar's
# cost classes).
_ICS_FLAGS: list[tuple[str, str]] = [
    ("--bacnet", "BACnet (building automation): devices, values written, devices restarted or silenced, programs and files."),
    ("--cip", "CIP (Rockwell and others): tags written, programs loaded, mode changes and restarts, with the controller's answer."),
    ("--coap", "CoAP: devices with their resources, who read, wrote or observed them, with values and refusals."),
    (
        "--control-loop",
        "How the values of the process moved: who wrote which, where each stood before, writes far outside its range.",
    ),
    ("--crimson", "Red Lion Crimson V3: devices with their model, who asked for it, and who sent them data."),
    ("--csp", "Allen-Bradley CSP (AB/Ethernet, TCP 2222): who talks to whom; its messages are not public."),
    ("--df1", "Allen-Bradley DF1 frames: PCCC commands to older controllers."),
    ("--dnp3", "DNP3: commands to outstations with their answer, restarts, files, clocks, reports turned off."),
    ("--enip", "EtherNet/IP: devices and what they say they are, sessions, connections, I/O data."),
    ("--ethercat", "EtherCAT: the slaves, what their master had them do (states, settings, files), and whether they took it."),
    ("--fins", "Omron FINS: memory read and written, controllers stopped, programs, files, access rights."),
    ("--hart", "HART-IP: field devices with tag and type, commands that change them, with the answer."),
    ("--honeywell", "Honeywell CDA: which hosts use its port; its messages are not public."),
    ("--iccp", "ICCP/TASE.2 between control centres: commands to each other's points, tags, transfer sets, what each end says it is."),
    (
        "--iec104",
        "IEC 60870-5-104: commands and setpoints with the station's answer, interrogations, resets.",
    ),
    ("--melsec", "Mitsubishi MELSEC (MC protocol, MELSOFT): devices read and written, controllers started and stopped."),
    ("--mms", "MMS, spoken by IEC 61850 substations: commands, settings and files with the device's answer, its reports, what it says it is."),
    (
        "--modbus",
        "Modbus/TCP: registers and coils read and written by unit, with the answer; ranges polled, response times.",
    ),
    ("--modicon", "Schneider UMAS (Modbus function 0x5A): programs, start and stop, reservations, values written."),
    ("--mqtt", "MQTT: clients with their accounts, topics with who published and who received them, Sparkplug commands, what the broker refused."),
    ("--niagara", "Niagara Fox (building automation): who speaks to which station, what each station is, what was changed."),
    ("--codesys", "CODESYS controllers: logons, programs loaded, start, stop and reset, values written, with the answer."),
    ("--opc-classic", "OPC Classic (DCOM): client programs and their servers, items read and written, with the server's answer."),
    ("--opc", "OPC UA: servers with endpoints and security, sessions, values written, methods called."),
    ("--pccc", "PCCC, the commands of older Allen-Bradley controllers, over CIP or DF1: values written, mode changes."),
    ("--pcworx", "Phoenix Contact PC WORX: controllers with type, firmware and project, started and stopped."),
    ("--prconos", "ProConOS (KW-Software, Phoenix Contact): controllers with type and project, started, stopped or loaded."),
    ("--profinet", "PROFINET: controllers and devices, names and addresses set, records written, alarms, cyclic data."),
    ("--s7", "Siemens S7 (S7comm and S7comm-plus): what was read, written, started, stopped and loaded, and what the controllers answered."),
    (
        "--safety",
        "Triconex safety controllers (TriStation, TSAA): what was read, written, started, stopped and loaded, what they "
        "answered, code of the TRITON malware.",
    ),
    ("--srtp", "GE SRTP: memory read and written, programs loaded, modes changed, with the controller's answer."),
    ("--goose", "IEC 61850 GOOSE: publishers and their messages, changes of state, two senders for one message."),
    ("--sv", "IEC 61850 Sampled Values: streams with their rate, lost samples, samples that the merging unit didn't send."),
    ("--lldp", "LLDP, CDP and PROFINET DCP: devices with name, model, address and the port they are at."),
    ("--ptp", "IEEE 1588 (PTP) time: clocks with their rank, who is master, masters that take over, jumps of the time."),
    ("--synchrophasor", "Synchrophasors (IEEE C37.118): measuring devices, who receives their data, who turns it off."),
    ("--bsap", "BSAP (Bristol, Emerson): signals read and written, programs loaded, with the answers."),
    ("--genisys", "Genisys (rail signalling): controls sent to stations and what they indicate."),
    ("--ot-commands", "What changed a device, over all OT protocols: who, which device, what, and whether it was accepted."),
    (
        "--ot-commands-fast",
        "Like --ot-commands, but only for the most common control protocols.",
    ),
    ("--iec101-103", "IEC 60870-5-101/103 over IP: commands, setpoints and clock settings, by station."),
    ("--yokogawa", "Yokogawa Vnet/IP: which hosts use its port; its messages are not public."),
    *((spec.flag, spec.help) for spec in OT_EXTRA),
]


def build_parser(plugins: list[PluginSpec] | None = None) -> argparse.ArgumentParser:
    banner = _build_banner()
    epilog = (
        "EXAMPLES:\n"
        "  pcapper capture.pcap --overview                what it is, who is in it, what to look at first\n"
        "  pcapper capture.pcap --threats                 the findings of every report, worst first\n"
        "  pcapper capture.pcap --compromised             which hosts look infected or attacked, and why\n"
        "  pcapper capture.pcap --timeline -ip 10.0.0.5   what one host did, in time order\n"
        "  pcapper capture.pcap --files -hash app.exe     the files carried, and the hashes of one\n"
        "  pcapper capture.pcap --kerberos --ldap --ntlm  logons in a Windows domain\n"
        "  pcapper capture.pcap --dns --http --tls -vt    names and links, looked up at VirusTotal\n"
        "  pcapper capture.pcap --voip --voip-out calls/  phone calls, with their sound as WAV\n"
        "  pcapper plant.pcap --ot-commands               who changed what at which controller\n"
        "  pcapper '*.pcap' -summarize --threats          one report over many captures\n"
        "\n"
        "Flags can be combined; each adds its report. -v shows everything a report has,\n"
        "--config FILE loads your defaults. pcapper sends nothing anywhere unless you ask\n"
        "it to look things up: -vt sends public domains, addresses and links to VirusTotal,\n"
        "--ip-geo sends public addresses to ip-api.com, and with PCAPPER_INTEL_OPT_IN=1\n"
        "--ips sends them to AbuseIPDB, OTX and VirusTotal, as far as you gave it their keys."
    )
    parser = PcapperArgumentParser(
        prog="pcapper",
        description=f"{banner}\n\nModular PCAP analyzer for fast triage and reporting across IT + OT/ICS traffic.",
        usage="%(prog)s [options] [--report ...] capture [capture ...]",
        epilog=epilog,
        formatter_class=ColorHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument(
        "target",
        type=Path,
        nargs="*",
        help="Capture file(s), pcap or pcapng (.gz too), wildcard pattern(s), or director(ies) of captures.",
    )
    general = parser.add_argument_group("GENERAL FLAGS")
    general.add_argument(
        "--config",
        metavar="PATH",
        help="TOML configuration file (default: ~/.pcapper.toml, then ~/.config/pcapper/config.toml; never one of the current directory).",
    )
    general.add_argument(
        "--self-check",
        action="store_true",
        help="Check the dependencies and the environment, then exit.",
    )
    general.add_argument(
        "--list-plugins",
        action="store_true",
        help="List the plugins found, then exit.",
    )
    general.add_argument(
        "--enable-plugins",
        action="store_true",
        help=(
            "Load third-party plugins (pcapper.plugins entry points). Their code runs in this process, so it is off unless asked for."
        ),
    )
    general.add_argument(
        "--network",
        choices=("enrichment", "offline", "off"),
        default=None,
        help=(
            "Which lookups may leave this machine: 'enrichment' allows those asked for by another flag, 'offline' and 'off' none."
        ),
    )
    general.add_argument(
        "--redact",
        action="store_true",
        help="Mask passwords, tokens and keys in reports and exports.",
    )
    general.add_argument(
        "--full-secrets",
        action="store_true",
        help="Show and export secrets in full, even where PCAPPER_REDACT is set.",
    )
    general.add_argument(
        "--log-file",
        metavar="PATH",
        help="Write a log of the run to PATH.",
    )
    general.add_argument(
        "--log-json",
        action="store_true",
        help="Write that log as JSON lines instead of key=value.",
    )
    general.add_argument(
        "--base",
        action="store_true",
        help="Print the summary of the capture before the reports asked for.",
    )
    general.add_argument(
        "-extract",
        metavar="FILENAME",
        help="With --files: write the file of this name into ./files.",
    )
    general.add_argument(
        "-ip",
        dest="timeline_ip",
        help="Only the traffic of this address, in most reports. --timeline needs it, --hostnames shows the names of that address, "
             "--mac looks it up.",
    )
    general.add_argument(
        "-mac",
        dest="lookup_mac",
        help="With --ip: the MAC address to look up (aa:bb:cc:dd:ee:ff).",
    )
    general.add_argument(
        "-post",
        dest="webrequests_post_only",
        action="store_true",
        help="With --webrequests: only POST requests, each in full.",
    )
    general.add_argument(
        "-high",
        dest="webrequests_high_only",
        action="store_true",
        help="With --webrequests: only the requests with something to look at (an attack, a scanner, a password in clear, a program, a bare address), "
        "each in full.",
    )
    general.add_argument(
        "-host",
        dest="webrequests_host_view",
        action="store_true",
        help="With --webrequests: each request in full, with headers and body.",
    )
    general.add_argument(
        "-port",
        dest="stream_port",
        type=int,
        help="Only this port, of either side, in --streams, --hostnames, --hostdetails, --http, --tls and --files; goes together with -ip.",
    )
    general.add_argument(
        "-established",
        dest="streams_established",
        action="store_true",
        help="With --streams: only connections whose handshake is complete.",
    )
    general.add_argument(
        "-search",
        dest="stream_search",
        metavar="TERM",
        help="Only what contains this text, in --streams, --webrequests (all requests, whatever -ip, -post and -high say), "
             "--hostnames, --hostdetails, --http, --tls and --files.",
    )
    general.add_argument(
        "-name",
        dest="hostname_name",
        metavar="HOSTNAME",
        help="Only this host name, in --hostnames, --hostdetails, --http, --tls and --files.",
    )
    general.add_argument(
        "-exe",
        dest="files_executable_only",
        action="store_true",
        help="With --files: only programs, in full detail.",
    )
    general.add_argument(
        "-l",
        "--limit-protocols",
        type=int,
        default=15,
        help="How many protocols the summary of the capture lists.",
    )
    general.add_argument(
        "--no-color",
        action="store_true",
        help="No colors.",
    )
    general.add_argument(
        "--no-status",
        action="store_true",
        help="No progress bar, and with -v no status lines.",
    )
    general.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help=(
            (
        "For other programs that read the output: no banner, no footers, no warnings of libraries. Implies --no-color and --no-"
        "status; the reports hold the same facts, -v still shows them whole."
    )
        ),
    )
    general.add_argument(
        "--oui",
        action="store_true",
        help="Has no effect any more: the maker of a network card stands beside every MAC address.",
    )
    general.add_argument(
        "--cache-mb",
        type=int,
        metavar="MB",
        help=(
            "Memory for captures held between analyses, in megabytes, in all and per file. Default 256 and 64 "
            "(PCAPPER_CACHE_MAX_BYTES, PCAPPER_CACHE_FILE_MAX_BYTES); 0 or PCAPPER_CACHE_ENABLED=0 holds none."
        ),
    )
    general.add_argument(
        "--profile",
        action="store_true",
        help="Measure pcapper itself and print where the time went to stderr.",
    )
    general.add_argument(
        "--profile-out",
        metavar="PATH",
        help="With --profile: write the measurements (cProfile) to PATH.",
    )
    general.add_argument(
        "--search",
        metavar="STRING",
        help="List the packets whose payload contains a text, in upper or lower case.",
    )
    general.add_argument(
        "--decode",
        metavar="INPUT",
        help="Decode a text of yours: the usual encodings, several of them deep, simple ciphers and XOR with one byte; needs no capture.",
    )
    general.add_argument(
        "-xor",
        dest="decode_xor_key",
        metavar="KEY",
        help="With --decode: also try repeating-key XOR with this key.",
    )
    general.add_argument(
        "-aes",
        dest="decode_aes_key",
        metavar="KEY",
        help="With --decode: also try AES with this key (text, hex or base64).",
    )
    general.add_argument(
        "-rsa",
        dest="decode_rsa_key",
        metavar="KEY_OR_@PATH",
        help="With --decode: also try RSA with this private key (PEM or DER as text, hex or base64, or @path).",
    )
    general.add_argument(
        "--packet",
        metavar="N",
        type=int,
        help="Show packet N, counted from 1, in hex and ASCII.",
    )
    general.add_argument(
        "-case",
        dest="search_case",
        action="store_true",
        help="With --search: upper and lower case differ.",
    )
    general.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Look for captures in the folders below, too.",
    )
    general.add_argument(
        "--decode-as",
        dest="decode_as",
        action="append",
        metavar="SPEC",
        help=(
            "Read a port as a protocol, like tshark -d: tcp/PORT=PROTO (tcp/10203=s7), tcp.port==PORT,PROTO, or PORT=PROTO for TCP "
            "and UDP. PROTO is a protocol flag of pcapper or a dissector name of tshark (s7, tpkt, modbus, dnp3, iec104, enip, mms, "
            "opcua, knx, xgt, roc, ads ...). Repeatable."
        ),
    )
    general.add_argument(
        "--no-auto-decode",
        dest="no_auto_decode",
        action="store_true",
        help=(
            "Don't look for OT protocols on other ports than their own. By default the first 50,000 packets are checked, and a port "
            "is read as a protocol when at least 60%% of its payloads frame exactly as that protocol does and three or more carry "
            "content of it. Each such port is named, for its capture only."
        ),
    )
    general.add_argument(
        "--no-join-parts",
        dest="no_join_parts",
        action="store_true",
        help=(
            "Read the parts of a split capture (X.pcap.part000.pcap, X.pcap.part001.pcap ...) one by one. By default parts found "
            "together are read as one capture, so nothing is cut at a border; a part named alone is always read alone."
        ),
    )
    general.add_argument(
        "--jobs",
        "-j",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Run the analyses of a capture in N processes (0 = one per CPU, 1 = a single one). The report stays the same, since "
            "every analysis sees the whole capture, which is still read once; what gets faster is a run of many reports (--threats, "
            "--overview, --ot-commands ...). Default: one per usable CPU, at most 16, when the run is large enough to gain, and no "
            "more than half the free memory allows. On Windows, where a process takes two seconds to start, only long runs get any, at "
            "most 12."
        ),
    )
    general.add_argument(
        "--split",
        type=int,
        default=1,
        metavar="N",
        help=(
            "Read a large capture as N windows of time side by side, each with a report of its own (0 = one per CPU), as after "
            "editcap -c. What crosses the border of a window is seen in parts. Packet filters, exports, -summarize, --packet, "
            "--streams, --carve and -extract read the capture whole."
        ),
    )
    general.add_argument(
        "-summarize",
        action="store_true",
        help="One report over all captures given, instead of one for each (a single dash: -summarize).",
    )
    general.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help=(
            "Every section and every row, with evidence, exact times and the state of the work."
        ),
    )
    general.add_argument(
        "-vt",
        "--vt",
        dest="vt",
        action="store_true",
        help="Ask VirusTotal about what --dns, --dnsqueries, --http, --tls, --threats, --webrequests, --timeline and --compromised "
             "find (needs VT_API_KEY). This sends domains, addresses and whole URLs, with whatever a query string holds, to "
             "VirusTotal.",
    )
    general.add_argument(
        "--ip-geo",
        dest="ip_geo",
        action="store_true",
        help="With --ips: country, network and owner of public addresses. Asks ip-api.com over plain HTTP, so it needs "
             "PCAPPER_ALLOW_PLAINTEXT_EGRESS=1.",
    )
    general.add_argument(
        "-view",
        nargs="?",
        const="",
        default=None,
        metavar="FILENAME",
        help="With --files: show the file of this name in hex and ASCII. With --streams, without a name: the content of the streams shown.",
    )
    general.add_argument(
        "-hash",
        dest="hash_name",
        nargs="?",
        const="",
        default=None,
        metavar="FILENAME",
        help="With --files: MD5 and SHA-256 of every file; with a name also the import hash of that program.",
    )
    general.add_argument(
        "-raw",
        dest="view_raw",
        action="store_true",
        help="With -view and --packet: as plain text, without hex.",
    )
    general.add_argument(
        "--bpf",
        metavar="EXPR",
        help="Only packets that match this capture filter (BPF, as in tcpdump).",
    )
    general.add_argument(
        "--timeline-bins",
        type=int,
        default=24,
        help="With --timeline: how many bars its line of activity has (default: 24).",
    )
    general.add_argument(
        "--timeline-storyline-off",
        action="store_true",
        help="Has no effect any more; accepted so that older scripts go on working.",
    )
    general.add_argument(
        "-categories",
        "--timeline-categories",
        dest="timeline_categories",
        metavar="LIST",
        help="With --timeline: only these kinds of events and findings, separated by commas (-categories false lists them).",
    )
    general.add_argument(
        "-not",
        dest="timeline_categories_invert",
        action="store_true",
        help="With -categories: all kinds but these.",
    )
    general.add_argument(
        "--time-start",
        metavar="TIME",
        help="Only packets from this time on (epoch seconds or ISO 8601).",
    )
    general.add_argument(
        "--time-end",
        metavar="TIME",
        help="Only packets up to this time (epoch seconds or ISO 8601).",
    )
    general.add_argument(
        "--baseline",
        metavar="PATH",
        nargs="?",
        const="",
        help=(
            "Write what is normal here (hosts, services, conversations with their rhythm, commands and values of plant protocols, layer-2 "
            "streams, MAC addresses) as JSON: X.pcap -> X.baseline.json beside the capture, or PATH; with -summarize one for all "
            "captures."
        ),
    )
    general.add_argument(
        "--baseline-diff",
        metavar="REF",
        help=(
            "Compare each capture, or with -summarize all together, with REF (a .baseline.json or another capture) and report what differs."
        ),
    )
    general.add_argument(
        "--baseline-save",
        metavar="PATH",
        help="Same as --baseline PATH.",
    )
    general.add_argument(
        "--baseline-compare",
        metavar="REF",
        help="Same as --baseline-diff REF.",
    )
    general.add_argument(
        "--baseline-fast",
        action="store_true",
        help="Read only the most common control protocols for the baseline, as --ot-commands-fast does.",
    )
    general.add_argument(
        "--rules",
        metavar="PATH",
        help="Apply your own rules (JSON or YAML) to the findings of the reports in this run, such as --threats.",
    )
    general.add_argument(
        "--tls-keylog",
        metavar="PATH",
        help="Keys of TLS sessions (SSLKEYLOGFILE) for --decrypt.",
    )
    general.add_argument(
        "--ssh-keylog",
        metavar="PATH",
        help="Keys of SSH sessions for --decrypt.",
    )
    general.add_argument(
        "--decrypt",
        action="store_true",
        help="Decrypt TLS and SSH with those keys through tshark: each stream as text, and what TLS held as a capture for the other reports.",
    )
    general.add_argument(
        "--decrypt-out",
        metavar="DIR",
        help="Folder for decrypted streams (default: ./decrypted or the case folder).",
    )
    general.add_argument(
        "--decrypt-limit",
        type=int,
        default=50,
        help="Decrypted streams per protocol, at most (default: 50).",
    )
    general.add_argument(
        "--strict",
        action="store_true",
        help=(
            "Judge regular check-ins on the pages of plant management products (Rockwell AssetCentre, aspenONE, PI Web API ...) "
            "like any others; without it they are LOW."
        ),
    )
    general.add_argument(
        "--hypothesis",
        metavar="REGEX",
        help=(
            "Mark the findings that bear on your hypothesis, in every report: "
            "[relevant] when this case-insensitive regular expression matches a "
            "finding's title, detail, evidence, hosts or ATT&CK technique (id or "
            "name), [adjacent] when it shows a technique of the same tactic as "
            "one named here by id. Marked findings come first within their "
            "severity; none is hidden. JSON exports carry it as "
            "hypothesis_relevance. Example: --hypothesis 'referrer|SNI|T1071'"
        ),
    )
    general.add_argument(
        "--json",
        metavar="PATH",
        help="Write the results to PATH as JSON.",
    )
    general.add_argument(
        "--csv",
        metavar="PATH",
        help="Write the results to PATH as CSV.",
    )
    general.add_argument(
        "--sqlite",
        metavar="PATH",
        help="Write the results to PATH as an SQLite database.",
    )
    general.add_argument(
        "--case-dir",
        metavar="DIR",
        help="Write exports and extracted files into this case folder.",
    )
    general.add_argument(
        "--case-name",
        metavar="NAME",
        help="Name of the case's folder.",
    )
    general.add_argument(
        "--case-id",
        metavar="ID",
        help="Number of the case, for its record.",
    )
    general.add_argument(
        "--case-analyst",
        metavar="NAME",
        help="Who worked on the case, for its record (or PCAPPER_ANALYST).",
    )
    general.add_argument(
        "--case-notes",
        metavar="TEXT",
        help="Notes for the case's record.",
    )
    general.add_argument(
        "-id",
        dest="stream_id",
        metavar="N",
        help="With --streams: the stream with this number (Wireshark's tcp.stream), packet by packet, and what both sides said.",
    )
    general.add_argument(
        "--streams-full",
        action="store_true",
        help="With --streams: every stream, not only the largest.",
    )
    general.add_argument(
        "--carve",
        action="store_true",
        help="Carve files out of the TCP streams by their signatures, whatever protocol carried them, and write them to --carve-out.",
    )
    general.add_argument(
        "--voip-out",
        metavar="DIR",
        help=(
            "With --voip: write the sound of calls (G.711) into this folder as WAV, readable by you only; other codecs are named, "
            "not decoded."
        ),
    )
    general.add_argument(
        "--carve-out",
        metavar="DIR",
        help="Folder for carved files (default: ./carved or the case folder).",
    )
    general.add_argument(
        "--carve-limit",
        type=int,
        default=100,
        help="Carved files per run, at most (default: 100).",
    )
    general.add_argument(
        "--carve-max-bytes",
        type=int,
        default=2 * 1024 * 1024,
        help="Bytes per carved file, at most (default: 2097152).",
    )
    general.add_argument(
        "--carve-stream-bytes",
        type=int,
        default=8 * 1024 * 1024,
        help="Bytes put together per TCP stream, at most (default: 8388608).",
    )
    general.add_argument(
        "--ioc-file",
        metavar="PATH",
        help="The list of indicators for --ioc and --mitre.",
    )
    general.add_argument(
        "--correlate",
        action="store_true",
        help="Which outside addresses, hosts and services several captures have in common, and which machines have another address in another.",
    )
    general.add_argument(
        "--correlate-min",
        type=int,
        default=2,
        help="With --correlate: in how many captures at least (default: 2).",
    )

    it_group = parser.add_argument_group("IT/ENTERPRISE FUNCTIONS")
    it_flags = [
        (
            "--obfuscation",
            "Encoded and hidden data: what was decoded out of which message, and payloads that are no known protocol.",
        ),
        (
            "--overview",
            "The capture at a glance: what it is, its hosts and their roles, the gravest findings, where to look next.",
        ),
        (
            "--arp",
            "ARP: which card answers for which address, poisoning, sweeps, addresses that nobody has.",
        ),
        ("--beacon", "Beacons: regular check-ins with hosts outside, by HTTP, TLS, DNS or any port, with their rhythm."),
        ("--certificates", "TLS certificates: who showed which to whom, and what is wrong with them."),
        ("--creds", "Credentials in clear text or open to guessing, from every protocol pcapper reads, with the server's answer to them."),
        (
            "--compromised",
            "Hosts that look compromised and what speaks for it, in order of time, with the servers behind it, file hashes and accounts.",
        ),
        (
            "--secrets",
            "Web tokens, forged ones among them, private keys, and texts behind Base64, hex or URL encoding.",
        ),
        (
            "--dhcp",
            "DHCP: who got which address, name and settings from which server, and what abuses it.",
        ),
        ("--dns", "DNS: who asked whom for what, answers and failures, zone transfers, tunnels, poisoned answers."),
        (
            "--dnsqueries",
            "Every DNS lookup (DNS, LLMNR, mDNS) with its answer: client, server, name, type, answers or error, each once with its "
            "count; -v lists every query with packet number, ID and response time. Works with -ip, -summarize, -vt and the exports.",
        ),
        (
            "--domain",
            "Active Directory: domains, controllers, computers, accounts and their logons, policies fetched.",
        ),
        ("--exfil", "Data that left: large transfers to hosts outside, over what, how fast, and what they carried."),
        (
            "--files",
            "Files carried by HTTP, SMB, FTP, TFTP, mail, NFS and OT protocols, with type, size and hash (filters: -ip, -name, "
            "-port, -search, -exe; actions: -extract, -view, -hash, -raw).",
        ),
        ("--ftp", "FTP: sessions with account and outcome, transfers, commands and what the server made of them."),
        (
            "--health",
            (
        "Health of the network: segments lost and on which side, waiting times of the servers, full buffers, cycles of plant "
        "traffic, forged segments."
    ),
        ),
        (
            "--hostdetails",
            "All about one host (-ip or -name): identity, addresses, what it serves and uses, findings, files, fingerprints; filters "
            "-port and -search.",
        ),
        (
            "--hostnames",
            "Host names and their addresses, from DNS, DHCP, NetBIOS, TLS, HTTP, SMB, OT protocols and others (filters: -ip, -name, "
            "-port, -search).",
        ),
        (
            "--http",
            "HTTP: sites, programs, answers, uploads and downloads, attacks on web servers (filters: -ip, -name, -port, -search).",
        ),
        (
            "--webrequests",
            "Web requests with their answers: an overview, or with -ip those of one host in full (-host: headers and body; filters: "
            "-post, -high, -search).",
        ),
        (
            "--aim",
            "AIM and ICQ: who wrote what to whom, logons, files sent.",
        ),
        ("--icmp", "ICMP: pings, routes traced, errors by cause, redirects, sweeps, tunnels."),
        (
            "--ip",
            "The IP addresses seen with a MAC address (-mac; without it, every pair).",
        ),
        ("--ips", "IP addresses: roles, names, systems, who talks to whom and how much (--ip-geo adds country and network)."),
        (
            "--mac",
            "The MAC addresses seen with an IP address (-ip; without it, every pair).",
        ),
        (
            "--kerberos",
            "Kerberos: which account asked which controller for which ticket and got it, failures, encryption, roasting, guessing.",
        ),
        (
            "--ldap",
            "LDAP: logons with their outcome, what was searched for in the directory and what was changed.",
        ),
        ("--netbios", "NetBIOS: names, groups and roles of Windows hosts, name conflicts, answers for names of others."),
        (
            "--nfs",
            "NFS: exports, mounts and files with the server's answer, and who claims to be whom.",
        ),
        ("--ntlm", "NTLM: who logged on where, with which account, version and outcome."),
        ("--protocols", "Protocols by packets, bytes and hosts, who speaks which to whom, and the report that reads each."),
        (
            "--routing",
            "Routing protocols (OSPF, IS-IS, BGP, RIP, EIGRP, VRRP, HSRP): routers, neighbours, routes, who is the gateway.",
        ),
        ("--rdp", "Remote Desktop: sessions with client, account, security and outcome."),
        ("--services", "Services: which ports answered, with product and clients, and which are open to the internet."),
        ("--sizes", "Packet sizes: their distribution by direction and protocol."),
        ("--smb", "SMB: sessions, shares and files with the server's answer, signing, old versions, exploits."),
        ("--ssh", "SSH: sessions with versions, algorithms and host keys, logon attempts, volume."),
        ("--strings", "Readable text in the traffic, by conversation: names, links, paths, addresses, messages."),
        (
            "--syslog",
            "Syslog: devices, their messages by severity and program, logons they report.",
        ),
        (
            "--snmp",
            "SNMP: agents and what they say they are, what was read and set by whom, traps, versions.",
        ),
        (
            "--email",
            "Mail over SMTP, POP3 and IMAP: messages and whether the server took them, files with hashes, links, logons, forged senders.",
        ),
        (
            "--scan",
            "Scans: who looked for hosts, ports or systems, how, and what was found open.",
        ),
        ("--rpc", "DCE/RPC: who called which interface, services and tasks created, replication, forced logons."),
        ("--tcp", "TCP: who connects to whom on which port, refused and unanswered connections."),
        (
            "--teamviewer",
            "TeamViewer: hosts that run it, its servers, sessions.",
        ),
        (
            "--telnet",
            "Telnet: sessions with logon and outcome, commands typed, banners.",
        ),
        ("--threats", "The findings of all reports in one list, worst first."),
        (
            "--mitre",
            "The findings of all reports by ATT&CK tactic and technique (Enterprise and ICS), with who did it and to whom.",
        ),
        (
            "--suricata",
            "Run a local Suricata over the capture and show its alerts among the findings.",
        ),
        ("--quic", "QUIC: connections with version, server name and application."),
        (
            "--qos",
            "QoS: which DSCP, VLAN and Wi-Fi priorities are in use, by whom, and whether the network changes them.",
        ),
        (
            "--wlan",
            "Wi-Fi: networks and their protection, stations, handshakes, refused logons, deauthentication, twins of an access point.",
        ),
        ("--http2", "HTTP/2 in clear text: connections, upgrades, requests."),
        ("--encrypted-dns", "DNS over HTTPS, TLS and QUIC: who asks which server past the network's own."),
        ("--ntp", "NTP: time servers with stratum and source, clocks that are off, monlist and other abuse."),
        (
            "--ssdp",
            "SSDP/UPnP: devices and what they are, who searches for what, and its abuse.",
        ),
        (
            "--socks",
            "SOCKS: proxies and their clients, each connection with its target and outcome, hosts that dialled out to serve as a proxy.",
        ),
        (
            "--vpn",
            "VPNs and tunnels: IPsec, OpenVPN, WireGuard, PPTP, L2TP, GRE and others; who to whom, encrypted or not.",
        ),
        (
            "--timeline",
            "What one host did and what was done to it, in time order, with the findings that name it (needs -ip).",
        ),
        (
            "--tls",
            "TLS: server names, versions, ciphers, fingerprints, sessions refused (also --tlsm; filters: -ip, -name, -port, -search).",
        ),
        ("--udp", "UDP: who sends what to whom on which port, services without an answer, amplification."),
        ("--vlan", "VLANs: who sends in which, trunks, tags within tags."),
        ("--vnc", "VNC: sessions with security type, outcome, desktop name; repeaters."),
        ("--sip", "Same as --voip."),
        (
            "--voip",
            (
        "Calls over IP (SIP, Skinny, MGCP, MEGACO, IAX2, H.323; also --sip): who called whom and how it ended, registrations, "
        "sound, keys pressed, guessed extensions and passwords."
    ),
        ),
        ("--winrm", "WinRM: sessions with account, client, server and outcome, and commands where they are in clear."),
        (
            "--wmi",
            "WMI: programs started on other computers with command, result and what followed; services, registry, event subscriptions; "
            "what was asked for (also --wmic).",
        ),
        ("--wmic", "Same as --wmi."),
        ("--powershell", "PowerShell: scripts and command lines the traffic carried, and remoting sessions."),
        (
            "--malware",
            "Malware: programs and scripts that came in, hidden ones among them, commands, gates of exploit kits.",
        ),
        (
            "--streams",
            "TCP streams: ends, state, duration, volume (-id N: one packet by packet; -established, -view, -port, -search).",
        ),
        ("--ctf", "CTF flags: candidates in payloads and files, decoded through the usual encodings."),
        ("--ioc", "Your own indicators (--ioc-file) in the capture: addresses, names, links, hashes; who, when, how often."),
        (
            "--pcapmeta",
            "The capture file itself: hashes, damage, drops, cut packets, times, how it was made, interfaces, session keys.",
        ),
    ]
    it_entries: list[tuple[str, dict[str, object]]] = [
        (
            flag,
            {
                "action": "store_true",
                "help": help_text,
                **(
                    {"dest": "ip_lookup"}
                    if flag == "--ip"
                    else {"dest": "mac_lookup"}
                    if flag == "--mac"
                    else {}
                ),
            },
        )
        for flag, help_text in it_flags
    ]
    it_entries.extend(
        [
            (
                "--suricata-config",
                {
                    "metavar": "PATH",
                    "help": "With --suricata: path of suricata.yaml.",
                },
            ),
            (
                "--suricata-eve-types",
                {
                    "metavar": "LIST",
                    "help": "With --suricata: which kinds of eve events to read, separated by commas (alert,dns,http,tls,fileinfo,anomaly).",
                },
            ),
            (
                "--suricata-only-sid",
                {
                    "metavar": "LIST",
                    "help": "With --suricata: only these signature numbers, separated by commas.",
                },
            ),
            (
                "--suricata-rules",
                {
                    "metavar": "PATH",
                    "help": "With --suricata: path of a rules file.",
                },
            ),
            (
                "--suricata-strict",
                {
                    "action": "store_true",
                    "help": "With --suricata: end with an error when Suricata does.",
                },
            ),
            (
                "--suricata-suppress-sid",
                {
                    "metavar": "LIST",
                    "help": "With --suricata: without these signature numbers, separated by commas.",
                },
            ),
        ]
    )
    for flag, kwargs in sorted(it_entries, key=lambda item: item[0]):
        it_group.add_argument(flag, **kwargs)
    it_group.add_argument(
        "--tlsm",
        dest="tls",
        action="store_true",
        help="Same as --tls.",
    )

    ics_group = parser.add_argument_group("OT/ICS/INDUSTRIAL FUNCTIONS")
    ics_flags = _ICS_FLAGS
    ics_entries: list[tuple[str, dict[str, object]]] = [
        (flag, {"action": "store_true", "help": help_text})
        for flag, help_text in ics_flags
    ]
    ics_entries.extend(
        [
            (
                "--ot-commands-config",
                {
                    "help": "With --ot-commands: JSON or YAML file with words of your own that make a request a change.",
                },
            ),
            (
                "--ot-commands-sessions",
                {
                    "type": int,
                    "default": 10,
                    "help": "With --ot-commands: how many pairs of client and device are listed (default: 10).",
                },
            ),
        ]
    )
    for flag, kwargs in sorted(ics_entries, key=lambda item: item[0]):
        ics_group.add_argument(flag, **kwargs)
    if plugins is None:
        plugins = []
    for spec in sorted(plugins, key=lambda item: item.flag):
        group = it_group if spec.group == "it" else ics_group
        group.add_argument(
            spec.flag,
            dest=spec.dest(),
            action="store_true",
            help=spec.help,
        )
    return parser


_HELP_BAR = "=" * 72


def _normalize_cli_option_token(token: str) -> str | None:
    if not token.startswith("-"):
        return None
    if token.startswith("--"):
        return token.split("=", 1)[0]
    return token


def _action_takes_value(action: argparse.Action) -> bool:
    if isinstance(
        action,
        (
            argparse._StoreTrueAction,  # type: ignore[attr-defined]
            argparse._StoreFalseAction,  # type: ignore[attr-defined]
            argparse._HelpAction,  # type: ignore[attr-defined]
            argparse._CountAction,  # type: ignore[attr-defined]
        ),
    ):
        return False
    return action.nargs != 0


def _format_action_usage(action: argparse.Action) -> str:
    option_text = (
        ", ".join(action.option_strings) if action.option_strings else action.dest
    )
    if not _action_takes_value(action):
        return option_text
    metavar = action.metavar
    if isinstance(metavar, tuple):
        metavar_text = " ".join(str(v) for v in metavar)
    elif metavar:
        metavar_text = str(metavar)
    else:
        metavar_text = str(action.dest).upper()
    return f"{option_text} {metavar_text}"


def _collect_related_help_actions(
    parser: argparse.ArgumentParser,
    target_flag: str,
    target_action: argparse.Action,
) -> list[argparse.Action]:
    related: list[argparse.Action] = []
    seen: set[tuple[str, ...]] = set()
    target_text = target_flag.lower()
    for action in getattr(parser, "_actions", []):
        if not action.option_strings or action is target_action:
            continue
        help_text = str(getattr(action, "help", "") or "").lower()
        if target_text not in help_text:
            continue
        key = tuple(action.option_strings)
        if key in seen:
            continue
        seen.add(key)
        related.append(action)
    related.sort(key=lambda item: item.option_strings[0] if item.option_strings else "")
    return related


def _hc(text: str, *codes: str) -> str:
    """Wrap text in ANSI codes when help coloring is enabled, else return as-is."""
    if not codes or not _help_color_enabled():
        return text
    return f"{''.join(codes)}{text}{ANSI_RESET}"


def _print_contextual_function_help(
    parser: argparse.ArgumentParser,
    target_flags: list[str],
) -> None:
    option_actions = dict(getattr(parser, "_option_string_actions", {}))
    bar = _hc(_HELP_BAR, ANSI_DIM)
    print(bar)
    print(_hc("PCAPPER FUNCTION HELP MODE", ANSI_BOLD, ANSI_CYAN))
    print(bar)
    print("Showing focused help for the requested flags.")
    print(f"Use `{_hc('pcapper -h', ANSI_BOLD, ANSI_GREEN)}` for full global help.")
    for idx, flag in enumerate(target_flags, start=1):
        action = option_actions.get(flag)
        if action is None:
            continue
        if idx > 1:
            print(bar)
        flag_c = _hc(flag, ANSI_BOLD, ANSI_GREEN)
        print(f"{_hc('Function:', ANSI_BOLD, ANSI_CYAN)} {flag_c}")
        description = str(getattr(action, "help", "") or "").strip()
        if description:
            print(f"{_hc('Description:', ANSI_BOLD)} {description}")
        if flag == "--decode":
            usage_line = f"pcapper {_hc('--decode', ANSI_BOLD, ANSI_GREEN)} {_hc('INPUT', ANSI_YELLOW)}"
        else:
            usage_line = (
                f"pcapper {_hc('<target>', ANSI_YELLOW)} {flag_c} "
                f"{_hc('[function options]', ANSI_DIM)}"
            )
        print(f"{_hc('Usage:', ANSI_BOLD)} {usage_line}")
        related = _collect_related_help_actions(parser, flag, action)
        if related:
            print(_hc("Related options:", ANSI_BOLD, ANSI_CYAN))
            for rel_action in related:
                usage = _format_action_usage(rel_action)
                rel_help = str(getattr(rel_action, "help", "") or "").strip()
                # Pad on the uncolored text so columns align, then colorize.
                pad = max(0, 30 - len(usage))
                usage_c = _hc(usage, ANSI_BOLD, ANSI_GREEN)
                if rel_help:
                    print(f"  {usage_c}{' ' * pad} {rel_help}")
                else:
                    print(f"  {usage_c}")
        else:
            print(f"{_hc('Related options:', ANSI_BOLD, ANSI_CYAN)} (none)")
    print(bar)


def _handle_help_request(
    parser: argparse.ArgumentParser,
    plugins: list[PluginSpec],
    argv: list[str],
) -> bool:
    help_requested = any(token in {"-h", "--help"} for token in argv)
    if not help_requested:
        return False

    flag_map = _builtin_flag_map()
    function_flags = set(flag_map.keys())
    function_flags.update(spec.flag for spec in plugins)
    seen_targets: set[str] = set()
    target_flags: list[str] = []
    for token in argv:
        normalized = _normalize_cli_option_token(token)
        if not normalized or normalized in {"-h", "--help"}:
            continue
        if normalized not in function_flags:
            continue
        if normalized in seen_targets:
            continue
        seen_targets.add(normalized)
        target_flags.append(normalized)

    if target_flags:
        _print_contextual_function_help(parser, target_flags)
    else:
        parser.print_help()
    return True


def _stamp_rollup(merged: object, count: int) -> object:
    """Name a merged summary after its capture count ("all captures (n)")."""
    path = getattr(merged, "path", None)
    if path is not None and str(getattr(path, "name", path)).startswith("ALL_PCAPS"):
        try:
            _rollup_set(merged, "path", rollup_path(count))
        except Exception:  # noqa: BLE001 - the plain name still renders
            pass
    return merged


def _finish_baselines(
    parts: list[CaptureParts],
    *,
    baseline_out: str | None,
    baseline_ref: str | None,
    summarize: bool,
    case_dir: Path | None,
    resolve,
    fast: bool,
    config: object,
    filtered: bool,
) -> tuple[list[str], list[BaselineDelta]]:
    """Writes and compares the run's baselines: one of each capture, or with
    -summarize one of all together. Returns the reports and the differences."""
    reports: list[str] = []
    deltas: list[BaselineDelta] = []
    groups = [parts] if (summarize and len(parts) > 1) else [[p] for p in parts]

    reference = None
    if baseline_ref:
        ref_path = resolve(Path(baseline_ref).expanduser())
        try:
            if not ref_path.exists():
                raise ValueError(f"there is no file {ref_path}")
            if is_baseline_file(ref_path):
                reference = load_baseline(ref_path)
            else:
                ref_parts = collect_capture_parts(ref_path, fast=fast, config=config)
                reference = build_baseline_from_parts(__version__, [ref_parts])
                if filtered:
                    reference.notes.append(f"{ref_path.name} was read whole; --bpf, --time-start and --time-end limit the other capture only.")
        except Exception as exc:  # noqa: BLE001 - reported, the run stands
            _print_error(f"--baseline-diff: {exc}.")
            if baseline_out is None:
                return reports, deltas

    explicit = Path(baseline_out).expanduser() if baseline_out else None
    if explicit is not None and len(groups) > 1 and explicit.suffix.lower() == ".json":
        _print_error(f"--baseline {baseline_out} is one file for {len(groups)} captures: name a directory, or add -summarize for one baseline of all.")
        baseline_out = None

    for group in groups:
        snapshot = build_baseline_from_parts(__version__, group)
        if baseline_out is not None:
            name = baseline_file_name([p.path for p in group])
            if explicit is None:
                target = (case_dir / name) if case_dir else (group[0].path.parent / name)
            else:
                target = resolve(explicit)
                if target.is_dir() or len(groups) > 1 or not target.suffix:
                    target = target / name
            try:
                restrict_dir_permissions(target.parent)
                _warn_output_path(target.parent)
                write_baseline(snapshot, target)
            except Exception as exc:  # noqa: BLE001
                _print_error(f"--baseline: {target} can't be written: {exc}")
                target = None
            reports.append(render_baseline_profile(snapshot, saved_to=target))
        if reference is not None:
            deltas.append(compare_baseline(snapshot, reference))
            reports.append(render_baseline_delta(deltas[-1]))
    return reports, deltas


def _analyze_paths(
    paths: list[Path],
    protocol_limit: int,
    show_base: bool,
    show_status: bool,
    search_query: str | None,
    search_case: bool,
    show_vlan: bool,
    show_icmp: bool,
    show_dns: bool,
    dns_vt: bool,
    ip_geo: bool,
    show_http: bool,
    show_webrequests: bool,
    webrequests_post_only: bool,
    webrequests_high_only: bool,
    webrequests_host_view: bool,
    show_ftp: bool,
    show_aim: bool,
    show_tls: bool,
    show_ssh: bool,
    show_rdp: bool,
    show_telnet: bool,
    show_vnc: bool,
    show_voip: bool,
    show_teamviewer: bool,
    show_winrm: bool,
    show_wmi: bool,
    show_powershell: bool,
    show_malware: bool,
    show_syslog: bool,
    show_snmp: bool,
    show_email: bool,
    show_rpc: bool,
    show_tcp: bool,
    show_udp: bool,
    show_exfil: bool,
    show_sizes: bool,
    show_ips: bool,
    show_ip_lookup: bool,
    show_mac_lookup: bool,
    show_beacon: bool,
    show_scan: bool,
    show_threats: bool,
    show_mitre: bool,
    show_suricata: bool,
    suricata_rules: Path | None,
    suricata_config: Path | None,
    suricata_eve_types: set[str] | None,
    suricata_suppress_sid: set[str] | None,
    suricata_only_sid: set[str] | None,
    suricata_strict: bool,
    show_files: bool,
    files_executable_only: bool,
    show_overview: bool,
    show_protocols: bool,
    show_routing: bool,
    show_services: bool,
    show_smb: bool,
    show_nfs: bool,
    show_strings: bool,
    show_creds: bool,
    show_secrets_scan: bool,
    show_certificates: bool,
    show_health: bool,
    show_compromised: bool,
    show_hostnames: bool,
    hostname_name: str | None,
    show_hostdetails: bool,
    show_timeline: bool,
    timeline_ip: str | None,
    lookup_mac: str | None,
    timeline_bins: int,
    timeline_categories: set[str] | None,
    timeline_categories_invert: bool,
    show_ntlm: bool,
    show_netbios: bool,
    show_arp: bool,
    show_modbus: bool,
    show_dnp3: bool,
    show_iec104: bool,
    show_bacnet: bool,
    show_enip: bool,
    show_profinet: bool,
    show_s7: bool,
    show_opc: bool,
    show_ethercat: bool,
    show_fins: bool,
    show_crimson: bool,
    show_pcworx: bool,
    show_melsec: bool,
    show_cip: bool,
    show_codesys: bool,
    show_niagara: bool,
    show_mms: bool,
    show_srtp: bool,
    show_df1: bool,
    show_pccc: bool,
    show_csp: bool,
    show_modicon: bool,
    show_yokogawa: bool,
    show_honeywell: bool,
    show_mqtt: bool,
    show_coap: bool,
    show_hart: bool,
    show_prconos: bool,
    show_iccp: bool,
    show_control_loop: bool,
    show_safety: bool,
    verbose: bool,
    extract_name: str | None,
    view_name: str | None,
    view_raw: bool,
    hash_name: str | None,
    packet_index: int | None,
    show_domain: bool,
    show_ldap: bool,
    show_kerberos: bool,
    ordered_steps: list[str],
    summarize: bool,
    show_dhcp: bool = False,
    show_quic: bool = False,
    show_qos: bool = False,
    show_wlan: bool = False,
    show_http2: bool = False,
    show_encrypted_dns: bool = False,
    show_ntp: bool = False,
    show_ssdp: bool = False,
    show_socks: bool = False,
    show_vpn: bool = False,
    show_goose: bool = False,
    show_sv: bool = False,
    show_lldp: bool = False,
    show_ptp: bool = False,
    show_synchrophasor: bool = False,
    show_bsap: bool = False,
    show_genisys: bool = False,
    show_opc_classic: bool = False,
    show_streams: bool = False,
    stream_id: str | None = None,
    stream_search: str | None = None,
    stream_port: int | None = None,
    streams_established: bool = False,
    streams_full: bool = False,
    show_carve: bool = False,
    carve_out: Path | None = None,
    voip_out: Path | None = None,
    carve_limit: int = 100,
    carve_max_bytes: int = 2 * 1024 * 1024,
    carve_stream_bytes: int = 8 * 1024 * 1024,
    show_obfuscation: bool = False,
    show_ctf: bool = False,
    show_ioc: bool = False,
    ioc_file: str | None = None,
    show_pcapmeta: bool = False,
    show_ot_commands: bool = False,
    show_ot_commands_fast: bool = False,
    ot_commands_config: OtControlConfig | None = None,
    ot_commands_sessions_limit: int = 10,
    show_iec101_103: bool = False,
    bpf: str | None = None,
    time_start: float | None = None,
    time_end: float | None = None,
    export_json_path: Path | None = None,
    export_csv_path: Path | None = None,
    export_sqlite_path: Path | None = None,
    case_dir: Path | None = None,
    log_config: LogConfig | None = None,
    plugins: list[PluginSpec] | None = None,
    ruleset: list[Rule] | None = None,
    baseline_out: str | None = None,
    baseline_ref: str | None = None,
    baseline_fast: bool = False,
    decrypt_config: DecryptConfig | None = None,
    correlate_requested: bool = False,
    correlate_min: int = 2,
    auto_decode_enabled: bool = True,
    jobs: int | None = 1,
    split: int = 1,
    _window: object = None,
) -> int:
    # Every argument, to re-enter this function for one --split window
    # (_window: the window this process analyses).
    _call_args = dict(locals())
    if not paths:
        return 1
    sharedpass.set_jobs(jobs)

    # Keep single-pcap behavior identical with/without -summarize.
    # Rollup rendering is only meaningful when multiple pcaps are supplied.
    summarize_rollups = summarize and len(paths) > 1
    if summarize_rollups:
        starts = {str(p): capture_start_time(p) for p in paths}
        paths = sorted(paths, key=lambda p: (starts[str(p)] is None, starts[str(p)] or 0.0, Path(p).name))
    # --baseline, --baseline-diff and --correlate alone print their own report,
    # not the capture summary a bare run falls back to.
    baseline_requested = baseline_out is not None or bool(baseline_ref)
    render_base_summary = show_base or (len(ordered_steps) == 0 and not baseline_requested and not correlate_requested)
    base_rollups = []
    rollups: dict[str, list[object]] = {}
    baseline_parts: list[CaptureParts] = []
    exported: dict[Path, dict[str, object]] = {}
    appearances: list[Appearance] = []
    rules_rollups: list[object] = []
    decrypt_rollups: list[DecryptSummary] = []
    # Steps that internally fan out into many other analyzers; preloading the
    # packet list once avoids dozens of redundant pcap re-reads even when only
    # a single such step is requested.
    fan_out_steps = {
        "overview",
        "hostdetails",
        "files",
        "ctf",
        "threats",
        "compromised",
        "timeline",
        "mitre",
    }
    if not show_ot_commands_fast:
        fan_out_steps.add("ot_commands")
    use_packets = (
        len(ordered_steps) > 1
        or (render_base_summary and len(ordered_steps) > 0)
        or any(step in fan_out_steps for step in ordered_steps)
    )
    multi_export = len(paths) > 1 and not summarize
    plugin_lookup = plugin_map(plugins or [])
    suricata_strict_failures = 0
    failed_steps: list[str] = []
    suricata_scans = 0

    if case_dir:
        restrict_dir_permissions(case_dir)
        _warn_output_path(case_dir)

    def _render_packet(path: Path, index: int, packets: list[object] | None) -> None:
        if index <= 0:
            _print_error("--packet must be a positive integer.")
            return

        pkt = None
        if packets is not None:
            pkt = next((item for position, item in enumerate(packets, 1) if frame_number(item, position) == index), None)
            if pkt is None:
                filtered = _has_packet_filters(bpf, time_start, time_end)
                _print_error(f"Packet {index} is not {'among those the filter lets through' if filtered else 'in the capture'}.")
                return
        else:
            # Planned with the run's other analyses: from disk, taken from
            # the run's one read rather than a read of its own.
            pkt = analyze_packet_at(path, index, show_status=step_status)
            if pkt is None:
                _print_error(f"Packet {index} not found in capture.")
                return

        print(render_packet(pkt, index, path.name, as_text=view_raw))
        print()

    def _resolve_export_path(base: Path, pcap_path: Path, suffix: str) -> Path:
        if case_dir and not base.is_absolute():
            base = case_dir / base
        if base.suffix:
            if multi_export:
                out_dir = base.parent / base.stem
                restrict_dir_permissions(out_dir)
                _warn_output_path(out_dir)
                return out_dir / f"{pcap_path.stem}{base.suffix}"
            _warn_output_path(base.parent)
            return base
        out_dir = base
        restrict_dir_permissions(out_dir)
        _warn_output_path(out_dir)
        return out_dir / f"{pcap_path.stem}.{suffix}"

    def _export(summaries: dict[str, object], path: Path) -> None:
        bundle = ExportBundle(path=path, summaries=summaries, limited_to=limited_to)
        for target, write, suffix in ((export_json_path, export_json, "json"), (export_csv_path, export_csv, "csv"), (export_sqlite_path, export_sqlite, "sqlite")):
            if target:
                write(bundle, _resolve_export_path(target, path, suffix))

    def _resolve_misc_path(path: Path) -> Path:
        if case_dir and not path.is_absolute():
            return case_dir / path
        return path

    def _valid_ip_text(value: str | None) -> str | None:
        text = str(value or "").strip()
        if not text:
            return None
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            return None

    def _discover_hostdetails_targets(
        pcap_path: Path,
        *,
        target_ip_value: str | None,
        hostname_value: str | None,
        port_value: int | None,
        search_value: str | None,
        step_status: bool,
    ) -> list[str]:
        explicit_ip = _valid_ip_text(target_ip_value)
        if explicit_ip:
            return [explicit_ip]

        candidates: set[str] = set()
        has_name = bool(str(hostname_value or "").strip())
        has_search = bool(str(search_value or "").strip())
        has_port = isinstance(port_value, int) and port_value > 0

        if has_name or has_search:
            hostname_summary = analyze_hostname(
                pcap_path,
                None,
                show_status=False,
                hostname_query=hostname_value,
                port_filter=port_value,
                search_query=search_value,
            )
            for finding in getattr(hostname_summary, "findings", []) or []:
                mapped = _valid_ip_text(getattr(finding, "mapped_ip", None))
                if mapped:
                    candidates.add(mapped)

        if has_port:
            ips_summary = analyze_ips(pcap_path, show_status=False)
            for conv in getattr(ips_summary, "conversations", []) or []:
                ports = set(getattr(conv, "ports", []) or [])
                if port_value in ports:
                    src_ip = _valid_ip_text(getattr(conv, "src", None))
                    dst_ip = _valid_ip_text(getattr(conv, "dst", None))
                    if src_ip:
                        candidates.add(src_ip)
                    if dst_ip:
                        candidates.add(dst_ip)

        # Keep deterministic ordering for stable output.
        return sorted(candidates)

    requested_steps = set(ordered_steps)
    ip_scope_requested = bool(
        timeline_ip and (requested_steps - _OWN_IP_STEPS - _WHOLE_FILE_STEPS or render_base_summary or baseline_requested or correlate_requested)
    )

    def _set_limit(step: str = "") -> None:
        """Have the titles to come say what the reports are limited to."""
        address = timeline_ip if ip_scope_requested and step not in _OWN_IP_STEPS else None
        set_report_limit("" if step in _WHOLE_FILE_STEPS else _limit_text(address, bpf, time_start, time_end))

    _set_limit()
    limited_to = _limit_text(timeline_ip if ip_scope_requested else None, bpf, time_start, time_end)
    unlimited = [_primary_flag_for_step(step) for step in ordered_steps if step in _WHOLE_FILE_STEPS] + (["--decrypt"] if decrypt_config else [])
    if unlimited and limited_to:
        names = list(dict.fromkeys(unlimited))
        print(f"[pcapper] NOTE: {' and '.join(names)} {'reads' if len(names) == 1 else 'read'} the whole file; -ip, --bpf and a window of time "
              "don't change that.", file=sys.stderr)

    plan_shapes: dict[str, tuple[int, bool, bool]] = {}
    # What an analysis costs (bar weights; --jobs balances workers by it).
    progress.set_analysis_weigher(_analysis_cost)

    def _plan_shape(path: Path, roots: list[tuple[object, tuple, dict]]) -> tuple[int, bool, bool]:
        """How many analyses ``roots`` start (each once), whether any of
        them reports the capture's hashes, and whether every one that reads
        the capture reads lite records -- from the shared pass's dry run.
        It sees an empty packet view, so the answer depends on the roots
        (fixed for the run) only: one dry run per run, not per capture."""
        if not roots:
            return 0, False, False
        signature = repr([(getattr(f, "__qualname__", f), a, sorted(k.items())) for f, a, k in roots])
        cached = plan_shapes.get(signature)
        if cached is not None:
            return cached
        requests = pcap_cache._HASH_PLAN_REQUESTS
        lite_only = False
        try:
            plan = sharedpass.discover(path, roots)
            planned = len(plan.keys)
            lite_only = any(read == "lite" for read in plan.reads) and all(
                read != "packets" for read in plan.reads
            )
        except Exception:  # noqa: BLE001 - no plan: each analysis reads as before
            planned = 0
        shape = (planned, pcap_cache._HASH_PLAN_REQUESTS != requests, lite_only)
        plan_shapes[signature] = shape
        return shape

    def _run_plan_roots(steps: list[str]) -> list[tuple[object, tuple, dict]]:
        """Every analysis the requested steps start, called exactly as the step
        loop calls it (the same memo key): the roots of one plan -- one shared
        read -- for the whole run over a capture read from disk, and the count
        that says whether a run reads the capture more than once. Steps whose
        analyses are unsafe to dry-run (lookups, Suricata, carving, stream and
        file exports) are left to their own reads; a root whose own call cannot
        be keyed still plans the analyses it starts."""
        roots: list[tuple[object, tuple, dict]] = []
        filters = {"target_ip": timeline_ip, "hostname_query": hostname_name,
                   "port_filter": stream_port, "search_query": stream_search}
        for step in steps:
            names = _SIMPLE_STEP_ANALYZERS.get(step)
            if names:
                roots += [(globals()[n], (), {}) for n in names if hasattr(globals().get(n), "__wrapped__")]
                continue
            spec = OT_EXTRA_BY_STEP.get(step)
            if spec is not None:
                roots.append((spec.analyzer(), (), {}))
            elif step == "dns":
                roots.append((analyze_dns, (), {"vt_lookup": dns_vt}))
            elif step == "dnsqueries":
                roots.append((analyze_dns_queries, (), {"vt_lookup": dns_vt}))
            elif step == "http":
                roots.append((analyze_http, (), {"vt_lookup": dns_vt, **filters}))
            elif step == "tls":
                roots.append((analyze_tls, (), {"vt_lookup": dns_vt, **filters}))
            elif step == "webrequests":
                roots.append((analyze_webrequests, (timeline_ip if timeline_ip else None,), {
                    "post_only": webrequests_post_only, "high_only": webrequests_high_only,
                    "search_query": stream_search, "vt_lookup": dns_vt}))
            elif step == "ips":
                roots.append((analyze_ips, (), {"geo_lookup": ip_geo}))
            elif step == "services":
                roots.append((analyze_services, (), {"filter_ip": timeline_ip}))
            elif step == "qos":
                roots.append((analyze_qos, (), {"filter_ip": timeline_ip}))
            elif step == "hostnames":
                roots.append((analyze_hostname, (timeline_ip,), {
                    "hostname_query": hostname_name, "port_filter": stream_port, "search_query": stream_search}))
            elif step == "threats":
                roots.append((analyze_threats, (), {"vt_lookup": dns_vt}))
            elif step == "compromised":
                roots.append((analyze_compromised, (), {"vt_lookup": dns_vt}))
            elif step == "overview":
                roots.append((analyze_overview, (), {"vt_lookup": dns_vt}))
            elif step == "ot_commands":
                roots.append((analyze_ot_commands, (), {"fast": show_ot_commands_fast, "config": ot_commands_config}))
            elif step == "mitre":
                roots.append((analyze_mitre, (), {"ioc_file": Path(ioc_file).expanduser() if ioc_file else None}))
            elif step == "files":
                # Exactly the step's call, extraction included: over a dry
                # run's empty view it extracts nothing (and creates no more
                # than the step would), and the step then extracts nothing
                # twice.
                roots.append((analyze_files, (), {
                    "extract_name": extract_name, "output_dir": (case_dir / "files") if case_dir else None,
                    "view_name": view_name, "view_raw": view_raw, "hash_name": hash_name,
                    "include_x509": bool(verbose or files_executable_only),
                    "filter_ip": timeline_ip, "hostname_query": hostname_name, "port_filter": stream_port,
                    "search_query": stream_search, "executable_only": files_executable_only}))
            elif step == "timeline" and timeline_ip:
                roots.append((analyze_timeline, (timeline_ip,), {
                    "timeline_bins": timeline_bins,
                    "categories": timeline_categories, "invert_categories": timeline_categories_invert,
                    "vt_lookup": dns_vt}))
            elif step == "hostdetails" and timeline_ip:
                roots.append((analyze_hostdetails, (timeline_ip,), {
                    "hostname_query": hostname_name, "port_filter": stream_port, "search_query": stream_search}))
            elif step == "search" and search_query:
                roots.append((analyze_search, (search_query,), {"case_sensitive": search_case}))
            elif step == "packet" and packet_index is not None and packet_index > 0:
                roots.append((analyze_packet_at, (packet_index,), {}))
            elif step == "ip_lookup":
                roots.append((analyze_ip_lookup, (lookup_mac or "",), {}))
            elif step == "mac_lookup":
                roots.append((analyze_mac_lookup, (timeline_ip or "",), {}))
            elif step == "voip" and not (voip_out or case_dir):
                roots.append((analyze_voip, (), {"target_ip": timeline_ip, "output_dir": None}))
            elif step == "ioc" and ioc_file:
                roots.append((analyze_iocs, (Path(ioc_file),), {}))
            elif step == "streams":
                roots.append((analyze_streams, (), {
                    "stream_id": stream_id, "stream_search": stream_search, "streams_full": streams_full,
                    "filter_ip": timeline_ip, "filter_port": stream_port,
                    "established_only": streams_established, "view_content": view_name is not None}))
            elif step == "carve":
                carve_base = (
                    _resolve_misc_path(carve_out)
                    if carve_out
                    else ((case_dir / "carved") if case_dir else Path("carved"))
                )
                roots.append((analyze_carving, (), {
                    "output_dir": carve_base / (path.stem if len(paths) > 1 else ""),
                    "stream_max_bytes": carve_stream_bytes, "carve_max_bytes": carve_max_bytes,
                    "carve_limit": carve_limit}))
        if baseline_requested or correlate_requested:
            # The host inventory a baseline compares and a correlation matches
            # (called before the steps, below).
            roots.append((analyze_hosts, (), {}))
        if baseline_requested:
            roots.append((analyze_services, (), {}))
            roots.append((analyze_ot_commands, (), {"fast": baseline_fast, "config": ot_commands_config}))
            roots.append((analyze_baseline_profile, (), {}))
            if not baseline_fast:
                roots.append((analyze_control_loop, (), {}))
        return roots

    for idx, path in enumerate(paths, start=1):
        progress.capture_begin(path, index=idx, total=len(paths))
        if _window is None:
            note_lite_only = False
            if progress.detail_enabled() and not _has_packet_filters(bpf, time_start, time_end):
                # The plan's dry run (cached for the run) says whether the
                # analyses read lightweight records only, and so whether the
                # capture is streamed without dissecting it whole.
                note_roots = _run_plan_roots(ordered_steps)
                if render_base_summary:
                    note_roots.insert(0, (analyze_pcap, (), {}))
                note_lite_only = _plan_shape(path, note_roots)[2] and _streams_lite_plan(
                    path, use_packets
                )
            _note_large_capture(
                path, split=split, multi_analyzer=use_packets, lite_only=note_lite_only
            )
            if split > 1:
                windows = _split_windows(
                    path,
                    split,
                    ordered_steps=ordered_steps,
                    filtered=_has_packet_filters(bpf, time_start, time_end)
                    or bool(timeline_ip and ip_scope_requested),
                    exclusive_options=bool(
                        packet_index or extract_name or view_name or show_streams or show_carve
                        or decrypt_config or voip_out or baseline_requested or correlate_requested
                        or summarize_rollups or export_json_path or export_csv_path or export_sqlite_path
                    ),
                )
                if windows and _run_split(path, windows, _call_args, failed_steps):
                    pcap_cache.discard_primed(path)
                    if idx < len(paths):
                        print()
                    continue
        packets = None
        meta = None
        step_status = show_status
        export_summaries: dict[str, object] = {}
        _log_event(
            log_config, "pcap_start", path=str(path), index=idx, total=len(paths)
        )
        address = timeline_ip if ip_scope_requested else None
        filtered = bool(address) or _has_packet_filters(bpf, time_start, time_end)

        # Read once: a run that starts more than one analysis -- several steps,
        # a fan-out step, or one step that nests others (--http the file
        # analysis, --tls QUIC and certificates, --ips host names) -- loads the
        # capture into memory when it fits, else computes everything in one
        # shared pass (plan_roots); a single analysis streams it. Hashes the
        # run reports come from that same read.
        plan_roots: list[tuple[object, tuple, dict]] = []
        multi = use_packets
        if not filtered:
            plan_roots = _run_plan_roots(ordered_steps)
            if render_base_summary:
                plan_roots.insert(0, (analyze_pcap, (), {}))
        planned, hashes_wanted, lite_only = _plan_shape(path, plan_roots)
        multi = multi or planned >= 2
        if hashes_wanted or render_base_summary or case_dir or (show_suricata and "suricata" in ordered_steps):
            pcap_cache.want_hashes(path)
        feeding = False
        if show_suricata and "suricata" in ordered_steps:
            # Suricata reads a copy of the run's read of the capture (or of
            # one made for it) instead of the file.
            feeding = start_suricata_feed(path, suricata_rules, suricata_config)
        # So does tshark's stream listing for --decrypt.
        feeding = start_decrypt_feeds(decrypt_config, path) > 0 or feeding
        # A copy waiting on the run's read: that read comes first, even for one
        # analysis (its step may come after the copy's, which would read the
        # capture for the copy and leave the analysis to read it again).
        read_ahead = feeding and planned >= 1
        if progress.bar_active():
            weights, expected = _progress_plan(
                path, ordered_steps,
                read=bool(multi or read_ahead or filtered),
            )
            progress.capture_plan(weights=weights, expected=expected)
        if filtered:
            bpf_status: dict[str, object] = {}
            packets, meta = load_filtered_packets(
                path,
                show_status=show_status,
                bpf=bpf,
                address=address,
                time_start=time_start,
                time_end=time_end,
                bpf_status=bpf_status,
            )
            if bpf and bpf_status.get("used_bpf") is False:
                # load_filtered_packets falls back to the whole capture: say
                # so, or a "--bpf udp" report silently covers every packet.
                print(
                    f"[pcapper] WARNING: BPF filter {bpf!r} could not be applied to {path.name} "
                    f"({bpf_status.get('error', 'unknown error')}); the analysis below covers the whole capture.",
                    file=sys.stderr,
                )
        elif multi and not (lite_only and _streams_lite_plan(path, multi)):
            # Analyses that all read lite records dissect only the packets
            # they need from disk: on a scan-heavy capture holding every
            # packet dissected in memory costs more than the rest of the run
            # (about 70% of a 250,000-packet --creds run was that load), see
            # _streams_lite_plan.
            packets, meta = load_packets_if_allowed(
                path,
                show_status=show_status,
                max_file_override=_memory_file_override(path, multi),
            )
            if packets is not None:
                step_status = show_status

        forced_view_for_path = False
        if packets is not None and not filtered:
            # Share the preloaded, unfiltered packet list with every analyzer
            # via the forced-view hook in get_reader(). This covers analyzers
            # that do not accept packets=/meta= kwargs as well as nested
            # analyzer calls (overview, hostdetails, files, industrial
            # helpers), so chained steps never re-read the pcap from disk.
            set_forced_packet_view(path, packets, meta)
            forced_view_for_path = True
        elif packets is not None:
            # Filtered (-ip, BPF, time window): every analysis -- nested ones too,
            # which take no packets= (the NFS analysis inside --files) -- sees
            # the filtered packets, instead of reading the whole capture again.
            set_forced_packet_view(path, packets, meta)
            forced_view_for_path = True

        if auto_decode_enabled and any(
            step in _AUTO_DECODE_STEPS for step in ordered_steps
        ):
            for detection in auto_decode(path, packets=packets, meta=meta):
                _print_notice(
                    f"Auto decode-as ({path.name}): {detection.describe()}. "
                    f"Pass --no-auto-decode to disable, or --decode-as to force."
                )

        if (multi or read_ahead) and plan_roots and (packets is None or forced_view_for_path):
            # Every analysis of the run in one plan, not one plan per step:
            # too large for memory, in one shared pass (one read); in memory,
            # spread over --jobs processes when that pays (nothing to read).
            sharedpass.run_plan(
                path, plan_roots, show_status=step_status,
                decode_ports=bool(auto_decode_enabled and any(step in _AUTO_DECODE_STEPS for step in ordered_steps)),
                ahead=read_ahead,
            )

        if render_base_summary:
            summary = analyze_pcap(
                path, show_status=step_status, packets=packets, meta=meta
            )
            if summarize_rollups:
                base_rollups.append(summary)
            else:
                print(render_summary(summary, protocol_limit=protocol_limit))
            export_summaries["base"] = summary

        if baseline_requested:
            # Hosts, services, OT commands per pair and the communication
            # profile, collected without printing their reports; each analysis
            # is memoized, so a step also asked for is not run twice.
            parts = collect_capture_parts(
                path, fast=baseline_fast, config=ot_commands_config,
                packets=packets, meta=meta, show_status=step_status,
            )
            for err in parts.errors:
                _print_error(f"Baseline: {err}")
            baseline_parts.append(parts)
        if correlate_requested:
            try:
                appearances.append(appearance(path, show_status=step_status, packets=packets, meta=meta))
            except Exception as exc:  # noqa: BLE001 - the rest of the run stands
                _print_error(f"Correlation: {path.name} could not be read: {exc}")
        # Each step sees its own packets: the reports what every filter left,
        # those for which -ip is a question the packets without that limit,
        # and those about the file all of it.
        views: dict[str, tuple] = {"": (packets, meta, sharedpass.saved_view(path))}
        if filtered and requested_steps & _WHOLE_FILE_STEPS:
            clear_forced_packet_view(path)
            views["whole"] = (None, None, sharedpass.saved_view(path))
        if address and requested_steps & _OWN_IP_STEPS:
            if _has_packet_filters(bpf, time_start, time_end):
                everyone = load_filtered_packets(path, show_status=show_status, bpf=bpf, time_start=time_start, time_end=time_end)
                set_forced_packet_view(path, *everyone)
            else:
                everyone = (None, None)
                clear_forced_packet_view(path)
            views["own"] = (*everyone, sharedpass.saved_view(path))
        sharedpass.restore_view(path, views[""][2])

        def _report(step: str) -> None:
            nonlocal suricata_scans, suricata_strict_failures
            if step == "search" and search_query:
                search_summary = analyze_search(
                    path,
                    search_query,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    case_sensitive=search_case,
                )
                if summarize_rollups:
                    rollups.setdefault("search", []).append(search_summary)
                else:
                    print(render_search_summary(search_summary))
                export_summaries["search"] = search_summary
            elif step == "packet" and packet_index is not None:
                _render_packet(path, packet_index, packets)
            elif step == "vlan" and show_vlan:
                vlan_summary = analyze_vlans(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("vlan", []).append(vlan_summary)
                else:
                    print(render_vlan_summary(vlan_summary))
                export_summaries["vlan"] = vlan_summary
            elif step == "icmp" and show_icmp:
                icmp_summary = analyze_icmp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("icmp", []).append(icmp_summary)
                else:
                    print(render_icmp_summary(icmp_summary, verbose=verbose))
                export_summaries["icmp"] = icmp_summary
            elif step == "dns" and show_dns:
                dns_summary = analyze_dns(
                    path,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    vt_lookup=dns_vt,
                )
                if summarize_rollups:
                    rollups.setdefault("dns", []).append(dns_summary)
                else:
                    print(render_dns_summary(dns_summary, verbose=verbose))
                export_summaries["dns"] = dns_summary
            elif step == "dnsqueries":
                dnsq_summary = analyze_dns_queries(
                    path,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    vt_lookup=dns_vt,
                )
                if summarize_rollups:
                    rollups.setdefault("dnsqueries", []).append(dnsq_summary)
                else:
                    print(render_dnsqueries_summary(dnsq_summary))
                export_summaries["dnsqueries"] = dnsq_summary
            elif step == "http" and show_http:
                http_summary = analyze_http(
                    path,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    vt_lookup=dns_vt,
                    target_ip=timeline_ip,
                    hostname_query=hostname_name,
                    port_filter=stream_port,
                    search_query=stream_search,
                )
                if summarize_rollups:
                    rollups.setdefault("http", []).append(http_summary)
                else:
                    print(render_http_summary(http_summary, verbose=verbose))
                export_summaries["http"] = http_summary
            elif step == "webrequests" and show_webrequests:
                webreq_summary = analyze_webrequests(
                    path,
                    timeline_ip if timeline_ip else None,
                    post_only=webrequests_post_only,
                    high_only=webrequests_high_only,
                    search_query=stream_search,
                    vt_lookup=dns_vt,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("webrequests", []).append(webreq_summary)
                else:
                    webreq_verbose = bool(verbose or webrequests_high_only)
                    webreq_view = (
                        "full"
                        if (
                            webrequests_host_view
                            or webrequests_post_only
                            or webrequests_high_only
                            or bool(stream_search)
                            or bool(timeline_ip)
                        )
                        else "minimal"
                    )
                    print(
                        render_webrequests_summary(
                            webreq_summary, verbose=webreq_verbose, view=webreq_view
                        )
                    )
                export_summaries["webrequests"] = webreq_summary
            elif step == "ftp" and show_ftp:
                ftp_summary = analyze_ftp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ftp", []).append(ftp_summary)
                else:
                    print(render_ftp_summary(ftp_summary))
                export_summaries["ftp"] = ftp_summary
            elif step == "aim" and show_aim:
                aim_summary = analyze_aim(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("aim", []).append(aim_summary)
                else:
                    print(render_aim_summary(aim_summary, verbose=verbose))
                export_summaries["aim"] = aim_summary
            elif step == "tls" and show_tls:
                tls_summary = analyze_tls(
                    path,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    vt_lookup=dns_vt,
                    target_ip=timeline_ip,
                    hostname_query=hostname_name,
                    port_filter=stream_port,
                    search_query=stream_search,
                )
                if summarize_rollups:
                    rollups.setdefault("tls", []).append(tls_summary)
                else:
                    print(render_tls_summary(tls_summary))
                export_summaries["tls"] = tls_summary
            elif step == "ssh" and show_ssh:
                ssh_summary = analyze_ssh(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ssh", []).append(ssh_summary)
                else:
                    print(render_ssh_summary(ssh_summary))
                export_summaries["ssh"] = ssh_summary
            elif step == "rdp" and show_rdp:
                rdp_summary = analyze_rdp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("rdp", []).append(rdp_summary)
                else:
                    print(render_rdp_summary(rdp_summary))
                export_summaries["rdp"] = rdp_summary
            elif step == "telnet" and show_telnet:
                telnet_summary = analyze_telnet(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("telnet", []).append(telnet_summary)
                else:
                    print(render_telnet_summary(telnet_summary))
                export_summaries["telnet"] = telnet_summary
            elif step == "vnc" and show_vnc:
                vnc_summary = analyze_vnc(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("vnc", []).append(vnc_summary)
                else:
                    print(render_vnc_summary(vnc_summary))
                export_summaries["vnc"] = vnc_summary
            elif step == "voip" and show_voip:
                voip_summary = analyze_voip(
                    path,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    target_ip=timeline_ip,
                    output_dir=(
                        _resolve_misc_path(voip_out)
                        if voip_out
                        else ((case_dir / "voip") if case_dir else None)
                    ),
                )
                if summarize_rollups:
                    rollups.setdefault("voip", []).append(voip_summary)
                else:
                    print(render_voip_summary(voip_summary, verbose=verbose))
                export_summaries["voip"] = voip_summary
            elif step == "teamviewer" and show_teamviewer:
                tv_summary = analyze_teamviewer(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("teamviewer", []).append(tv_summary)
                else:
                    print(render_teamviewer_summary(tv_summary))
                export_summaries["teamviewer"] = tv_summary
            elif step == "winrm" and show_winrm:
                winrm_summary = analyze_winrm(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("winrm", []).append(winrm_summary)
                else:
                    print(render_winrm_summary(winrm_summary, verbose=verbose))
                export_summaries["winrm"] = winrm_summary
            elif step == "wmi" and show_wmi:
                wmi_summary = analyze_wmi(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("wmi", []).append(wmi_summary)
                else:
                    print(render_wmi_summary(wmi_summary, verbose=verbose))
                export_summaries["wmi"] = wmi_summary
            elif step == "powershell" and show_powershell:
                ps_summary = analyze_powershell(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("powershell", []).append(ps_summary)
                else:
                    print(render_powershell_summary(ps_summary, verbose=verbose))
                export_summaries["powershell"] = ps_summary
            elif step == "malware" and show_malware:
                malware_summary = analyze_malware(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("malware", []).append(malware_summary)
                else:
                    print(render_malware_summary(malware_summary, verbose=verbose))
                export_summaries["malware"] = malware_summary
            elif step == "syslog" and show_syslog:
                syslog_summary = analyze_syslog(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("syslog", []).append(syslog_summary)
                else:
                    print(render_syslog_summary(syslog_summary))
                export_summaries["syslog"] = syslog_summary
            elif step == "snmp" and show_snmp:
                snmp_summary = analyze_snmp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("snmp", []).append(snmp_summary)
                else:
                    print(render_snmp_summary(snmp_summary))
                export_summaries["snmp"] = snmp_summary
            elif step == "email" and show_email:
                email_summary = analyze_email(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("email", []).append(email_summary)
                else:
                    print(render_email_summary(email_summary, verbose=verbose))
                export_summaries["email"] = email_summary
            elif step == "rpc" and show_rpc:
                rpc_summary = analyze_rpc(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("rpc", []).append(rpc_summary)
                else:
                    print(render_rpc_summary(rpc_summary))
                export_summaries["rpc"] = rpc_summary
            elif step == "tcp" and show_tcp:
                tcp_summary = analyze_tcp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("tcp", []).append(tcp_summary)
                else:
                    print(render_tcp_summary(tcp_summary, verbose=verbose))
                export_summaries["tcp"] = tcp_summary
            elif step == "udp" and show_udp:
                udp_summary = analyze_udp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("udp", []).append(udp_summary)
                else:
                    print(render_udp_summary(udp_summary, verbose=verbose))
                export_summaries["udp"] = udp_summary
            elif step == "exfil" and show_exfil:
                exfil_summary = analyze_exfil(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("exfil", []).append(exfil_summary)
                else:
                    print(render_exfil_summary(exfil_summary))
                export_summaries["exfil"] = exfil_summary
            elif step == "sizes" and show_sizes:
                size_summary = analyze_sizes(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("sizes", []).append(size_summary)
                else:
                    print(render_sizes_summary(size_summary, verbose=verbose))
                export_summaries["sizes"] = size_summary
            elif step == "ips" and show_ips:
                ips_summary = analyze_ips(
                    path, show_status=step_status, geo_lookup=ip_geo, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ips", []).append(ips_summary)
                else:
                    print(render_ips_summary(ips_summary, verbose=verbose))
                export_summaries["ips"] = ips_summary
            elif step == "ip_lookup" and show_ip_lookup:
                ip_lookup_summary = analyze_ip_lookup(
                    path,
                    lookup_mac or "",
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("ip_lookup", []).append(ip_lookup_summary)
                else:
                    print(render_ip_lookup_summary(ip_lookup_summary))
                export_summaries["ip_lookup"] = ip_lookup_summary
            elif step == "mac_lookup" and show_mac_lookup:
                mac_lookup_summary = analyze_mac_lookup(
                    path,
                    timeline_ip or "",
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("mac_lookup", []).append(mac_lookup_summary)
                else:
                    print(render_mac_lookup_summary(mac_lookup_summary))
                export_summaries["mac_lookup"] = mac_lookup_summary
            elif step == "beacon" and show_beacon:
                beacon_summary = analyze_beacons(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("beacon", []).append(beacon_summary)
                else:
                    print(render_beacon_summary(beacon_summary, verbose=verbose))
                export_summaries["beacon"] = beacon_summary
            elif step == "scan" and show_scan:
                scan_summary = analyze_scan(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("scan", []).append(scan_summary)
                else:
                    print(render_scan_summary(scan_summary, verbose=verbose))
                export_summaries["scan"] = scan_summary
            elif step == "threats" and show_threats:
                threat_summary = analyze_threats(
                    path,
                    show_status=step_status,
                    vt_lookup=dns_vt,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("threats", []).append(threat_summary)
                else:
                    print(render_threats_summary(threat_summary, verbose=verbose))
                export_summaries["threats"] = threat_summary
            elif step == "mitre" and show_mitre:
                existing_threat_summary = export_summaries.get("threats")
                mitre_summary = analyze_mitre(
                    path,
                    show_status=step_status,
                    ioc_file=Path(ioc_file).expanduser() if ioc_file else None,
                    threat_summary=existing_threat_summary,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("mitre", []).append(mitre_summary)
                else:
                    print(render_mitre_summary(mitre_summary, verbose=verbose))
                export_summaries["mitre"] = mitre_summary
            elif step == "suricata" and show_suricata:
                suricata_summary = analyze_suricata(
                    path,
                    show_status=step_status,
                    rules_path=suricata_rules,
                    config_path=suricata_config,
                    eve_types=suricata_eve_types,
                    suppress_sid=suricata_suppress_sid,
                    only_sid=suricata_only_sid,
                )
                suricata_scans += 1
                if summarize_rollups:
                    rollups.setdefault("suricata", []).append(suricata_summary)
                else:
                    print(render_suricata_summary(suricata_summary))
                export_summaries["suricata"] = suricata_summary
                if suricata_strict and suricata_summary.errors:
                    suricata_strict_failures += 1
            elif step == "quic" and show_quic:
                quic_summary = analyze_quic(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("quic", []).append(quic_summary)
                else:
                    print(render_quic_summary(quic_summary))
                export_summaries["quic"] = quic_summary
            elif step == "qos" and show_qos:
                qos_summary = analyze_qos(
                    path,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    filter_ip=timeline_ip,
                )
                if summarize_rollups:
                    rollups.setdefault("qos", []).append(qos_summary)
                else:
                    print(render_qos_summary(qos_summary, verbose=verbose))
                export_summaries["qos"] = qos_summary
            elif step == "wlan" and show_wlan:
                wlan_summary = analyze_wlan(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("wlan", []).append(wlan_summary)
                else:
                    print(render_wlan_summary(wlan_summary))
                export_summaries["wlan"] = wlan_summary
            elif step == "http2" and show_http2:
                http2_summary = analyze_http2(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("http2", []).append(http2_summary)
                else:
                    print(render_http2_summary(http2_summary))
                export_summaries["http2"] = http2_summary
            elif step == "encrypted_dns" and show_encrypted_dns:
                edns_summary = analyze_encrypted_dns(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("encrypted_dns", []).append(edns_summary)
                else:
                    print(render_encrypted_dns_summary(edns_summary))
                export_summaries["encrypted_dns"] = edns_summary
            elif step == "ntp" and show_ntp:
                ntp_summary = analyze_ntp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ntp", []).append(ntp_summary)
                else:
                    print(render_ntp_summary(ntp_summary))
                export_summaries["ntp"] = ntp_summary
            elif step == "ssdp" and show_ssdp:
                ssdp_summary = analyze_ssdp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ssdp", []).append(ssdp_summary)
                else:
                    print(render_ssdp_summary(ssdp_summary))
                export_summaries["ssdp"] = ssdp_summary
            elif step == "socks" and show_socks:
                socks_summary = analyze_socks(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("socks", []).append(socks_summary)
                else:
                    print(render_socks_summary(socks_summary))
                export_summaries["socks"] = socks_summary
            elif step == "vpn" and show_vpn:
                vpn_summary = analyze_vpn(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("vpn", []).append(vpn_summary)
                else:
                    print(render_vpn_summary(vpn_summary))
                export_summaries["vpn"] = vpn_summary
            elif step == "files" and show_files:
                files_summary = analyze_files(
                    path,
                    extract_name=extract_name,
                    output_dir=(case_dir / "files") if case_dir else None,
                    view_name=view_name,
                    view_raw=view_raw,
                    hash_name=hash_name,
                    show_status=step_status,
                    include_x509=bool(verbose or files_executable_only),
                    filter_ip=timeline_ip,
                    hostname_query=hostname_name,
                    port_filter=stream_port,
                    search_query=stream_search,
                    executable_only=files_executable_only,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("files", []).append(files_summary)
                else:
                    print(
                        render_files_summary(
                            files_summary,
                            verbose=bool(verbose or files_executable_only),
                            show_hashes=hash_name is not None,
                            hash_filter=hash_name,
                        )
                    )
                export_summaries["files"] = files_summary
            elif step == "overview" and show_overview:
                overview_summary = analyze_overview(
                    path,
                    show_status=step_status,
                    vt_lookup=dns_vt,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("overview", []).append(overview_summary)
                else:
                    print(render_overview_summary(overview_summary))
                export_summaries["overview"] = overview_summary
            elif step == "protocols" and show_protocols:
                proto_summary = analyze_protocols(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("protocols", []).append(proto_summary)
                else:
                    print(render_protocols_summary(proto_summary))
                export_summaries["protocols"] = proto_summary
            elif step == "routing" and show_routing:
                routing_summary = analyze_routing(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("routing", []).append(routing_summary)
                else:
                    print(render_routing_summary(routing_summary))
                export_summaries["routing"] = routing_summary
            elif step == "services" and show_services:
                svc_summary = analyze_services(
                    path,
                    show_status=step_status,
                    filter_ip=timeline_ip,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("services", []).append(svc_summary)
                else:
                    print(render_services_summary(svc_summary, verbose=verbose))
                export_summaries["services"] = svc_summary
            elif step == "smb" and show_smb:
                smb_summary = analyze_smb(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("smb", []).append(smb_summary)
                else:
                    print(render_smb_summary(smb_summary, verbose=verbose))
                export_summaries["smb"] = smb_summary
            elif step == "nfs" and show_nfs:
                nfs_summary = analyze_nfs(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("nfs", []).append(nfs_summary)
                else:
                    print(render_nfs_summary(nfs_summary))
                export_summaries["nfs"] = nfs_summary
            elif step == "strings" and show_strings:
                strings_summary = analyze_strings(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("strings", []).append(strings_summary)
                else:
                    print(render_strings_summary(strings_summary))
                export_summaries["strings"] = strings_summary
            elif step == "obfuscation" and show_obfuscation:
                ob_summary = analyze_obfuscation(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("obfuscation", []).append(ob_summary)
                else:
                    print(render_obfuscation_summary(ob_summary))
                export_summaries["obfuscation"] = ob_summary
            elif step == "creds" and show_creds:
                creds_summary = analyze_creds(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("creds", []).append(creds_summary)
                else:
                    print(render_creds_summary(creds_summary))
                export_summaries["creds"] = creds_summary
            elif step == "secrets" and show_secrets_scan:
                secrets_summary = analyze_secrets(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("secrets", []).append(secrets_summary)
                else:
                    print(render_secrets_summary(secrets_summary, verbose=verbose))
                export_summaries["secrets"] = secrets_summary
            elif step == "certificates" and show_certificates:
                cert_summary = analyze_certificates(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("certificates", []).append(cert_summary)
                else:
                    print(render_certificates_summary(cert_summary))
                export_summaries["certificates"] = cert_summary
            elif step == "health" and show_health:
                health_summary = analyze_health(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("health", []).append(health_summary)
                else:
                    print(render_health_summary(health_summary))
                export_summaries["health"] = health_summary
            elif step == "compromised" and show_compromised:
                compromised_summary = analyze_compromised(
                    path, show_status=step_status, vt_lookup=dns_vt, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("compromised", []).append(compromised_summary)
                else:
                    print(
                        render_compromised_summary(compromised_summary, verbose=verbose)
                    )
                export_summaries["compromised"] = compromised_summary
            elif step == "pcapmeta" and show_pcapmeta:
                meta_summary = analyze_pcapmeta(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("pcapmeta", []).append(meta_summary)
                else:
                    print(render_pcapmeta_summary(meta_summary))
                export_summaries["pcapmeta"] = meta_summary
            elif step == "streams" and show_streams:
                stream_summary = analyze_streams(
                    path,
                    show_status=step_status,
                    packets=packets,
                    meta=meta,
                    stream_id=stream_id,
                    stream_search=stream_search,
                    streams_full=streams_full,
                    filter_ip=timeline_ip,
                    filter_port=stream_port,
                    established_only=streams_established,
                    view_content=view_name is not None,
                )
                if summarize_rollups:
                    rollups.setdefault("streams", []).append(stream_summary)
                else:
                    print(render_streams_summary(stream_summary, verbose=verbose))
                export_summaries["streams"] = stream_summary
            elif step == "carve" and show_carve:
                base_dir = (
                    _resolve_misc_path(carve_out)
                    if carve_out
                    else ((case_dir / "carved") if case_dir else Path("carved"))
                )
                out_dir = base_dir / (path.stem if len(paths) > 1 else "")
                carve_summary = analyze_carving(
                    path,
                    show_status=step_status,
                    output_dir=out_dir,
                    stream_max_bytes=carve_stream_bytes,
                    carve_max_bytes=carve_max_bytes,
                    carve_limit=carve_limit,
                )
                if summarize_rollups:
                    rollups.setdefault("carve", []).append(carve_summary)
                else:
                    print(render_carve_summary(carve_summary))
                export_summaries["carve"] = carve_summary
            elif step == "ctf" and show_ctf:
                ctf_summary = analyze_ctf(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ctf", []).append(ctf_summary)
                else:
                    print(render_ctf_summary(ctf_summary))
                export_summaries["ctf"] = ctf_summary
            elif step == "ioc" and show_ioc and ioc_file:
                ioc_summary = analyze_iocs(
                    path, Path(ioc_file), show_status=step_status
                )
                if summarize_rollups:
                    rollups.setdefault("ioc", []).append(ioc_summary)
                else:
                    print(render_ioc_summary(ioc_summary))
                export_summaries["ioc"] = ioc_summary
            elif step == "opc_classic" and show_opc_classic:
                opc_summary = analyze_opc_classic(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("opc_classic", []).append(opc_summary)
                else:
                    print(render_opc_classic_summary(opc_summary, verbose=verbose))
                export_summaries["opc_classic"] = opc_summary
            elif step == "hostnames" and show_hostnames:
                hostname_summary = analyze_hostname(
                    path,
                    timeline_ip,
                    show_status=step_status,
                    hostname_query=hostname_name,
                    port_filter=stream_port,
                    search_query=stream_search,
                )
                if summarize_rollups:
                    rollups.setdefault("hostnames", []).append(hostname_summary)
                else:
                    print(render_hostname_summary(hostname_summary))
                export_summaries["hostnames"] = hostname_summary
            elif step == "hostdetails" and show_hostdetails:
                target_ips = _discover_hostdetails_targets(
                    path,
                    target_ip_value=timeline_ip,
                    hostname_value=hostname_name,
                    port_value=stream_port,
                    search_value=stream_search,
                    step_status=step_status,
                )
                if not target_ips:
                    _print_error(
                        "No host targets matched --hostdetails filters (-ip/-name/-port/-search)."
                    )
                    return

                hostdetails_results: list[object] = []
                for target_ip in target_ips:
                    hostdetails_summary = analyze_hostdetails(
                        path,
                        target_ip,
                        show_status=step_status,
                        hostname_query=hostname_name,
                        port_filter=stream_port,
                        search_query=stream_search,
                        services_summary=export_summaries.get("services"),
                        smb_summary=export_summaries.get("smb"),
                        file_summary=export_summaries.get("files"),
                        threats_summary=export_summaries.get("threats"),
                        )
                    hostdetails_results.append(hostdetails_summary)
                    if summarize_rollups:
                        rollups.setdefault("hostdetails", []).append(hostdetails_summary)
                    else:
                        print(
                            render_hostdetails_summary(
                                hostdetails_summary, verbose=True
                            )
                        )
                if hostdetails_results:
                    export_summaries["hostdetails"] = hostdetails_results[-1]
            elif step == "timeline" and show_timeline and timeline_ip:
                timeline_summary = analyze_timeline(
                    path,
                    timeline_ip,
                    show_status=step_status,
                    timeline_bins=timeline_bins,
                    categories=timeline_categories,
                    invert_categories=timeline_categories_invert,
                    vt_lookup=dns_vt,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("timeline", []).append(timeline_summary)
                else:
                    print(render_timeline_summary(timeline_summary, verbose=verbose))
                export_summaries["timeline"] = timeline_summary
            elif step == "domain" and show_domain:
                domain_summary = analyze_domain(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("domain", []).append(domain_summary)
                else:
                    print(render_domain_summary(domain_summary, verbose=verbose))
                export_summaries["domain"] = domain_summary
            elif step == "ldap" and show_ldap:
                ldap_summary = analyze_ldap(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ldap", []).append(ldap_summary)
                else:
                    print(render_ldap_summary(ldap_summary))
                export_summaries["ldap"] = ldap_summary
            elif step == "kerberos" and show_kerberos:
                kerberos_summary = analyze_kerberos(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("kerberos", []).append(kerberos_summary)
                else:
                    print(render_kerberos_summary(kerberos_summary))
                export_summaries["kerberos"] = kerberos_summary
            elif step == "ntlm" and show_ntlm:
                ntlm_summary = analyze_ntlm(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ntlm", []).append(ntlm_summary)
                else:
                    print(render_ntlm_summary(ntlm_summary))
                export_summaries["ntlm"] = ntlm_summary
            elif step == "netbios" and show_netbios:
                nb_summary = analyze_netbios(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("netbios", []).append(nb_summary)
                else:
                    print(render_netbios_summary(nb_summary))
                export_summaries["netbios"] = nb_summary
            elif step == "arp" and show_arp:
                arp_summary = analyze_arp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("arp", []).append(arp_summary)
                else:
                    print(render_arp_summary(arp_summary, verbose=verbose))
                export_summaries["arp"] = arp_summary
            elif step == "dhcp" and show_dhcp:
                dhcp_summary = analyze_dhcp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("dhcp", []).append(dhcp_summary)
                else:
                    print(render_dhcp_summary(dhcp_summary, verbose=verbose))
                export_summaries["dhcp"] = dhcp_summary
            elif step == "modbus" and show_modbus:
                modbus_summary = analyze_modbus(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("modbus", []).append(modbus_summary)
                else:
                    print(render_modbus_summary(modbus_summary, verbose=verbose))
                export_summaries["modbus"] = modbus_summary
            elif step == "dnp3" and show_dnp3:
                dnp3_summary = analyze_dnp3(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("dnp3", []).append(dnp3_summary)
                else:
                    print(render_dnp3_summary(dnp3_summary))
                export_summaries["dnp3"] = dnp3_summary
            elif step == "control_loop" and show_control_loop:
                control_summary = analyze_control_loop(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("control_loop", []).append(control_summary)
                else:
                    print(render_control_loop_summary(control_summary))
                export_summaries["control_loop"] = control_summary
            elif step == "iec104" and show_iec104:
                summary = analyze_iec104(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("iec104", []).append(summary)
                else:
                    print(render_iec104_summary(summary))
                export_summaries["iec104"] = summary
            elif step == "bacnet" and show_bacnet:
                summary = analyze_bacnet(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("bacnet", []).append(summary)
                else:
                    print(render_bacnet_summary(summary))
                export_summaries["bacnet"] = summary
            elif step == "enip" and show_enip:
                summary = analyze_enip(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("enip", []).append(summary)
                else:
                    print(render_enip_summary(summary))
                export_summaries["enip"] = summary
            elif step == "profinet" and show_profinet:
                summary = analyze_profinet(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("profinet", []).append(summary)
                else:
                    print(render_profinet_summary(summary))
                export_summaries["profinet"] = summary
            elif step == "s7" and show_s7:
                summary = analyze_s7(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("s7", []).append(summary)
                else:
                    print(render_s7_summary(summary))
                export_summaries["s7"] = summary
            elif step == "opc" and show_opc:
                summary = analyze_opc(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("opc", []).append(summary)
                else:
                    print(render_opc_summary(summary))
                export_summaries["opc"] = summary
            elif step == "ethercat" and show_ethercat:
                summary = analyze_ethercat(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("ethercat", []).append(summary)
                else:
                    print(render_ethercat_summary(summary))
                export_summaries["ethercat"] = summary
            elif step in OT_EXTRA_BY_STEP:
                spec = OT_EXTRA_BY_STEP[step]
                summary = spec.analyzer()(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault(step, []).append(summary)
                else:
                    print(render_ot_extra_summary(spec, summary))
                export_summaries[step] = summary
            elif step == "fins" and show_fins:
                summary = analyze_fins(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("fins", []).append(summary)
                else:
                    print(render_fins_summary(summary))
                export_summaries["fins"] = summary
            elif step == "crimson" and show_crimson:
                summary = analyze_crimson(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("crimson", []).append(summary)
                else:
                    print(render_crimson_summary(summary))
                export_summaries["crimson"] = summary
            elif step == "pcworx" and show_pcworx:
                summary = analyze_pcworx(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("pcworx", []).append(summary)
                else:
                    print(render_pcworx_summary(summary))
                export_summaries["pcworx"] = summary
            elif step == "melsec" and show_melsec:
                summary = analyze_melsec(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("melsec", []).append(summary)
                else:
                    print(render_melsec_summary(summary))
                export_summaries["melsec"] = summary
            elif step == "cip" and show_cip:
                summary = analyze_cip(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("cip", []).append(summary)
                else:
                    print(render_cip_summary(summary))
                export_summaries["cip"] = summary
            elif step == "codesys" and show_codesys:
                summary = analyze_codesys(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("codesys", []).append(summary)
                else:
                    print(render_codesys_summary(summary))
                export_summaries["codesys"] = summary
            elif step == "niagara" and show_niagara:
                summary = analyze_niagara(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("niagara", []).append(summary)
                else:
                    print(render_niagara_summary(summary))
                export_summaries["niagara"] = summary
            elif step == "mms" and show_mms:
                summary = analyze_mms(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("mms", []).append(summary)
                else:
                    print(render_mms_summary(summary))
                export_summaries["mms"] = summary
            elif step == "srtp" and show_srtp:
                summary = analyze_srtp(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("srtp", []).append(summary)
                else:
                    print(render_srtp_summary(summary))
                export_summaries["srtp"] = summary
            elif step == "df1" and show_df1:
                summary = analyze_df1(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("df1", []).append(summary)
                else:
                    print(render_df1_summary(summary))
                export_summaries["df1"] = summary
            elif step == "pccc" and show_pccc:
                summary = analyze_pccc(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("pccc", []).append(summary)
                else:
                    print(render_pccc_summary(summary))
                export_summaries["pccc"] = summary
            elif step == "csp" and show_csp:
                summary = analyze_csp(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("csp", []).append(summary)
                else:
                    print(render_csp_summary(summary))
                export_summaries["csp"] = summary
            elif step == "modicon" and show_modicon:
                summary = analyze_modicon(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("modicon", []).append(summary)
                else:
                    print(render_modicon_summary(summary))
                export_summaries["modicon"] = summary
            elif step == "yokogawa" and show_yokogawa:
                summary = analyze_yokogawa(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("yokogawa", []).append(summary)
                else:
                    print(render_yokogawa_summary(summary))
                export_summaries["yokogawa"] = summary
            elif step == "honeywell" and show_honeywell:
                summary = analyze_honeywell(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("honeywell", []).append(summary)
                else:
                    print(render_honeywell_summary(summary))
                export_summaries["honeywell"] = summary
            elif step == "mqtt" and show_mqtt:
                summary = analyze_mqtt(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("mqtt", []).append(summary)
                else:
                    print(render_mqtt_summary(summary))
                export_summaries["mqtt"] = summary
            elif step == "coap" and show_coap:
                summary = analyze_coap(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("coap", []).append(summary)
                else:
                    print(render_coap_summary(summary))
                export_summaries["coap"] = summary
            elif step == "hart" and show_hart:
                summary = analyze_hart(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("hart", []).append(summary)
                else:
                    print(render_hart_summary(summary))
                export_summaries["hart"] = summary
            elif step == "prconos" and show_prconos:
                summary = analyze_prconos(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("prconos", []).append(summary)
                else:
                    print(render_prconos_summary(summary))
                export_summaries["prconos"] = summary
            elif step == "iccp" and show_iccp:
                summary = analyze_iccp(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("iccp", []).append(summary)
                else:
                    print(render_iccp_summary(summary))
                export_summaries["iccp"] = summary
            elif step == "safety" and show_safety:
                summary = analyze_safety(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("safety", []).append(summary)
                else:
                    print(render_safety_summary(summary))
                export_summaries["safety"] = summary
            elif step == "goose" and show_goose:
                summary = analyze_goose(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("goose", []).append(summary)
                else:
                    print(render_goose_summary(summary, verbose=verbose))
                export_summaries["goose"] = summary
            elif step == "sv" and show_sv:
                summary = analyze_sv(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("sv", []).append(summary)
                else:
                    print(render_sv_summary(summary, verbose=verbose))
                export_summaries["sv"] = summary
            elif step == "lldp" and show_lldp:
                summary = analyze_lldp_dcp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("lldp", []).append(summary)
                else:
                    print(render_lldp_dcp_summary(summary, verbose=verbose))
                export_summaries["lldp"] = summary
            elif step == "ptp" and show_ptp:
                summary = analyze_ptp(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("ptp", []).append(summary)
                else:
                    print(render_ptp_summary(summary, verbose=verbose))
                export_summaries["ptp"] = summary
            elif step == "synchrophasor" and show_synchrophasor:
                summary = analyze_synchrophasor(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("synchrophasor", []).append(summary)
                else:
                    print(render_synchrophasor_summary(summary))
                export_summaries["synchrophasor"] = summary
            elif step == "bsap" and show_bsap:
                summary = analyze_bsap(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("bsap", []).append(summary)
                else:
                    print(render_bsap_summary(summary))
                export_summaries["bsap"] = summary
            elif step == "genisys" and show_genisys:
                summary = analyze_genisys(path, show_status=step_status)
                if summarize_rollups:
                    rollups.setdefault("genisys", []).append(summary)
                else:
                    print(render_genisys_summary(summary))
                export_summaries["genisys"] = summary
            elif step == "ot_commands" and show_ot_commands:
                summary = analyze_ot_commands(
                    path,
                    show_status=step_status,
                    fast=show_ot_commands_fast,
                    config=ot_commands_config,
                    packets=packets,
                    meta=meta,
                )
                if summarize_rollups:
                    rollups.setdefault("ot_commands", []).append(summary)
                else:
                    print(
                        render_ot_commands_summary(
                            summary,
                            session_limit=ot_commands_sessions_limit,
                        )
                    )
                export_summaries["ot_commands"] = summary
            elif step == "iec101_103" and show_iec101_103:
                summary = analyze_iec101_103(
                    path, show_status=step_status, packets=packets, meta=meta
                )
                if summarize_rollups:
                    rollups.setdefault("iec101_103", []).append(summary)
                else:
                    print(render_iec101_103_summary(summary))
                export_summaries["iec101_103"] = summary
            elif step in plugin_lookup:
                spec = plugin_lookup[step]
                try:
                    summary = spec.analyze(path, show_status=step_status, packets=packets, meta=meta)  # type: ignore[misc]
                    text = "" if summarize_rollups else _render_plugin_summary(spec, summary, verbose=verbose)
                except Exception as exc:  # noqa: BLE001 - other people's code: the other reports go on
                    _print_error(f"Plugin {spec.flag} failed on {path.name}: {type(exc).__name__}: {exc}")
                    failed_steps.append(step)
                    return
                if summarize_rollups:
                    rollups.setdefault(step, []).append(summary)
                else:
                    print(text)
                export_summaries[spec.export_key or spec.name] = summary

        for step in ordered_steps:
            progress.capture_next_unit()
            if len(views) > 1:
                kind = "whole" if step in _WHOLE_FILE_STEPS else "own" if step in _OWN_IP_STEPS else ""
                packets, meta, view = views.get(kind, views[""])
                sharedpass.restore_view(path, view)
            _set_limit(step)
            with _contained(step, path.name, failed_steps):
                _report(step)
        if ruleset:
            rules_summary = apply_rules(
                path, ruleset, collect_detections(export_summaries)
            )
            if summarize_rollups:
                rules_rollups.append(rules_summary)
            else:
                print(render_rules_summary(rules_summary))
            export_summaries["rules"] = rules_summary

        if decrypt_config and decrypt_config.enabled:
            decrypted = decrypt_capture(path, decrypt_config, decrypt_config.output_dir / (path.stem if len(paths) > 1 else ""))
            if summarize_rollups:
                decrypt_rollups.append(decrypted)
            else:
                print(render_decrypt_summary(decrypted))
            export_summaries["decrypt"] = decrypted

        if not summarize_rollups and (export_summaries or not (baseline_requested or correlate_requested)):
            _export(export_summaries, path)
            if baseline_ref and (export_json_path or export_csv_path or export_sqlite_path):
                exported[path] = export_summaries  # written again with the differences

        _log_event(
            log_config,
            "pcap_end",
            path=str(path),
            index=idx,
            total=len(paths),
            summaries=sorted(export_summaries.keys()),
        )
        if forced_view_for_path:
            clear_forced_packet_view(path)
        discard_suricata_feeds(path)
        discard_decrypt_feeds(path)
        pcap_cache.discard_primed(path)  # a head no whole read took
        progress.capture_end()
        if idx < len(paths) and not summarize_rollups and (ordered_steps or render_base_summary):  # else nothing was printed for this one
            print()

    baseline_reports: list[str] = []
    baseline_deltas: list[BaselineDelta] = []
    if baseline_requested and baseline_parts:
        baseline_reports, baseline_deltas = _finish_baselines(
            baseline_parts,
            baseline_out=baseline_out,
            baseline_ref=baseline_ref,
            summarize=summarize,
            case_dir=case_dir,
            resolve=_resolve_misc_path,
            fast=baseline_fast,
            config=ot_commands_config,
            filtered=_has_packet_filters(bpf, time_start, time_end),
        )
        for delta in baseline_deltas if not summarize_rollups else ():  # with -summarize it is part of the one export
            _export({**exported.get(delta.path, {}), "baseline_diff": delta}, delta.path)

    correlation_summary = None
    if correlate_requested:
        if len(paths) > 1:
            correlation_summary = correlate(appearances, min_count=max(2, int(correlate_min or 2)))
        else:
            _print_error("--correlate compares several captures: name at least two.")

    if summarize_rollups:
        if base_rollups:
            merged_base = merge_pcap_summaries(base_rollups)
            print(render_summary(merged_base, protocol_limit=protocol_limit))

        rollup_renderer_aliases = {
            "lldp": "render_lldp_dcp_summary",
        }

        def _render_auto_rollup(step_name: str, merged_summary: object) -> str | None:
            if step_name in OT_EXTRA_BY_STEP:  # the table-driven OT analyzers share one renderer
                return render_ot_extra_summary(OT_EXTRA_BY_STEP[step_name], merged_summary)
            render_fn = globals().get(rollup_renderer_aliases.get(step_name, f"render_{step_name}_summary"))
            if not callable(render_fn):
                return None
            return render_fn(merged_summary, **({"verbose": verbose} if "verbose" in inspect.signature(render_fn).parameters else {}))

        fallback_merged_rollups: dict[str, object] = {}
        merge_handlers: dict[str, tuple[callable, callable]] = {
            "ips": (
                merge_ips_summaries,
                lambda s: render_ips_summary(s, verbose=verbose),
            ),
            "ip_lookup": (merge_ip_lookup_summaries, render_ip_lookup_summary),
            "mac_lookup": (merge_mac_lookup_summaries, render_mac_lookup_summary),
            "timeline": (
                merge_timeline_summaries,
                lambda s: render_timeline_summary(s, verbose=verbose),
            ),
            "compromised": (
                merge_compromised_summaries,
                lambda s: render_compromised_summary(s, verbose=verbose),
            ),
            "hostnames": (
                merge_hostname_summaries,
                render_hostname_summary,
            ),
            "hostdetails": (
                merge_hostdetails_summaries,
                lambda s: render_hostdetails_summary(s, verbose=True),
            ),
            "webrequests": (
                merge_webrequests_summaries,
                lambda s: render_webrequests_summary(
                    s,
                    verbose=bool(verbose or webrequests_high_only),
                    view=(
                        "full"
                        if (
                            webrequests_host_view
                            or webrequests_post_only
                            or webrequests_high_only
                            or bool(stream_search)
                            or bool(timeline_ip)
                        )
                        else "minimal"
                    ),
                ),
            ),
            "protocols": (merge_protocols_summaries, render_protocols_summary),
            "services": (
                merge_services_summaries,
                lambda s: render_services_summary(s, verbose=verbose),
            ),
            "overview": (merge_overview_summaries, render_overview_summary),
            "strings": (merge_strings_summaries, render_strings_summary),
            "health": (merge_health_summaries, render_health_summary),
            "malware": (
                merge_malware_summaries,
                lambda s: render_malware_summary(s, verbose=verbose),
            ),
            "beacon": (merge_beacon_summaries, render_beacon_summary),
            "dhcp": (
                merge_dhcp_summaries,
                lambda s: render_dhcp_summary(s, verbose=verbose),
            ),
            "arp": (
                merge_arp_summaries,
                lambda s: render_arp_summary(s, verbose=verbose),
            ),
            "threats": (
                merge_threats_summaries,
                lambda s: render_threats_summary(s, verbose=verbose),
            ),
            "mitre": (
                merge_mitre_summaries,
                lambda s: render_mitre_summary(s, verbose=verbose),
            ),
            "qos": (
                merge_qos_summaries,
                lambda s: render_qos_summary(s, verbose=verbose),
            ),
            "creds": (merge_creds_summaries, render_creds_summary),
            "secrets": (
                merge_secrets_summaries,
                lambda s: render_secrets_summary(s, verbose=verbose),
            ),
            "files": (
                merge_files_summaries,
                lambda s: render_files_summary(
                    s,
                    verbose=bool(verbose or files_executable_only),
                    show_hashes=hash_name is not None,
                    hash_filter=hash_name,
                ),
            ),
            "carve": (merge_carve_summaries, render_carve_summary),
            "streams": (merge_streams_summaries, lambda s: render_streams_summary(s, verbose=verbose)),
            "control_loop": (merge_control_loop_summaries, render_control_loop_summary),
        }
        title_map = {
            "search": "SEARCH RESULTS",
            "vlan": "VLAN ANALYSIS",
            "icmp": "ICMP ANALYSIS",
            "dns": "DNS ANALYSIS",
            "http": "HTTP ANALYSIS",
            "webrequests": "WEB REQUESTS ANALYSIS",
            "ftp": "FTP ANALYSIS",
            "aim": "AIM ANALYSIS",
            "tls": "TLS/HTTPS ANALYSIS",
            "ssh": "SSH ANALYSIS",
            "rdp": "RDP ANALYSIS",
            "telnet": "TELNET ANALYSIS",
            "vnc": "VNC ANALYSIS",
            "voip": "VOIP ANALYSIS",
            "teamviewer": "TEAMVIEWER ANALYSIS",
            "winrm": "WINRM ANALYSIS",
            "wmi": "WMI ANALYSIS",
            "powershell": "POWERSHELL ANALYSIS",
            "malware": "MALWARE HUNTING ANALYSIS",
            "syslog": "SYSLOG ANALYSIS",
            "snmp": "SNMP ANALYSIS",
            "email": "EMAIL ANALYSIS",
            "rpc": "RPC ANALYSIS",
            "tcp": "TCP ANALYSIS",
            "udp": "UDP ANALYSIS",
            "exfil": "EXFILTRATION ANALYSIS",
            "sizes": "PACKET SIZE ANALYSIS",
            "ips": "IP INTELLIGENCE ANALYSIS",
            "ip_lookup": "MAC -> IP LOOKUP",
            "mac_lookup": "IP -> MAC LOOKUP",
            "beacon": "BEACON ANALYSIS",
            "scan": "SCAN REPORT",
            "threats": "THREAT DETECTIONS",
            "suricata": "SURICATA IDS",
            "mitre": "MITRE ATT&CK MAPPING",
            "quic": "QUIC ANALYSIS",
            "qos": "QOS ANALYSIS",
            "wlan": "WLAN ANALYSIS",
            "http2": "HTTP/2 ANALYSIS",
            "encrypted_dns": "ENCRYPTED DNS ANALYSIS",
            "ntp": "NTP ANALYSIS",
            "ssdp": "SSDP ANALYSIS",
            "socks": "SOCKS PROXY/TUNNEL ANALYSIS",
            "vpn": "VPN/TUNNEL ANALYSIS",
            "files": "FILE TRANSFER ANALYSIS",
            "overview": "OVERVIEW",
            "protocols": "PROTOCOL ANALYSIS",
            "routing": "ROUTING ANALYSIS",
            "services": "SERVICE ANALYSIS",
            "smb": "SMB ANALYSIS",
            "nfs": "NFS ANALYSIS",
            "strings": "STRINGS ANALYSIS",
            "creds": "CREDENTIAL EXPOSURE",
            "secrets": "SECRET DISCOVERY",
            "certificates": "CERTIFICATE ANALYSIS",
            "health": "TRAFFIC HEALTH ANALYSIS",
            "compromised": "COMPROMISE ASSESSMENT",
            "hostnames": "HOSTNAME DISCOVERY",
            "hostdetails": "HOST DETAILS",
            "timeline": "TIMELINE ANALYSIS",
            "domain": "DOMAIN ANALYSIS",
            "ldap": "LDAP ANALYSIS",
            "kerberos": "KERBEROS ANALYSIS",
            "ntlm": "NTLM ANALYSIS",
            "netbios": "NETBIOS ANALYSIS",
            "arp": "ARP ANALYSIS",
            "dhcp": "DHCP ANALYSIS",
            "iec104": "IEC-104 ANALYSIS",
            "bacnet": "BACNET ANALYSIS",
            "enip": "ETHERNET/IP ANALYSIS",
            "profinet": "PROFINET ANALYSIS",
            "s7": "S7 ANALYSIS",
            "opc": "OPC UA ANALYSIS",
            "ethercat": "ETHERCAT ANALYSIS",
            "fins": "FINS ANALYSIS",
            "crimson": "CRIMSON V3 ANALYSIS",
            "pcworx": "PCWORX ANALYSIS",
            "melsec": "MELSEC ANALYSIS",
            "cip": "CIP ANALYSIS",
            "codesys": "CODESYS ANALYSIS",
            "niagara": "NIAGARA FOX ANALYSIS",
            "mms": "MMS ANALYSIS",
            "srtp": "GE SRTP ANALYSIS",
            "df1": "DF1 ANALYSIS",
            "pccc": "PCCC ANALYSIS",
            "csp": "CSP ANALYSIS",
            "modicon": "MODICON ANALYSIS",
            "yokogawa": "YOKOGAWA VNET/IP ANALYSIS",
            "honeywell": "HONEYWELL CDA ANALYSIS",
            "mqtt": "MQTT ANALYSIS",
            "coap": "COAP ANALYSIS",
            "hart": "HART-IP ANALYSIS",
            "prconos": "PROCONOS ANALYSIS",
            "iccp": "ICCP/TASE.2 ANALYSIS",
            "goose": "GOOSE ANALYSIS",
            "sv": "SV ANALYSIS",
            "lldp": "LLDP/DCP ANALYSIS",
            "ptp": "PTP ANALYSIS",
            "synchrophasor": "SYNCHROPHASOR ANALYSIS",
            "bsap": "BSAP ANALYSIS",
            "genisys": "GENISYS ANALYSIS",
            "opc_classic": "OPC CLASSIC ANALYSIS",
            "streams": "STREAM ANALYSIS",
            "ctf": "CTF ANALYSIS",
            "ioc": "IOC ANALYSIS",
            "obfuscation": "OBFUSCATION / TUNNELING",
            "carve": "STREAM CARVING",
            "control_loop": "CONTROL LOOP ANALYSIS",
            "safety": "TRICONEX",
            "pcapmeta": "PCAP METADATA",
            "ot_commands": "OT COMMANDS",
            "iec101_103": "IEC-101/103 ANALYSIS",
            **{spec.step: spec.title for spec in OT_EXTRA},
        }
        for spec in plugin_lookup.values():
            title_map.setdefault(spec.name, spec.title or spec.name.upper())
            if spec.merge and spec.render:
                merge_handlers[spec.name] = (
                    spec.merge,
                    lambda s, _spec=spec: _render_plugin_summary(
                        _spec, s, verbose=verbose
                    ),
                )
        # Every rollup in the order its step was asked for, as the
        # single-capture reports print.
        for step in ordered_steps:
            if not rollups.get(step):
                continue
            _set_limit(step)
            with _contained(step, "all captures together", failed_steps):
                if step == "search":
                    print(render_search_rollup(rollups[step]))
                elif step == "pcapmeta":
                    # File metadata describes each capture, not their sum.
                    for meta_summary in rollups[step]:
                        print(render_pcapmeta_summary(meta_summary))
                elif step in merge_handlers:
                    merge_fn, render_fn = merge_handlers[step]
                    merged = _stamp_rollup(merge_fn(rollups[step]), len(rollups[step]))
                    print(render_fn(merged))
                else:
                    merged = merge_generic_rollup_summaries(rollups[step])
                    if merged is not None:
                        fallback_merged_rollups[step] = merged
                        print(_render_auto_rollup(step, merged) or render_generic(title_map.get(step, step), merged))
                    else:  # they can't be put together
                        for summary in rollups[step]:
                            print(_render_auto_rollup(step, summary) or render_generic(title_map.get(step, step), summary))
        # Each report opens with its own blank line: no separators here.
        if export_json_path or export_csv_path or export_sqlite_path:
            merged_summaries: dict[str, object] = {}
            if base_rollups:
                merged_summaries["base"] = merge_pcap_summaries(base_rollups)
            for key, values in rollups.items():
                if key == "pcapmeta":
                    # File metadata describes each capture (as printed
                    # above): exported per capture, never blended.
                    merged_summaries[key] = list(values)
                elif key in plugin_lookup and plugin_lookup[key].merge:
                    spec = plugin_lookup[key]
                    merged_summaries[spec.export_key or spec.name] = spec.merge(values)
                elif key in merge_handlers:
                    merge_fn, _render_fn = merge_handlers[key]
                    merged_summaries[key] = _stamp_rollup(merge_fn(values), len(values))
                elif key in fallback_merged_rollups:
                    merged_summaries[key] = fallback_merged_rollups[key]
                else:
                    merged = merge_generic_rollup_summaries(values)
                    merged_summaries[key] = merged if merged is not None else values
            if rules_rollups:
                merged_summaries["rules"] = merge_rules_summaries(rules_rollups)
            if correlation_summary:
                merged_summaries["correlation"] = correlation_summary
            if baseline_deltas:
                merged_summaries["baseline_diff"] = baseline_deltas[0]
            if decrypt_rollups:
                merged_summaries["decrypt"] = merge_decrypt_summaries(decrypt_rollups)
            bundle = ExportBundle(path=Path("ALL_PCAPS"), summaries=merged_summaries, limited_to=limited_to)
            if export_json_path:
                export_json(bundle, export_json_path)
            if export_csv_path:
                export_csv(bundle, export_csv_path)
            if export_sqlite_path:
                export_sqlite(bundle, export_sqlite_path)
        if rules_rollups:
            merged_rules = merge_rules_summaries(rules_rollups)
            print(render_rules_summary(merged_rules))
        if decrypt_rollups:
            print(render_decrypt_summary(merge_decrypt_summaries(decrypt_rollups)))

    if correlation_summary:
        print(render_correlation_summary(correlation_summary, min_count=correlate_min, verbose=verbose))
        if not summarize_rollups:  # there it is part of the one export
            _export({"correlation": correlation_summary}, Path("correlation"))

    for report in baseline_reports:
        print(report)
    if suricata_strict and suricata_scans:
        print(
            "Suricata strict mode summary: "
            f"{plural(suricata_strict_failures, 'failure')} across {plural(suricata_scans, 'scan')}."
        )
    if suricata_strict and suricata_strict_failures:
        return 2
    return 1 if failed_steps else 0


def _make_output_encodable() -> None:
    """Let every report be written to whatever stdout and stderr are.

    Redirected on Windows they take the ANSI code page, in a C locale ASCII,
    and neither has the rules a report is drawn with: ``pcapper x.pcap --dns >
    report.txt`` ended in a UnicodeEncodeError. A redirected stream on Windows
    is UTF-8 unless PYTHONIOENCODING says otherwise; elsewhere the locale is
    kept and what it lacks becomes "?".
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            if os.name == "nt" and not os.environ.get("PYTHONIOENCODING") and not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
            else:
                stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, OSError, ValueError):
            continue  # replaced by something that takes any text, or closed


@contextlib.contextmanager
def _sending_nothing() -> Iterator[None]:
    """scapy asks the network, by ARP, for the hardware address of a frame that
    has none. pcapper only reads: whatever a capture holds, no packet leaves
    this machine because of it."""
    from scapy.config import conf

    conf.neighbor.resolve = lambda _below, _above: None  # type: ignore[method-assign]
    try:
        yield
    finally:
        del conf.neighbor.resolve


def main() -> int:
    """The command line. It ends quietly when it is stopped, or when nobody
    reads its output any more (``pcapper x.pcap --dns | head``)."""
    try:
        with _sending_nothing():
            code = _main()
        sys.stdout.flush()
        return code
    except KeyboardInterrupt:
        _print_error("Stopped.")
        return 130
    except OSError as exc:
        if not _reader_gone(exc):
            raise
    with contextlib.suppress(OSError, ValueError):  # what is left to print would fail once more at exit
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


def _main() -> int:
    _make_output_encodable()
    # At exit the interpreter's last collection walks every object still
    # alive -- millions with a capture's packets in memory: 3.6 s of a run's
    # end for 250,000 packets, ~16 s with their analyses' results. Frozen,
    # they are skipped. Handlers run in reverse order: this one after every
    # clean-up the run registers, before weakref finalizers (temporary
    # directories), registered earlier.
    atexit.register(gc.freeze)
    sharedpass.install()
    argv = _normalize_timeline_category_argv(sys.argv[1:])
    plugins_enabled = _plugins_enabled_from_argv(argv)
    plugins, plugin_errors = _filtered_plugins(
        _builtin_flag_map(), enabled=plugins_enabled
    )
    if not {"--list-plugins", "--self-check"} & set(argv):  # which list them
        for error in plugin_errors:
            _print_error(f"Plugin left out: {error}")
    parser = build_parser(plugins)
    if _handle_help_request(parser, plugins, argv):
        return 0
    if len(argv) == 0:
        print(_build_banner())
        print(parser.format_usage(), end="")
        print("Begin with: pcapper CAPTURE --overview. All options: pcapper --help")
        return 0
    args = parser.parse_intermixed_args(argv)  # captures may stand between the options
    # With --quiet, __init__ parked stderr in a buffer so scapy's import-time
    # noise never reaches the user. Imports are done now; every diagnostic
    # from here on (config notices, usage errors) must be visible.
    from . import _restore_stderr_if_suppressed

    _restore_stderr_if_suppressed()
    # `-hash` takes an optional FILENAME, so `--files -hash <pcap>` (target given
    # last) lets argparse hand the capture path to -hash and leaves no target.
    # If the -hash value is actually an existing path and no target was supplied,
    # reclassify it as the target and treat -hash as the bare "all hashes" flag.
    if (
        getattr(args, "hash_name", None)
        and not args.target
        and Path(str(args.hash_name)).expanduser().exists()
    ):
        args.target = [Path(str(args.hash_name)).expanduser()]
        args.hash_name = ""
    # `-view` likewise takes an optional value, so `--streams -view <pcap>` can
    # swallow the capture path. Same recovery: if the -view value is an existing
    # path and no target was supplied, treat it as the target and -view as the
    # bare "show content" toggle.
    if (
        getattr(args, "view", None)
        and not args.target
        and Path(str(args.view)).expanduser().exists()
    ):
        args.target = [Path(str(args.view)).expanduser()]
        args.view = ""
    config_path = find_config(
        getattr(args, "config", None) or os.environ.get("PCAPPER_CONFIG")
    )
    config_result = load_config(config_path)
    if config_result.error:
        # A config the analyst pointed at (or keeps in their home) that cannot
        # be used is an error, not a silent fallback to defaults.
        _print_error(f"Config: {config_result.error}")
        return 2
    asked = parser.given(args)  # on the command line, not in the configuration
    config_applied = _apply_config_defaults(parser, args, config_result.data, argv)
    if getattr(args, "network", None):
        os.environ["PCAPPER_NETWORK"] = str(args.network)
    if getattr(args, "full_secrets", False):
        set_output_redaction(False)
    elif getattr(args, "redact", False):
        set_output_redaction(True)
    if config_result.path is not None:
        # Always visible on stderr, so a run's behaviour can be traced to the
        # file that shaped it; stdout stays a clean report.
        _print_error(f"Config: {config_result.path}")
        if config_applied.unknown:
            _print_error(
                "Config: ignored unknown keys: " + ", ".join(config_applied.unknown)
            )
        for key in config_applied.egress:
            _print_error(
                f"Config: '{key}' enables outbound lookups (observed IOCs/IPs are "
                f"sent to a third party) — set by {config_result.path}"
            )
    cache_mb = getattr(args, "cache_mb", None)
    if cache_mb is not None:
        if cache_mb <= 0:
            os.environ["PCAPPER_CACHE_ENABLED"] = "0"
        else:
            cache_bytes = str(int(cache_mb) * 1024 * 1024)
            os.environ["PCAPPER_CACHE_MAX_BYTES"] = cache_bytes
            os.environ["PCAPPER_CACHE_FILE_MAX_BYTES"] = cache_bytes
    # --baseline-save / --baseline-compare: the earlier spellings, kept as aliases.
    baseline_out = getattr(args, "baseline", None)
    if baseline_out is None:
        baseline_out = getattr(args, "baseline_save", None)
    baseline_ref = getattr(args, "baseline_diff", None) or getattr(args, "baseline_compare", None)

    ruleset: list[Rule] | None = None
    rules_errors: list[str] = []
    if getattr(args, "rules", None):
        ruleset, rules_errors = load_rules(Path(args.rules).expanduser())
    log_config = _build_log_config(args)
    _log_event(
        log_config,
        "start",
        version=__version__,
        config=str(config_result.path) if config_result.path else "",
    )
    raw_targets = args.target if isinstance(args.target, list) else [args.target]
    if (
        (
            getattr(args, "decode_xor_key", None)
            or getattr(args, "decode_aes_key", None)
            or getattr(args, "decode_rsa_key", None)
        )
        and not getattr(args, "decode", None)
    ):
        missing_flags: list[str] = []
        if getattr(args, "decode_xor_key", None):
            missing_flags.append("-xor")
        if getattr(args, "decode_aes_key", None):
            missing_flags.append("-aes")
        if getattr(args, "decode_rsa_key", None):
            missing_flags.append("-rsa")
        _print_error(f"{'/'.join(missing_flags)} requires --decode.")
        return 2
    if (
        not raw_targets
        and not getattr(args, "list_plugins", False)
        and not getattr(args, "self_check", False)
        and not getattr(args, "decode", None)
    ):
        _print_error(
            "At least one target is required unless using --self-check, --list-plugins, or --decode."
        )
        parser.print_usage(sys.stderr)
        return 2
    # --quiet wires three things: tell the reporter to skip the trailing
    # "Output is summarized" footer; skip the startup ASCII banner here;
    # imply --no-color and --no-status so we don't emit ANSI escapes or a
    # progress bar into a programmatic consumer's pipe. (The stderr buffer
    # from __init__.py was already restored right after argument parsing.)
    # Defaults unchanged when --quiet is absent.
    if getattr(args, "quiet", False):
        set_quiet_mode(True)
        args.no_color = True
        args.no_status = True
    if not getattr(args, "quiet", False):
        print(_build_run_header())
    for err in rules_errors:
        _print_error(f"Rules: {err}")

    if getattr(args, "list_plugins", False):
        if plugin_errors:
            print("Left out:")
            for err in plugin_errors:
                print(f"  {err}")
        if not plugins:
            print("No plugins found.")
        else:
            print("Plugins:")
            for spec in sorted(plugins, key=lambda item: item.flag):
                print(f"  {spec.flag}  {spec.help}")
        _log_event(log_config, "list_plugins", count=len(plugins))
        return 0

    if getattr(args, "self_check", False):
        result = _run_self_check(plugins, plugin_errors, config_result.path)
        _log_event(log_config, "self_check", status="ok" if result == 0 else "fail")
        return result

    if getattr(args, "decode", None):
        decode_summary = analyze_decode(
            str(getattr(args, "decode", "")),
            xor_key=getattr(args, "decode_xor_key", None),
            aes_key=getattr(args, "decode_aes_key", None),
            rsa_key=getattr(args, "decode_rsa_key", None),
        )
        print(render_decode_summary(decode_summary))
        _log_event(log_config, "decode", status="ok")
        return 0

    ordered_steps = _ordered_steps(sys.argv, plugins)
    builtin_steps = list(dict.fromkeys(_builtin_flag_map().values()))
    for step in builtin_steps:
        value = getattr(args, step, None)
        if step not in ordered_steps:
            if isinstance(value, bool) and value:
                ordered_steps.append(step)
            elif value is not None and not isinstance(value, bool):
                ordered_steps.append(step)
    for spec in plugins:
        if getattr(args, spec.dest(), False) and spec.name not in ordered_steps:
            ordered_steps.append(spec.name)

    if getattr(args, "ot_commands_fast", False):
        args.ot_commands = True

    timeline_categories, show_category_list, invalid_categories = (
        _parse_timeline_categories(getattr(args, "timeline_categories", None))
    )
    if show_category_list:
        _print_timeline_categories()
        return 0
    if invalid_categories:
        _print_error(f"-categories: no such kind of event: {', '.join(invalid_categories)}")
        _print_timeline_categories()
        return 2
    if getattr(args, "timeline_categories_invert", False) and not timeline_categories:
        _print_error("-not requires -categories with one or more values.")
        return 2

    if args.no_color:
        set_color_override(False)
    set_verbose_output(args.verbose)
    # Piggy-back the --verbose flag: emit per-module start/finish/timing
    # lines to stderr so long-running invocations show visible progress
    # even on non-TTY (background/CI) captures where the spinner is a no-op.
    from .progress import set_verbose_progress as _set_verbose_progress
    _set_verbose_progress(bool(args.verbose))
    set_strict(bool(getattr(args, "strict", False)))
    try:
        set_active_lens(getattr(args, "hypothesis", None))
    except re.error as exc:
        _print_error(f"--hypothesis is not a valid regular expression: {exc}")
        return 2
    if (
        getattr(args, "vt", False)
        and getattr(args, "dns", False)
        and "dns" not in ordered_steps
    ):
        ordered_steps.append("dns")

    if args.limit_protocols <= 0:
        _print_error("--limit-protocols must be a positive integer.")
        return 2
    if getattr(args, "packet", None) is not None and args.packet <= 0:
        _print_error("--packet must be a positive integer.")
        return 2
    if getattr(args, "ot_commands_sessions", 10) <= 0:
        _print_error("--ot-commands-sessions must be a positive integer.")
        return 2
    if getattr(args, "stream_port", None) is not None:
        if args.stream_port <= 0 or args.stream_port > 65535:
            _print_error("-port must be in the range 1-65535.")
            return 2
    if args.timeline_bins <= 0:
        _print_error("--timeline-bins must be a positive integer.")
        return 2
    if getattr(args, "carve_limit", 1) <= 0:
        _print_error("--carve-limit must be a positive integer.")
        return 2
    if getattr(args, "carve_max_bytes", 1) <= 0:
        _print_error("--carve-max-bytes must be a positive integer.")
        return 2
    if getattr(args, "carve_stream_bytes", 1) <= 0:
        _print_error("--carve-stream-bytes must be a positive integer.")
        return 2
    if getattr(args, "correlate_min", 1) <= 0:
        _print_error("--correlate-min must be a positive integer.")
        return 2
    if in_vain := parser.in_vain(asked, parser.given(args)):
        for text in in_vain:
            _print_error(text)
        return 2

    if args.timeline and not args.timeline_ip and not getattr(args, "email", False):
        _print_error(
            "--timeline requires -ip ADDRESS: the host to follow."
        )
        return 2
    if getattr(args, "hostname_name", None) and not (
        getattr(args, "hostnames", False)
        or getattr(args, "hostdetails", False)
        or getattr(args, "http", False)
        or getattr(args, "tls", False)
        or getattr(args, "tlsm", False)
        or getattr(args, "files", False)
    ):
        _print_error("-name requires --hostnames, --hostdetails, --http, --tls/--tlsm, or --files.")
        return 2
    if args.hostdetails and not (
        args.timeline_ip
        or getattr(args, "hostname_name", None)
        or getattr(args, "stream_port", None) is not None
        or getattr(args, "stream_search", None)
    ):
        _print_error(
            "--hostdetails requires -ip, -name, -port or -search: which host."
        )
        return 2
    ip_target_scope_requested = bool(
        args.timeline_ip
        and (
            args.timeline
            or args.hostdetails
            or getattr(args, "mac_lookup", False)
            or set(ordered_steps) - _WHOLE_FILE_STEPS
        )
    )
    if ip_target_scope_requested:
        try:
            ipaddress.ip_address(str(args.timeline_ip))
        except ValueError:
            _print_error("Invalid -ip value. Provide a valid IPv4/IPv6 address.")
            return 2
    if args.ioc and not args.ioc_file:
        _print_error("--ioc requires --ioc-file PATH: the list of indicators.")
        return 2
    if getattr(args, "stream_search", None) and not (
        getattr(args, "streams", False)
        or getattr(args, "webrequests", False)
        or getattr(args, "hostnames", False)
        or getattr(args, "hostdetails", False)
        or getattr(args, "http", False)
        or getattr(args, "tls", False)
        or getattr(args, "tlsm", False)
        or getattr(args, "files", False)
    ):
        _print_error(
            "-search requires --streams, --webrequests, --hostnames, --hostdetails, --http, --tls/--tlsm, or --files."
        )
        return 2
    if getattr(args, "stream_port", None) is not None and not (
        getattr(args, "streams", False)
        or getattr(args, "hostnames", False)
        or getattr(args, "hostdetails", False)
        or getattr(args, "http", False)
        or getattr(args, "tls", False)
        or getattr(args, "tlsm", False)
        or getattr(args, "files", False)
    ):
        _print_error("-port requires --streams, --hostnames, --hostdetails, --http, --tls/--tlsm, or --files.")
        return 2
    if getattr(args, "ip_lookup", False) and getattr(args, "lookup_mac", None):
        mac_value = str(getattr(args, "lookup_mac", "") or "").strip()
        canonical = re.sub(r"[^0-9a-fA-F]", "", mac_value)
        if len(canonical) != 12:
            _print_error(
                "Invalid -mac value. Use 12 hex characters (formats like aa:bb:cc:dd:ee:ff are supported)."
            )
            return 2

    time_start = parse_time_arg(getattr(args, "time_start", None))
    time_end = parse_time_arg(getattr(args, "time_end", None))
    if (args.time_start and time_start is None) or (args.time_end and time_end is None):
        _print_error(
            "Invalid --time-start or --time-end format. Use epoch seconds or ISO 8601 (e.g. 2025-01-01T00:00:00Z)."
        )
        return 2
    filters_enabled = _has_packet_filters(
        getattr(args, "bpf", None), time_start, time_end
    )
    if filters_enabled:
        unsupported = _collect_filter_incompatibilities(ordered_steps, plugins)
        if unsupported:
            _print_error("These plugins read the capture themselves, so no filter reaches them. Run them without --bpf/--time-start/--time-end:")
            for item in unsupported:
                _print_error(f"  - {item}")
            return 2

    if not is_scapy_available():
        _print_error("Scapy is required for packet analysis.")
        _print_error(
            "Install scapy (e.g., `pip install scapy`) or run `--self-check` for diagnostics."
        )
        return 2

    ot_commands_config: OtControlConfig | None = None
    if getattr(args, "ot_commands_config", None):
        try:
            ot_commands_config = load_ot_control_config(
                Path(args.ot_commands_config).expanduser()
            )
        except Exception as exc:
            _print_error(f"Invalid --ot-commands-config: {exc}")
            return 2

    case_dir = (
        Path(args.case_dir).expanduser() if getattr(args, "case_dir", None) else None
    )
    if case_dir:
        if args.case_name:
            safe_name = _sanitize_case_name(args.case_name)
            case_dir = case_dir / safe_name

    decrypt_config: DecryptConfig | None = None
    if getattr(args, "decrypt", False):
        tls_keylog = (
            Path(args.tls_keylog).expanduser()
            if getattr(args, "tls_keylog", None)
            else None
        )
        ssh_keylog = (
            Path(args.ssh_keylog).expanduser()
            if getattr(args, "ssh_keylog", None)
            else None
        )
        output_dir = (
            Path(args.decrypt_out).expanduser()
            if getattr(args, "decrypt_out", None)
            else None
        )
        if output_dir is None:
            output_dir = (case_dir / "decrypted") if case_dir else Path("decrypted")
        decrypt_config = DecryptConfig(
            enabled=True,
            tls_keylog=tls_keylog,
            ssh_keylog=ssh_keylog,
            output_dir=output_dir,
            limit=int(getattr(args, "decrypt_limit", 50) or 50),
        )
        if not tls_keylog and not ssh_keylog:
            _print_error("--decrypt needs keys: --tls-keylog FILE (the SSLKEYLOGFILE of a browser or curl) or --ssh-keylog FILE.")
            return 2
        for keylog in filter(None, (tls_keylog, ssh_keylog)):
            if not keylog.is_file():
                _print_error(f"Key log not found: {keylog}")
                return 2

    paths: list[Path] = []
    seen_paths: set[Path] = set()

    for raw_target in raw_targets:
        target = Path(raw_target).expanduser()

        if _has_glob_wildcards(str(raw_target)):
            wildcard_paths = _expand_target_wildcard(
                Path(raw_target), recursive=args.recursive
            )
            if not wildcard_paths:
                _print_error(
                    f"No pcap/pcapng files found matching pattern: {raw_target}"
                )
                return 2
            for path in wildcard_paths:
                if path not in seen_paths:
                    seen_paths.add(path)
                    paths.append(path)
            continue

        if not target.exists():
            typed = str(raw_target)
            option = "-ip" if is_valid_ip(typed) else "-mac" if _MAC_RE.fullmatch(typed) else ""
            _print_error(f"Target not found: {typed}" + (f" (did you mean {option} {typed}?)" if option else ""))
            return 2

        if target.is_file():
            # Judged by the file header, never the extension: a capture saved
            # without one (rotating cap_<n>_<timestamp> files) is accepted, and
            # a file with a .pcap name but no capture magic is refused instead
            # of being read as an empty capture and reported as zero packets.
            if detect_file_type(target) == "unknown":
                _print_error(f"{raw_target} {why_not_a_capture(target)}")
                return 2
            resolved = target
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                paths.append(resolved)
            continue

        rejected: list[Path] = []
        discovered = find_pcaps(target, recursive=args.recursive, rejected=rejected)
        if rejected:
            shown = ", ".join(str(item) for item in rejected[:3])
            more = f" (+{len(rejected) - 3} more)" if len(rejected) > 3 else ""
            _print_error(
                f"Skipped {plural(len(rejected), 'file')} named like captures but without "
                f"a pcap/pcapng header: {shown}{more}"
            )
        for path in discovered:
            if path not in seen_paths:
                seen_paths.add(path)
                paths.append(path)

    if not paths:
        _print_error("No pcap/pcapng files found.")
        return 2

    set_auto_decode_enabled(not getattr(args, "no_auto_decode", False))
    for spec in getattr(args, "decode_as", None) or []:
        try:
            for override in register_decode_as(spec):
                _print_error(f"Decode-as: {override.describe()}")
        except DecodeAsError as exc:
            _print_error(str(exc))
            return 2

    if not getattr(args, "no_join_parts", False):
        paths, part_groups = group_split_captures(paths)
        for group in part_groups:
            note = (
                f"Joined {len(group.parts)} split-capture parts as one capture: "
                f"{group.base} ({group.parts[0].name} .. {group.parts[-1].name})"
            )
            if group.missing:
                shown = ", ".join(f"{index:03d}" for index in group.missing[:8])
                more = " ..." if len(group.missing) > 8 else ""
                note += f"; MISSING parts {shown}{more} - results have a gap"
            _print_error(note)

    export_json_path = (
        Path(args.json).expanduser() if getattr(args, "json", None) else None
    )
    export_csv_path = (
        Path(args.csv).expanduser() if getattr(args, "csv", None) else None
    )
    export_sqlite_path = (
        Path(args.sqlite).expanduser() if getattr(args, "sqlite", None) else None
    )
    if case_dir and not (export_json_path or export_csv_path or export_sqlite_path):
        export_json_path = case_dir / "pcapper.json"

    def _run_analysis() -> int:
        suricata_rules_path = (
            Path(args.suricata_rules).expanduser()
            if getattr(args, "suricata_rules", None)
            else None
        )
        suricata_config_path = (
            Path(args.suricata_config).expanduser()
            if getattr(args, "suricata_config", None)
            else None
        )
        if getattr(args, "suricata", False):
            for label_text, candidate in (
                ("Suricata rules", suricata_rules_path),
                ("Suricata config", suricata_config_path),
            ):
                if candidate is None:
                    continue
                if not candidate.exists():
                    _print_error(f"{label_text} file not found: {candidate}")
                    return 2
                if not candidate.is_file():
                    _print_error(f"{label_text} path is not a file: {candidate}")
                    return 2
                if not os.access(candidate, os.R_OK):
                    _print_error(f"{label_text} file is not readable: {candidate}")
                    return 2
        # The terminal display: a progress bar per capture, or with -v the
        # detail (pass percentages, analysis timing, library warnings).
        with display_session(
            verbose=bool(args.verbose), status=not args.no_status, color=not args.no_color
        ):
            return _analyze_paths(
                paths,
                args.limit_protocols,
                show_base=args.base,
                show_status=not args.no_status,
                search_query=args.search,
                search_case=args.search_case,
                show_vlan=args.vlan,
                show_icmp=args.icmp,
                show_dns=args.dns,
                dns_vt=args.vt,
                ip_geo=getattr(args, "ip_geo", False),
                show_http=args.http,
                show_webrequests=getattr(args, "webrequests", False),
                webrequests_post_only=bool(getattr(args, "webrequests_post_only", False)),
                webrequests_high_only=bool(getattr(args, "webrequests_high_only", False)),
                webrequests_host_view=bool(getattr(args, "webrequests_host_view", False)),
                show_ftp=args.ftp,
                show_aim=getattr(args, "aim", False),
                show_tls=args.tls,
                show_ssh=args.ssh,
                show_rdp=args.rdp,
                show_telnet=args.telnet,
                show_vnc=args.vnc,
                show_teamviewer=args.teamviewer,
                show_winrm=args.winrm,
                show_wmi=args.wmi or args.wmic,
                show_powershell=args.powershell,
                show_malware=getattr(args, "malware", False),
                show_syslog=args.syslog,
                show_snmp=args.snmp,
                show_email=getattr(args, "email", False),
                show_rpc=args.rpc,
                show_tcp=args.tcp,
                show_udp=args.udp,
                show_exfil=args.exfil,
                show_sizes=args.sizes,
                show_ips=args.ips,
                show_ip_lookup=getattr(args, "ip_lookup", False),
                show_mac_lookup=getattr(args, "mac_lookup", False),
                show_beacon=args.beacon,
                show_scan=getattr(args, "scan", False),
                show_threats=args.threats,
                show_mitre=getattr(args, "mitre", False),
                show_suricata=getattr(args, "suricata", False),
                suricata_rules=suricata_rules_path,
                suricata_config=suricata_config_path,
                suricata_eve_types={
                    item.strip().lower()
                    for item in str(getattr(args, "suricata_eve_types", "") or "").split(
                        ","
                    )
                    if item.strip()
                }
                or None,
                suricata_suppress_sid={
                    item.strip()
                    for item in str(getattr(args, "suricata_suppress_sid", "") or "").split(
                        ","
                    )
                    if item.strip()
                }
                or None,
                suricata_only_sid={
                    item.strip()
                    for item in str(getattr(args, "suricata_only_sid", "") or "").split(",")
                    if item.strip()
                }
                or None,
                suricata_strict=bool(getattr(args, "suricata_strict", False)),
                show_files=args.files,
                files_executable_only=bool(getattr(args, "files_executable_only", False)),
                show_overview=getattr(args, "overview", False),
                show_protocols=args.protocols,
                show_routing=args.routing,
                show_services=args.services,
                show_smb=args.smb,
                show_nfs=args.nfs,
                show_strings=args.strings,
                show_creds=args.creds,
                show_secrets_scan=getattr(args, "secrets", False),
                show_certificates=args.certificates,
                show_health=args.health,
                show_compromised=getattr(args, "compromised", False),
                show_hostnames=args.hostnames,
                hostname_name=getattr(args, "hostname_name", None),
                show_hostdetails=args.hostdetails,
                show_timeline=args.timeline,
                timeline_ip=args.timeline_ip,
                lookup_mac=getattr(args, "lookup_mac", None),
                timeline_bins=args.timeline_bins,
                timeline_categories=timeline_categories,
                timeline_categories_invert=bool(
                    getattr(args, "timeline_categories_invert", False)
                ),
                show_ntlm=args.ntlm,
                show_netbios=args.netbios,
                show_arp=args.arp,
                show_dhcp=getattr(args, "dhcp", False),
                show_modbus=args.modbus,
                show_dnp3=args.dnp3,
                show_iec104=args.iec104,
                show_bacnet=args.bacnet,
                show_enip=args.enip,
                show_profinet=args.profinet,
                show_s7=args.s7,
                show_opc=args.opc,
                show_ethercat=args.ethercat,
                show_fins=args.fins,
                show_crimson=args.crimson,
                show_pcworx=args.pcworx,
                show_melsec=args.melsec,
                show_cip=args.cip,
                show_codesys=args.codesys,
                show_niagara=args.niagara,
                show_mms=args.mms,
                show_srtp=args.srtp,
                show_df1=args.df1,
                show_pccc=args.pccc,
                show_csp=args.csp,
                show_modicon=args.modicon,
                show_yokogawa=args.yokogawa,
                show_honeywell=args.honeywell,
                show_mqtt=args.mqtt,
                show_coap=args.coap,
                show_hart=args.hart,
                show_prconos=args.prconos,
                show_iccp=args.iccp,
                show_control_loop=getattr(args, "control_loop", False),
                show_safety=getattr(args, "safety", False),
                verbose=args.verbose,
                extract_name=args.extract,
                view_name=args.view,
                view_raw=args.view_raw,
                hash_name=getattr(args, "hash_name", None),
                packet_index=args.packet,
                show_domain=args.domain,
                show_ldap=args.ldap,
                show_kerberos=args.kerberos,
                ordered_steps=ordered_steps,
                summarize=args.summarize,
                show_quic=getattr(args, "quic", False),
                show_qos=getattr(args, "qos", False),
                show_wlan=getattr(args, "wlan", False),
                show_http2=getattr(args, "http2", False),
                show_encrypted_dns=getattr(args, "encrypted_dns", False),
                show_ntp=getattr(args, "ntp", False),
                show_ssdp=getattr(args, "ssdp", False),
                show_socks=getattr(args, "socks", False),
                show_vpn=getattr(args, "vpn", False),
                show_goose=getattr(args, "goose", False),
                show_sv=getattr(args, "sv", False),
                show_lldp=getattr(args, "lldp", False),
                show_ptp=getattr(args, "ptp", False),
                show_synchrophasor=getattr(args, "synchrophasor", False),
                show_bsap=getattr(args, "bsap", False),
                show_genisys=getattr(args, "genisys", False),
                show_opc_classic=getattr(args, "opc_classic", False),
                show_streams=getattr(args, "streams", False),
                stream_id=getattr(args, "stream_id", None),
                stream_search=getattr(args, "stream_search", None),
                stream_port=getattr(args, "stream_port", None),
                streams_established=getattr(args, "streams_established", False),
                streams_full=getattr(args, "streams_full", False),
                show_voip=getattr(args, "voip", False) or getattr(args, "sip", False),
                voip_out=Path(args.voip_out).expanduser()
                if getattr(args, "voip_out", None)
                else None,
                show_carve=getattr(args, "carve", False),
                carve_out=Path(args.carve_out).expanduser()
                if getattr(args, "carve_out", None)
                else None,
                carve_limit=getattr(args, "carve_limit", 100),
                carve_max_bytes=getattr(args, "carve_max_bytes", 2 * 1024 * 1024),
                carve_stream_bytes=getattr(args, "carve_stream_bytes", 8 * 1024 * 1024),
                show_obfuscation=getattr(args, "obfuscation", False),
                show_ctf=getattr(args, "ctf", False),
                show_ioc=getattr(args, "ioc", False),
                ioc_file=getattr(args, "ioc_file", None),
                show_pcapmeta=getattr(args, "pcapmeta", False),
                show_ot_commands=getattr(args, "ot_commands", False),
                show_ot_commands_fast=getattr(args, "ot_commands_fast", False),
                ot_commands_config=ot_commands_config,
                ot_commands_sessions_limit=getattr(args, "ot_commands_sessions", 10),
                show_iec101_103=getattr(args, "iec101_103", False),
                bpf=getattr(args, "bpf", None),
                time_start=time_start,
                time_end=time_end,
                export_json_path=export_json_path,
                export_csv_path=export_csv_path,
                export_sqlite_path=export_sqlite_path,
                case_dir=case_dir,
                log_config=log_config,
                plugins=plugins,
                ruleset=ruleset,
                baseline_out=baseline_out,
                baseline_ref=baseline_ref,
                baseline_fast=getattr(args, "baseline_fast", False),
                decrypt_config=decrypt_config,
                correlate_requested=getattr(args, "correlate", False),
                correlate_min=getattr(args, "correlate_min", 2),
                auto_decode_enabled=not getattr(args, "no_auto_decode", False),
                jobs=_resolve_jobs(getattr(args, "jobs", None)),
                split=(os.cpu_count() or 1) if getattr(args, "split", 1) == 0 else max(1, getattr(args, "split", 1)),
            )

    def _record_run(end_time: datetime, exit_code: int | None) -> None:
        if not case_dir:
            return
        try:
            restrict_dir_permissions(case_dir)
        except OSError:
            pass
        written = add_run(case_dir, str(getattr(args, "case_id", None) or getattr(args, "case_name", None) or ""), run_record(
            analyst=str(getattr(args, "case_analyst", None) or os.environ.get("PCAPPER_ANALYST", "")),
            notes=str(getattr(args, "case_notes", None) or ""), version=__version__,
            argv=[redact_sensitive_text(item) for item in sys.argv] if output_redaction_enabled() else list(sys.argv),
            config_path=str(config_result.path or ""), inputs=paths, start_time=run_start, end_time=end_time, exit_code=exit_code,
            case_dir=case_dir, files_before=files_before))
        if written.name != RECORD:
            _print_error(f"{case_dir / RECORD} can't be read as the record of a case: this run is in {written.name}")

    files_before = files_in(case_dir) if case_dir and case_dir.is_dir() else {}
    run_start = datetime.now(timezone.utc)
    if not args.profile:
        result = _run_analysis()
        _record_run(datetime.now(timezone.utc), result)
        _log_event(log_config, "end", status="ok" if result == 0 else "fail")
        return result

    import cProfile
    import io
    import pstats

    profiler = cProfile.Profile()
    profiler.enable()
    try:
        result = _run_analysis()
    finally:
        profiler.disable()
        stream = io.StringIO()
        stats = pstats.Stats(profiler, stream=stream).sort_stats("cumtime")
        stats.print_stats(40)
        print(stream.getvalue(), file=sys.stderr)
        if args.profile_out:
            out_path = Path(args.profile_out).expanduser()
            _dump_profile_private(profiler, out_path)
    _record_run(datetime.now(timezone.utc), result)
    _log_event(log_config, "end", status="ok" if result == 0 else "fail")
    return result
