"""The reports as text: one module per analyzer, on the shared parts in
:mod:`._style` and :mod:`._common`. The program takes its renderers from here."""

# ruff: noqa: F401

from ._common import (
    set_quiet_mode,
    set_verbose_output,
)
from ._style import set_report_limit
from ._ot import (
    render_bacnet_summary,
    render_bsap_summary,
    render_coap_summary,
    render_codesys_summary,
    render_crimson_summary,
    render_csp_summary,
    render_df1_summary,
    render_dnp3_summary,
    render_ethercat_summary,
    render_fins_summary,
    render_genisys_summary,
    render_hart_summary,
    render_honeywell_summary,
    render_iccp_summary,
    render_iec101_103_summary,
    render_iec104_summary,
    render_melsec_summary,
    render_mms_summary,
    render_modicon_summary,
    render_mqtt_summary,
    render_niagara_summary,
    render_opc_summary,
    render_ot_extra_summary,
    render_pccc_summary,
    render_pcworx_summary,
    render_prconos_summary,
    render_profinet_summary,
    render_s7_summary,
    render_safety_summary,
    render_srtp_summary,
    render_synchrophasor_summary,
    render_yokogawa_summary,
)
from .aim import render_aim_summary
from .arp import render_arp_summary
from .baseline import (
    render_baseline_delta,
    render_baseline_profile,
)
from .beacon import render_beacon_summary
from .carve import render_carve_summary
from .certificates import render_certificates_summary
from .cip import render_cip_summary
from .compromised import render_compromised_summary
from .control_loop import render_control_loop_summary
from .correlation import render_correlation_summary
from .creds import render_creds_summary
from .ctf import render_ctf_summary
from .decode import render_decode_summary
from .decrypt import render_decrypt_summary
from .dhcp import render_dhcp_summary
from .dns import render_dns_summary
from .dnsqueries import render_dnsqueries_summary
from .domain import render_domain_summary
from .email import render_email_summary
from .encrypted_dns import render_encrypted_dns_summary
from .enip import render_enip_summary
from .exfil import render_exfil_summary
from .files import render_files_summary
from .ftp import render_ftp_summary
from .generic import render_generic
from .goose import render_goose_summary
from .health import render_health_summary
from .hostdetails import render_hostdetails_summary
from .hostname import render_hostname_summary
from .http import render_http_summary
from .http2 import render_http2_summary
from .icmp import render_icmp_summary
from .ioc import render_ioc_summary
from .ip_lookup import render_ip_lookup_summary
from .ips import render_ips_summary
from .kerberos import render_kerberos_summary
from .ldap import render_ldap_summary
from .lldp_dcp import render_lldp_dcp_summary
from .mac_lookup import render_mac_lookup_summary
from .malware import render_malware_summary
from .mitre import render_mitre_summary
from .modbus import render_modbus_summary
from .netbios import render_netbios_summary
from .nfs import render_nfs_summary
from .ntlm import render_ntlm_summary
from .ntp import render_ntp_summary
from .obfuscation import render_obfuscation_summary
from .opc_classic import render_opc_classic_summary
from .ot_commands import render_ot_commands_summary
from .overview import render_overview_summary
from .packet import render_packet
from .pcapmeta import render_pcapmeta_summary
from .powershell import render_powershell_summary
from .protocols import render_protocols_summary
from .ptp import render_ptp_summary
from .qos import render_qos_summary
from .quic import render_quic_summary
from .rdp import render_rdp_summary
from .routing import render_routing_summary
from .rpc import render_rpc_summary
from .rules import render_rules_summary
from .scan import render_scan_summary
from .search import (
    render_search_rollup,
    render_search_summary,
)
from .secrets import render_secrets_summary
from .self_check import render_self_check
from .services import render_services_summary
from .sizes import render_sizes_summary
from .smb import render_smb_summary
from .snmp import render_snmp_summary
from .socks import render_socks_summary
from .ssdp import render_ssdp_summary
from .ssh import render_ssh_summary
from .streams import render_streams_summary
from .strings import render_strings_summary
from .summary import render_summary
from .suricata import render_suricata_summary
from .sv import render_sv_summary
from .syslog import render_syslog_summary
from .tcp import render_tcp_summary
from .teamviewer import render_teamviewer_summary
from .telnet import render_telnet_summary
from .threats import render_threats_summary
from .timeline import render_timeline_summary
from .tls import render_tls_summary
from .udp import render_udp_summary
from .vlan import render_vlan_summary
from .vnc import render_vnc_summary
from .voip import render_voip_summary
from .vpn import render_vpn_summary
from .webrequests import render_webrequests_summary
from .winrm import render_winrm_summary
from .wlan import render_wlan_summary
from .wmic import render_wmic_summary
