"""The names of what SNMP reads and writes: the objects of the common MIBs, what a
part of the tree holds in plain words, the traps, and the vendors by number."""

from __future__ import annotations

import functools
from typing import Optional

from .utils import whole_number

# A table (or group) of the tree and the names of its columns 1, 2, 3 ...; a number is given where some are left out.
_TABLES = """\
1.3.6.1.2.1.1 sysDescr sysObjectID sysUpTime sysContact sysName sysLocation sysServices sysORLastChange sysORTable
1.3.6.1.2.1.1.9.1 sysORIndex sysORID sysORDescr sysORUpTime
1.3.6.1.2.1.2 ifNumber ifTable
1.3.6.1.2.1.2.2.1 ifIndex ifDescr ifType ifMtu ifSpeed ifPhysAddress ifAdminStatus ifOperStatus ifLastChange ifInOctets ifInUcastPkts
  ifInNUcastPkts ifInDiscards ifInErrors ifInUnknownProtos ifOutOctets ifOutUcastPkts ifOutNUcastPkts ifOutDiscards ifOutErrors ifOutQLen
  ifSpecific
1.3.6.1.2.1.31.1.1.1 ifName ifInMulticastPkts ifInBroadcastPkts ifOutMulticastPkts ifOutBroadcastPkts ifHCInOctets ifHCInUcastPkts
  ifHCInMulticastPkts ifHCInBroadcastPkts ifHCOutOctets ifHCOutUcastPkts ifHCOutMulticastPkts ifHCOutBroadcastPkts ifLinkUpDownTrapEnable
  ifHighSpeed ifPromiscuousMode ifConnectorPresent ifAlias ifCounterDiscontinuityTime
1.3.6.1.2.1.3.1.1 atIfIndex atPhysAddress atNetAddress
1.3.6.1.2.1.4 ipForwarding ipDefaultTTL ipInReceives ipInHdrErrors ipInAddrErrors ipForwDatagrams ipInUnknownProtos ipInDiscards ipInDelivers
  ipOutRequests ipOutDiscards ipOutNoRoutes ipReasmTimeout ipReasmReqds ipReasmOKs ipReasmFails ipFragOKs ipFragFails ipFragCreates ipAddrTable
  ipRouteTable ipNetToMediaTable ipRoutingDiscards ipForward ipv6IpForwarding ipv6IpDefaultHopLimit ipv4InterfaceTableLastChange
  ipv4InterfaceTable ipv6InterfaceTableLastChange ipv6InterfaceTable ipTrafficStats ipAddressPrefixTable ipAddressSpinLock ipAddressTable
  ipNetToPhysicalTable ipv6ScopeZoneIndexTable ipDefaultRouterTable ipv6RouterAdvertSpinLock ipv6RouterAdvertTable
1.3.6.1.2.1.4.20.1 ipAdEntAddr ipAdEntIfIndex ipAdEntNetMask ipAdEntBcastAddr ipAdEntReasmMaxSize
1.3.6.1.2.1.4.21.1 ipRouteDest ipRouteIfIndex ipRouteMetric1 ipRouteMetric2 ipRouteMetric3 ipRouteMetric4 ipRouteNextHop ipRouteType ipRouteProto
  ipRouteAge ipRouteMask ipRouteMetric5 ipRouteInfo
1.3.6.1.2.1.4.22.1 ipNetToMediaIfIndex ipNetToMediaPhysAddress ipNetToMediaNetAddress ipNetToMediaType
1.3.6.1.2.1.4.24.4.1 ipCidrRouteDest ipCidrRouteMask ipCidrRouteTos ipCidrRouteNextHop ipCidrRouteIfIndex ipCidrRouteType ipCidrRouteProto
  ipCidrRouteAge ipCidrRouteInfo ipCidrRouteNextHopAS ipCidrRouteMetric1 ipCidrRouteMetric2 ipCidrRouteMetric3 ipCidrRouteMetric4
  ipCidrRouteMetric5 ipCidrRouteStatus
1.3.6.1.2.1.4.24.7.1 inetCidrRouteDestType inetCidrRouteDest inetCidrRoutePfxLen inetCidrRoutePolicy inetCidrRouteNextHopType inetCidrRouteNextHop
  inetCidrRouteIfIndex inetCidrRouteType inetCidrRouteProto inetCidrRouteAge inetCidrRouteNextHopAS inetCidrRouteMetric1 inetCidrRouteMetric2
  inetCidrRouteMetric3 inetCidrRouteMetric4 inetCidrRouteMetric5 inetCidrRouteStatus
1.3.6.1.2.1.4.34.1 ipAddressAddrType ipAddressAddr ipAddressIfIndex ipAddressType ipAddressPrefix ipAddressOrigin ipAddressStatus ipAddressCreated
  ipAddressLastChanged ipAddressRowStatus ipAddressStorageType
1.3.6.1.2.1.4.35.1 ipNetToPhysicalIfIndex ipNetToPhysicalNetAddressType ipNetToPhysicalNetAddress ipNetToPhysicalPhysAddress
  ipNetToPhysicalLastUpdated ipNetToPhysicalType ipNetToPhysicalState ipNetToPhysicalRowStatus
1.3.6.1.2.1.6 tcpRtoAlgorithm tcpRtoMin tcpRtoMax tcpMaxConn tcpActiveOpens tcpPassiveOpens tcpAttemptFails tcpEstabResets tcpCurrEstab tcpInSegs
  tcpOutSegs tcpRetransSegs tcpConnTable tcpInErrs tcpOutRsts ipv6TcpConnTable tcpHCInSegs tcpHCOutSegs tcpConnectionTable tcpListenerTable
1.3.6.1.2.1.6.13.1 tcpConnState tcpConnLocalAddress tcpConnLocalPort tcpConnRemAddress tcpConnRemPort
1.3.6.1.2.1.6.19.1 tcpConnectionLocalAddressType tcpConnectionLocalAddress tcpConnectionLocalPort tcpConnectionRemAddressType
  tcpConnectionRemAddress tcpConnectionRemPort tcpConnectionState tcpConnectionProcess
1.3.6.1.2.1.6.20.1 tcpListenerLocalAddressType tcpListenerLocalAddress tcpListenerLocalPort tcpListenerProcess
1.3.6.1.2.1.7 udpInDatagrams udpNoPorts udpInErrors udpOutDatagrams udpTable ipv6UdpTable udpEndpointTable udpHCInDatagrams udpHCOutDatagrams
1.3.6.1.2.1.7.5.1 udpLocalAddress udpLocalPort
1.3.6.1.2.1.7.7.1 udpEndpointLocalAddressType udpEndpointLocalAddress udpEndpointLocalPort udpEndpointRemoteAddressType udpEndpointRemoteAddress
  udpEndpointRemotePort udpEndpointInstance udpEndpointProcess
1.3.6.1.2.1.11 snmpInPkts snmpOutPkts snmpInBadVersions snmpInBadCommunityNames snmpInBadCommunityUses snmpInASNParseErrs snmpInBadTypes
  snmpInTooBigs snmpInNoSuchNames snmpInBadValues snmpInReadOnlys snmpInGenErrs snmpInTotalReqVars snmpInTotalSetVars snmpInGetRequests
  snmpInGetNexts snmpInSetRequests snmpInGetResponses snmpInTraps snmpOutTooBigs snmpOutNoSuchNames snmpOutBadValues snmpOutReadOnlys
  snmpOutGenErrs snmpOutGetRequests snmpOutGetNexts snmpOutSetRequests snmpOutGetResponses snmpOutTraps snmpEnableAuthenTraps snmpSilentDrops
  snmpProxyDrops
1.3.6.1.2.1.25.1 hrSystemUptime hrSystemDate hrSystemInitialLoadDevice hrSystemInitialLoadParameters hrSystemNumUsers hrSystemProcesses
  hrSystemMaxProcesses
1.3.6.1.2.1.25.2 hrStorageTypes hrMemorySize hrStorageTable
1.3.6.1.2.1.25.2.3.1 hrStorageIndex hrStorageType hrStorageDescr hrStorageAllocationUnits hrStorageSize hrStorageUsed hrStorageAllocationFailures
1.3.6.1.2.1.25.3.2.1 hrDeviceIndex hrDeviceType hrDeviceDescr hrDeviceID hrDeviceStatus hrDeviceErrors
1.3.6.1.2.1.25.3.3.1 hrProcessorFrwID hrProcessorLoad
1.3.6.1.2.1.25.3.5.1 hrPrinterStatus hrPrinterDetectedErrorState
1.3.6.1.2.1.25.3.8.1 hrFSIndex hrFSMountPoint hrFSRemoteMountPoint hrFSType hrFSAccess hrFSBootable hrFSStorageIndex hrFSLastFullBackupDate
  hrFSLastPartialBackupDate
1.3.6.1.2.1.25.4 hrSWOSIndex hrSWRunTable
1.3.6.1.2.1.25.4.2.1 hrSWRunIndex hrSWRunName hrSWRunID hrSWRunPath hrSWRunParameters hrSWRunType hrSWRunStatus
1.3.6.1.2.1.25.5.1.1 hrSWRunPerfCPU hrSWRunPerfMem
1.3.6.1.2.1.25.6.3.1 hrSWInstalledIndex hrSWInstalledName hrSWInstalledID hrSWInstalledType hrSWInstalledDate
1.3.6.1.2.1.17.1 dot1dBaseBridgeAddress dot1dBaseNumPorts dot1dBaseType dot1dBasePortTable
1.3.6.1.2.1.17.1.4.1 dot1dBasePort dot1dBasePortIfIndex dot1dBasePortCircuit dot1dBasePortDelayExceededDiscards dot1dBasePortMtuExceededDiscards
1.3.6.1.2.1.17.2 dot1dStpProtocolSpecification dot1dStpPriority dot1dStpTimeSinceTopologyChange dot1dStpTopChanges dot1dStpDesignatedRoot
  dot1dStpRootCost dot1dStpRootPort dot1dStpMaxAge dot1dStpHelloTime dot1dStpHoldTime dot1dStpForwardDelay dot1dStpBridgeMaxAge
  dot1dStpBridgeHelloTime dot1dStpBridgeForwardDelay dot1dStpPortTable dot1dStpVersion dot1dStpTxHoldCount 19:dot1dStpExtPortTable
1.3.6.1.2.1.17.2.15.1 dot1dStpPort dot1dStpPortPriority dot1dStpPortState dot1dStpPortEnable dot1dStpPortPathCost dot1dStpPortDesignatedRoot
  dot1dStpPortDesignatedCost dot1dStpPortDesignatedBridge dot1dStpPortDesignatedPort dot1dStpPortForwardTransitions dot1dStpPortPathCost32
1.3.6.1.2.1.17.4.3.1 dot1dTpFdbAddress dot1dTpFdbPort dot1dTpFdbStatus
1.3.6.1.2.1.17.7.1.2.2.1 dot1qTpFdbAddress dot1qTpFdbPort dot1qTpFdbStatus
1.3.6.1.2.1.17.7.1.4.3.1 dot1qVlanStaticName dot1qVlanStaticEgressPorts dot1qVlanForbiddenEgressPorts dot1qVlanStaticUntaggedPorts
  dot1qVlanStaticRowStatus
1.3.6.1.2.1.17.7.1.4.5.1 dot1qPvid dot1qPortAcceptableFrameTypes dot1qPortIngressFiltering dot1qPortGvrpStatus dot1qPortGvrpFailedRegistrations
  dot1qPortGvrpLastPduOrigin dot1qPortRestrictedVlanRegistration
1.3.6.1.2.1.47.1.1.1.1 entPhysicalIndex entPhysicalDescr entPhysicalVendorType entPhysicalContainedIn entPhysicalClass entPhysicalParentRelPos
  entPhysicalName entPhysicalHardwareRev entPhysicalFirmwareRev entPhysicalSoftwareRev entPhysicalSerialNum entPhysicalMfgName
  entPhysicalModelName entPhysicalAlias entPhysicalAssetID entPhysicalIsFRU entPhysicalMfgDate entPhysicalUris entPhysicalUUID
1.3.6.1.2.1.43.5.1.1 prtGeneralConfigChanges prtGeneralCurrentLocalization prtGeneralReset prtGeneralCurrentOperator prtGeneralServicePerson
  prtInputDefaultIndex prtOutputDefaultIndex prtMarkerDefaultIndex prtMediaPathDefaultIndex prtConsoleLocalization prtConsoleNumberOfDisplayLines
  prtConsoleNumberOfDisplayChars prtConsoleDisable prtAuxiliarySheetStartupPage prtAuxiliarySheetBannerPage prtGeneralPrinterName
  prtGeneralSerialNumber prtAlertCriticalEvents prtAlertAllEvents
1.3.6.1.2.1.43.11.1.1 prtMarkerSuppliesIndex prtMarkerSuppliesMarkerIndex prtMarkerSuppliesColorantIndex prtMarkerSuppliesClass
  prtMarkerSuppliesType prtMarkerSuppliesDescription prtMarkerSuppliesSupplyUnit prtMarkerSuppliesMaxCapacity prtMarkerSuppliesLevel
1.3.6.1.2.1.43.18.1.1 prtAlertIndex prtAlertSeverityLevel prtAlertTrainingLevel prtAlertGroup prtAlertGroupIndex prtAlertLocation prtAlertCode
  prtAlertDescription prtAlertTime
1.3.6.1.2.1.43.14.1.1 prtChannelIndex prtChannelType prtChannelProtocolVersion prtChannelCurrentJobCntlLangIndex
  prtChannelDefaultPageDescLangIndex prtChannelState prtChannelIfIndex prtChannelStatus prtChannelInformation
1.3.6.1.2.1.43.16.5.1 prtConsoleDisplayBufferIndex prtConsoleDisplayBufferText
1.3.6.1.2.1.33.1.1 upsIdentManufacturer upsIdentModel upsIdentUPSSoftwareVersion upsIdentAgentSoftwareVersion upsIdentName upsIdentAttachedDevices
1.3.6.1.2.1.33.1.2 upsBatteryStatus upsSecondsOnBattery upsEstimatedMinutesRemaining upsEstimatedChargeRemaining upsBatteryVoltage
  upsBatteryCurrent upsBatteryTemperature
1.3.6.1.2.1.33.1.4 upsOutputSource upsOutputFrequency upsOutputNumLines upsOutputTable
1.3.6.1.2.1.33.1.8 upsShutdownType upsShutdownAfterDelay upsStartupAfterDelay upsRebootWithDuration upsAutoRestart
1.3.6.1.6.3.1.1.4 snmpTrapOID 3:snmpTrapEnterprise
1.3.6.1.6.3.1.1.5 coldStart warmStart linkDown linkUp authenticationFailure
1.3.6.1.6.3.10.2.1 snmpEngineID snmpEngineBoots snmpEngineTime snmpEngineMaxMessageSize
1.3.6.1.6.3.15.1.1 usmStatsUnsupportedSecLevels usmStatsNotInTimeWindows usmStatsUnknownUserNames usmStatsUnknownEngineIDs usmStatsWrongDigests
  usmStatsDecryptionErrors
1.3.6.1.6.3.15.1.2.2.1 usmUserEngineID usmUserName usmUserSecurityName usmUserCloneFrom usmUserAuthProtocol usmUserAuthKeyChange
  usmUserOwnAuthKeyChange usmUserPrivProtocol usmUserPrivKeyChange usmUserOwnPrivKeyChange usmUserPublic usmUserStorageType usmUserStatus
1.3.6.1.6.3.16.1.2.1 vacmSecurityModel vacmSecurityName vacmGroupName vacmSecurityToGroupStorageType vacmSecurityToGroupStatus
1.3.6.1.6.3.16.1.4.1 vacmAccessContextPrefix vacmAccessSecurityModel vacmAccessSecurityLevel vacmAccessContextMatch vacmAccessReadViewName
  vacmAccessWriteViewName vacmAccessNotifyViewName vacmAccessStorageType vacmAccessStatus
1.3.6.1.6.3.16.1.5.2.1 vacmViewTreeFamilyViewName vacmViewTreeFamilySubtree vacmViewTreeFamilyMask vacmViewTreeFamilyType
  vacmViewTreeFamilyStorageType vacmViewTreeFamilyStatus
1.3.6.1.6.3.18.1.1.1 snmpCommunityIndex snmpCommunityName snmpCommunitySecurityName snmpCommunityContextEngineID snmpCommunityContextName
  snmpCommunityTransportTag snmpCommunityStorageType snmpCommunityStatus
1.3.6.1.6.3.18.1 snmpCommunityTable snmpTargetAddrExtTable snmpTrapAddress snmpTrapCommunity
1.3.6.1.6.3.12.1.2.1 snmpTargetAddrName snmpTargetAddrTDomain snmpTargetAddrTAddress snmpTargetAddrTimeout snmpTargetAddrRetryCount
  snmpTargetAddrTagList snmpTargetAddrParams snmpTargetAddrStorageType snmpTargetAddrRowStatus
1.3.6.1.2.1.33.2 upsTrapOnBattery upsTrapTestCompleted upsTrapAlarmEntryAdded upsTrapAlarmEntryRemoved
1.3.6.1.2.1.17.0 newRoot topologyChange
1.3.6.1.2.1.47.2.0 entConfigChange
1.3.6.1.2.1.15.0 bgpEstablishedNotification bgpBackwardTransNotification
1.3.6.1.2.1.15.7 bgpEstablished bgpBackwardTransition
1.3.6.1.2.1.14.16.2 ospfVirtIfStateChange ospfNbrStateChange ospfVirtNbrStateChange ospfIfConfigError ospfVirtIfConfigError ospfIfAuthFailure
  ospfVirtIfAuthFailure ospfIfRxBadPacket ospfVirtIfRxBadPacket ospfTxRetransmit ospfVirtIfTxRetransmit ospfOriginateLsa ospfMaxAgeLsa
  ospfLsdbOverflow ospfLsdbApproachingOverflow ospfIfStateChange ospfNssaTranslatorStatusChange ospfRestartStatusChange
  ospfNbrRestartHelperStatusChange ospfVirtNbrRestartHelperStatusChange
1.3.6.1.2.1.68.0 vrrpTrapNewMaster vrrpTrapAuthFailure
1.3.6.1.2.1.16.0 risingAlarm fallingAlarm
1.3.6.1.2.1.43.18.2.0 printerV2Alert
1.3.6.1.4.1.9.9.96.1.1.1.1 ccCopyIndex ccCopyProtocol ccCopySourceFileType ccCopyDestFileType ccCopyServerAddress ccCopyFileName ccCopyUserName
  ccCopyUserPassword ccCopyNotificationOnCompletion ccCopyState ccCopyTimeStarted ccCopyTimeCompleted ccCopyFailCause ccCopyEntryRowStatus
  ccCopyServerAddressType ccCopyServerAddressRev1
1.3.6.1.4.1.9.2.1 5:authAddr 48:netConfigAddr netConfigName netConfigSet hostConfigAddr hostConfigName hostConfigSet writeMem writeNet
1.3.6.1.4.1.9.2.9 9:tsMsgSend
1.3.6.1.4.1.8072.1.3.2.2.1 nsExtendToken nsExtendCommand nsExtendArgs nsExtendInput nsExtendCacheTime nsExtendExecType nsExtendRunType
  20:nsExtendStorage nsExtendStatus
1.3.6.1.4.1.77.1.2.25.1 svUserName
"""

VENDORS = {  # by their numbers under 1.3.6.1.4.1, which IANA gives out
    2: "IBM", 9: "Cisco", 11: "HP", 23: "Novell", 42: "Sun", 43: "3Com", 63: "Apple", 77: "LAN Manager", 95: "Rockwell Automation", 119: "NEC",
    122: "Sony", 171: "D-Link", 193: "Ericsson", 207: "Allied Telesis", 231: "Fujitsu", 232: "Compaq or HP server", 236: "Samsung",
    244: "Lantronix", 248: "Hirschmann", 253: "Xerox", 297: "Fuji Xerox", 311: "Microsoft", 318: "APC", 332: "Digi", 343: "Intel", 367: "Ricoh",
    368: "Axis", 409: "Mitsubishi Electric", 476: "Vertiv", 534: "Eaton", 641: "Lexmark", 674: "Dell", 789: "NetApp", 850: "Tripp Lite",
    890: "Zyxel", 908: "ABB", 1248: "Epson", 1347: "Kyocera", 1588: "Brocade", 1602: "Canon", 1916: "Extreme Networks", 1966: "Perle",
    1991: "Brocade", 2001: "OKI", 2011: "Huawei", 2021: "UC Davis (Linux agent)", 2356: "LANCOM", 2385: "Sharp", 2435: "Brother", 2606: "Rittal",
    2620: "Check Point", 2636: "Juniper", 3097: "WatchGuard", 3224: "NetScreen", 3375: "F5", 3442: "Advantech", 3808: "CyberPower",
    3833: "Schneider Electric", 3845: "Citrix", 3902: "ZTE", 3955: "Linksys", 4196: "Siemens (automation)", 4329: "Siemens",
    4346: "Phoenix Contact", 4413: "Broadcom", 4473: "Opto 22", 4526: "Netgear", 5624: "Enterasys", 5940: "Red Lion", 5951: "NetScaler",
    6027: "Force10", 6486: "Alcatel-Lucent", 6574: "Synology", 6876: "VMware", 6889: "Avaya", 7367: "DrayTek", 7427: "Yokogawa",
    8072: "Net-SNMP (Linux agent)", 8691: "Moxa", 8741: "SonicWall", 10297: "Advantech", 10642: "Zebra", 10704: "Barracuda", 10876: "Supermicro",
    11863: "TP-Link", 12356: "Fortinet", 13576: "WAGO", 13742: "Raritan", 13885: "Polycom", 14179: "Airespace", 14823: "Aruba",
    14988: "MikroTik", 15004: "RuggedCom", 16177: "Westermo", 16838: "Omron", 17713: "Cambium", 18334: "Konica Minolta", 19046: "Lenovo",
    20540: "Red Lion (Sixnet)", 20998: "Honeywell", 21317: "ATEN", 24681: "QNAP", 25053: "Ruckus", 25157: "Beckhoff",
    25461: "Palo Alto Networks", 25506: "H3C", 27378: "Belden", 30065: "Arista", 30803: "Vyatta", 41112: "Ubiquiti",
}

# What a part of the tree holds, the longest that fits counts.
_AREAS = {
    "1.0.8802.1.1.2": "LLDP neighbours", "1.3.6.1.2.1.1": "system description", "1.3.6.1.2.1.2": "interfaces", "1.3.6.1.2.1.31": "interfaces",
    "1.3.6.1.2.1.3": "ARP table", "1.3.6.1.2.1.4": "IP counters", "1.3.6.1.2.1.4.20": "IP addresses", "1.3.6.1.2.1.4.34": "IP addresses",
    "1.3.6.1.2.1.4.21": "routing table", "1.3.6.1.2.1.4.24": "routing table", "1.3.6.1.2.1.4.22": "ARP table", "1.3.6.1.2.1.4.35": "ARP table",
    "1.3.6.1.2.1.5": "ICMP counters", "1.3.6.1.2.1.6": "TCP counters", "1.3.6.1.2.1.6.13": "TCP connections", "1.3.6.1.2.1.6.19":
    "TCP connections", "1.3.6.1.2.1.6.20": "TCP listeners", "1.3.6.1.2.1.7": "UDP counters", "1.3.6.1.2.1.7.5": "UDP listeners",
    "1.3.6.1.2.1.7.7": "UDP listeners", "1.3.6.1.2.1.10": "links", "1.3.6.1.2.1.11": "SNMP counters", "1.3.6.1.2.1.14": "OSPF", "1.3.6.1.2.1.15":
    "BGP", "1.3.6.1.2.1.16": "traffic statistics", "1.3.6.1.2.1.17": "switch and its MAC table", "1.3.6.1.2.1.25": "host resources",
    "1.3.6.1.2.1.25.1": "host time and users", "1.3.6.1.2.1.25.2": "storage", "1.3.6.1.2.1.25.3": "devices of the host", "1.3.6.1.2.1.25.4":
    "running programs", "1.3.6.1.2.1.25.5": "running programs", "1.3.6.1.2.1.25.6": "installed software", "1.3.6.1.2.1.33": "power supply (UPS)",
    "1.3.6.1.2.1.43": "printer", "1.3.6.1.2.1.47": "hardware inventory", "1.3.6.1.2.1.68": "VRRP", "1.3.6.1.4.1.9.9.23": "CDP neighbours",
    "1.3.6.1.4.1.9.9.96": "configuration copy", "1.3.6.1.4.1.77.1.2.3": "Windows services", "1.3.6.1.4.1.77.1.2.25": "Windows accounts",
    "1.3.6.1.4.1.77.1.2.27": "Windows shares", "1.3.6.1.4.1.8072.1.3.2": "commands of the agent", "1.3.6.1.6.3": "SNMP settings",
    "1.3.6.1.6.3.15.1.1": "SNMPv3 counters", "1.3.6.1.6.3.15.1.2": "SNMPv3 users", "1.3.6.1.6.3.16": "SNMP access rights", "1.3.6.1.6.3.18":
    "SNMP communities",
}
_ROW = {1: "active", 2: "not in service", 3: "not ready", 4: "create and go", 5: "create and wait", 6: "delete"}
_FILE = {
    1: "file on a server", 2: "IOS image", 3: "startup configuration", 4: "running configuration", 5: "terminal", 6: "fabric startup configuration",
}
# What the numbers of an object stand for, where a client sets it or a trap carries it.
_VALUES = {
    "ifAdminStatus": {1: "up", 2: "down", 3: "testing"}, "ifOperStatus": {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6:
    "not present", 7: "lower layer down"}, "ipForwarding": {1: "on", 2: "off"}, "ipRouteType": {1: "other", 2: "invalid", 3: "direct", 4:
    "indirect"}, "ipNetToMediaType": {1: "other", 2: "invalid", 3: "dynamic", 4: "static"}, "hrSWRunStatus": {1: "running", 2: "runnable", 3:
    "not runnable", 4: "invalid"}, "snmpEnableAuthenTraps": {1: "on", 2: "off"}, "upsShutdownType": {1: "output", 2: "system"}, "ccCopyProtocol":
    {1: "TFTP", 2: "FTP", 3: "RCP", 4: "SCP", 5: "SFTP"}, "ccCopySourceFileType": _FILE, "ccCopyDestFileType": _FILE, "ccCopyState": {1:
    "waiting", 2: "running", 3: "successful", 4: "failed"}, "ccCopyEntryRowStatus": _ROW, "nsExtendStatus": _ROW, "ipCidrRouteStatus": _ROW,
    "inetCidrRouteStatus": _ROW, "dot1qVlanStaticRowStatus": _ROW, "usmUserStatus": _ROW, "snmpCommunityStatus": _ROW,
    "vacmSecurityToGroupStatus": _ROW, "vacmAccessStatus": _ROW, "snmpTargetAddrRowStatus": _ROW,
}
# Their values are never shown.
SECRET = frozenset({
    "ccCopyUserPassword", "snmpCommunityName", "snmpTrapCommunity", "usmUserAuthKeyChange", "usmUserOwnAuthKeyChange", "usmUserPrivKeyChange",
    "usmUserOwnPrivKeyChange",
})
TRAPS_V1 = ("coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss")
STANDARD_TRAPS = "1.3.6.1.6.3.1.1.5."  # and the number in TRAPS_V1 plus one
_VENDOR = "1.3.6.1.4.1."


@functools.lru_cache(maxsize=1)
def _names() -> dict[str, str]:
    out = {}
    for line in _TABLES.replace("\n  ", " ").strip().splitlines():
        table, *columns = line.split()
        number = 0
        for column in columns:
            at, colon, name = column.rpartition(":")
            number = int(at) if colon else number + 1
            out[f"{table}.{number}"] = name
    return out


def _longest(oid: str, table: dict[str, str]) -> tuple[str, str]:
    """(what the table has for the longest start of ``oid``, the rest of it)"""
    parts = oid.split(".")
    for size in range(len(parts), 5, -1):
        found = table.get(".".join(parts[:size]))
        if found:
            return found, ".".join(parts[size:])
    return "", oid


@functools.lru_cache(maxsize=65536)
def object_of(oid: str) -> tuple[str, str]:
    """("ifDescr", "3") of 1.3.6.1.2.1.2.2.1.2.3; an object without a known name is ("", the whole number)."""
    return _longest(oid, _names())


def object_name(oid: str) -> str:
    """ "ifDescr.3", "sysName", "Xerox 8.51.8.2.1.2.1": where an object has no
    known name, its number, behind 1.3.6.1.4.1 and the vendor's when it is one of theirs."""
    name, index = object_of(oid)
    if name:
        return name if index in ("", "0") else f"{name}.{index}"
    vendor, rest = vendor_of(oid), oid[len(_VENDOR):].partition(".")[2]
    return f"{vendor} {rest}" if vendor and rest else oid


def vendor_of(oid: str) -> str:
    """Whose object it is: the vendor of 1.3.6.1.4.1.9.1.516 is Cisco."""
    if not oid.startswith(_VENDOR):
        return ""
    number = whole_number(oid[len(_VENDOR):].split(".", 1)[0])
    return vendor_by_number(number) if number is not None else ""


def vendor_by_number(number: int) -> str:
    return VENDORS.get(number, f"vendor {number}") if number else ""


@functools.lru_cache(maxsize=65536)
def area_of(oid: str) -> str:
    """What the part of the tree holds that an object belongs to."""
    area, _rest = _longest(oid, _AREAS)
    vendor = "" if area else vendor_of(oid)
    return area or (f"{vendor} objects" if vendor else "the top of the tree" if oid.count(".") < 7 else "other objects")


def value_text(name: str, number: int) -> Optional[str]:
    return _VALUES.get(name, {}).get(number)


def trap_name(enterprise: str, generic: int, specific: int) -> tuple[str, str]:
    """(name, number) of a trap of version 1, whose number in version 2 follows from RFC 3584."""
    if generic < len(TRAPS_V1):
        return TRAPS_V1[generic], f"{STANDARD_TRAPS}{generic + 1}"
    return named_trap(f"{enterprise}.0.{specific}")


def named_trap(oid: str) -> tuple[str, str]:
    name = object_of(oid)[0]
    vendor = vendor_of(oid)
    return name or (f"{vendor} trap {oid.rpartition('.')[2]}" if vendor else f"trap {oid}"), oid
