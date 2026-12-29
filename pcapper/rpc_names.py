"""The interfaces of DCE/RPC that Windows offers: what each is called, what it is
for, and its operations in the order of their numbers, as Wireshark names them
("-" where a number has no name). The UUIDs are those of the protocol documents
(MS-SCMR, MS-SAMR ...)."""

from __future__ import annotations

from typing import NamedTuple


class Interface(NamedTuple):
    name: str
    purpose: str
    operations: tuple[str, ...]


_TABLE = {
    "e1af8308-5d1f-11c9-91a4-08002b14a0fa": ("EPM", "endpoint mapper", "Insert Delete Lookup Map LookupHandleFree InqObject MgmtDelete"),
    "367abb81-9844-35f1-ad32-98f038001003": ("SVCCTL", "services",
        "CloseServiceHandle ControlService DeleteService LockServiceDatabase QueryServiceObjectSecurity SetServiceObjectSecurity "
        "QueryServiceStatus SetServiceStatus UnlockServiceDatabase NotifyBootConfigStatus SCSetServiceBitsW ChangeServiceConfigW CreateServiceW "
        "EnumDependentServicesW EnumServicesStatusW OpenSCManagerW OpenServiceW QueryServiceConfigW QueryServiceLockStatusW StartServiceW "
        "GetServiceDisplayNameW GetServiceKeyNameW SCSetServiceBitsA ChangeServiceConfigA CreateServiceA EnumDependentServicesA "
        "EnumServicesStatusA OpenSCManagerA OpenServiceA QueryServiceConfigA QueryServiceLockStatusA StartServiceA GetServiceDisplayNameA "
        "GetServiceKeyNameA GetCurrentGroupeStateW EnumServiceGroupW ChangeServiceConfig2A ChangeServiceConfig2W QueryServiceConfig2A "
        "QueryServiceConfig2W QueryServiceStatusEx EnumServicesStatusExA EnumServicesStatusExW ScBroadcastServiceControlMessage "
        "CreateServiceWOW64A CreateServiceWOW64W ScQueryServiceTagInfo NotifyServiceStatusChange GetNotifyResults CloseNotifyHandle "
        "ControlServiceExA ControlServiceExW ScSendPnPMessage ScValidatePnPService ScOpenServiceStatusHandle ScQueryServiceConfig "
        "QueryServiceConfigEx ScRegisterPreshutdownRestart ScReparseServiceDatabase QueryUserServiceName CreateWowService "
        "GetServiceRegistryStateKey GetServiceDirectory GetServiceProcessToken OpenSCManager2 GetSharedServiceRegistryStateKey "
        "GetSharedServiceDirectory"),
    "86d35949-83c9-4044-b424-db363231fd0c": ("ITaskSchedulerService", "scheduled tasks",
        "SchRpcHighestVersion SchRpcRegisterTask SchRpcRetrieveTask SchRpcCreateFolder SchRpcSetSecurity SchRpcGetSecurity SchRpcEnumFolders "
        "SchRpcEnumTasks SchRpcEnumInstances SchRpcGetInstanceInfo SchRpcStopInstance SchRpcStop SchRpcRun SchRpcDelete SchRpcRename "
        "SchRpcScheduledRuntimes SchRpcGetLastRunInfo SchRpcGetTaskInfo SchRpcGetNumberOfMissedRuns SchRpcEnableTask"),
    "1ff70682-0a51-30e8-076d-740be8cee98b": ("ATSVC", "scheduled tasks", "JobAdd JobDel JobEnum JobGetInfo"),
    "378e52b0-c0a9-11cf-822d-00aa0051e40f": ("SASEC", "scheduled tasks", ""),
    "338cd001-2244-31f1-aaaa-900038001003": ("WINREG", "registry",
        "OpenHKCR OpenHKCU OpenHKLM OpenHKPD OpenHKU CloseKey CreateKey DeleteKey DeleteValue EnumKey EnumValue FlushKey GetKeySecurity LoadKey "
        "NotifyChangeKeyValue OpenKey QueryInfoKey QueryValue ReplaceKey RestoreKey SaveKey SetKeySecurity SetValue UnLoadKey "
        "InitiateSystemShutdown AbortSystemShutdown GetVersion OpenHKCC OpenHKDD QueryMultipleValues InitiateSystemShutdownEx SaveKeyEx OpenHKPT "
        "OpenHKPN QueryMultipleValues2 DeleteKeyEx"),
    "12345778-1234-abcd-ef00-0123456789ac": ("SAMR", "accounts and groups",
        "Connect Close SetSecurity QuerySecurity Shutdown LookupDomain EnumDomains OpenDomain QueryDomainInfo SetDomainInfo CreateDomainGroup "
        "EnumDomainGroups CreateUser EnumDomainUsers CreateDomAlias EnumDomainAliases GetAliasMembership LookupNames LookupRids OpenGroup "
        "QueryGroupInfo SetGroupInfo AddGroupMember DeleteDomainGroup DeleteGroupMember QueryGroupMember SetMemberAttributesOfGroup OpenAlias "
        "QueryAliasInfo SetAliasInfo DeleteDomAlias AddAliasMember DeleteAliasMember GetMembersInAlias OpenUser DeleteUser QueryUserInfo "
        "SetUserInfo ChangePasswordUser GetGroupsForUser QueryDisplayInfo GetDisplayEnumerationIndex TestPrivateFunctionsDomain "
        "TestPrivateFunctionsUser GetUserPwInfo RemoveMemberFromForeignDomain QueryDomainInfo2 QueryUserInfo2 QueryDisplayInfo2 "
        "GetDisplayEnumerationIndex2 CreateUser2 QueryDisplayInfo3 AddMultipleMembersToAlias RemoveMultipleMembersFromAlias "
        "OemChangePasswordUser2 ChangePasswordUser2 GetDomPwInfo Connect2 SetUserInfo2 SetBootKeyInformation GetBootKeyInformation Connect3 "
        "Connect4 ChangePasswordUser3 Connect5 RidToSid SetDsrmPassword ValidatePassword - - - - - ChangePasswordUser4"),
    "12345778-1234-abcd-ef00-0123456789ab": ("LSARPC", "names, rights and secrets",
        "Close Delete EnumPrivs QuerySecurity SetSecObj ChangePassword OpenPolicy QueryInfoPolicy SetInfoPolicy ClearAuditLog CreateAccount "
        "EnumAccounts CreateTrustedDomain EnumTrustDom LookupNames LookupSids CreateSecret OpenAccount EnumPrivsAccount AddPrivilegesToAccount "
        "RemovePrivilegesFromAccount GetQuotasForAccount SetQuotasForAccount GetSystemAccessAccount SetSystemAccessAccount OpenTrustedDomain "
        "QueryTrustedDomainInfo SetInformationTrustedDomain OpenSecret SetSecret QuerySecret LookupPrivValue LookupPrivName LookupPrivDisplayName "
        "DeleteObject EnumAccountsWithUserRight EnumAccountRights AddAccountRights RemoveAccountRights QueryTrustedDomainInfoBySid "
        "SetTrustedDomainInfo DeleteTrustedDomain StorePrivateData RetrievePrivateData OpenPolicy2 GetUserName QueryInfoPolicy2 SetInfoPolicy2 "
        "QueryTrustedDomainInfoByName SetTrustedDomainInfoByName EnumTrustedDomainsEx CreateTrustedDomainEx CloseTrustedDomainEx "
        "QueryDomainInformationPolicy SetDomainInformationPolicy OpenTrustedDomainByName TestCall LookupSids2 LookupNames2 CreateTrustedDomainEx2 "
        "CredWrite CredRead CredEnumerate CredWriteDomainCredentials CredReadDomainCredentials CredDelete CredGetTargetInfo CredProfileLoaded "
        "LookupNames3 CredGetSessionTypes RegisterAuditEvent GenAuditEvent UnregisterAuditEvent QueryForestTrustInformation "
        "SetForestTrustInformation CredRename LookupSids3 LookupNames4 OpenPolicySce AdtRegisterSecurityEventSource "
        "AdtUnregisterSecurityEventSource AdtReportSecurityEvent - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - "
        "- - - - - - - CreateTrustedDomainEx3 OpenPolicy3 - QueryForestTrustInformation2 SetForestTrustInformation2"),
    "12345678-1234-abcd-ef00-01234567cffb": ("NETLOGON", "domain logons",
        "NetrLogonUasLogon NetrLogonUasLogoff NetrLogonSamLogon NetrLogonSamLogoff NetrServerReqChallenge NetrServerAuthenticate "
        "NetrServerPasswordSet NetrDatabaseDeltas NetrDatabaseSync NetrAccountDeltas NetrAccountSync NetrGetDCName NetrLogonControl "
        "NetrGetAnyDCName NetrLogonControl2 NetrServerAuthenticate2 NetrDatabaseSync2 NetrDatabaseRedo NetrLogonControl2Ex "
        "NetrEnumerateTrustedDomains DsrGetDcName NetrLogonGetCapabilities NetrLogonSetServiceBits NetrLogonGetTrustRid "
        "NetrLogonComputeServerDigest NetrLogonComputeClientDigest NetrServerAuthenticate3 DsrGetDcNameEx DsrGetSiteName NetrLogonGetDomainInfo "
        "NetrServerPasswordSet2 NetrServerPasswordGet NetrLogonSendToSam DsrAddressToSiteNamesW DsrGetDcNameEx2 "
        "NetrLogonGetTimeServiceParentDomain NetrEnumerateTrustedDomainsEx DsrAddressToSiteNamesExW DsrGetDcSiteCoverageW NetrLogonSamLogonEx "
        "DsrEnumerateDomainTrusts DsrDeregisterDnsHostRecords NetrServerTrustPasswordsGet DsrGetForestTrustInformation "
        "NetrGetForestTrustInformation NetrLogonSamLogonWithFlags NetrServerGetTrustInfo - DsrUpdateReadOnlyServerDnsRecords - - - - - "
        "NetrChainSetClientAttributes - - - - NetrServerAuthenticateKerberos"),
    "e3514235-4b06-11d1-ab04-00c04fc2dcd2": ("DRSUAPI", "directory replication",
        "DsBind DsUnbind DsReplicaSync DsGetNCChanges DsReplicaUpdateRefs DsReplicaAdd DsReplicaDel DsReplicaMod DsVerifyNames DsGetMemberships "
        "DsInterDomainMove DsGetNT4ChangeLog DsCrackNames DsWriteAccountSpn DsRemoveDSServer DsRemoveDSDomain DsGetDomainControllerInfo "
        "DsAddEntry DsExecuteKCC DsReplicaGetInfo DsAddSidHistory DsGetMemberships2 DsReplicaVerifyObjects DsGetObjectExistence "
        "DsQuerySitesByCost DsInitDemotion DsReplicaDemotion DsFinishDemotion DsAddCloneDC DsWriteNgcKey DsReadNgcKey"),
    "3919286a-b10c-11d0-9ba8-00c04fd92ef5": ("DSSETUP", "role in the domain",
        "DsRoleGetPrimaryDomainInformation DsRoleDnsNameToFlatName DsRoleDcAsDc DsRoleDcAsReplica DsRoleDemoteDc DsRoleGetDcOperationProgress "
        "DsRoleGetDcOperationResults DsRoleCancel DsRoleServerSaveStateForUpgrade DsRoleUpgradeDownlevelServer DsRoleAbortDownlevelServerUpgrade"),
    "3dde7c30-165d-11d1-ab8f-00805f14db40": ("BKRP", "backup keys of DPAPI", "BackuprKey"),
    "4b324fc8-1670-01d3-1278-5a47bf6ee188": ("SRVSVC", "shares and sessions",
        "NetCharDevEnum NetCharDevGetInfo NetCharDevControl NetCharDevQEnum NetCharDevQGetInfo NetCharDevQSetInfo NetCharDevQPurge "
        "NetCharDevQPurgeSelf NetConnEnum NetFileEnum NetFileGetInfo NetFileClose NetSessEnum NetSessDel NetShareAdd NetShareEnumAll "
        "NetShareGetInfo NetShareSetInfo NetShareDel NetShareDelSticky NetShareCheck NetSrvGetInfo NetSrvSetInfo NetDiskEnum "
        "NetServerStatisticsGet NetTransportAdd NetTransportEnum NetTransportDel NetRemoteTOD NetSetServiceBits NetPathType NetPathCanonicalize "
        "NetPathCompare NetNameValidate NetPRNameCanonicalize NetPRNameCompare NetShareEnum NetShareDelStart NetShareDelCommit NetGetFileSecurity "
        "NetSetFileSecurity NetServerTransportAddEx NetServerSetServiceBitsEx NetDfsGetVersion NetDfsCreateLocalPartition "
        "NetDfsDeleteLocalPartition NetDfsSetLocalVolumeState NetDfsSetServerInfo NetDfsCreateExitPoint NetDfsDeleteExitPoint NetDfsModifyPrefix "
        "NetDfsFixLocalVolume NetDfsManagerReportSiteInfo NetServerTransportDelEx"),
    "6bffd098-a112-3610-9833-46c3f87e345a": ("WKSSVC", "workstation and its users",
        "NetWkstaGetInfo NetWkstaSetInfo NetWkstaEnumUsers NetrWkstaUserGetInfo NetrWkstaUserSetInfo NetWkstaTransportEnum NetrWkstaTransportAdd "
        "NetrWkstaTransportDel NetrUseAdd NetrUseGetInfo NetrUseDel NetrUseEnum NetrMessageBufferSend NetrWorkstationStatisticsGet "
        "NetrLogonDomainNameAdd NetrLogonDomainNameDel NetrJoinDomain NetrUnjoinDomain NetrRenameMachineInDomain NetrValidateName "
        "NetrGetJoinInformation NetrGetJoinableOus NetrJoinDomain2 NetrUnjoinDomain2 NetrRenameMachineInDomain2 NetrValidateName2 "
        "NetrGetJoinableOus2 NetrAddAlternateComputerName NetrRemoveAlternateComputerName NetrSetPrimaryComputername NetrEnumerateComputerNames"),
    "12345678-1234-abcd-ef00-0123456789ab": ("SPOOLSS", "printers",
        "EnumPrinters OpenPrinter SetJob GetJob EnumJobs AddPrinter DeletePrinter SetPrinter GetPrinter AddPrinterDriver EnumPrinterDrivers "
        "GetPrinterDriver GetPrinterDriverDirectory DeletePrinterDriver AddPrintProcessor EnumPrintProcessor GetPrintProcessorDirectory "
        "StartDocPrinter StartPagePrinter WritePrinter EndPagePrinter AbortPrinter ReadPrinter EndDocPrinter AddJob ScheduleJob GetPrinterData "
        "SetPrinterData WaitForPrinterChange ClosePrinter AddForm DeleteForm GetForm SetForm EnumForms EnumPorts EnumMonitors AddPort "
        "ConfigurePort DeletePort CreatePrinterIC PlayGdiScriptOnPrinterIC DeletePrinterIC AddPrinterConnection DeletePrinterConnection "
        "PrinterMessageBox AddMonitor DeleteMonitor DeletePrintProcessor AddPrintProvider DeletePrintProvider EnumPrintProcDataTypes ResetPrinter "
        "GetPrinterDriver2 FindFirstPrinterChangeNotification FindNextPrinterChangeNotification FindClosePrinterChangeNotification "
        "RouterFindFirstPrinterChangeNotification ReplyOpenPrinter RouterReplyPrinter ReplyClosePrinter AddPortEx "
        "RemoteFindFirstPrinterChangeNotification SpoolerInit ResetPrinterEx RemoteFindFirstPrinterChangeNotificationEx RouterReplyPrinterEx "
        "RouterRefreshPrinterChangeNotification - OpenPrinterEx AddPrinterEx - EnumPrinterData DeletePrinterData - - - SetPrinterDataEx "
        "GetPrinterDataEx EnumPrinterDataEx EnumPrinterKey DeletePrinterDataEx - - DeletePrinterDriverEx - - - - AddPrinterDriverEx - - - - - - - "
        "- - - - - GetCorePrinterDrivers - GetPrinterDriverPackagePath"),
    "76f03f96-cdfd-44fc-a22c-64950a001209": ("IRemoteWinspool", "printers",
        "AsyncOpenPrinter AsyncAddPrinter AsyncSetJob AsyncGetJob AsyncEnumJobs AsyncAddJob AsyncScheduleJob AsyncDeletePrinter AsyncSetPrinter "
        "AsyncGetPrinter AsyncStartDocPrinter AsyncStartPagePrinter AsyncWritePrinter AsyncEndPagePrinter AsyncEndDocPrinter AsyncAbortPrinter "
        "AsyncGetPrinterData AsyncGetPrinterDataEx AsyncSetPrinterData AsyncSetPrinterDataEx AsyncClosePrinter AsyncAddForm AsyncDeleteForm "
        "AsyncGetForm AsyncSetForm AsyncEnumForms AsyncGetPrinterDriver AsyncEnumPrinterData AsyncEnumPrinterDataEx AsyncEnumPrinterKey "
        "AsyncDeletePrinterData AsyncDeletePrinterDataEx AsyncDeletePrinterKey AsyncXcvData AsyncSendRecvBidiData AsyncCreatePrinterIC "
        "AsyncPlayGdiScriptOnPrinterIC AsyncDeletePrinterIC AsyncEnumPrinters AsyncAddPrinterDriver AsyncEnumPrinterDrivers "
        "AsyncGetPrinterDriverDirectory AsyncDeletePrinterDriver AsyncDeletePrinterDriverEx AsyncAddPrintProcessor AsyncEnumPrintProcessors "
        "AsyncGetPrintProcessorDirectory AsyncEnumPorts AsyncEnumMonitors AsyncAddPort AsyncSetPort AsyncAddMonitor AsyncDeleteMonitor "
        "AsyncDeletePrintProcessor AsyncEnumPrintProcessorDatatypes AsyncAddPerMachineConnection AsyncDeletePerMachineConnection "
        "AsyncEnumPerMachineConnections SyncRegisterForRemoteNotifications SyncUnRegisterForRemoteNotifications SyncRefreshRemoteNotifications "
        "AsyncGetRemoteNotifications AsyncInstallPrinterDriverFromPackage AsyncUploadPrinterDriverPackage AsyncGetCorePrinterDrivers "
        "AsyncCorePrinterDriverInstalled AsyncGetPrinterDriverPackagePath AsyncDeletePrinterDriverPackage AsyncReadPrinter AsyncResetPrinter "
        "AsyncGetJobNamedPropertyValue AsyncSetJobNamedProperty AsyncDeleteJobNamedProperty AsyncEnumJobNamedProperties "
        "AsyncLogJobInfoForBranchOffice"),
    "c681d488-d850-11d0-8c52-00c04fd90f7e": ("EFSRPC", "encrypted files",
        "OpenFileRaw ReadFileRaw WriteFileRaw CloseRaw EncryptFileSrv DecryptFileSrv QueryUsersOnFile QueryRecoveryAgents RemoveUsersFromFile "
        "AddUsersToFile SetFileEncryptionKey NotSupported FileKeyInfo DuplicateEncryptionInfoFile - AddUsersToFileEx FileKeyInfoEx - "
        "GetEncryptedFileMetadata SetEncryptedFileMetadata - EncryptFileExSrv"),
    "df1941c5-fe89-4e79-bf10-463657acf44d": ("EFSRPC", "encrypted files",
        "OpenFileRaw ReadFileRaw WriteFileRaw CloseRaw EncryptFileSrv DecryptFileSrv QueryUsersOnFile QueryRecoveryAgents RemoveUsersFromFile "
        "AddUsersToFile SetFileEncryptionKey NotSupported FileKeyInfo DuplicateEncryptionInfoFile - AddUsersToFileEx FileKeyInfoEx - "
        "GetEncryptedFileMetadata SetEncryptedFileMetadata - EncryptFileExSrv"),
    "4fc742e0-4a10-11cf-8273-00aa004ae673": ("NETDFS", "DFS namespaces",
        "GetManagerVersion Add Remove SetInfo GetInfo Enum Rename Move ManagerGetConfigInfo ManagerSendSiteInfo AddFtRoot RemoveFtRoot AddStdRoot "
        "RemoveStdRoot ManagerInitialize AddStdRootForced GetDcAddress SetDcAddress FlushFtTable Add2 Remove2 EnumEx SetInfo2"),
    "a8e0653c-2744-4389-a61d-7373df8b2292": ("FSRVP", "shadow copies of shares",
        "GetSupportedVersion SetContext StartShadowCopySet AddToShadowCopySet CommitShadowCopySet ExposeShadowCopySet "
        "RecoveryCompleteShadowCopySet AbortShadowCopySet IsPathSupported IsPathShadowCopied GetShareMapping DeleteShareMapping "
        "PrepareShadowCopySet"),
    "82273fdc-e32a-18c3-3f78-827929dc23ea": ("EVENTLOG", "event logs",
        "ClearEventLogW BackupEventLogW CloseEventLog DeregisterEventSource GetNumRecords GetOldestRecord ChangeNotify OpenEventLogW "
        "RegisterEventSourceW OpenBackupEventLogW ReadEventLogW ReportEventW ClearEventLogA BackupEventLogA OpenEventLogA RegisterEventSourceA "
        "OpenBackupEventLogA ReadEventLogA ReportEventA RegisterClusterSvc DeregisterClusterSvc WriteClusterEvents GetLogInformation "
        "FlushEventLog"),
    "f6beaff7-1e19-4fbb-9f8f-b89e2018337c": ("IEventService", "event logs",
        "RegisterRemoteSubscription - RemoteSubscriptionNext - RegisterControllableOperation RegisterLogQuery ClearLog ExportLog - - - QueryNext "
        "QuerySeek Close - - - OpenLogHandle - GetChannelList"),
    "894de0c0-0d55-11d3-a322-00c04fa321a1": ("INITSHUTDOWN", "shutdown", "Init Abort InitEx"),
    "8d9f4e40-a03d-11ce-8f69-08003e30051b": ("PNP", "devices",
        "Disconnect Connect GetVersion GetGlobalState InitDetection ReportLogOn ValidateDeviceInstance GetRootDeviceInstance "
        "GetRelatedDeviceInstance EnumerateSubKeys GetDeviceList GetDeviceListSize GetDepth GetDeviceRegProp SetDeviceRegProp GetClassInstance "
        "CreateKey DeleteRegistryKey GetClassCount GetClassName DeleteClassKey GetInterfaceDeviceAlias GetInterfaceDeviceList "
        "GetInterfaceDeviceListSize RegisterDeviceClassAssociation UnregisterDeviceClassAssociation GetClassRegProp SetClassRegProp CreateDevInst "
        "DeviceInstanceAction GetDeviceStatus SetDeviceProblem DisableDevInst UninstallDevInst AddID RegisterDriver QueryRemove "
        "RequestDeviceEject IsDockStationPresent RequestEjectPC HwProfFlags GetHwProfInfo AddEmptyLogConf FreeLogConf GetFirstLogConf "
        "GetNextLogConf GetLogConfPriority AddResDes FreeResDes GetNextResDes GetResDesData GetResDesDataSize ModifyResDes DetectResourceConflict "
        "QueryResConfList SetHwProf QueryArbitratorFreeData QueryArbitratorFreeSize RunDetection RegisterNotification UnregisterNotification "
        "GetCustomDevProp GetVersionInternal GetBlockedDriverInfo GetServerSideDeviceInstallFlags GetObjectPropKeys GetObjectProp SetObjectProp "
        "InstallDevInst ApplyPowerSettings DriverStoreAddDriverPackage DriverStoreDeleteDriverPackage RegisterServiceNotification "
        "SetActiveService DeleteServiceDevices"),
    "5a7b91f8-ff00-11d0-a9b2-00c04fb6e6fc": ("MSGSVCSEND", "pop-up messages", "NetrSendMessage"),
    "17fdd703-1827-4e34-79d4-24a55c53bb37": ("MSGSVC", "names for pop-up messages", ""),
    "50abc2a4-574d-40b3-9d66-ee4fd5fba076": ("DNSSERVER", "DNS server",
        "DnssrvOperation DnssrvQuery DnssrvComplexOperation DnssrvEnumRecords DnssrvUpdateRecord DnssrvOperation2 DnssrvQuery2 "
        "DnssrvComplexOperation2 DnssrvEnumRecords2 DnssrvUpdateRecord2"),
    "897e2e5f-93f3-4376-9c9c-fd2277495c27": ("FRSTRANS", "DFS replication",
        "CheckConnectivity EstablishConnection EstablishSession RequestUpdates RequestVersionVector AsyncPoll RequestRecords UpdateCancel "
        "RawGetFileData RdcGetSignatures RdcPushSourceNeeds RdcGetFileData RdcClose InitializeFileTransferAsync - RawGetFileDataAsync "
        "RdcGetFileDataAsync"),
    "f5cc59b4-4264-101a-8c59-08002b2f8426": ("FRSRPC", "file replication",
        "FrsSendCommPkt FrsVerifyPromotionParent FrsStartPromotionParent FrsNOP - - - - - - FrsVerifyPromotionParentEx"),
    "f5cc5a18-4264-101a-8c59-08002b2f8426": ("NSPI", "address book of Exchange",
        "NspiBind NspiUnbind NspiUpdateStat NspiQueryRows NspiSeekEntries NspiGetMatches NspiResortRestriction NspiDNToEph NspiGetPropList "
        "NspiGetProps NspiCompareDNTs NspiModProps NspiGetHierarchyInfo NspiGetTemplateInfo NspiModLInkAtt NspiDeleteEntries NspiQueryColumns "
        "NspiGetNamesFromIDs NspiGetIDsFromNames NspiResolveNames NspiResolveNamesW"),
    "1544f5e0-613c-11d1-93df-00c04fd7bd09": ("RFR", "address book of Exchange", "RfrGetNewDSA RfrGetFQDNFromLegacyDN"),
    "a4f1db00-ca47-1067-b31f-00dd010662da": ("EMSMDB", "mailboxes of Exchange",
        "EcDoConnect EcDoDisconnect EcDoRpc EcGetMoreRpc EcRRegisterPushNotification EcRUnregisterPushNotification EcDummyRpc EcRGetDCName "
        "EcRNetGetDCName EcDoRpcExt EcDoConnectEx EcDoRpcExt2 EcDoAsyncConnect EcDoAsyncWait EcDoAsyncConnectEx"),
    "2f5f6520-ca46-1067-b319-00dd010662da": ("TAPSRV", "telephony", "ClientAttach ClientRequest ClientDetach"),
    "5ca4a760-ebb1-11cf-8611-00a0245420ed": ("WINSTATION", "remote desktop sessions", ""),
    "906b0ce0-c70b-1067-b317-00dd010662da": ("IXnRemote", "distributed transactions", ""),
    "45f52c28-7f9f-101a-b52b-08002b2efabe": ("WINS", "WINS server", ""),
    "afa8bd80-7d8a-11c9-bef4-08002b102989": ("MGMT", "the RPC server itself",
        "inq_if_ids inq_stats is_server_listening stop_server_listening inq_princ_name"),
    "99fcfec4-5260-101b-bbcb-00aa0021347a": ("IObjectExporter", "DCOM: where objects are",
        "ResolveOxid SimplePing ComplexPing ServerAlive ResolveOxid2 ServerAlive2"),
    "000001a0-0000-0000-c000-000000000046": ("ISystemActivator", "DCOM: starts objects",
        "QueryInterface AddRef Release RemoteGetClassObject RemoteCreateInstance"),
    "4d9f4ab8-7d1c-11cf-861e-0020af6e7c57": ("IActivation", "DCOM: starts objects", "RemoteActivation"),
    "00000131-0000-0000-c000-000000000046": ("IRemUnknown", "DCOM: references",
        "QueryInterface AddRef Release RemQueryInterface RemAddRef RemRelease RemQueryInterface2"),
    "00000143-0000-0000-c000-000000000046": ("IRemUnknown2", "DCOM: references",
        "QueryInterface AddRef Release RemQueryInterface RemAddRef RemRelease RemQueryInterface2"),
    "00020400-0000-0000-c000-000000000046": ("IDispatch", "DCOM: calls by name",
        "QueryInterface AddRef Release GetTypeInfoCount GetTypeInfo GetIDsOfNames Invoke"),
    "f309ad18-d86a-11d0-a075-00c04fb68820": ("IWbemLevel1Login", "WMI", "- - - EstablishPosition RequestChallenge WBEMLogin NTLMLogin"),
    "d4781cd6-e5d3-44df-ad94-930efe48a887": ("IWbemLoginClientID", "WMI", "- - - SetClientInfo"),
    "9f6c78ef-fce5-42fa-abea-3e7df91921dc": ("IWbemLoginClientIDEx", "WMI", "- - - SetClientInfoEx"),
    "541679ab-2e5f-11d3-b34e-00104bcc4b4a": ("IWbemLoginHelper", "WMI", "- - - SetEvent"),
    "9556dc99-828c-11cf-a37e-00aa003240c7": ("IWbemServices", "WMI",
        "- - - OpenNamespace CancelAsyncCall QueryObjectSink GetObject GetObjectAsync PutClass PutClassAsync DeleteClass DeleteClassAsync "
        "CreateClassEnum CreateClassEnumAsync PutInstance PutInstanceAsync DeleteInstance DeleteInstanceAsync CreateInstanceEnum "
        "CreateInstanceEnumAsync ExecQuery ExecQueryAsync ExecNotificationQuery ExecNotificationQueryAsync ExecMethod ExecMethodAsync"),
    "027947e1-d731-11ce-a357-000000000001": ("IEnumWbemClassObject", "WMI", "- - - Reset Next NextAsync Clone Skip"),
    "1c1c45ee-4395-11d2-b60b-00104b703efd": ("IWbemFetchSmartEnum", "WMI", "- - - GetSmartEnum"),
    "423ec01e-2e35-11d2-b604-00104b703efd": ("IWbemWCOSmartEnum", "WMI", "- - - Next"),
    "7c857801-7381-11cf-884d-00aa004b2e24": ("IWbemObjectSink", "WMI", "- - - Indicate SetStatus"),
    "44aca675-e8fc-11d0-a07c-00c04fb68820": ("IWbemCallResult", "WMI",
        "- - - GetResultObject GetResultString GetResultServices GetCallStatus"),
    "2c9273e0-1dc3-11d3-b364-00105a1f8177": ("IWbemRefreshingServices", "WMI",
        "- - - AddObjectToRefresher AddObjectToRefresherByTemplate AddEnumToRefresher RemoveObjectFromRefresher GetRemoteRefresher "
        "ReconnectRemoteRefresher"),
    "f1e9c5b2-f59b-11d2-b362-00105a1f8177": ("IWbemRemoteRefresher", "WMI", "- - - RemoteRefresh StopRefreshing"),
    "c49e32c7-bc8b-11d2-85d4-00105a1f8304": ("IWbemBackupRestore", "WMI", "- - - Backup Restore"),
    "a359dec5-e813-4834-8a2a-ba7f1d777d76": ("IWbemBackupRestoreEx", "WMI", "- - - Backup Restore Pause Resume"),
    "b7b31df9-d515-11d3-a11c-00105a1f515a": ("IWbemShutdown", "WMI", "- - - Shutdown"),
}
INTERFACES = {uuid: Interface(name, purpose, tuple(names.split())) for uuid, (name, purpose, names) in _TABLE.items()}
WMI_INTERFACES = {uuid: known.name for uuid, known in INTERFACES.items() if known.purpose == "WMI"}


def interface(uuid: str) -> Interface:
    """What a UUID stands for; an interface not in the table goes by its UUID."""
    return INTERFACES.get(uuid) or Interface(uuid, "", ())


def operation(uuid: str, number: int) -> str:
    names = interface(uuid).operations
    return names[number] if number < len(names) and names[number] != "-" else f"operation {number}"
