# Microsoft Defender XDR Advanced Hunting Tables Reference

> Official schema root: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
> Schema changes log: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-changes
>
> **Critical date — 25 February 2026:** Boolean values in advanced hunting results change from numeric (`1`/`0`) to textual (`True`/`False`). Future-proof queries using `== true` rather than `== 1`.
>
> **Schema verification rule:** If a column you need isn't documented here, web_fetch the Microsoft Learn page for that specific table.

---

## Common Columns (Most Tables)

These appear across most advanced hunting tables and behave consistently:

| Column | Type | Description |
|---|---|---|
| Timestamp | datetime | Event time (note: **not** TimeGenerated as in Sentinel) |
| DeviceId | string | Internal Defender device GUID |
| DeviceName | string | FQDN of the device |
| ReportId | long | Unique event ID for joining |
| ActionType | string | Specific event subtype — most useful filter column |

**Time filter pattern (Defender):**
```kql
| where Timestamp > ago(7d)
```
(Not `TimeGenerated` — that's the Sentinel convention.)

---

## Endpoint Tables (Defender for Endpoint)

### `DeviceEvents` — Miscellaneous Device Events

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table

Catches security control events not covered by more specific tables: Defender AV detections, exploit protection, tamper protection, ASR rule events, USB device events, BitLocker, smartscreen, etc.

**Key columns:** Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5, FileSize, AccountName, AccountDomain, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, AdditionalFields (dynamic JSON)

**Common ActionType values for detection:**
- `AntivirusDetection`, `AntivirusDetectionViaQuickScan`, `AntivirusEmergencyUpdate`
- `ASRRuleTriggered`, `ExploitGuardChildProcessBlocked`, `ExploitGuardNetworkProtectionBlocked`
- `PowerShellCommand`, `SmartScreenAppWarning`, `SmartScreenUrlWarning`
- `UsbDriveMounted`, `UsbDriveUnmounted`, `PnpDeviceConnected`
- `TamperingAttempt`, `BitLockerStatusChange`

---

### `DeviceProcessEvents` — Process Creation

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table

**Key columns:**
| Column | Description |
|---|---|
| FileName | Process image file name |
| FolderPath | Full path |
| SHA256, SHA1, MD5 | Hashes |
| ProcessCommandLine | Full command line |
| ProcessId | OS PID |
| ProcessIntegrityLevel | "System", "High", "Medium", "Low" |
| ProcessTokenElevation | "TokenElevationTypeFull", "TokenElevationTypeDefault", "TokenElevationTypeLimited" |
| AccountName, AccountDomain, AccountSid | Who ran it |
| InitiatingProcessFileName | Parent process |
| InitiatingProcessCommandLine | Parent CL |
| InitiatingProcessAccountName | Parent account |
| InitiatingProcessSHA256 | Parent hash |
| InitiatingProcessParentFileName | Grandparent process |
| LogonId | Session ID for joining to logon events |

---

### `DeviceNetworkEvents` — Network Connections

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table

**Key columns:** Timestamp, ActionType, RemoteIP, RemotePort, RemoteUrl, LocalIP, LocalPort, Protocol, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA256, InitiatingProcessAccountName

**Common ActionType:** `ConnectionSuccess`, `ConnectionFailed`, `ConnectionAttempt`, `ConnectionFound`, `ConnectionAcceptedSuccess`, `DnsConnectionInspected`, `InboundConnectionAccepted`, `ListeningConnectionCreated`

---

### `DeviceFileEvents` — File System Events

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table

**Key columns:** Timestamp, ActionType, FileName, FolderPath, SHA256, SHA1, MD5, FileSize, PreviousFileName, PreviousFolderPath, FileOriginUrl, FileOriginReferrerUrl, FileOriginIP, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, SensitivityLabel, IsAzureInfoProtectionApplied

**Common ActionType:** `FileCreated`, `FileModified`, `FileRenamed`, `FileDeleted`

---

### `DeviceLogonEvents` — Authentication Events on Devices

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table

**Key columns:** Timestamp, DeviceName, ActionType, LogonType, AccountDomain, AccountName, AccountSid, Protocol, FailureReason, RemoteIP, RemoteIPType, RemoteDeviceName, InitiatingProcessFileName, IsLocalAdmin, LogonId

**LogonType values:**
- `Interactive` (2) — local console
- `Network` (3) — file shares, etc.
- `Batch` (4) — scheduled task
- `Service` (5) — service start
- `Unlock` (7) — screen unlock
- `NetworkCleartext` (8) — IIS basic auth
- `NewCredentials` (9) — runas /netonly
- `RemoteInteractive` (10) — RDP
- `CachedInteractive` (11) — cached creds

**Common ActionType:** `LogonSuccess`, `LogonFailed`, `LogonAttempted`

---

### `DeviceRegistryEvents` — Registry Modifications

**Key columns:** ActionType (`RegistryValueSet`, `RegistryKeyCreated`, `RegistryValueDeleted`, `RegistryKeyDeleted`), RegistryKey, RegistryValueName, RegistryValueType, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName

**Top persistence keys to monitor:**
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\System\CurrentControlSet\Services\` (service install)
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\` (debugger hijack)

---

### `DeviceImageLoadEvents` — DLL/Module Loads

For detecting DLL injection, suspicious module loading, unsigned binaries loaded into privileged processes.

**Key columns:** FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine

---

### `DeviceInfo` — Device Inventory & Metadata

**Key columns:** DeviceId, DeviceName, ClientVersion, OSPlatform, OSVersion, OSBuild, OSArchitecture, MachineGroup, IsAzureADJoined, JoinType, DeviceCategory, DeviceType, Model, Vendor, OnboardingStatus

Useful for joining device context (e.g. "alerts on Windows Server-only devices").

---

### `DeviceNetworkInfo` — Network Adapter Information

**Key columns:** NetworkAdapterName, MacAddress, IPAddresses, ConnectedNetworks, DnsAddresses, DefaultGateways, TunnelType

---

## Email Tables (Defender for Office 365)

### `EmailEvents` — Email Delivery Events

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table

**Key columns:**
| Column | Description |
|---|---|
| NetworkMessageId | Unique email identifier |
| InternetMessageId | RFC-822 message ID |
| Subject | Email subject |
| SenderFromAddress | RFC-5322 sender (visible "From") |
| SenderMailFromAddress | RFC-5321 envelope sender |
| SenderObjectId | Sender Entra ID object ID (internal sends) |
| SenderIPv4 | Sender IP |
| SenderFromDomain | Visible sender domain |
| RecipientEmailAddress | Recipient |
| EmailDirection | "Inbound" / "Outbound" / "Intra-org" |
| DeliveryAction | "Delivered" / "Junked" / "Blocked" / "Replaced" |
| DeliveryLocation | "Inbox/folder" / "JunkFolder" / "Quarantine" / "External" / "Failed" / "Dropped" |
| ThreatTypes | "Spam" / "Phish" / "Malware" — comma-separated |
| ThreatNames | Specific threat names |
| DetectionMethods | JSON of detection method names |
| ConfidenceLevel | JSON describing confidence per threat type |
| AuthenticationDetails | JSON of SPF/DKIM/DMARC results |
| AttachmentCount, UrlCount | Counts |
| OrgLevelAction, UserLevelAction | Action taken |
| OrgLevelPolicy, UserLevelPolicy | Policy that applied |

**Note (Feb 2026 change):** `MalwareFilterVerdict` and `PhishFilterVerdict` columns have been **replaced** by `ThreatTypes`. Update legacy queries.

---

### `EmailAttachmentInfo` — Attachment Details

**Key columns:** NetworkMessageId, SHA256, FileName, FileType, FileSize, MalwareFilterDispatch, ThreatTypes

---

### `EmailUrlInfo` — URLs Inside Emails

**Key columns:** NetworkMessageId, Url, UrlDomain, UrlChain, UrlLocation (BODY/HEADER/etc.), ThreatTypes

---

### `UrlClickEvents` — Safe Links Click Telemetry

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table

**Key columns:** Timestamp, Url, ActionType (Allowed/Blocked/etc.), NetworkMessageId, AccountUpn, IPAddress, ThreatTypes, IsClickedThrough, UrlChain

---

## Identity Tables (Defender for Identity)

### `IdentityLogonEvents` — Authentication Events Observed by MDI

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identitylogonevents-table

**Key columns:** Timestamp, ActionType, Application (LDAP, Kerberos, NTLM, etc.), LogonType (Interactive/Network/Service/Remote interactive), Protocol, FailureReason, AccountName, AccountUpn, AccountSid, AccountDomain, AccountObjectId, DeviceName, IPAddress, Port, DestinationDeviceName, DestinationIPAddress, DestinationPort, TargetDeviceName, TargetAccountUpn, OSPlatform

---

### `IdentityQueryEvents` — LDAP and Directory Queries

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityqueryevents-table

Detects AD reconnaissance: BloodHound, SharpHound, manual LDAP queries against sensitive groups.

**Key columns:** Timestamp, ActionType, Application, QueryType, QueryTarget, Query, Protocol, AccountName, AccountUpn, DeviceName, IPAddress

---

### `IdentityDirectoryEvents` — AD Object Changes Observed by MDI

For detecting privilege escalation in AD: group membership changes, DCSync, golden ticket suspicions.

**Common ActionType:** `Group Membership changed`, `Password change`, `DCSync (suspected)`, `Suspected Golden Ticket usage`, `Service installation`

---

### `IdentityInfo` (unified)

User enrichment — useful for joining context.

**Note (Feb 2026):** `SourceProvider` replaced by `IdentityEnvironment`; new `SourceProviders` column added.

---

## Cloud App Tables

### `CloudAppEvents` — Cloud Application Activity

**Docs:** https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table

Activity across SaaS apps connected via MDCA (Defender for Cloud Apps).

**Key columns:** Timestamp, ActionType, Application, ApplicationId, AccountObjectId, AccountId, AccountDisplayName, IPAddress, IPCategory, IsAnonymousProxy, CountryCode, City, ISP, UserAgent, ActivityType, ActivityObjects (dynamic), AdditionalFields (dynamic), RawEventData (dynamic)

**Common ActionType for detection:** Varies by application — `MailItemsAccessed`, `Add member to role`, `FileDownloaded`, `SharingSet`, `Add OAuth application`, `Add delegated permission grant`, `New-InboxRule`

---

### `AppFileEvents` (DEPRECATED)

⚠️ Migrated into `CloudAppEvents`. Don't use in new detections.

---

## Alert Tables

### `AlertInfo` — Alert-Level Details

**Key columns:** AlertId, Timestamp, Title, Severity, Category, ServiceSource, DetectionSource, AttackTechniques

### `AlertEvidence` — Entities Associated With Alerts

**Key columns:** AlertId, EntityType (User, File, IP, URL, Process, Device, MailMessage, Mailbox, etc.), EvidenceRole, EvidenceDirection, FileName, SHA256, AccountObjectId, AccountUpn, DeviceId, RemoteIP, RemoteUrl

Used to enrich alert investigations and stitch related alerts together.

---

## Threat & Vulnerability Tables

### `DeviceTvmSoftwareInventory` — Installed Software

(Replaces deprecated `DeviceTvmSoftwareInventoryVulnerabilities`.)

**Key columns:** DeviceId, DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, OSPlatform, EndOfSupportStatus, EndOfSupportDate

### `DeviceTvmSoftwareVulnerabilities` — Known Vulns

**Key columns:** DeviceId, DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel, RecommendedSecurityUpdate

### `DeviceTvmSecureConfigurationAssessment` — Config Baseline Assessment

For detecting misconfiguration drift.

### `DeviceTvmBrowserExtensions` — Browser Extension Inventory

---

## DLP / Purview Tables

### `BehaviorEntities` and `BehaviorInfo` — User behavior anomaly detections

### `CustomerDLPEvents` — DLP policy violations

---

## Cloud Infrastructure Tables (Defender for Cloud)

### `CloudAuditEvents` — Cloud Platform Audit (AWS, GCP, Azure)

### `CloudProcessEvents` — Container/cloud process events

### `CloudPolicyEnforcementEvents` — Cloud security policy decisions

---

## Cross-Platform Considerations

### Time Column Differences

| Platform | Time Column |
|---|---|
| Sentinel (Log Analytics tables) | `TimeGenerated` |
| Defender XDR advanced hunting tables | `Timestamp` |
| Unified portal queries spanning both | Use the column appropriate to the table being queried |

### Boolean Handling (Until Feb 2026)

- Defender XDR result tables: booleans as `1` / `0`
- After Feb 25, 2026: booleans as `True` / `False`
- Future-proof: write `== true` not `== 1` (KQL evaluates both correctly)

### Joining Across Platforms

When working in the unified Defender portal, you can join Sentinel and Defender tables:

```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, IPAddress
| join kind=inner (
    IdentityLogonEvents
    | where Timestamp > ago(1d)
    | where ActionType == "LogonSuccess"
    | project Timestamp, AccountUpn, DeviceName, IPAddress
  ) on $left.UserPrincipalName == $right.AccountUpn
| project TimeGenerated, UserPrincipalName, EntraIDIP=IPAddress, OnPremIP=IPAddress1, DeviceName
```

---

## Full Table List (for Reference)

Run `search * | distinct $table` in your environment to see all tables actually populated. Common ones beyond those above:

**Defender XDR:** AADSignInEventsBeta, ExposureGraphEdges, ExposureGraphNodes, AssetsAndIdentities, ServiceGraph, CopilotForSecurityAgent, AIAgentInfo, EnrichedMicrosoft365AuditLogs

**Sentinel:** Anomalies, AzureMetrics, AppServiceHTTPLogs, KubeAuditLogs, ASimAuthenticationEventLogs (ASIM normalized auth), ASimNetworkSessionLogs (ASIM normalized network), DnsEvents, DnsInventory, Update

---

## ASIM (Advanced Security Information Model)

ASIM provides normalized parsers across data sources. Use `ASim*` tables for vendor-neutral detections:

- `ASimAuthenticationEventLogs` — normalized authentication
- `ASimNetworkSessionLogs` — normalized network sessions
- `ASimProcessEventLogs` — normalized process events
- `ASimFileEventLogs` — normalized file events
- `ASimWebSessionLogs` — normalized HTTP/web
- `ASimDnsActivityLogs` — normalized DNS

Reference: https://learn.microsoft.com/en-us/azure/sentinel/normalization

Detections written against ASIM tables work across data sources (Fortinet + Palo Alto + Cisco) without rewriting per vendor.
