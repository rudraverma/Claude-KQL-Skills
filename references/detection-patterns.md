# Detection Patterns — Pre-Validated Recipe Library

> Every detection here uses verified table and column names from Microsoft's official schema docs.
> Each pattern includes: KQL query, MITRE mapping, tuning notes, and false positive guidance.
>
> When the user asks for a detection that matches a recipe here, start from the recipe — don't write from scratch.

---

## Identity Detections (Entra ID)

---

### 1. Anonymous Sign-In Detection

**MITRE:** InitialAccess (T1078 — Valid Accounts), DefenseEvasion (T1078)
**Tables:** SigninLogs
**Description:** Successful sign-ins from anonymous IP addresses (Tor, anonymising proxies). Entra ID Identity Protection flags these in `RiskEventTypes_V2`.

```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| where RiskEventTypes_V2 has "anonymizedIPAddress"
       or RiskDetail =~ "anonymizedIPAddress"
| extend OS = tostring(DeviceDetail.operatingSystem),
         Browser = tostring(DeviceDetail.browser),
         City = tostring(LocationDetails.city),
         Country = tostring(LocationDetails.countryOrRegion)
| project TimeGenerated, UserPrincipalName, IPAddress, City, Country,
          AppDisplayName, OS, Browser, RiskLevelDuringSignIn,
          RiskEventTypes_V2, ConditionalAccessStatus
| order by TimeGenerated desc
```

**Tuning:**
- False positives: legitimate VPN/Tor users (developers, researchers) — exclude known user list
- Add `| where ConditionalAccessStatus != "success"` to focus on CA bypasses
- Pair with `RiskLevelDuringSignIn in ("medium","high")` for high-confidence alerts

**Severity:** Medium → High (depending on whether CA blocked the sign-in)

---

### 2. Brute Force — Failed Sign-Ins from Single IP

**MITRE:** CredentialAccess (T1110 — Brute Force, T1110.001 — Password Guessing)
**Tables:** SigninLogs

```kql
let threshold = 20;
let failureCodes = dynamic([50053, 50126, 50055, 50057, 50155, 50173]);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in (failureCodes)
| summarize
    FailedAttempts = count(),
    UniqueUsers = dcount(UserPrincipalName),
    UsersAttempted = make_set(UserPrincipalName, 100),
    FirstAttempt = min(TimeGenerated),
    LastAttempt = max(TimeGenerated)
  by IPAddress, Location
| where FailedAttempts >= threshold
| order by FailedAttempts desc
```

**Tuning:**
- Single user, many failures = compromised password or forgotten password
- Many users, many failures from one IP = password spray (use detection #3 instead)
- Exclude on-prem AD Connect server IP — it generates legitimate authentication noise

**Severity:** Medium

---

### 3. Password Spray — Single IP Attacking Many Users

**MITRE:** CredentialAccess (T1110.003 — Password Spraying)
**Tables:** SigninLogs

```kql
let userThreshold = 10;        // unique users
let failureThreshold = 30;     // total failures
let timeWindow = 1h;
SigninLogs
| where TimeGenerated > ago(timeWindow)
| where ResultType in (50053, 50126)     // locked out, wrong password
| summarize
    UniqueUsers = dcount(UserPrincipalName),
    FailedAttempts = count(),
    UsersTargeted = make_set(UserPrincipalName, 50),
    UserAgents = make_set(UserAgent, 10)
  by IPAddress, Location
| where UniqueUsers >= userThreshold and FailedAttempts >= failureThreshold
| order by UniqueUsers desc
```

**Severity:** High — password spray almost always indicates active attack

---

### 4. Impossible Travel

**MITRE:** InitialAccess (T1078.004 — Cloud Accounts)
**Tables:** SigninLogs

```kql
let speedThresholdKmh = 800;   // commercial flight speed
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| where isnotempty(LocationDetails.geoCoordinates)
| extend Latitude = todouble(LocationDetails.geoCoordinates.latitude),
         Longitude = todouble(LocationDetails.geoCoordinates.longitude),
         Country = tostring(LocationDetails.countryOrRegion),
         City = tostring(LocationDetails.city)
| sort by UserPrincipalName, TimeGenerated asc
| serialize
| extend
    PrevTime = prev(TimeGenerated),
    PrevLat = prev(Latitude),
    PrevLon = prev(Longitude),
    PrevCountry = prev(Country),
    PrevCity = prev(City),
    PrevIP = prev(IPAddress),
    PrevUser = prev(UserPrincipalName)
| where PrevUser == UserPrincipalName
| where Country != PrevCountry
| extend
    TimeDelta_hours = (TimeGenerated - PrevTime) / 1h,
    Distance_km = geo_distance_2points(PrevLon, PrevLat, Longitude, Latitude) / 1000
| extend Speed_kmh = Distance_km / TimeDelta_hours
| where Speed_kmh > speedThresholdKmh
| project TimeGenerated, UserPrincipalName,
          PrevCity, PrevCountry, PrevIP, PrevTime,
          City, Country, IPAddress,
          Distance_km, TimeDelta_hours, Speed_kmh
| order by Speed_kmh desc
```

**Tuning:**
- Exclude VPN ranges (corporate VPN can geo-locate to a single static IP for users)
- 800 km/h is commercial flight; lower to 400 km/h for stricter detection

**Severity:** Medium → High

---

### 5. Sign-In from Risky/Malicious IP (Threat Intel Match)

**MITRE:** InitialAccess (T1078)
**Tables:** SigninLogs + ThreatIntelIndicators

```kql
let TI = ThreatIntelIndicators
    | where TimeGenerated > ago(7d)
    | where IndicatorType == "ipv4-addr"
    | where ValidUntil > now()
    | distinct IndicatorValue;
SigninLogs
| where TimeGenerated > ago(1d)
| where IPAddress in (TI)
| extend Country = tostring(LocationDetails.countryOrRegion)
| project TimeGenerated, UserPrincipalName, IPAddress, Country,
          AppDisplayName, ResultType, ResultDescription,
          RiskLevelDuringSignIn, ConditionalAccessStatus
```

**Note:** Migrated from legacy `ThreatIntelligenceIndicator` (data ingestion stopped Aug 2025; legacy table fully retiring 21 May 2026).

**Severity:** High

---

### 6. MFA Fatigue / Push Bombing

**MITRE:** CredentialAccess (T1621 — MFA Request Generation)
**Tables:** SigninLogs

```kql
let timeWindow = 10m;
let mfaThreshold = 5;
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == 50074 or ResultType == 50076 or ResultType == 50158
       or ResultDescription has "Multi-factor authentication"
       or ResultDescription has "MFA"
| summarize
    MFAPromptsCount = count(),
    PromptTimes = make_list(TimeGenerated, 50),
    SourceIPs = make_set(IPAddress, 10)
  by UserPrincipalName, bin(TimeGenerated, timeWindow)
| where MFAPromptsCount >= mfaThreshold
| order by MFAPromptsCount desc
```

**Pair with:** Detect successful sign-in within 10 min after burst → user gave in to attacker.

**Severity:** High

---

### 7. New Country Sign-In for User (First Seen)

**MITRE:** InitialAccess (T1078)
**Tables:** SigninLogs

```kql
let lookbackBaseline = 30d;
let detectionWindow = 1d;
let knownCountries = SigninLogs
    | where TimeGenerated between (ago(lookbackBaseline) .. ago(detectionWindow))
    | where ResultType == 0
    | distinct UserPrincipalName, Location;
SigninLogs
| where TimeGenerated > ago(detectionWindow)
| where ResultType == 0
| join kind=leftanti knownCountries on UserPrincipalName, Location
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName,
          RiskLevelDuringSignIn, ConditionalAccessStatus
| order by TimeGenerated desc
```

**Severity:** Low → Medium

---

### 8. Disabled User Sign-In Attempt

**MITRE:** Persistence (T1078.004), DefenseEvasion
**Tables:** SigninLogs

```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 50057      // Account disabled
| summarize Attempts = count(), IPs = make_set(IPAddress, 50), Apps = make_set(AppDisplayName)
  by UserPrincipalName
| where Attempts >= 3
```

**Severity:** Medium — disabled accounts being attacked may indicate prior reconnaissance

---

### 9. Sign-In Bypassing Conditional Access

**MITRE:** DefenseEvasion (T1562 — Impair Defenses)
**Tables:** SigninLogs

```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| where ConditionalAccessStatus == "failure"
       or ConditionalAccessStatus == "notApplied"
| mv-expand CAPolicy = ConditionalAccessPolicies
| where CAPolicy.result has_any ("failure", "notApplied", "reportOnly")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName,
          ConditionalAccessStatus, CAPolicyName = tostring(CAPolicy.displayName),
          CAResult = tostring(CAPolicy.result)
```

**Tuning:** Report-only policies will naturally show "notApplied" — filter them out for production rules.

---

### 10. Service Principal Anomalous Activity

**MITRE:** Persistence (T1098.001 — Additional Cloud Credentials)
**Tables:** AADServicePrincipalSignInLogs, AuditLogs

```kql
// SPN signing in from unusual IP
let baselineIPs = AADServicePrincipalSignInLogs
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | where ResultType == 0
    | summarize KnownIPs = make_set(IPAddress) by ServicePrincipalName;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| join kind=inner baselineIPs on ServicePrincipalName
| where IPAddress !in (KnownIPs)
| project TimeGenerated, ServicePrincipalName, ServicePrincipalId,
          ResourceDisplayName, IPAddress, Location
```

**Severity:** High — SPN compromise often indicates supply chain or persistence

---

### 11. New Secret/Certificate Added to App Registration

**MITRE:** Persistence (T1098.001), CredentialAccess
**Tables:** AuditLogs

```kql
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName has "Update application – Certificates and secrets management"
| extend
    AppId = tostring(TargetResources[0].id),
    AppName = tostring(TargetResources[0].displayName),
    Initiator = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorIP = tostring(InitiatedBy.user.ipAddress),
    ModifiedProperties = TargetResources[0].modifiedProperties
| project TimeGenerated, AppName, AppId, Initiator, InitiatorIP, Result, ModifiedProperties
| order by TimeGenerated desc
```

**Severity:** Medium — must be paired with allowlist of authorized change-makers

---

### 12. Admin Role Assigned to User

**MITRE:** PrivilegeEscalation (T1098), Persistence
**Tables:** AuditLogs

```kql
let privilegedRoles = dynamic([
    "Global Administrator",
    "Privileged Role Administrator",
    "Security Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
    "Privileged Authentication Administrator",
    "Exchange Administrator",
    "User Administrator",
    "SharePoint Administrator"
]);
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName == "Add member to role"
| where Result == "success"
| extend
    RoleName = tostring(TargetResources[0].modifiedProperties[1].newValue),
    AddedUser = tostring(TargetResources[0].userPrincipalName),
    AddedBy = tostring(InitiatedBy.user.userPrincipalName),
    AddedByIP = tostring(InitiatedBy.user.ipAddress)
| extend RoleName = trim('"', RoleName)
| where RoleName has_any (privilegedRoles)
| project TimeGenerated, RoleName, AddedUser, AddedBy, AddedByIP
```

**Severity:** High

---

### 13. Suspicious OAuth Consent Grant

**MITRE:** InitialAccess (T1566 — Phishing), Persistence (T1098)
**Tables:** AuditLogs

```kql
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName has_any ("Consent to application", "Add OAuth2PermissionGrant", "Add delegated permission grant")
| extend
    AppDisplayName = tostring(TargetResources[0].displayName),
    AppId = tostring(TargetResources[0].id),
    ConsentBy = tostring(InitiatedBy.user.userPrincipalName),
    IPAddress = tostring(InitiatedBy.user.ipAddress),
    Permissions = tostring(parse_json(tostring(AdditionalDetails[0].value)))
| extend HighRiskScopes = case(
    Permissions has_any ("Mail.ReadWrite", "Mail.Send", "Mail.ReadWrite.All", "MailboxSettings"), "Mail Read/Write/Send",
    Permissions has_any ("Files.ReadWrite.All", "Sites.ReadWrite.All"), "File Read/Write",
    Permissions has_any ("Directory.ReadWrite.All", "RoleManagement"), "Directory Write",
    Permissions has "offline_access", "Offline Access (refresh token)",
    "Other")
| project TimeGenerated, AppDisplayName, AppId, ConsentBy, IPAddress, HighRiskScopes, Permissions
| where HighRiskScopes != "Other"
```

**Severity:** High — illicit consent grant is a top initial access vector

---

## Microsoft 365 / Email Detections

---

### 14. Mass Download from SharePoint/OneDrive

**MITRE:** Exfiltration (T1530 — Cloud Storage Data, T1567 — Exfil to Web Service)
**Tables:** OfficeActivity

```kql
let threshold = 50;
let timeBucket = 15m;
OfficeActivity
| where TimeGenerated > ago(1d)
| where RecordType =~ "SharePointFileOperation"
| where Operation in~ ("FileDownloaded", "FileSyncDownloadedFull")
| summarize
    DownloadCount = count(),
    UniqueFiles = dcount(OfficeObjectId),
    FilesSample = make_set(SourceFileName, 20),
    SourceIPs = make_set(ClientIP, 10),
    UserAgents = make_set(UserAgent, 5)
  by UserId, bin(TimeGenerated, timeBucket)
| where DownloadCount >= threshold
| order by DownloadCount desc
```

**Tuning:** Exclude OneDrive sync clients (UserAgent has "OneDriveSync") or set higher threshold for them.

**Severity:** Medium — Higher if outside business hours or new device

---

### 15. New Inbox Forwarding Rule (Email Exfiltration)

**MITRE:** Collection (T1114.003 — Email Forwarding Rule), Exfiltration
**Tables:** OfficeActivity

```kql
OfficeActivity
| where TimeGenerated > ago(1d)
| where Operation in ("New-InboxRule", "Set-InboxRule")
| extend Params = parse_json(Parameters)
| mv-apply p = Params on (
    where tostring(p.Name) in ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
    | project ForwardTarget = tostring(p.Value)
  )
| where isnotempty(ForwardTarget)
| extend Domain = tostring(split(ForwardTarget, "@")[1])
| project TimeGenerated, UserId, ClientIP, Operation, ForwardTarget, Domain, Parameters
```

**Severity:** High — attacker-set forwarding rules are a top BEC indicator

---

### 16. Phishing Email Delivered to Inbox

**MITRE:** InitialAccess (T1566.001 — Spearphishing Attachment, T1566.002 — Spearphishing Link)
**Tables:** EmailEvents

```kql
EmailEvents
| where Timestamp > ago(1d)
| where ThreatTypes has "Phish"
| where DeliveryAction == "Delivered"
| where DeliveryLocation in ("Inbox/folder", "Inbox")
| project Timestamp, NetworkMessageId, Subject,
          SenderFromAddress, SenderMailFromAddress, RecipientEmailAddress,
          ThreatTypes, ThreatNames, DetectionMethods,
          OrgLevelAction, OrgLevelPolicy
```

**Severity:** High — phish that wasn't blocked needs immediate response

---

### 17. URL Click on Malicious Link (Safe Links)

**MITRE:** InitialAccess (T1566.002)
**Tables:** UrlClickEvents

```kql
UrlClickEvents
| where Timestamp > ago(1d)
| where ThreatTypes has_any ("Phish", "Malware")
| where ActionType in ("ClickAllowed", "UrlScanInProgress")
       or IsClickedThrough == true
| project Timestamp, AccountUpn, Url, ActionType, ThreatTypes, IsClickedThrough,
          NetworkMessageId, IPAddress
```

**Severity:** Critical — user clicked through a warning on a known-bad link

---

## Endpoint Detections (Defender for Endpoint)

---

### 18. Suspicious PowerShell — Encoded Commands

**MITRE:** Execution (T1059.001 — PowerShell), DefenseEvasion (T1027 — Obfuscation)
**Tables:** DeviceProcessEvents

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName =~ "powershell.exe" or FileName =~ "pwsh.exe"
| where ProcessCommandLine has_any ("-enc ", "-EncodedCommand", "-en ", "-e ", "FromBase64String")
| extend B64 = extract(@"(?i)(?:-enc(?:odedcommand)?|-e[\s])\s+([A-Za-z0-9+/=]{40,})", 1, ProcessCommandLine)
| extend Decoded = iff(isnotempty(B64), base64_decode_tostring(B64), "")
| project Timestamp, DeviceName, AccountName, FileName,
          ProcessCommandLine, Decoded,
          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

**Severity:** Medium → High if decoded command contains `Invoke-Expression`, `DownloadString`, `Reflection.Assembly`

---

### 19. LOLBins for Suspicious Network Activity

**MITRE:** DefenseEvasion (T1218 — System Binary Proxy Execution)
**Tables:** DeviceNetworkEvents

```kql
let lolbins = dynamic([
    "certutil.exe", "bitsadmin.exe", "regsvr32.exe", "rundll32.exe",
    "mshta.exe", "wmic.exe", "msbuild.exe", "installutil.exe",
    "regasm.exe", "regsvcs.exe", "msiexec.exe", "cmstp.exe"
]);
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where ActionType == "ConnectionSuccess"
| where InitiatingProcessFileName in~ (lolbins)
| where RemotePort in (80, 443, 8080, 8443)
| where not(ipv4_is_private(RemoteIP))
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessAccountName,
          RemoteIP, RemotePort, RemoteUrl
```

**Severity:** High

---

### 20. Ransomware — Mass File Encryption Indicators

**MITRE:** Impact (T1486 — Data Encrypted for Impact)
**Tables:** DeviceFileEvents

```kql
let ransomwareExtensions = dynamic([
    ".locked", ".encrypted", ".crypted", ".enc", ".lockbit",
    ".conti", ".ryuk", ".sodinokibi", ".revil", ".cl0p", ".clop",
    ".rorschach", ".akira", ".play", ".alphv", ".blackcat"
]);
let suspiciousFileNames = dynamic([
    "readme.txt", "recover_files.txt", "decrypt_instructions",
    "how_to_decrypt", "your_files_are_encrypted", "restore_files"
]);
DeviceFileEvents
| where Timestamp > ago(1h)
| where ActionType in ("FileCreated", "FileRenamed", "FileModified")
| where FileName has_any (ransomwareExtensions)
       or FileName has_any (suspiciousFileNames)
       or FolderPath has_any (ransomwareExtensions)
| summarize
    FilesAffected = dcount(FolderPath),
    SampleFiles = make_set(FileName, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Processes = make_set(InitiatingProcessFileName, 10)
  by DeviceName, InitiatingProcessAccountName, bin(Timestamp, 5m)
| where FilesAffected >= 10
| order by FilesAffected desc
```

**Severity:** Critical — isolate device immediately

---

### 21. Shadow Copy Deletion (Ransomware Precursor)

**MITRE:** Impact (T1490 — Inhibit System Recovery)
**Tables:** DeviceProcessEvents

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where (
    (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete shadows")
    or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
    or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete")
    or (FileName =~ "bcdedit.exe" and ProcessCommandLine has "recoveryenabled" and ProcessCommandLine has "no")
    or (FileName =~ "bcdedit.exe" and ProcessCommandLine has "bootstatuspolicy" and ProcessCommandLine has "ignoreallfailures")
    or (FileName =~ "powershell.exe" and ProcessCommandLine has "Get-WmiObject" and ProcessCommandLine has "Win32_ShadowCopy" and ProcessCommandLine has "Delete")
  )
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine
```

**Severity:** Critical

---

### 22. New Service Created (Persistence)

**MITRE:** Persistence (T1543.003 — Create or Modify System Process: Windows Service)
**Tables:** DeviceRegistryEvents, SecurityEvent

```kql
DeviceRegistryEvents
| where Timestamp > ago(1d)
| where ActionType == "RegistryKeyCreated"
| where RegistryKey startswith @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\"
| extend ServiceName = tostring(split(RegistryKey, @"\")[-1])
| where InitiatingProcessFileName !in~ ("services.exe", "trustedinstaller.exe", "msiexec.exe")
| project Timestamp, DeviceName, ServiceName, RegistryKey,
          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

**Severity:** Medium

---

### 23. RDP from Internet to Internal Asset

**MITRE:** LateralMovement (T1021.001 — Remote Desktop Protocol)
**Tables:** DeviceLogonEvents

```kql
DeviceLogonEvents
| where Timestamp > ago(1d)
| where ActionType == "LogonSuccess"
| where LogonType == "RemoteInteractive"
| where isnotempty(RemoteIP) and not(ipv4_is_private(RemoteIP))
| project Timestamp, DeviceName, AccountName, AccountDomain, RemoteIP,
          RemoteIPType, RemoteDeviceName, LogonId
| extend Geo = geo_info_from_ip_address(RemoteIP)
| extend Country = tostring(Geo.country)
```

**Severity:** High — RDP should rarely be exposed; public-IP source is a strong indicator

---

### 24. Lateral Movement — Multi-Host Logon Pattern

**MITRE:** LateralMovement (T1021)
**Tables:** DeviceLogonEvents

```kql
let hostThreshold = 5;
DeviceLogonEvents
| where Timestamp > ago(1h)
| where ActionType == "LogonSuccess"
| where LogonType in ("Network", "RemoteInteractive", "NewCredentials")
| summarize
    UniqueHosts = dcount(DeviceName),
    HostsList = make_set(DeviceName, 50),
    Logons = count()
  by AccountName, AccountDomain
| where UniqueHosts >= hostThreshold
| order by UniqueHosts desc
```

**Tuning:** Exclude service accounts and known operational accounts (backup agents, monitoring tools).

**Severity:** Medium → High

---

## Azure / Cloud Detections

---

### 25. Network Security Group Rule Modification

**MITRE:** DefenseEvasion (T1562.007 — Impair Defenses: Disable or Modify Cloud Firewall)
**Tables:** AzureActivity

```kql
AzureActivity
| where TimeGenerated > ago(1d)
| where OperationNameValue has "Microsoft.Network/networkSecurityGroups"
| where OperationNameValue has_any ("write", "delete")
| where ActivityStatusValue == "Succeeded"
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress,
          ResourceGroup, _ResourceId, Properties
```

**Severity:** Medium

---

### 26. Key Vault Mass Secret Access

**MITRE:** CredentialAccess (T1555.005 — Password Managers, T1552 — Unsecured Credentials)
**Tables:** AzureDiagnostics

```kql
let threshold = 20;
AzureDiagnostics
| where TimeGenerated > ago(1h)
| where ResourceType == "VAULTS"
| where OperationName has_any ("SecretGet", "SecretList", "KeyGet")
| summarize
    AccessCount = count(),
    UniqueSecrets = dcount(id_s),
    SecretsAccessed = make_set(id_s, 50)
  by identity_claim_upn_s, CallerIPAddress
| where AccessCount >= threshold or UniqueSecrets >= 10
```

**Severity:** High

---

## Reusable Building Blocks

### Watchlist Lookup Pattern

```kql
// Lookup against a watchlist (e.g. high-value users, critical assets, allowlisted IPs)
let HVUs = _GetWatchlist('HighValueUsers')
    | project UserPrincipalName = tostring(SearchKey);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != 0
| where UserPrincipalName in (HVUs)
```

### Enrichment via `IdentityInfo`

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where RiskLevelDuringSignIn == "high"
| join kind=leftouter (
    IdentityInfo
    | summarize arg_max(TimeGenerated, *) by AccountUPN
    | project UserPrincipalName = AccountUPN, Department, JobTitle, Manager, AssignedRoles
  ) on UserPrincipalName
```

### Standard Entity Mapping Block (for YAML)

```yaml
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: FullName
        columnName: UserPrincipalName
  - entityType: IP
    fieldMappings:
      - identifier: Address
        columnName: IPAddress
  - entityType: Host
    fieldMappings:
      - identifier: HostName
        columnName: DeviceName
```

---

## When the User's Scenario Isn't Listed

1. Identify the closest related pattern from this file
2. Identify the relevant table(s) from `sentinel-tables.md` / `defender-tables.md`
3. If column names are uncertain → web_fetch the official Microsoft Learn page for that table
4. Adapt a pattern using verified columns
5. Test logic in user's environment before deploying — share both the bare query (for hunting test) and the YAML (for deployment)

**Trusted external sources for additional patterns:**
- Azure Sentinel GitHub: https://github.com/Azure/Azure-Sentinel/tree/master/Detections
- Defender for Cloud Apps community queries: https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries
- Reprise99 community queries: https://github.com/reprise99/Sentinel-Queries
