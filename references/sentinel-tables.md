# Microsoft Sentinel / Log Analytics Tables Reference

> Official schema root: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/tables-category
> Sentinel tables: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/tables-category#security
>
> **Schema verification rule:** If you need a column not listed here, fetch the Microsoft Learn page for that table via web_fetch — do not guess column names.

---

## Identity / Entra ID Tables

### `SigninLogs` — Interactive Entra ID Sign-Ins

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
**Data source:** Entra ID (formerly Azure AD) diagnostic settings → Log Analytics

**Key columns:**
| Column | Type | Description |
|---|---|---|
| TimeGenerated | datetime | Event timestamp |
| OperationName | string | Always "Sign-in activity" |
| ResultType | string | "0" = success; non-zero = failure code |
| ResultDescription | string | Human-readable error |
| UserPrincipalName | string | user@domain.com |
| UserDisplayName | string | Display name |
| UserId | string | Object ID (GUID) |
| IPAddress | string | Client IP |
| Location | string | Country code |
| AppDisplayName | string | Application name |
| AppId | string | Application GUID |
| AuthenticationRequirement | string | "singleFactorAuthentication" / "multiFactorAuthentication" |
| ConditionalAccessStatus | string | "success" / "failure" / "notApplied" / "unknownFutureValue" |
| ConditionalAccessPolicies | dynamic | Array of CA policies evaluated |
| RiskLevelAggregated | string | none / low / medium / high / hidden |
| RiskLevelDuringSignIn | string | Same values; risk at sign-in time |
| RiskState | string | none / confirmedSafe / remediated / dismissed / atRisk / confirmedCompromised |
| RiskDetail | string | Risk reason |
| RiskEventTypes_V2 | dynamic | Array of risk event types |
| IsInteractive | bool | Interactive vs background sign-in |
| ClientAppUsed | string | "Browser", "Mobile Apps and Desktop clients", "Modern Authentication Clients" etc. |
| UserAgent | string | Full UA string |
| DeviceDetail | dynamic | Object: deviceId, displayName, operatingSystem, browser, isCompliant, isManaged, trustType |
| LocationDetails | dynamic | Object: city, state, countryOrRegion, geoCoordinates |
| MfaDetail | dynamic | Object: authMethod, authDetail |
| AutonomousSystemNumber | int | ASN |
| ResourceDisplayName | string | Target resource name |
| Identity | string | Identity used to sign in |

**Common ResultType codes:**

| Code | Meaning |
|---|---|
| 0 | Success |
| 50053 | Account locked out |
| 50055 | Password expired |
| 50057 | User account disabled |
| 50074 | MFA required, strong auth required |
| 50076 | MFA required for resource |
| 50079 | MFA registration required |
| 50105 | User not assigned to application |
| 50126 | Invalid username or password |
| 50133 | Session revoked |
| 50155 | Device authentication failed |
| 50158 | External security challenge not satisfied |
| 50173 | Fresh auth token required |
| 53000 | Device not compliant (Conditional Access) |
| 53001 | Device not joined (Conditional Access) |
| 53003 | Blocked by Conditional Access |
| 65001 | Application doesn't have consent |
| 70008 | Refresh token expired |
| 90094 | Admin consent required |

---

### `AADNonInteractiveUserSignInLogs` — Non-Interactive Sign-Ins

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs

Same schema as SigninLogs but for token-based, refresh-token, and background auth flows. **High volume table** — always filter aggressively. Use for detecting refresh token abuse and OAuth flow anomalies.

---

### `AADServicePrincipalSignInLogs` — Service Principal Sign-Ins

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs

For app-only authentications (no user). Key columns: `ServicePrincipalId`, `ServicePrincipalName`, `ResourceDisplayName`, `IPAddress`, `ResultType`.

---

### `AADManagedIdentitySignInLogs` — Managed Identity Sign-Ins

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs

For Azure Managed Identity tokens. Useful for detecting compromised Azure resources used to access other resources.

---

### `AuditLogs` — Entra ID Audit Trail

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs

**Key columns:**
| Column | Type | Description |
|---|---|---|
| TimeGenerated | datetime | Event time |
| OperationName | string | E.g. "Add user", "Update application", "Consent to application" |
| Category | string | "UserManagement", "ApplicationManagement", "GroupManagement", etc. |
| ActivityDisplayName | string | Display name of activity |
| Result | string | "success" / "failure" / "timeout" / "unknownFutureValue" |
| InitiatedBy | dynamic | Object: who performed the action (user or app) |
| TargetResources | dynamic | Array of affected resources |
| AdditionalDetails | dynamic | Extra context |
| LoggedByService | string | "Core Directory", "Authentication Methods", etc. |
| CorrelationId | string | Used to chain related events |

**Common OperationName values for security detection:**

- `Add user`, `Delete user`, `Disable account`
- `Add member to role`, `Add member to group`
- `Update application – Certificates and secrets management`
- `Consent to application`
- `Add app role assignment grant to user`
- `Update conditional access policy`
- `Disable Strong Authentication`
- `Reset user password`
- `Update authentication phone number`

---

### `IdentityInfo` — User Identity Enrichment

**Docs:** https://learn.microsoft.com/en-us/azure/sentinel/ueba-enrichments

UEBA-enriched user information. Useful for join enrichment — pulls in department, manager, group membership, account creation time.

**Note (Feb 2026 schema change):** `SourceProvider` column replaced by `IdentityEnvironment`. New `SourceProviders` (plural) column added. Update queries accordingly.

---

## Microsoft 365 / Office Tables

### `OfficeActivity` — Microsoft 365 Activity

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity

**Data sources:** Exchange, SharePoint, OneDrive, Teams, Azure AD (Microsoft 365 connector)

**Key columns:**
| Column | Description |
|---|---|
| OfficeWorkload | "SharePoint", "Exchange", "OneDrive", "AzureActiveDirectory", "MicrosoftTeams" |
| RecordType | "SharePointFileOperation", "ExchangeItem", "AzureActiveDirectoryStsLogon", etc. |
| Operation | "FileDownloaded", "FileUploaded", "Send", "MailItemsAccessed", etc. |
| UserId | Acting user |
| UserType | "Regular", "Admin", "DcAdmin", "System", "Application" |
| ClientIP | Source IP |
| UserAgent | Client UA |
| OfficeObjectId | Target resource (file path, mailbox, etc.) |
| Site_Url | SharePoint site URL |
| SourceFileName | File name acted on |
| SourceRelativeUrl | Relative path |

**Common detection-relevant Operation values:**

- SharePoint/OneDrive: `FileDownloaded`, `FileUploaded`, `FileSyncDownloadedFull`, `FileDeleted`, `SharingSet`, `AnonymousLinkCreated`
- Exchange: `Send`, `MailItemsAccessed`, `New-InboxRule`, `Set-Mailbox`, `Add-MailboxPermission`
- Teams: `MemberAdded`, `MessageSent`, `MeetingDetail`

---

### `EmailEvents` (Defender for Office) — see `defender-tables.md`

### `EmailUrlInfo`, `EmailAttachmentInfo`, `UrlClickEvents` — see `defender-tables.md`

---

## Azure Activity & Resource Tables

### `AzureActivity` — Azure Subscription Activity

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity

Tracks control-plane operations against Azure resources.

**Key columns:**
| Column | Description |
|---|---|
| OperationNameValue | E.g. "Microsoft.Authorization/roleAssignments/write" |
| ActivityStatusValue | "Started", "Succeeded", "Failed" |
| Caller | UPN or app that initiated |
| CallerIpAddress | Source IP |
| ResourceId | Full Azure resource ID |
| ResourceGroup | RG name |
| SubscriptionId | Sub GUID |
| Properties | JSON object with rich context |

---

### `AzureDiagnostics` — Generic Azure Diagnostic Logs

Used for Key Vault, NSG, App Gateway, etc. — varies by `ResourceType`. Always filter by `ResourceType` first.

---

## Security & Threat Intel Tables

### `SecurityAlert` — Aggregated Security Alerts

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityalert

Alerts from Defender for Cloud, Defender for Identity, MCAS/Defender for Cloud Apps, and Sentinel itself.

**Key columns:** `AlertName`, `AlertSeverity`, `Description`, `ProductName`, `Entities` (JSON), `ProviderName`, `Tactics`, `Techniques`.

---

### `SecurityEvent` — Windows Security Events

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent

Windows Event Log (Security channel) via MMA/AMA agent. Indexed by `EventID`.

**Critical EventIDs:**
| EventID | Meaning |
|---|---|
| 4624 | Successful logon (with LogonType: 2=Interactive, 3=Network, 10=RemoteInteractive) |
| 4625 | Failed logon |
| 4634 | Logoff |
| 4648 | Logon using explicit credentials (runas, scheduled task) |
| 4672 | Special privileges assigned to logon |
| 4688 | Process creation (with NewProcessName, CommandLine) |
| 4720 | User account created |
| 4724 | Password reset attempt |
| 4728 | Member added to security-enabled global group |
| 4732 | Member added to security-enabled local group |
| 4738 | User account changed |
| 4768 | Kerberos TGT requested |
| 4769 | Kerberos service ticket requested |
| 4776 | NTLM auth attempted |
| 7045 | Service installed |

---

### `ThreatIntelIndicators` and `ThreatIntelObjects` (Aug 2025+)

**Docs:** https://learn.microsoft.com/en-us/azure/sentinel/threat-intelligence/about-threat-indicators

⚠️ **Migration:** Legacy `ThreatIntelligenceIndicator` table stopped receiving new data 31 Aug 2025. Existing data accessible until **21 May 2026** retirement. All new detections must reference `ThreatIntelIndicators` (STIX-based schema).

**Key columns (new tables):**
- `Id`, `IndicatorType`, `IndicatorValue`, `Pattern`, `ValidFrom`, `ValidUntil`
- `ConfidenceScore`, `ThreatType`, `Tags`, `Source`

---

## Network & Firewall Tables

### `CommonSecurityLog` — CEF/Syslog Normalized

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog

Standard for Palo Alto, Check Point, Cisco ASA/FTD, Fortinet, and other firewall vendors. Filter by `DeviceVendor` first.

**Key columns:** `DeviceVendor`, `DeviceProduct`, `Activity`, `SourceIP`, `DestinationIP`, `SourcePort`, `DestinationPort`, `DeviceAction` (allow/deny), `RequestURL`, `ApplicationProtocol`.

---

### `Syslog` — Linux/Unix Syslog

**Docs:** https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog

Key columns: `Computer`, `Facility`, `SeverityLevel`, `SyslogMessage`, `ProcessName`.

---

### `DnsEvents` — Windows DNS Server Logs

Useful for command-and-control detection. Key columns: `Computer`, `ClientIP`, `Name` (query), `QueryType`, `Result`.

---

## Microsoft Sentinel-Specific Tables

### `SecurityIncident` — Sentinel Incidents

Created from analytic rule alerts grouped into incidents. Key columns: `Title`, `Severity`, `Status`, `Owner`, `AlertIds`, `Comments`, `Labels`.

### `SecurityIncidentRelations` — Incident Entity Relationships

Connects incidents to alerts, bookmarks, comments.

### `Watchlist` — Custom Lookup Tables

Used for IOC matching, asset lists, allow/deny lists. Access via `_GetWatchlist('WatchlistName')`.

### `Heartbeat` — Agent Connectivity

Detect missing logs by monitoring agent heartbeat patterns.

---

## How to Verify a Column Exists

**Method 1 — Use the Sentinel/Defender portal:** Run `<TableName> | take 1 | getschema` to see all columns and their types.

**Method 2 — Fetch the Microsoft Learn page:** All table docs follow this URL pattern:
```
https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/<tablename_lowercase>
```

Example: `https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs`

**Method 3 — Check the Sentinel GitHub:** Tested production queries with verified schemas at https://github.com/Azure/Azure-Sentinel/tree/master/Detections — filter by table name.

---

## Tables NOT Available by Default

These need specific connectors enabled:

| Connector | Tables enabled |
|---|---|
| Microsoft Entra ID | SigninLogs, AuditLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs |
| Microsoft 365 | OfficeActivity |
| Microsoft Defender for Endpoint | DeviceEvents, DeviceFileEvents, DeviceProcessEvents, DeviceNetworkEvents, DeviceLogonEvents, DeviceRegistryEvents, DeviceImageLoadEvents |
| Microsoft Defender for Office 365 | EmailEvents, EmailAttachmentInfo, EmailUrlInfo, UrlClickEvents |
| Microsoft Defender for Cloud Apps | CloudAppEvents |
| Microsoft Defender for Identity | IdentityLogonEvents, IdentityQueryEvents, IdentityDirectoryEvents |
| Azure Activity | AzureActivity |
| Windows Security Events | SecurityEvent |
| Common Event Format | CommonSecurityLog |

**Always ask the user which connectors are enabled** before writing detections that depend on these tables — a detection against a missing table will silently produce zero results.
