# Sentinel Analytic Rule YAML Reference

> Official guide: https://learn.microsoft.com/en-us/azure/sentinel/sentinel-analytic-rules-creation
> Query Style Guide (Sentinel GitHub): https://github.com/Azure/Azure-Sentinel/wiki/Query-Style-Guide
> Sample rules: https://github.com/Azure/Azure-Sentinel/tree/master/Solutions
>
> Purpose: complete YAML schema for Sentinel scheduled and NRT analytic rules.

---

## Full YAML Template — Scheduled Rule

```yaml
id: <GUID — must be globally unique>
name: <Short detection name, max ~75 chars>
description: |
  '<Full description explaining what the rule detects, why it matters, and any
   relevant MITRE context. Use markdown-style formatting. Wrap in single quotes
   when using YAML literal block style.>'
severity: <Informational | Low | Medium | High>
status: Available
requiredDataConnectors:
  - connectorId: <ConnectorID from the table below>
    dataTypes:
      - <TableName>
queryFrequency: <ISO 8601 duration: PT5M, PT15M, PT1H, PT6H, P1D>
queryPeriod: <ISO 8601; must be >= queryFrequency>
triggerOperator: <gt | lt | eq | ne>
triggerThreshold: <number — alert if query returns more than this many results>
suppressionDuration: <ISO 8601; how long to suppress duplicate alerts>
suppressionEnabled: <true | false>
tactics:
  - <MITRE tactic — see allowed values below>
relevantTechniques:
  - <T-ID — see allowed values below>
query: |
  <KQL query body — multi-line literal block>
entityMappings:
  - entityType: <Account | Host | IP | URL | FileHash | etc.>
    fieldMappings:
      - identifier: <Field identifier — see entity table>
        columnName: <Column from your query output>
eventGroupingSettings:
  aggregationKind: <SingleAlert | AlertPerResult>
incidentConfiguration:
  createIncident: true
  groupingConfiguration:
    enabled: true
    reopenClosedIncident: false
    lookbackDuration: PT5H
    matchingMethod: <AllEntities | AnyAlert | Selected>
    groupByEntities:
      - Account
      - IP
    groupByAlertDetails:
      - DisplayName
    groupByCustomDetails: []
alertDetailsOverride:
  alertDisplayNameFormat: "Suspicious sign-in from {{IPAddress}} for {{UserPrincipalName}}"
  alertDescriptionFormat: "..."
  alertSeverityColumnName: ""
  alertTacticsColumnName: ""
customDetails:
  TargetUser: UserPrincipalName
  SourceIP: IPAddress
version: 1.0.0
kind: Scheduled
```

---

## Required Fields

| Field | Required | Description |
|---|---|---|
| `id` | ✅ | Globally unique GUID. Generate with `New-Guid` (PowerShell) or online generator. |
| `name` | ✅ | Concise display name. Avoid generic names like "Suspicious Activity". |
| `description` | ✅ | What the rule detects, why, and tuning context. |
| `severity` | ✅ | One of: Informational, Low, Medium, High |
| `status` | ✅ | Always `Available` for production rules |
| `requiredDataConnectors` | ✅ | Empty list `[]` if none required. Otherwise list connectorId + dataTypes. |
| `queryFrequency` | ✅ | How often the rule runs (ISO 8601 duration) |
| `queryPeriod` | ✅ | Lookback window for query data. Must be >= queryFrequency. |
| `triggerOperator` | ✅ | Comparison operator: `gt`, `lt`, `eq`, `ne` |
| `triggerThreshold` | ✅ | Threshold number. `0` with `gt` means "any result triggers alert" |
| `tactics` | ✅ | At least one MITRE tactic |
| `query` | ✅ | KQL query body |
| `entityMappings` | ⚠️ Strongly recommended | At least 1 required for proper incident enrichment |
| `version` | ✅ | Semantic version: `a.b.c` |
| `kind` | ✅ | `Scheduled` or `NRT` |

---

## queryFrequency & queryPeriod — Common Settings

| Use case | queryFrequency | queryPeriod |
|---|---|---|
| Real-time critical alerts | PT5M | PT5M |
| Standard security rule | PT1H | PT1H |
| Daily summary / large window | P1D | P1D |
| Looking back for first-seen | PT1H | P14D (1h frequency, 14d lookback for baseline comparison) |
| Slow-moving anomaly | P1D | P30D |

**Rule:** `queryPeriod >= queryFrequency`. Maximum `queryPeriod` is 14d for most cases (longer requires Sentinel data lake or jobs).

---

## MITRE ATT&CK Tactics — Allowed Values

These are the exact string values accepted in the `tactics` field (case-sensitive, no spaces in ID, but space-separated names where shown):

| Value | Description |
|---|---|
| `Reconnaissance` | Information gathering |
| `ResourceDevelopment` | Acquiring infrastructure |
| `InitialAccess` | First foothold |
| `Execution` | Running code |
| `Persistence` | Maintaining presence |
| `PrivilegeEscalation` | Gaining higher privileges |
| `DefenseEvasion` | Avoiding detection |
| `CredentialAccess` | Stealing credentials |
| `Discovery` | Mapping environment |
| `LateralMovement` | Moving across systems |
| `Collection` | Gathering data of interest |
| `CommandAndControl` | Communicating with attacker infrastructure |
| `Exfiltration` | Stealing data |
| `Impact` | Damaging operations |
| `PreAttack` | Pre-engagement (deprecated; use Reconnaissance) |

---

## MITRE Techniques

Use technique IDs in the `relevantTechniques` array:

```yaml
relevantTechniques:
  - T1078         # Valid Accounts (parent technique)
  - T1078.004     # Valid Accounts: Cloud Accounts (sub-technique)
  - T1110.003     # Brute Force: Password Spraying
```

**Verify technique IDs against:** https://attack.mitre.org/techniques/enterprise/

---

## Severity Selection

| Severity | Use when |
|---|---|
| `High` | Confirmed malicious indicators with low false positive rate (e.g. successful sign-in from TI-matched IP, ransomware extension detected) |
| `Medium` | Suspicious activity needing investigation (impossible travel, OAuth consent to high-risk scope) |
| `Low` | Notable but often benign (new sign-in location, first-seen device) |
| `Informational` | Hunting / correlation context, not standalone alerting |

---

## Entity Mapping — Critical for Investigation

Entity mappings allow Sentinel to:
- Link alerts into incidents based on shared entities
- Show entity timelines in investigation graph
- Trigger automated playbooks scoped to specific entities
- Enable UEBA enrichment

### Entity Types & Their Identifiers

| entityType | Common identifiers | Use for |
|---|---|---|
| `Account` | `FullName`, `Name`, `UPNSuffix`, `ObjectGuid`, `Sid`, `AadUserId` | Users, service accounts |
| `Host` | `FullName`, `HostName`, `NetBiosName`, `DnsDomain`, `AzureID`, `OMSAgentID` | Devices |
| `IP` | `Address` | IP addresses |
| `URL` | `Url` | Web URLs |
| `FileHash` | `Algorithm`, `Value` | File hashes (often used with paired mapping) |
| `File` | `Name`, `Directory` | Files on disk |
| `Process` | `ProcessId`, `CommandLine`, `ElevationToken` | Processes |
| `DNS` | `DomainName` | DNS queries |
| `AzureResource` | `ResourceId` | Azure resources |
| `CloudApplication` | `Name`, `AppId`, `InstanceName` | Cloud apps |
| `Mailbox` | `MailboxPrimaryAddress`, `DisplayName`, `Upn` | Mailboxes |
| `MailMessage` | `Recipient`, `Sender`, `Subject`, `NetworkMessageId` | Email messages |
| `Malware` | `Name`, `Category` | Malware family |
| `RegistryKey` | `Hive`, `Key` | Registry keys |
| `RegistryValue` | `Name`, `Value`, `ValueType` | Registry values |
| `SecurityGroup` | `DistinguishedName`, `SID`, `ObjectGuid` | AD groups |

### Mapping Rules

- **Up to 10 entity mappings per rule** (Sentinel hard limit)
- **Up to 3 field mappings per entity** (e.g. Account with FullName + ObjectGuid + Sid)
- Map every entity that appears in your query output

### Example — Multi-Entity Mapping

```yaml
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: FullName
        columnName: UserPrincipalName
      - identifier: AadUserId
        columnName: UserId
  - entityType: IP
    fieldMappings:
      - identifier: Address
        columnName: IPAddress
  - entityType: CloudApplication
    fieldMappings:
      - identifier: Name
        columnName: AppDisplayName
      - identifier: AppId
        columnName: AppId
  - entityType: Host
    fieldMappings:
      - identifier: HostName
        columnName: DeviceName
```

---

## Data Connector IDs (Common)

| connectorId | Provides Tables |
|---|---|
| `AzureActiveDirectory` | SigninLogs, AuditLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs |
| `AzureActivity` | AzureActivity |
| `Office365` | OfficeActivity |
| `MicrosoftThreatProtection` | DeviceEvents, DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, EmailEvents, IdentityLogonEvents, CloudAppEvents |
| `MicrosoftDefenderAdvancedThreatProtection` | DeviceEvents, etc. (legacy connector name) |
| `MicrosoftCloudAppSecurity` | McasShadowItReporting (legacy) |
| `AzureSecurityCenter` | SecurityAlert |
| `ThreatIntelligence` | ThreatIntelIndicators (new) |
| `SecurityEvents` | SecurityEvent |
| `WindowsFirewall` | WindowsFirewall |
| `DNS` | DnsEvents, DnsInventory |
| `SyslogAma` | Syslog |
| `WindowsForwardedEvents` | WindowsEvent |
| `CommonEventFormat` | CommonSecurityLog |

If your rule doesn't depend on a specific connector → use `requiredDataConnectors: []`.

---

## Incident Configuration

```yaml
incidentConfiguration:
  createIncident: true
  groupingConfiguration:
    enabled: true               # Group related alerts
    reopenClosedIncident: false
    lookbackDuration: PT5H      # Look back 5h for related alerts to group
    matchingMethod: AllEntities # AllEntities | AnyAlert | Selected
    groupByEntities:            # Required if matchingMethod=Selected
      - Account
      - IP
    groupByAlertDetails:
      - DisplayName
    groupByCustomDetails: []
```

**`matchingMethod`:**
- `AllEntities` — group alerts only if all entities match
- `AnyAlert` — group all alerts from this rule, ignoring entities
- `Selected` — group based on `groupByEntities` list (recommended for most rules)

---

## Alert Details Override

Use to make alert names dynamic, including entity values:

```yaml
alertDetailsOverride:
  alertDisplayNameFormat: "Brute force from {{IPAddress}} targeting {{UserPrincipalName}}"
  alertDescriptionFormat: "Detected {{FailedCount}} failed sign-ins from {{IPAddress}} ({{Location}}) targeting {{UserPrincipalName}} in the last hour."
  alertSeverityColumnName: ""        # Optional column for dynamic severity
  alertTacticsColumnName: ""         # Optional column for dynamic tactics
```

**Limits:**
- Max 3 parameters in display name or description
- Display name ≤ 256 chars
- Description ≤ 5000 chars
- Column names in `{{ }}` must match query output exactly (no whitespace)

---

## Custom Details (Optional)

Pass arbitrary key-value pairs from query results into alert details:

```yaml
customDetails:
  TargetUser: UserPrincipalName
  SourceIP: IPAddress
  Application: AppDisplayName
  RiskScore: RiskLevelDuringSignIn
```

Max 20 custom details per rule.

---

## NRT (Near-Real-Time) Rules

NRT rules trigger within ~1 minute of event ingestion. Key constraints:

- Limited to 20 NRT rules per workspace
- Single-table queries only (no joins, no unions)
- No `let` statements
- queryFrequency and queryPeriod are not used (NRT triggers per event)
- All other YAML fields apply

```yaml
id: <GUID>
name: <name>
description: '<...>'
severity: High
status: Available
requiredDataConnectors:
  - connectorId: AzureActiveDirectory
    dataTypes:
      - SigninLogs
tactics:
  - InitialAccess
relevantTechniques:
  - T1078.004
query: |
  SigninLogs
  | where ResultType == 0
  | where RiskLevelDuringSignIn == "high"
  | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: FullName
        columnName: UserPrincipalName
  - entityType: IP
    fieldMappings:
      - identifier: Address
        columnName: IPAddress
version: 1.0.0
kind: NRT
```

---

## Complete Example — Production-Ready Rule

```yaml
id: 7e9c4f12-8a3b-4d56-9e21-1b2c3d4e5f6a
name: Anonymous IP Sign-in Detected
description: |
  'Detects successful sign-ins from anonymized IP addresses (Tor, anonymising proxies)
   as flagged by Entra ID Identity Protection. Anonymous IP sign-ins are commonly used
   by attackers to obscure source location and evade IP-based controls.

   Tuning notes:
   - False positives: developers/researchers using Tor for legitimate purposes
   - Maintain exclusion list of authorized users via watchlist
   - Increase severity if ConditionalAccessStatus != "success"'
severity: Medium
status: Available
requiredDataConnectors:
  - connectorId: AzureActiveDirectory
    dataTypes:
      - SigninLogs
queryFrequency: PT1H
queryPeriod: PT1H
triggerOperator: gt
triggerThreshold: 0
tactics:
  - InitialAccess
  - DefenseEvasion
relevantTechniques:
  - T1078
  - T1078.004
query: |
  SigninLogs
  | where ResultType == 0
  | where RiskEventTypes_V2 has "anonymizedIPAddress"
         or RiskDetail =~ "anonymizedIPAddress"
  | extend OS = tostring(DeviceDetail.operatingSystem),
           Browser = tostring(DeviceDetail.browser),
           City = tostring(LocationDetails.city),
           Country = tostring(LocationDetails.countryOrRegion)
  | project TimeGenerated, UserPrincipalName, UserId, IPAddress,
            City, Country, AppDisplayName, AppId, OS, Browser,
            RiskLevelDuringSignIn, RiskEventTypes_V2,
            ConditionalAccessStatus
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: FullName
        columnName: UserPrincipalName
      - identifier: AadUserId
        columnName: UserId
  - entityType: IP
    fieldMappings:
      - identifier: Address
        columnName: IPAddress
  - entityType: CloudApplication
    fieldMappings:
      - identifier: Name
        columnName: AppDisplayName
      - identifier: AppId
        columnName: AppId
incidentConfiguration:
  createIncident: true
  groupingConfiguration:
    enabled: true
    reopenClosedIncident: false
    lookbackDuration: PT5H
    matchingMethod: Selected
    groupByEntities:
      - Account
      - IP
    groupByAlertDetails: []
    groupByCustomDetails: []
alertDetailsOverride:
  alertDisplayNameFormat: "Anonymous IP sign-in for {{UserPrincipalName}} from {{Country}}"
customDetails:
  TargetUser: UserPrincipalName
  SourceIP: IPAddress
  Application: AppDisplayName
  CAStatus: ConditionalAccessStatus
version: 1.0.0
kind: Scheduled
```

---

## Deployment Options

### Option 1 — Sentinel Content Hub

Submit YAML to https://github.com/Azure/Azure-Sentinel as a PR. Microsoft validates KQL, schema, and entity mappings via CI. Once merged, the rule appears in Sentinel Content Hub.

### Option 2 — ARM Template (Direct Deployment)

Convert YAML → ARM JSON using the `SentinelARConverter` PowerShell module:

```powershell
Install-Module SentinelARConverter -AcceptLicense -Force

Convert-SentinelARYamlToArm -Filename "MyRule.yaml" -UseOriginalFilename
# Produces MyRule.json — ARM template deployable via Azure CLI or portal
```

```bash
# Deploy via Azure CLI
az deployment group create \
  --resource-group <rg-name> \
  --template-file MyRule.json
```

### Option 3 — Dashboard Manual Creation

Sentinel → Analytics → Create → Scheduled query rule → paste KQL, set fields manually. Useful for one-off rules; not version-controlled.

### Option 4 — Microsoft Defender Custom Detection

In the unified Defender portal: Hunting → Custom detection rules → Create. Now the recommended path for new rules — supports real-time response actions and lower ingestion cost.

---

## Validation Checklist Before Deployment

Before deploying any rule, confirm:

- [ ] `id` is a unique, valid GUID
- [ ] All tables referenced exist in target workspace
- [ ] All columns referenced exist on those tables
- [ ] At least one `entityMapping` defined
- [ ] `queryPeriod >= queryFrequency`
- [ ] `tactics` and `relevantTechniques` align with the detection logic
- [ ] `triggerThreshold` makes sense for `triggerOperator`
- [ ] Severity matches false positive rate
- [ ] KQL tested in environment with `take 10` first
- [ ] Tuning notes documented in description
- [ ] No hardcoded environment-specific values (use watchlists/parameters)

---

## Query Style Conventions (Microsoft GitHub)

These conventions are enforced by Microsoft's CI when submitting to Azure-Sentinel GitHub:

- 2-space indentation in YAML
- Comments inside KQL: `// comment`, not `/* ... */`
- Use `let` statements for thresholds and lists at the top of the query
- Project meaningful column names (rename if needed: `| extend AccountName = UserPrincipalName`)
- End-of-query: project columns in a logical order (Time, Entity, Detail)
- No `take` / `limit` at end of production rule queries (they break entity extraction in scaled scenarios)

---

## Common YAML Errors

| Error | Cause | Fix |
|---|---|---|
| `Invalid GUID format` | `id` not a proper GUID | Generate via `[guid]::NewGuid()` |
| `Schema validation failed: tactics` | Wrong tactic spelling | Use exact PascalCase values from the table above |
| `Column not found` | Misspelled column or column not in table | Verify against `sentinel-tables.md` / `defender-tables.md` |
| `Table not found` | Connector not enabled | Check workspace connectors; add `requiredDataConnectors` |
| `queryPeriod < queryFrequency` | Invalid time relation | Ensure `queryPeriod >= queryFrequency` |
| `Entity mapping not found in query` | Column in entityMappings not in `project` | Add column to query output |
