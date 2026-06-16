<p align="center">
  <img src="https://media.cyberhawkthreatintel.com/general/1771234479938-y9566.png" alt="CyberHawk Threat Intel" width="160"/>
</p>

<h1 align="center">Claude KQL Detections Skill</h1>
<p align="center">
  <strong>By <a href="https://www.cyberhawkthreatintel.com">CyberHawk Threat Intel</a></strong> · Rudra Verma | Senior Cyber Security Architect
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Claude%20Code-Skill-0066cc?style=flat-square"/>
  <img src="https://img.shields.io/badge/Platform-Microsoft%20Sentinel-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/Platform-Defender%20XDR-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/Language-KQL-orange?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square"/>
</p>

---

## Overview

**Claude KQL Detections Skill** turns Claude Code into an expert KQL detection engineer for **Microsoft Sentinel** and **Microsoft Defender XDR**. It writes production-ready detection rules with verified table schemas, correct column names, MITRE ATT&CK mappings, entity mappings, and full YAML analytic rule output — ready to deploy to your SIEM.

> Built by Rudra Verma | Senior Cyber Security Architect | CyberHawk Consultancy
> Authorized security research only. Unauthorized use is illegal.

---

## What This Skill Does

- Writes KQL queries for **Sentinel scheduled analytic rules**, **NRT rules**, and **Defender XDR custom detections**
- Verifies table schemas before writing — never guesses column names
- Maps every detection to **MITRE ATT&CK** tactics and techniques
- Outputs both bare KQL (for testing) and **full YAML** (for deployment)
- Includes entity mappings required for Sentinel incident creation
- Provides tuning notes and recommended SOC response actions
- Covers **20+ pre-validated detection patterns** across identity, endpoint, email, and cloud

---

## Coverage

### Detection Scenarios

| Category | Examples |
|---|---|
| Identity | Anonymous sign-in, brute force, password spray, impossible travel, MFA fatigue |
| Privilege | Role assignment, admin consent grant, PIM activation outside hours |
| Persistence | OAuth app granted high-privilege scope, service principal creation |
| Endpoint | Suspicious PowerShell, living-off-the-land binaries, lateral movement |
| Email | Phishing delivery, forwarding rule creation, inbox rule abuse |
| Cloud | Mass download from SharePoint, Azure resource deletion, new tenant federation |
| Network | Tor exit node sign-in, unfamiliar country access, impossible ASN jump |
| Ransomware | Mass file encryption signals, shadow copy deletion, VSS abuse |

### Platforms

| Platform | Tables | Rule Type |
|---|---|---|
| Microsoft Sentinel | SigninLogs, AuditLogs, OfficeActivity, AzureActivity, SecurityEvent, Syslog, and 30+ more | Scheduled, NRT |
| Defender XDR | DeviceEvents, IdentityLogonEvents, EmailEvents, CloudAppEvents, AlertEvidence, and 15+ more | Custom Detection, Advanced Hunting |
| Unified Portal | Cross-platform queries combining Sentinel + Defender tables | Scheduled + Custom Detection |

---

## Installation

### Into Claude Code (global, all projects)

```bash
# Copy to your skills directory
cp -r . ~/.claude/skills/kql-detections/
```

### Into a specific project

```bash
mkdir -p .claude/skills/kql-detections/references
cp SKILL.md .claude/skills/kql-detections/
cp references/*.md .claude/skills/kql-detections/references/
```

---

## Usage

The skill auto-triggers when your conversation mentions:

```
KQL · Sentinel · Defender XDR · analytic rule · custom detection · advanced hunting
brute force · impossible travel · anonymous sign-in · lateral movement · persistence
password spray · MFA fatigue · OAuth abuse · ransomware detection · SIEM rule
"write a KQL" · "build a detection" · "create an analytic rule" · "detect X in Sentinel"
```

Or reference it explicitly:

```
Use the kql-detections skill to write a Sentinel rule for impossible travel
```

---

## Example Use Cases

**1. Identity detection:**
```
Write a Sentinel scheduled analytic rule to detect impossible travel —
a user signing in from two countries within 1 hour. Include YAML output.
```

**2. Endpoint detection:**
```
Write a Defender XDR advanced hunting query to detect PowerShell
downloading a file from the internet using WebClient or Invoke-WebRequest.
Map to MITRE T1059.001.
```

**3. Persistence detection:**
```
Detect when an OAuth application is granted the Mail.ReadWrite scope
in Microsoft 365. I need a Sentinel analytic rule with entity mappings.
```

**4. Ransomware detection:**
```
Build a KQL detection for mass file rename events on Windows endpoints
that could indicate ransomware encryption. Defender XDR, high severity.
```

---

## Skill Structure

```
kql-detections/
├── SKILL.md                          ← Main skill + workflow + output formats
├── README.md                         ← This file
├── LICENSE                           ← MIT
└── references/
    ├── sentinel-tables.md            ← All major Sentinel/Log Analytics table schemas
    ├── defender-tables.md            ← All Defender XDR advanced hunting table schemas
    ├── kql-syntax.md                 ← KQL operators, functions, performance rules
    ├── detection-patterns.md         ← 20+ pre-validated detection recipes
    └── analytic-rule-yaml.md         ← Full YAML schema, ARM templates, entity mappings
```

---

## How It Works

Every detection follows a 6-step workflow:

```
1. Clarify intent — what behaviour, which platform, what output format
2. Identify data sources — which tables hold the required telemetry
3. Verify schema — check reference files, fetch Microsoft Learn docs if needed
4. Build KQL — apply performance rules, use detection patterns where available
5. Wrap in YAML — for Sentinel rules: add MITRE, entity mappings, severity, frequency
6. Document — detection logic, false positives, tuning, recommended SOC response
```

---

## Performance Rules (Enforced on Every Query)

The skill enforces 10 KQL performance rules on every detection it writes:

- `TimeGenerated` filter always first
- `project` early to reduce data volume
- `has` over `contains` for indexed word search
- No leading wildcards
- Filter before `summarize` or `join`
- Specific tables — never `search *` or `union *`
- `in` over chained `or`
- No `tostring()` in `where` predicates
- `materialize()` for reused subqueries
- Stable schema after `bag_unpack()`

---

## Connect with CyberHawk

<p align="center">
  <a href="https://www.cyberhawkthreatintel.com">
    <img src="https://media.cyberhawkthreatintel.com/general/1771234479938-y9566.png" alt="CyberHawk Logo" width="120"/>
  </a>
</p>

<p align="center">
  <strong>Sign up FREE → <a href="https://www.cyberhawkthreatintel.com">cyberhawkthreatintel.com</a></strong>
</p>

<p align="center">
  <a href="https://youtube.com/@cyberhawkconsultancy">YouTube @cyberhawkconsultancy</a> ·
  <a href="https://youtube.com/@cyberhawkk">YouTube @cyberhawkk</a> ·
  <a href="https://tiktok.com/@cyberhawkthreatintel">TikTok</a> ·
  <a href="https://x.com/cyberhawkintel">X @cyberhawkintel</a> ·
  <a href="https://t.me/cyberhawkthreatintel">Telegram</a>
</p>

<p align="center">
  <em>Rudra Verma | Senior Security Architect | CyberHawk Consultancy</em><br/>
  <em>Authorized security research and penetration testing only. Unauthorized use is illegal.</em>
</p>

<p align="center">
  #cyberhawkthreatintel &nbsp;#cyberhawkconsultancy &nbsp;#cybersecurity &nbsp;#KQL &nbsp;#MicrosoftSentinel &nbsp;#DefenderXDR &nbsp;#threatdetection &nbsp;#SIEM &nbsp;#MITREAttack &nbsp;#infosec
</p>
