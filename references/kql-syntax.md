# KQL Syntax Reference

> Official KQL reference: https://learn.microsoft.com/en-us/kusto/query/
> Sentinel-specific operators: https://learn.microsoft.com/en-us/azure/sentinel/kusto-overview
>
> Purpose: comprehensive operator + function reference + performance guidance for detection authoring.

---

## Core Query Structure

```kql
TableName
| where TimeGenerated > ago(1d)      // Filter early (performance rule #1)
| where Column == "value"             // Additional filters
| extend NewColumn = expression       // Add computed columns
| project Col1, Col2, NewColumn       // Reduce columns
| summarize count() by Col1           // Aggregate
| order by count_ desc                // Sort
| take 100                            // Limit
```

**Pipe model:** Each `|` transforms the table flowing through. Read top-to-bottom; output of one operator becomes input of the next.

**Case sensitivity:** KQL is **case-sensitive** for table names, column names, operators, and string comparisons (`==`). Use `=~` for case-insensitive string match.

---

## Filtering Operators

### `where` — Row Filter

```kql
| where Column == "value"           // equals (case-sensitive)
| where Column =~ "value"           // equals (case-insensitive)
| where Column != "value"           // not equal
| where Column !~ "value"           // not equal (case-insensitive)
| where Column > 100                // numeric comparison
| where Column between (1 .. 100)   // inclusive range
| where Column !between (1 .. 100)  // outside range
| where isempty(Column)             // empty string
| where isnotempty(Column)          // non-empty
| where isnull(Column)              // null
| where isnotnull(Column)           // not null
```

### String Matching

| Operator | Behaviour | Performance |
|---|---|---|
| `==` / `!=` | Exact match (case-sensitive) | Fast (indexed) |
| `=~` / `!~` | Exact match (case-insensitive) | Fast |
| `has` / `!has` | Whole-term match (case-insensitive) | **Fast — indexed** |
| `has_cs` | Whole-term match (case-sensitive) | Fast |
| `contains` / `!contains` | Substring (case-insensitive) | Slow — non-indexed |
| `contains_cs` | Substring (case-sensitive) | Slow |
| `startswith` / `!startswith` | Prefix match | Fast |
| `endswith` / `!endswith` | Suffix match | Slow |
| `matches regex` | Regex match | Slowest |
| `in` / `!in` | Match against list (case-sensitive) | Fast |
| `in~` / `!in~` | Match against list (case-insensitive) | Fast |
| `has_any` | Match if any term in list present | Fast |
| `has_all` | Match if all terms in list present | Fast |

**Rule:** Prefer `has` over `contains` for words ≥4 chars (`has` uses inverted indexes).

```kql
// GOOD — uses index
| where AppDisplayName has "Teams"
| where ResultType in (50053, 50126, 50057)
| where SubjectName has_any ("admin", "root", "service")

// BAD — non-indexed scan
| where AppDisplayName contains "Teams"
| where ResultType == 50053 or ResultType == 50126 or ResultType == 50057
```

---

## Time Filtering

```kql
| where TimeGenerated > ago(1d)                          // last 24h
| where TimeGenerated > ago(7d)                          // last week
| where TimeGenerated between (ago(7d) .. ago(1d))       // 7d ago to 1d ago
| where TimeGenerated > startofday(ago(1d))              // since midnight yesterday
| where TimeGenerated > startofhour(now())               // current hour
| where Timestamp >= datetime(2025-01-01)                // absolute date
```

**Time scalar functions:**
- `ago(timespan)` — current time minus timespan: `ago(15m)`, `ago(2h)`, `ago(7d)`
- `now()` — current UTC time
- `startofday(datetime)`, `startofweek(datetime)`, `startofmonth(datetime)`, `startofyear(datetime)`
- `endofday()`, `endofweek()`, `endofmonth()`
- `datetime_diff(unit, end, start)` — `datetime_diff("hour", now(), Timestamp)`
- `bin(datetime, timespan)` — round down to nearest bin: `bin(TimeGenerated, 1h)` (used for time-series grouping)
- `format_datetime(datetime, format)` — `format_datetime(now(), "yyyy-MM-dd HH:mm")`

---

## Column Operators

### `project` — Select & Reorder Columns

```kql
| project TimeGenerated, UserPrincipalName, IPAddress, Location
| project-rename UserName = UserPrincipalName    // rename
| project-away SourceSystem, _ResourceId         // exclude specific
| project-keep TimeGenerated, User*              // keep matching
| project-reorder TimeGenerated, *               // put first, rest follow
```

### `extend` — Add Computed Columns

```kql
| extend Hour = hourofday(TimeGenerated)
| extend Domain = tostring(split(UserPrincipalName, "@")[1])
| extend OS = tostring(parse_json(DeviceDetail).operatingSystem)
| extend RiskScore = case(
    Severity == "High", 100,
    Severity == "Medium", 50,
    Severity == "Low", 10,
    0)
```

### `mv-expand` — Explode Dynamic Arrays into Rows

```kql
// Before: { Tags: ["malware","phish"] } → 1 row
// After:  Tags="malware", Tags="phish" → 2 rows
| mv-expand Tags
| mv-expand Tags = parse_json(Tags)
```

### `mv-apply` — Apply Sub-Query to Each Array Element

```kql
| mv-apply Indicator = parse_json(Entities) on (
    where Indicator.Type == "ip"
    | project IP = tostring(Indicator.Address)
  )
```

---

## Aggregation

### `summarize` — Group & Aggregate

```kql
// Count failed sign-ins per user
| summarize FailedCount = count() by UserPrincipalName

// Multiple aggregations
| summarize
    FailedCount = count(),
    UniqueIPs = dcount(IPAddress),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    AllIPs = make_set(IPAddress)
  by UserPrincipalName

// Time-windowed aggregation (binning)
| summarize EventCount = count() by bin(TimeGenerated, 1h), DeviceName
```

**Aggregation functions:**
| Function | Use |
|---|---|
| `count()` | Total rows |
| `countif(condition)` | Conditional count |
| `dcount(column)` | Distinct count (approximate, fast) |
| `dcount(column, 4)` | Distinct count, accuracy level 0-4 (4 = exact) |
| `dcountif(column, condition)` | Distinct count with filter |
| `sum(column)` | Sum of numeric values |
| `avg(column)` | Average |
| `min()`, `max()` | Min/max |
| `percentile(column, n)` | Nth percentile |
| `make_set(column)` | Distinct values as array (limit 1MB) |
| `make_set(column, 100)` | Limit array size |
| `make_list(column)` | All values as array (preserves order, duplicates) |
| `make_bag(column)` | Collect into property bag |
| `arg_max(column, *)` | Row with max column value |
| `arg_min(column, *)` | Row with min column value |
| `stdev(column)` | Standard deviation |
| `variance(column)` | Variance |

### `arg_max` — Get Latest Row Per Group

```kql
// Latest sign-in per user
SigninLogs
| where TimeGenerated > ago(7d)
| summarize arg_max(TimeGenerated, *) by UserPrincipalName
```

---

## Joins

### `join` — Combine Tables

```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == 0
| project SignInTime = TimeGenerated, UserPrincipalName, IPAddress
| join kind=inner (
    AuditLogs
    | where TimeGenerated > ago(1d)
    | where OperationName == "Add member to role"
    | extend Target = tostring(TargetResources[0].userPrincipalName)
    | project AuditTime = TimeGenerated, Target, OperationName
  ) on $left.UserPrincipalName == $right.Target
| where AuditTime between (SignInTime .. SignInTime + 1h)
```

**Join kinds:**
| Kind | Description |
|---|---|
| `inner` | Both sides must match (default; **but** Sentinel's default is `innerunique`) |
| `innerunique` | Inner, dedupes left side first (Sentinel default) |
| `leftouter` | All left rows; matching right rows |
| `rightouter` | All right rows; matching left rows |
| `fullouter` | All rows from both sides |
| `leftsemi` | Only left rows that have a match |
| `rightsemi` | Only right rows that have a match |
| `leftanti` | Only left rows with NO match — useful for "first seen" patterns |
| `rightanti` | Only right rows with NO match |

**Performance rule for joins:**
1. Filter both sides aggressively before joining
2. Project only needed columns before joining
3. Smaller table on the **left**
4. Use `hint.strategy=broadcast` if left side is very small (<100k rows)

```kql
SmallTable
| where TimeGenerated > ago(1h)
| project KeyCol, OtherCol
| join hint.strategy=broadcast kind=inner (
    LargeTable
    | where TimeGenerated > ago(1h)
    | project KeyCol, MoreCols
  ) on KeyCol
```

### `union` — Combine Tables (Vertical)

```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1h)
| where UserPrincipalName == "user@example.com"
```

Use `withsource=` to track which table each row came from:
```kql
union withsource=SourceTable SigninLogs, AADNonInteractiveUserSignInLogs
```

---

## Set Operations & Anti-Joins (First-Seen Detection)

```kql
// Detect IPs that have NEVER signed in for a user before
let knownIPs = SigninLogs
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | where UserPrincipalName == "user@example.com"
    | distinct IPAddress;
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName == "user@example.com"
| where IPAddress !in (knownIPs)
```

Alternative using leftanti join:
```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName == "user@example.com"
| join kind=leftanti (
    SigninLogs
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | where UserPrincipalName == "user@example.com"
    | distinct IPAddress
  ) on IPAddress
```

---

## Parsing Functions

### Dynamic / JSON

```kql
| extend ParsedJson = parse_json(JsonString)
| extend Value = tostring(parse_json(JsonString).key)
| extend NestedValue = tostring(parse_json(JsonString).level1.level2)
| extend ArrayItem = tostring(parse_json(JsonString)[0])
| extend Bag = todynamic(JsonString)
```

When a column is already dynamic (like `DeviceDetail`), accessing keys works directly:
```kql
| extend OS = tostring(DeviceDetail.operatingSystem)
| extend Browser = tostring(DeviceDetail.browser)
```

### String

```kql
| extend Domain = tostring(split(Email, "@")[1])
| extend FirstPart = substring(LongString, 0, 50)
| extend Upper = toupper(Column)
| extend Lower = tolower(Column)
| extend Trimmed = trim(" ", Column)            // trim whitespace
| extend Length = strlen(Column)
| extend Replaced = replace_string(Column, "old", "new")
| extend Combined = strcat(Col1, " - ", Col2)
| extend FromRegex = extract(@"^([0-9]+)", 1, Column)   // first capture group
| extend AllMatches = extract_all(@"([a-z]+)", Column)   // dynamic array
```

### URL Parsing

```kql
| extend ParsedUrl = parse_url(Url)
| extend Domain = tostring(parse_url(Url).Host)
| extend Path = tostring(parse_url(Url).Path)
| extend Scheme = tostring(parse_url(Url).Scheme)
```

### IP Functions

```kql
| extend IsPrivate = ipv4_is_private(IPAddress)
| extend InSubnet = ipv4_is_in_range(IPAddress, "10.0.0.0/8")
| extend InAnySubnet = ipv4_is_in_any_range(IPAddress, dynamic(["10.0.0.0/8", "192.168.0.0/16"]))
| extend Geo = geo_info_from_ip_address(IPAddress)    // returns dynamic with country, state, city
```

### Parse Operator (Structured Strings)

```kql
| parse SyslogMessage with * "user=" UserName " ip=" SourceIP " action=" Action *
| parse-where CommandLine with "powershell" * "-EncodedCommand " EncodedB64
```

---

## Conditional Logic

```kql
// case() — multi-branch
| extend Severity = case(
    Score >= 90, "Critical",
    Score >= 70, "High",
    Score >= 40, "Medium",
    "Low")

// iff() — ternary
| extend IsAdmin = iff(AccountName has "admin", true, false)

// coalesce() — first non-null value
| extend DisplayName = coalesce(UserDisplayName, UserPrincipalName, "Unknown")
```

---

## Anomaly Detection Functions

### Time Series Anomaly Detection

```kql
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == 0
| make-series HourlyCount = count() default=0 on TimeGenerated step 1h by UserPrincipalName
| extend (Anomalies, Score, Baseline) = series_decompose_anomalies(HourlyCount, 2.5)
| mv-expand TimeGenerated to typeof(datetime),
           HourlyCount to typeof(long),
           Anomalies to typeof(double),
           Score to typeof(double),
           Baseline to typeof(double)
| where Anomalies != 0    // 1 = above expected; -1 = below expected
```

### Statistical Functions

```kql
// Detect users with login count > 3 stdev above mean
SigninLogs
| where TimeGenerated > ago(7d)
| summarize Count = count() by UserPrincipalName
| extend Average = avg(Count), StdDev = stdev(Count)     // window functions
| where Count > Average + (3 * StdDev)
```

---

## Useful Patterns

### Detecting Bursts

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != 0
| summarize FailedAttempts = count() by UserPrincipalName, bin(TimeGenerated, 5m)
| where FailedAttempts > 10
```

### Distinct Count Threshold

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == 0
| summarize UniqueCountries = dcount(Location) by UserPrincipalName
| where UniqueCountries >= 3
```

### Top-N

```kql
| top 10 by FailedCount desc
// equivalent to:
| sort by FailedCount desc
| take 10
```

### Sliding Window

```kql
// Use range + mv-expand to create sliding windows
let windows = range Window from ago(1d) to now() step 5m;
windows
| extend WindowEnd = Window + 5m
| join kind=inner (
    SigninLogs
    | where TimeGenerated > ago(1d)
  ) on $left.Window == bin($right.TimeGenerated, 5m)
```

---

## Variables — `let` Statements

```kql
let timeRange = 1d;
let threshold = 10;
let suspiciousUAs = dynamic(["sqlmap", "nikto", "gobuster", "wfuzz"]);
let adminGroups = dynamic(["Global Administrator", "Privileged Role Administrator", "Security Administrator"]);
let highRiskCountries = datatable(Country:string)["KP","IR","SY","CU"];

SigninLogs
| where TimeGenerated > ago(timeRange)
| where UserAgent has_any (suspiciousUAs) or Location in (highRiskCountries)
| summarize count() by UserPrincipalName, IPAddress
| where count_ > threshold
```

### `let` with `materialize()` for Reused Subqueries

```kql
let recentSignins = materialize(
    SigninLogs
    | where TimeGenerated > ago(1h)
    | project UserPrincipalName, IPAddress, ResultType, AppDisplayName
);
let totalAttempts = recentSignins | count;
let failedAttempts = recentSignins | where ResultType != 0 | count;
print totalAttempts, failedAttempts
```

`materialize()` caches the subquery result — use whenever the same `let` is referenced 2+ times in the same query.

---

## Performance Rules (Critical)

Production detections that ignore these rules can take minutes to run, timeout, or fail entirely.

| # | Rule | Reason |
|---|---|---|
| 1 | Filter `TimeGenerated` / `Timestamp` first | These columns are partition keys — filtering reduces scan size massively |
| 2 | Use `has` not `contains` for words ≥4 chars | `has` uses indexed inverted index; `contains` scans every row |
| 3 | Avoid leading wildcards (`endswith`, `contains`, regex with `.*` prefix) | Defeats indexing |
| 4 | Project early, project narrow | Reduces data volume through every subsequent step |
| 5 | Filter before `summarize` and `join` | These are expensive operations; smaller inputs = faster |
| 6 | Use `in` over chained `or` | Cleaner and slightly faster |
| 7 | Don't use `search` or `union *` | Forces full-text scan across all tables |
| 8 | `dcount` is approximate by default | Use `dcount(col, 4)` only when exact count needed |
| 9 | `materialize()` reused `let` subqueries | Caches result; otherwise recomputed each reference |
| 10 | Avoid `bag_unpack()` in scheduled rules | Column-set changes break validation; use named `extend` instead |
| 11 | Smaller table on left for `join` | Affects shuffle behaviour |
| 12 | Limit `make_set` / `make_list` size | They default to 1MB — explicitly cap: `make_set(col, 100)` |
| 13 | Don't `tostring()` in `where` predicates | Apply type conversions after filtering |
| 14 | Use `_GetWatchlist()` cached results | Watchlist lookups are cached; preferable to inline `dynamic` lists for large lists |
| 15 | NRT rules — no `let`, no `union`, single-table only | Sentinel NRT rule restrictions |

---

## Common Anti-Patterns to Avoid

```kql
// BAD — no time filter, scans entire table
SigninLogs | where UserPrincipalName == "user@example.com"

// GOOD
SigninLogs | where TimeGenerated > ago(7d) | where UserPrincipalName == "user@example.com"
```

```kql
// BAD — projects last, after all transforms
SigninLogs
| where TimeGenerated > ago(1d)
| extend BigComputedColumn = some_expensive_function(*)
| join (HugeTable) on Key
| project TimeGenerated, UserPrincipalName  // only needed these all along

// GOOD — project narrow early
SigninLogs
| where TimeGenerated > ago(1d)
| project TimeGenerated, UserPrincipalName, IPAddress  // narrow first
| join (HugeTable | project Key, Value) on UserPrincipalName
| extend ComputedCol = ...
```

```kql
// BAD — leading wildcard, slow scan
| where Url contains "evil.com"

// GOOD — indexed
| where Url has "evil.com"
// Or if specifically domain:
| extend Domain = tostring(parse_url(Url).Host)
| where Domain endswith "evil.com"
```

```kql
// BAD — chained or
| where Status == "Failed" or Status == "Error" or Status == "Timeout"

// GOOD — in operator
| where Status in ("Failed", "Error", "Timeout")
```

---

## Schema Discovery

```kql
// See all columns of a table
TableName | getschema

// See all distinct values for a column (useful for understanding ActionType, OperationName etc.)
TableName
| where TimeGenerated > ago(7d)
| summarize Count = count() by ActionType
| order by Count desc

// See all tables in workspace
search *
| distinct $table

// Sample a single row to inspect data shape
TableName | take 1
```
