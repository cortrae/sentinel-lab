# Sentinel lab: remaining steps

This is a personal lab for a cybersecurity job search. It is lab work, not work experience.

**Status: complete.** On December 26, 2026, through the Azure portal, the subscription diagnostic setting was created, all four analytics rules were deployed, the Windows lab events were generated through Run Command, and temporary NSG rules were created and deleted. All four detections produced alerts and incidents. The NSG detection matched the successful security-rule write for `lab-temp-rdp-test-2` at 6:25:32 PM CT, and incident 4 was created at 6:36:21 PM CT. See the [README](README.md) and [incident investigation](incident-investigation.md) for results.

The procedure below was written before execution and is kept for reference. Do not rerun the Windows event script: `labtest` already exists and remains a local administrator.

## 1. Check the environment

1. Open `rg-sentinel-lab` in West US 2 and check `vm-win-lab`. Start the VM only if it is stopped and needed to finish the lab.
2. Open `law-sentinel-lab` > **Logs** and run the first two queries in [queries/verification.kql](queries/verification.kql), separately.
3. Open `vm-win-lab-nsg` > **Inbound security rules** and record the existing rules. Do not change any existing rule.

## 2. Enable Azure Activity before generating the NSG change

If `AzureActivity` already has rows, confirm that the subscription exports to `law-sentinel-lab`.

If it does not:

1. In the Azure portal, open **Monitor** > **Activity log** > **Export Activity Logs**.
2. Check for an existing diagnostic setting that sends **Administrative** logs to `law-sentinel-lab`. If one exists, keep it.
3. Otherwise select **Add diagnostic setting**, name it `diag-sentinel-lab-activity`, select **Administrative**, select **Send to Log Analytics workspace**, choose `law-sentinel-lab`, and save.
4. Do not disconnect existing connectors or change existing diagnostic settings.

Diagnostic settings forward new events; do not assume earlier events will be backfilled. Azure Activity can take several minutes or longer to appear.

## 3. Create the four analytics rules

Create the rules before generating activity so they are active when the events arrive.

In Microsoft Sentinel, select `law-sentinel-lab` > **Configuration** > **Analytics** > **Create** > **Scheduled query rule**.

Use these settings for every rule:

| Setting | Value |
|---|---|
| Type | Scheduled |
| Status | Enabled |
| Run query every | 5 minutes |
| Lookup data from the last | 24 hours |
| Alert threshold | Generate an alert when the number of query results is greater than 0 |
| Event grouping | Group all events into a single alert |
| Suppression | Off |
| Create incidents | Enabled |
| Grouping | Group related alerts from the same rule into a single incident, matching the entity listed below, for 24 hours |
| Reopen closed incidents | Off |

The 24-hour lookup allows for ingestion delays. The detection logic itself uses 10-minute windows where applicable. Because the lookup overlaps between runs, repeated alerts are possible; incident grouping reduces duplicate incidents. After capturing the incidents, the rules can be disabled to stop repeated lab alerts.

| # | Rule name | Severity | MITRE tactic | MITRE technique | Entities |
|---|---|---|---|---|---|
| 1 | Lab - Repeated failed logons (RDP brute force) | Medium | CredentialAccess | T1110 Brute Force | Host: HostName = `HostName`, FullName = `Computer`; Account: Name = `AccountName` |
| 2 | Lab - Failed logons followed by successful logon | High | InitialAccess, DefenseEvasion, Persistence, PrivilegeEscalation | T1078 Valid Accounts | Host: HostName = `HostName`, FullName = `Computer`; Account: Name = `AccountName` |
| 3 | Lab - User added to local Administrators | High | Persistence, PrivilegeEscalation | T1098 Account Manipulation | Host: HostName = `HostName`, FullName = `Computer`; Account: Sid = `MemberSid`; Account: Name = `SubjectUserName`, NTDomain = `SubjectDomainName` |
| 4 | Lab - NSG rule created or modified | Medium | DefenseEvasion | T1562.007 Impair Defenses: Disable or Modify Cloud Firewall | Account: Name = `Caller` |

Group incidents for rules 1–3 by **Host**, and for rule 4 by **Account**.

The deployment template maps rule 4 to the parent technique T1562 and names T1562.007 in its description. In the portal, select T1562.007 if the sub-technique is available.

Optional deployment: upload [sentinel-analytics-rules.json](sentinel-analytics-rules.json) through **Deploy a custom template**, choose `rg-sentinel-lab`, and use **Incremental** mode. Do not use Complete mode. Check existing analytics rules first to avoid duplicates. This template has not been deployed or validated in Azure.

After creating the rules, verify all four under **Analytics** > **Active rules**.

## 4. Generate Windows events

Open `vm-win-lab` > **Operations** > **Run command** > **RunPowerShellScript**. Paste [scripts/generate-windows-events.ps1](scripts/generate-windows-events.ps1) and run it once.

The script:

- Stops if `labtest` already exists or if the lockout policy would lock the account after nine failures.
- Creates `labtest` with a random password kept only in memory.
- Makes nine local network logon attempts with a wrong password, then one with the correct password.
- Adds `labtest` to local Administrators.
- Prints timestamps and matching local Security events, without passwords.

Windows `LogonUser` does not offer logon type 10. The prepared script therefore generates network logons (expected logon type 3), not actual RDP sessions. Detection 1 includes RDP logon type 10 as well as network logon types 3 and 8. Record the logon types actually observed. Do not describe these events as RDP sessions unless the logs show logon type 10.

If the script stops partway through, inspect the output and the local account before doing anything else. Do not reset `labadmin`.

## 5. Create and remove the temporary NSG rule

Open Azure **Cloud Shell**, choose **Bash**, and run [scripts/temporary-nsg-rule.sh](scripts/temporary-nsg-rule.sh). It creates `lab-temp-rdp-test`, removes it in a cleanup trap, and verifies that it is absent. It stops without changing anything if that rule name already exists.

The temporary rule denies TCP 3389 from `192.0.2.1/32`, a documentation address. Creating a deny rule records the same NSG security-rule write operation without opening RDP.

Portal alternative:

1. Open `vm-win-lab-nsg` > **Inbound security rules** > **Add**.
2. Set source to IP address `192.0.2.1/32`, source ports `*`, destination **Any**, destination port `3389`, protocol **TCP**, action **Deny**, an unused priority, and name `lab-temp-rdp-test`. Save and record the time.
3. As soon as it appears, delete only `lab-temp-rdp-test`, record the time, and refresh to confirm it is gone.

Record both operations from the subscription or NSG **Activity log**.

## 6. Verify ingestion and incidents

Wait several minutes, then run the queries in [queries/verification.kql](queries/verification.kql) and each of the four detection queries separately. Save screenshots or text results in `/workspace/sentinel-lab/docs/evidence/`.

Open Microsoft Sentinel > **Incidents** and record the incident number, title, severity, status, creation time, and entities.

If Windows events are missing locally, check the audit policy without changing it first:

```powershell
auditpol /get /subcategory:"Logon","User Account Management","Security Group Management"
```

## 7. Finish documentation

Update [README.md](README.md) and [incident-investigation.md](incident-investigation.md) using only observed results. Convert times to Central Time. Remove subscription IDs, personal email addresses, and IP addresses from anything published.

The script leaves `labtest` in place as a local administrator because the lab requested creating that account. After evidence is captured, ask Cortrae whether to disable or remove `labtest`. Do not delete `rg-sentinel-lab`.

## Detection queries

### 1. Lab - Repeated failed logons (RDP brute force)

File: [queries/01-repeated-failed-logons.kql](queries/01-repeated-failed-logons.kql)

```kql
// Lab detection 1: at least 5 failed logons for one account on one host within 10 minutes.
// MITRE T1110 Brute Force.
// Logon type 10 = RemoteInteractive (RDP). Types 3 and 8 = network logons,
// including the local LogonUser simulation prepared for this lab.
let failures =
    SecurityEvent
    | where EventID == 4625
    | where Computer startswith "vm-win-lab"
    | where LogonType in (3, 8, 10)
    | where isnotempty(TargetUserName)
    | extend UserKey = tolower(TargetUserName)
    | distinct TimeGenerated, Computer, UserKey, LogonType, EventRecordId;
let windows =
    failures
    | project WindowEnd = TimeGenerated, Computer, UserKey;
failures
| join kind=inner windows on Computer, UserKey
| where TimeGenerated <= WindowEnd and TimeGenerated >= WindowEnd - 10m
| summarize
    FailedCount = count(),
    FirstFailure = min(TimeGenerated),
    LastFailure = max(TimeGenerated),
    LogonTypes = make_set(LogonType)
    by Computer, UserKey, WindowEnd
| where FailedCount >= 5
| summarize arg_max(FailedCount, FirstFailure, LastFailure, LogonTypes) by Computer, UserKey
| extend AccountName = UserKey, HostName = tostring(split(Computer, ".")[0])
| project Computer, HostName, AccountName, FailedCount, FirstFailure, LastFailure, LogonTypes
```

### 2. Lab - Failed logons followed by successful logon

File: [queries/02-failed-logons-then-success.kql](queries/02-failed-logons-then-success.kql)

```kql
// Lab detection 2: at least 5 failed logons followed by a successful logon
// for the same account on the same host within 10 minutes.
// MITRE T1078 Valid Accounts.
let failures =
    SecurityEvent
    | where EventID == 4625
    | where Computer startswith "vm-win-lab"
    | where LogonType in (3, 8, 10)
    | where isnotempty(TargetUserName)
    | extend UserKey = tolower(TargetUserName)
    | distinct TimeGenerated, Computer, UserKey, EventRecordId
    | project FailureTime = TimeGenerated, Computer, UserKey;
let successes =
    SecurityEvent
    | where EventID == 4624
    | where Computer startswith "vm-win-lab"
    | where LogonType in (2, 3, 8, 10)
    | where isnotempty(TargetUserName)
    | extend UserKey = tolower(TargetUserName)
    | distinct TimeGenerated, Computer, UserKey, LogonType, EventRecordId
    | project SuccessTime = TimeGenerated, Computer, UserKey, SuccessLogonType = LogonType;
failures
| join kind=inner successes on Computer, UserKey
| where FailureTime < SuccessTime and FailureTime >= SuccessTime - 10m
| summarize
    FailedCount = count(),
    FirstFailure = min(FailureTime),
    LastFailure = max(FailureTime)
    by Computer, UserKey, SuccessTime, SuccessLogonType
| where FailedCount >= 5
| summarize arg_min(SuccessTime, FailedCount, FirstFailure, LastFailure, SuccessLogonType) by Computer, UserKey
| extend AccountName = UserKey, HostName = tostring(split(Computer, ".")[0])
| project Computer, HostName, AccountName, FailedCount, FirstFailure, LastFailure, SuccessTime, SuccessLogonType
```

### 3. Lab - User added to local Administrators

File: [queries/03-user-added-to-administrators.kql](queries/03-user-added-to-administrators.kql)

```kql
// Lab detection 3: a member added to the local Administrators group.
// MITRE T1098 Account Manipulation.
SecurityEvent
| where EventID == 4732
| where Computer startswith "vm-win-lab"
| where TargetSid == "S-1-5-32-544" or (isempty(TargetSid) and TargetUserName =~ "Administrators")
| extend HostName = tostring(split(Computer, ".")[0])
| project TimeGenerated, Computer, HostName, EventID, TargetUserName, TargetSid,
          MemberName, MemberSid, SubjectUserName, SubjectDomainName, SubjectUserSid
```

### 4. Lab - NSG rule created or modified

File: [queries/04-nsg-rule-created-or-modified.kql](queries/04-nsg-rule-created-or-modified.kql)

```kql
// Lab detection 4: successful creation or modification of an NSG or NSG rule.
// MITRE T1562.007 Impair Defenses: Disable or Modify Cloud Firewall.
AzureActivity
| where ResourceGroup =~ "rg-sentinel-lab"
| where tolower(OperationNameValue) in (
    "microsoft.network/networksecuritygroups/securityrules/write",
    "microsoft.network/networksecuritygroups/write")
| where tolower(ActivityStatusValue) in ("succeeded", "success")
| extend NsgResource = tolower(strcat(_ResourceId, " ", ResourceId, " ", tostring(Authorization_d.scope)))
| where NsgResource contains "/networksecuritygroups/vm-win-lab-nsg" or Resource =~ "vm-win-lab-nsg"
| distinct TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, ResourceGroup, NsgResource, CorrelationId
```
