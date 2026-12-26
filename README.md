# Microsoft Sentinel Lab

This is a personal lab for a cybersecurity job search. It is lab work, not work experience.

The goal is four KQL detections saved as Microsoft Sentinel analytics rules, one incident investigation write-up, and this README.

## Environment

Azure free trial, resource group `rg-sentinel-lab`, region West US 2.

| Resource | Role |
|---|---|
| `law-sentinel-lab` | Log Analytics workspace, Microsoft Sentinel enabled |
| `vm-win-lab` | Windows Server 2022, Standard B2als v2, admin user `labadmin` |
| `dcr-win-security` | Data collection rule for Windows security events, associated with `vm-win-lab` |
| AzureMonitorWindowsAgent | Agent extension on `vm-win-lab` |
| `vm-win-lab-nsg` | Network security group |

Auto-shutdown is enabled for 11:00 PM Central America Standard Time.

## Status

Phase 2E, verify data, is complete. Windows security events are arriving in `law-sentinel-lab`.

- Earlier on December 26, 2026, `SecurityEvent` and `Heartbeat` returned no results because `vm-win-lab` had been stopped. The data collection rule reported that the Azure Monitor Agent heartbeat was not detected.
- `vm-win-lab` was started at 5:09 PM Central Time on December 26, 2026. The agent started about a minute later, downloaded `dcr-win-security`, and began sending data. The `AzureMonitorWindowsAgent` extension showed Provisioning succeeded. No configuration change was required.
- By about 5:39 PM Central Time, `Heartbeat` was arriving about once a minute from `vm-win-lab` (Azure Monitor Agent 1.47.1.0).
- `SecurityEvent` for the last 24 hours then returned 16 event IDs, including 4688, 4662, 4673, 4945, 4627, and 4624.
- A 30-day lookback showed `Heartbeat` and `SecurityEvent` on December 13, December 14, and December 26, and none from December 15 through December 25.
- `AzureActivity` was still a count of 0 when last checked, before this verification. The Azure Activity connector is not confirmed yet.

## Planned detections

1. RDP brute force, Event ID 4625, MITRE T1110 Brute Force
2. Failed logons followed by a success, Event IDs 4625 then 4624, MITRE T1078 Valid Accounts
3. User added to the local Administrators group, Event ID 4732, MITRE T1098 Account Manipulation
4. NSG rule created or modified, `AzureActivity`, MITRE T1562.007 Impair Defenses: Disable or Modify Cloud Firewall

Screenshots will be added as the lab is verified.
