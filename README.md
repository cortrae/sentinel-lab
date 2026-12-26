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

Phase 2E, verify data, is in progress.

- While `vm-win-lab` was stopped (deallocated), `SecurityEvent` returned no results for the last 24 hours or the last 7 days. The data collection rule showed "Needs attention" because the VM was not running and no agent heartbeat was detected.
- `AzureActivity` returned a count of 0 for the last 24 hours. The Azure Activity connector is not confirmed yet.
- On December 26, 2026, `vm-win-lab` was started and showed Running. A `SecurityEvent` query right after the start still returned no results for the last 24 hours. Ingestion can take about 15 to 20 minutes after the VM and agent are up.

## Planned detections

1. RDP brute force, Event ID 4625, MITRE T1110 Brute Force
2. Failed logons followed by a success, Event IDs 4625 then 4624, MITRE T1078 Valid Accounts
3. User added to the local Administrators group, Event ID 4732, MITRE T1098 Account Manipulation
4. NSG rule created or modified, `AzureActivity`, MITRE T1562.007 Impair Defenses: Disable or Modify Cloud Firewall

Screenshots will be added as the lab is verified.
