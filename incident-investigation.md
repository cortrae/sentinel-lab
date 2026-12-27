# Incident investigation

This is a personal Microsoft Sentinel lab for a cybersecurity job search. It is lab work, not work experience.

## Summary

I investigated four Microsoft Sentinel incidents from my lab on December 26, 2026. This write-up focuses on incident 3, a High alert for failed logons followed by a successful logon, and the related incidents. The detections fired on activity that looked like an account compromise followed by privilege escalation. I compared the events with the lab test I had generated, assigned all four incidents to myself, moved them to Active, added comments, and closed all four as Benign Positive on December 26, 2026.

| Field | Value |
|---|---|
| Incident | 3 |
| Title | Lab - Failed logons followed by successful logon |
| Severity | High |
| Incident time | December 26, 2026, 6:11:11 PM CT |
| Owner | Cortrae Wiggins |
| Status | Closed |
| Classification | Benign Positive - Suspicious but expected |
| Host | `vm-win-lab` |
| Account | `labtest` |
| MITRE ATT&CK | T1078 Valid Accounts |

All times below are Central Time on December 26, 2026.

## What fired

At 6:11:02 PM CT, my rule **Lab - Failed logons followed by successful logon** raised a High alert for the account `labtest` on `vm-win-lab`. That alert became incident 3 at 6:11:11 PM CT. Within seconds, two related rules fired:

- At 6:11:07 PM CT, a Medium alert for repeated failed logons, which became incident 2.
- At 6:11:10 PM CT, a High alert for a user added to local Administrators, which became incident 1.

Later, at 6:36:12 PM CT, a Medium alert fired for an NSG rule change and became incident 4. A second NSG alert at 6:40:56 PM CT was grouped into the same incident.

## What I suspected

Taken together, the first three alerts describe a possible compromise: someone guessed a password, logged in, and then the account became a local administrator. The account was created at 6:01:16 PM CT, received nine failed logons, logged in successfully, and was added to Administrators by 6:01:19 PM CT. That whole sequence took about 3 seconds and is suspicious in its own right, because it looks like an automated attempt to create and elevate an account.

I knew I had run a test on this VM at 6:01 PM CT, so my working hypothesis was that the alerts came from my own test. I still needed to confirm that the account, host, times, and event counts matched that test, and that the later firewall alert matched the NSG changes I had made.

## Timeline

| Time (CT) | Event | Source |
|---|---|---|
| About 5:57 PM | I created the subscription diagnostic setting `diag-sentinel-lab-activity` to send Administrative activity logs to `law-sentinel-lab`. | Azure configuration; `AzureActivity` |
| 6:00:02 PM | ARM template deployment `CustomDeployment-20261226175957` deployed the four scheduled analytics rules successfully. | Resource group deployments |
| 6:01:16 PM | My Run Command script created local user `labtest` with a random password that was not recorded. Event ID 4720. | VM Security log; `SecurityEvent` |
| 6:01:16–6:01:19 PM | Nine wrong-password logon attempts for `labtest`, logon type 3. Event ID 4625. | VM Security log; `SecurityEvent` |
| 6:01:19 PM | Successful logon for `labtest`, logon type 3. Event ID 4624. | VM Security log; `SecurityEvent` |
| 6:01:19 PM | `labtest` added to local Administrators. Event ID 4732. | VM Security log; `SecurityEvent` |
| 6:01:51 PM | Temporary NSG Deny rule `lab-temp-rdp-test` created for TCP 3389. | Subscription Activity Log |
| 6:02:06 PM | Temporary NSG rule `lab-temp-rdp-test` deleted. | Subscription Activity Log |
| 6:11:02 PM | High alert: Lab - Failed logons followed by successful logon. | `SecurityAlert` |
| 6:11:07 PM | Medium alert: Lab - Repeated failed logons (RDP brute force). | `SecurityAlert` |
| 6:11:10 PM | High alert: Lab - User added to local Administrators. | `SecurityAlert` |
| 6:11:11 PM | Incident 3, failed logons followed by successful logon, and incident 2, repeated failed logons. | `SecurityIncident` |
| 6:11:13 PM | Incident 1, user added to local Administrators. | `SecurityIncident` |
| 6:25:32 PM | Second temporary NSG Deny rule `lab-temp-rdp-test-2` created for TCP 3389. | Subscription Activity Log; later `AzureActivity` |
| 6:25:44 PM | Temporary NSG rule `lab-temp-rdp-test-2` deleted. | Subscription Activity Log; later `AzureActivity` |
| 6:36:12 PM | Medium alert: Lab - NSG rule created or modified. | `SecurityAlert` |
| 6:36:21 PM | Incident 4, NSG rule created or modified. | `SecurityIncident` |
| 6:40:56 PM | Second Medium alert: Lab - NSG rule created or modified, grouped into incident 4. | `SecurityAlert` |
| About 6:43–6:44 PM | I rechecked `AzureActivity`, the NSG detection, and the alerts. `SecurityAlert` contained 23 alerts. | Log Analytics |
| Later on December 26 | I assigned all four incidents to myself, moved them to Active, added comments, and closed them as Benign Positive. | Azure portal and Defender portal |

## What I checked

### Failed logons and successful logon

[Query 1](queries/01-repeated-failed-logons.kql) returned one row for `vm-win-lab` and `labtest`, with FailedCount 9 and LogonTypes [3]. [Query 2](queries/02-failed-logons-then-success.kql), which underlies incident 3, returned one row for `labtest`: nine failed logons followed by a successful logon of type 3. Both counts exceed the detection threshold of five failed logons within 10 minutes.

The nine failures match the nine wrong-password attempts in [my script](scripts/generate-windows-events.ps1), and the success matches the final attempt with the correct password. These were local network logons (logon type 3), not RDP sessions (logon type 10). The rule named "Lab - Repeated failed logons (RDP brute force)" also detects network logons, which is why it matched this test.

The incident 3 alert was recorded about 10 minutes after the successful logon. Its entities were the host `vm-win-lab` and the account `labtest`.

### Account creation and privilege change

I checked the account creation and the privilege change around the logons. `labtest` was created at 6:01:16 PM CT, immediately before the failed logons. At 6:01:19 PM CT, after the successful logon, `labtest` was added to local Administrators. [Query 3](queries/03-user-added-to-administrators.kql) returned that Event ID 4732. The member SID ends in 1000, and the subject was `vm-win-lab$` / `WORKGROUP`, consistent with my script running locally on the VM through Azure Run Command.

All 12 Windows events from my script (one 4720, nine 4625, one 4624, and one 4732) were present both in the VM Security log and in `SecurityEvent`. That gave me a one-to-one match between the test I generated and the events behind incidents 1, 2, and 3.

### NSG change

The first temporary rule, `lab-temp-rdp-test` on `vm-win-lab-nsg`, was an inbound Deny rule for TCP 3389, priority 400, limited to a single documentation-range source address. The subscription Activity Log shows Create or Update Security Rule Succeeded at 6:01:51 PM CT and Delete Security Rule Succeeded at 6:02:06 PM CT. After a refresh, the temporary rule was gone, and the original inbound rules remained: RDP (300), AllowVnetInBound (65000), AllowAzureLoadBalancerInBound (65001), and DenyAllInBound (65500).

[Query 4](queries/04-nsg-rule-created-or-modified.kql) returned no results earlier in the evening, so I created a second temporary Deny rule, `lab-temp-rdp-test-2`, at 6:25:32 PM CT and deleted it at 6:25:44 PM CT. Neither temporary rule remained afterward, and neither opened RDP.

At about 6:44 PM CT, query 4 returned one row: the successful security-rule write for `lab-temp-rdp-test-2` at 6:25:32 PM CT. `AzureActivity` also contained the matching delete, recorded as Start, Accept, and Success. The earlier 6:01 PM and 6:02 PM CT operations were still absent from `AzureActivity` at that check, although the subscription Activity Log listed them.

I confirmed that the diagnostic setting sent Administrative logs to `law-sentinel-lab`. The diagnostic-setting writes from 5:57 PM CT were already in `AzureActivity`, so the export was working, and the NSG rows had simply arrived later than the Windows events.

## What I decided and why

I closed all four incidents as Benign Positive. The rules detected exactly what they were designed to detect, so these were not false positives. The activity was suspicious in form, but I could tie every incident to a test I had authorized and run myself.

For each incident, I assigned it to myself, changed its status from New to Active, added a comment, and then closed it on December 26, 2026.

| Incident | Time created (CT) | Title | Severity | Status | Classification | Why I closed it |
|---|---|---|---|---|---|---|
| 1 | 6:11:13 PM | Lab - User added to local Administrators | High | Closed | Benign Positive - Suspicious but expected | The 4732 event matched the final step of my Run Command script, which added `labtest` to Administrators. |
| 2 | 6:11:11 PM | Lab - Repeated failed logons (RDP brute force) | Medium | Closed | Benign Positive - Suspicious but expected | The nine failed network logons matched the nine wrong-password attempts in my script. |
| 3 | 6:11:11 PM | Lab - Failed logons followed by successful logon | High | Closed | Benign Positive - Suspicious but expected | The successful logon for `labtest` immediately followed those nine failures, as my script intended. |
| 4 | 6:36:21 PM | Lab - NSG rule created or modified | Medium | Closed | Benign Positive - Security Testing | The detected write matched my temporary Deny rule `lab-temp-rdp-test-2`, which I deleted 12 seconds after creating it. |

I closed incidents 1, 2, and 3 in the Azure portal on the Sentinel incident pages. I closed incident 4 in the Defender portal, which did not offer "Suspicious but expected", so I selected "Security Testing". My closing note for incident 4 still records that the activity was authorized lab activity and "Suspicious but expected".

Earlier in the evening, the Defender portal incidents page had rejected my Azure account with a tenant error, so I initially read the incidents from the `SecurityIncident` table in `law-sentinel-lab`. The Defender portal opened later, when I worked incident 4.

## Alert noise and tuning recommendation

The detections were correct, but they were too noisy. Each rule ran every 5 minutes, looked back 24 hours, alerted whenever the query returned more than zero results, and had suppression turned off. Each run therefore found the same events again. At about 6:43 PM CT, `SecurityAlert` contained 23 alerts, generated in about 30 minutes from the first alert at 6:11 PM CT.

The repeats continued afterward. When I captured the closed incidents, incidents 1, 2, and 3 each showed 12 alerts. Incident grouping kept these repeated alerts inside the existing incidents, but it did not stop the alerts themselves.

I recommend one of the following changes:

- **Match the lookback to the run frequency plus ingestion delay.** For a rule that runs every 5 minutes, set the lookback to 5 minutes plus the delay expected for that data source. The Windows alerts started about 10 minutes after the 6:01 PM CT activity. The NSG data arrived less consistently: the 6:25 PM CT write alerted at 6:36 PM CT, while the 6:01 PM CT NSG operations were still missing from `AzureActivity` at about 6:43 PM CT. I would measure ingestion delay separately for `SecurityEvent` and `AzureActivity`, and use `ingestion_time()` so that a delayed event is picked up when it arrives without repeatedly matching older events.
- **Add suppression.** Enable suppression after a rule generates an alert, so the same activity does not create a new alert every 5 minutes. The trade-off is that Sentinel suppression stops the whole rule for that period, which could hide a new, unrelated event on another account or host.

I would also rename the first rule to "Repeated failed logons", because it detects network logons as well as RDP. These are recommendations; the deployed ARM template retains the original 24-hour lookback with suppression off.

## What I'd check in a real environment

In a real environment, I would treat this sequence as suspicious even before checking the individual alerts. An account was created, brute-forced nine times, logged into, and made an administrator, all within about 3 seconds. I would not close it as benign until I found an approved change or test that explained the entire sequence. I did not perform the following pivots in this lab; these are the checks I would run on a real case.

1. **Who created the account.** I would read Event ID 4720 for the subject account (`SubjectUserName`, `SubjectDomainName`, and `SubjectUserSid`) and compare it with the subject of the 4732 event that added the account to Administrators. I would check whether that person or service normally creates accounts, and look for an approved change ticket. I would also check the Azure Activity Log for Run Command operations on the VM around the same time.
2. **The source workstation and IP address.** I would read `WorkstationName`, `IpAddress`, and `LogonType` from the 4625 and 4624 events. I would determine whether the source is a known workstation, whether the same source tried other accounts, and whether the new account logged on to any other host afterward.
3. **The parent process from Event ID 4688.** I would look at process creation events (4688) just before and during the account activity, including the process, its parent process, the user, and the command line if command-line auditing is enabled. I would follow the parent chain to see whether the commands came from an approved management tool or from an unexpected process. This depends on process creation auditing being enabled and collected.
4. **What happened next.** I would look for further group changes, new accounts, scheduled tasks, services, or other persistence, and for additional NSG changes by the same caller. For an NSG change, I would check whether the rule allowed inbound access and whether it was removed.

I would escalate the incident if any of the following were true:

- The account creator is unknown, or the owner of that account denies creating the user.
- There is no approved change, ticket, or security test covering the activity.
- The source workstation or IP address is unknown, external, or associated with other failed logons.
- The parent process is unexpected, or the command line shows encoded or otherwise unusual commands.
- The new account or the creator account shows further privilege changes, persistence, or logons to other hosts.
- An NSG change allows new inbound access, especially to RDP, and cannot be tied to an approved change.

While escalating, I would recommend disabling the new account or removing it from Administrators, and isolating the host if there were signs of further compromise.

## Evidence

The earlier query, alert, and incident screenshots display times in UTC, which is six hours ahead of Central Time. The closed-incident screenshots display Central Time.

### Closed incidents

- [Incident 1 closed](evidence/incident-1-closed.png)
- [Incident 2 closed](evidence/incident-2-closed.png)
- [Incident 3 closed](evidence/incident-3-closed.png)
- [Incident 4 closed](evidence/incident-4-closed.png)
- [Incident 4 closing note and comment](evidence/incident-4-closed-comments.png)

### Detection and initial alerts

- [Failed logons followed by a successful logon](evidence/query2-failed-then-success.png)
- [Repeated failed logons](evidence/query1-bruteforce.png)
- [Addition to local Administrators](evidence/query3-admin-add.png)
- [Earlier NSG detection query, before the NSG operations had arrived](evidence/query4-nsg-activity.png)
- [NSG detection query matching the 6:25 PM CT write](evidence/nsg-detection-matched.png)
- [NSG operations in AzureActivity](evidence/nsg-operations-in-azureactivity.png)
- [Alerts, including the NSG alerts](evidence/alerts-including-nsg.png)
- [All four incidents when they were still New](evidence/incidents-including-nsg.png)

Supporting checks are in [queries/verification.kql](queries/verification.kql). Back to the [README](README.md).
