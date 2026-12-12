<!-- Reference run: Claude (Opus), 2026-12-12, following agents/tier1-triage prompt + playbook. Written in the build session, not an independent run. -->
## Triage: USER_04 logged on to DC01 from a host that was password spraying

| Field | Value |
| --- | --- |
| Alert | 100301, level 13: Password spray succeeded: USER_04 logged on from IP_TRUSTED_07 after a spray |
| Host | DC01 |
| Time (UTC) | 2026-12-02 06:39:42 |
| Disposition | TRUE_POSITIVE |
| Severity | Critical (start: Critical from level 13 → Tier 0 target, already at the top) |
| Confidence | High |
| MITRE ATT&CK | T1110.003 Password Spraying (Credential Access), T1078.002 Valid Accounts: Domain Accounts (Initial Access, Persistence) |

### What happened
A host on the Trusted VLAN that isn't in the asset list (IP_TRUSTED_07) failed logons for 9 accounts in 5 minutes (rule 100300 at 06:34), then logged on successfully to the domain controller as USER_04 at 06:39. The logon was a network logon over NTLM with no workstation name, which fits SMB tooling rather than a domain-joined Windows client. No exercise is declared, so this is treated as a compromised domain account.

### Evidence
- **For:** rule 100300 from the same IP 5 minutes earlier (9 accounts); event 4624, logon type 3, `NtLmSsp` / NTLM V2 (domain-joined Windows clients normally use Kerberos); empty `workstationName`; source is not a known host; target is DC01 (Tier 0).
- **Against / unknown:** USER_04's privileges aren't in the alert (RID 1107 is an ordinary user, not 500/512). What the session `0xc5c92a` did after logon is not in the alert. Whether other accounts also succeeded is not in the alert. The source's MAC isn't in this alert, so I can't tell if it's a VMware VM.

### IoCs
| Type | Value | Context |
| --- | --- | --- |
| ip | IP_TRUSTED_07 | Spray source and logon source, unknown host on Trusted VLAN |
| user | CORP\USER_04 (S-1-5-21-DOMSID_01-1107) | Account that logged on after the spray |
| host | DC01 | Target |
| other | logon ID 0xc5c92a, source port 40416 | Session to follow |

### Pivot queries
```text
# Which accounts were sprayed, and did any other succeed?
data.win.system.eventID:4625 and data.win.eventdata.ipAddress:"IP_TRUSTED_07"
data.win.system.eventID:4624 and data.win.eventdata.ipAddress:"IP_TRUSTED_07"
# What did the session do on DC01? (share access, privilege use, account changes)
data.win.eventdata.targetLogonId:"0xc5c92a" or data.win.eventdata.subjectLogonId:"0xc5c92a"
# Has USER_04 logged on anywhere else since?
data.win.system.eventID:4624 and data.win.eventdata.targetUserName:"USER_04"
# What is the source? (UniFi client, MAC, first seen)
rule.groups:"unifi" and data.src:"IP_TRUSTED_07"
```

### Recommendation
- Declare P1 and hand to Tier 2 to scope session 0xc5c92a and any other logon by USER_04.
- Tier 2 should prepare (not execute) disabling USER_04 and blocking the source client in UniFi; both need approval.

### [HANDOFF_STATE]
- Incident_ID: TEST-TC-001
- Current_Owner: Tier 1 SOC Analyst
- Parent_Agent: NONE
- Next_Agent: HITL_GATE
- Hop_Count: 1
- Severity: Critical
- Confidence: High
- Requires_Human_Approval: YES
- HITL_Status: PENDING
- Approval_Reason: Declare a P1 incident (account compromise on DC01) and escalate to Tier 2
- Evidence_Refs:
  * wazuh:rule=100301 alert=1764657582.4471230
  * wazuh:rule=100300 (same source, 06:34 UTC, 9 accounts)
- Actionable_Summary:
  * USER_04 logged on to DC01 over NTLM (type 3, no workstation name) from IP_TRUSTED_07, 5 minutes after that IP sprayed 9 accounts
  * IP_TRUSTED_07 is not a known host; no exercise is declared
  * Tier 2: scope session 0xc5c92a and all USER_04 logons, find whether any other sprayed account succeeded, and draft containment for approval
