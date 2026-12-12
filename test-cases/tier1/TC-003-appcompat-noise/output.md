<!-- Reference run: Claude (Opus), 2026-12-12, following agents/tier1-triage prompt + playbook. Written in the build session, not an independent run. -->
## Triage: scheduled sdbinst.exe on WS01 (known 92058 noise)

| Field | Value |
| --- | --- |
| Alert | 92058, level 12: Application Compatibility Database launched |
| Host | WS01 |
| Time (UTC) | 2026-12-10 03:12:55 |
| Disposition | FALSE_POSITIVE_RECURRING |
| Severity | Low (start: High from level 12 → known noisy rule with no other signal, −1 → Windows-signed binary run by the Task Scheduler as SYSTEM, matching normal maintenance, −1) |
| Confidence | High |
| MITRE ATT&CK | None observed. Rule tag T1546.011 (Application Shimming) not used: no custom .sdb was installed, `-m -bg` is Windows' own background maintenance. |

### What happened
The Task Scheduler service on WS01 started `sdbinst.exe -m -bg` as SYSTEM at 03:12 UTC. This is Windows maintaining its own compatibility database, not someone installing a shim. The rule has fired 37 times, which matches the known 92058 noise already on the roadmap for tuning.

### Evidence
- **For:** image `C:\Windows\System32\sdbinst.exe`; arguments `-m -bg` (no `.sdb` file path, so nothing custom is installed); parent `svchost.exe -k netsvcs -p -s Schedule`; user `NT AUTHORITY\SYSTEM`; 03:12 UTC is a maintenance-window time; `firedtimes` 37.
- **Against / unknown:** the hash is hidden (HASH_SHA256_04), so I can't confirm it's the genuine Microsoft binary; a quick check of the image signature on WS01 would close that. Whether the same pattern appears on WS02 and DC01 is not in the alert.

### IoCs
| Type | Value | Context |
| --- | --- | --- |
| process | C:\Windows\System32\sdbinst.exe -m -bg | Launched by the Task Scheduler |
| hash | HASH_SHA256_04 | sdbinst.exe (hidden) |
| host | WS01 | Where it ran |

### Pivot queries
```text
# Is it always this exact parent and command line? (tuning must stay this narrow)
rule.id:92058
rule.id:92058 and not data.win.eventdata.commandLine:"\"C:\\Windows\\System32\\sdbinst.exe\" -m -bg"
# Any sdbinst.exe run with a .sdb file (the real persistence technique)?
data.win.eventdata.image:*sdbinst.exe and data.win.eventdata.commandLine:*.sdb*
```

### Recommendation
- Close this alert as a false positive, and approve a permanent tuning request.
- Detection Engineer: add a child rule that lowers 92058 to level 0 **only** when the parent is `svchost.exe -k netsvcs -p -s Schedule`, the user is SYSTEM and the command line is exactly `sdbinst.exe -m -bg`. Keep 92058 for everything else, especially any `.sdb` path (T1546.011).

### [HANDOFF_STATE]
- Incident_ID: TEST-TC-003
- Current_Owner: Tier 1 SOC Analyst
- Parent_Agent: NONE
- Next_Agent: HITL_GATE
- Hop_Count: 1
- Severity: Low
- Confidence: High
- Requires_Human_Approval: YES
- HITL_Status: PENDING
- Approval_Reason: Close rule 92058 for scheduled "sdbinst.exe -m -bg" as a permanent false positive and send a narrow tuning request to the Detection Engineer
- Evidence_Refs:
  * wazuh:rule=92058 alert=1765336375.55120
- Actionable_Summary:
  * sdbinst.exe -m -bg run by the Task Scheduler as SYSTEM on WS01: Windows maintenance, not a custom shim
  * Rule has fired 37 times; this is the known 92058 noise
  * Detection Engineer (after approval): write a level-0 child rule scoped to this parent, user and exact command line, keep 92058 for any .sdb install, then return it to Tier 1 for replay
