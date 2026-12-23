# Telemetry and detections

## Log sources

| Source | Path into Wazuh | Status |
| --- | --- | --- |
| GW IDS/IPS, firewall, Wi-Fi | CEF syslog on UDP 514, custom decoder | Working |
| Windows Security log (DC01, WS01, WS02) | Wazuh agent, eventchannel | Working. Advanced audit policy (12 subcategories) and command line in 4688, by GPO |
| Sysmon (DC01, WS01, WS02) | Wazuh agent reads `Microsoft-Windows-Sysmon/Operational` | Installed by GPO (SwiftOnSecurity config). **Arrival in Wazuh not yet confirmed** |
| PowerShell (module + script block logging) | Wazuh agent reads `Microsoft-Windows-PowerShell/Operational` | Enabled by GPO. **Arrival in Wazuh not yet confirmed** |
| SOC-SRV syslog, auth, sudo | Wazuh manager's own agent | Working |
| MS3-UB, MS3-WIN, the Macs, KALI | None | Network only |

Until Sysmon and PowerShell events are confirmed in Wazuh, an agent **must not**
treat "no Sysmon event" as evidence that something didn't happen.

## Custom rules

| Rule | Level | Fires on | MITRE |
| --- | --- | --- | --- |
| 100200 | 3 | Any UniFi CEF event | – |
| 100201 | 10 | UniFi IDS/IPS detection (event 200 detected, 201 blocked) | depends on the signature |
| 100202 | 5 | UniFi firewall event | – |
| 100203 | 3 | Wi-Fi client connected / disconnected | – |
| 100204 | 12 | IDS/IPS detection marked high risk | depends on the signature |
| 100300 | 12 | Password spray: failed logons for 4+ different accounts from one IP in 5 minutes | T1110.003 |
| 100301 | 13 | Successful logon from an IP that was just spraying | T1110.003, T1078.002 |

## Built-in rules that matter here

| Rule | What it shows | Note |
| --- | --- | --- |
| 60122 | Windows logon failure (4625) | Base for 100300 |
| 60204 | Multiple Windows logon failures | Reaches IRIS **without** source IP or usernames ("Full log: (none)"): pivot to the 4625 events |
| 92652 | Successful NTLM network logon (4624) | Base for 100301 |
| 67027 | Process creation (4688) with full command line | |
| 92000-series | Sysmon events | |
| 533 | Listening ports changed on a host | Often benign after updates or new services |
| 5402 | sudo to root on SOC-SRV | Raul's own admin work is the normal cause |
| 92058 | Application Compatibility Database launched | **Known noise**, tuning is on the roadmap |

## Known MITRE mis-tags in built-in rules

Map techniques from the **behavior**, not from the rule's tags. Seen in INV-002:

- Failed logons tagged **T1531** (Account Access Removal, an Impact technique). Wrong for a spray: use **T1110.003** (Password Spraying) or T1110.001 (Guessing).
- A normal password-based network logon tagged **T1550.002** (Pass the Hash). Wrong unless there's evidence of an NTLM hash being used without the password: use **T1078.002** (Valid Accounts: Domain Accounts).

## Alert routing

| Level | Goes to |
| --- | --- |
| Under 7 | Wazuh only |
| 7–9 | Wazuh, IRIS (alert), Shuffle |
| 10 and above | Wazuh, IRIS, Shuffle and Telegram |

Every alert at level 7+ becomes an **IRIS alert**; its number is the
`Incident_ID` (`IRIS-ALERT-<n>`) until a case is opened (`IRIS-<case#>`).

## Pivot queries (Wazuh dashboard, DQL)

Query **templates**. Replace each `<...>` with a value from the alert you're
triaging, and only write queries about hosts, users and IPs that appear in that
alert. Never copy a template as it is.

Agents write the values as they appear in the alert (placeholders included);
Raul runs `sanitize.py restore` on the report to get runnable queries.

```text
rule.id:<rule id> and data.win.eventdata.ipAddress:"<source IP>"
data.win.system.eventID:4624 and data.win.eventdata.targetUserName:"<user>"
data.win.system.eventID:4625 and data.win.eventdata.ipAddress:"<source IP>"
data.win.eventdata.targetLogonId:"<logon ID>"
agent.name:"<host>" and rule.groups:"sysmon" and data.win.system.eventID:1
rule.groups:"unifi" and data.src:"<source IP>"
agent.name:"<host>" and rule.groups:"syslog" and rule.id:<rule id>
```
