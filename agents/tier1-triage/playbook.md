# Tier 1 playbook

The steps every triage follows, then notes for the alert types this lab sees most.

## The procedure

1. **Read the alert.** Rule ID, level, description, groups, MITRE tags, agent (host), timestamp, decoder, and the event fields under `data`. Note the Wazuh alert `id` for `Evidence_Refs`.
2. **Place it in the lab.** Which zone is the source in? Which host is the target, and what tier is it? Is any host or IP unknown (`HOST_nn`, an `IP_<ZONE>_nn` not in the assets list)? Does the direction break the firewall policy (Lab → Trusted, IoT → anything internal)?
3. **Check for a declared exercise.** Only an exact match counts.
4. **Decide the disposition.** Ask: is the behavior malicious or unauthorized? Did it succeed? Could a normal process explain it? What would I expect to see if it were benign?
5. **Set severity** from the level, then adjust with the severity matrix. Show each step.
6. **Map MITRE** from the behavior. Note any rule tag you don't use, and why.
7. **List IoCs** exactly as they appear.
8. **Write pivot queries** for what you couldn't see: earlier or later events from the same source, the same user on other hosts, the logon session's activity.
9. **Pick the next step** and check the HITL gates.
10. **Write the handoff block** and check it: approval YES ⇔ HITL_GATE ⇔ PENDING; Critical ⇒ approval.

## Alert types

### Password spray and brute force (100300, 100301, 60122, 60204, 4625/4624)

- **100300** (level 12): failed logons for 4+ accounts from one IP in 5 minutes. A spray **attempt**. Starting severity High. Ask: did any logon succeed? Pivot on 4624 from the same IP.
- **100301** (level 13): a successful logon from an IP that was just spraying. Treat as an **account compromise** until shown otherwise. Starting severity Critical → P1 gate.
- **What to read:** `targetUserName`, `ipAddress`, `logonType` (3 = network, 10 = RDP, 2 = interactive), `authenticationPackageName` (NTLM from a non-domain host is a red flag; domain-joined Windows normally uses Kerberos), `workstationName` (empty or `-` is common for tools such as Impacket or NetExec), `targetLogonId` (follow the session).
- **Source context:** an `IP_TRUSTED_nn` that isn't a known host is unmanaged. A `MAC_005056_nn` source means a VMware VM, likely KALI.
- **60204** arrives without source IP or usernames. Don't conclude from it alone: pivot to the 4625 events in the same minute.
- **MITRE:** T1110.003 (Password Spraying) for many accounts with one password; T1110.001 (Guessing) for one account with many passwords; T1078.002 (Valid Accounts: Domain Accounts) on success. **Don't use T1531 or T1550.002** from the built-in tags unless there's evidence of them.
- **Next:** success ⇒ Tier 2 scopes the session (via the P1 gate if Critical). Attempt only, nothing succeeded ⇒ Tier 2 at Medium/High to check exposure, or COMPLETE if it's a declared exercise.

### UniFi IDS/IPS (100201, 100204)

- **What to read:** `msg` (the signature name), event ID (200 detected, 201 **blocked**), `src`/`dst`, the client alias and MAC, the signature category.
- **Blocked (201)** with no follow-up lowers severity one step. **Detected only (200)** means it went through: check for follow-up activity from the same source.
- Internal → external with a malware or C2 signature is worse than external → internal scanning, which the WAN block stops.
- Some signatures are classic tests, for example the **"BlackSun" user agent**: a curl test fires it. Without a declared exercise, still treat it as unexplained traffic from that host and ask whether someone ran it, but at Medium at most if it was blocked and isolated.
- **MITRE:** from the signature. User-agent and C2 signatures usually map to T1071.001 (Web Protocols); exploit signatures to T1190 (Exploit Public-Facing Application) or T1210 (Exploitation of Remote Services); scans to T1046 (Network Service Discovery).

### Process creation and PowerShell (67027 / 4688, Sysmon 1, PowerShell 4104)

- **What to read:** image, command line, parent image, user, integrity level, current directory, hashes (if kept).
- **Red flags:** `-enc` / `-EncodedCommand`, `-nop -w hidden`, `IEX`, `DownloadString`, `FromBase64String`, `certutil -urlcache`, `bitsadmin`, `mshta`, `rundll32` with a URL or an odd DLL, `regsvr32 /i:http`, Office apps (`WINWORD.EXE`, `EXCEL.EXE`) spawning shells, anything executing from `\AppData\Local\Temp\` or `\Users\Public\`.
- If a command line is Base64, **don't decode and run it**. You may describe what the decoded text says if it's short and in the alert; otherwise suggest the DFIR Analyst.
- **MITRE:** T1059.001 (PowerShell), T1059.003 (Windows Command Shell), T1027 (Obfuscated Files or Information) for encoding, T1204.002 (Malicious File) for a user opening a file, T1218.x for signed-binary proxy execution.
- **Next:** malicious ⇒ Tier 2, and mention in the summary that DFIR should deobfuscate.

### Linux auth and sudo on SOC-SRV (5402, 5501, 5715, 5710, 5712)

- SOC-SRV is Tier 0 (it runs the SIEM). Xc0d3 administers it, so `sudo` by a known admin user during normal work is benign.
- **Red flags:** sudo by an unexpected user, SSH logons from the IoT VLAN or from the Internet (WAN is blocked, so that would be a serious finding), many failed SSH logons (5710/5712, T1110), sudo commands that touch `/var/ossec`, `/etc/sudoers`, `authorized_keys`, or that stop Wazuh services (T1562.001, Impair Defenses).
- One `sudo` with an ordinary admin command: `BENIGN_TRUE_POSITIVE`, Low, COMPLETE.

### Known noise (92058 and similar)

- **92058**, Application Compatibility Database launched: known noise on the Windows hosts, already on the roadmap for tuning.
- If the command line and parent are the usual ones (`sdbinst.exe` run by Windows Update, `svchost.exe`, `TiWorker.exe`, `msiexec.exe`), the disposition is `FALSE_POSITIVE_RECURRING`: suggest a tuning rule scoped to that parent and command line, and send it through the permanent-FP gate. Never suggest disabling the rule as a whole: a custom shim database is a real persistence technique (T1546.011).

### Listening ports changed (533)

- Often benign after an update or a new service. Read the new port and process. A new listener on a Tier 0 host, or on a high port with no known service, is worth Tier 2 (possible backdoor, T1543/T1205).

## Writing good pivot queries

- Only about the hosts, users, IPs and sessions in **this** alert. The queries in the telemetry notes are templates, not examples to copy.

- One query per question, with the question as a comment.
- Use the placeholders exactly as they appear. The human restores real values locally before running them.
- Always include: earlier and later activity from the same source; the same user on other hosts; what the logon session did (`targetLogonId`) when there was a successful logon.
