# Sanitizer

Turns real Wazuh alerts and logs into something safe to give an LLM. Every
sensitive value becomes a placeholder, and the same value always gets the same
placeholder, so an agent can still follow one user or host across many alerts.
A local mapping turns the placeholders back into real values when you read the
agents' reports.

Runs on any machine with Python 3.9+ (the Mac or the Wazuh server). Standard
library only, no network access.

## What it replaces

| Real value | Becomes | Notes |
| --- | --- | --- |
| Known hosts from `assets.json` | `DC01`, `SOC-SRV`, `IP_DC01` | Readable aliases that match the [env/](../../env/) docs |
| Other private IPs | `IP_LAB_03`, `IP_TRUSTED_01`, `IP_IOT_02`, `IP_PRIV_01` | The zone is kept, because it matters for triage |
| Public IPs | `IP_EXT_01` | `--keep-public-ips` keeps them, so the agent can reason about reputation |
| Usernames (fields, `C:\Users\…`, `/home/…`, `DOMAIN\user`, UPNs, DNs) | `USER_01` | Built-in accounts (SYSTEM, root, Administrator, …) are kept |
| Unknown hostnames (agent, computer, workstation, UNC paths, UniFi client aliases) | `HOST_01` | External FQDNs are kept: they matter for threat intel |
| AD domain | `corp.example`, `CORP` | Set in `assets.json` |
| Domain SIDs | `S-1-5-21-DOMSID_01-1105` | The RID is kept (500, 512 and so on mean something) |
| MAC addresses | `MAC_005056_01` | The vendor prefix is kept (VMware, Apple…); `--no-mac-oui` hides it |
| E-mail addresses | `EMAIL_01` | |
| MD5 / SHA1 / SHA256 | `HASH_SHA256_01` | `--keep-hashes` keeps them, for malware cases |
| Anything in `never_reveal` | `REDACTED_01` | Your WAN IP, your name, SSIDs: replaced even with the keep flags |

What it keeps: timestamps, rule IDs and levels, MITRE IDs, event IDs, logon
types, process names and command lines (with usernames inside them replaced),
ports, and loopback, multicast and broadcast addresses.

## Where things live

Everything sensitive stays **outside the repo**, in `~/.soc-agents/`
(or `$SOC_AGENTS_HOME`), with permissions 700/600:

| File | What it is |
| --- | --- |
| `~/.soc-agents/assets.json` | Your real zones, hosts, domains and `never_reveal` list |
| `~/.soc-agents/mapping.json` | Every real value ↔ placeholder. **This is the key that undoes the sanitizing.** |
| `~/.soc-agents/raw/` | Raw exports from Wazuh, before sanitizing |

The repo's `.gitignore` also blocks `raw/`, `*.raw.json`, `mapping*.json` and
`*.local.json`, in case one ends up inside it.

## Use

```bash
# once
python3 tools/sanitizer/sanitize.py init            # then edit ~/.soc-agents/assets.json
git config core.hooksPath .githooks                 # turns on the leak check before each commit

# each alert
python3 tools/sanitizer/sanitize.py sanitize ~/.soc-agents/raw/alert.json -o test-cases/tier1/TC-010/input.json

# read an agent's report with the real values back (prints only to your terminal or to -o)
python3 tools/sanitizer/sanitize.py restore test-cases/tier1/TC-010/output.md

# scan files for leaks (the pre-commit hook runs this on staged files)
python3 tools/sanitizer/sanitize.py check docs/ test-cases/
```

Input can be a single alert (JSON), an array, `alerts.json` lines from the
Wazuh server (JSONL), an OpenSearch/Wazuh dashboard export (`hits.hits[]._source`),
or plain text.

## Getting alerts out of Wazuh

- **Dashboard:** open the alert in *Threat Hunting → Events*, expand it, and copy the JSON tab into a file in `~/.soc-agents/raw/`.
- **Server:** `sudo grep '"id":"100301"' /var/ossec/logs/alerts/alerts.json | tail -5 > alert.raw.jsonl`, then copy it to `~/.soc-agents/raw/` on the Mac (or run the sanitizer on the server: it has no dependencies).

## Safety rules

- Sanitize first, then look. Claude (or any LLM) only ever reads the sanitized file.
- `restore` and `mapping.json` are for you only. `restore` refuses to print into a pipe, so an agent can't capture its output by accident.
- The tool never prints a real value in its summaries or leak-check findings: it reports counts, line numbers and kinds only.
- Review the first few sanitized files yourself. A value in a field the sanitizer doesn't know can slip through; add it to `never_reveal` or tell me the field name.
- After sanitizing, run `check` on the output. It flags anything that is still a private IP, MAC, e-mail or a known real value.

## Tests

```bash
python3 -m unittest discover -s tools/sanitizer/tests -v
```

All fixture values are fake (`172.31.x.x`, `FAKE-*` hosts). The tests use a
temporary home, so they never touch your real mapping.

## Limits

- **Encoded content isn't inspected.** A Base64 PowerShell command (`-enc …`), a compressed blob or a hex dump can hide an internal IP or username. Look at those fields before sharing; decoding them locally first is a planned improvement.
- **Field names it doesn't know.** Names are learned from known Wazuh/Windows/UniFi/CEF fields and from patterns (profile paths, UNC paths, `DOMAIN\user`). A username in an unusual field may only be caught if it also appears in a known one.
- **Very short names** (1–2 characters) are only replaced in their own field, not in free text.
