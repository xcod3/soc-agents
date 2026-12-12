# Severity matrix

Every agent sets `Severity` the same way: start from the Wazuh level, then
adjust for context. Write down each adjustment in the report, so a human can
check the reasoning.

## 1. Starting point: the Wazuh rule level

| Wazuh level | Starting severity | Where the alert already goes |
| --- | --- | --- |
| 0–6 | Low | Wazuh only |
| 7–9 | Medium | Wazuh, IRIS, Shuffle |
| 10–12 | High | + Telegram |
| 13–15 | Critical | + Telegram |

## 2. Adjustments (one step each, at most two steps in total)

| Raise one step when | Lower one step when |
| --- | --- |
| The target is a **Tier 0 asset**: DC01, SOC-SRV, GW (see [env/assets.md](../env/assets.md)) | The target is an intentionally vulnerable host (MS3-UB, MS3-WIN) **and** nothing left it |
| The account is **privileged** (Administrator, Domain Admins, RID 500/512, service accounts on the DC) | The IDS/IPS **blocked** it (UniFi event 201) and there was no follow-up |
| There is **evidence of success**: a logon, execution, a file written, a connection made | It matches a **declared exercise** (see [lab-exercises.md](lab-exercises.md)) exactly: source, target, technique and time window |
| **Spread**: more than one host or account involved | It's a known noisy rule with no other signal (for example 92058) |
| The source is **unknown or unmanaged** (not in the assets list) | |
| **Persistence, credential access or defense evasion** follows (new service, scheduled task, account change, log clearing) | |

Never lower below **Low**. Never raise above **Critical**.

## 3. What each severity means

| Severity | Meaning | Lab response target |
| --- | --- | --- |
| **Critical** (P1) | Confirmed or very likely compromise of a Tier 0 asset or a privileged account, or active spread | Tier 1 asks the human to declare P1 (HITL gate). Look at it as soon as I see the Telegram message. |
| **High** (P2) | Likely malicious activity with success on a non-Tier 0 asset, or an attack against Tier 0 that didn't succeed yet | Escalate to Tier 2 the same day |
| **Medium** (P3) | Suspicious, not confirmed; needs one or two pivots to decide | Triage within 24 hours |
| **Low** (P4) | Informational, benign or blocked with no follow-up | Close, or batch weekly |

## 4. Confidence is separate

`Severity` is how bad it would be. `Confidence` is how sure the agent is of its
conclusion. A Critical severity with Low confidence is valid: it means "this
could be very bad, and I need data to be sure", and the next step is pivot
queries, not containment.
