# Human-in-the-loop (HITL) gates

Some actions are never taken by an agent alone. When an agent's suggested next
step crosses one of these gates, it sets `Requires_Human_Approval: YES`,
`Next_Agent: HITL_GATE`, `HITL_Status: PENDING`, and writes the exact action in
`Approval_Reason`. The chain stops until a human decides.

This matches the lab's design rule: **automation is notify-only**. I run
attacks from Kali and my Macs, so nothing gets blocked, disabled or closed
without me.

## Gates by agent

| Agent | Needs approval before |
| --- | --- |
| Tier 1 SOC Analyst | Declaring a **P1 / Critical** incident. Closing an alert as a **permanent false positive** (any suppression or tuning request). |
| Tier 2 SOC Analyst | High-impact containment: isolating a host, disabling an account, blocking a subnet or a client in UniFi, resetting a privileged password. |
| Tier 3 SOC Analyst | Heavy queries against the live Wazuh indexer (wide time ranges, wildcards over all indices, anything that could slow SOC-SRV). |
| CTI Analyst | Sharing any IoC or intelligence outside the lab (ISACs, public feeds, posts). |
| Detection Engineer | Pushing a new or changed rule to the live Wazuh manager, or suppressing / disabling a rule. Only **after** Tier 1 has replayed it (see below). |
| DFIR Analyst | Uploading a sample, or its hash, to an external or public sandbox or lookup service. |
| SOC Manager | Sending an external notification, or formally closing a major (High or Critical) incident. |

Also always gated, whoever asks: anything that sends **unsanitized** data
outside the Mac or the SOC server.

## Detection rules: replay before push

1. The Detection Engineer writes or tunes the rule and suggests `Next_Agent: Tier 1 SOC Analyst`.
2. Tier 1 replays it: which recent sanitized alerts would it fire on, which known-benign activity would it catch, and is the level right? Tier 1 reports the expected true and false positives.
3. Only then does the chain reach `HITL_GATE` with `Approval_Reason: Push rule <id> to the live Wazuh manager`.

## How I approve

- **Phase 1 (now):** I reply in chat with `APPROVED <Incident_ID>: <action>` or `DENIED <Incident_ID>: <reason>`, and add a note to the IRIS case. The SOC Manager then records `HITL_Status: APPROVED` or `DENIED` in its own block.
- **Phase 2 (later):** Shuffle sends Approve / Deny buttons to Telegram (on the home-soc-lab roadmap), and the orchestrator waits for the answer.

An approval covers one action on one incident. It doesn't carry over to the next one.
