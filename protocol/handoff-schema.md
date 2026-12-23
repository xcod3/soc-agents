# Handoff protocol

Every agent ends its output with one `[HANDOFF_STATE]` block. In Phase 1, I
(Xc0d3) read it and pass the work on by hand. In Phase 2 the orchestrator parses
it and routes automatically. The machine-readable form is
[handoff.schema.json](handoff.schema.json); `tools/handoff/validate.py` parses
the text block into that JSON and checks it.

## The block

```text
### [HANDOFF_STATE]
- Incident_ID: IRIS-ALERT-621
- Current_Owner: Tier 1 SOC Analyst
- Parent_Agent: NONE
- Next_Agent: HITL_GATE
- Hop_Count: 1
- Severity: Critical
- Confidence: High
- Requires_Human_Approval: YES
- HITL_Status: PENDING
- Approval_Reason: Declare a P1 incident and escalate to Tier 2
- Evidence_Refs:
  * wazuh:rule=100301 alert=1733121582.1234
  * wazuh:rule=100300 (same source, 5 min before)
- Actionable_Summary:
  * USER_01 logged on to DC01 over NTLM from IP_TRUSTED_07 right after a password spray from the same IP
  * Source is an unmanaged host on the Trusted VLAN; no exercise was declared
  * Tier 2: scope what USER_01's logon session 0xc5c92a did on DC01 and any other host
```

## Fields

| Field | Values | Rules |
| --- | --- | --- |
| `Incident_ID` | `IRIS-<case#>`, `IRIS-ALERT-<alert#>`, `TEST-<id>`, or `PENDING` | **The DFIR-IRIS ID is the system of record.** An alert that isn't a case yet uses its IRIS alert number. `TEST-` is for test cases. `PENDING` only when the agent wasn't given one. |
| `Current_Owner` | An agent title (below) | The agent writing this block. |
| `Parent_Agent` | An agent title, `HUMAN` or `NONE` | Who handed the work to this agent. `NONE` for a fresh alert. |
| `Next_Agent` | An agent title, `HITL_GATE` or `COMPLETE` | **A suggestion**, unless the owner is the SOC Manager. Only the Manager routes. |
| `Hop_Count` | Integer ≥ 1 | Parent's value + 1. A fresh alert starts at 1. |
| `Severity` | `Low`, `Medium`, `High`, `Critical` | See [sops/severity-matrix.md](../sops/severity-matrix.md). |
| `Confidence` | `Low`, `Medium`, `High` | Confidence in this agent's own conclusion, not in the severity. |
| `Requires_Human_Approval` | `YES` / `NO` | `YES` whenever the suggested next step crosses a gate in [sops/hitl-gates.md](../sops/hitl-gates.md). |
| `HITL_Status` | `NOT_REQUIRED`, `PENDING`, `APPROVED`, `DENIED` | Agents write `NOT_REQUIRED` or `PENDING`. Only the Manager writes `APPROVED`/`DENIED`, after a human decides. |
| `Approval_Reason` | Text, or `None` | The exact action that needs sign-off. `None` when no approval is needed. |
| `Evidence_Refs` | One or more references | What the conclusion rests on: `wazuh:rule=<id> alert=<id>`, `iris:alert=<n>`, `iris:case=<n>`, `file:<repo path>`, `query:<name>`. |
| `Actionable_Summary` | 2 to 5 bullets | Key findings, then the **exact task or question** for the next agent as the last bullet. |

Agent titles: `Tier 1 SOC Analyst`, `Tier 2 SOC Analyst`, `Tier 3 SOC Analyst`,
`CTI Analyst`, `Detection Engineer`, `DFIR Analyst`, `SOC Manager`.

## Consistency rules

The validator enforces these:

1. `Requires_Human_Approval: YES` ⇔ `Next_Agent: HITL_GATE` (for specialists) and `HITL_Status: PENDING`, with a real `Approval_Reason`.
2. `Requires_Human_Approval: NO` ⇒ `HITL_Status: NOT_REQUIRED` (or `APPROVED`/`DENIED` when the Manager records a decision) and `Approval_Reason: None`.
3. `Next_Agent` is never the same as `Current_Owner`.
4. Tier 1 with `Severity: Critical` must ask for approval (the P1 gate).
5. `Hop_Count` is at most 12. Past that, only the SOC Manager may own the block.

## Routing rules

For Tier 1, the gate and route fields are set by code, not by the model:
[tools/handoff/policy.py](../tools/handoff/policy.py) derives them from the
disposition and severity (Critical or a recurring FP → `HITL_GATE`; benign or
one-off FP → `COMPLETE`; true positive → Tier 2; needs data → SOC Manager), and
notes each correction in the report.

- **The SOC Manager is the only router.** Specialists put a suggestion in `Next_Agent`; the Manager accepts it or picks another. In Phase 1, I play the Manager.
- **Loop limit:** an agent can be revisited at most **2 times** per incident. On a third visit the Manager reviews the case instead of routing again. The Manager tracks visits from the chain of blocks.
- **Detection Engineer → Tier 1 → HITL gate:** a new or tuned rule goes back to Tier 1 for a replay and false-positive check against recent alerts, and only then to the HITL gate to push it live.
- **Threat Hunter** starts only when I ask, for now. Later on a schedule.
- **HITL gates** pause the chain. In Phase 1, I approve in chat with `APPROVED <Incident_ID>: <action>` or `DENIED …`, and note it in the IRIS case. Later, Shuffle will send Approve / Deny buttons to Telegram.

## Normal flows

```mermaid
flowchart LR
    A[Wazuh alert] --> T1[Tier 1]
    T1 -- benign / FP --> C[COMPLETE]
    T1 -- recurring FP --> H1{{HITL: permanent FP}} --> M[SOC Manager] --> DE[Detection Engineer]
    T1 -- true positive --> M
    T1 -- Critical --> H2{{HITL: declare P1}} --> M
    M --> T2[Tier 2]
    T2 --> M
    M --> DFIR[DFIR] & CTI[CTI] & DE
    DE -- rule --> T1R[Tier 1 replay / FP check] --> H3{{HITL: push rule}}
    M -- "on request" --> T3[Threat Hunter]
```
