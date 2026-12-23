# soc-agents

A 7-agent AI Security Operations Center for my home SOC lab
([home-soc-lab](https://github.com/xcod3/home-soc-lab)).

Private repo: it holds sanitized test cases built from real lab alerts.
No raw log, real IP, hostname or username is ever committed.

## Phases

- **Phase 1 (now):** Tier 1 runs by itself: a service on the SOC server triages every new IRIS alert on the local model and comments on it, notify-only ([orchestrator/](orchestrator/)). From there I dispatch by hand: I read the report and pass its `[HANDOFF_STATE]` block to the next agent.
- **Phase 2:** the SOC Manager routes between agents automatically and stops at human-approval gates (Shuffle → Telegram).

Prompts are plain Markdown and model-agnostic. Tier 1 runs on a local model
(Ollama, `qwen3:8b`, on the SOC server's GPU), which passes 3 of the 5 test cases
([RESULTS.md](test-cases/tier1/RESULTS.md)). Claude is the reference, and stays
the better choice for harder analysis, on sanitized data only.

## Layout

| Path | What's in it |
| --- | --- |
| [`agents/<role>/`](agents/) | `system-prompt.md` and `playbook.md` for each agent. **Tier 1 is written; the other six are stubs.** |
| [`protocol/`](protocol/) | The handoff block ([handoff-schema.md](protocol/handoff-schema.md)) and its JSON schema |
| [`sops/`](sops/) | [Severity matrix](sops/severity-matrix.md), [HITL gates](sops/hitl-gates.md), [lab exercises](sops/lab-exercises.md) |
| [`env/`](env/) | The lab as the agents see it: network, assets, telemetry, in placeholder vocabulary |
| [`test-cases/`](test-cases/) | Alerts with expected outcomes, per agent |
| [`tools/sanitizer/`](tools/sanitizer/) | Turns real logs into placeholders, keeps a local reversible mapping, and checks for leaks |
| [`tools/handoff/validate.py`](tools/handoff/validate.py) | Parses and checks a handoff block, and compares it with a test case |
| [`tools/run-agent.py`](tools/run-agent.py) | Builds an agent's full prompt; runs it on a local Ollama model |
| [`orchestrator/`](orchestrator/) | IRIS auto-triage service (Tier 1 on the local model, notify-only); Phase 2 routing later |

## Agents

| Agent | Folder | Status |
| --- | --- | --- |
| Tier 1 SOC Analyst (triage) | `tier1-triage` | Running on the SOC server; tuning on real alerts is next |
| Tier 2 SOC Analyst (incident response) | `tier2-incident-responder` | Stub |
| Tier 3 SOC Analyst (threat hunting, on request) | `tier3-threat-hunter` | Stub |
| CTI Analyst | `cti-analyst` | Stub |
| Detection Engineer | `detection-engineer` | Stub |
| DFIR Analyst | `dfir-analyst` | Stub |
| SOC Manager / Incident Commander | `soc-manager` | Stub (I play this role in Phase 1) |

## Privacy

No model sees a real log, not even the local one: everything goes through the
sanitizer first. The mapping that reverses it stays outside the repo, in
`~/.soc-agents/` on my Mac and `/etc/soc-agents/` on the SOC server (each has its
own). Telegram notices carry placeholders only. A pre-commit hook blocks private IPs, MACs, e-mails and any known real
value. See [tools/sanitizer/README.md](tools/sanitizer/README.md).

## Setup on a new clone

```bash
git config core.hooksPath .githooks                  # leak check before every commit
python3 tools/sanitizer/sanitize.py init             # then fill in ~/.soc-agents/assets.json
python3 -m unittest discover -s tools/sanitizer/tests
```

## Triage an alert

```bash
# 1. sanitize (raw file lives in ~/.soc-agents/raw/)
python3 tools/sanitizer/sanitize.py sanitize ~/.soc-agents/raw/alert.json -o test-cases/tier1/TC-010-name/input.json

# 2. in Claude Code, from this repo
/triage test-cases/tier1/TC-010-name/input.json IRIS-ALERT-123

# 3. read the report with real values (only in your terminal)
python3 tools/sanitizer/sanitize.py restore test-cases/tier1/TC-010-name/output.md
```

Every commit is GPG-signed.
