# Test cases

Each folder is one alert and what a good triage should conclude.

| File | What it is |
| --- | --- |
| `input.json` | The alert, **sanitized** (placeholders only) |
| `expected.json` | What must be true of the output: disposition, severity, next agent, gate, MITRE. Lists mean "any of these". `_why` explains it. |
| `output.md` | A run of the agent (which model, when, in the first line) |

`tier1/TC-00x` are **synthetic** cases written in the sanitized vocabulary,
modeled on this lab's rules and past incidents. Cases built from real alerts
start at `TC-010` and must go through the sanitizer first.

## Running one

```bash
# In Claude Code, from the repo
/triage test-cases/tier1/TC-001-spray-success/input.json TEST-TC-001

# Or by hand: build the prompt, paste it into any model, save the answer as output.md
python3 tools/run-agent.py tier1-triage test-cases/tier1/TC-001-spray-success/input.json --incident TEST-TC-001
python3 tools/handoff/validate.py test-cases/tier1/TC-001-spray-success/output.md --expect test-cases/tier1/TC-001-spray-success/expected.json
```

## Adding a real alert

**This repo is public, so only alerts from a declared exercise go in it**
([sops/lab-exercises.md](../sops/lab-exercises.md)): attacks I ran myself, from
KALI. If an alert has no matching exercise window, it's a real incident until
proven otherwise. It stays in DFIR-IRIS and `~/.soc-agents/`, and never comes
here, not even sanitized: placeholders hide names, but the story of a real
intrusion would still be readable.

```bash
python3 tools/sanitizer/sanitize.py sanitize ~/.soc-agents/raw/<file>.json -o test-cases/tier1/TC-010-<name>/input.json
python3 tools/sanitizer/sanitize.py check test-cases/tier1/TC-010-<name>/
```

Read the sanitized file yourself before committing it, and decode any Base64
(PowerShell `-enc`): the sanitizer doesn't look inside encoded text. The pre-commit hook
blocks anything that still looks like a private IP, MAC, e-mail or a real value
from your asset list.
