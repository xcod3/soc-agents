---
description: Triage a sanitized Wazuh alert with the Tier 1 agent and validate its handoff block
argument-hint: <sanitized alert file> [Incident_ID]
---

Triage the alert in `$1` with the Tier 1 SOC Analyst.

1. Run `python3 tools/sanitizer/sanitize.py check $1`. If it reports anything, stop and tell me to sanitize the file first. Don't open the file.
2. Use the `tier1-triage` subagent. Give it the path `$1`, the Incident_ID `$2` (or PENDING if empty), and nothing else from this conversation.
3. Save its report exactly as returned to `output.md` next to the input file (for a test case folder), or to `reports/<input name>.md` otherwise.
4. Run `python3 tools/handoff/validate.py <that file>`, adding `--expect expected.json` when the input's folder has one.
5. Show me the disposition, severity, next agent and whether the handoff block passed. Don't repeat the whole report.
