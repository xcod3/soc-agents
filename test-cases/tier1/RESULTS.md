# Tier 1 results

`validate.py --expect` on each case: PASS means the handoff block is valid and
disposition, severity, next agent, gate and MITRE all match `expected.json`.

## qwen3:8b on SOC-SRV (Ollama, Q4_K_M, RTX 3070 8GB), 2026-12-22

| Run | TC-001 spray success | TC-002 IDS BlackSun | TC-003 92058 noise | TC-004 Word → PowerShell | TC-005 admin sudo |
| --- | --- | --- | --- | --- | --- |
| Original prompt | fail: no P1 gate | fail: High, not lowered for "blocked" | PASS | fail: missed T1204.002 | PASS |
| Original prompt, thinking on | PASS | fail: called it a recurring FP | PASS | fail: missed T1204.002 | fail: TP, Medium, Tier 2 |
| **Final checks added (current)** | **PASS** | fail: High, not lowered | **PASS** | fail: missed T1204.002 | fail: right verdict (benign, Low) but sent to Tier 2 |
| Final checks, thinking on | PASS | fail: called it a recurring FP | PASS | fail: missed T1204.002 | fail: Medium |

Claude's reference runs (TC-001, TC-003) pass.

### Notes

- **Context:** the prompt is about 9,000 real tokens. Ollama's default of 8,192 would cut it silently, so `run-agent.py` sends `num_ctx` 16384 and refuses an answer that filled the window. At 16k the model uses 6.3 GB, all in VRAM; at 20k, 6.6 GB.
- **Speed:** about 56 tokens/s; 10–20 s per alert without thinking, 20–35 s with it.
- **Thinking doesn't help here.** It doubles the time and makes the model over-apply rules (a blocked attack became a "recurring false positive").
- **The model is good at reading the alert** (what happened, IoCs, pivot queries) and **weak at bookkeeping**: applying severity lowers, keeping the gate and the next agent consistent with its own verdict, and mapping every ATT&CK stage.
- The "final checks" section was written after seeing these failures, on these same 5 cases, so the current row is optimistic. Real sanitized alerts are the honest test.
