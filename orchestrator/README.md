# Orchestrator (Phase 2, not started)

Empty on purpose. In Phase 1, Raul routes by hand using each agent's
`[HANDOFF_STATE]` block. Phase 2 will parse those blocks
(`tools/handoff/validate.py --json`), let the SOC Manager route, enforce the
loop and hop limits, and pause at HITL gates (Shuffle → Telegram Approve / Deny).

Model-agnostic by design: the same prompts must work with Claude or with a local
model on SOC-SRV's GPU.
