# soc-agents: rules for Claude Code

This repo is a 7-agent SOC. Read [README.md](README.md) first.

## Privacy (hard rules)

- Never read, open, `cat`, `grep` or copy anything in `~/.soc-agents/` (raw logs, `assets.json`, `mapping.json`).
- Never run `sanitize.py restore`, and never try to reverse a placeholder (`USER_01`, `IP_LAB_03`, `HOST_02`, `REDACTED_01`…).
- Only read alerts that went through `tools/sanitizer/sanitize.py sanitize`. If you're given a file that looks raw (private IPs, real usernames, MACs), stop and ask Raul to sanitize it.
- Never write a real IP, hostname, username, domain or MAC into the repo. Use the placeholders and the aliases in `env/`.
- The pre-commit hook (`.githooks/pre-commit`) runs the leak check. Never bypass it with `--no-verify`.

## Commits

- Every commit is GPG-signed with Raul's key (his global git config does this). If signing fails, stop and ask; never commit unsigned.
- Don't push or add a remote unless Raul asks.

## Running an agent (Phase 1, manual)

Use `tools/run-agent.py <role> <sanitized-input>` to build the prompt, or load
`agents/<role>/system-prompt.md` + `playbook.md` + `env/` + `sops/` as the system
prompt and give the sanitized alert as the user message. Every agent output ends
with a `[HANDOFF_STATE]` block; check it with `tools/handoff/validate.py`.
