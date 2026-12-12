#!/usr/bin/env python3
"""
Build an agent's prompt from the repo and run it, or print it.

  run-agent.py tier1-triage test-cases/tier1/TC-001-spray-success/input.json
  run-agent.py tier1-triage INPUT --incident IRIS-ALERT-621 --context more.md
  run-agent.py tier1-triage INPUT --backend ollama --model <local model> -o out.md

Backends
  prompt   (default) print the system prompt and the user message, to paste into
           Claude (a Project, claude.ai, or Claude Code) or any other chat
  ollama   send it to a local Ollama server (default http://localhost:11434)

In Claude Code you can also use the /triage command, which runs the same
prompt files through the tier1-triage subagent.

The input must already be sanitized: this script runs the leak check on it
first and refuses to continue if it finds a private IP, MAC, e-mail or a real
value from ~/.soc-agents.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "sanitizer"))
import sanitize  # noqa: E402

SHARED = [
    "sops/severity-matrix.md", "sops/hitl-gates.md", "sops/lab-exercises.md",
    "env/README.md", "env/network.md", "env/assets.md", "env/telemetry.md",
]


def build_system(role: str) -> str:
    d = ROOT / "agents" / role
    if not (d / "system-prompt.md").exists():
        sys.exit(f"unknown role: {role} (see agents/)")
    parts = [(d / "system-prompt.md").read_text(), "\n---\n# Reference material\n"]
    for rel in [f"agents/{role}/playbook.md"] + SHARED + ["test-cases/exercises.md"]:
        p = ROOT / rel
        if p.exists():
            parts.append(f"\n<file path=\"{rel}\">\n{p.read_text()}\n</file>\n")
    return "".join(parts)


def leak_check(paths) -> bool:
    rc = sanitize.main(["check", *[str(p) for p in paths]])
    return rc == 0


def build_user(inp: Path, incident: str, contexts) -> str:
    text = inp.read_text()
    lang = "json" if inp.suffix in (".json", ".jsonl") else "text"
    msg = [f"Triage the alert below.\n\nIncident_ID: {incident}\n"]
    for c in contexts:
        msg.append(f"\n<context path=\"{c}\">\n{Path(c).read_text()}\n</context>\n")
    msg.append(f"\nAlert (sanitized):\n```{lang}\n{text.strip()}\n```\n")
    return "".join(msg)


def run_ollama(system: str, user: str, model: str, host: str) -> str:
    body = json.dumps({
        "model": model, "stream": False,
        "options": {"temperature": 0.1, "num_ctx": 16384},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
    }).encode()
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())["message"]["content"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("role", help="folder name under agents/, e.g. tier1-triage")
    ap.add_argument("input", help="sanitized alert file")
    ap.add_argument("--incident", default="PENDING", help="IRIS ID (IRIS-123, IRIS-ALERT-621, TEST-…)")
    ap.add_argument("--context", action="append", default=[], help="extra sanitized context file (repeatable)")
    ap.add_argument("--backend", choices=["prompt", "ollama"], default="prompt")
    ap.add_argument("--model", default=os.environ.get("SOC_LLM_MODEL"), help="Ollama model (or $SOC_LLM_MODEL)")
    ap.add_argument("--host", default=os.environ.get("OLLAMA_HOST", "http://localhost:11434"))
    ap.add_argument("-o", "--output", help="write the agent's answer here")
    a = ap.parse_args()

    inp = Path(a.input)
    if not leak_check([inp, *a.context]):
        print("refusing: the input doesn't look sanitized. Run tools/sanitizer/sanitize.py first.",
              file=sys.stderr)
        return 2
    system, user = build_system(a.role), build_user(inp, a.incident, a.context)

    if a.backend == "prompt":
        out = f"=== SYSTEM PROMPT ===\n{system}\n\n=== USER MESSAGE ===\n{user}"
        print(f"prompt size: about {len(system + user) // 4} tokens", file=sys.stderr)
    else:
        if not a.model:
            ap.error("--backend ollama needs --model (or $SOC_LLM_MODEL)")
        out = run_ollama(system, user, a.model, a.host)
    if a.output:
        Path(a.output).write_text(out)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
