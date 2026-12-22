#!/usr/bin/env python3
"""
Build an agent's prompt from the repo and run it, or print it.

  run-agent.py tier1-triage test-cases/tier1/TC-001-spray-success/input.json
  run-agent.py tier1-triage INPUT --incident IRIS-ALERT-621 --context more.md
  run-agent.py tier1-triage INPUT --backend ollama --model <local model> -o out.md

Backends
  prompt   (default) print the system prompt and the user message, to paste into
           Claude (a Project, claude.ai, or Claude Code) or any other chat
  ollama   send it to the lab's Ollama server (default https://llm.lab, qwen3:8b, 16k context)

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
sys.path.insert(0, str(ROOT / "tools" / "handoff"))
import sanitize  # noqa: E402
import policy  # noqa: E402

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


def build_user_text(text: str, lang: str, incident: str, contexts=()) -> str:
    """contexts: (name, text) pairs."""
    msg = [f"Triage the alert below.\n\nIncident_ID: {incident}\n"]
    for name, ctext in contexts:
        msg.append(f"\n<context path=\"{name}\">\n{ctext}\n</context>\n")
    msg.append(f"\nAlert (sanitized):\n```{lang}\n{text.strip()}\n```\n")
    msg.append("\nFollow the output format and do the final checks (severity adjustments, "
               "gate) before the [HANDOFF_STATE] block.\n")
    return "".join(msg)


def build_user(inp: Path, incident: str, contexts) -> str:
    lang = "json" if inp.suffix in (".json", ".jsonl") else "text"
    return build_user_text(inp.read_text(), lang, incident, [(c, Path(c).read_text()) for c in contexts])


class ContextFull(RuntimeError):
    pass


def run_ollama(system: str, user: str, model: str, host: str, num_ctx: int, think: bool) -> str:
    """Call Ollama's /api/chat. Reports token counts on stderr, and refuses to
    return an answer if the prompt filled the context window (Ollama truncates
    silently)."""
    body = json.dumps({
        "model": model, "stream": False, "think": think, "keep_alive": "30m",
        "options": {"temperature": 0.1, "num_ctx": num_ctx},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
    }).encode()
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=1800) as r:
        resp = json.loads(r.read())
    pin, pout = resp.get("prompt_eval_count", 0), resp.get("eval_count", 0)
    secs = resp.get("total_duration", 0) / 1e9
    tps = pout / (resp.get("eval_duration", 1) / 1e9) if resp.get("eval_duration") else 0
    print(f"ollama: {model}, num_ctx {num_ctx}, prompt {pin} tok, output {pout} tok, "
          f"{tps:.0f} tok/s, {secs:.0f}s total, done_reason {resp.get('done_reason')}", file=sys.stderr)
    if pin + pout >= num_ctx - 8:
        raise ContextFull(f"context window full ({pin}+{pout} of {num_ctx}): the prompt or answer "
                         "was cut. Raise --num-ctx.")
    content = resp["message"].get("content", "")
    # Some models put their reasoning inline; drop it so the report ends with the handoff block
    if "</think>" in content:
        content = content.split("</think>", 1)[1].lstrip()
    return content


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("role", help="folder name under agents/, e.g. tier1-triage")
    ap.add_argument("input", help="sanitized alert file")
    ap.add_argument("--incident", default="PENDING", help="IRIS ID (IRIS-123, IRIS-ALERT-621, TEST-…)")
    ap.add_argument("--context", action="append", default=[], help="extra sanitized context file (repeatable)")
    ap.add_argument("--backend", choices=["prompt", "ollama"], default="prompt")
    ap.add_argument("--model", default=os.environ.get("SOC_LLM_MODEL", "qwen3:8b"), help="Ollama model (or $SOC_LLM_MODEL)")
    ap.add_argument("--host", default=os.environ.get("OLLAMA_HOST", "https://llm.lab"))
    ap.add_argument("--num-ctx", type=int, default=int(os.environ.get("SOC_LLM_NUM_CTX", "16384")),
                    help="context window for Ollama (default 16384)")
    ap.add_argument("--think", action="store_true", help="let a reasoning model think first (slower)")
    ap.add_argument("--no-policy", action="store_true",
                    help="keep the model's own gate and routing (default: tools/handoff/policy.py sets them)")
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
        try:
            out = run_ollama(system, user, a.model, a.host, a.num_ctx, a.think)
        except ContextFull as e:
            sys.exit(str(e))
        if not a.no_policy:
            out, changes = policy.apply(out)
            for c in changes:
                print(f"policy: {c}", file=sys.stderr)
    if a.output:
        Path(a.output).write_text(out)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
