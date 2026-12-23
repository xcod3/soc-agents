#!/usr/bin/env python3
"""
IRIS auto-triage: the Tier 1 agent on every new DFIR-IRIS alert, on the local LLM.

Runs on SOC-SRV, next to IRIS and Ollama. For each new alert that came from
Wazuh, it:

  1. takes the original Wazuh alert IRIS stored (alert_source_content)
  2. sanitizes it with the lab's assets file, so the model sees the same
     vocabulary as the env/ docs (DC01, IP_TRUSTED_07, USER_04 ...)
  3. runs the Tier 1 prompt on Ollama, applies the routing policy, validates
     the handoff block
  4. puts the real values back and posts the report as a comment on the alert

It is notify-only: it reads alerts and adds comments. It never changes an
alert's status, owner or severity, never merges or escalates, never deletes.
Nothing leaves the server.

Configuration comes from the environment (see orchestrator/iris-triage.env.example):

  IRIS_URL          https://127.0.0.1:8443
  IRIS_API_KEY      API key of a dedicated IRIS user with alerts read + write only
  IRIS_VERIFY_TLS   false for IRIS's self-signed certificate on localhost
  OLLAMA_URL        http://127.0.0.1:11434
  SOC_LLM_MODEL     qwen3:8b
  SOC_LLM_NUM_CTX   16384
  SOC_AGENTS_HOME   folder with assets.json and the server's mapping.json
  STATE_FILE        where the last triaged alert ID is kept
  POLL_SECONDS      60
  MAX_PER_POLL      10      at most this many alerts per poll (the rest wait)
  SHUFFLE_WEBHOOK_URL       optional: Shuffle webhook that forwards notices to Telegram
  NOTIFY_ON         approval  "approval": only alerts that need your decision;
                              "high": those plus every High or Critical
  IRIS_PUBLIC_URL   https://iris.lab   for the link in the notice

Notices leave the lab (Telegram), so they only carry sanitized values
(DC01, IP_TRUSTED_07, USER_04) plus the IRIS link; the details are in IRIS.

  iris_triage.py                 run forever (the systemd service)
  iris_triage.py --once          one poll, then exit
  iris_triage.py --alert 621     triage one alert by ID, even an old one
  iris_triage.py --dry-run ...   print the comment instead of posting it
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import ssl
import sys
import time
import traceback
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "sanitizer"))
sys.path.insert(0, str(ROOT / "tools" / "handoff"))
import policy  # noqa: E402
import sanitize  # noqa: E402
import validate  # noqa: E402

_spec = importlib.util.spec_from_file_location("run_agent", ROOT / "tools" / "run-agent.py")
run_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_agent)  # type: ignore[union-attr]

MARKER = "[soc-agents:tier1]"
ROLE = "tier1-triage"


def log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


# ---------------------------------------------------------------- IRIS API
class Iris:
    def __init__(self, url: str, key: str, verify: bool):
        self.url = url.rstrip("/")
        self.key = key
        self.ctx = ssl.create_default_context()
        if not verify:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def _call(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,
              body: Optional[Dict[str, Any]] = None) -> Any:
        url = self.url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
            resp = json.loads(r.read())
        if resp.get("status") != "success":
            raise RuntimeError(f"IRIS {path}: {resp.get('message')}")
        return resp.get("data")

    def recent_alerts(self, page: int, per_page: int = 50) -> List[Dict[str, Any]]:
        data = self._call("GET", "/alerts/filter", {"page": page, "per_page": per_page,
                                                    "sort": "desc", "alert_source": "Wazuh"})
        return data.get("alerts", []) if data else []

    def alert(self, alert_id: int) -> Dict[str, Any]:
        return self._call("GET", f"/alerts/{alert_id}")

    def comments(self, alert_id: int) -> List[Dict[str, Any]]:
        return self._call("GET", f"/alerts/{alert_id}/comments/list") or []

    def add_comment(self, alert_id: int, text: str) -> None:
        self._call("POST", f"/alerts/{alert_id}/comments/add", body={"comment_text": text})


# ---------------------------------------------------------------- state
class State:
    def __init__(self, path: Path):
        self.path = path
        self.last_id: Optional[int] = None
        if path.exists():
            self.last_id = json.loads(path.read_text()).get("last_id")

    def save(self, last_id: int) -> None:
        self.last_id = last_id
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"last_id": last_id}))
        os.replace(tmp, self.path)


# ---------------------------------------------------------------- triage
def restore(text: str, mapping: "sanitize.Mapping") -> str:
    rx = sanitize._boundary_alternation(mapping.reverse.keys())
    if rx is None:
        return text
    lookup = {k.lower(): v for k, v in mapping.reverse.items()}
    return rx.sub(lambda m: lookup.get(m.group(0).lower(), m.group(0)), text)


def triage(alert: Dict[str, Any], cfg: argparse.Namespace):
    """Return (IRIS comment with real values, sanitized notice or None)."""
    alert_id = alert["alert_id"]
    wazuh = alert.get("alert_source_content")
    if isinstance(wazuh, str):
        try:
            wazuh = json.loads(wazuh)
        except ValueError:
            pass
    if not wazuh:
        raise RuntimeError("alert has no alert_source_content (not from custom-iris.py?)")

    home = Path(cfg.home)
    mapping = sanitize.Mapping(home / "mapping.json")
    s = sanitize.Sanitizer(sanitize.Assets.load(home / "assets.json"), mapping)
    clean = s.sanitize_docs([wazuh])[0]
    mapping.save()

    system = run_agent.build_system(ROLE)
    user = run_agent.build_user_text(json.dumps(clean, indent=2), "json", f"IRIS-ALERT-{alert_id}")
    t0 = time.time()
    report = run_agent.run_ollama(system, user, cfg.model, cfg.ollama, cfg.num_ctx, False)
    secs = time.time() - t0
    report, changes = policy.apply(report)

    data, errors = validate.parse(report)
    errors += validate.check(data) if data else []
    rep = validate.report_fields(report)
    head = (f"{MARKER} **Tier 1 triage** by {cfg.model} (local), {secs:.0f}s: "
            f"**{rep.get('disposition') or '?'}**, severity **{data.get('Severity', '?')}**, "
            f"next: **{data.get('Next_Agent', '?')}**")
    if data.get("Requires_Human_Approval") == "YES":
        head += f"\n\n⚠️ **Needs your approval:** {data.get('Approval_Reason')}"
    if errors:
        head += "\n\n_Handoff block has problems: " + "; ".join(errors) + "_"
    head += ("\n\n_AI-generated, notify-only: nothing was changed. Check the evidence "
             "before acting._\n\n---\n\n")
    log(f"alert {alert_id}: {rep.get('disposition')}, {data.get('Severity')}, "
        f"next {data.get('Next_Agent')}, policy changes {len(changes)}, valid {not errors}")
    return restore(head + report, mapping), notice(alert_id, clean, data, rep, cfg)


def notice(alert_id: int, clean: Dict[str, Any], d: Dict[str, Any], rep: Dict[str, Any],
           cfg: argparse.Namespace) -> Optional[Dict[str, Any]]:
    """The Telegram notice, built only from sanitized values. None if not needed."""
    needs = d.get("Requires_Human_Approval") == "YES"
    high = d.get("Severity") in ("High", "Critical")
    if not (needs or (cfg.notify_on == "high" and high)):
        return None
    rule = clean.get("rule", {})
    host = clean.get("agent", {}).get("name", "?")
    lines = [("⚠️ SOC approval needed" if needs else "🔶 SOC alert") + f": IRIS alert #{alert_id}",
             f"Rule {rule.get('id')} (level {rule.get('level')}) on {host}: {rule.get('description', '')}",
             f"Tier 1: {rep.get('disposition') or '?'}, {d.get('Severity')} "
             f"(confidence {d.get('Confidence')})"]
    if needs:
        lines.append(f"Decision: {d.get('Approval_Reason')}")
    lines += [f"• {b}" for b in d.get("Actionable_Summary", [])[:3]]
    lines.append(f"{cfg.iris_public.rstrip('/')}/alerts?alert_ids={alert_id}")
    text = "\n".join(lines)[:3500]
    return {"alert_id": alert_id, "needs_approval": needs, "severity": d.get("Severity"),
            "disposition": rep.get("disposition"), "next_agent": d.get("Next_Agent"),
            "approval_reason": d.get("Approval_Reason"), "rule_id": rule.get("id"), "host": host,
            "text": text,
            # the same text, escaped for pasting inside a JSON string in Shuffle's HTTP body
            "text_json": json.dumps(text, ensure_ascii=False)[1:-1]}


def send_notice(n: Dict[str, Any], cfg: argparse.Namespace) -> None:
    req = urllib.request.Request(cfg.webhook, data=json.dumps(n).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    ctx = ssl.create_default_context()
    if cfg.webhook.startswith("https://127.0.0.1") or cfg.webhook.startswith("https://localhost"):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
        r.read()


def handle(iris: Iris, alert_id: int, cfg: argparse.Namespace) -> None:
    if not cfg.dry_run and any(MARKER in (c.get("comment_text") or "") for c in iris.comments(alert_id)):
        log(f"alert {alert_id}: already triaged, skipped")
        return
    comment, n = triage(iris.alert(alert_id), cfg)
    if cfg.dry_run:
        print(comment)
        if n:
            print("\n--- notice that would go to Shuffle ---\n" + n["text"])
        return
    iris.add_comment(alert_id, comment)
    log(f"alert {alert_id}: comment posted")
    if n and cfg.webhook:
        try:
            send_notice(n, cfg)
            log(f"alert {alert_id}: notice sent to Shuffle")
        except Exception as e:  # noqa: BLE001
            log(f"alert {alert_id}: notice failed: {e}")


def poll(iris: Iris, state: State, cfg: argparse.Namespace) -> None:
    new: List[int] = []
    newest = state.last_id
    for page in range(1, 6):
        alerts = iris.recent_alerts(page)
        ids = [a["alert_id"] for a in alerts]
        if not ids:
            break
        newest = max([newest or 0] + ids)
        if state.last_id is None:
            break  # first start: begin from now, don't triage the backlog
        new += [i for i in ids if i > state.last_id]
        if min(ids) <= state.last_id:
            break
    if state.last_id is None:
        log(f"first start: watermark set to alert {newest}; use --alert <id> for older ones")
        if newest is not None and not cfg.dry_run:
            state.save(newest)
        return
    done = state.last_id
    for alert_id in sorted(set(new))[: cfg.max_per_poll]:
        try:
            handle(iris, alert_id, cfg)
        except Exception as e:  # noqa: BLE001
            log(f"alert {alert_id}: triage failed: {e}")
            if cfg.debug:
                traceback.print_exc()
        done = alert_id  # a failed alert isn't retried forever
        if not cfg.dry_run:
            state.save(done)


def main() -> int:
    env = os.environ.get
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--once", action="store_true", help="poll once and exit")
    ap.add_argument("--alert", type=int, action="append", default=[], help="triage this alert ID (repeatable)")
    ap.add_argument("--dry-run", action="store_true", help="print comments instead of posting them")
    ap.add_argument("--debug", action="store_true")
    a = ap.parse_args()
    a.iris = env("IRIS_URL", "https://127.0.0.1:8443")
    a.key = env("IRIS_API_KEY", "")
    a.verify = env("IRIS_VERIFY_TLS", "false").lower() == "true"
    a.ollama = env("OLLAMA_URL", "http://127.0.0.1:11434")
    a.model = env("SOC_LLM_MODEL", "qwen3:8b")
    a.num_ctx = int(env("SOC_LLM_NUM_CTX", "16384"))
    a.home = env("SOC_AGENTS_HOME", "/etc/soc-agents")
    a.max_per_poll = int(env("MAX_PER_POLL", "10"))
    a.webhook = env("SHUFFLE_WEBHOOK_URL", "")
    a.notify_on = env("NOTIFY_ON", "approval").lower()
    a.iris_public = env("IRIS_PUBLIC_URL", "https://iris.lab")
    poll_s = int(env("POLL_SECONDS", "60"))
    state = State(Path(env("STATE_FILE", "/var/lib/soc-agents/iris-triage.json")))
    if not a.key:
        sys.exit("IRIS_API_KEY is not set")
    if not (Path(a.home) / "assets.json").exists():
        log(f"warning: no {a.home}/assets.json, so known hosts and zones won't get their aliases")
    iris = Iris(a.iris, a.key, a.verify)

    if a.alert:
        for i in a.alert:
            handle(iris, i, a)
        return 0
    log(f"watching {a.iris} every {poll_s}s with {a.model} (num_ctx {a.num_ctx}), last alert {state.last_id}, "
        f"notices: {'to Shuffle on ' + a.notify_on if a.webhook else 'off'}")
    while True:
        try:
            poll(iris, state, a)
        except Exception as e:  # noqa: BLE001
            log(f"poll failed: {e}")
        if a.once:
            return 0
        time.sleep(poll_s)


if __name__ == "__main__":
    sys.exit(main())
