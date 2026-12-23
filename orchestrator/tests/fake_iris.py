#!/usr/bin/env python3
"""A tiny stand-in for the DFIR-IRIS 2.4 API, for testing iris_triage.py.

Serves the FAKE fixture alerts (tools/sanitizer/tests/fixtures) as IRIS alerts
the way custom-iris.py creates them, and keeps comments in memory.
  fake_iris.py [port]      (default 18443, plain HTTP, any API key)
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

FIX = Path(__file__).resolve().parents[2] / "tools/sanitizer/tests/fixtures/alerts.fixture.jsonl"
ALERTS = {}
for i, line in enumerate(l for l in FIX.read_text().splitlines() if l.strip()):
    w = json.loads(line)
    aid = 600 + i
    ALERTS[aid] = {"alert_id": aid, "alert_title": f"[{w['agent']['name']}] {w['rule']['description']}",
                   "alert_source": "Wazuh", "alert_source_ref": w.get("id", ""),
                   "alert_source_event_time": w["timestamp"], "alert_status_id": 2,
                   "alert_source_content": w}
COMMENTS = {aid: [] for aid in ALERTS}
HOOKS = []


class H(BaseHTTPRequestHandler):
    def _send(self, data, status="success", code=200):
        body = json.dumps({"status": status, "message": "", "data": data}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        parts = u.path.strip("/").split("/")
        if u.path == "/alerts/filter":
            q = parse_qs(u.query)
            page, per = int(q.get("page", ["1"])[0]), int(q.get("per_page", ["10"])[0])
            ids = sorted(ALERTS, reverse=True)[(page - 1) * per: page * per]
            return self._send({"total": len(ALERTS), "alerts": [ALERTS[i] for i in ids]})
        if len(parts) == 2 and parts[0] == "alerts" and int(parts[1]) in ALERTS:
            return self._send(ALERTS[int(parts[1])])
        if len(parts) == 4 and parts[2:] == ["comments", "list"]:
            return self._send(COMMENTS.get(int(parts[1]), []))
        if u.path == "/_comments":  # test helper
            return self._send(COMMENTS)
        if u.path == "/_hooks":  # test helper: what the Shuffle webhook received
            return self._send(HOOKS)
        self._send(None, "error", 404)

    def do_POST(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        if len(parts) == 4 and parts[2:] == ["comments", "add"] and int(parts[1]) in ALERTS:
            COMMENTS[int(parts[1])].append({"comment_text": body["comment_text"]})
            return self._send({"ok": True})
        if parts == ["_hook"]:  # stands in for the Shuffle webhook
            HOOKS.append(body)
            return self._send({"ok": True})
        if len(parts) == 2 and parts[0] == "_add":  # test helper: a new alert arrives
            src = ALERTS[int(parts[1])]
            aid = max(ALERTS) + 1
            ALERTS[aid] = dict(src, alert_id=aid)
            COMMENTS[aid] = []
            return self._send({"alert_id": aid})
        self._send(None, "error", 404)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 18443), H).serve_forever()
