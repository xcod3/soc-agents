# Orchestrator

## IRIS auto-triage (running piece)

[`iris_triage.py`](iris_triage.py) runs on SOC-SRV. Every minute it picks up new
IRIS alerts that came from Wazuh, runs the **Tier 1 agent on the local model**
(Ollama, qwen3:8b), and posts the report as a **comment on the alert**.

```mermaid
flowchart LR
    W[Wazuh] -- "level ≥ 7, custom-iris.py" --> I[IRIS alert]
    I -- "/alerts/filter" --> T[iris_triage.py]
    T -- "sanitize with assets.json" --> T
    T -- "Tier 1 prompt" --> O[Ollama qwen3:8b]
    O --> T
    T -- "policy, validate, restore real values" --> T
    T -- "comment" --> I
```

- **Notify-only.** It reads alerts and adds comments. It never changes status, severity or owner, and never merges, escalates or deletes. Its IRIS user only has alert read and write rights.
- **Nothing leaves the server.** It sanitizes anyway, so the model sees the same names as `env/` (DC01, IP_TRUSTED_07, USER_04), then puts the real values back in the comment. The server's mapping (`/etc/soc-agents/mapping.json`) is separate from the Mac's.
- **First start** begins from the newest alert; older ones only with `--alert <id>`.
- **Each alert is triaged once:** the comment starts with `[soc-agents:tier1]`, and an alert that already has one is skipped.
- A comment that needs a human decision starts with "⚠️ Needs your approval", and (once set up below) a **Telegram notice** goes out through Shuffle.

### Install on SOC-SRV

1. **An IRIS user for the service.** In IRIS: *Advanced → Access control*.
   - *Groups* → add `soc-agents` with only the **alerts_read** and **alerts_write** permissions.
   - *Users* → add `soc-agents` (a service account, random password), put it in that group, and under *Customers* give it the default customer (the one Wazuh alerts use).
   - Open the user and copy its **API key**.

2. **Copy the repo to the server** (from the Mac; there's no Git remote yet):
   ```bash
   rsync -a --delete --exclude .git --exclude reports ~/GitHub/soc-agents/ <you>@<server>:/tmp/soc-agents/
   ```
   On the server:
   ```bash
   sudo useradd --system --home /var/lib/soc-agents --shell /usr/sbin/nologin socagents
   sudo mkdir -p /opt/soc-agents /etc/soc-agents /var/lib/soc-agents
   sudo rsync -a --delete /tmp/soc-agents/ /opt/soc-agents/ && rm -rf /tmp/soc-agents
   sudo chown -R root:root /opt/soc-agents
   ```

3. **Config and assets.**
   ```bash
   sudo cp /opt/soc-agents/orchestrator/iris-triage.env.example /etc/soc-agents/iris-triage.env
   sudo nano /etc/soc-agents/iris-triage.env        # paste the API key
   # the asset list: copy ~/.soc-agents/assets.json from the Mac to /etc/soc-agents/assets.json
   sudo chown -R socagents:socagents /etc/soc-agents /var/lib/soc-agents
   sudo chmod 700 /etc/soc-agents && sudo sh -c 'chmod 600 /etc/soc-agents/*'
   ```

4. **Try it before turning it on.** This triages one existing alert and prints the comment without posting it:
   ```bash
   sudo -u socagents bash -c 'set -a; . /etc/soc-agents/iris-triage.env; set +a; \
     python3 /opt/soc-agents/orchestrator/iris_triage.py --alert <an IRIS alert number> --dry-run'
   ```

5. **Turn it on.**
   ```bash
   sudo cp /opt/soc-agents/orchestrator/soc-agents-iris-triage.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now soc-agents-iris-triage
   journalctl -u soc-agents-iris-triage -f
   ```
   Then trigger a test alert (the `curl -A "BlackSun" http://www.example.com` from the build log). Within a minute or two, its IRIS alert should get a comment.

### Telegram notices through Shuffle

When an alert needs your decision (P1, or a permanent false positive), the
service posts a notice to a Shuffle webhook, and Shuffle sends it to Telegram.
The bot token stays in Shuffle. Notices leave the lab, so they carry **only
sanitized values** (DC01, IP_TRUSTED_07, USER_04) and a link to the IRIS alert,
where the real details are. With `NOTIFY_ON=high`, every High or Critical
triage also sends one.

1. **In Shuffle** (`https://shuffle.lab`): *Workflows → New*, name it `soc-agents notices`.
2. Add a **Webhook** trigger and start it. Copy its URL; use it with `127.0.0.1`, since the service runs on the same server: `http://127.0.0.1:3001/api/v1/hooks/webhook_…`
3. Copy the **Telegram HTTP POST** node from your Wazuh workflow (it already has the bot token in the URL) into this workflow, connect the trigger to it, and change only its body to:
   ```json
   {"chat_id": "<TELEGRAM_CHAT_ID>", "text": "$exec.text_json"}
   ```
   `text_json` is the notice already escaped for a JSON string, so quotes and line breaks can't break the body. Save.
4. **Test the workflow alone** from the server:
   ```bash
   curl -s -X POST '<webhook URL>' -H 'Content-Type: application/json' -d '{"text_json":"Test from soc-agents\\nsecond line"}'
   ```
   A two-line Telegram message should arrive.
5. **Point the service at it:** in `/etc/soc-agents/iris-triage.env` set `SHUFFLE_WEBHOOK_URL=<webhook URL>`, then `sudo systemctl restart soc-agents-iris-triage`. The log's first line says `notices: to Shuffle on approval`.

To see a notice without waiting for a real P1, run a dry run on an old Critical alert: `--alert <id> --dry-run` prints the notice under the comment.

**Updating:** re-run the rsync of step 2, then `sudo systemctl restart soc-agents-iris-triage`.

### Test without IRIS

`tests/fake_iris.py` serves the fake fixture alerts as an IRIS API on
`127.0.0.1:18443`. Point `IRIS_URL` at it to test the full loop with any Ollama.

## Phase 2 routing (not started)

The SOC Manager will route between agents from their `[HANDOFF_STATE]` blocks,
enforce the loop and hop limits, and pause at HITL gates (Shuffle → Telegram
Approve / Deny). The same prompts must work with Claude or the local model.
