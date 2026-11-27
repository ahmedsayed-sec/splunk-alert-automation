# splunk-alert-automation

Examples for automating what happens **after** a Splunk alert fires: a scripted alert action, a webhook receiver that creates a ticket, and saved search definitions for `savedsearches.conf`. It is aimed at an analyst learning how alert actions work, and it can be run in a lab.

| File | Purpose |
|------|---------|
| `alert_action_script.py` | Splunk alert action script. Reads the alert payload from stdin, enriches the source IP against a local list, writes a JSON incident record, and optionally posts to a webhook |
| `webhook_receiver.py` | Minimal HTTP receiver for Splunk's webhook alert action. Validates a shared secret and writes a ticket file |
| `savedsearches.conf.example` | Alerts with throttling, scheduling and action settings |
| `splunk_rest_example.py` | Runs a search and lists fired alerts using the Splunk REST API, with the token from the environment |
| `test_automation.py` | Unit tests for the parsing and validation logic |

Standard library only, Python 3.9+. No credentials are stored in any file: tokens and secrets come from environment variables.

## 1. Scripted alert action (`alert_action_script.py`)

Splunk "custom alert action" scripts receive a JSON payload on **stdin** when the alert runs with `sendalert`-style actions (payload fields: `search_name`, `result`, `results_file`, `results_link`, `configuration`, `sid`). This script:

1. Reads the payload and pulls the first result row.
2. Finds the IP field (`src_ip` by default, configurable).
3. Looks it up in `known_bad_ips.txt`.
4. Writes an incident record to the output directory.
5. Posts a short message to a webhook when `INCIDENT_WEBHOOK_URL` is set.

Test it without Splunk:

```bash
echo '{"search_name":"Brute force","sid":"1","result":{"src_ip":"203.0.113.45","user":"admin","count":"42"}}' \
  | python3 alert_action_script.py
cat incidents/*.json
```

To install on a real instance, place it under `$SPLUNK_HOME/etc/apps/<your_app>/bin/` and register the action in `alert_actions.conf`. See the Splunk documentation on creating custom alert actions.

## 2. Webhook receiver (`webhook_receiver.py`)

Splunk's built-in **Webhook** alert action POSTs JSON to a URL. This receiver accepts it, checks the `X-Webhook-Secret` header against `WEBHOOK_SECRET` (constant-time compare), and writes a ticket file.

```bash
export WEBHOOK_SECRET="long-random-value"
python3 webhook_receiver.py --port 8088
curl -X POST localhost:8088/alert -H "X-Webhook-Secret: $WEBHOOK_SECRET" -H 'Content-Type: application/json' \
  -d '{"search_name":"Test","result":{"host":"srv1"}}'
```

Note: the built-in Splunk webhook action does not add custom headers. If you use it, put the secret in the URL path or query string, or place a reverse proxy in front that adds the header, and always use HTTPS in real use. This script is a lab tool, not a hardened service.

## 3. Saved searches (`savedsearches.conf.example`)

Shows the settings that matter for noise control: `cron_schedule`, `dispatch.earliest_time`, `alert.suppress` with `alert.suppress.fields` and `alert.suppress.period`, severity, and the actions.

## 4. REST API example (`splunk_rest_example.py`)

```bash
export SPLUNK_URL="https://splunk.example.internal:8089"
export SPLUNK_TOKEN="..."     # a Splunk authentication token
python3 splunk_rest_example.py search 'index=_internal | head 5'
python3 splunk_rest_example.py alerts
```

Certificate verification is on by default. Set `SPLUNK_CA_FILE` for an internal CA. I did not disable verification in the example on purpose.

## Testing status

The payload parsing, IP lookup, secret check and ticket writing are covered by unit tests. The Splunk-side registration steps and REST calls follow Splunk's documentation, and I have not run them against a live Splunk instance, so verify field names in your environment.

MIT licensed.
