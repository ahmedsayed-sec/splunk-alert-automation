#!/usr/bin/env python3
"""Small Splunk REST API client: run a search, list fired alerts.

  SPLUNK_URL      e.g. https://splunk.example.internal:8089
  SPLUNK_TOKEN    Splunk authentication token (Bearer)
  SPLUNK_CA_FILE  optional CA bundle for an internal CA
"""
import json
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request


def _ctx():
    ca = os.environ.get("SPLUNK_CA_FILE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def call(path, data=None):
    base = os.environ["SPLUNK_URL"].rstrip("/")
    headers = {"Authorization": f"Bearer {os.environ['SPLUNK_TOKEN']}"}
    body = urllib.parse.urlencode(data).encode() if data else None
    sep = "&" if "?" in path else "?"
    req = urllib.request.Request(f"{base}{path}{sep}output_mode=json", data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=60, context=_ctx()) as resp:
        return json.load(resp)


def run_search(spl, max_wait=120):
    if not spl.strip().startswith(("search", "|")):
        spl = "search " + spl
    sid = call("/services/search/jobs", {"search": spl})["sid"]
    deadline = time.time() + max_wait
    while time.time() < deadline:
        job = call(f"/services/search/jobs/{sid}")["entry"][0]["content"]
        if job.get("isDone"):
            return call(f"/services/search/jobs/{sid}/results?count=50")["results"]
        time.sleep(2)
    raise TimeoutError("search did not finish in time")


def fired_alerts():
    return [e["name"] for e in call("/services/alerts/fired_alerts")["entry"]]


def main(argv):
    if not os.environ.get("SPLUNK_URL") or not os.environ.get("SPLUNK_TOKEN"):
        print("Set SPLUNK_URL and SPLUNK_TOKEN.", file=sys.stderr)
        return 2
    if len(argv) >= 3 and argv[1] == "search":
        for row in run_search(argv[2]):
            print(json.dumps(row))
    elif len(argv) == 2 and argv[1] == "alerts":
        print("\n".join(fired_alerts()) or "no fired alerts")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
