#!/usr/bin/env python3
"""Splunk alert action script: enrich an alert and create an incident record.

Reads the Splunk alert payload (JSON) from stdin.

Environment:
  INCIDENT_DIR          output folder (default: incidents)
  IP_FIELD              result field holding the IP (default: src_ip)
  KNOWN_BAD_FILE        text file, one IP per line (default: known_bad_ips.txt)
  INCIDENT_WEBHOOK_URL  optional Slack-compatible webhook for a short message
"""
import ipaddress
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone


def load_known_bad(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return {ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def first_result(payload):
    result = payload.get("result")
    if isinstance(result, dict) and result:
        return result
    return {}


def build_incident(payload, known_bad, ip_field="src_ip"):
    result = first_result(payload)
    ip = result.get(ip_field, "")
    try:
        ipaddress.ip_address(ip)
        valid_ip = True
    except ValueError:
        valid_ip = False
    incident = {
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "alert": payload.get("search_name", "unknown"),
        "sid": payload.get("sid", ""),
        "link": payload.get("results_link", ""),
        "result": result,
        "ip": ip if valid_ip else None,
        "known_bad": bool(valid_ip and ip in known_bad),
    }
    incident["severity"] = "high" if incident["known_bad"] else "medium"
    return incident


def write_incident(incident, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    safe = "".join(c if c.isalnum() else "_" for c in incident["alert"])[:40]
    path = os.path.join(out_dir, f"{stamp}_{safe}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(incident, fh, indent=2)
    return path


def notify(incident, url):
    text = f"[{incident['severity']}] {incident['alert']} ip={incident['ip']} known_bad={incident['known_bad']}"
    req = urllib.request.Request(url, data=json.dumps({"text": text}).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10):
        pass


def main():
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        print("ERROR: stdin is not valid JSON", file=sys.stderr)
        return 2
    known_bad = load_known_bad(os.environ.get("KNOWN_BAD_FILE", "known_bad_ips.txt"))
    incident = build_incident(payload, known_bad, os.environ.get("IP_FIELD", "src_ip"))
    path = write_incident(incident, os.environ.get("INCIDENT_DIR", "incidents"))
    print(f"INFO incident written: {path}", file=sys.stderr)  # Splunk logs alert action stderr
    url = os.environ.get("INCIDENT_WEBHOOK_URL")
    if url:
        try:
            notify(incident, url)
        except Exception as exc:
            print(f"WARN webhook failed: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
