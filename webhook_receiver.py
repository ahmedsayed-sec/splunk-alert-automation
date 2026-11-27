#!/usr/bin/env python3
"""Minimal webhook receiver for Splunk alerts (lab use).

Checks a shared secret, then writes the alert as a ticket JSON file.
  WEBHOOK_SECRET  required
  TICKET_DIR      default: tickets
"""
import argparse
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_BODY = 1024 * 256


def secret_ok(provided, expected):
    return bool(expected) and hmac.compare_digest((provided or "").encode(), expected.encode())


def make_ticket(payload, directory):
    os.makedirs(directory, exist_ok=True)
    number = len([f for f in os.listdir(directory) if f.endswith(".json")]) + 1
    ticket = {
        "id": f"TKT-{number:05d}",
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": str(payload.get("search_name", "Splunk alert"))[:200],
        "result": payload.get("result", {}),
        "link": payload.get("results_link", ""),
        "status": "open",
    }
    with open(os.path.join(directory, ticket["id"] + ".json"), "w", encoding="utf-8") as fh:
        json.dump(ticket, fh, indent=2)
    return ticket


class Handler(BaseHTTPRequestHandler):
    def _reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/alert":
            return self._reply(404, {"error": "not found"})
        if not secret_ok(self.headers.get("X-Webhook-Secret"), os.environ.get("WEBHOOK_SECRET", "")):
            return self._reply(401, {"error": "unauthorized"})
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > MAX_BODY:
            return self._reply(400, {"error": "bad body size"})
        try:
            payload = json.loads(self.rfile.read(length))
        except ValueError:
            return self._reply(400, {"error": "invalid json"})
        ticket = make_ticket(payload, os.environ.get("TICKET_DIR", "tickets"))
        self._reply(201, {"ticket": ticket["id"]})

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8088)
    args = p.parse_args()
    if not os.environ.get("WEBHOOK_SECRET"):
        print("Set WEBHOOK_SECRET first.", file=sys.stderr)
        return 2
    print(f"Listening on {args.host}:{args.port} (POST /alert)", file=sys.stderr)
    HTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
