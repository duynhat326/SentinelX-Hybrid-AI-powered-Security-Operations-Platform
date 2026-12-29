#!/usr/bin/env python3
"""Replay auditd logs and web access logs into a running SentinelX. Standard library only.

    export SENTINELX_API_KEY=...
    python3 -I lab/linux_replay.py [--auditd audit.log ...] [--access access.log ...] [--host NAME] [--url URL]
auditd records are grouped by event serial and only events with an EXECVE record are sent. --host supplies node= for auditd
logs written without name_format, and the leading host field for plain combined access logs.
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter

LIMIT = 16384
_SERIAL = re.compile(r"\bmsg=audit\((\d{1,11}\.\d{1,6}:\d{1,20})\)")
_NODE = re.compile(r"(?:^|\s)node=(\S+)")


def group(lines, host: str | None = None) -> list[str]:
    events: dict[tuple[str, str], list[str]] = {}
    for line in lines:
        line = line.rstrip("\r\n")
        serial = _SERIAL.search(line)
        if not serial:
            continue
        node = _NODE.search(line)
        if not node and host:
            line = f"node={host} {line}"
        events.setdefault((node[1] if node else host or "", serial[1]), []).append(line)
    payloads = []
    for records in events.values():
        if not any("type=EXECVE " in r for r in records):
            continue
        payload = "\n".join(records)
        if len(payload) > LIMIT:
            payload = "\n".join(r for r in records if "type=SYSCALL " in r or "type=EXECVE " in r or "type=CWD " in r)
        payloads.append(payload)
    return payloads


def bodies(auditd_lines, access_lines, host: str | None = None) -> list[dict]:
    out = [{"source": "linux_auditd", "payload": p} for p in group(auditd_lines, host)]
    for line in access_lines:
        if line := line.strip():
            out.append({"source": "web_access", "payload": f"{host} {line}" if host else line})
    return out


def replay(items: list[dict], send) -> dict:
    counts: Counter = Counter()
    reasons: Counter = Counter()
    alerts: dict[str, str] = {}
    for body in items:
        if len(body["payload"]) > LIMIT:
            counts["skipped"] += 1
            reasons["payload too long"] += 1
            continue
        status, reply = send(body)
        while status == 429:
            time.sleep(5)
            status, reply = send(body)
        if status != 200:
            counts["rejected"] += 1
            reasons[f"HTTP {status}: {str(reply.get('detail'))[:120]}"] += 1
        elif reply["duplicate"]:
            counts["duplicate"] += 1
        else:
            counts["accepted"] += 1
            alerts.update({a["id"]: a["rule_id"] for a in reply["alerts"]})
    return {"records": len(items), **counts, "reasons": dict(reasons),
            "alerts_per_rule": dict(sorted(Counter(alerts.values()).items()))}


def post(url: str, key: str, body: dict) -> tuple[int, dict]:
    req = urllib.request.Request(url + "/api/v1/events", data=json.dumps(body).encode(),
                                 headers={"X-API-Key": key, "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def read(paths: list[str]) -> list[str]:
    lines = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines += f.read().split("\n")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--auditd", nargs="+", default=[])
    ap.add_argument("--access", nargs="+", default=[])
    ap.add_argument("--host")
    ap.add_argument("--url", default="http://localhost:8000")
    a = ap.parse_args()
    key = os.environ.get("SENTINELX_API_KEY")
    if not key or not (a.auditd or a.access):
        print("Set SENTINELX_API_KEY and pass --auditd or --access.", file=sys.stderr)
        return 2
    items = bodies(read(a.auditd), read(a.access), a.host)
    print(json.dumps(replay(items, lambda body: post(a.url, key, body)), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
