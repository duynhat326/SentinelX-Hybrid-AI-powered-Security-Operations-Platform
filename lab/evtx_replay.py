#!/usr/bin/env python3
"""Replay Sysmon JSONL exports into a running SentinelX and optionally score the result against labels. Standard library only.

    export SENTINELX_API_KEY=...
    python3 -I lab/evtx_replay.py sysmon.jsonl [...] [--host NAME] [--url URL] [--labels labels.json --report report.json]
Records look like {"EventID", "TimeCreated", "Data": {...}, "Computer"?}. --host is used for records with no Computer.
A label is {"id", "host", "technique", "description", "match": {field: substring}}; fields come from Data, plus EventID.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import Counter

SUPPORTED = {1, 3, 11, 12, 13}


def convert(record: dict, host: str | None = None) -> tuple[dict | None, str | None]:
    """(API body, None), or (None, why the record cannot be sent)."""
    try:
        eid = int(record["EventID"])
        data = dict(record["Data"])
    except (KeyError, TypeError, ValueError):
        return None, "malformed record"
    if eid not in SUPPORTED:
        return None, "unsupported EventID"
    computer = record.get("Computer") or host
    if not computer:
        return None, "no host name"
    data.setdefault("UtcTime", record.get("TimeCreated"))
    data.update(EventID=eid, Computer=computer)
    return {"source": "sysmon", "payload": json.dumps(data)}, None


def post(url: str, key: str, body: dict) -> tuple[int, dict]:
    req = urllib.request.Request(url + "/api/v1/events", data=json.dumps(body).encode(),
                                 headers={"X-API-Key": key, "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def replay(records: list[dict], send, host: str | None = None) -> dict:
    """send(body) -> (status, json). Returns counts, per-record event ids and alerts with their evidence."""
    counts: Counter = Counter()
    reasons: Counter = Counter()
    alerts: dict[str, dict] = {}
    seen: dict[str, str | None] = {}
    results = []
    for record in records:
        body, why = convert(record, host)
        if body is None:
            counts["skipped"] += 1
            reasons[why] += 1
            results.append((record, None))
            continue
        status, reply = send(body)
        while status == 429:
            time.sleep(5)
            status, reply = send(body)
        event_id = None
        if status != 200:
            counts["rejected"] += 1
            reasons[f"HTTP {status}: {str(reply.get('detail'))[:120]}"] += 1
        elif reply["duplicate"]:
            counts["duplicate"] += 1
            event_id = seen.get(body["payload"])
        else:
            counts["accepted"] += 1
            event_id = seen[body["payload"]] = reply["event_id"]
            for a in reply["alerts"]:
                alert = alerts.setdefault(a["id"], {"rule_id": a["rule_id"], "events": set()})
                alert["events"].update(a["evidence_event_ids"])
        results.append((record, event_id))
    return {"counts": counts, "reasons": reasons, "alerts": alerts, "results": results}


def matches(label: dict, record: dict, host: str | None = None) -> bool:
    if str(label["host"]).lower() != str(record.get("Computer") or host).lower() or not label["match"]:
        return False
    for field, want in label["match"].items():
        if field == "EventID":
            if str(record.get("EventID")) != str(want):
                return False
        elif str(want).lower() not in str((record.get("Data") or {}).get(field) or "").lower():
            return False
    return True


def score(labels: list[dict], outcome: dict, host: str | None = None) -> dict:
    rows, labelled_events = [], set()
    for label in labels:
        hits = [(r, i) for r, i in outcome["results"] if matches(label, r, host)]
        ids = {i for _, i in hits if i}
        labelled_events |= ids
        fired = sorted({a["rule_id"] for a in outcome["alerts"].values() if a["events"] & ids})
        rows.append({"id": label["id"], "technique": label["technique"], "description": label["description"],
                     "records": len(hits), "ingested": bool(ids), "detected": bool(fired), "rules": fired})
    unmatched = Counter(a["rule_id"] for a in outcome["alerts"].values() if not a["events"] & labelled_events)
    return {"labels": rows, "total": len(rows), "ingested": sum(r["ingested"] for r in rows),
            "detected": sum(r["detected"] for r in rows), "unlabelled_alerts": dict(sorted(unmatched.items()))}


def load(paths: list[str]) -> list[dict]:
    records = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            records += [json.loads(line) for line in f if line.strip()]
    return sorted(records, key=lambda r: str((r.get("Data") or {}).get("UtcTime") or r.get("TimeCreated")))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("files", nargs="+")
    ap.add_argument("--host")
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--labels")
    ap.add_argument("--report")
    a = ap.parse_args()
    key = os.environ.get("SENTINELX_API_KEY")
    if not key:
        print("Set SENTINELX_API_KEY first.", file=sys.stderr)
        return 2
    records = load(a.files)
    outcome = replay(records, lambda body: post(a.url, key, body), a.host)
    summary = {"records": len(records), **outcome["counts"], "reasons": dict(outcome["reasons"]),
               "alerts_per_rule": dict(sorted(Counter(x["rule_id"] for x in outcome["alerts"].values()).items()))}
    print(json.dumps(summary, indent=2))
    if a.labels:
        with open(a.labels, encoding="utf-8") as f:
            result = score(json.load(f), outcome, a.host)
        print(json.dumps({k: v for k, v in result.items() if k != "labels"}, indent=2))
        if a.report:
            with open(a.report, "w", encoding="utf-8") as f:
                json.dump({**summary, **result}, f, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
