#!/usr/bin/env python3
"""Measure AI investigation runs against a running SentinelX. Standard library only.

    export SENTINELX_TOKEN=...   # bearer token of an analyst or admin
    python3 lab/ai_baseline.py --incidents 3 --repeat 1
"""
import argparse
import json
import os
import statistics
import sys
import time
import urllib.request


def call(base: str, token: str, path: str, body: dict | None = None):
    req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token, "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=3700) as r:
        return json.load(r)


def summarize(runs: list[dict]) -> dict:
    ok = [r for r in runs if r["status"] == "ok"]
    return {
        "runs": len(runs),
        "ok": len(ok),
        "median_seconds": round(statistics.median(r["seconds"] for r in runs), 1) if runs else None,
        "grounded_claims": sum(len(r["output"]["triage_claims"]) + len(r["output"]["findings"]) for r in ok),
        "dropped_claims": sum(r["dropped_claims"] for r in ok),
        "tool_calls": sum(len(r["tool_calls"]) for r in ok),
        "errors": sorted({r["error"] for r in runs if r["error"]}),
    }


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:8080")
    p.add_argument("--incidents", type=int, default=3)
    p.add_argument("--repeat", type=int, default=1)
    a = p.parse_args()
    token = os.environ.get("SENTINELX_TOKEN")
    if not token:
        print("set SENTINELX_TOKEN", file=sys.stderr)
        return 2
    runs = []
    for incident in call(a.url, token, "/api/v1/incidents")[: a.incidents]:
        for _ in range(a.repeat):
            started = time.monotonic()
            run = call(a.url, token, f"/api/v1/incidents/{incident['id']}/investigate", {})
            run["seconds"] = time.monotonic() - started
            runs.append(run)
            print(f"{incident['id']} {run['status']} {run['seconds']:.0f}s {run['model']} {run['prompt_version']}", file=sys.stderr)
    print(json.dumps(summarize(runs), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
