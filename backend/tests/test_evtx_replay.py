"""lab/evtx_replay.py against the real API, with synthetic records only."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lab"))
import evtx_replay as R

PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def record(eid: str, second: int, computer: str | None = "ws-t01", **data) -> dict:
    rec = {"EventID": eid, "TimeCreated": f"2026-11-15 10:00:{second:02d}+00:00",
           "Data": {"UtcTime": f"2026-11-15 10:00:{second:02d}.000", **data}}
    return {**rec, "Computer": computer} if computer else rec


def test_convert():
    body, why = R.convert(record("1", 1, computer=None, Image=PS), "fallback-host")
    assert why is None and body["source"] == "sysmon" and '"Computer": "fallback-host"' in body["payload"]
    assert R.convert(record("7", 1)) == (None, "unsupported EventID")
    assert R.convert(record("1", 1, computer=None)) == (None, "no host name")
    assert R.convert({"EventID": "1"}) == (None, "malformed record")


def test_replay_and_score(client):
    bad = record("12", 4, EventType="DeleteValue", TargetObject="HKLM\\x", Image=PS)
    encoded = record("1", 1, Image=PS, CommandLine="powershell -EncodedCommand AAAA")
    records = [encoded, encoded, record("1", 2, Image="C:\\Windows\\System32\\whoami.exe", CommandLine="whoami"), bad,
               record("7", 5), record("1", 6, Image=PS, CommandLine="powershell -enc BBBB")]

    def send(body):
        r = client.post("/api/v1/events", json=body)
        return r.status_code, r.json()

    out = R.replay(records, send)
    assert dict(out["counts"]) == {"accepted": 3, "duplicate": 1, "rejected": 1, "skipped": 1}

    def label(name: str, text: str, host: str = "WS-T01") -> dict:
        return {"id": name, "host": host, "technique": "T0000", "description": name, "match": {"EventID": 1, "CommandLine": text}}

    result = R.score([label("hit", "AAAA"), label("miss", "whoami"), label("absent", "nothing"), label("host", "AAAA", "other")], out)
    rows = {r["id"]: (r["ingested"], r["detected"], r["rules"]) for r in result["labels"]}
    assert rows == {"hit": (True, True, ["SX-002"]), "miss": (True, False, []), "absent": (False, False, []),
                    "host": (False, False, [])}
    assert (result["detected"], result["ingested"], result["total"]) == (1, 2, 4)
    assert result["unlabelled_alerts"] == {"SX-002": 1}
    assert not R.matches({"host": "ws-t01", "match": {"EventID": 1}}, record("11", 1))
