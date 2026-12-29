"""Turns the labeled corpus in tests/corpus/*.json into API payloads and runs it through the app."""
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

CORPUS = Path(__file__).parent / "corpus"
BASE = datetime(2026, 11, 15, 10, 0, 0, tzinfo=UTC)
SYS32 = "C:\\Windows\\System32\\"
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\"
OFFICE_EXES = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe"}


def load_cases() -> list[dict]:
    return [c for f in sorted(CORPUS.glob("*.json")) for c in json.loads(f.read_text())["cases"]]


def _path(img: str) -> str:
    if "\\" in img:
        return img
    return (OFFICE if img.lower() in OFFICE_EXES else SYS32) + img


def payload(ev: dict, i: int, host: str) -> dict:
    ts = BASE + timedelta(seconds=ev.get("dt", i))
    k = ev["k"]
    if k in ("f", "s"):
        what = "Failed password for invalid user" if k == "f" else "Accepted password for"
        line = f"{ts:%Y-%m-%dT%H:%M:%S}+00:00 {host} sshd[1]: {what} {ev['u']} from {ev['ip']} port {40000 + i} ssh2"
        return {"source": "linux_auth", "payload": line}
    if k == "x":
        return {"source": "linux_auditd", "payload": auditd(ts, host, i, ev["argv"], ev.get("exe"), ev.get("user", "alice"))}
    if k == "wa":
        line = (f'{host} {ev.get("ip", "203.0.113.9")} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] '
                f'"{ev.get("method", "GET")} {ev["path"]} HTTP/1.1" {ev.get("status", 200)} {100 + i} "-" "curl/8"')
        return {"source": "web_access", "payload": line}
    if k == "w":
        fields = {"EventID": ev["eid"], "TimeCreated": ts.isoformat(), "Computer": host, **ev.get("data", {})}
        return {"source": "windows_security", "payload": json.dumps(fields)}
    rec = {"UtcTime": f"{ts:%Y-%m-%d %H:%M:%S}.000", "Computer": host, "User": ev.get("user", "LAB\\alice"), "Image": _path(ev["img"])}
    if k == "p":
        rec |= {"EventID": 1, "ParentImage": _path(ev["par"]), "CommandLine": ev["cmd"]}
    elif k == "n":
        rec |= {"EventID": 3, "Protocol": "tcp", "SourceIp": ev.get("src", "10.0.0.5"), "SourcePort": str(49000 + i),
                "DestinationIp": ev["dst"], "DestinationPort": str(ev["port"])}
    elif k == "r":
        rec |= {"EventID": 13, "EventType": "SetValue", "TargetObject": ev["key"], "Details": ev["val"]}
    elif k == "fc":
        rec |= {"EventID": 11, "TargetFilename": ev["path"]}
    elif k == "r12":
        rec |= {"EventID": 12, "EventType": ev["type"], "TargetObject": ev["key"]}
    else:
        raise ValueError(f"unknown event kind {k!r}")
    return {"source": "sysmon", "payload": json.dumps(rec)}


def _arg(value: str) -> str:
    plain = value and all(32 < ord(c) < 127 and c != '"' for c in value)
    return f'"{value}"' if plain else value.encode().hex().upper()


def auditd(ts: datetime, host: str, i: int, argv: list[str], exe: str | None = None, user: str = "alice") -> str:
    exe = exe or (argv[0] if argv[0].startswith("/") else f"/usr/bin/{argv[0]}")
    head = f"node={host} type={{}} msg=audit({int(ts.timestamp())}.{i % 1000:03d}:{1000 + i}):"
    args = " ".join(f"a{n}={_arg(a)}" for n, a in enumerate(argv))
    return "\n".join([
        f'{head.format("SYSCALL")} arch=c000003e syscall=59 success=yes ppid=100 pid={200 + i} uid=1000 exe="{exe}" UID="{user}"',
        f'{head.format("EXECVE")} argc={len(argv)} {args}',
        f'{head.format("CWD")} cwd="/srv"',
    ])


def run_case(client, case: dict, host: str | None = None) -> set[str]:
    """Send every event of a case on a host of its own and return the rule ids that fired."""
    host = host or case["id"].lower()
    fired: set[str] = set()
    for i, ev in enumerate(case["events"]):
        r = client.post("/api/v1/events", json=payload(ev, i, host))
        assert r.status_code == 200, (case["id"], r.text)
        fired |= {a["rule_id"] for a in r.json()["alerts"]}
    return fired


def confusion(results: list[tuple[dict, bool]]) -> dict[str, Counter]:
    """results: (case, fired). Truth is the label; known-gap cases still count as FN."""
    out: dict[str, Counter] = {}
    for case, fired in results:
        mal = case["label"] == "malicious"
        out.setdefault(case["rule"], Counter())["TP" if mal and fired else "FN" if mal else "FP" if fired else "TN"] += 1
    return out
