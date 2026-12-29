import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lab"))
import linux_replay as R


def audit(kind: str, serial: int, rest: str, node: str = "node=web01 ") -> str:
    return f"{node}type={kind} msg=audit(1794736800.000:{serial}): {rest}\n"


LOG = [
    audit("SYSCALL", 1, 'syscall=59 uid=33 exe="/usr/bin/whoami"', node=""),
    audit("SYSCALL", 2, 'syscall=2 uid=0 exe="/usr/bin/cat"', node=""),
    audit("EXECVE", 1, 'argc=1 a0="whoami"', node=""),
    audit("PATH", 2, 'item=0 name="/etc/hosts"', node=""),
    "garbage\n",
    audit("EXECVE", 3, 'argc=2 a0="cat" a1="/etc/shadow"', node=""),
]
ACCESS = ['203.0.113.9 - - [15/Nov/2026:10:00:00 +0000] "GET /x?f=../../etc/passwd HTTP/1.1" 200 1 "-" "x"\n', "\n", "broken\n"]


def test_group_keeps_only_execve_events():
    payloads = R.group(LOG, "web01")
    assert len(payloads) == 2
    assert payloads[0].split("\n")[0].startswith("node=web01 type=SYSCALL") and "type=EXECVE" in payloads[0]
    assert all("/etc/hosts" not in p for p in payloads)


def test_group_drops_bulky_records_when_too_long():
    lines = [audit("EXECVE", 1, 'argc=1 a0="id"'), audit("PATH", 1, "name=" + "a" * R.LIMIT)]
    assert [len(p) < 200 for p in R.group(lines)] == [True]


def test_replay_against_the_api(client):
    def send(body):
        r = client.post("/api/v1/events", json=body)
        return r.status_code, r.json()

    out = R.replay(R.bodies(LOG, ACCESS, "web01"), send)
    assert (out["records"], out["accepted"], out["rejected"]) == (4, 3, 1)
    assert out["alerts_per_rule"] == {"SX-018": 1, "SX-019": 1, "SX-024": 1}
    again = R.replay(R.bodies(LOG, [], "web01"), send)
    assert again["duplicate"] == 2
