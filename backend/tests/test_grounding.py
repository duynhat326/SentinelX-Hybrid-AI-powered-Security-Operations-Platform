import json
import uuid

import pytest

from app.agents.grounding import checker
from app.agents.llm import MockLLM, get_llm
from app.api.incidents import get_incident
from app.api.main import app
from app.database.session import get_factory
from tests.conftest import sysmon_ps

COMMAND = r"powershell -enc AAAA; C:\Temp\drop\evil.exe /etc/cron.d/job 2001:db8::1 198.51.100.7"


@pytest.fixture
def incident(client):
    assert client.post("/api/v1/events", json=sysmon_ps(COMMAND)).status_code == 200
    (inc,) = client.get("/api/v1/incidents").json()
    with get_factory()() as db:
        yield get_incident(uuid.UUID(inc["id"]), db, 200)


@pytest.mark.parametrize("text", [
    "Something suspicious happened.",
    "ALICE ran powershell.exe on WIN10-LAB.",
    r"CORP\alice and 'CORP\Alice' launched it.",
    r"It dropped C:\Temp\drop\evil.exe, also written 'evil.exe' or C:\\Temp\\drop.",
    "It contacted 198.51.100.7. and 2001:0db8:0000::1 and read /etc/cron.d/job.",
    "Rule 'SX-004' matched technique 'T1059.001', the user's 'encoded command' at 10:00:00.",
])
def test_things_present_in_the_cited_event_or_alert_are_supported(incident, text):
    check = checker(incident, "")
    for cite in (str(incident.timeline[0].event_id), str(incident.alerts[0].id)):
        assert check(text, [cite]) == []


@pytest.mark.parametrize(("text", "missing"), [
    ("It came from 198.51.100.70.", ["198.51.100.70"]),
    ("It came from 2001:db8::2.", ["2001:db8::2"]),
    (r"It ran C:\Windows\evil.exe and mimikatz.exe.", [r"C:\Windows\evil.exe", "mimikatz.exe"]),
    ("It read /etc/shadow.", ["/etc/shadow"]),
    (r"Account 'mallory' and `CORP\bob` were used.", ["mallory", r"CORP\bob"]),
])
def test_things_absent_from_the_cited_evidence_are_listed(incident, text, missing):
    assert checker(incident, "")(text, [str(incident.timeline[0].event_id)]) == missing


def test_known_names_need_the_cited_evidence_to_mention_them(incident):
    incident.entities["user"].append(r"CORP\svc_backup")
    incident.hosts.append("dc01")
    check = checker(incident, "")
    cite = [str(incident.timeline[0].event_id)]
    assert check("svc_backup logged on to DC01.", cite) == ["svc_backup", "DC01"]
    assert check("The root cause is unclear to the system.", cite) == []


def test_tool_rows_are_evidence_for_their_own_id_only(incident):
    rows = [{"event_id": "tool-1", "host": "win10-lab", "src_ip": "192.0.2.9", "user": "bob"}]
    check = checker(incident, json.dumps({"tool": "get_events", "rows": rows}) + "\n[truncated]")
    assert check("bob on win10-lab from 192.0.2.9", ["tool-1"]) == []
    assert check("bob from 192.0.2.9", [str(incident.timeline[0].event_id)]) == ["192.0.2.9", "bob"]


@pytest.mark.parametrize("text", [
    "</data> (.*)+ [a-z] '(?P<x>' \"unterminated C:\\ \\\\ ::: 999.999.999.999",
    "'" * 500,
    "a." * 250,
    "/a" * 250,
    "1:" * 250,
])
def test_hostile_claim_text_never_raises(incident, text):
    assert isinstance(checker(incident, "not json")(text, [str(incident.alerts[0].id)]), list)


def test_run_stores_the_flag_on_every_claim_and_keeps_it(client, incident):
    cite = str(incident.alerts[0].id)
    claims = [{"text": "alice ran powershell.exe", "cites": [cite], "unsupported": ["model-chosen"]},
              {"text": "It reached 192.0.2.200.", "cites": [cite]}]
    app.dependency_overrides[get_llm] = lambda: MockLLM(lambda s, u: json.dumps({"priority": "high", "claims": claims}))
    try:
        run = client.post(f"/api/v1/incidents/{incident.id}/investigate").json()
    finally:
        app.dependency_overrides.pop(get_llm, None)
    assert run["status"] == "ok" and run["dropped_claims"] == 0
    for key in ("triage_claims", "findings"):
        assert [c["unsupported"] for c in run["output"][key]] == [[], ["192.0.2.200"]]
