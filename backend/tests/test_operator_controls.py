from sqlalchemy import select

from app.database.models import AuditLog, DetectionRule
from app.database.session import get_factory
from app.detection.engine import sync_rules
from tests.conftest import session_for, ssh_fail

IP = "203.0.113.50"


def brute(client, start: int = 0, n: int = 5) -> None:
    for i in range(start, start + n):
        assert client.post("/api/v1/events", json=ssh_fail(i)).status_code == 200


def only_incident(client) -> dict:
    (inc,) = client.get("/api/v1/incidents").json()
    return inc


def audited(action: str) -> list[AuditLog]:
    with get_factory()() as db:
        return list(db.scalars(select(AuditLog).where(AuditLog.action == action, AuditLog.outcome == "ok")))


def test_close_and_reopen(client):
    who = session_for("analyst")
    brute(client)
    url = f"/api/v1/incidents/{only_incident(client)['id']}"
    assert client.post(f"{url}/reopen", headers=who).status_code == 409
    assert client.post(f"{url}/close", headers=who, json={"reason": "x" * 501}).status_code == 422
    r = client.post(f"{url}/close", headers=who, json={"reason": "handled"})
    assert r.status_code == 200 and r.json()["status"] == "closed"
    assert client.post(f"{url}/close", headers=who).status_code == 409
    assert client.post(f"{url}/reopen", headers=who).json()["status"] == "open"
    assert audited("incident.close")[0].detail == {"reason": "handled"}
    assert audited("incident.reopen")[0].actor == "user:analyst-user"


def test_new_alerts_do_not_join_or_reopen_a_closed_incident(client):
    brute(client)
    first = only_incident(client)
    client.post(f"/api/v1/incidents/{first['id']}/close", headers=session_for("analyst"))
    for i in range(5):
        line = f"2026-11-15T10:30:{i:02d}+00:00 web01 sshd[1201]: Failed password for root from {IP} port {50000 + i} ssh2"
        client.post("/api/v1/events", json={"source": "linux_auth", "payload": line})
    by_id = {i["id"]: i for i in client.get("/api/v1/incidents").json()}
    assert len(by_id) == 2
    assert by_id[first["id"]]["status"] == "closed" and by_id[first["id"]]["alert_count"] == 1


def test_an_alert_still_growing_inside_a_closed_incident_leaves_it_closed_and_unmerged(client):
    brute(client)
    first = only_incident(client)
    client.post(f"/api/v1/incidents/{first['id']}/close", headers=session_for("analyst"))
    line = f"2026-11-15T10:00:30+00:00 web01 sshd[1201]: Accepted password for alice from {IP} port 50000 ssh2"
    client.post("/api/v1/events", json={"source": "linux_auth", "payload": line})
    brute(client, 31, 1)
    by_id = {i["id"]: i for i in client.get("/api/v1/incidents").json()}
    assert by_id[first["id"]]["status"] == "closed" and by_id[first["id"]]["alert_count"] == 1
    assert [i["status"] for k, i in by_id.items() if k != first["id"]] == ["open"]


def test_disabled_rule_raises_no_alert_and_stays_disabled_after_sync(client):
    admin = session_for("admin")
    assert client.patch("/api/v1/rules/SX-999", headers=admin, json={"enabled": False}).status_code == 404
    assert client.patch("/api/v1/rules/SX-001", headers=admin, json={"enabled": "no"}).status_code == 422
    assert client.patch("/api/v1/rules/SX-001", headers=admin, json={"enabled": False}).json()["enabled"] is False
    brute(client)
    assert client.get("/api/v1/alerts").json() == []
    with get_factory()() as db:
        sync_rules(db)
        assert db.get_one(DetectionRule, "SX-001").enabled is False
    assert audited("rule.set_enabled")[0].detail == {"from": True, "to": False}


def test_criticality_change_rescores_open_incidents_only(client):
    who = session_for("approver")
    brute(client)
    inc = only_incident(client)
    url = "/api/v1/assets/web01"
    for bad in (0, 6, "5", 2.5):
        assert client.patch(url, headers=who, json={"criticality": bad}).status_code == 422
    assert client.patch("/api/v1/assets/nope", headers=who, json={"criticality": 5}).status_code == 404
    r = client.patch(url, headers=who, json={"criticality": 5})
    assert r.json() == {"hostname": "web01", "criticality": 5, "incidents_rescored": 1}
    raised = only_incident(client)["risk_score"]
    assert raised > inc["risk_score"]
    client.post(f"/api/v1/incidents/{inc['id']}/close", headers=who)
    assert client.patch(url, headers=who, json={"criticality": 1}).json()["incidents_rescored"] == 0
    assert only_incident(client)["risk_score"] == raised
    assert client.post(f"/api/v1/incidents/{inc['id']}/reopen", headers=who).json()["risk_score"] < raised
    assert audited("asset.set_criticality")[0].detail == {"hostname": "web01", "from": 3, "to": 5}


def test_new_events_open_a_new_alert_when_the_merge_window_belongs_to_a_closed_incident(client):
    brute(client)
    first = only_incident(client)
    assert client.post(f"/api/v1/incidents/{first['id']}/close", headers=session_for("analyst")).status_code == 200
    brute(client, start=10)
    incidents = client.get("/api/v1/incidents").json()
    assert sorted(i["status"] for i in incidents) == ["closed", "open"]
