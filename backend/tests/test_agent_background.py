import threading
import uuid

import pytest
from sqlalchemy import select

from app.agents.llm import MockLLM, get_llm
from app.api import agents
from app.api.main import app
from app.database.models import AgentRun, AuditLog, Incident
from app.database.session import get_factory
from tests.conftest import session_for, ssh_fail


class GatedLLM(MockLLM):
    def __init__(self, fail: bool = False) -> None:
        super().__init__()
        self.entered, self.release, self.fail = threading.Event(), threading.Event(), fail

    def complete(self, system, user, timeout):
        self.entered.set()
        assert self.release.wait(10)
        if self.fail:
            raise RuntimeError("secret token in provider message")
        return super().complete(system, user, timeout)


@pytest.fixture
def gated(client):
    llm = GatedLLM()
    app.dependency_overrides[get_llm] = lambda: llm
    yield llm
    llm.release.set()
    _idle()
    app.dependency_overrides.pop(get_llm, None)


def _idle() -> None:
    assert agents._busy.acquire(timeout=10)
    agents._busy.release()


def _incident(client) -> str:
    for n in range(6):
        client.post("/api/v1/events", json=ssh_fail(n))
    return client.get("/api/v1/incidents").json()[0]["id"]


def _runs(client, iid):
    return client.get(f"/api/v1/incidents/{iid}/agent-runs").json()


def test_wait_false_returns_at_once_and_finishes_the_same_row(client, gated):
    iid = _incident(client)
    r = client.post(f"/api/v1/incidents/{iid}/investigate?wait=false")
    assert r.status_code == 202 and r.json()["status"] == "running"
    assert gated.entered.wait(10)
    assert [x["status"] for x in _runs(client, iid)] == ["running"]
    assert client.post(f"/api/v1/incidents/{iid}/investigate?wait=false").status_code == 409
    assert client.post(f"/api/v1/incidents/{iid}/investigate").status_code == 409
    gated.release.set()
    _idle()
    (run,) = _runs(client, iid)
    assert run["id"] == r.json()["id"] and run["status"] == "ok" and run["output"]["findings"]
    with get_factory()() as db:
        (row,) = db.scalars(select(AuditLog).where(AuditLog.action == "agent.investigate"))
        assert row.detail["run_id"] == run["id"] and row.detail["status"] == "running"


def test_a_failing_background_run_is_recorded_and_frees_the_slot(client, gated):
    iid = _incident(client)
    gated.fail = True
    gated.release.set()
    assert client.post(f"/api/v1/incidents/{iid}/investigate?wait=false").status_code == 202
    _idle()
    (run,) = _runs(client, iid)
    assert run["status"] == "failed" and run["error"] == "RuntimeError (details withheld)"
    assert client.post(f"/api/v1/incidents/{iid}/investigate").status_code == 200


def test_a_merge_during_a_run_is_not_undone_by_the_finishing_write(client, gated, monkeypatch):
    from app.core import config
    from app.correlation.engine import _merge

    monkeypatch.setenv("SENTINELX_LLM_TOOLS_ENABLED", "true")
    config.get_settings.cache_clear()
    iid = _incident(client)
    assert client.post(f"/api/v1/incidents/{iid}/investigate?wait=false").status_code == 202
    assert gated.entered.wait(10)
    with get_factory()() as db:
        drop = db.get_one(Incident, uuid.UUID(iid))
        keep = Incident(title="keep", severity="high", status="open", risk_score=0, risk_breakdown=drop.risk_breakdown,
                        first_seen=drop.first_seen, last_seen=drop.last_seen)
        db.add(keep)
        db.flush()
        _merge(db, keep, drop)
        db.commit()
        keep_id = keep.id
    gated.release.set()
    _idle()
    with get_factory()() as db:
        (run,) = db.scalars(select(AgentRun))
        assert run.incident_id == keep_id and run.status == "ok"


def test_rows_left_running_by_a_restart_are_failed_at_startup(client):
    from fastapi.testclient import TestClient

    iid = _incident(client)
    with get_factory()() as db:
        db.add(AgentRun(incident_id=uuid.UUID(iid), status="running", provider="mock"))
        db.commit()
    with TestClient(app):
        pass
    with get_factory()() as db:
        (run,) = db.scalars(select(AgentRun))
        assert (run.status, run.error) == ("failed", "interrupted by a restart")


def test_wait_false_keeps_the_permission_and_404_checks(client, gated):
    iid = _incident(client)
    gated.release.set()
    viewer = session_for("viewer")
    client.headers.pop("X-API-Key")
    assert client.post(f"/api/v1/incidents/{iid}/investigate?wait=false", headers=viewer).status_code == 403
    missing = "00000000-0000-0000-0000-000000000000"
    analyst = session_for("analyst")
    assert client.post(f"/api/v1/incidents/{missing}/investigate?wait=false", headers=analyst).status_code == 404
    assert client.post(f"/api/v1/incidents/{iid}/investigate?wait=false", headers=analyst).status_code == 202
