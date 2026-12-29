import logging
import threading
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.agents.investigate import finish_run, start_run
from app.agents.llm import LLM, get_llm
from app.api.audit import audit
from app.api.auth import Principal, current_principal, require
from app.api.ratelimit import llm_rate_limit
from app.core.config import Settings, get_settings
from app.database.models import AgentRun, Incident
from app.database.session import get_db, get_factory

router = APIRouter(prefix="/api/v1/incidents", dependencies=[Depends(require("read"))])
log = logging.getLogger("sentinelx.agents")
_busy = threading.Lock()


class AgentRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    incident_id: uuid.UUID
    status: str
    provider: str
    model: str
    prompt_version: str
    input_sha256: str | None
    duration_ms: int | None
    output: dict[str, Any] | None
    dropped_claims: int
    rejected_tool_calls: list[dict[str, str]]  # name and truncated args of each refused tool call
    tool_calls: list[dict[str, Any]]
    error: str | None
    created_at: datetime


def fail_interrupted_runs(db: Session) -> None:
    db.execute(update(AgentRun).where(AgentRun.status == "running").values(status="failed", error="interrupted by a restart"))
    db.commit()


def _complete(db: Session, cfg: Settings, llm: LLM, run: AgentRun) -> None:
    run_id = run.id
    try:
        finish_run(db, cfg, llm, run)
    except Exception as e:
        db.rollback()
        db.execute(update(AgentRun).where(AgentRun.id == run_id, AgentRun.status == "running")
                   .values(status="failed", error=f"{type(e).__name__} (details withheld)"))
        db.commit()
        raise


def _complete_in_background(run_id: uuid.UUID, cfg: Settings, llm: LLM) -> None:
    try:
        with get_factory()() as db:
            _complete(db, cfg, llm, db.get_one(AgentRun, run_id))
    except Exception as e:
        log.warning("background agent run %s failed: %s", run_id, type(e).__name__)
    finally:
        _busy.release()


@router.post("/{incident_id}/investigate", response_model=AgentRunOut, dependencies=[Depends(require("investigate")), Depends(llm_rate_limit)])
def run_investigation(incident_id: uuid.UUID, request: Request, response: Response, wait: bool = True,
                      who: Principal = Depends(current_principal), db: Session = Depends(get_db),
                      cfg: Settings = Depends(get_settings), llm: LLM | None = Depends(get_llm)) -> AgentRun:
    if llm is None:
        raise HTTPException(503, "AI investigation is disabled (SENTINELX_LLM_PROVIDER=none)")
    if not _busy.acquire(blocking=False):
        raise HTTPException(409, "an investigation is already running")
    handed_over = False
    try:
        run = start_run(db, cfg, llm, incident_id)
        if wait:
            _complete(db, cfg, llm, run)
        audit(db, who, "agent.investigate", target_type="incident", target_id=str(incident_id),
              detail={"run_id": str(run.id), "status": run.status, "provider": run.provider}, request=request)
        db.commit()
        db.refresh(run)
        if not wait:
            response.status_code = 202
            threading.Thread(target=_complete_in_background, args=(run.id, cfg, llm), daemon=True).start()
            handed_over = True
        return run
    finally:
        if not handed_over:
            _busy.release()


@router.get("/{incident_id}/agent-runs", response_model=list[AgentRunOut])
def list_runs(incident_id: uuid.UUID, db: Session = Depends(get_db)) -> list[AgentRun]:
    if db.get(Incident, incident_id) is None:
        raise HTTPException(404, "incident not found")
    return list(db.scalars(select(AgentRun).where(AgentRun.incident_id == incident_id).order_by(AgentRun.created_at.desc()).limit(50)))
