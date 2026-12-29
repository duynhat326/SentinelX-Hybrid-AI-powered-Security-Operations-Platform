import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.api.incidents import IncidentDetail
from app.core.indicators import normalize_indicator
from app.database.models import Alert, AlertEvent, Asset, Ioc, SecurityEvent
from app.normalization.normalize import redact

MAX_EVENT_ROWS = 50
MAX_ALERT_ROWS = 20
MAX_IOC_ROWS = 5
MAX_REJECTED = 20
MARK = "[truncated]"


class ToolCallRecord(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    args: str = Field(max_length=500)
    rows: int
    result_sha256: str
    duration_ms: int


@dataclass
class ToolOutcome:
    records: list[ToolCallRecord] = field(default_factory=list)
    rejected: list[dict[str, str]] = field(default_factory=list)
    text: str = ""
    ids: set[str] = field(default_factory=set)


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class GetEventsArgs(_Args):
    host: str = Field(min_length=1, max_length=255)
    window_minutes: int = Field(ge=1, le=240)


class GetAlertsArgs(_Args):
    kind: Literal["ip", "user", "host", "process"]
    value: str = Field(min_length=1, max_length=512)


class LookupIocArgs(_Args):
    ip: str = Field(min_length=1, max_length=64)


class GetAssetArgs(_Args):
    host: str = Field(min_length=1, max_length=255)


class OutOfScope(Exception):
    pass


Rows = list[dict[str, Any]]


def _iso(d: datetime) -> str:
    return d.isoformat()


def _utc(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _get_events(db: Session, detail: IncidentDetail, a: GetEventsArgs) -> Rows:
    if a.host not in detail.hosts:
        raise OutOfScope
    if not detail.alerts:
        return []
    w = timedelta(minutes=a.window_minutes)
    start = min(_utc(x.first_event_at) for x in detail.alerts) - w
    end = max(_utc(x.last_event_at) for x in detail.alerts) + w
    q = (select(SecurityEvent).where(SecurityEvent.host == a.host, SecurityEvent.timestamp >= start, SecurityEvent.timestamp <= end)
         .order_by(SecurityEvent.timestamp, SecurityEvent.id).limit(MAX_EVENT_ROWS))
    return [{"event_id": str(e.id), "timestamp": _iso(e.timestamp), "host": e.host, "source": e.source, "category": e.category, "action": e.action,
             "user": e.user, "src_ip": e.src_ip, "dst_ip": e.dst_ip, "process_name": e.process_name,
             "command_line": e.command_line, "registry_key": e.registry_key} for e in db.scalars(q)]


def _entity_clause(kind: str, value: str):
    if kind == "ip":
        return or_(SecurityEvent.src_ip == value, SecurityEvent.dst_ip == value)
    if kind == "process":
        return SecurityEvent.process_name == value
    lowered = func.lower(SecurityEvent.user)
    return or_(lowered == value, lowered.endswith("\\" + value, autoescape=True), lowered.endswith("/" + value, autoescape=True))


def _get_alerts(db: Session, detail: IncidentDetail, a: GetAlertsArgs) -> Rows:
    known = detail.hosts if a.kind == "host" else detail.entities.get(a.kind, [])
    if a.value not in known:
        raise OutOfScope
    q = select(Alert).where(Alert.host.in_(detail.hosts))
    if a.kind == "host":
        q = q.where(Alert.host == a.value)
    else:
        hit = (select(AlertEvent.alert_id).join(SecurityEvent, SecurityEvent.id == AlertEvent.event_id)
               .where(and_(SecurityEvent.host.in_(detail.hosts), _entity_clause(a.kind, a.value))))
        q = q.where(Alert.id.in_(hit))
    q = q.order_by(Alert.first_event_at, Alert.id).limit(MAX_ALERT_ROWS)
    return [{"id": str(x.id), "rule_id": x.rule_id, "title": x.title, "severity": x.severity, "first_event_at": _iso(x.first_event_at),
             "last_event_at": _iso(x.last_event_at), "event_count": x.event_count} for x in db.scalars(q)]


def _lookup_ioc(db: Session, detail: IncidentDetail, a: LookupIocArgs) -> Rows:
    try:
        kind, value = normalize_indicator(a.ip)
    except ValueError:
        raise OutOfScope from None
    if kind != "ip" or value not in detail.entities.get("ip", []):
        raise OutOfScope
    now = datetime.now(UTC)
    q = (select(Ioc).where(Ioc.kind == "ip", Ioc.value == value, or_(Ioc.expires_at.is_(None), Ioc.expires_at > now))
         .order_by(Ioc.score.desc(), Ioc.source).limit(MAX_IOC_ROWS))
    return [{"ip": value, "source": i.source, "score": i.score, "summary": i.summary} for i in db.scalars(q)]


def _get_asset(db: Session, detail: IncidentDetail, a: GetAssetArgs) -> Rows:
    if a.host not in detail.hosts:
        raise OutOfScope
    q = select(Asset.hostname, Asset.criticality).where(Asset.hostname == a.host).limit(1)
    return [{"hostname": h, "criticality": c} for h, c in db.execute(q).tuples()]


TOOLS: dict[str, tuple[type[BaseModel], Callable[[Session, IncidentDetail, Any], Rows]]] = {
    "get_events": (GetEventsArgs, _get_events),
    "get_alerts_for_entity": (GetAlertsArgs, _get_alerts),
    "lookup_ioc": (LookupIocArgs, _lookup_ioc),
    "get_asset": (GetAssetArgs, _get_asset),
}


def _reject(out: ToolOutcome, name: Any, args: Any, reason: str) -> None:
    if len(out.rejected) >= MAX_REJECTED:
        return
    try:
        shown = json.dumps(args, default=str)
    except (TypeError, ValueError):
        shown = "<unserialisable>"
    out.rejected.append({"name": str(name)[:64], "args": f"refused: {reason} | {shown}"[:500]})


def _render(name: str, rows: Rows) -> str:
    return redact(json.dumps({"tool": name, "rows": rows}, separators=(",", ":"), default=str)).replace("<", "\\u003c")


def _ids(rows: Rows) -> set[str]:
    return {str(r.get("event_id") or r["id"]) for r in rows if r.get("event_id") or r.get("id")}


def run_tools(db: Session, detail: IncidentDetail, calls: Any, max_calls: int = 4, max_chars: int = 4000) -> ToolOutcome:
    out = ToolOutcome()
    if calls in (None, "", {}, []):
        return out
    items = calls if isinstance(calls, list) else [calls]
    parts: list[str] = []
    budget = max(max_chars - len(MARK) - 1, 0)
    used = 0
    cut = False
    executed = 0
    for item in items[:MAX_REJECTED]:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            _reject(out, "<invalid>", item, "malformed call")
            continue
        name, raw = item["name"], item.get("args", {})
        if name not in TOOLS:
            _reject(out, name, raw, "unknown tool")
            continue
        if executed >= max_calls:
            _reject(out, name, raw, "truncated")
            continue
        model, fn = TOOLS[name]
        try:
            args = model.model_validate(raw)
        except ValidationError:
            _reject(out, name, raw, "invalid arguments")
            continue
        executed += 1
        started = time.monotonic()
        try:
            rows = fn(db, detail, args)
        except OutOfScope:
            executed -= 1
            _reject(out, name, raw, "out of scope")
            continue
        except Exception as e:
            db.rollback()
            _reject(out, name, raw, f"error {type(e).__name__}")
            continue
        k = len(rows)
        text = _render(name, rows[:k])
        while k > 0 and used + len(text) + 1 > budget:
            k = k - 1 if k <= 1 else k - max(1, k // 4)
            text = _render(name, rows[:k])
        if used + len(text) + 1 > budget:
            cut = True
            k, text = 0, ""
        elif k < len(rows):
            cut = True
        included = rows[:k]
        if text:
            parts.append(text)
            used += len(text) + 1
        out.ids |= _ids(included)
        out.records.append(ToolCallRecord(name=name, args=json.dumps(args.model_dump(), default=str)[:500], rows=k,
                                          result_sha256=hashlib.sha256(text.encode()).hexdigest(),
                                          duration_ms=int((time.monotonic() - started) * 1000)))
    if len(items) > MAX_REJECTED:
        out.rejected.append({"name": "<truncated>", "args": f"{len(items) - MAX_REJECTED} more"})
    out.text = "\n".join(parts + ([MARK] if cut else []))
    return out
