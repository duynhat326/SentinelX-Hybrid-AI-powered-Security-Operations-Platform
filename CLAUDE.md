# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

SentinelX: an analyst-assistance mini-SOC (Milestone 8). Python backend: ingest → normalize → store → detect (SX-001…024) → alert → correlate into incidents → risk score, all deterministic, plus an *advisory* AI investigation (LangGraph, Triage → Investigation) that runs with a mock LLM (`mock`, or the lab-only `mock-adversarial`) or a lab-only local `ollama` and is off by default, typed response actions with approval, and a React dashboard. No real response integration exists (see `docs/checklist.md`). `lab/scenarios/` holds scenarios A–E (`run.py --check`, asserted in `tests/test_scenarios.py`); `backend/evaluation/run.py` produces `docs/evaluation-results.json` from synthetic data only, so never quote its numbers as real-world accuracy. Keep detection, scoring and authorization deterministic; the LLM may only explain evidence, never change severity, scores or permissions (`docs/ai-investigation.md`). Authorization is role-based (`docs/security-model.md`): a new route must declare `Depends(require("<permission>"))` and get a row in `tests/test_authz_matrix.py`, which fails otherwise.

The backend is in `backend/` (Python ≥3.12, FastAPI, SQLAlchemy 2, Alembic, `uv`); the dashboard is in `frontend/` (React 19, TypeScript, Vite, Vitest, no UI or chart library; see `docs/dashboard.md`). `detection-rules/custom/` is an empty placeholder.

## Commands

Run from `backend/`:

```bash
uv sync                                   # CI uses: uv sync --frozen
uv run pytest -q                          # SQLite (default, no Docker)
uv run pytest tests/test_security.py::test_name -q   # single test
SENTINELX_TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/db uv run pytest -q   # PostgreSQL
uv run ruff check .                       # line-length 130
uv run mypy app
```

CI (`.github/workflows/ci.yml`) runs ruff, mypy, then the suite on both SQLite and PostgreSQL 17. Behavior that differs by dialect (advisory locks, `DataError`) must pass on both.

Full stack: `cp .env.example .env` (set `SENTINELX_API_KEY`, `POSTGRES_PASSWORD`) then `docker compose up --build`; the backend container runs `alembic upgrade head` first. Schema changes need a new file in `backend/alembic/versions/` (tests in `test_migrations.py` check them).

## Frontend

Run from `frontend/`: `npm ci`, `npm run dev` (proxies `/api` to :8000), `npm run typecheck`, `npm test`, `npm run build`. Pages are in `src/pages`, the API client and error helpers in `src/api.ts` (add an endpoint there and a mock in `src/__tests__/mockApi.ts`), permission checks come from `/api/v1/auth/me` via `useAuth().can(...)`. Rules to keep: never use `dangerouslySetInnerHTML` (log text is hostile), keep the consent step before any external lookup, keep "run for real" unticked by default, send an `Idempotency-Key` with proposals, and write severities and numbers out as text (never colour alone). nginx serves the build with a strict CSP (no inline script or style) and proxies `/api`; the UI hides controls but the server enforces permissions.

## Architecture

Pipeline, one module per stage under `backend/app/`:

- `api/` – `main.py` (routes, security headers, CORS), `auth.py` (principals and role permissions: bearer tokens for people, `X-API-Key` as the narrow `service` role), `users.py` (login, users, audit read), `audit.py`, `ratelimit.py` (in-memory per-IP, named buckets: events and a stricter `llm` one), `incidents.py`, `agents.py` (investigate and agent-runs endpoints).
- `normalization/normalize.py` – parses `linux_auth` (sshd lines), `linux_auditd` (one execve event), `web_access` (vhost plus combined log), `windows_security`, `sysmon` (EventID 1/3/11/12/13 JSON) and `wazuh` (wrapper around either) into one event shape, redacts secrets, computes the SHA-256 dedup hash of the redacted raw record.
- `ingestion/service.py` – orchestrates a `POST /api/v1/events`: insert event (unique hash → duplicate is a no-op), run detections, correlate.
- `detection/engine.py` – rules SX-001…SX-024 are Python callables (Windows ones in `detection/windows.py`, Linux and web ones in `detection/linux.py`) with metadata in a `RULES` list; metadata is synced into the `detection_rules` table at startup (the sync never overwrites `enabled`). Alerts are keyed by `(rule_id, host, group_key)` and merge within a time window. SX-001/SX-008 look ± window around the event so out-of-order logs still work.
- `correlation/engine.py` – alerts sharing an entity inside a window become one incident; a bridging alert merges incidents.
- `risk_engine/score.py` – documented 0-100 weighted formula that renormalizes over missing components (`docs/correlation-and-risk.md`).
- `agents/` – `investigate.py` is a fixed two-node LangGraph (triage → investigation, exactly two model calls, no loops; `tools.py` read-only tools run once only with `SENTINELX_LLM_TOOLS_ENABLED`); `llm.py` is the provider seam (`none` = off, `mock`, `ollama`). Every model output is Pydantic-validated, claims must cite alert/event ids (the incident id is not evidence), techniques must be ones the rules assigned, scope is derived from the incident, tool calls are only audited unless tools are enabled, and errors never store provider text. Changing prompts means bumping `PROMPT_VERSION`.
- `threat_intel/` – `providers.py` (VirusTotal, AbuseIPDB adapters that return a number and a sentence built from numbers, never provider text) and `service.py` (enrichment: local `iocs` table first, then providers only if `SENTINELX_TI_EXTERNAL_ENABLED`, a key is set, the request has `confirm_external` and the address is public; each external call is audited). Stored verdicts feed the risk score via `refresh_incident`; adding or deleting an IOC calls `rescore_for_ip`. Failures store nothing: unknown is never recorded as clean (`docs/threat-intelligence.md`).
- `response/` – `actions.py` (the typed allowlist union, policy `violations`, report builder) and `workflow.py` (propose / approve / reject / rollback state machine). Rules to keep: no action type may carry a command or URL; approval needs a person who is neither `requested_by` nor `triggered_by`; real effects need `SENTINELX_RESPONSE_REAL_ACTIONS_ENABLED` and a type in `REAL_CAPABLE`; decisions lock the row and every transition writes audit rows (`docs/response-workflow.md`). `agents/respond.py` is the Response Agent: model output is validated against the allowlist and policy-checked, then only *proposed*.
- `database/` (models, session), `core/` (settings from `SENTINELX_*` env vars via pydantic-settings, UTC helpers).

Enabling AI: set `SENTINELX_LLM_PROVIDER=mock` (Compose forwards it; default `none` makes `POST /api/v1/incidents/{id}/investigate` return 503). A real provider must implement `LLM.complete(system, user, timeout)` and enforce the timeout itself.

Concurrency matters: on PostgreSQL, ingestion takes a per-host advisory lock and correlation takes a global advisory lock; SQLite skips them. Don't add ingestion/correlation steps outside those lock scopes.

Untrusted-input rules (see `docs/architecture.md` "Key decisions"): all log fields are attacker-controlled. sshd lines are parsed from the end so a fake username can't alter the recorded source IP; indexed columns are bounded (hostname >255 → 422, usernames truncated) while path columns are unbounded `TEXT`; a DB `DataError` must become a 422, never a 500 that drops the event.

## Testing

- `tests/conftest.py` `client` fixture builds a fresh DB per test (drops/creates all tables) and a `TestClient` with the API key; it resets the `get_settings` cache and rate limiter — new tests that change env settings must call `config.get_settings.cache_clear()` (see `_fast` in `test_corpus.py`, which raises the rate limit).
- `tests/corpus/sx-00N.json` is a synthetic labeled corpus run through the real API by `corpus_runner.py`/`test_corpus.py`: each rule needs ≥5 malicious and ≥5 benign cases, ids are unique, and `known_gap` cases must still be *missed*. Adding or changing a rule means adding corpus cases and updating `docs/detection-rules.md` (including false positives and known gaps).
- Helpers `ssh_fail` and `sysmon_ps` in `conftest.py` build event payloads; sample raw records are in `tests/fixtures/`.

## Docs

`docs/` is the source of truth for design: `architecture.md`, `detection-rules.md`, `correlation-and-risk.md`, `database-schema.md`, `testing.md`, `progress.md`, `checklist.md`. Update the relevant doc when behavior changes. Known shortcuts: single shared API key, per-process rate limit, syslog year assumed to be the current UTC year.
