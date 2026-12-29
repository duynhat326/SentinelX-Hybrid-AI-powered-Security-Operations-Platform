# AI investigation (advisory)

`POST /api/v1/incidents/{id}/investigate` runs a bounded workflow over one incident and stores the result in `agent_runs`. It is **off by default** (`SENTINELX_LLM_PROVIDER=none` returns 503) The providers are the offline `mock` doubles and a local `ollama` server (lab only). Detection, correlation, risk scoring and every permission work the same with it off, and nothing it produces feeds back into severity, risk or status.

## Workflow
A LangGraph (`backend/app/agents/investigate.py`) with two nodes in a line and no loops: `run_triage` then `run_investigation`. Exactly two model calls per run, no retries, `recursion_limit` 10. The context (the incident detail, timeline halved until it fits `SENTINELX_LLM_MAX_PROMPT_CHARS`) is built once, redacted again for secrets, and has `<` escaped so a log line cannot close the `<data>` fence.

## Background runs
`?wait=false` creates the `agent_runs` row with status `running`, returns it with 202 and finishes it in a thread with its own database session (`ok` or `failed`). The default `wait=true` returns the finished run with 200. In both modes only one investigation runs at a time per process; another request gets 409. The row is created first in both modes, so an incident merge during a run moves it with the incident. Rows still `running` at startup are marked `failed` ("interrupted by a restart"). The audit entry is written when the request is answered, so for `wait=false` it records status `running`. The limit and the startup cleanup assume a single backend process. The dashboard uses `wait=false` and re-reads the incident's runs every 3 seconds.

## What is enforced in code (each has a test that fails if the guard is removed)
| Guard | Behavior |
|---|---|
| Citations | A claim survives only if it cites at least one id and every id is an **alert or event id** of this incident. The incident id is not evidence. Others are dropped and counted in `dropped_claims`. |
| Grounding | Each surviving triage claim and finding gets `unsupported`: the named things it mentions that its cited evidence does not contain (empty when all are found). See [Grounding check](#grounding-check). |
| Techniques | `likely_techniques` keep only technique ids the deterministic rules already assigned to the incident, and only with valid citations. |
| Scope | `scope` (hosts, users, IPs) is derived from the incident's entities. Anything the model says about scope is ignored. |
| Tool calls | Off by default: any `tool_calls` the model emits are never executed; each attempt (name and truncated args, at most 20 plus a marker) is stored in `rejected_tool_calls`, whatever its shape. With `SENTINELX_LLM_TOOLS_ENABLED` see [Read-only tools](#read-only-tools). |
| Errors | A failed run stores only the exception class name, or schema field paths for invalid output. Provider messages (which can echo credentials) and model text are never stored or returned. |
| Size | Advisory text (`next_steps`, `uncertainties`, claim text, rationale) is truncated, never a reason to fail the run. List sizes beyond their limit fail the run closed. |
| Cost | `POST /investigate` has its own rate limit (`SENTINELX_LLM_RATE_LIMIT_PER_MINUTE`, default 10 per IP) and passes `SENTINELX_LLM_TIMEOUT_SECONDS` (default 30, Compose 900) to the provider. |

## Read-only tools
`SENTINELX_LLM_TOOLS_ENABLED=true` (default `false`) lets the triage reply request at most 4 calls, executed once between the two model calls: `get_events`, `get_alerts_for_entity`, `lookup_ioc` (local table only, never an external service) and `get_asset`. Arguments are validated strictly and limited to the incident's hosts and entities; results are row-limited, redacted, `<`-escaped, capped at 4000 characters and placed inside the `<data>` fence of the investigation step. Findings may cite ids returned by a tool. Executed calls are stored in `tool_calls`, refused ones in `rejected_tool_calls`; tool requests from the investigation step are only recorded. Such runs carry `prompt_version` `v4-tools`.

## Grounding check
`backend/app/agents/grounding.py` is deterministic. From each claim text it takes IP addresses, quoted names without spaces, Windows and Unix paths, executable or script file names, and the incident's usernames and hostnames. Each must appear in the evidence the claim cites: an event, an alert with its member events, or a row a read-only tool returned. Matching ignores case, `DOMAIN\user` matches `user`, a file name matches a full path, and a full path matches evidence that records only its file name. Claims are never dropped or rescored; the dashboard shows `Not found in cited evidence: ...`.

It checks named things, **not whether the sentence is true**: "`alice` did not log in from 203.0.113.50" passes when both names are in the evidence, and a claim that names nothing is never flagged. Also not seen: domains, URLs as a whole, ports, hashes, numbers, times, unquoted names the incident does not know, and quoted phrases with spaces. Usernames and hostnames that are ordinary words (`system`, `admin`, `user` and similar) are checked only when quoted. An alert cites only the member events among the first 200 of the timeline, so very large incidents can show false flags.

## Measuring
`lab/ai_baseline.py` runs investigations against a running stack and prints run count, successes, median seconds, grounded and dropped claims and tool calls. It needs `SENTINELX_TOKEN` (analyst or admin).

## Output (`agent_runs.output`)
`suggested_priority`, `confidence` (model's own estimate; defaults to `low`), `scope`, `triage_claims`, `findings` (each `{text, cites, unsupported}`; runs stored before the grounding check have no `unsupported`), `likely_techniques` (`{id, rationale, cites}`), `uncertainties`, `next_steps`. Provenance columns: `provider`, `model`, `prompt_version` (bump `PROMPT_VERSION` when the prompt changes), `input_sha256` (hash of the exact context sent), `duration_ms`.

## Limits
- A valid citation proves the id exists in the incident, not that the sentence is true. Evidence accuracy needs labeled data (Milestone 8).
- `next_steps` are uncited advice text from a model that read attacker-controlled logs: show them as suggestions, never as commands.
- `confidence` is not calibrated or checked.
- The mock cannot show how a real model reacts to injected text, so injection resistance of a real provider is untested.
- Data sent to a real provider would include command lines and usernames (secrets are redacted by pattern, which is best effort). Decide whether that is acceptable before wiring one in.

## Running with Ollama (lab)
The `ollama` provider talks to a local Ollama server and is meant for the lab host only.
1. Start the server: `docker compose --profile ai up -d ollama`. It has no published port; only the backend reaches it, at `http://ollama:11434`.
2. Pull the model into the container: `docker compose exec ollama ollama pull qwen2.5:3b-instruct`. Models live in the `ollama` volume.
3. Enable it: set `SENTINELX_LLM_PROVIDER=ollama` and restart the backend (`docker compose up -d backend`). Related settings: `SENTINELX_LLM_OLLAMA_URL` (default `http://ollama:11434`), `SENTINELX_LLM_MODEL` (default `qwen2.5:3b-instruct`), `SENTINELX_LLM_NUM_CTX` (default 4096), `SENTINELX_LLM_TIMEOUT_SECONDS` (per model call; Compose default 900, maximum 1800).

CPU only: the lab host (i7-8565U, no GPU, about 5 GB free RAM) fits 3B-class 4-bit models. The container is capped at `mem_limit: 4g`.

Measured on the lab host with Ollama inside Docker Desktop (2026-12-22, `qwen2.5:3b-instruct`, idle server, one request at a time): prompt reading about 10 to 16 tokens/s and generation about 4 tokens/s. A 12000-character prompt (the setting's default) did not finish within five minutes, so Compose passes `SENTINELX_LLM_MAX_PROMPT_CHARS` with a default of 3000 (about 1000 tokens, one to two minutes per call). The timeline in the prompt is halved until it fits, so a smaller limit means the model sees less evidence. An investigation is two sequential calls: Compose allows 900 s for each, and the one successful run took 13 minutes (see [evaluation-ai.md](evaluation-ai.md)); the nginx proxy waits up to 3660 s on `/investigate` and `/response-actions/suggest` only.

Ollama keeps working on a request after the caller gives up. Run one investigation at a time: abandoned requests queue up and make every later call time out. `docker compose --profile ai restart ollama` clears the queue.

The timeout covers the whole call, checked before and after every streamed chunk. httpx cannot shorten a read that is already waiting, so a server that goes silent can overshoot the timeout by up to one read wait (worst case about twice the setting). Hostnames in `SENTINELX_LLM_OLLAMA_URL` are not resolved, so only public IP literals are rejected.

Output is validated exactly like the mock output: same schema, citation, technique, scope and tool-call guards. A real model still cannot change severity, scores or permissions.

Record the model digest (`docker compose exec ollama ollama list`) so results can be reproduced:

| Model | Digest | Pulled on |
|---|---|---|
| `qwen2.5:3b-instruct` | `357c53fb659c` (short ID from `ollama list`, 1.9 GB) | 2026-12-22 |

## Adding a real provider
Implement `LLM.complete(system, user, timeout) -> str` in `backend/app/agents/llm.py`, enforce `timeout` yourself, extend `Settings.llm_provider`, and keep exceptions free of credentials where you can (the run stores only the class name anyway). Add a test that a failing provider records a `failed` run.
