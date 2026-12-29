# Plan: work that needs no VM

## Rules for every task
- No comments in code. Commits carry no Co-Authored-By line.
- Detection, scoring and authorization stay deterministic; the model only explains.
- Evidence, labels and per-item results from the external dataset stay outside this repository. Only aggregate numbers go into `docs/`.
- Each task has tests; `ruff`, `mypy app` and `pytest` pass.

## Wave 1
| Id | Task | Done when |
|---|---|---|
| A | Replay tool: Sysmon JSONL exports into the events API, plus a label-based scorer | Baseline measured on the external dataset with the current rules |
| D | Background investigation: `wait=false` returns at once, one run at a time, the dashboard polls | A long model call no longer holds the request |
| E | Grounding check: flag a claim that names things absent from its cited evidence | Flag stored per claim and shown in the dashboard as text |

## Wave 2 (after the baseline)
| Id | Task | Done when |
|---|---|---|
| B | Windows Security events (failed and successful logon, scheduled task created, log cleared) with rules | Corpus cases added, dataset re-measured |
| C | Linux auditd process events and web access log traversal, with rules | Corpus cases added, dataset re-measured |
| F | API to close an incident, set asset criticality and enable or disable a rule | Permissions, authz matrix rows and audit entries |

B and C edit the same files and run one after the other.

## Needs VMs or real services (later, by the owner)
Live forwarders, a 2 to 4 week benign baseline, real response executors, real threat intelligence keys, TLS and multi-host operation.
