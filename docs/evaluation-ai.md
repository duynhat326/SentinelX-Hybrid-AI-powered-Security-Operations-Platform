# AI investigation measurements (lab)

Lab host: i7-8565U, no GPU, Ollama 0.13.5 in Docker Desktop (about 3.7 GB VM, other containers running), `qwen2.5:3b-instruct` (`357c53fb659c`), 3000-character context, one request at a time. One incident of synthetic lab data, so these numbers describe this setup only and say nothing about accuracy.

| Date | Output token limit | Call 1 | Call 2 | Result |
|---|---|---|---|---|
| 2026-12-29 | 512, 300 s timeout | over 300 s | not reached | failed: timeout |
| 2026-12-29 | 512, 900 s timeout | 6 min 46 s | 8 min 56 s | failed: invalid JSON (cause not confirmed) |
| 2026-12-29 | 1024, 900 s timeout | 5 min 35 s | 7 min 24 s | ok: 3 triage claims, 3 findings, 3 techniques, 0 claims dropped, confidence low |
| 2026-12-29 | 1024, tools enabled | 13 min 18 s for both calls | | ok: 3 triage claims, 3 findings, 0 techniques, 2 items dropped, confidence low, no tool requested |

Dropped claims count only invalid citations and unassigned techniques. Whether each sentence is true of its cited event was not reviewed.

With tools enabled the model requested none, so the tool path has not been exercised by a real model; it is covered only by tests with the mock.
