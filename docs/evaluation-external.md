# Evaluation on an external dataset

The current rules and parser replayed against Sysmon logs that the rule authors did not write. The tool is `lab/evtx_replay.py`. The dataset, the labels and the per-action results are kept outside this repository.

## Baseline

| Measure | Value |
|---|---|
| Records read | 8378 |
| Accepted | 6828 |
| Duplicate | 32 |
| Rejected by the parser | 30 |
| Not sent (EventID not supported) | 1488 |
| Labelled attacker actions | 35 |
| Labelled actions ingested | 35 |
| Labelled actions detected | 2 (6%) |
| Alerts | 19 |
| Alerts matching no label | 16 (all benign administration activity on review) |

| Rule | Alerts | Matching no label |
|---|---|---|
| SX-002 | 9 | 8 |
| SX-006 | 2 | 0 |
| SX-009 | 8 | 8 |

No other rule raised an alert.

An action counts as detected when at least one of its events is evidence of any alert. Ingested means stored, not understood.

## After the Windows rules (SX-010 to SX-017)

The rules were written from general ATT&CK knowledge by an author who was told which technique families were missed but did not read the dataset or the labels. After a first measurement, service alerts from the registry were grouped per service.

| Measure | Baseline | After |
|---|---|---|
| Records accepted | 6828 | 6857 |
| Records rejected by the parser | 30 | 0 |
| Labelled actions detected | 2 of 35 | 15 of 35 |
| Alerts | 19 | 76 |
| Alerts matching no label | 16 | 44 |

Alerts matching no label were not all reviewed. A sample of the service-execution ones showed attacker commands that no label covers, so this count is not a false-positive count.

Still missed: file drops written over SMB or into system folders, internal lateral connections, single discovery commands, and cleanup by deleting files.

## Limits

- One scenario, made in a lab. These numbers do not estimate accuracy in any real environment.
- The labels come from one person's answers about that scenario, turned into event matches by the same author who ran the measurement. Another labeller could split or merge actions and get a different total.
- Only Sysmon events were replayed. Actions visible only in other logs are not counted.
- There is no long benign baseline, so the false-positive count says nothing about a daily rate.
- Rules changed after reading these results are tuned to this dataset. Re-measuring it then shows regression, not generalisation.
