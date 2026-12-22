# Fluxo evaluation results

Generated 2026-12-22 15:16 | commit dce8fdc | Python 3.13.11

Everything in sections 1-3 is deterministic and re-runs with `python -m tests.eval all`.

## 4. Local-model alert triage

Each alert produced by the scenarios is shown to the local model, which must answer `investigate` or `likely_benign`. Baseline for comparison: always answering `investigate` suppresses 0% of false alarms and dismisses 0% of attacks.

| Setting | Alerts | Accuracy | False alarms suppressed | Real attacks wrongly dismissed | Unparseable |
|---|---|---|---|---|---|
| alert text only | 20 | 80% | 0/4 | 0/16 | 0 |
| with reputation data | 20 | 80% | 0/4 | 0/16 | 0 |

The number that matters most is the last-but-one column: a model that dismisses real attacks is worse than none.
