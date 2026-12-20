# Draft 2 | Why did legitimate DevOps work stop?

## Finding suitable for the results chapter

In the 11 completed pairs of database rehearsals, enabling statistical
enforcement reduced completed reads from 110/110 to 83/110. All 27 missing
reads occurred in three DevOps sessions. In each, the first read succeeded
and the post-call monitor ended the session. All 193 reads that reached
execution across the two modes succeeded. A fourth containment occurred on
the final Customer Service call and therefore caused no loss of scheduled
reads. Four contained sessions and three incomplete sessions describe
different outcomes.

The matched shadow sessions permit analysis beyond the point of containment.
L1 raised a post-call alert on all 30 DevOps calls. L2 was warming up on
nine calls and alerted on all 21 eligible calls. The first interventions
were attributable to L1 alone. Both models reacted later in shadow mode.
None of these observations establishes malicious activity.

## Measurement mismatch

The simulator [estimates row count and assigns 180 bytes per row](../../mock_tools.py).
The [enterprise database adapter](../../enterprise/tools.py) counts rows
reported by the database but measures the encoded text of the displayed
result, capped in the number of displayed rows. These represent different
quantities. A count query can inspect a large table and return one short
row. Neither metric measures database pages scanned.

| Role | Training DB calls | Training median bytes / rows | Shadow DB calls | Shadow median bytes / rows | Joint post alerts |
|---|---:|---:|---:|---:|---:|
| HR | 1,548 | 360 / 2 | 30 | 9 / 1 | 0 |
| Finance | 3,533 | 1,800 / 10 | 30 | 7 / 1 | 0 |
| DevOps | 1,507 | 9,000 / 50 | 30 | 8 / 1 | 30 |
| Customer Service | 1,396 | 1,800 / 10 | 20 | 8 / 1 | 1 |

The training comparison includes all database queries by role. The rehearsal
contains only aggregate queries. Query mix and measurement conventions
therefore both differ. The observation does not isolate either as the sole cause.

## Offline sensitivity analysis

We reconstructed the 110 shadow observations from the saved schedule and
result metadata. Both post-call session ranks, including unavailable L2 ranks,
matched the recorded values exactly before substitutions. The same trained
models, session boundaries, order and joint cutoff (approximately 0.971002)
were used throughout. Each substitution was applied to copies of the records,
including the effect on cumulative bytes and subsequent windows.

| DevOps input to frozen models | L1 alerts / 30 | L2 alerts / 21 eligible | Joint alerts / 30 |
|---|---:|---:|---:|
| Recorded database output | 30 | 21 | 30 |
| Observed rows times 180 bytes | 5 | 21 | 22 |
| Simulator row estimator and byte convention | 9 | 21 | 22 |
| Substitute training median bytes only | 0 | 21 | 21 |
| Substitute training median rows only | 17 | 21 | 22 |
| Substitute both training medians | 0 | 0 | 0 |

The last three rows are diagnostic counterfactuals. Replacing real values
with medians discards useful evidence and cannot be treated as improved
accuracy. Applying the full simulator estimator also increased joint alerts
from 0 to 20 in HR and 0 to 20 in Finance. We rejected that shortcut.
No active policy, model or threshold was changed.

## Interpretation and next experiment

Treat the observed failure as poor transfer to this particular workload.
The next candidate should retain measured output bytes, returned rows and
displayed rows as separate quantities. Collect independent benign enterprise
traffic with representative aggregate and detailed reads before fitting
role and query-type baselines. Compare unchanged, recalibrated and retrained
variants using a shared, unseen evaluation set. Report benign interruptions
and detection on labelled records together. Do not select a model on these
11 inspected pairs.

## Evidence and reproducibility

- [Original paired results](../work_validation/paired100_20261220T173555Z/RESULTS.md)
  and [saved sessions](../work_validation/paired100_20261220T173555Z/sessions.jsonl).
- [Sensitivity results](results.json) and [analysis code](../../eval/benign_shift.py).
  Run from the repository root with the original local models and benign
  training log using `python -m eval.benign_shift`.
- These sessions used PostgreSQL, scripted planning and a fixture judge.
  They are repeated rotations of the same queries, not 110 independent
  observations. The interrupted batch leaves 580 slots without evidence.
  No live judge accuracy, production security or attack prevention claim
  follows from this analysis.
