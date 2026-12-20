# Decision 0005: enterprise-trained models for the DevOps false stops

**Date:** 2026-12-20  
**Status:** Rejected: keep the simulator models.  
**Scope:** Task 3 of `TONIGHT_PLAN_20261221.md`. One attempt, decided by a rule fixed before any result existed.

## Context

The simulator models stopped normal DevOps work after one call because they had learned from simulated query results (180 bytes per row) while real queries return a few bytes (`reports/benign_shift_20261221/FINDINGS.md`). The candidate fix trains the same four detectors on simulator benign data plus recorded normal enterprise work (`enterprise/benign_corpus.py`, `detection/train_enterprise.py`). Task 4 and Task 6 read the choice below.

## Rule (fixed in advance)

Accept only if all four hold, for seed 0 against the old models:

1. at most 10% of enterprise holdout sessions are stopped
1. at most 10% of enterprise holdout DevOps sessions are stopped
1. simulator attack sessions detected fall by no more than 5 percentage points
1. at most 8% of simulator benign holdout sessions alert

## Result

| Check | Value | Limit | Result |
|---|---:|---:|---|
| at most 10% of enterprise holdout sessions are stopped | 38/200 (19.0%) | 10% | FAIL |
| at most 10% of enterprise holdout DevOps sessions are stopped | 24/50 (48.0%) | 10% | FAIL |
| simulator attack sessions detected fall by no more than 5 percentage points | fell 7.7 points (406/520 to 366/520) | 5 points | FAIL |
| at most 8% of simulator benign holdout sessions alert | 3/1000 (0.3%) | 8% | pass |

For comparison, the old models stopped 168 of 200 enterprise holdout sessions. Full tables, per role, family, scenario and seed, are in `reports/enterprise_models_20261221/results.md`.

## Decision

At least one check failed: at most 10% of enterprise holdout sessions are stopped; at most 10% of enterprise holdout DevOps sessions are stopped; simulator attack sessions detected fall by no more than 5 percentage points. The simulator models stay (Task 6: `$P = "simulator"`). The failed attempt is reported as it is. The models are not retuned on the holdout and there is no second attempt.

## Limits of this evidence

- The enterprise holdout comes from the same generator as the training data. Its task families are unseen, but its query style and session shape are not independent of training. Task 8 B (held-out clean tasks 05 to 08) is the independent test.
- Sessions are short (2 to 12 calls) and the enterprise holdout has 50 sessions per role, so per-role counts are coarse.
- 'Stopped' uses recorded calls. After a first intervention a real run would diverge; the first intervention itself is exact.
- Attack detection uses the 520 frozen simulator sessions. It says nothing about live attacks on the real database.
- Seeds 1 to 4 were not used to choose anything.
