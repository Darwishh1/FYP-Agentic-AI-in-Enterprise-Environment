# Long-session experiment — 29 October 2026

Frozen baseline retained. Candidate thresholds fitted on benign calibration only; no live configuration changes.

| Set | Candidate | Benign sessions flagged | Long-session FPR | Attack sessions flagged | Attack-attributed | Lost baseline sessions | Lost attributed | Later detections |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| saved | baseline | 48/1000 | 17.07% | 269/520 | 266 | 0 | 0 | 0 |
| saved | drop_lifetime | 44/1000 | 18.70% | 259/520 | 258 | 19 | 17 | 26 |
| saved | two_hits | 58/1000 | 31.71% | 278/520 | 277 | 48 | 49 | 119 |
| fresh | baseline | 65/1000 | 24.03% | 269/520 | 264 | 0 | 0 | 0 |
| fresh | drop_lifetime | 46/1000 | 24.03% | 248/520 | 246 | 23 | 21 | 32 |
| fresh | two_hits | 51/1000 | 27.91% | 277/520 | 270 | 54 | 55 | 120 |

## Decisions

- drop_lifetime: REJECT: non-regression criteria not met
- two_hits: REJECT: non-regression criteria not met

All protected source/model/corpus/report SHA-256 hashes match their pre-run values.
Fresh means new random seeds within existing scenario templates, not unseen attack families.
One forest seed; rates have sampling uncertainty. No candidate has been deployed.
Per-scenario counts, individual lost session IDs and maximum detection delays are recorded in results.json.

## Interpretation

The global session-max threshold does not promise equal false-positive rates at
every session length. Longer sessions have more opportunities for a high score,
and cumulative state can correlate with legitimate workload intensity. This
experiment does not causally attribute individual predictions to particular features.

Removing the two lifetime features reduced overall false alarms on fresh traffic
but left long-session FPR unchanged. It also reduced attack-attributed bulk HR
extraction detection from 30/40 to 20/40 and staging detection from 27/40 to 23/40.
The cumulative features therefore contain useful evidence as well as nuisance variation.

Requiring two hits lowered the calibrated raw threshold from 0.56149 to 0.53153.
It improved slow-extraction detection (3/40 to 24/40 on malicious calls), but
reduced schema-breach detection from 40/40 to 2/40. Long benign sessions have
more opportunities to produce repeated moderately unusual calls. The rule also
delayed detection by up to 10 calls on fresh sessions caught by both variants.

Neither candidate meets the user's no-extra-misses constraint. The live baseline
remains unchanged. Finite tests cannot guarantee that any future candidate will
never miss an unseen attack. Fresh-seed results are still simulator evidence.
