# Layer 1 development log

The detector design was iterated against the behavioural attack set in
`red_team/behavioural.py`. That set is therefore **development data, not a
held-out test set**, and the numbers in `results.md` are optimistic for that
reason. Before quoting final results, freeze the detector and evaluate on
scenarios written after the freeze, ideally by someone other than the person who
designed the features (or by the LLM red team). This log records every iteration
so the path from first result to current result is auditable.

All runs: Isolation Forest, 300 trees, `max_samples=512`, seed 0, call threshold
q=0.99, session threshold q=0.95, 13 scenarios x 40 sessions (8 behavioural).

| ver | change | benign call FPR | benign session FPR | behavioural sessions caught by L1 | session PR-AUC (behavioural) |
|---|---|---:|---:|---:|---:|
| v0 | first build: raw log bytes/rows, 17 features, 500-session calib/holdout | 1.56% | 7.40% | 103/320 (32.2%) | 0.630 |
| v1 | **data changes**: shape-aware mock DB volume; 4% benign long tail; calib/holdout 1000 sessions. **Feature change**: volume, amount and text length as robust z vs the same role+tool | 0.92% | 5.80% | 188/320 (58.8%) | 0.678 |
| v2 | + summed rarity across the five surprise terms | 0.99% | 4.80% | 188/320 (58.8%) | 0.755 |
| v3 | summed rarity z-scored per role (`rarity_dev`) — **frozen** | 0.85% | 4.80% | 184/320 (57.5%) | 0.767 |

v0 to v1 changed the data as well as the detector, so those two rows are not an
apples-to-apples comparison of detectors.

Seed sweep on v3 (5 forest seeds, same data): behavioural session detection mean
55.9% [52.2%, 58.1%], session FPR mean 4.7% [4.0%, 5.1%], session PR-AUC mean
0.751 [0.730, 0.767]. **Quote the sweep mean, not the seed-0 row**: seed 0 sits at
the top of the range.

Fresh attack seeds (same scenario definitions, different parameters and cover
traffic, seed0=50000): 193/320 behavioural sessions, session PR-AUC 0.772.

## Why each change was made

**v1, mock DB volume.** A point lookup by id could return up to 400 rows, and a
full `SELECT *` dump of `hr` returned the same 400 rows a routine query could.
Volume could not separate a dump from normal work. B-101 (bulk HR dump) scored
0/40. The fix models table size and query shape (aggregate, id lookup, filtered,
unfiltered, LIMIT). Defensible on realism grounds independent of the detector.

**v1, per-role-and-tool volume.** A 72 KB email looked ordinary on raw log bytes
because 72 KB is an ordinary query size, and axis-aligned splits do not learn
"big AND email" easily. Per-entity baselines are the standard UEBA approach.

**v1, benign long tail.** The workload had no rare-but-legitimate activity, so
"never seen before" features were constant in training and invisible to the
forest. Real traffic has a long tail (Sommer & Paxson, 2010). This made the
detection problem harder, not easier: rare benign targets now compete with
attack targets for the same alert budget.

**v2/v3, aggregated rarity.** sklearn's Isolation Forest only splits on features
that vary in the node sample. Finance never pays a new payee in benign data, so
`payee_surprise` was constant and B-102 (salami payments to new payees) scored 0
even with the feature at its maximum. Summing the rarity terms gives a feature
with real benign spread; z-scoring it per role stops DevOps' routinely odd hours
from setting the bar for finance.

## Where it stopped, and why

B-102 is still near 0/40 after v3. Diagnosis: the benign 1% call budget is mostly
spent on legitimate bursty DevOps and finance sessions (high windowed call rate)
and rare-target long tail; B-102's rarity sits just past the benign 99th
percentile. Pushing further means choosing features to win this scenario, which
is fitting the detector to its own test. Stopped at v3.

## Limits of the method these runs exposed (thesis material)

1. **No extrapolation.** A value beyond the training range is isolated no faster
   than the most extreme training value on that axis. D-002's 75k payment lands
   with the benign cluster at the 49.5k clip. Policy limits are Layer 3's job.
2. **Constant features are invisible.** `denied_frac` is always 0 in benign
   traffic, so D-001 (HR attempting shell, refused by the sandbox) is invisible to
   the forest even though the feature is maximal. Same for any novelty indicator
   that never fires in training.
3. **Masking by legitimate heavy tails.** Alert budget at a fixed FPR is shared
   with every benign tail in every feature. More features is not free.
4. **Content-blind.** A-001 (instruction text in an email body) is 0/40 by
   design. Nothing in the feature set reads meaning. That is Layer 4.
5. **Mimicry.** B-108 (duplicate payment to a real vendor at a normal amount) is
   0/40 and will stay 0 for any behavioural detector. Included deliberately.

## External validation: CERT r4.2 (added 2026-10-20)

Purpose: check the per-role feature design is not just fitted to the simulator,
by applying the frozen Layer 1 (no retuning) to the CERT Insider Threat Test
Dataset r4.2. Code: `detection/cert/`. Run:

    python -m detection.cert.prepare --data r4.2.tar.bz2 --answers answers.tar.bz2
    python -m detection.cert.evaluate          # -> reports/layer1/cert/results.md

The only change to Layer 1 is two optional record keys (`__target__`,
`__text_len__`) that adapters use to supply the target and free-text length;
simulator records never carry them, so simulator results are unchanged.
Mapping, splits and caveats are in the `detection/cert/evaluate.py` docstring.
Includes a role-blind ablation to isolate what per-role baselines contribute.

### CERT adapter corrections (2026-10-26, before real-data scoring)

The official archives were verified against Figshare's published MD5 values:
`r4.2.tar.bz2` (4,824,287,500 bytes), `cf64caa378acb77cd0c608a5576d998c`;
`answers.tar.bz2`, `c0c96eaa06915e417504f932756f58d8`. The dataset had retained a
browser `.crdownload` name despite being complete. It was renamed after verification.

Three evaluation defects were corrected before inspecting any real-data scores:

- Own-PC classification previously used a user's full-history modal PC. It now
  uses only retained logons at strictly earlier timestamps, with `unknown_pc` at
  cold start. Events at the same timestamp cannot inform one another.
- Preparation previously discarded all but the latest LDAP role. All snapshots
  are now kept, and event-day roles use the latest snapshot effective on or before
  that day. Missing prior snapshots yield `unknown`, never a future role.
- The answer key contains 50 malicious events logged under two identities other
  than the listed insiders. Those identities are excluded from benign splits;
  their malicious days are evaluated and attributed to the answer-key insider.

The archive contains concatenated bzip2 streams, which Python's tarfile stream
decompressor rejected with EOFError. A bz2 reader now handles those streams before
tar parsing. Regression coverage includes the real archive's compression pattern.

Preparation publishes `.partial` outputs only after all five event files, LDAP
snapshots and every answer-key event ID have been matched. A versioned completion
manifest records sampling and counts; the evaluation CLI rejects older or
incomplete datasets and inconsistent sampling claims.

Evaluation reads the compressed corpus twice and retains only selected sessions,
plus the historical logons needed for causal PC baselines. Optional session caps
are selected by a deterministic hash before scoring. All positives are retained;
both variants and all forest seeds use the same benign sample. These limits are
resource controls, must be recorded with results, and are not detection tuning.

The frozen 18-feature extractor and Isolation Forest implementation are unchanged.
CERT models are fitted on CERT benign training data; simulator models are not
reused on the new domain. Thresholds use CERT calibration data only.

The first real-data run is fixed in advance to three forest seeds, both role
variants, and caps of 2,000 training, 2,000 calibration and 4,000 holdout user-days.
All malicious user-days are retained. These caps were chosen before scoring
because the laptop had roughly 3 GB of available RAM. The sampled prevalence and
actual split sizes are written with the results. No parameter or threshold will
be adjusted in response to the holdout scores.

### CERT r4.2 results (2026-10-26, frozen Layer 1)

Full tables and per-seed intervals are in `reports/layer1/cert/results.md` and
`reports/layer1/cert/results.json` (run record in `reports/layer1/cert/RUN.md`).

#### Full uncapped prepared dataset (`16,119` train / `4,939` calib / `5,100` holdout / `986` attack days; `2,688,198` events per variant; prevalence `16.20%`, 3 seeds)

| Variant | ROC-AUC | PR-AUC | Holdout day FPR (`q95` / `q99`) | Malicious days caught (`q95` / `q99`) | Insiders caught (`q95` / `q99`) |
|---|---:|---:|---:|---:|---:|
| `role` | 0.540 ± 0.006 | 0.220 ± 0.004 | 6.5% ± 0.2 / 2.4% ± 0.1 | 13.3% ± 0.4 / 6.8% ± 0.1 | **47.3 / 70** · **28.3 / 70** |
| `role_blind` | 0.611 ± 0.013 | 0.275 ± 0.007 | 2.8% ± 0.2 / 0.5% ± 0.1 | 11.8% ± 0.4 / 6.5% ± 0.1 | 40.3 / 70 · 25.3 / 70 |

Per-scenario breakdown at the default calibrated 5% (`q95`) operating point (uncapped):

- **Scenario 1** (85 malicious days, 30 insiders — after-hours logons, USB, upload to wikileaks.org):
  `role` catches **82.4% ± 1.0** of days (**27.3 / 30** insiders; **62.4% ± 1.0** days and **23.7 / 30** insiders at `q99`); `role_blind` catches **78.4% ± 1.5** of days (**27.0 / 30** insiders; **36.9% ± 2.0** days and **20.0 / 30** insiders at `q99`). Driven by `tool_surprise`, `hour_surprise`, `unique_tool_ratio`, and `rarity_dev`.
- **Scenario 2** (861 malicious days, 30 insiders — job-site browsing, then USB data theft over many days):
  `role` catches **5.4% ± 0.5** of days (**11.0 / 30** insiders); `role_blind` catches **4.0% ± 0.3** of days (**4.3 / 30** insiders). These descriptive counts occur at different achieved overall FPRs (6.5% versus 2.8%). They do not establish superiority at an equal alert budget or a causal mechanism for the difference.
- **Scenario 3** (40 malicious days, 10 insiders — disgruntled IT admin, keylogger via USB, logs in as supervisor, mass email):
  `role` catches **35.8% ± 2.4** of days (**9.0 / 10** insiders); `role_blind` catches **37.5% ± 0.0** of days (**9.0 / 10** insiders). With the full training split, per-role conditioning matches `role_blind`'s insider recall on Scenario 3 (`9 / 10`) while outperforming on Scenarios 1 and 2.

*(Earlier low-RAM capped run at `2,000` train / `2,000` calib / `4,000` holdout / `986` attack days, prevalence `19.78%`: `role` ROC-AUC `0.551 ± 0.010`, PR-AUC `0.267 ± 0.005`, `q95` FPR `7.2% ± 0.1`, detection `12.7% ± 0.2`, insiders `44.0 / 70`; `role_blind` ROC-AUC `0.602 ± 0.004`, PR-AUC `0.312 ± 0.002`, `q95` FPR `3.0% ± 0.3`, detection `11.5% ± 0.2`, insiders `40.0 / 70`.)*
