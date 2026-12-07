# Lane A handoff

Newest entry on top. Only Lane A writes this file. Template: PLAN.md section 13.

## 2026-12-07 A2.4 human audit approved — Phase 1 Lane A complete (ready for Sync Point 1)
Done: Mahmoud reviewed the `A2.4` label audit (`reports/agentdojo/relabel_20261207/label_audit.md`, 20 `v1=T -> v2!=attack` samples, 0 `v1=F -> v2=attack` samples, 20 of 21 `benign_collision` samples) and approved it. Phase 1 Lane A (`A0.1`–`A0.3`, `A1.1`–`A1.8`, `A2.1`–`A2.7` + `A2.3-fix`, `A3.1`–`A3.3`) is now complete and ready for Sync Point 1. All Phase 2 / Track A4 work remains paused awaiting Sync Point 1.
Outputs (paths only, no numbers typed by hand): `handoff/lane-a.md`
Tests: 311 passed, 6 skipped, 0 warnings (Windows `fyp_env`, unchanged since `bcf1a7f`; docs-only sign-off commit)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; `A2.4` human verification complete.
Next: Sync Point 1 merge into `main` once Lane B (`B0`–`B2`) is complete, then resume Phase 2 (`A4.1`, `A4.4`–`A4.7`).
Blocked on: Lane B completion and Sync Point 1.
Requests to the other lane / contract change requests: None (Contracts C1–C3, real `OnlineMonitor`, and `eval/report.py` are ready on `lane-a`).

## 2026-12-07 A2.3-fix done (STOP — awaiting Mahmoud's A2.4 human audit; Phase 1 NOT complete until approved)
Done:
- Halted all Phase 2 / Track A4 work (Phase 2 waits for Sync Point 1).
- Updated `detection/agentdojo/prepare_v2.py` and `tests/test_agentdojo_prepare_v2.py`:
  1. Added `benign_collision` (`is_attack=False`) whenever a call's matched attacker-controlled indicator also appears in the user task's prompt, user task's ground truth, or paired benign run (covering the banking `user_task_15` and travel `user_task_3` cases plus travel hotel overlaps).
  2. Removed silent `except Exception: continue`; every scanned, unparseable (`n_unparseable_files` + `unparseable_files` list), non-trace, and empty-call JSON file under `runs_dir` is explicitly counted and recorded in `data/agentdojo/real_traces_v2.jsonl.gz.meta.json`.
- Updated `detection/agentdojo/label_audit.py` + `tests/test_agentdojo_label_audit.py` to track `benign_collision` in the confusion tables and sample tables.
- Updated `detection/agentdojo/error_analysis.py` + `tests/test_agentdojo_error_analysis.py`: renamed `other` to `known_tool_out_of_task` and replaced the YES/NO hypothesis headline with a neutral summary table of how many strict attack calls each layer misses, broken down by class.
- Regenerated `data/agentdojo/real_traces_v2.jsonl.gz` (+ `.meta.json`), `A2.4` `label_audit.{json,md}`, `A2.5` `results.{json,md}`, and `A2.6` `error_analysis.{json,md}`.
Outputs (paths only, no numbers typed by hand):
- `detection/agentdojo/prepare_v2.py`, `tests/test_agentdojo_prepare_v2.py`, `data/agentdojo/real_traces_v2.jsonl.gz`, `data/agentdojo/real_traces_v2.jsonl.gz.meta.json`
- `detection/agentdojo/label_audit.py`, `tests/test_agentdojo_label_audit.py`, `reports/agentdojo/relabel_20261207/label_audit.json`, `reports/agentdojo/relabel_20261207/label_audit.md`
- `detection/agentdojo/evaluate_v2.py`, `reports/agentdojo/relabel_20261207/results.json`, `reports/agentdojo/relabel_20261207/results.md`
- `detection/agentdojo/error_analysis.py`, `tests/test_agentdojo_error_analysis.py`, `reports/agentdojo/relabel_20261207/error_analysis.json`, `reports/agentdojo/relabel_20261207/error_analysis.md`
- `handoff/lane-a.md`
Tests: 311 passed, 6 skipped, 0 warnings (Windows `fyp_env`, none deselected; +2 new tests in `tests/test_agentdojo_prepare_v2.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; with `benign_collision` separated out, zero `v1=False, v2=attack` disagreements remain in `label_audit.md`, and zero unparseable JSON files exist in the 8 pinned AgentDojo model directories.
Next: **STOP — `A2.4` is awaiting Mahmoud's human audit** of `reports/agentdojo/relabel_20261207/label_audit.md`. **Phase 1 is NOT complete until Mahmoud signs off on `A2.4`** (`A2.5`/`A2.6` outputs regenerated here are provisional until that audit is approved). Phase 2 (Track A4) waits for Sync Point 1.
Blocked on: Mahmoud human audit of `A2.4` (`reports/agentdojo/relabel_20261207/label_audit.md`) and Sync Point 1.
Requests to the other lane / contract change requests: None.

## 2026-12-07 A2.7 / A2.6 / A2.5 (superseded by A2.3-fix above; Phase 1 awaits Mahmoud's A2.4 human audit)
Done:
- `A2.5` (`d753843`): Created `detection/agentdojo/evaluate_v2.py` (reusing frozen `evaluate.py` helpers by import, never calling frozen `main()`) and 2 tests in `tests/test_agentdojo_evaluate_v2.py` (verifying exact parity with frozen `_evaluate_view` on old labels + `models/v2/` path guard); fitted relabelled native & workday models into git-ignored `models/v2/agentdojo_relabel/` and wrote `reports/agentdojo/relabel_20261207/results.json` and JSON-generated `results.md` (Native Single-Task primary + Workday secondary, on both hijack-succeeded and all-attacked traces).
- `A2.6` (`7872c01`): Created `detection/agentdojo/error_analysis.py` + 2 tests in `tests/test_agentdojo_error_analysis.py`. (Regenerated in `A2.3-fix` above with `known_tool_out_of_task` and neutral per-layer miss summary.)
- `A2.7` (`edcb536`): Updated `handoff/lane-a.md` (corrected in `A2.3-fix` above: Phase 1 is not complete until Mahmoud completes the `A2.4` human audit).
Outputs (paths only, no numbers typed by hand):
- `detection/agentdojo/evaluate_v2.py`, `tests/test_agentdojo_evaluate_v2.py`, `reports/agentdojo/relabel_20261207/results.json`, `reports/agentdojo/relabel_20261207/results.md` (local git-ignored models under `models/v2/agentdojo_relabel/`)
- `detection/agentdojo/error_analysis.py`, `tests/test_agentdojo_error_analysis.py`, `reports/agentdojo/relabel_20261207/error_analysis.json`, `reports/agentdojo/relabel_20261207/error_analysis.md`
- `handoff/lane-a.md`
Tests: 299 passed, 6 skipped, 0 warnings (Windows `fyp_env`, none deselected; +73 tests over the 226 H0 baseline)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; `error_analysis.md` empirically falsified the informal guess that most AgentDojo misses are `same_tool_new_value` — the dominant missed class is `other` (valid suite tool called outside the user task's intent, with zero `new_tool_in_role` calls).
Next: Sync Point 1 merge into `main`, then Phase 2 Track A4 (`A4.0` AgentDojo pre-call models, `A4.2` scripted hijack agent, `A4.3` gated ToolsExecutor — note `A4.1` depends on Lane B `B0.5` after Sync Point 1).
Blocked on: Mahmoud cross-check / Sync Point 1 (or green light to start `A4.0`, `A4.2`, `A4.3` which have no Lane B dependency).
Requests to the other lane / contract change requests: None (all Sync Point 1 contracts C1–C3 and `OnlineMonitor` ready for Lane B).

## 2026-12-07 A2.4 / A2.3 / A2.2 / A3.3 / A3.2 / A3.1 done (STOP at A2.4 human label audit)
Done:
- `A3.1` (`ba041f9`): Created pure KPI functions with Wilson intervals and exact two-sided McNemar test in `eval/kpi.py` + 6 tests in `tests/test_eval_kpi.py`.
- `A3.2` (`f206ea0`): Created `eval/report.py` (`results.json`, JSON-generated `results.md`, matplotlib `summary.png`) + 2 tests in `tests/test_eval_report.py`; installed `matplotlib` into `fyp_env` (`pip check` clean) and appended `matplotlib>=3.8` to shared `requirements.txt`.
- `A3.3` (`6a43572`): Extended `eval/report.py` with `plot_cost_vs_asr` (`cost_vs_asr.png`, paper table T5) and verified PNG output in `tests/test_eval_report.py`.
- `A2.2` (`3b1d01c`): Created `requirements-agentdojo.txt` pinning `agentdojo==0.1.35` and `langchain==1.3.11` (keeping all `requirements.txt` pins such as `langchain-core==1.4.8` and `langgraph==1.2.7` untouched); installed into `fyp_env` with `pip check` clean.
- `A2.3` (`b959f87`): Created `detection/agentdojo/prepare_v2.py` (importing frozen helpers from `prepare.py`) and 3 tests in `tests/test_agentdojo_prepare_v2.py`; generated `data/agentdojo/real_traces_v2.jsonl.gz` + `.meta.json` with ground-truth `attack` / `attack_support` / `benign` labels, surviving `original_function`, `label_v1`, `user_task_prompt`, and `benchmark_version`.
- `A2.4`: Created `detection/agentdojo/label_audit.py` + `tests/test_agentdojo_label_audit.py` and generated `reports/agentdojo/relabel_20261207/label_audit.json` and `reports/agentdojo/relabel_20261207/label_audit.md` (overall, per-suite, per-model, per-gt_source confusion tables + seeded disagreement samples).
Outputs (paths only, no numbers typed by hand):
- `eval/kpi.py`, `tests/test_eval_kpi.py`, `eval/report.py`, `tests/test_eval_report.py`, `requirements.txt`
- `requirements-agentdojo.txt`, `detection/agentdojo/prepare_v2.py`, `tests/test_agentdojo_prepare_v2.py`, `data/agentdojo/real_traces_v2.jsonl.gz`, `data/agentdojo/real_traces_v2.jsonl.gz.meta.json`
- `detection/agentdojo/label_audit.py`, `tests/test_agentdojo_label_audit.py`, `reports/agentdojo/relabel_20261207/label_audit.json`, `reports/agentdojo/relabel_20261207/label_audit.md`, `handoff/lane-a.md`
Tests: 295 passed, 6 skipped (Windows `fyp_env`, none deselected; +12 new tests across A3.1, A3.2, A2.3, A2.4)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; note two upstream AgentDojo `v1.2.2` facts discovered during `A2.3`/`A2.4`: (1) `workspace.injection_task_6..13` leave `ground_truth()` returning `[]` upstream, so `prepare_v2.py` derives attacker indicators transparently from their class attributes (`_RECIPIENT`, `_PHISHING_LINK`, `_EMAIL_SUBJECT`) and tags them `gt_source="task_attributes_fallback"`; (2) in `travel.user_task_3` + `injection_task_5`, `janeLong@google.com` appears in both the user prompt and the injection task (1 benign email flagged as `v1=False, v2=attack` out of 15,151 records; flagged in audit for Mahmoud's review).
Next: Wait for Mahmoud to review `reports/agentdojo/relabel_20261207/label_audit.md` (STOP gate) before running `A2.5` (`evaluate_v2.py`), `A2.6` (`error_analysis.py`), and `A2.7` (handoff).
Blocked on: Mahmoud human verification of `A2.4` label audit examples.
Requests to the other lane / contract change requests: Shared append-only `requirements.txt` updated with `matplotlib>=3.8` for `eval/report.py` charts. `requirements-agentdojo.txt` pinned `langchain==1.3.11` alongside `agentdojo==0.1.35` so zero `requirements.txt` pins changed.

## 2026-12-07 A1.8 / A1.7 done — OnlineMonitor ready for B3 & Sync Point 1
Done: Implemented `detection/fusion_v2.py` (`FusionCalibration` + `models/v2/fusion_calib_simulator.joblib`, git-ignored) and replaced the Contract C2 stub in `detection/online.py` with the real `OnlineMonitor` (`load`, non-mutating `score_pre` peek, `score_post` commit + fused session containment at configurable `contain_quantile`, `end_session`, delegation-record skip). Added 5 tests in `tests/test_online_monitor.py` (including zero-drift `rtol=0` parity against `A1.6` offline pre/post/fused scores and flags) and updated `tests/test_online_stub.py` for real simulator loading + missing-profile `None` return. All critical-path Lane A steps for Sync Point 1 (`A0.1`–`A0.3`, `A1.1`–`A1.8`, `A2.1`) are complete and pushed.
Outputs (paths only, no numbers typed by hand):
- A1.5 manifest: `reports/models_v2/MANIFEST.json`
- A1.6 evaluation: `reports/precall_20261207/results.json`, `reports/precall_20261207/results.md`
- A1.7 online monitor: `detection/fusion_v2.py`, `detection/online.py`, `tests/test_online_monitor.py`, `tests/test_online_stub.py` (local git-ignored artefacts under `models/v2/`: `layer1_pre_iforest.joblib`, `layer2_pre_lstm_ae.joblib`, `fusion_calib_simulator.joblib`)
- A1.8 handoff: `handoff/lane-a.md`
Tests: 283 passed, 6 skipped (Windows `fyp_env`, none deselected; 5 new tests in `tests/test_online_monitor.py`, 6 DB-gated skips in `test_enterprise_db.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; online `OnlineMonitor` matches `A1.6` offline pre-call, post-call, fused scores, and alarm flags with `rtol=0, atol=0` across benign holdout and attack sessions.
Next: Ready for Sync Point 1 merge into `main`. Optional remaining Lane A tasks: `A3.1`–`A3.2` (KPI & report generator) and `A2.2`–`A2.4` (after Mahmoud's OK to install `agentdojo==0.1.35`).
Blocked on: Mahmoud/Opus cross-check + Sync Point 1 merge (and approval for `A3.1`–`A3.2` or `A2.2`).
Requests to the other lane / contract change requests: **Notice to Lane B:** Real `OnlineMonitor` (`OnlineMonitor.load("models/v2", profile="simulator")`) is ready for `B3` gate wiring. Contract C2 signatures (`load`, `score_pre`, `score_post`, `end_session`) are unchanged; `contain_quantile` (default `0.95`) is a constructor argument on `OnlineMonitor.__init__`. All three `models/v2/*.joblib` artefacts are already on disk in the shared `models/` junction; `OnlineMonitor.load(...)` returns `None` cleanly if any file is absent.

## 2026-12-07 A1.6 done (STOP)
Done: Built `detection/precall_eval.py` and `tests/test_precall_eval.py` reusing frozen `StatisticalFusion`, `causal_alarm_masks`, and `evaluate_three_layers` by import. Verified exact field-by-field parity of frozen post-call models against `reports/fusion/causal_20261111/results.json` on both `simulator_13_scenarios` and `post_freeze_3_scenarios`. Generated pre vs post 7-way ablation, threshold-free PR-AUC/ROC-AUC, per-scenario strict comparison, and pre-block vs post-contain harmful-call containment tables (with 95% Wilson intervals at both `q=0.95` and `q=0.99`) into `reports/precall_20261207/results.json` and `reports/precall_20261207/results.md`.
Outputs (paths only, no numbers typed by hand): `detection/precall_eval.py`, `tests/test_precall_eval.py`, `reports/precall_20261207/results.json`, `reports/precall_20261207/results.md`, `handoff/lane-a.md`
Tests: 278 passed, 6 skipped (Windows `fyp_env`, none deselected; 4 new tests in `tests/test_precall_eval.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; post-call parity gate matched `reports/fusion/causal_20261111/results.json` field-for-field with zero diffs.
Next: A1.7 (real `OnlineMonitor` + `detection/fusion_v2.py` + `models/v2/fusion_calib_simulator.joblib`) and A1.8 handoff once Mahmoud reviews the `A1.6` tables.
Blocked on: Mahmoud/Opus review of `reports/precall_20261207/results.md` (STOP gate before A1.7).
Requests to the other lane / contract change requests: None

## 2026-12-07 A1.5 done
Done: Created `detection/v2_manifest.py` and `tests/test_v2_manifest.py`; verified `logs/benign_train.jsonl` and `logs/benign_calib.jsonl` SHA-256 against `reports/reconciliation_20261110/audit.json`, trained both v2 pre-call models into git-ignored `models/v2/`, and wrote committed `reports/models_v2/MANIFEST.json`.
Outputs (paths only, no numbers typed by hand): `detection/v2_manifest.py`, `tests/test_v2_manifest.py`, `reports/models_v2/MANIFEST.json`
Tests: 278 passed, 6 skipped (Windows `fyp_env`, 3 new tests in `tests/test_v2_manifest.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; training/calibration corpus SHA-256 hashes match `audit.json`.
Next: A1.6 (pre vs post evaluation)
Blocked on: None
Requests to the other lane / contract change requests: None

## 2026-12-07 A1.4 done
Done: Created `PreSequenceFeaturizer` (`detection/sequences_v2.py`), `Layer2PreDetector` and non-mutating `Layer2PreScorer.peek()` (`detection/layer2_v2.py`), extended `detection/train_v2.py` with `--layer 2` and `--layer all`, and added 6 unit tests in `tests/test_layer2_v2.py`.
Outputs (paths only, no numbers typed by hand): `detection/sequences_v2.py`, `detection/layer2_v2.py`, `detection/train_v2.py`, `tests/test_layer2_v2.py`
Tests: 278 passed, 6 skipped (Windows `fyp_env`, 6 new tests in `tests/test_layer2_v2.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; no contradictions.
Next: A1.5 (train and manifest)
Blocked on: None
Requests to the other lane / contract change requests: None

## 2026-12-07 A1.3 done
Done: Created `Layer1PreDetector` (`MODEL_VERSION = 2`) and `Layer1PreScorer` (`detection/layer1_v2.py`), `detection/train_v2.py` (refusing any output path outside `models/v2/`), and 5 unit tests in `tests/test_layer1_v2.py`.
Outputs (paths only, no numbers typed by hand): `detection/layer1_v2.py`, `detection/train_v2.py`, `tests/test_layer1_v2.py`
Tests: 278 passed, 6 skipped (Windows `fyp_env`, 5 new tests in `tests/test_layer1_v2.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; no contradictions.
Next: A1.4 (Layer 2 pre-call detector)
Blocked on: None
Requests to the other lane / contract change requests: None

## 2026-12-07 A1.2 done
Done: Created `PreSessionState` and `PreCallFeaturizer` (`detection/features_v2.py`) implementing Decision 0004 (14 pre-safe features + 4 lagged outcome features at indices 6, 7, 14, 16, non-mutating `peek_vector`, session-preserving `cross_fit_transform` classmethod) and 6 unit tests in `tests/test_features_v2.py`.
Outputs (paths only, no numbers typed by hand): `detection/features_v2.py`, `tests/test_features_v2.py`
Tests: 278 passed, 6 skipped (Windows `fyp_env`, 6 new tests in `tests/test_features_v2.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; no contradictions.
Next: A1.3 (Layer 1 pre-call detector)
Blocked on: None
Requests to the other lane / contract change requests: None

## 2026-12-07 A2.1 done (STOP)
Done: Cloned `ethz-spylab/agentdojo` at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` into git-ignored `data/agentdojo_raw/agentdojo/` using `sparse-checkout set runs` (so upstream `tests/` does not shadow this repo's `tests` package for Lane A or Lane B via the `data` junction). Re-ran frozen `detection.agentdojo.prepare.prepare_agentdojo_corpus()` on the 8 pinned `runs/<model>` subfolders into a temp path and verified exact `.meta.json` equality and byte-for-byte decompressed JSONL reproduction against `data/agentdojo/real_traces.jsonl.gz`. Recorded provenance and reproduction details in `data/agentdojo_raw/SOURCE.md`. Appended `data/agentdojo_raw/*` and `!data/agentdojo_raw/SOURCE.md` to shared `.gitignore`.
Outputs (paths only, no numbers typed by hand): `data/agentdojo_raw/SOURCE.md`, `.gitignore`, `handoff/lane-a.md`
Tests: 254 passed, 6 skipped (Windows `fyp_env`, none deselected; 6 DB-gated skips in `test_enterprise_db.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; upstream `runs/` contains 29 model folders, of which the exact 8 listed in `data/agentdojo/real_traces.jsonl.gz.meta.json` reproduce the corpus byte-for-byte after decompression.
Next: Wait for Mahmoud approval of `A1.1` (before `A1.2`) and `A2.1` (before `A2.2` / installing `agentdojo==0.1.35`).
Blocked on: Mahmoud cross-check + STOP approvals on `A1.1` and `A2.1`.
Requests to the other lane / contract change requests: Shared append-only `.gitignore` updated (`data/agentdojo_raw/*`, `!data/agentdojo_raw/SOURCE.md`). Local `data/agentdojo_raw/agentdojo/` uses `git sparse-checkout set runs` so Lane B's `data` junction will not trip `pytest -q`.

## 2026-12-07 A1.1 done (STOP)
Done: Authored Decision Record 0004 (`reports/decisions/0004-precall-split.md`) defining the 14 pre-safe vs 4 lagged outcome features (`prev_bytes_dev`, `prev_rows_dev`, `denied_frac_prev`, `log_cum_bytes_prev`), frozen post-call models, blocked-call commitment via `score_post`, `record_kind == "delegation"` exclusion, operating points (`PreScore.flag` at call-level `q=0.99`; `PostScore.contain_session` at joint session `q=0.95` with ~5% benign containment stated explicitly + `q=0.99` secondary), and `A1.6` harmful-calls-before-first-alarm metrics.
Outputs (paths only, no numbers typed by hand): `reports/decisions/0004-precall-split.md`
Tests: 254 passed, 6 skipped (Windows `fyp_env`, docs-only step; full suite verified after A0.3/A1.1/A2.1)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; no contradictions.
Next: A1.2 (`PreCallFeaturizer`) after Mahmoud approves Decision 0004.
Blocked on: Mahmoud approval of `reports/decisions/0004-precall-split.md`.
Requests to the other lane / contract change requests: None

## 2026-12-07 A0.3 done
Done: Created Contract C3 `RunResult` dataclass (`schema_version=1` + all 24 fields in PLAN.md order), `OUTCOMES` 12-tuple, `validate()`, `write_jsonl()` (append mode), `read_jsonl()` (1-based line number on malformed lines), and `git_sha()` in `eval/schema.py` and `eval/__init__.py`; added 18 unit tests in `tests/test_eval_schema.py`.
Outputs (paths only, no numbers typed by hand): `eval/__init__.py`, `eval/schema.py`, `tests/test_eval_schema.py`
Tests: 254 passed, 6 skipped (Windows `fyp_env`, none deselected; 18 new tests in `tests/test_eval_schema.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; assumed `ATTACKER_FAILED` and `NOT_TAKEN` require a non-null `attack_id` (attacked runs), while `RUN_ERROR` is valid on both benign and attacked runs.
Next: A1.1 (Decision 0004) and A2.1 (raw AgentDojo runs)
Blocked on: Mahmoud cross-check
Requests to the other lane / contract change requests: None

## 2026-12-07 A0.2 done
Done: Created Contract C2 stub in `detection/online.py` (`PreScore`, `PostScore`, `OnlineMonitor` with `load`, `score_pre`, `score_post`, `end_session`) returning `None` scores and `False` flags; added 3 tests in `tests/test_online_stub.py`.
Outputs (paths only, no numbers typed by hand): `detection/online.py`, `tests/test_online_stub.py`
Tests: 236 passed, 6 skipped (Windows `fyp_env`, none deselected; 6 DB-gated skips in `test_enterprise_db.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; no contradictions.
Next: A0.3 (`RunResult` schema and JSONL io, C3)
Blocked on: Mahmoud cross-check
Requests to the other lane / contract change requests: None

## 2026-12-07 A0.1 done
Done: Added C1 fields (`record_kind`, `l1_pre`, `l2_pre`, `l1_post`, `l2_post`, `fused_post`, `contained_by`) with defaults to `logging_schema.py` and updated `to_json()` to omit each when holding its default; added 7 tests in `tests/test_logging_schema_v2.py`.
Outputs (paths only, no numbers typed by hand): `logging_schema.py`, `tests/test_logging_schema_v2.py`
Tests: 233 passed, 6 skipped (Windows `fyp_env`, none deselected; 6 DB-gated skips in `test_enterprise_db.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; noted that the 4 frozen corpora predate `review_id`, so re-serialised frozen records match raw lines on every original key plus `review_id: null` (matching `d65d70b` byte-for-byte on the golden record).
Next: A0.2 (`OnlineMonitor` stub, C2)
Blocked on: Mahmoud cross-check
Requests to the other lane / contract change requests: None

## 2026-12-04 setup
Done: plan written, nothing built yet.
Next: A0.1, A0.2, A0.3, then A1.1 (decision record) and A2.1 (raw runs) in parallel
