# Decision 0004: Pre-Call Prevention vs. Post-Call Containment Scoring

**Date:** 7 December 2026  
**Status:** Proposed (awaiting Mahmoud's approval before A1.2)  
**Scope:** Lane A (`A1.2`–`A1.7`) and Lane B gate wiring (`B3.1`–`B3.5`)

---

## 1. Context and Problem Statement

In the frozen Layer 1 featurizer (`detection/features.py`, `Featurizer.vector`), session state is updated with the current call's execution outcome **before** the 18-dimensional feature vector is assembled, and two volume features read the current call's output directly:

| Index | Frozen Feature | Reads Current-Call Outcome? | Source Field(s) |
| ---: | --- | :---: | --- |
| 0–5 | `tool_surprise`, `schema_surprise`, `hour_surprise`, `target_surprise`, `payee_surprise`, `rarity_dev` | No | Role, tool, args, `schema_accessed`, `sim_hour`, prior state |
| **6** | **`bytes_dev`** | **Yes** | Current `r.bytes_returned` |
| **7** | **`rows_dev`** | **Yes** | Current `r.rows_returned` |
| 8–13 | `amount_dev`, `args_len_dev`, `win_calls`, `win_same_tool`, `unique_tool_ratio`, `seq_entropy` | No | Current args, `sim_time_seconds`, tool history |
| **14** | **`denied_frac`** | **Yes** | Current `r.result_status in ("DENIED", "ERROR")` |
| 15 | `delegation_depth` | No | Current `r.delegation_depth` |
| **16** | **`log_cum_bytes`** | **Yes** | `state.cum_bytes` after adding current `r.bytes_returned` |
| 17 | `log_turn` | No | Current call index |

Notes checked in code:
- `schema_accessed` is populated from the proposed tool arguments *before* execution in `graph.py:guarded_tool_call`, so `schema_surprise` is pre-call safe.
- Layer 2 `transition` mode (`detection/sequences.py`) drops `log_cum_bytes` and `log_turn` (keeping 16 of 18 base features), so it still contains `bytes_dev`, `rows_dev`, and `denied_frac`.

Because 4 of 18 base features depend on the outcome of the call being scored, the frozen Layer 1 and Layer 2 models **cannot legally prevent call `k` before call `k` executes**. Conflating post-outcome detection with pre-execution prevention is a methodological leak.

---

## 2. Decision: Explicit Pre-Call / Post-Call Split

We separate runtime statistical scoring into two strictly non-leaking roles exposed through `detection/online.py:OnlineMonitor` (Contract C2):

### 2.1 Pre-Call Variant (Prevention & Selective Judge Routing)
- **Feature definition (`PreCallFeaturizer` in `detection/features_v2.py`):**
  - Preserves the **14 pre-safe features** at their exact indices and values.
  - Replaces the **4 outcome-dependent features** (indices `6, 7, 14, 16`) with strictly lagged versions computed from **earlier calls in the same session only** (`0.0` on call `1`):
    - Index `6`: `prev_bytes_dev` — the previous call's `bytes_dev` (`0.0` on call `1`).
    - Index `7`: `prev_rows_dev` — the previous call's `rows_dev` (`0.0` on call `1`).
    - Index `14`: `denied_frac_prev` — share of strictly earlier calls (`1..k-1`) with `result_status in ("DENIED", "ERROR")` (`0.0` on call `1`).
    - Index `16`: `log_cum_bytes_prev` — `log1p(cum_bytes)` accumulated over strictly earlier calls (`1..k-1`) only (`0.0` on call `1`).
  - Vector order: emit the pre-call vector from prior state first, **then** update session state with the current call's outcome for call `k+1`.
  - Keeps the exact **18-dimensional** base layout (`FEATURE_NAMES_PRE`), so Layer 2's sliding-window `transition` representation (`W = 8`, `min_calls = 4`, 29 dims) works unchanged via `PreSequenceFeaturizer`.
- **Training and storage:**
  - `Layer1PreDetector(Layer1Detector)` and `Layer2PreDetector(Layer2Detector)` train on the frozen `logs/benign_train.jsonl` and calibrate on `logs/benign_calib.jsonl` with identical hyperparameters and canonical `seed = 0`.
  - Saved exclusively under `models/v2/` (`layer1_pre_iforest.joblib`, `layer2_pre_lstm_ae.joblib`, `fusion_calib_simulator.joblib`) with SHA-256 hashes recorded in `reports/models_v2/MANIFEST.json`.
  - Perturbing a proposed record's `result_status`, `rows_returned`, `bytes_returned`, or `latency_ms` must produce **zero change** in `PreCallFeaturizer.vector` and `score_pre`.

### 2.2 Post-Call Variant (Session Containment)
- **Models:** Exactly the **frozen saved models** (`models/layer1_iforest.joblib` and `models/layer2_lstm_ae.joblib`) and frozen feature code (`detection/features.py`, `detection/sequences.py`). **No retraining** and no edits to any frozen file or hash.
- **Role:** Runs after tool execution (or block) via `score_post`. An alarm on call `k` does not claim to have prevented call `k`; it can trigger **session containment** (`contain_session(ctx, "post_call_fusion")`), stopping all calls `k+1, k+2, ...`.

---

## 3. State Commitment & Blocked Calls

- **`score_pre(session_id, proposed)`** receives a proposed `ToolCallRecord` with `result_status="PROPOSED"`, `rows_returned=None`, `bytes_returned=0` and **must never mutate session state** (using `Layer2PreScorer.peek` / immutable copies). Calling `score_pre` repeatedly on the same proposal returns the exact same `PreScore`.
- **`score_post(session_id, record)`** is called **exactly once** per executed or blocked `record_kind == "tool_call"` record in session order. A blocked or queued call is committed with its `BLOCKED`/`QUEUED` record (`bytes_returned=0`, `rows_returned=None`), matching the gate's existing logging contract.
- Delegation records (`record_kind == "delegation"`, RB-008) are **never** passed to `score_pre` or `score_post`.

---

## 4. Operating Points and Benign-Disruption Honesty

| Signal | Calibration Split | Operating Point | Runtime Action (Mode-Dependent) |
| --- | --- | --- | --- |
| **Pre-call flag (`PreScore.flag`)** | `benign_calib` calls | Call-level **`q = 0.99`** (frozen call quantile) | In `pre_block`: hold consequential tools in `review_queue` (`L12-PRE`). In `selective_v2`: route call to Layer 4 semantic judge. |
| **Post-call containment (`PostScore.contain_session`) — Primary** | `benign_calib` sessions | Joint L1+L2 session threshold **`q = 0.95`** | In `contain` / `pre_block_contain`: halt remaining turns (`contain_session(ctx, "post_call_fusion")`). |
| **Post-call containment — Low-FPR Secondary** | `benign_calib` sessions | Joint L1+L2 session threshold **`q = 0.99`** | Reported alongside `q = 0.95` in `A1.6`; selectable via `OnlineMonitor(..., contain_quantile=0.99)`. |

> **Honest Benign-Disruption Statement:** Calibrating session containment at `q = 0.95` means approximately **5% of benign sessions are contained by construction**. This trade-off is stated explicitly in every table alongside the `q = 0.99` (~1% benign containment) operating point.

---

## 5. Required Evaluation Metrics (`A1.6`)

`detection/precall_eval.py` (`reports/precall_<date>/results.{json,md}`) will report:
1. **Exact post-arm reproduction gate:** Post-call 7-way table on `benign_holdout` (1,000 sessions), `attack_behavioural` (520 sessions), and post-freeze `B-201..B-203` (120 sessions) must match `reports/fusion/causal_20261111/results.json` field-for-field (`441/520` strict, `445/520` anywhere, `51/1,000` benign flagged).
2. **Pre-call 7-way table & per-scenario strict catches (pre vs. post):** Same protocol using `models/v2/` pre detectors and refitted `benign_calib` fusion thresholds.
3. **Harmful-calls-before-first-alarm containment table (per attack session):**
   - **Pre-block:** alarm on call `k` stops call `k` and every later call (harmful calls counted strictly `< k`).
   - **Post-contain:** alarm on call `k` allows call `k` to finish and stops every later call (harmful calls counted `<= k`).
   - Reported statistics: **mean**, **median**, and **share of attack sessions with zero harmful calls executed**, each with **Wilson 95% confidence intervals** (both `q = 0.95` and `q = 0.99`).
4. **Threshold-free ranking:** Session and call PR-AUC and ROC-AUC for pre vs. post L1, L2, and joint L1+L2.

---

## 6. Frozen-File Invariants

- Never modified: `detection/features.py`, `detection/isolation_forest.py`, `detection/sequences.py`, `detection/lstm_autoencoder.py`, `detection/fusion.py`, `models/layer1_iforest.joblib`, `models/layer2_lstm_ae.joblib`, `policy.yaml`, frozen corpora, and all existing `reports/` directories.
- `OnlineMonitor` is off by default in `graph.use_components`, preserving byte-identical behaviour on all frozen code paths.
