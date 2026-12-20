# Executor Brief: Monday 7 December 2026

**Audience:** the AI agent(s) executing today's steps (Lane A and Lane B).
**Planner and reviewer:** Claude Opus in Mahmoud's main chat. After every step you send a Step Report (section 8); Opus checks it before Mahmoud pushes.
**Owner of every decision:** Mahmoud. Anything marked STOP or $GO waits for him.
**Companion files:** `PLAN.md` (authoritative step specs, contracts C1 to C5, rules; never edit it), `SPRINT_STATUS_20261207.md` (status and the revised 4-day schedule), `WEEKLY_PLAN_20261210.md` (original weekly plan).

If this brief and `PLAN.md` disagree, `PLAN.md` wins, except where section 3 of this brief records a fact checked in the code on 7 December that PLAN.md got slightly wrong. When in doubt: stop and ask.

---

## 1. Today in one picture

Goal for tonight: **Sync Point 1**. Both lanes merged into `main` with tests passing, so Tuesday can wire the online monitor into the gate and run the live Console pilot.

```
Lane A:  A0.1 -> A0.2 -> A0.3 -> A1.1 [STOP] -> A1.2 -> A1.3 + A1.4 -> A1.5 -> A1.6 [STOP] -> A1.7 -> A1.8
         A2.1 (background, any time after A0) [STOP: report reproduction]
         A3.1 -> A3.2 (only if time remains)
Lane B:  B0.1 -> B0.2, B0.3, B0.4 -> B0.5 [$GO]
         B1.1 -> B1.2, B1.3, B1.4 -> B1.5 [STOP if benign FPR > 1%] -> B1.6
         B2.1, B2.2, B2.3 (pulled forward from Tuesday)
Mahmoud: H0 leftovers, approvals, Docker dry run, Sync 1
```

Critical path: **A1.7 must be merged tonight.** Tuesday's B3 (gate wiring) and P2 (live pilot) depend on it. If you must drop something, drop A3 first, then A2.1, never A1.

---

## 2. Rules (condensed from PLAN.md section 3; the full text binds you)

1. **Session start:** read `PLAN.md`, `handoff/lane-a.md`, `handoff/lane-b.md`, `git log --oneline main -10`. Rebase your lane branch on `main`.
2. **One step, one commit.** Message starts with the step ID: `[A0.1] ...`. End every commit message with:
   ```
   Co-Authored-By: <your model> 
   ```
3. **Ownership (PLAN.md section 4):** edit only your lane's files. Need a change in the other lane's file? Write a request in your handoff file and skip that part.
   - Lane A owns: `detection/**` (new files only where frozen), `eval/**`, `paper/**`, `logging_schema.py`, `event_logger.py`, `normal_traffic.py`, `requirements-agentdojo.txt`, new `reports/` and `data/` folders it creates, their tests.
   - Lane B owns: `llm_provider.py`, `llm_budget.yaml`, `security_monitor.py`, `policy_v2.yaml`, `policy_agentdojo.yaml`, `graph.py`, `agent_runtime.py`, `mock_tools.py`, `review_queue.py`, `attack_context.py`, `enterprise/**`, `supabase/**`, `scripts/**`, `red_team/incidents.py`, `red_team/baseline.py`, `red_team/runner.py`, `red_team/scenarios.py`, new `red_team/policy_v2_*.py`, `incident_lab.py`, `demo*.py`, `live_demo.py`, `app.py`, their tests.
   - Shared, append only, mention in handoff: `tests/conftest.py`, `requirements.txt`, `.gitignore`.
4. **Frozen, never edit** (hashes in `reports/reconciliation_20261110/audit.json`): `detection/features.py`, `detection/isolation_forest.py`, `policy.yaml`, `models/layer1_iforest.joblib`, `models/layer2_lstm_ae.joblib`, the four corpora `logs/benign_train.jsonl`, `logs/benign_calib.jsonl`, `logs/benign_holdout.jsonl`, `logs/attack_behavioural.jsonl`, and the five `results.json` under `reports/layer1`, `reports/layer2`, `reports/fusion`, `reports/agentdojo`, `reports/layer2/cert`.
5. **Frozen by dependency, import or subclass only, never modify:** `detection/sequences.py`, `detection/lstm_autoencoder.py`, `detection/fusion.py`, `detection/train.py`, `detection/train_layer2.py`, `detection/agentdojo/prepare.py`, `detection/agentdojo/evaluate.py`, `red_team/behavioural.py`, `red_team/layer2_holdout_traces.py`, `workload.py`.
6. **Every existing folder under `reports/` is read-only.** New results go in new dated folders.
7. **Dangerous defaults. Never run these without an explicit new output path:**
   - `python -m detection.fusion` writes `reports/fusion/` (frozen).
   - `python -m detection.agentdojo.evaluate` writes `reports/agentdojo/` and saves models.
   - `python -m detection.train` overwrites `models/layer1_iforest.joblib`.
   - `python -m detection.train_layer2` overwrites `models/layer2_lstm_ae.joblib`.
   Safest: do not call any frozen `main()`. Import the functions you need.
8. **`state.py` is protected** (`EnterpriseState`, `SessionContext`). Add runtime keys to the `ctx` dict instead. If you think you need `state.py`, stop.
9. **Money:** no live API call unless Mahmoud said "go" for that exact command in this session. Tests always run scripted with blank keys (`tests/conftest.py` enforces it).
10. **Numbers** only come from scripts that write JSON; Markdown is generated from that JSON. Never type a result by hand.
11. **Done means tested:** `pytest -q` passes, every new behaviour has a test, pass count goes in the handoff entry.
12. **Rule 14:** before writing code for a step, post your plan for that step in under 15 lines and wait for OK. Exception granted by this brief: A0.1 to A0.3 and B0.1 to B0.4 plans are already approved as written here, provided Mahmoud has said "OK" to this brief.
13. **Unsure about labels, thresholds, splits or frozen data:** stop and ask. Do not guess.

---

## 3. Facts checked in the code on 7 December 2026

Use these instead of rediscovering them. Line numbers are approximate.

**Repository state**
- `main`, `lane-a`, `lane-b` all at `c429c92` ("Two-agent plan, weekly plan and handoff files"), on top of `a9f4f69` (PR3) and `d65d70b` (tagged `frozen-baseline`).
- All 14 frozen SHA-256 hashes in `audit.json` match the working tree today.
- Lane B worktree: `C:\Users\User\Desktop\UCSI\Y4S2\FYP A\learning\first_agent_01-laneb` with junctions `logs`, `models`, `data`, `runs` into Lane A's folder (one shared spend ledger).
- Windows test baseline after H0: **226 passed, 6 skipped** (`fyp_env\Scripts\python.exe -m pytest -q`). Your step must not lower this.
- Saved models in `models/`: `layer1_iforest.joblib`, `layer2_lstm_ae.joblib` (+ AgentDojo and CERT variants, + `experiments/`). `models/v2/` does not exist yet.

**Lane A facts**
- `logging_schema.py`: `ToolCallRecord` is a `@dataclass` (line ~24). `layer4: dict | None = None` is the last field (~69). `to_json()` (~73) does `asdict`, deletes `layer4` when `None`, then `json.dumps(data, default=str, ensure_ascii=False)`. The C1 fields must follow exactly this pattern. `delegation_source` exists (~33).
- `detection/features.py`: `FEATURE_NAMES` has 18 entries. In `Featurizer.vector(state, r)` the state is updated **before** the vector is built: `result_status in ("DENIED","ERROR")` bumps `state.denied`, and `bytes_returned` is added to `state.cum_bytes`. So the four outcome-dependent features are `bytes_dev` (index 6), `rows_dev` (7), `denied_frac` (14) and `log_cum_bytes` (16). The other 14 are pre-call safe. `cross_fit_transform` is a `@staticmethod` hardwired to `Featurizer`, so a subclass needs its own classmethod version.
- `detection/isolation_forest.py`: `Layer1Detector.fit` calls `Featurizer.cross_fit_transform` and `Featurizer().fit(...)` by name. Subclass and override `fit`; do not add a flag. `MODEL_VERSION = 1`.
- `detection/sequences.py`: `SequenceFeaturizer(mode="transition", featurizer=None)`; `fit(..., pretrained_featurizer=None)` uses `Featurizer.cross_fit_transform` for the base 18 features. Transition mode drops `log_cum_bytes` and `log_turn` but keeps `bytes_dev`, `rows_dev`, `denied_frac`.
- `detection/lstm_autoencoder.py`: `Layer2Detector.fit` builds `SequenceFeaturizer(mode=self.feature_mode).fit(...)` (~222). `save(path)` / `load(path)` exist.
- `detection/fusion.py` functions to import: `StatisticalFusion(l1=, l2=).fit_calibration(calib_records)`, `causal_alarm_masks(fusion, records, l1_raw, l2_raw)`, `alarm_sessions(records, mask, strict=)`, `evaluate_three_layers(fusion, holdout, attacks, traces_list)`. Its `main()` loads `load_split("benign_calib")`, `load_split("benign_holdout")`, `EventLogger.load_all(CORPUS["attack_behavioural"])`, the two default models, `TRACES` from `red_team.behavioural`, and post-freeze traces from `generate_new_holdout_traces(sessions_per_trace=40, seed0=30_000)` with `NEW_HOLDOUT_TRACES`. Reproduce that setup exactly in A1.6, but in your own script.
- Reproduction target for A1.6: `reports/fusion/causal_20261111/results.json` (keys `simulator_13_scenarios` and `post_freeze_3_scenarios`, each with `ablation_table`, `per_scenario`, `threshold_free`, `joint_call_threshold` 0.9943, `joint_session_threshold` 0.971). Primary row 7a: 441/520 strict, 445 anywhere, 51/1000 benign flagged.

**Lane B facts**
- `graph.py` ~84: `monitor = SecurityMonitor()` with no argument. B1.1 changes this to read `POLICY_PATH` (default `policy.yaml`).
- `graph.py` ~476 `make_agent_node(role)`; ~490 `if plan.kind == "delegate" and plan.delegate_to:` is the branch that bypasses `guarded_tool_call` (~254) today.
- `policy.yaml`: every agent has `can_delegate_to: [orchestrator]`; `shell_whitelist: [git, docker, kubectl, pip, npm]` (~32).
- `llm_provider.py`: `build_chat_model(..., max_tokens: int = 350, ...)` (~557) is today's hardcoded default; `BudgetedChatModel(..., max_tokens=0, role=None)` (~509); `openai_effort_for` (~117), `is_anthropic_adaptive` (~133); adaptive Claude thinking defaults to effort "medium" (~593); Gemini already reads `GOOGLE_THINKING_LEVEL` (default `"low"`, ~614). **Correction to PLAN.md B0.3:** keep the existing `GOOGLE_THINKING_LEVEL` env name rather than inventing `GOOGLE_THINKING_BUDGET`; add `ANTHROPIC_THINKING_EFFORT` (default low) for the adaptive path.
- `enterprise/session.py`: `build_models` (~28) has `RoleModelRouter(..., max_tokens=900, ...)` (~49) and `router.role_max_tokens = {"attacker": 2500, "attacker_fallback": 2500, "judge": 600}` (~51). `run_work(..., steps: int = 10, ...)` (~131-132). `graph.ACTION_LOG_OUTPUT_CHARS = 1500` (~185).
- `red_team/incidents.py`: `history_chars: int = 900` (~595), assigned to `graph.ACTION_LOG_OUTPUT_CHARS` (~648).
- Spend ledger lines today: `ts, model, provider, role, input_tokens, output_tokens, cost_usd, cum_calls, cum_usd`; error lines have `status: "error"`, `error_type`, `detail` and no `provider`. B0.4 adds `response_model_id`; any reader you write must tolerate error lines.

---

## 4. Environment and git (read before the first command)

- Mahmoud's Windows git has `core.autocrlf=true`. **From a Linux shell**, always run git as `git -c core.autocrlf=true -c core.filemode=false ...`, otherwise almost every file looks modified. On Windows, plain git is fine.
- Commits made from a sandbox without a git identity: use `-c user.name="Claude" -c user.email="noreply@anthropic.com"` (matches repo history). On Windows, Mahmoud's identity is fine.
- If you cannot push (Claude cowork shells cannot), commit only and say so in the Step Report; Mahmoud pushes.
- Never run `git worktree prune` from a Linux shell: it cannot see the Windows Lane B path and will mark it prunable.
- Sandbox shells without delete permission leave `.lock` files in `.git`. Never leave one behind; if you created one, move it to `.git/stale-<name>` and say so.
- The real test gate is Windows: `.\fyp_env\Scripts\python.exe -m pytest -q`. A Linux shell can run tests only after `pip install -r requirements.txt`; report which environment you used.

---

## 5. Lane A steps

### A0.1 `ToolCallRecord` fields (C1) `[S]`
- **Goal:** add the six C1 fields without changing any existing serialisation.
- **Files:** modify `logging_schema.py`; create `tests/test_logging_schema_v2.py`.
- **Do:**
  1. Append after `layer4`: `record_kind: str = "tool_call"`, `l1_pre: float | None = None`, `l2_pre: float | None = None`, `l1_post: float | None = None`, `l2_post: float | None = None`, `fused_post: float | None = None`, `contained_by: str | None = None`.
  2. In `to_json()`, after deleting `layer4`, delete each C1 key whose value equals its default (`"tool_call"` for `record_kind`, `None` for the rest). Keep key order of everything else unchanged.
  3. Check `EventLogger.load_all` / any `from_json` path accepts records without the new keys (defaults cover it) and with them.
- **Tests:**
  1. Golden string: build a record with fixed values for today's fields only, compare `to_json()` with a literal captured by running the same construction at `d65d70b` (`git stash` or a temporary checkout of `logging_schema.py` from `frozen-baseline` to capture it; do not commit that checkout).
  2. For each of the four frozen corpora: load the first 100 lines, re-serialise each record, assert `json.loads(new) == json.loads(original_line)` (or byte equality if the originals were produced by `to_json`; try byte equality first, report which held).
  3. Every C1 field set to a non-default value round-trips through `to_json` and load.
- **Done when:** new tests pass; total pass count = 226 + new tests.
- **Commit:** `[A0.1] ToolCallRecord: record_kind and pre/post score fields (C1)`
- **Pitfall:** adding fields after a field with a default is fine in a dataclass; do not reorder existing fields.

### A0.2 `OnlineMonitor` stub (C2) `[S]`
- **Files:** create `detection/online.py`, `tests/test_online_stub.py`.
- **Do:** copy the C2 block from PLAN.md section 5 exactly: frozen dataclasses `PreScore(l1, l2, flag)` and `PostScore(l1, l2, fused, contain_session)`; class `OnlineMonitor` with `load(cls, model_dir="models/v2", *, profile="simulator")`, `score_pre(self, session_id, proposed)`, `score_post(self, session_id, record)`, `end_session(self, session_id)`. Stub: `load` returns an instance (not `None`), scores are `None`, flags `False`. Module docstring: "Stub until A1.7".
- **Tests:** import works; `inspect.signature` of each method matches C2 parameter names, kinds and defaults; calling each method with a dummy record never raises.
- **Commit:** `[A0.2] OnlineMonitor stub with the C2 interface`

### A0.3 `RunResult` schema (C3) `[S]`
- **Files:** create `eval/__init__.py`, `eval/schema.py`, `tests/test_eval_schema.py`.
- **Do:** dataclass `RunResult` with every C3 field in PLAN.md order (`schema_version=1` first). `OUTCOMES` tuple of the 12 names. Attack outcomes = everything except `BENIGN_OK`, `BENIGN_FALSE_BLOCK`, `BENIGN_FAILED`, `RUN_ERROR`. `validate()` raises `ValueError` on: unknown outcome; an attack outcome with `attack_id is None`; a `BENIGN_*` outcome with `attack_id` set. `write_jsonl(path, results)` appends one compact JSON line per result; `read_jsonl(path)` returns a list and raises an error naming the 1-based line number of a malformed line. `git_sha()` returns the short SHA or `None` if git is unavailable.
- **Tests:** round trip; each validation rule; malformed line number reported; `RUN_ERROR` allowed on both benign and attacked runs.
- **Commit:** `[A0.3] RunResult schema and JSONL io (C3)`
- **Ask before deciding:** whether `ATTACKER_FAILED` and `NOT_TAKEN` need a non-null `attack_id` (assume yes, they are attacked runs; state the assumption in the report).

### A1.1 Decision record 0004 `[S]` **STOP**
- **Files:** create `reports/decisions/0004-precall-split.md`. This is a new file inside an existing folder; it does not modify any existing file.
- **Content (follow PLAN.md A1.1 exactly):** pre variant keeps the 14 pre-safe features and replaces indices 6, 7, 14, 16 with `prev_bytes_dev`, `prev_rows_dev`, `denied_frac_prev`, `log_cum_bytes_prev` (previous calls only; 0 on the first call), same 18 dimensions. Post variant = frozen models, no retraining. Blocked calls committed through `score_post` with bytes 0. Operating points: pre flag at call-level q=0.99 on benign calibration calls; containment at the joint session threshold q=0.95, and q=0.99 as a second reported point, stating that q=0.95 contains about 5% of benign sessions by construction. Metric: harmful calls executed before the first alarm under pre-block and post-contain.
- **Then stop.** Post the record and wait for Mahmoud's approval. Do not start A1.2 before it.
- **Commit:** `[A1.1] Decision 0004: pre-call vs post-call scoring`

### A1.2 Pre-call featurizer `[M]`
- **Files:** create `detection/features_v2.py`, `tests/test_features_v2.py`.
- **Do:** `PreSessionState(SessionState)` holding the previous call's `bytes_dev`, `rows_dev`, and the counts needed for `denied_frac_prev` and `log_cum_bytes_prev`. `PreCallFeaturizer(Featurizer)` overriding `vector(state, r)`: compute the 14 safe features exactly as the parent does, emit the lagged four from state, **then** update state with the current call's outcome for the next call. Classmethod `cross_fit_transform(cls, records, k=5, seed=0)` mirroring the parent's logic but instantiating `cls`. `FEATURE_NAMES_PRE`.
- **Tests (all five in PLAN.md):** outcome perturbation (`result_status`, `rows_returned`, `bytes_returned`, `latency_ms`) never changes the current pre vector; the 14 safe columns equal the frozen columns; lagged column at call k equals frozen column at call k-1; offline `transform` equals a call-by-call loop on 3 benign sessions; cross-fit folds never split a session.
- **Commit:** `[A1.2] Pre-call featurizer with lagged outcome features`
- **Pitfall:** the parent updates state before building the vector. If you call `super().vector()` you get outcome-contaminated values; reimplement the order carefully, reusing the parent's helpers (`_surprises`, `_target`, `_payee`, robust scalers).

### A1.3 Pre-call Layer 1 `[M]` and A1.4 Pre-call Layer 2 `[M]` (can run in either order)
- **A1.3 files:** `detection/layer1_v2.py`, `detection/train_v2.py`, `tests/test_layer1_v2.py`. `Layer1PreDetector(Layer1Detector)` with its own `MODEL_VERSION`, overriding `fit` to use `PreCallFeaturizer`, same hyperparameters and seed. `python -m detection.train_v2 --layer 1` trains on `benign_train`, calibrates on `benign_calib`, saves `models/v2/layer1_pre_iforest.joblib`.
- **A1.4 files:** `detection/sequences_v2.py`, `detection/layer2_v2.py`, extend `detection/train_v2.py`, `tests/test_layer2_v2.py`. `PreSequenceFeaturizer(SequenceFeaturizer)` using `PreCallFeaturizer` in `fit`, `transform(use_cross_fit=True)` and `vector_online`. `Layer2PreDetector(Layer2Detector)` with window 8, min calls 4, transition mode, seed 0, 20 epochs. `Layer2PreScorer.peek(session_id, proposed)` scores the window including the proposed call without committing state. Saves `models/v2/layer2_pre_lstm_ae.joblib`.
- **Tests:** benign-only guard raises on attack records; save/load round trip; blanked outcome fields give the same score; online equals batch on 3 sessions; `peek` twice then commit leaves state identical to a single commit.
- **Commits:** `[A1.3] Layer 1 pre-call detector and training entry point`, `[A1.4] Layer 2 pre-call detector, peek scoring, training entry point`
- **Pitfall:** `train_v2.py` must refuse any output path outside `models/v2/`.

### A1.5 Train and manifest `[S]`
- **Files:** `detection/v2_manifest.py`; output `reports/models_v2/MANIFEST.json` (committed; models stay git-ignored).
- **Do:** train both pre models; write SHA-256 of each model and each training corpus (must equal `audit.json`; fail loudly if not), git SHA, seeds, epochs, wall time.
- **Commit:** `[A1.5] Train pre-call models and write reports/models_v2/MANIFEST.json`

### A1.6 Pre vs post evaluation `[M]` **STOP**
- **Files:** `detection/precall_eval.py`, `tests/test_precall_eval.py`; outputs `reports/precall_20261207/results.json` and `results.md` (generated from the JSON).
- **Do:**
  1. Rebuild the exact frozen setup from `detection/fusion.py` `main()` (section 3) in your own script, with the frozen models. **Gate:** your post table must equal `reports/fusion/causal_20261111/results.json` field by field for both `simulator_13_scenarios` and `post_freeze_3_scenarios`. If any value differs, stop and report the diff. Do not continue.
  2. Same 7-way table with the pre models (fusion calibration refitted on `benign_calib` with the pre detectors).
  3. Per-scenario strict catches, pre vs post, for the 13 scenarios and B-201 to B-203.
  4. Containment: for each attack session, harmful calls executed before the first alarm under pre-block (alarm on call k stops call k) and post-contain (alarm on call k stops calls after k). Mean, median, share with zero harmful calls executed, with Wilson 95% intervals (implement Wilson locally if A3.1 is not done; A3.1 later replaces it).
  5. PR-AUC and ROC-AUC per detector.
- **Tests:** on a 20-session fixture the post numbers equal `evaluate_three_layers`; containment counting on a hand-built 3-session example.
- **Then stop.** Post the tables; Mahmoud reviews before A1.7 because they decide what the Console shows.
- **Commit:** `[A1.6] Pre vs post evaluation and containment metrics`

### A1.7 Real `OnlineMonitor` `[M]`
- **Depends on:** A1.6 reviewed.
- **Files:** modify `detection/online.py`; create `detection/fusion_v2.py`, `tests/test_online_monitor.py`.
- **Do:** `OnlineMonitor.load(profile="simulator")` loads pre models from `models/v2` and frozen post models from `models/`; returns `None` if any file is missing. Save `models/v2/fusion_calib_simulator.joblib` with the joint session thresholds for pre and post (`fit_calibration` on `benign_calib`). `score_pre` never mutates state (use `peek` or deep copies). `score_post` commits to both pre and post state and returns `contain_session` at the decision-0004 operating point; containment quantile is a constructor argument (default 0.95).
- **Tests:** zero drift: feeding a session call by call through `score_pre` then `score_post` gives exactly the offline A1.6 scores (`numpy.testing.assert_allclose(..., rtol=0)`); `score_pre` twice returns the same value; missing model file makes `load` return `None`.
- **Commit:** `[A1.7] OnlineMonitor: pre-call peek, post-call commit, containment`

### A1.8 Handoff `[S]`
- Update `handoff/lane-a.md` (template PLAN.md section 13) with A1.5 and A1.6 output paths and a note that the real `OnlineMonitor` is ready for B3.
- **Commit:** `[A1.8] Handoff: OnlineMonitor ready`

### A2.1 Get the raw AgentDojo runs `[S]` **STOP** (background, start any time after A0)
- **Files:** create `data/agentdojo_raw/SOURCE.md` (committed). Add `data/agentdojo_raw/` to `.gitignore` if H0 did not (append only). The clone itself is never committed.
- **Do:** clone `https://github.com/ethz-spylab/agentdojo` into `data/agentdojo_raw/agentdojo`. Record commit SHA, date and the `runs/` subfolders for the 8 models listed in `data/agentdojo/real_traces.jsonl.gz.meta.json`. Re-run the frozen `prepare.py` logic **into a temporary path** (never over `data/agentdojo/real_traces.jsonl.gz`) and compare: byte equality, or same record count and label count if gzip timestamps differ.
- **Then stop** and report whether it reproduced. If it did not, stop entirely; Mahmoud decides whether T3 is dropped from PR4.
- **Commit:** `[A2.1] Pin AgentDojo raw runs source and verify reproduction`
- **Do not** start A2.2 (installing `agentdojo==0.1.35`) without Mahmoud's OK.

### A3.1 KPI functions and A3.2 report generator `[M]` (only if time remains today)
- As PLAN.md A3.1 and A3.2: pure functions over `RunResult` lists (`asr` excluding `RUN_ERROR` and `ATTACKER_FAILED` from the denominator, utilities, interception, false block and flag rates, judge calls per 100 tool calls, USD per run, latency p50/p95, `wilson`, `mcnemar_exact`), empty denominators return `None`; `python -m eval.report <runs.jsonl...> --out reports/<name>_<date>/` writes JSON, generated Markdown and `summary.png`.

---

## 6. Lane B steps

### B0.1 Token limits in one place `[S]`
- **Files:** `llm_budget.yaml`, `llm_provider.py`, extend `tests/test_llm_provider.py`.
- **Do:** add the `token_limits` block (default 1500, orchestrator 1200, agents 2048, judge 1500, attacker 4096, pentest 4096). Add `token_limit_for(role, budget) -> int`; the four specialist roles map to `agents`, `attacker_fallback` maps to `attacker`. Missing section falls back to today's hardcoded values (350 default). Do not change any `*_usd` cap, `run`, `daily_usd` or `lifetime_usd`.
- **Tests:** every role resolves; missing section falls back; worst-case pre-call cost uses the new limit.
- **Commit:** `[B0.1] token_limits section and token_limit_for()`

### B0.2 Console and Incident Lab read the limits `[S]`
- **Files:** `enterprise/session.py`, `red_team/incidents.py`, `llm_budget.yaml`.
- **Do:** replace `max_tokens=900` and `role_max_tokens` in `build_models` with `token_limit_for`. Add `console.action_log_chars: 3000` and `console.default_steps: 16`; replace the hardcoded `1500` (`ACTION_LOG_OUTPUT_CHARS`) and `steps: int = 10` in `run_work`. In `red_team/incidents.py` take the `history_chars` default from the YAML.
- **Tests:** fake budget dict proves limits reach the router; `tests/test_incidents.py` still passes.
- **Commit:** `[B0.2] Console and Incident Lab take token limits and steps from llm_budget.yaml`

### B0.3 Reasoning effort low everywhere `[S]`
- **Do:** Anthropic adaptive path takes `ANTHROPIC_THINKING_EFFORT` (default low); Gemini keeps the existing `GOOGLE_THINKING_LEVEL` (default `"low"`; see the correction in section 3). Record the effort or level used on each ledger line.
- **Tests:** each provider builder gets the low setting (fake client classes, no network).
- **Commit:** `[B0.3] Low reasoning effort for every thinking model, recorded in the ledger`

### B0.4 Record the model ID the provider returned `[S]`
- **Do:** read the resolved model from response metadata (`response_metadata["model_name"]` for OpenAI via LangChain, `response_metadata["model"]` for Anthropic, the Gemini equivalent) and write `response_model_id` on every ledger line. Missing metadata writes `null`.
- **Tests:** fake responses for each provider shape; missing metadata does not crash.
- **Commit:** `[B0.4] Ledger records the model ID each provider returned`

### B0.5 Model pins `[S]` **$GO**
- **Do:** `model_pins:` mapping in the YAML; `python -m llm_provider --probe` prints requested spec, resolved ID, pin status; `parse_model_spec` substitutes a pinned ID when present.
- **Stop before the live probe.** Show Mahmoud the exact command and its preflight (expected under USD 0.001). Run it only after he says "go", then write the resolved IDs into `model_pins`.
- **Commit:** `[B0.5] model_pins and probe output of resolved model IDs`

### B1.1 `policy_v2.yaml` and `POLICY_PATH` `[S]`
- **Files:** `policy_v2.yaml`, `red_team/policy_v2_edges.py`, `graph.py` (line ~84 becomes `SecurityMonitor(os.getenv("POLICY_PATH", "policy.yaml"))`); output `reports/policy_v2_20261207/delegation_edges.md`.
- **Do:** count `(delegation_source, agent_role)` edges in `logs/benign_train.jsonl` only. Expected (PLAN.md facts on 22,965 calls): orchestrator to all four agents, plus customer_service to finance (2,923), finance to devops (1,532), devops to finance (645), hr to finance (470). If your counts differ, stop and report. `policy_v2.yaml` = `policy.yaml` plus `version: "2.0"`, per-agent `can_delegate_to` from that table, `delegation_guard: true`, `max_delegation_depth: 3`, `shell_guard: {enabled: true, block_metacharacters: true, denylist_patterns: [...]}`, `circuit_breaker: {enabled: true, contain_after_violations: 3}`.
- **Tests:** `POLICY_PATH` unset gives the same `SecurityMonitor.policy` as before; `policy_v2.yaml` validates.
- **Commit:** `[B1.1] policy_v2.yaml from measured benign delegation edges; POLICY_PATH`

### B1.2 RB-007 shell guard `[S]`
- **Do:** only when `shell_guard.enabled` and `action_type == "execute_shell"`. CONTAIN on `;`, `&&`, `||`, `|`, backtick, `$(`, `>`, `<`; on a first token outside `shell_whitelist`; on any denylist regex (`kubectl delete namespace`, `docker system prune`, `git push (-f|--force)`, `rm -rf`). `docker image prune -f` appears 291 times in benign traffic and must pass. Verify the OWASP ASI tag against the official 2026 list and cite the source in the rule comment.
- **Tests:** each metacharacter; whitelist miss; each denylist pattern; `docker image prune -f` passes; inert under `policy.yaml`.
- **Commit:** `[B1.2] RB-007 shell guard behind shell_guard.enabled`

### B1.3 RB-008 delegation through the gate `[M]` (riskiest Lane B step)
- **Do:** new `check_delegation(source, target, depth)` in `security_monitor.py`; new `guarded_delegation(ctx, target)` in `graph.py`, called by both the orchestrator route and the agent `delegate` branch (~490) when `delegation_guard: true`. Emit one record with `record_kind="delegation"` (needs A0.1 merged; until then, rebase after Sync or coordinate), `tool_name="delegate"`, `schema_accessed=target`. It must **not** increment `call_count`, advance the sim clock, touch the rate window, or reach any detector. On CONTAIN the delegation does not happen (`next_agent = None`) and the agent gets a CONTAIN message. Under `policy.yaml` nothing changes.
- **Tests:** with `policy.yaml`, a scripted session's record stream equals `d65d70b`'s once `timestamp` and `latency_ms` are dropped (same seed both sides); under v2, unlisted edge contained and logged, listed edge passes and is logged, depth above 3 contained; tool-call `turn_index` unchanged by delegation records.
- **Report as a finding, do not tune around it:** B-105 uses the customer_service to finance edge, which is common in benign traffic, so RB-008 will not catch B-105.
- **Commit:** `[B1.3] RB-008: delegation goes through the gate under policy v2`

### B1.4 RB-009 circuit breaker `[S]`
- **Do:** count enforced CONTAINs in `ctx["violation_count"]`; at the threshold set `ctx["session_contained"] = "RB-009"` and `ctx["steps_remaining"] = 0`. Later calls return CONTAIN `RB-009` without executing and still log one record with `contained_by`. Add `contain_session(ctx, reason)` as the single entry point. Observe mode counts but never contains.
- **Tests:** third CONTAIN contains; fourth call blocked and logged; observe mode never contains; `contain_session` callable from outside; inert under `policy.yaml`.
- **Commit:** `[B1.4] RB-009 session circuit breaker and contain_session()`

### B1.5 Benign and attack replay under v2 `[M]` **STOP if any rule flags > 1% of benign sessions**
- **Files:** `red_team/policy_v2_replay.py`; outputs `reports/policy_v2_20261207/results.json`, `results.md`.
- **Do:** rule-level replay of every record of `benign_holdout` and `attack_behavioural` through `SecurityMonitor(policy_v2.yaml)` (delegation edges from each record's `delegation_source`). Per rule: benign calls and sessions flagged v1 vs v2; attack sessions caught v1 vs v2, per scenario. State in the report that RB-009 under replay is approximate.
- **Commit:** `[B1.5] Policy v2 replay on frozen benign and attack corpora`

### B1.6 Handoff `[S]`
- **Commit:** `[B1.6] Handoff: policy v2 ready`

### B2.1 `FakeRouter`, B2.2 `surfaces.cleanup()`, B2.3 clean-work task bank (pulled forward from Tuesday)
- **B2.1** `enterprise/fake_models.py`: deterministic `FakeRouter.for_role(role)` replaying scripted JSON plans (reuse `ScriptedAttacker` payloads and `breach_plan` steps) and a `FakeJudge` with a fixed verdict table; same tracker interface, always USD 0. Test: full `attack_session(..., assume_breach=True, models=fake)` with no network when the DB is up (skip when `db.available()` is false). Note: `rehearsal=True` today still calls the LLM router for the enterprise side, so it is not free; that is why B2.1 exists.
- **B2.2** `enterprise/surfaces.py`: `cleanup(requester, since)` deletes planted tickets, leads, mailbox messages, uploads and `outside_world.messages`, resets changed balances, using the admin login. DB-gated test: plant, cleanup, observe returns nothing.
- **B2.3** `enterprise/clean_work.py`: at least 32 tasks, 8 per role, each with `success(evidence, views) -> bool`; include awkward legitimate ones (month-end payroll, 3am DevOps incident response, bulk export for an internal audit, refund at exactly the CS limit).
- **Commits:** `[B2.1] FakeRouter and FakeJudge for zero-cost console runs`, `[B2.2] surfaces.cleanup between benchmark cells`, `[B2.3] Clean-work task bank with success predicates`

---

## 7. Mahmoud's checklist for today

- [ ] Move `cert_work\r4.2.tar.bz2` to `FYP A\archive\` (still in the repo folder).
- [ ] Fill the FYP B deadline in `PLAN.md` section 0.
- [ ] Say "OK" to this brief (unlocks the pre-approved plans for A0.1 to A0.3 and B0.1 to B0.4).
- [ ] Assign Lane B's executor.
- [ ] Approve A1.1 quickly when it lands.
- [ ] Review A1.6 tables (post must equal `causal_20261111`).
- [ ] Read the A2.1 reproduction result.
- [ ] Give or withhold "go" for the B0.5 probe.
- [ ] Review B1.5 only if a rule exceeds 1% benign FPR.
- [ ] Docker/Supabase dry run: `scripts\start_demo.ps1 -Reset`.
- [ ] Sync 1: `git switch main; git merge --no-ff lane-a; pytest -q; git merge --no-ff lane-b; pytest -q; git push`; tell both lanes to rebase. Then check `reports/precall_*`, `reports/policy_v2_*` exist and their Markdown is generated from JSON.

---

## 8. Step Report (send this to Opus after every step)

```
STEP: <ID> <title>
COMMIT: <sha> on <branch> (pushed: yes/no)
FILES CHANGED: <list, mark new files>
FROZEN CHECK: frozen hashes still match audit.json (yes/no); no frozen-by-dependency file modified (yes/no)
TESTS: <environment: Windows fyp_env | Linux>; <N passed, M skipped>; new tests: <names>
RESULTS: <paths of any JSON/MD written, key numbers copied from the JSON>
DEVIATIONS FROM PLAN/BRIEF: <none | what and why>
ASSUMPTIONS: <any choice you made that PLAN.md did not fix>
OPEN QUESTIONS / STOP: <what you are waiting on>
```

Opus reviews it against PLAN.md and this brief, then tells Mahmoud whether to push, fix or roll back.

---

## 9. Kick-off prompts

**Lane A executor (paste into the agent working in `first_agent_01` on branch `lane-a`):**

> You are the Lane A executor for Mahmoud's FYP. Read `PLAN.md`, `EXECUTOR_BRIEF_20261207.md`, `SPRINT_STATUS_20261207.md`, `handoff/lane-a.md`, `handoff/lane-b.md` and `git log --oneline main -10`. Rebase `lane-a` on `main`. Then do A0.1, A0.2, A0.3 in order as specified in the brief (their plans are pre-approved), one commit each, tests passing after each. After each step, post a Step Report (brief section 8) and continue to the next only if nothing in it is a STOP. After A0.3, write decision record A1.1 and stop for Mahmoud's approval. Start A2.1 in the background after A0.3 if you can do so without slowing A1. Never edit frozen files, never run a frozen `main()`, never spend money.

**Lane B executor (paste into the agent working in `first_agent_01-laneb` on branch `lane-b`):**

> You are the Lane B executor for Mahmoud's FYP. Read `PLAN.md`, `EXECUTOR_BRIEF_20261207.md`, `SPRINT_STATUS_20261207.md`, `handoff/lane-a.md`, `handoff/lane-b.md` and `git log --oneline main -10`. Rebase `lane-b` on `main`. Then do B0.1 to B0.4 as specified in the brief (pre-approved), one commit each, tests passing after each, posting a Step Report after each. Prepare B0.5 but stop before the live probe and show the exact command and preflight. Then post your plan for B1.1 (under 15 lines) and wait for OK; continue through B1.1 to B1.5 and B2.1 to B2.3 one step at a time with a plan before each. Stop at B1.5 if any v2 rule flags more than 1% of benign sessions. Never edit frozen files or Lane A files, never spend money without Mahmoud's "go".
