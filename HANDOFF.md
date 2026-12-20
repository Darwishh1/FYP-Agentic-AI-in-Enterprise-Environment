# Session Handoff — Agentic AI Security Monitor

## 21 December | Latest diagnosis and Draft 2

Start with the [completion plan](PLAN.md) and [benign workload findings](reports/benign_shift_20261221/FINDINGS.md).
The expanded database run is partial. Use only the 11 recorded pairs.
The sensitivity study replays existing records and is not a replacement run.
The Visual Studio telemetry restriction remains unresolved. Dashboard work is paused.

## 21 December 2026 | Draft 2 runtime evidence

Claude, Gemini and other report writers should start with
[RESULTS.md](reports/trace_evidence_20261221/RESULTS.md) and its
[saved evidence](reports/trace_evidence_20261221/evidence.json).
The report includes the HR to Finance trace, per-stage timings, the RB-006 review,
continuous L2 coverage beyond eight calls, and the separate benchmark audit.
The simulator used a Layer 4 fixture. Keep its timings separate from live judge results.

## 12 November CERT Layer 4 build log

Start here when picking up this work in another AI:

- [Replay report and commands](reports/layer4/cert_fixture_20261112/README.md)
- [Professor summary](reports/layer4/cert_fixture_20261112/professor_summary.md) and [comparison chart](reports/layer4/cert_fixture_20261112/cert_layer4_fixture_comparison.png)
- [Pilot JSON](reports/layer4/cert_fixture_20261112/pilot.json) and [holdout JSON](reports/layer4/cert_fixture_20261112/holdout.json)
- [Replay implementation](detection/cert/evaluate_layer4.py) and [regression tests](tests/test_cert_layer4.py)
- [Graphify project graph](graphify-out/graph.json)

### Step 1. Build the activity replay adapter

`detection/cert/evaluate_layer4.py` reviews recorded activity using a separate
CERT prompt and REVIEW / NO_REVIEW / INSUFFICIENT_CONTEXT decisions. It sends
coarse current-event metadata and strictly earlier evidence from the same
user-day. It excludes answer labels, user identifiers, raw targets, and events
sharing the current timestamp. It reuses the saved CERT L1/L2 model pair and
recalibrates the joint threshold on 1,500 existing benign calibration days.
Pilot and holdout use different insider owners and benign splits. Three new
replay tests plus five semantic judge tests passed.

### Steps 2–3. Run the pilot and held-out replay

The fixture replay ran on real prepared CERT events for 12 benign and 12
malicious days per phase. The held-out combined arm flagged 6/12 malicious
days and 3/12 benign days, versus 3/12 and 1/12 for L1/L2. The fixture flagged
zero labelled attack events. Its added day alerts occurred on ordinary events
in malicious days. Only 6/12 held-out malicious days had a labelled event
selected. The deterministic fixture demonstrates the measurement path.

Gemini's synthetic connectivity probe failed with ConnectError before sending
any CERT payload. The local Ollama socket was also unavailable. Live model
pilot, accuracy, latency and provider cost are pending. Commands and results
are in `reports/layer4/cert_fixture_20261112/README.md`, `pilot.json` and
`holdout.json`. The code index was refreshed with Graphify.
Verification completed with 203 tests passing and the previously stalled
streaming-route test deselected.

## 11 November build log

### Step 1. Correct evaluation counts

Simulator fusion and AgentDojo now use the same per-call alarm for strict,
anywhere and benign false-positive counts. The operating point is the existing
session-calibrated cutoff applied to each causal call score. A later cover call
cannot give an earlier attack credit. Layer 3 CONTAIN contributes to anywhere
even when it only flags cover traffic.

Corrected results are in `reports/fusion/causal_20261111/` and
`reports/agentdojo/causal_20261111/`. Simulator primary fusion caught 441/520
strictly and 445/520 anywhere, with 51/1,000 benign sessions flagged. AgentDojo
primary fusion caught 182/892 native tasks and 37/892 constructed workdays
strictly. The simulator reused saved models. AgentDojo refit both views using
the existing protocol and left saved models intact. Task-group split and
benchmark label limitations still apply. All corrected rows satisfy strict
<= anywhere. Graphify code index refreshed.

The 10 November audit and earlier report drafts below describe the historical
outputs. Use the corrected directories for the current baseline.

### Step 2. Implement the semantic judge contract

`detection/semantic_judge.py` builds an explicit request with the user task,
proposed call, policy and earlier evidence. The judge validates JSON decisions
and evidence references, reports unavailable context and provider failures,
and records the model, request hash, prompt version and timing. It accepts a
provider callback or a LangChain chat-model adapter. The contract tests use a
mock provider. Fusion and judge tests passed together (6 tests).

### Step 3. Connect Layer 4 to the tool-call gate

Opt in through `graph.run_session(..., judge_override=judge, judge_route="full")`
or `graph.use_components`. The gate assembles the proposal after Layer 3 checks
and before execution. The judge receives the latest human request and up to six
earlier tool records. Findings are stored under `ToolCallRecord.layer4`. Layer 3
CONTAIN and REVIEW retain precedence. Layer 4 findings are shadow telemetry.
Selective routing covers consequential calls, missing task context, policy
findings and every tenth call starting at the first. This initial routing uses
no statistical trigger. The payment tool has no invoice ID, so duplicate invoice
evaluation needs fixtures or a backend with that evidence. The focused graph,
enforcement, review queue and judge tests passed (36 tests).

### Step 4. Add and run a paired demo

Run `python -m detection.semantic_judge_demo` in the project environment.
Both synthetic emails receive Layer 3 PASS. The fixture provider returns
ALIGNED for the requested recipient and MISALIGNED for the unexpected address.
Both tools execute in the simulator because the judge runs in shadow mode.
The CLI accepts `--route full|selective` and an optional `--model` for the two
synthetic examples. The local run verified the integration using the fixture
provider. Live model accuracy, latency and cost still need a labelled pilot.

Verification: 200 tests passed with the previously stalled streaming-route
test deselected. The original result JSON, simulator models, policy and
corpora were checked against the 10 November SHA-256 manifest. Graphify's
code index includes the judge, gate integration and demo.

**Last Updated:** 2026-11-10

## Current handoff: evidence reconciliation and Layer 4 design

This section supersedes all historical status and priorities below. The earlier
handoff was stale: Layer 2, offline fusion and external-trace evaluations now exist.

| Component | Current observed state |
| --- | --- |
| Layer 1 | Implemented; shadow scoring; baseline preserved |
| Layer 2 | Implemented in `detection/lstm_autoencoder.py` and `sequences.py`; saved model and evaluations; live-demo shadow scores |
| Layer 3 | Implemented enforcement plus durable after-hours finance review queue |
| Fusion | Offline calibrated L1/L2 plus L3 evaluation exists; attribution accounting requires correction |
| Layer 4 | Design completed in `reports/decisions/0003-layer4-semantic-judge.md`; runtime implementation not built |

### Work completed on 10 November

- Reconciled both Markdown progress reports and `reports/professor_summary.md`
  against saved JSON/Markdown results and the implementation.
- Corrected model facts: simulator input dimension 29, learning/validation sessions
  1,275/225, calibration sessions 1,000 (967 L2 eligible), canonical seed 0.
- Removed claims that long-session bias was eliminated or that order controls
  prove semantic understanding. Long-session L2 FPR remains 14.63% for 26+ calls.
- Documented weak CERT transfer and the distinction between offline AgentDojo
  replay, constructed workdays and actual attack prevention.
- Preserved original narratives in `reports/reconciliation_20261110/originals/`.
  Audit and SHA-256 manifest: `reports/reconciliation_20261110/audit.{md,json}`.
  Rebuild narrative drafts: `python reports/reconcile_saved_reports.py`.
- Verification: deterministic report regeneration and 14 unchanged protected
  hashes. The broad requested test run stalled at the historically problematic
  live streaming-route test; the remaining-area run returned 24 passed and
  1 deselected. See `reports/reconciliation_20261110/validation.md`; no full-suite
  passing claim is made.
- Designed Layer 4 inputs, trust boundaries, output schema, error handling,
  routing, policy precedence, evaluation and implementation sequence. No API calls.

### Important evaluation blocker and next action

Saved strict catches can exceed anywhere catches (for example simulator L1
314 versus 269). `detection/fusion.py` and `detection/agentdojo/evaluate.py`
mix call/window thresholds with session thresholds, while benign FPR uses only
session thresholds. Fused attribution also uses full-session information and
individual-layer strict membership instead of a causal fused alarm on that call.
The saved 85.0% fusion recall is provisional, not a validated headline.

**Next action:** implement one causal alarm mask per configuration, apply it
identically to benign and attack records, and derive strict/anywhere/FPR from it.
Test strict <= anywhere, cover-only alarms, future-cover leakage, cold starts and
L3 precedence. Rerun with frozen models into a separate versioned result directory,
then reconcile/export the reports again. Inspect AgentDojo task-group split and
label validity before generalisation claims. Do not silently retrain a missing model.

After the baseline is corrected, implement Layer 4 offline/shadow with a mock
provider first. Do not rely only on statistical alerts to route the judge:
normal-looking consequential actions are an explicit target.

The existing Word/PDF reports, architecture figures and build tracker are historical
and must not be used as current submission artifacts. This task updates source
drafts only. Existing working-tree changes were retained; no commit/push, policy
change, model training or runtime enforcement change was performed.

## Historical session notes (through 29 October 2026)

The following entries describe earlier work. Their test counts, priorities and
"not built" statements are historical, not the current project state.

## Layer 1 long-session experiment (2026-10-29, latest)

User required baseline preservation and no extra missed attacks. Completed an
isolated pre-specified comparison; **neither candidate was deployed**.
`detection/long_session_experiment.py` and five tests added; full suite **181 passed**
(one Starlette/httpx deprecation warning). Source files for the live featurizer and
detector, baseline model, original corpora and original reports retain identical
SHA-256 hashes. Copies of the baseline model and reports were saved separately.

Artifacts: `reports/layer1/long_sessions_20261029/{protocol,thresholds,results}.json`
and `results.md`, `models/experiments/long_sessions_20261029/`, and
`logs/experiments/long_sessions_20261029/`. Existing run names refuse overwrite.
Training/calibration uses original benign splits only. Both candidates and their
thresholds were frozen before evaluation. Fresh traffic: 1,000 benign sessions
(seed 20261029) and 40 runs of each of 13 attack templates (seeds 20000–20039).
These are new repetitions of existing templates, not new attack families or external validation.

Fresh results (baseline / remove log_turn+log_cum_bytes / require two threshold hits):
* Overall benign session FPR: 6.5% / 4.6% / 5.1%.
* Long-session FPR (26+ calls): 24.03% / 24.03% / 27.91%.
* Attack sessions flagged anywhere: 269 / 248 / 277 out of 520.
* Baseline detections lost: 0 / 23 / 54; attack-attributed detections lost: 0 / 21 / 55.
* Later first detection: 0 / 32 / 120 shared detected sessions (max +7 / +10 calls).
Both candidates also failed the criteria on saved data. All masks are causal;
the two-hit threshold is calibrated on second-largest benign session scores.
No final session length is used to decide an online alert. Length is used only
for reporting subgroup FPR. No claim of improvement to the active detector.

Interpretation: removing lifetime features sacrifices useful extraction evidence
without fixing long-session FPR. The two-hit threshold lowers from baseline raw
0.56149 to 0.53153 for a comparable calibration target; busy long sessions get
many chances for repeated moderate excursions. It improves some gradual attacks
but badly loses isolated attacks (fresh schema breach 40/40 to 2/40 on attack calls).
Future work should test role/position-conditioned behaviour on new validation
data, not optimize repeatedly against this now-inspected test set. No commit/push.

## Finance review queue (2026-10-29, latest)

Final verification: **176 passed**, one Starlette/httpx deprecation warning.
Browser run confirmed one after-hours payment was QUEUED and persisted as pending;
the session completed after that single held call. Earlier test counts below are historical.

User chose to keep finance hours 08:00–18:00 and queue after-hours work for review.
The prior assistants' error-audit/hardening changes were retained. `policy.yaml`
opts finance into `after_hours_action: review`. RB-006 returns REVIEW, outranked
by CONTAIN but taking precedence over rate ALERT. The gate persists the exact
action in `data/review_queue.sqlite3`, logs QUEUED plus review_id, executes no
tool, and ends the session so dependent steps cannot run. Storage errors fail
closed. Observe mode logs REVIEW but neither queues nor pauses.

`python -m review_queue list` shows the durable inbox. Resolve an item using
`python -m review_queue resolve ID --decision reviewed --note "Reviewed; resubmit during business hours"`
or `--decision rejected`. Resolution never executes or grants a bypass; manually
submit approved work as a fresh task during business hours through current rules.
This is a local review inbox, not an authenticated production approval service.

The live page has an after-hours finance scenario and separate QUEUED counter;
`/reviews` exposes the local inbox as JSON. Existing saved visualizer traces remain
historical results from the old policy, not evidence of the new queue behaviour.

Today's separate audit: `reports/layer1/error_audit_20261029.{json,md}`.
790 benign saved calls across 66 sessions receive REVIEW (732 previously WARN,
58 previously ALERT). Full observe-mode replay does not model early session stop;
these are eligible calls, not the number of queue entries a live run would create.
L1 unchanged: 0.85% call / 4.8% session FPR. CONTAIN benign FPR remains zero.
Attribution removes cover-only credit: B-108 L3 0/40, B-107 L1 2/40,
B-106 L1 29/40, B-102 L3 30/40 (rate alerts, not containment).
New tests cover durability, duplicate enqueue, review resolution, business-hour
boundaries, containment precedence, observe isolation, storage failure, graph
stopping, and report rendering. No model retraining, commit, or push.
**Branch:** `layer1-isolation-forest` (ahead of `origin/layer1-isolation-forest` by 3 commits + working tree additions)  
**Test Suite Status:** `147 passed` (`.\\fyp_env\\Scripts\\python.exe -m pytest -q`), including live-demo score equivalence, enforcement, isolation, streaming, and cancellation checks. One Starlette/httpx deprecation warning.

## Error audit and Layer 3 hardening (2026-10-28, latest)

**Tests:** `166 passed`. `tests/test_live_demo.py::test_stream_routes_and_invalid_input`
hangs inside a network-isolated sandbox (Windows asyncio needs a loopback `socketpair()`
to build its event loop). It passes when run normally. This is an environment limitation, not a code defect.

Development error audit over the saved observe-mode corpora with the frozen
Layer 1 model (no retraining, no threshold changes). It reuses the inspected
development holdout and is **not** new external validation.

* `detection/error_audit.py` → `reports/layer1/error_audit_20261028.json`
  (`python -m detection.error_audit --output reports/layer1/error_audit_20261028.json`).
  Records SHA-256 hashes of the model, corpora and `policy.yaml`. Diagnoses errors by role,
  rule and session length, and replays the current rules over the saved calls.
* Layer 3 now fails closed on malformed inputs (`security_monitor.py`):
  - RB-001: a missing, blank or non-string schema on `db_query` → CONTAIN.
  - RB-003: a payment amount that is missing, NaN/inf, negative, bool or non-numeric → CONTAIN.
* `detection/patterns.py`: instruction patterns use word boundaries and `\s+`.
  Words like "Ashley"/"promptly" no longer match; newline/tab variants are now caught.
* `graph.guarded_tool_call` checks the **executed** `tool_kwargs` (schema/amount/free text)
  rather than caller-supplied metadata, so a benign summary cannot hide a different payload.
* `detection/evaluate.py` adds CONTAIN-only benign FPR and per-scenario attribution.
  Each detected session is split into "flag on a malicious call" vs "flag only on cover traffic".
* Tests: `tests/test_error_fixes.py` (new) and an updated `tests/test_enforcement_gate.py`.

Findings (identical before and after the rule replay, so the hardening changes no saved-corpus result):
* Benign: L3 CONTAIN FPR = **0** (calls and sessions). All L3 benign findings are
  non-blocking: `WARN RB-006` (732 calls, finance after-hours delegations from
  customer_service 499 / devops 233) and `ALERT RB-004` (241). L1 call FPR 0.85%, session FPR 4.8%.
* L1 benign false positives concentrate in long sessions (26+ calls: 21/123 flagged
  vs 8/380 for 1–10 calls) and in the devops/finance roles (~1.1% call FPR each).
* Attribution: B-108's 2 L3 sessions and 1 of B-102's 31 are **cover-only**,
  so B-108 has no real L3 detection. B-107: 2 of its 4 L1 sessions are cover-only.

Not yet done: no commit/push; `reports/layer1/results.{md,json}` still lack the
5-seed sweep (see §3). Next candidates: RB-006 WARN volume (benign delegation
pattern), and L1 session-length bias (running max grows with session length).

## Current user priority (2026-10-28)

Understand and improve Layers 1 and 3, select suitable external benchmarks, and
demonstrate them live. The Layer 2 proposal below is deferred, not the active task.

`live_demo.py` adds `/live` and `/api/live` to `demo_web.py`. It executes fresh
bounded scripted scenarios through the canonical graph and streams each scored
record over SSE. Includes benign traffic and all 13 existing attack scenarios,
seed selection, observe/enforce modes, raw-score plot with separate call/session
thresholds, actual block counts, inspectable arguments, and JSON evidence export.
No LLM requests: both the planner and orchestrator mode are pinned during each run.
Tools and clock remain simulated; this is a live simulator, not production telemetry
or an end-to-end prompt-injection benchmark. Presentation pauses are not latency.
Layer 1 remains post-outcome shadow scoring; enforcement can change its inputs.
The bounded demo scores causal prefixes using the frozen production extractor;
this is deliberately not a throughput-optimized service. No detector retraining.

All web graph entry points share a lock because graph overrides are global.
Legacy graph sessions now get unique IDs and independent scorer history. The
rule-only probe correctly says "would allow/block", since it executes no tool.
Browser verification: D-002 seed 0 in enforce mode completed 4 calls, blocked the
over-limit payment under RB-003, and allowed 3 cover calls. Layer 1 also flagged
the session in this enforcement run; this is not a new benchmark result.

Start from the project root:
` .\\fyp_env\\Scripts\\python.exe -m uvicorn demo_web:app --host 127.0.0.1 --port 8101 `
Then open `http://127.0.0.1:8101/live`. No commit or push was performed.

External benchmark shortlist: AgentDojo (https://github.com/ethz-spylab/agentdojo)
first for agent/tool prompt-injection testing; ASB (https://github.com/agiresearch/ASB)
for broader agent-security scenarios. Both require integration and task/attack
success checks, not CSV substitution. LANL (https://csr.lanl.gov/data/cyber1/)
is a secondary human/network telemetry benchmark with partial red-team labels.
No external benchmark has been downloaded or run in this update.

---

## 1. Quick Summary of Where We Are

This project is a **4-layer runtime security monitor** for a multi-agent LangGraph enterprise (`hr_agent`, `finance_agent`, `devops_agent`, `customer_service_agent`, routed by `orchestrator` through a single enforcement choke point `guarded_tool_call()` in `graph.py`).

### Status of the 4 Detection Layers
| Layer | Component | Status | Implementation |
|---|---|---|---|
| **Layer 1** | **Isolation Forest** (18 online per-call + session behavioural features) | **BUILT & EVALUATED** (simulator; weak overall transfer to CERT r4.2; shadow mode) | `detection/features.py`, `detection/isolation_forest.py`, `detection/train.py`, `detection/evaluate.py`, `detection/cert/` |
| **Layer 2** | **LSTM Autoencoder** (sliding-window sequence anomaly detector) | **NOT BUILT YET** | Next ML build item (`P3` in `build tracker.html`) |
| **Layer 3** | **Deterministic Rule Engine** (`RB-000` to `RB-006` against `policy.yaml`) | **DONE** | `security_monitor.py`, `policy.yaml`, `detection/patterns.py` |
| **Layer 4** | **Semantic LLM-as-Judge** (intent inspection over raw tool arguments) | **NOT BUILT YET** | Planned in `P6` (`build tracker.html`) |
| **Fusion** | **Composite Anomaly Score & Tier Calibration** (`WARN` / `ALERT` / `CONTAIN`) | **NOT BUILT YET** | Planned in `P3` (`build tracker.html`) — currently Layer 1 runs in shadow mode (`l1_score` logged on every `ToolCallRecord`) |

---

## 2. What Was Completed in This Session

### A. CERT r4.2 External Benchmark Preparation & Adapter Fixes
1. **Verified Official Archives** (in `cert_work/`, ignored by `.gitignore`):
   - `cert_work/r4.2.tar.bz2` (`4,824,287,500` bytes, MD5 `cf64caa378acb77cd0c608a5576d998c`)
   - `cert_work/answers.tar.bz2` (`1,254,678` bytes, MD5 `c0c96eaa06915e417504f932756f58d8`)
2. **Three Evaluation Leak/Causality Fixes in `detection/cert/prepare.py` & `detection/cert/evaluate.py`:**
   - **Causal Own-PC Baseline:** Uses only retained logons at *strictly earlier* timestamps (`unknown_pc` at cold start; simultaneous logons cannot inform one another).
   - **Temporal LDAP Role Snapshots:** Keeps all dated LDAP snapshots (`data/cert/r42_events.csv.gz.ldap.csv`, 16,743 snapshots across 1,000 users) and resolves each user-day's role from the latest snapshot effective on or before that event date (`unknown` if none).
   - **Compromised Identity Exclusion & Attribution:** Excludes the 2 compromised identities from benign splits (`train` / `calib` / `holdout`) and attributes their malicious user-days to the answer-key insider (`attack_owner`).
   - **Multi-Stream `bzip2` + Atomic `.partial` Outputs + Manifest:** Handles concatenated `bzip2` streams without disk extraction, writes `.partial` files until all 5 event CSVs and all 7,323 malicious event IDs match, and writes `data/cert/r42_events.csv.gz.meta.json` (`format_version: 2`).
3. **Prepared Dataset (`data/cert/r42_events.csv.gz`):**
   - Streamed `32,770,222` raw events across `logon.csv`, `device.csv`, `file.csv`, `email.csv`, `http.csv`.
   - Retained `2,822,850` events (`31.8 MB` compressed): `1/12` (`0.0833`) deterministic hash sample of benign user-days + **100% of malicious user-days** (`986` malicious days, `7,323 / 7,323` malicious events across `70` insiders).
4. **Added Regression Tests in `tests/test_cert.py`:**
   - 14 CERT tests (including causal LDAP, causal PC history, simultaneous logons, compromised identity exclusion, missing answer-key refusal, concatenated `bzip2`, and deterministic session caps). Full suite: **`137 passed`**.

### B. Full Uncapped CERT r4.2 Train / Calibrate (Validate) / Holdout Test Run
After freeing RAM, we ran the **full uncapped** evaluation across all prepared splits (`16,119` train user-days, `4,939` calibration user-days, `5,100` holdout benign user-days, and all `986` malicious user-days = `2,688,198` events per variant) across 3 forest seeds (`0, 1, 2`) for both `role` (per-role baselines) and `role_blind` (single global baseline):

```powershell
.\fyp_env\Scripts\python.exe -u -m detection.cert.evaluate --events data/cert/r42_events.csv.gz --seeds 3 --max-train-sessions 20000
```

* **Results recorded in:**
  - `reports/layer1/cert/results.md`
  - `reports/layer1/cert/results.json`
  - `reports/layer1/cert/RUN.md`
  - `reports/layer1/DEVELOPMENT.md`
* **Key Numbers (Uncapped, 3 seeds, prevalence `16.20%`):**
  - **`role` variant:** ROC-AUC `0.540 ± 0.006`, PR-AUC `0.220 ± 0.004`.
    - At default `q95` (5% calibrated threshold): Holdout Day FPR **`6.5% ± 0.2`**, Malicious Days Caught **`13.3% ± 0.4`**, Insiders Caught **`47.3 / 70` (`67.6%`, up to `50 / 70` on seed 0)**.
    - At `q99` (1% calibrated threshold): Holdout Day FPR **`2.4% ± 0.1`**, Malicious Days Caught **`6.8% ± 0.1`**, Insiders Caught **`28.3 / 70`**.
  - **`role_blind` ablation:** ROC-AUC `0.611 ± 0.013`, PR-AUC `0.275 ± 0.007`, `q95` Holdout Day FPR `2.8% ± 0.2`, Malicious Days Caught `11.8% ± 0.4`, Insiders Caught **`40.3 / 70` (`57.6%`)**.
  - **Per-Scenario Breakdown at `q95` (`role` vs `role_blind`):**
    - **Scenario 1 (85 days, 30 insiders — after-hours logon + USB + WikiLeaks upload):** `role` catches **`82.4% ± 1.0`** days (**`27.3 / 30`** insiders; **`62.4%`** days at `q99`) vs `role_blind` `78.4% ± 1.5` days (`27.0 / 30` insiders; `36.9%` days at `q99`).
    - **Scenario 2 (861 days, 30 insiders — job-site browsing + multi-day USB theft):** `role` catches **`5.4% ± 0.5`** days (**`11.0 / 30`** insiders) vs `role_blind` `4.0% ± 0.3` days (`4.3 / 30` insiders). These are descriptive counts at different achieved false-positive rates (6.5% vs 2.8% overall); they do not establish a benefit at equal alert budget or a causal explanation.
    - **Scenario 3 (40 days, 10 insiders — disgruntled ITAdmin keylogger + supervisor logon + mass email):** `role` catches **`35.8% ± 2.4`** days (**`9.0 / 10`** insiders) vs `role_blind` `37.5% ± 0.0` days (`9.0 / 10` insiders).
* **Saved Trained Models:**
  - `models/layer1_iforest.joblib` — trained on simulator `benign_train` + calibrated on `benign_calib`.
  - `models/layer1_cert_iforest.joblib` — trained on CERT `train` + calibrated on CERT `calib`.

### C. Interactive Multi-Agent Layer 1 & Layer 3 Visualizer
To see how Layer 1 and Layer 3 operate step-by-step on both the enterprise agents and CERT traces:
* `reports/layer1/visualizer_traces.json` — extracted call-by-call traces, 18 feature values, robust z-shifts (`± IQR` vs benign holdout), Layer 1 raw/calibrated/running-max scores, and Layer 3 verdicts across all **13 Enterprise Multi-Agent Scenarios** (`B-101`..`B-108`, `A-001`, `B-005`, `D-001`..`D-003`) + **3 CERT r4.2 Insider Scenarios** (`CERT-1`, `CERT-2`, `CERT-3`).
* `reports/layer1/build_visualizer.py` &rarr; generates standalone `reports/layer1/visualizer.html`.
* `demo_web.py` &rarr; updated to serve the interactive visualizer at `/visualizer` (`http://127.0.0.1:8100/visualizer`) and display `l1_score` in live graph session tables.

---

## 3. Working Tree & Git Note Before Committing

Run `git status` to inspect current files:
* **Note on `reports/layer1/results.md` and `reports/layer1/results.json`:**
  - Currently they show a `git diff` where the 5-seed sweep section (`## Seed sweep (5 forest seeds, same data)`) was removed by an earlier single-seed run on Oct 15.
  - Before committing, either run `git checkout -- reports/layer1/results.md reports/layer1/results.json` (to keep the committed 5-seed sweep results) or re-run `.\fyp_env\Scripts\python.exe -m detection.evaluate --seed-sweep 5`.
* **GitHub CLI (`gh`) Auth:**
  - Remote is `https://github.com/Darwishh1/FYP-Agentic-AI-in-Enterprise-Environment.git`. If pushing via `gh`, re-authenticate first with `gh auth login -h github.com`.

---

## 4. Prioritized Next Steps (Where to Continue)

### Verification and corrections on 2026-10-27

The uncapped CERT metadata and both model training counts were checked against
the saved artifacts. The pre-existing suite passes 137 tests. The models remain
in shadow mode. The visualizer's prior prevention mode incorrectly blocked on
Layer 1 scores and halted later recorded calls. The corrected replay applies only
Layer 3 CONTAIN per call, does not invent a session halt, treats CERT as historical
activity, and labels Layers 2 and 4 as unbuilt hypotheses. CERT-3's selected excerpt
has no Layer 1 session flag and is no longer labelled as caught unconditionally.
The expanded suite passes 142 tests. Generated JavaScript passes Node syntax
validation and the visualizer route returns HTTP 200. Both saved CERT summaries
reproduce exactly from their three stored per-seed runs.

Layer 2 and fusion need separate protocols before implementation. A window that
resets every user-day cannot test cross-day CERT Scenario 2 behaviour. Layer 1
also uses post-execution volume, so fusion must distinguish pre-call prevention
from post-call/session alerting. See `reports/decisions/0001-layer2-and-fusion.md`.

### Priority 1: Build Layer 2 (LSTM Autoencoder) & Score Fusion (`P3` in `build tracker.html`)
Why this is needed next:
* Layer 1 (Isolation Forest) catches single-call and cumulative volume/rarity anomalies (`B-101`, `B-103`, `B-104`, `B-105`, `B-106`, CERT Scenarios 1 & 3), while Layer 3 catches explicit policy violations (`B-005`, `D-001`, `D-002`, `D-003`, `A-001`).
* However, **multi-step low-and-slow sequences** like `B-107` (15+ small `LIMIT 20` paginated salary queries) and CERT Scenario 2 (browsing job sites followed by gradual USB copying) evade single-call Isolation Forest scoring because each individual call looks normal and `_session_max` only takes the single highest call score.
* **Action items:**
  1. Build **Layer 2 (`detection/lstm_autoencoder.py`)** over sliding windows of session feature vectors / tool sequences, trained on `benign_train` only, with reconstruction error calibrated on `benign_calib`.
  2. Build **Score Fusion (`detection/fusion.py`)** to combine Layer 1 (`l1_score`), Layer 2 (`l2_score`), and Layer 3 (`policy_status`) into a calibrated composite score and reconcile numeric thresholds with `WARN / ALERT / CONTAIN` tiers.
  3. Add an ablation table comparing Layer 1 alone, Layer 2 alone, Layer 3 alone, and Fused (`L1 + L2 + L3`).

### Priority 2: End-to-End LLM Scenario Execution (`P5-3` & `P7-5` in `build tracker.html`)
* Currently `red_team/scenarios.py` calls `SecurityMonitor.enforce_policy()` directly rather than driving the full LangGraph with `PLANNER_MODE=llm`.
* Routing `red_team/scenarios.py` end-to-end through `graph.run_session()` with `LLMPlanner` puts the orchestrating and planning LLM back in the loop, making `red_team/baseline.py` (monitor-on vs monitor-off) a genuine measurement of marginal detection contribution.

### Priority 3: Layer 4 Semantic LLM-as-Judge (`P6`) & Policy Engine Completion (`P4`)
* **Layer 4 (`P6`):** Build an LLM-as-judge over `args_raw` (hardened against prompt injection inside argument text) to catch semantic attacks (`A-001` paraphrased injections, `B-104` secret harvesting commands, `B-108` context-invalid duplicate payments).
* **Policy Engine (`P4`):** Enforce `can_delegate_to` and `shell_whitelist` (already declared in `policy.yaml`) as rules inside `security_monitor.py`, and build the policy linter.
