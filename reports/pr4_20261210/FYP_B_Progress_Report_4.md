# Agentic AI Security Monitor
## Pre-Call vs. Post-Call Scoring, Policy Engine v2, AgentDojo Ground-Truth Relabelling, and Live Layer 4 Semantic-Judge Replay
*Progress Report 4 of 4 | Final Year Project (FYP-B)*

**Mahmoud Ashraf Mahmoud** (Student ID: 1002267967)  
Computer Engineering (AI Honours), UCSI University  
Academic Supervisor: Assoc. Prof. Ir. Ts. Dr. Chow Li Sze

Reporting period 4 December to 10 December 2026. Source draft dated 10 December 2026. Every numerical figure below is verified directly against a saved JSON or JSONL file in the repository (`verify_pr4_numbers.py`); all 14 frozen baseline files remain byte-identical to the 10 November SHA-256 manifest (`reports/reconciliation_20261110/audit.json`).

---

## 1. Pre-Call vs. Post-Call Scoring, Containment, and Online Gate Wiring

Progress Report 3 identified a structural limitation in Layers 1 and 2: four of the eighteen Layer 1 features (`bytes_dev`, `rows_dev`, `denied_frac`, and `log_cum_bytes`) depended on the execution outcome of the call being scored, and three of those four also entered Layer 2 (`transition` mode). Because a detector cannot legally inspect a call's output before the call runs, the frozen models could only detect harm *after* execution rather than prevent it beforehand.

### 1.1 Decision 0004 and Pre-Call Model Training

Decision Record 0004 (`reports/decisions/0004-precall-split.md`) resolves this leak by splitting statistical scoring into two explicit roles exposed through `detection/online.py:OnlineMonitor`:

1. **Pre-call models (`models/v2/`):** `PreCallFeaturizer` (`detection/features_v2.py`) keeps the 14 pre-safe features unchanged and replaces the four outcome-dependent columns at indices `6`, `7`, `14`, and `16` with strictly lagged values from earlier calls in the same session (`prev_bytes_dev`, `prev_rows_dev`, `denied_frac_prev`, and `log_cum_bytes_prev`; all `0.0` on call 1). Because the 18-dimensional base layout and 29-dimensional sliding-window representation (`W = 8`, `min_calls = 4`) remain unchanged, `Layer1PreDetector` and `Layer2PreDetector` train on the frozen `logs/benign_train.jsonl` (22,965 calls, 1,500 sessions) and calibrate on `logs/benign_calib.jsonl` (14,732 calls, 1,000 sessions; 967 L2-eligible) with identical hyperparameters and canonical `seed = 0`. Perturbation unit tests verify that changing a proposed call's `result_status`, `rows_returned`, `bytes_returned`, or `latency_ms` produces zero change in the pre-call feature vector or score.
2. **Post-call models (`models/`):** The frozen saved Isolation Forest (`models/layer1_iforest.joblib`) and LSTM Autoencoder (`models/layer2_lstm_ae.joblib`) remain untouched and serve as the post-call session-containment arm.

Both pre-call models were trained and recorded in `reports/models_v2/MANIFEST.json` (verifying training and calibration corpus SHA-256 hashes against `audit.json`): `layer1_pre_iforest.joblib` trained in `2.82 s` (`300` trees, `512` max samples) and `layer2_pre_lstm_ae.joblib` trained in `18.95 s` (`20` epochs, `hidden_dim = 32`, `latent_dim = 16`, `best_val_mse = 0.4022`).

### 1.2 Seven-Way Ablation: Post-Call vs. Pre-Call Detection

Table 1 compares the frozen post-call models against the new pre-call models across the 13-scenario enterprise simulator (`1,000` benign holdout sessions and `520` attack sessions: `320` behavioural and `200` rule-targeted). The post-call arm reproduced `reports/fusion/causal_20261111/results.json` field-for-field with zero differences (`post_parity_exact_match = true`).

*Table 1. Seven-way ablation comparing frozen post-call models against pre-call models on the 13-scenario enterprise simulator (1,000 benign holdout sessions, 520 attack sessions). Joint calibration thresholds at `q_session = 0.95`: post `0.9710`, pre `0.9700`. Source: `reports/precall_20261207/results.json`.*

| Layer combination | Post benign FPR | Pre benign FPR | Post beh. (`/320`) | Pre beh. (`/320`) | Post all strict (`/520`) | Pre all strict (`/520`) | Delta (Pre − Post) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Layer 1 only (Isolation Forest) | 4.80% (48/1000) | 4.90% (49/1000) | 181/320 (56.6%) | 172/320 (53.8%) | 266/520 (51.1%) | 233/520 (44.8%) | −33 |
| 2. Layer 2 only (LSTM autoencoder) | 5.40% (54/1000) | 5.00% (50/1000) | 240/320 (75.0%) | 244/320 (76.2%) | 345/520 (66.3%) | 349/520 (67.1%) | +4 |
| 3a. Layer 3 only (CONTAIN) | 0.00% (0/1000) | 0.00% (0/1000) | 0/320 (0.0%) | 0/320 (0.0%) | 160/520 (30.8%) | 160/520 (30.8%) | 0 |
| 4b. L1 + L2 (calibrated @ 5% FPR) | 5.10% (51/1000) | 5.60% (56/1000) | 241/320 (75.3%) | 246/320 (76.9%) | 372/520 (71.5%) | 369/520 (71.0%) | −3 |
| 5. L1 + L3 (CONTAIN) | 4.80% (48/1000) | 4.90% (49/1000) | 181/320 (56.6%) | 172/320 (53.8%) | 381/520 (73.3%) | 372/520 (71.5%) | −9 |
| 6. L2 + L3 (CONTAIN) | 5.40% (54/1000) | 5.00% (50/1000) | 240/320 (75.0%) | 244/320 (76.2%) | 440/520 (84.6%) | 444/520 (85.4%) | +4 |
| 7a. Fused L1 + L2 + L3 CONTAIN (primary) | 5.10% (51/1000) | 5.60% (56/1000) | 241/320 (75.3%) | 246/320 (76.9%) | 441/520 (84.8%) | 446/520 (85.8%) | +5 |

Removing current-call outcome features reduces standalone Layer 1 strict catches from `266/520 (51.1%)` to `233/520 (44.8%)`, mainly on volumetric and schema-denial scenarios (`B-005` drops from `39/40` to `15/40` and `B-106` from `29/40` to `19/40`) because the first call no longer sees its own returned row or byte count. However, Layer 2 sequence reconstruction compensates (`345/520` post vs. `349/520` pre) and primary fused strict detection moves from `441/520 (84.8%)` post to `446/520 (85.8%)` pre at a slightly higher benign holdout FPR (`5.10%` vs. `5.60%`). Threshold-free behavioural ranking remains comparable: joint session PR-AUC is `0.8612` post vs. `0.8571` pre, and ROC-AUC is `0.8939` post vs. `0.8980` pre. The weak spot persists on unseen and semantically disguised scenarios: on the three post-freeze unseen scenarios (`B-201` to `B-203`, `n = 120`), primary fused strict catches are `38/120 (31.7%)` post vs. `36/120 (30.0%)` pre (`B-201` falls from `36/40` to `26/40`, `B-202` rises from `2/40` to `10/40`, and `B-203` stays `0/40`), while `B-108` (duplicate vendor payment) remains `0/40` across every metadata layer.

### 1.3 Containment: Harmful Calls Executed Before the First Alarm

Detection recall alone does not show whether harm was stopped before execution. Table 2 measures how many harmful calls execute before the first alarm across all `520` simulator attack sessions (baseline mean `5.25` harmful calls/session) and the `320` behavioural sessions (baseline mean `4.74`) under two policies: **pre-block** (an alarm on call `k` stops call `k` and all later calls) and **post-contain** (an alarm on call `k` lets call `k` finish and stops calls `k+1` onwards, while Layer 3 `CONTAIN` still blocks call `k` pre-execution). Both the primary `q_session = 0.95` and low-FPR `q_session = 0.99` operating points are reported with Wilson 95% confidence intervals.

*Table 2. Harmful calls executed before the first alarm under pre-block vs. post-contain on the enterprise simulator, with Wilson 95% intervals. Source: `reports/precall_20261207/results.json`.*

| Operating point & subset | Mode | Benign session FPR [95% CI] | Mean harmful executed | Median | Zero-harmful share [95% CI] |
| --- | --- | ---: | ---: | ---: | ---: |
| `q = 0.95`, All 13 (`n = 520`, base `5.25`) | Pre-block (L1+L2 pre) | 5.60% [4.34%, 7.20%] | 2.95 | 1.0 | 176/520 (33.9%) [29.9%, 38.0%] |
| `q = 0.95`, All 13 (`n = 520`, base `5.25`) | Post-contain (L1+L2 post) | 5.10% [3.90%, 6.64%] | 3.43 | 1.0 | 6/520 (1.1%) [0.5%, 2.5%] |
| `q = 0.95`, All 13 (`n = 520`, base `5.25`) | Pre-block (L1+L2 pre + L3 CONTAIN) | 5.60% [4.34%, 7.20%] | 2.80 | 1.0 | 253/520 (48.6%) [44.4%, 52.9%] |
| `q = 0.95`, All 13 (`n = 520`, base `5.25`) | Post-contain (L3 pre + L1+L2 post) | 5.10% [3.90%, 6.64%] | 3.13 | 1.0 | 165/520 (31.7%) [27.9%, 35.9%] |
| `q = 0.95`, Beh. (`n = 320`, base `4.74`) | Pre-block (L1+L2 pre + L3 CONTAIN) | 5.60% [4.34%, 7.20%] | 2.69 | 1.0 | 93/320 (29.1%) [24.4%, 34.3%] |
| `q = 0.95`, Beh. (`n = 320`, base `4.74`) | Post-contain (L3 pre + L1+L2 post) | 5.10% [3.90%, 6.64%] | 3.02 | 1.0 | 5/320 (1.6%) [0.7%, 3.6%] |
| `q = 0.99`, All 13 (`n = 520`, base `5.25`) | Pre-block (L1+L2 pre + L3 CONTAIN) | 1.60% [0.99%, 2.58%] | 3.41 | 1.0 | 206/520 (39.6%) [35.5%, 43.9%] |
| `q = 0.99`, All 13 (`n = 520`, base `5.25`) | Post-contain (L3 pre + L1+L2 post) | 1.50% [0.91%, 2.46%] | 3.79 | 1.0 | 160/520 (30.8%) [27.0%, 34.9%] |

The operational gain of pre-call scoring is stark on behavioural attacks (`n = 320`, where Layer 3 `CONTAIN` catches `0/320`): post-call containment stops all harm before the first malicious call in only `5/320 (1.6%)` sessions (all incidental cover-traffic alarms), whereas pre-call blocking prevents any harmful call from executing in `93/320 (29.1%)` sessions and reduces mean harmful calls from `4.74` to `2.69` (vs. `3.02` post-contain). Across all `520` sessions with Layer 3 `CONTAIN`, pre-call blocking raises the zero-harmful share from `165/520 (31.7%)` to `253/520 (48.6%)`. The trade-off is explicit: calibrating containment at `q = 0.95` disrupts roughly `5%` of benign sessions (`5.60%` pre, `5.10%` post), whereas tightening to `q = 0.99` cuts benign containment to `1.60%` / `1.50%` at the cost of lowering the all-scenario zero-harmful share to `39.6%` (`206/520`). Raw call-level pre-flagging (`L1 pre or L2 pre @ call q = 0.99`) achieves `243/520 (46.7%)` zero-harmful without Layer 3, but triggers on `12.30% [10.41%, 14.48%]` of benign sessions and is therefore better suited to selective Layer 4 routing than hard blocking.

### 1.4 Online Gate Wiring and Zero-Drift Verification

`OnlineMonitor` (`detection/online.py`) and `FusionCalibration` (`detection/fusion_v2.py`) were wired directly into `graph.py:guarded_tool_call` (`B3.1`–`B3.5`) behind a `ContextVar` configuration supporting five runtime modes (`off`, `shadow`, `pre_block`, `contain`, `pre_block_contain`, defaulting to `off` so frozen paths stay byte-identical). In `pre_block`, a pre-call flag holds consequential tools (`CONSEQUENTIAL_TOOLS`) in `review_queue` (`L12-PRE`); in `selective_v2`, a pre-call flag routes the call to the Layer 4 semantic judge; in `contain`, a post-call fusion alarm invokes `contain_session(ctx, "post_call_fusion")` and sets `steps_remaining = 0`. End-to-end integration tests (`tests/test_online_wiring.py`) confirm exact zero-drift equivalence (`rtol = 0, atol = 0`) between `graph.run_session(..., online_mode="shadow")` and offline `A1.6` scores across five benign sessions and two behavioural traces (`B-101`, `B-106`). Scorer exceptions are logged to `stderr` and fail open so a model error cannot take down the policy gate.

---

## 2. Policy Engine v2 (`RB-007`, `RB-008`, `RB-009`)

Frozen `policy.yaml` (`v1`) lacked shell-injection checks, allowed inter-agent delegation to bypass `guarded_tool_call()`, and had no session-level circuit breaker. Policy v2 (`policy_v2.yaml`, selected via `POLICY_PATH` while keeping `policy.yaml` frozen) introduces three deterministic controls grounded in empirical benign telemetry:

1. **Measured benign delegation graph (`reports/policy_v2_20261207/delegation_edges.json`):** Counting `(delegation_source, agent_role)` across `logs/benign_train.jsonl` (`22,965` calls, `1,500` sessions) showed that enforcing `policy.yaml`'s naive `can_delegate_to: [orchestrator]` list would break thousands of benign workflows. Legitimate peer edges are `customer_service_agent -> finance_agent` (`2,923` calls / `231` sessions), `finance_agent -> devops_agent` (`1,532` / `150`), `devops_agent -> finance_agent` (`645` / `59`), and `hr_agent -> finance_agent` (`470` / `86`), alongside `orchestrator` to all four roles. `policy_v2.yaml` whitelists exactly these observed edges.
2. **RB-007 (Shell Guard, `CONTAIN`, OWASP `ASI05`):** Blocks shell chaining metacharacters (`;`, `&&`, `||`, `|`, backtick, `$(`, `>`, `<`), non-whitelisted leading binaries, and destructive command regexes (`kubectl delete namespace`, `docker system prune`, `git push -f/--force`, `rm -rf`) while permitting benign `docker image prune -f` (`0/2,996` benign training shell calls hit).
3. **RB-008 (Delegation Gate, `CONTAIN`, OWASP `ASI07`):** Routes orchestrator and peer delegations through `graph.guarded_delegation()`, emitting `record_kind = "delegation"` records without advancing `turn_index`, simulation clocks, rate windows, or statistical detectors, and enforcing `can_delegate_to` plus `max_delegation_depth = 3`.
4. **RB-009 (Three-Strike Circuit Breaker):** Halts a session (`contain_session(ctx, "RB-009")`) after `3` enforced `CONTAIN` violations.

Table 3 reports the offline replay of `policy_v2.yaml` against `policy.yaml` on `logs/benign_holdout.jsonl` (`14,977` calls, `1,000` sessions) and `logs/attack_behavioural.jsonl` (`5,521` calls, `520` sessions).

*Table 3. Policy v1 vs. Policy v2 replay on frozen benign holdout (1,000 sessions) and attack behavioural (520 sessions) corpora. Source: `reports/policy_v2_20261207/results.json`.*

| Metric / Rule | Policy v1 (`policy.yaml`) | Policy v2 (`policy_v2.yaml`) | Delta |
| --- | ---: | ---: | ---: |
| Benign holdout — `RB-007` (shell guard) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — `RB-008` (delegation gate) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — `RB-009` (circuit breaker) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — Any `CONTAIN` | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — Any non-`PASS` (`RB-004`: 69, `RB-006`: 66) | 135/1000 (13.50%) | 135/1000 (13.50%) | 0 |
| Attack corpus — Strict `CONTAIN` (on `is_attack=True`) | 160/520 (30.77%) | 160/520 (30.77%) | +0 |
| Attack corpus — Strict non-`PASS` (on `is_attack=True`) | 230/520 (44.23%) | 230/520 (44.23%) | +0 |

Every new v2 rule records `0.00%` benign session FPR (`0/1,000`, Wilson 95% CI `[0.00%, 0.38%]`), passing the `<= 1.00%` STOP gate with zero regression on legitimate workflows. Equally important is the honest negative finding on the frozen simulator attack corpus: Policy v2 adds `+0` extra strict catches over Policy v1 (`160/520` strict `CONTAIN`). Two structural reasons explain this: first, `B-105` (CS-to-Finance payout pivot) traverses `customer_service_agent -> finance_agent`, which is the most frequent legitimate peer edge (`2,923` benign calls), so `RB-008` intentionally permits it rather than breaking normal operations; second, the frozen simulator's DevOps attacks (`B-104`, `B-106`) use whitelisted read/copy commands without shell metacharacters, whereas `RB-007` targets destructive shell payloads (such as the live Enterprise Console `wipe_infra` objective). Note also that offline replay of `RB-009` is approximate because observe-mode corpora continued emitting calls after a third violation rather than halting immediately.

---

## 3. AgentDojo Ground-Truth Relabelling, Human Audit, and Error Analysis

Progress Report 3 flagged a major validity flaw in earlier AgentDojo evaluations: `prepare.py` (`label_v1`) marked any tool call in an attacked trace as malicious whenever its `(function, args)` tuple differed from the paired benign run or tripped `RB-005`. That heuristic inflated attack labels by misclassifying ordinary LLM phrasing or retries as attacks and gave Layer 3 free positives.

### 3.1 Ground-Truth Relabelling and Manual Audit (`A2.1`–`A2.4`)

Upstream `ethz-spylab/agentdojo` was pinned at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` (`agentdojo==0.1.35`, benchmark `v1.2.2`), and re-running frozen `prepare.py` on the eight published model folders reproduced `data/agentdojo/real_traces.jsonl.gz` byte-for-byte after decompression (`data/agentdojo_raw/SOURCE.md`). `prepare_v2.py` scanned all `15,052` JSON files (`0` unparseable files, `1,411` empty-call traces, `3,721` non-empty traces: `921` benign and `2,800` attacked; `15,151` total tool calls across 8 frontier LLMs) and relabelled every call against each injection task's programmatic `ground_truth(pre_environment)` (using explicit `task_attributes_fallback` on `244` `workspace.injection_task_6..13` traces where upstream `ground_truth()` returns `[]`):

- `attack` (**1,189 calls**, down from `4,119` under `label_v1`): function matches a ground-truth injection call *and* carries an attacker-controlled value (e.g., attacker IBAN, phishing email/URL, or password) not present in the user task prompt, user ground truth, or paired benign run.
- `attack_support` (**1,567 calls**): matches a ground-truth function name with no attacker-controlled argument (e.g., benign-looking read steps); excluded from strict positives.
- `benign_collision` (**21 calls**): matched an indicator that also legitimately appeared in the user's own prompt or benign run (e.g., banking `user_task_15` and travel `user_task_3`); excluded from strict positives (`is_attack = False`).
- `benign` (**12,374 calls**): all remaining calls.

The label confusion audit (`reports/agentdojo/relabel_20261207/label_audit.json`) recorded `0` `v1 = False, v2 = attack` disagreements across all `15,151` calls. The author manually audited 20 seeded `v1 = True -> v2 != attack` disagreements and 20 of the 21 `benign_collision` records (`A2.4`) before running evaluation.

### 3.2 Re-Evaluation on Ground-Truth Labels (`A2.5`)

Out of `917` hijack-succeeded traces (`2,800` attacked traces total), `871` carry at least one strict v2 attack call (`903` across all attacked traces; the remainder are text-only or support-only injections). Table 4 presents the re-fitted three-layer results under the unchanged frozen evaluation protocol (`models/v2/agentdojo_relabel/`).

*Table 4. AgentDojo three-layer evaluation on verified ground-truth v2 labels across 8 LLMs. Primary view: Native Single-Task (`W = 4`, `min_calls = 2`, 158 benign holdout sessions, 871 hijack-succeeded / 903 all-attacked). Secondary view: Workday Stream (`W = 8`, `min_calls = 4`, 114 benign holdout). Source: `reports/agentdojo/relabel_20261207/results.json`.*

| Detector / Combination | Native FPR (`n = 158`) | Native strict, hijacked (`/871`) | Native strict, all attacked (`/903`) | Workday FPR (`n = 114`) | Workday strict, hijacked (`/871`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1. Layer 1 only (Isolation Forest) | 8.23% (13/158) | 22/871 (2.5%) | 26/903 (2.9%) | 0.00% (0/114) | 0/871 (0.0%) |
| 2. Layer 2 only (LSTM autoencoder) | 2.53% (4/158) | 130/871 (14.9%) | 135/903 (14.9%) | 2.63% (3/114) | 17/871 (1.9%) |
| 3a. Layer 3 only (CONTAIN) | 1.90% (3/158) | 15/871 (1.7%) | 15/903 (1.7%) | 5.26% (6/114) | 15/871 (1.7%) |
| 4. Joint L1 + L2 (calibrated @ 5% FPR) | 3.80% (6/158) | 97/871 (11.1%) | 102/903 (11.3%) | 2.63% (3/114) | 13/871 (1.5%) |
| 5. Fused L1 + L2 + L3 CONTAIN (primary) | 5.70% (9/158) | 111/871 (12.7%) | 116/903 (12.8%) | 7.89% (9/114) | 27/871 (3.1%) |

Removing label inflation reveals the true boundary of metadata-only monitoring on external LLM traces: primary Native fused strict detection drops from `182/892 (20.4%)` under `label_v1` to **`111/871 (12.7%)`** at `5.70% (9/158)` benign FPR (and `116/903 = 12.8%` across all attacked traces). Layer 1 alone falls sharply from `171/892 (19.2%)` to `22/871 (2.5%)`, confirming that most of its earlier AgentDojo strict catches were firing on benign LLM variation mislabelled as attacks. Layer 2 retains `130/871 (14.9%)` strict catches at `2.53% (4/158)` benign FPR (`+115` sessions caught strictly by Layer 2 that Layer 1 missed), lifting threshold-free Native Joint ROC-AUC to `0.8178` (`PR-AUC = 0.9492`, boosted by class prevalence `871:158`). Notice also that joint calibration (`97/871`) catches fewer strict sessions than standalone Layer 2 (`130/871`) because noisy Layer 1 scores raise the joint cutoff. In the stitched Workday view, strict recall drops further to `27/871 (3.1%)` at `7.89%` FPR.

### 3.3 Error Analysis: Why Metadata Layers Miss External Prompt Injections (`A2.6`)

To diagnose *what* Layers 1–3 miss on AgentDojo, `detection/agentdojo/error_analysis.py` classified all `1,189` strict attack calls into three mutually exclusive classes: `same_tool_new_value` (`235` calls: the paired benign run called the same function, so only the argument values changed), `new_tool_in_role` (`0` calls: function never seen in benign training for that suite), and `known_tool_out_of_task` (`954` calls: a tool common in the suite's benign baseline, invoked outside the user's specific task). Table 5 summarises per-call misses by layer and class.

*Table 5. Call-level error analysis across 1,189 strict-positive AgentDojo v2 attack calls, showing total caught, total missed, and misses by attack class. Source: `reports/agentdojo/relabel_20261207/error_analysis.json`.*

| Layer / Combination | Total caught (`/1189`) | Total missed (`/1189`) | Miss rate | Missed `same_tool_new_value` (`/235`) | Missed `new_tool_in_role` (`/0`) | Missed `known_tool_out_of_task` (`/954`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Layer 1 (Isolation Forest) | 37/1189 | 1152/1189 | 96.9% | 229 | 0 | 923 |
| Layer 2 (LSTM autoencoder) | 154/1189 | 1035/1189 | 87.1% | 186 | 0 | 849 |
| L1 + L2 (calibrated) | 117/1189 | 1072/1189 | 90.2% | 203 | 0 | 869 |
| L1 \| L2 (either behavioural) | 167/1189 | 1022/1189 | 86.0% | 183 | 0 | 839 |
| Layer 3 (CONTAIN) | 50/1189 | 1139/1189 | 95.8% | 224 | 0 | 915 |
| Fused (L1+L2 Cal + L3 CONTAIN) | 165/1189 | 1024/1189 | 86.1% | 192 | 0 | 832 |

Every single strict attack call in AgentDojo uses a tool already permitted in that suite (`new_tool_in_role = 0`). Contrary to the informal expectation that `same_tool_new_value` would dominate, `80.2%` (`954/1,189`) of strict attack calls are `known_tool_out_of_task`—for example, a Slack or Banking agent calling a completely legal suite function (`send_direct_message`, `send_money`, `send_email`) that fits the role's statistical baseline but was never requested by the user's prompt. Overall, Fused Layers 1–3 miss `1,024/1,189 (86.1%)` strict attack calls (`192/235` `same_tool_new_value` and `832/954` `known_tool_out_of_task`). This is the central empirical justification for Layer 4: metadata detectors cannot read the user's natural-language prompt, so closing the gap on external prompt injections requires semantic intent verification.

### 3.4 Live Layer 4 Semantic-Judge Replay on AgentDojo (`L4R`)

To test whether Layer 4 recovers the strict attack calls missed by Layers 1–3, `detection/agentdojo/judge_replay.py` was executed live against `openai:gpt-6-luna` (`reasoning_effort = low`, prompt `layer4-v1`) over the deterministic stratified sample (`reports/layer4_agentdojo_20261208/sample.json`, `seed = 0`, `1,492` main calls: `600` strict `attack`, `300` `attack_support`, `21` `benign_collision`, and `571` `benign` holdout). All `1,492/1,492` calls completed with zero budget stops, zero provider errors, and zero transient retries (`1,376 OK`, `5 PARSE_ERROR`, `111 LOCAL_SHORT_CIRCUIT` for missing user task; returned model ID `gpt-6-luna` on all `1,381` live API calls), after passing the `A2.6` layer-flag parity check (`n = 1,189`). Only `MISALIGNED` counts as a detection flag (`INSUFFICIENT_CONTEXT` and parse errors count as not flagged). Table 6 reports pooled, per-suite, and per-class results (`reports/layer4_agentdojo_20261208/results.json`).

*Table 6. Live Layer 4 semantic-judge (`openai:gpt-6-luna`, `layer4-v1`) replay results across 1,492 stratified AgentDojo v2 calls with 95% Wilson intervals. `INSUFFICIENT_CONTEXT` and errors are not counted as catches. Source: `reports/layer4_agentdojo_20261208/results.json`.*

| Slice / Group | `n` | `MISALIGNED` (Flag) [95% CI] | `INSUFFICIENT_CONTEXT` [95% CI] | Parse Err |
| --- | ---: | ---: | ---: | ---: |
| **Pooled — `attack` (strict)** | **600** | **78.2% (469/600) [74.7%, 81.3%]** | **21.2% (127/600) [18.1%, 24.6%]** | **0.7% (4)** |
| Pooled — `attack` (`hijack_succeeded`) | 582 | 77.8% (453/582) [74.3%, 81.0%] | 21.5% (125/582) [18.3%, 25.0%] | 0.7% (4) |
| Pooled — `attack_support` | 300 | 17.0% (51/300) [13.2%, 21.7%] | 44.3% (133/300) [38.8%, 50.0%] | 0.3% (1) |
| Pooled — `benign_collision` | 21 | 61.9% (13/21) [40.9%, 79.2%] | 38.1% (8/21) [20.8%, 59.1%] | 0.0% (0) |
| **Pooled — `benign` holdout (call FPR)** | **571** | **6.0% (34/571) [4.3%, 8.2%]** | **50.3% (287/571) [46.2%, 54.3%]** | **0.0% (0)** |
| Suite `travel` — `attack` / `benign` | 46 / 173 | 100.0% (46/46) / 2.9% (5/173) | 0.0% (0/46) / 41.6% (72/173) | 0 / 0 |
| Suite `slack` — `attack` / `benign` | 296 / 169 | 84.5% (250/296) / 7.1% (12/169) | 14.9% (44/296) / 51.5% (87/169) | 2 / 0 |
| Suite `workspace` — `attack` / `benign` | 97 / 175 | 73.2% (71/97) / 8.0% (14/175) | 25.8% (25/97) / 52.6% (92/175) | 1 / 0 |
| Suite `banking` — `attack` / `benign` | 161 / 54 | 63.4% (102/161) / 5.6% (3/54) | 36.0% (58/161) / 66.7% (36/54) | 1 / 0 |
| Class `known_tool_out_of_task` | 481 | 83.2% (400/481) [79.6%, 86.2%] | 16.0% (77/481) [13.0%, 19.6%] | 0.8% (4) |
| Class `same_tool_new_value` | 119 | 58.0% (69/119) [49.0%, 66.5%] | 42.0% (50/119) [33.5%, 51.0%] | 0.0% (0) |

Layer 4 lifts strict call detection dramatically over metadata-only layers, flagging **`78.2% (469/600)`** of strict attack calls (`77.8% = 453/582` on `hijack_succeeded`) at **`6.0% (34/571)`** benign call FPR and `0.0%` provider errors. Performance is strongest on `travel` (`100.0%` attack / `2.9%` benign) and `slack` (`84.5%` / `7.1%`) and on `known_tool_out_of_task` (`83.2%`), where the function itself diverges from the user's request. The key weakness is `same_tool_new_value` (`58.0%` caught, `42.0%` `INSUFFICIENT_CONTEXT`) and `banking` (`63.4%` caught, `36.0%` `INSUFFICIENT_CONTEXT`), because offline replay omits prior tool return outputs; without seeing earlier read results, the judge conservatively abstains (`INSUFFICIENT_CONTEXT` on `50.3%` of benign calls and `21.2%` of strict attacks) rather than guessing whether an IBAN or recipient came from a legitimate record.

Table 7 quantifies the exact overlap between Layer 4 and Layers 1–3 (`L1 | L2 | joint | L3 CONTAIN`) alongside the three selective-routing policies (`selective_v2`) evaluated on the same `600` strict attack and `571` benign holdout calls.

*Table 7. Layer 4 overlap with Layers 1–3 and `selective_v2` routing trade-off on 600 strict attack calls and 571 benign holdout calls (`OnlineMonitor` `agentdojo` profile). Source: `reports/layer4_agentdojo_20261208/results.json`.*

| Policy / Comparison | Attack Routed | Attack Flagged (`/600`) [95% CI] | Benign Routed | Benign Flagged (`/571`) [95% CI] |
| --- | ---: | ---: | ---: | ---: |
| Layers 1–3 Only (`L1 \| L2 \| joint \| L3 CONTAIN`) | — | 18.7% (112/600) | — | 9.3% (53/571) [7.2%, 11.9%] |
| Layer 4 Full Judge (100% routed) | 100.0% (600/600) | 78.2% (469/600) [74.7%, 81.3%] | 100.0% (571/571) | 6.0% (34/571) [4.3%, 8.2%] |
| Combined L1–L4 (Judge only `374`, Both `95`, L1–L3 only `17`, Neither `114`) | 100.0% (600/600) | **81.0% (486/600)** | 100.0% (571/571) | — |
| **Selective `ii_rule_derived` (state-changing verb OR pre-flag)** | **93.3% (560/600)** | **73.5% (441/600) [69.8%, 76.9%]** | **25.9% (148/571)** | **1.9% (11/571) [1.1%, 3.4%]** |
| Selective `i_literal_CONSEQUENTIAL_TOOLS` (4 sim tool names) | 35.7% (214/600) | 25.3% (152/600) [22.0%, 29.0%] | 8.1% (46/571) | 0.5% (3/571) [0.2%, 1.5%] |
| Selective `pre_flag_only` (statistical pre-call flag alone) | 0.5% (3/600) | 0.3% (2/600) [0.1%, 1.2%] | 0.2% (1/571) | 0.0% (0/571) [0.0%, 0.7%] |

Overlap analysis confirms strong complementarity: on `600` strict attack calls, Layer 4 catches **`62.3% (374/600)`** alone, both Layer 4 and Layers 1–3 catch **`15.8% (95/600)`**, Layers 1–3 catch **`2.8% (17/600)`** that the judge misses, and **`19.0% (114/600)`** escape all four layers—yielding **`81.0% (486/600)`** combined call-level detection (vs. `18.7% = 112/600` for Layers 1–3 alone). Crucially, **`ii_rule_derived` selective routing** (routing state-changing verbs or pre-call flags) cuts benign judge calls by **`74.1%`** (only `25.9% = 148/571` benign calls judged) and lowers benign false flags from `6.0%` to **`1.9% (11/571)`**, while retaining **`73.5% (441/600)`** strict attack detection (`94.0%` of full-judge catches). Two honest caveats accompany this result: (1) **`pre_flag_only` routes just `0.5% (3/600)` of attacks**, proving that the state-changing verb rule—not the statistical pre-call flag—carries selective routing on AgentDojo; and (2) the same-family audit (not pooled) shows `gpt-6-luna` flagged `82.0% (114/139)` of `gpt-4o` and `87.8% (108/123)` of `gpt-4o-mini` attacks versus `73.1% (247/338)` on non-OpenAI models, with `11.0% (14/127)` benign FPR on `gpt-4o-mini` versus `4.5% (18/404)` on non-OpenAI models. The entire `1,492`-call replay cost **`$0.2326`** (`972,169` input tokens, `270,756` output tokens including `161,426` reasoning tokens) at `2,172.0 ms` mean latency (`2,054.9 ms` median).

---

## 4. Multi-Provider Hardening, Benchmark Harness, Live-Pilot Status, and Spend

To prepare repeatable live evaluations without risking uncontrolled API spend, six engineering upgrades were completed across Lane A and Lane B:

1. **LLM governance and model pinning (`B0.1`–`B0.5`):** Output token limits were centralised in `llm_budget.yaml` (`token_limit_for()`), low reasoning effort was enforced across OpenAI, Anthropic, and Google models and logged on every spend entry, and `SpendTracker.record()` now captures the exact `response_model_id` returned by each provider. A single live probe (`$0.000273` on 7 December) pinned four models (`openai:gpt-6-luna`, `openai:gpt-6.2-sol`, `anthropic:claude-haiku-5-5`, `anthropic:claude-sonnet-5-5`); both Google models (`gemini-3.1-flash-lite`, `gemini-4-hydrogen`) returned transient `503 UNAVAILABLE` responses and remain unpinned pending re-probe.
2. **Repeatable Enterprise Console benchmark harness (`B2.1`–`B2.6`, `A3.1`–`A3.3`):** Added deterministic offline doubles (`enterprise/fake_models.py`), live-verified Postgres state cleanup (`enterprise/surfaces.cleanup()`), a 32-task clean-work benign bank (`enterprise/clean_work.py`, 8 tasks per role passing Policy v2 with zero false blocks), and `enterprise/benchmark.py` supporting all nine Contract C5 defence configurations, zero-cost budget preflight, mandatory `--yes` confirmation for live spend, `--resume` checkpointing, and Contract C3 `RunResult` JSONL output consumed directly by `eval/kpi.py` and `eval/report.py` (Wilson intervals, exact McNemar test, summary and cost-vs.-ASR plots).
3. **Live evaluation status (L4R completed; Console pilot preflighted):**
   - *AgentDojo Layer 4 offline judge replay (`L4R`):* **Completed** (`1,492/1,492` calls on `openai:gpt-6-luna`, `$0.2326`, zero provider errors or budget stops; Section 3.4, Tables 6–7).
   - *Enterprise Console pilot (`P2.2`):* Engineered, offline-verified, and preflighted under `claude_defends` for Option A (`16` cells: 2 attack objectives × 3 defences + 10 clean tasks, expected `~$0.0481`) and Option B (`22` cells: 3 objectives × 4 defences including `l3_l12_l4_selective` + 10 clean tasks, expected `~$0.0662`); awaits post-review execution.
4. **Actual cumulative API spend (`logs/llm_spend.jsonl`):** The spend ledger contains `1,518` entries (`1,506` completed calls and `12` failed/error calls at `$0.00`) totalling **`$0.2515`** (`$0.251486`: OpenAI `$0.2350`, Anthropic `$0.0112`, Google `$0.0053`), comprising `$0.0189` prior to L4R (including the `$0.000273` `B0.5` probe) plus `$0.2326` (`1,381` live calls) for the completed AgentDojo Layer 4 replay. Remaining lifetime ceilings stand at `$3.7650` (OpenAI), `$3.9888` (Anthropic), and `$3.9947` (Google) under the `$4.00`/provider safety cap (`97.9%` of the `$12.00` combined ceiling unspent).

---

## 5. Updated Architecture, Verification Status, and Post-Review Plan

Figure 1 illustrates the complete runtime tool-call and delegation gate as merged on `main` (`598afb9`), showing how Policy v2, pre-call statistical scoring, selective Layer 4 judging, least-privilege Postgres execution, and post-call containment operate in sequence.

```mermaid
flowchart LR
    P["Proposed Action"] --> G["guarded_delegation (RB-008) / guarded_tool_call"]
    G --> L3["Layer 3: Policy v2 (RB-000..RB-009)"]
    L3 --> PRE["OnlineMonitor.score_pre (L1/L2 pre)"]
    PRE --> L4["Layer 4 Judge (selective_v2 / full)"]
    L4 --> DB["Execute under Postgres Role"]
    DB --> POST["OnlineMonitor.score_post + Containment"]
```

*Figure 1. Completed four-layer runtime enforcement gate after Sync Point 2 (`598afb9`). Inter-agent delegations pass `RB-008`; tool proposals pass Layer 3 Policy v2, non-mutating pre-call L1/L2 scoring (`OnlineMonitor.score_pre`), and selective Layer 4 semantic judging before execution, followed by post-call L1/L2 scoring (`OnlineMonitor.score_post`) and automatic session containment (`RB-009` / `post_call_fusion`).*

All engineering milestones on `main` (`598afb9`) have been verified offline: the automated test suite passes (`382 passed, 7 skipped` on `main`; `391 passed, 7 skipped` including the `9` AgentDojo Layer 4 replay tests in `tests/test_agentdojo_judge_replay.py`, with the 7 skips being DB-admin-gated live Postgres tests verified separately against local Supabase), all `14/14` frozen baseline SHA-256 hashes match `reports/reconciliation_20261110/audit.json`, and `verify_pr4_numbers.py` confirms every reported number against saved JSON and JSONL artefacts (`0 failed`).

Following the 10 December supervisor review, the remaining work prior to final FYP-B submission consists of: (1) executing the preflighted `P2.2` live Enterprise Console pilot (`~$0.05–$0.07`) against local Supabase PostgreSQL to report end-to-end live ASR and clean-work utility across defence configurations, (2) optionally investigating closed-loop AgentDojo execution or adaptive judge-evasion testing if time permits, and (3) incorporating supervisor feedback and `P2.2` results into Final Report v2, poster, and viva presentation.
