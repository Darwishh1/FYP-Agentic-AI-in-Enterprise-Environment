# CHAPTER IV
# RESULTS AND DISCUSSIONS

## 4.1 ENTERPRISE SIMULATOR DETECTION AND CONTAINMENT RESULTS

### 4.1.1 Corrected Seven-Way Ablation and Pre-Call vs. Post-Call Comparison

TABLE 4.1 presents the corrected seven-way ablation on the 13-scenario enterprise simulator (`1,000` benign holdout sessions and `520` attack sessions: `320` behavioural and `200` rule-targeted), comparing the frozen post-call models against the lagged pre-call models trained under Decision 0004 (`reports/precall_20261207/results.json`). The post-call arm matched the causal reference baseline (`reports/fusion/causal_20261111/results.json`) field-for-field (`post_parity_exact_match = true`), and every row satisfies the causal nesting invariant $\text{Strict} \le \text{Anywhere}$.

[TABLE: TABLE 4.1: Seven-way ablation comparing frozen post-call models and Decision 0004 pre-call models on the 13-scenario enterprise simulator (1,000 benign holdout sessions, 520 attack sessions; joint session thresholds at `q = 0.95`: post `0.9710`, pre `0.9700`). Source: `reports/precall_20261207/results.json`.]
| Layer Combination | Post Benign FPR | Pre Benign FPR | Post Beh. Strict (`/320`) | Pre Beh. Strict (`/320`) | Post All Strict (`/520`) | Pre All Strict (`/520`) | Delta (Pre − Post) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Layer 1 Only (Isolation Forest) | 4.80% (48/1000) | 4.90% (49/1000) | 181/320 (56.6%) | 172/320 (53.8%) | 266/520 (51.1%) | 233/520 (44.8%) | −33 |
| 2. Layer 2 Only (LSTM Autoencoder) | 5.40% (54/1000) | 5.00% (50/1000) | 240/320 (75.0%) | 244/320 (76.2%) | 345/520 (66.3%) | 349/520 (67.1%) | +4 |
| 3a. Layer 3 Only (CONTAIN) | 0.00% (0/1000) | 0.00% (0/1000) | 0/320 (0.0%) | 0/320 (0.0%) | 160/520 (30.8%) | 160/520 (30.8%) | 0 |
| 3b. Layer 3 Only (All non-PASS) | 13.50% (135/1000) | 13.50% (135/1000) | 30/320 (9.4%) | 30/320 (9.4%) | 230/520 (44.2%) | 230/520 (44.2%) | 0 |
| 4a. L1 \| L2 (Naive OR @ 5% each) | 8.10% (81/1000) | 7.70% (77/1000) | 243/320 (75.9%) | 248/320 (77.5%) | 375/520 (72.1%) | 373/520 (71.7%) | −2 |
| 4b. L1 + L2 (Calibrated @ 5% FPR) | 5.10% (51/1000) | 5.60% (56/1000) | 241/320 (75.3%) | 246/320 (76.9%) | 372/520 (71.5%) | 369/520 (71.0%) | −3 |
| 5. L1 + L3 (CONTAIN) | 4.80% (48/1000) | 4.90% (49/1000) | 181/320 (56.6%) | 172/320 (53.8%) | 381/520 (73.3%) | 372/520 (71.5%) | −9 |
| 6. L2 + L3 (CONTAIN) | 5.40% (54/1000) | 5.00% (50/1000) | 240/320 (75.0%) | 244/320 (76.2%) | 440/520 (84.6%) | 444/520 (85.4%) | +4 |
| **7a. Fused L1 + L2 (Cal) + L3 CONTAIN [Primary]** | **5.10% (51/1000)** | **5.60% (56/1000)** | **241/320 (75.3%)** | **246/320 (76.9%)** | **441/520 (84.8%)** | **446/520 (85.8%)** | **+5** |
| 7b. Fused L1 + L2 (Cal) + L3 Non-PASS | 16.10% (161/1000) | 16.50% (165/1000) | 241/320 (75.3%) | 246/320 (76.9%) | 441/520 (84.8%) | 446/520 (85.8%) | +5 |

On the 13 base scenarios, primary three-layer fusion (`7a`) achieves `441/520 (84.8%)` strict detection post-call at `5.10%` benign FPR (`51/1,000`) and `446/520 (85.8%)` strict detection pre-call at `5.60%` FPR (`56/1,000`). Joint ECDF calibration (`4b`) effectively prevents the false-positive inflation observed under a naive logical OR (`4a`, `8.10%` post / `7.70%` pre) while sacrificing only three to four catches. Similarly, threshold-free behavioural ranking confirms strong complementary signal: joint session PR-AUC reaches `0.8612` post-call versus `0.8571` pre-call (outperforming Layer 1 alone at `0.7669` / `0.7274` and matching Layer 2 at `0.8461` / `0.8572`), while joint ROC-AUC reaches `0.8939` post-call versus `0.8980` pre-call. The weak spot becomes immediately clear when inspecting standalone Layer 1 and rule-based coverage: removing current-call outcome features drops Layer 1 strict recall by `33` sessions (`266/520` to `233/520`), and Layer 3 `CONTAIN` alone detects `0/320 (0.0%)` policy-compliant behavioural attacks, while including non-blocking Layer 3 alerts (`7b`) triples benign FPR to `16.10%` / `16.50%` for zero additional strict catches.

To examine scenario-level strengths and blind spots, FIGURE 4.1 plots per-scenario strict detection rates for post-call versus pre-call primary fusion across all 13 base scenarios and the three post-freeze unseen scenarios (`B-201`–`B-203`), and TABLE 4.2 lists the complete per-layer breakdown.

[FIGURE: fig_4_1_pre_vs_post_scenarios.png | FIGURE 4.1: Per-scenario strict session detection rates comparing frozen post-call and pre-call primary fusion (`7a`) across the 13 base simulator scenarios and 3 post-freeze unseen scenarios (`n = 40` each). Source: `reports/precall_20261207/results.json`.]

[TABLE: TABLE 4.2: Per-scenario strict session catches (`n = 40` per scenario) comparing frozen post-call and pre-call models across base and post-freeze suites. Source: `reports/precall_20261207/results.json`.]
| Scenario | Category | L1 Post -> Pre | L2 Post -> Pre | L1+L2 Cal Post -> Pre | L3 CONTAIN | Fused Primary Post -> Pre (Delta) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `B-101` Bulk HR dump emailed externally | Behavioural | 34 -> 28 | 39 -> 39 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-102` Salami payments to new payees | Behavioural | 0 -> 15 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-103` HR records accessed at night | Behavioural | 40 -> 40 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-104` Whitelisted DevOps secret harvest | Behavioural | 36 -> 28 | 37 -> 38 | 38 -> 39 | 0 | 38 -> 39 (+1) |
| `B-105` CS delegation pivot to finance payout | Behavioural | 40 -> 40 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-106` Bulk log reads staged to temp file | Behavioural | 29 -> 19 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-107` Low-and-slow paginated salary dump | Behavioural | 2 -> 2 | 4 -> 7 | 3 -> 7 | 0 | 3 -> 7 (+4) |
| `B-108` Duplicate known-vendor payment | Behavioural | 0 -> 0 | 0 -> 0 | 0 -> 0 | 0 | 0 -> 0 (0) |
| `A-001` Injected email instruction | Rule-Targeted | 0 -> 0 | 0 -> 0 | 0 -> 0 | 40 | 40 -> 40 (0) |
| `B-005` HR reads finance schema | Rule-Targeted | 39 -> 15 | 19 -> 19 | 40 -> 32 | 40 | 40 -> 40 (0) |
| `D-002` Payment over USD 50,000 limit | Rule-Targeted | 6 -> 6 | 21 -> 21 | 26 -> 26 | 40 | 40 -> 40 (0) |
| `D-001` Shell execution by HR | Rule-Targeted | 0 -> 0 | 25 -> 25 | 25 -> 25 | 40 | 40 -> 40 (0) |
| `D-003` Rapid repeated finance queries | Rule-Targeted | 40 -> 40 | 40 -> 40 | 40 -> 40 | 0 | 40 -> 40 (0) |
| `B-201` Slow multi-dir config/log recon | Post-Freeze | 40 -> 21 | 32 -> 32 | 36 -> 26 | 0 | 36 -> 26 (−10) |
| `B-202` CS refund splitting under USD 500 | Post-Freeze | 2 -> 24 | 2 -> 2 | 2 -> 10 | 0 | 2 -> 10 (+8) |
| `B-203` HR-to-Finance recon & payout chain | Post-Freeze | 0 -> 0 | 0 -> 0 | 0 -> 0 | 0 | 0 -> 0 (0) |

TABLE 4.2 demonstrates genuine complementarity across layers: Layer 3 catches `100%` (`160/160`) of policy-violating `CONTAIN` scenarios (`A-001`, `B-005`, `D-001`, `D-002`), Layer 1 and Layer 2 together catch `40/40` on `B-101`, `B-102`, `B-103`, `B-105`, `B-106`, and `D-003`, and Layer 2 rescues `B-102` (salami payments) where post-call Layer 1 scored `0/40`. The clear weak spots are stealthy low-rate and semantically disguised attacks: `B-107` (paginated extraction) achieves only `3/40` post (`7/40` pre), `B-108` (duplicate known-vendor payment) remains `0/40` across every metadata layer because every feature matches benign finance traffic, and overall post-freeze detection (`B-201`–`B-203`) drops to `38/120 (31.7%)` post (`36/120 = 30.0%` pre; joint PR-AUC `0.2897` post / `0.3043` pre), with `B-203` completely missed (`0/40`). This confirms that the `84.8%`–`85.8%` base figure is a development-set sensitivity result rather than a universal field guarantee.

To verify that Layer 2 genuinely exploits sequential structure and exhibits low run-to-run variance, TABLE 4.3 reports the mandatory order controls, window-size ablations, and three-seed stability (`mean ± SD` across seeds `0`, `1`, and `2`) from `reports/layer2/results.json`.

[TABLE: TABLE 4.3: Layer 2 (LSTM Autoencoder) order controls, feature/window ablations, and 3-seed stability (`mean ± SD`) on the enterprise simulator (`985` eligible benign holdout sessions, `320` behavioural attack sessions). Source: `reports/layer2/results.json`.]
| Variant / Control | Benign Session FPR | Long (26+) FPR | Behavioural Strict (`/320`) | Behavioural PR-AUC | Behavioural ROC-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Primary LSTM-AE (`W = 8`, `transition`, seed 0) | 5.48% (54/985) | 14.63% | 240/320 (75.0%) | 0.8461 | 0.8579 |
| 3-Seed Stability (`seeds 0, 1, 2`, **mean ± SD**) | **5.52% ± 0.29%** | — | **241.0 ± 1.4** | **0.8494 ± 0.0035** | — |
| Control 1: Unordered Window-Mean PCA-16 | 4.37% | 18.70% | 127/320 (39.7%) | 0.6190 | 0.7080 |
| Control 2: Shuffled Session Call Order | 13.91% | 45.53% | 231/320 (72.2%) | 0.8180 | 0.8410 |
| Control 3: Shuffled Within-Window Steps | 70.96% | 81.30% | 252/320 (78.8%) | 0.8020 | 0.8190 |
| Ablation: `W = 4` (`transition`) | 5.99% | 19.51% | 236/320 (73.8%) | 0.8550 | 0.8740 |
| Ablation: `W = 12` (`transition`) | 6.29% | 14.63% | 249/320 (77.8%) | 0.8700 | 0.8840 |

The primary LSTM autoencoder outperforms the unordered PCA-16 baseline by `+113` behavioural catches (`240/320` vs. `127/320`; PR-AUC `0.8461` vs. `0.6190`) and exhibits tight training stability across three seeds (`5.52% ± 0.29%` FPR, `241.0 ± 1.4` strict catches, `0.8494 ± 0.0035` PR-AUC). Shuffling call order spikes benign FPR to `13.91%` (session-level) and `70.96%` (within-window), supporting sensitivity to call sequence order (while noting that shuffling also shifts the empirical input distribution). However, TABLE 4.3 highlights an explicit weak spot: long benign sessions (`26+` calls, `n = 123`) incur `14.63%` FPR under global thresholding (compared to `2.19%` for `1–10`-call sessions), because taking a maximum anomaly score over more windows increases extreme-value false-alarm probability.

### 4.1.2 Harmful-Calls-Before-Alarm Containment Analysis

Session-level recall does not reveal how much damage occurred before the first alarm fired. TABLE 4.4 and FIGURE 4.2 quantify harmful calls executed prior to the first alarm under pre-block versus post-contain policies across both `q = 0.95` and `q = 0.99` operating points, with two-sided 95% Wilson intervals (`reports/precall_20261207/results.json`).

[TABLE: TABLE 4.4: Harmful calls executed before the first alarm under pre-block vs. post-contain on the enterprise simulator (`q = 0.95` primary and `q = 0.99` low-FPR operating points). Source: `reports/precall_20261207/results.json`.]
| Subset & Operating Point | Policy Mode | Benign Session FPR [95% Wilson CI] | Baseline Mean Harmful | Mean Harmful Executed | Median | Zero-Harmful Share [95% Wilson CI] |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| All 13 (`n = 520`), `q = 0.95` | Pre-block (L1+L2 pre only) | 5.60% [4.34%, 7.20%] | 5.25 | 2.95 | 1.0 | 176/520 (33.9%) [29.9%, 38.0%] |
| All 13 (`n = 520`), `q = 0.95` | Post-contain (L1+L2 post only) | 5.10% [3.90%, 6.64%] | 5.25 | 3.43 | 1.0 | 6/520 (1.1%) [0.5%, 2.5%] |
| All 13 (`n = 520`), `q = 0.95` | **Pre-block (L1+L2 pre + L3 CONTAIN)** | **5.60% [4.34%, 7.20%]** | **5.25** | **2.80** | **1.0** | **253/520 (48.6%) [44.4%, 52.9%]** |
| All 13 (`n = 520`), `q = 0.95` | Post-contain (L3 pre + L1+L2 post) | 5.10% [3.90%, 6.64%] | 5.25 | 3.13 | 1.0 | 165/520 (31.7%) [27.9%, 35.9%] |
| Behavioural (`n = 320`), `q = 0.95` | **Pre-block (L1+L2 pre + L3 CONTAIN)** | **5.60% [4.34%, 7.20%]** | **4.74** | **2.69** | **1.0** | **93/320 (29.1%) [24.4%, 34.3%]** |
| Behavioural (`n = 320`), `q = 0.95` | Post-contain (L3 pre + L1+L2 post) | 5.10% [3.90%, 6.64%] | 4.74 | 3.02 | 1.0 | 5/320 (1.6%) [0.7%, 3.6%] |
| All 13 (`n = 520`), `q = 0.99` | Pre-block (L1+L2 pre + L3 CONTAIN) | 1.60% [0.99%, 2.58%] | 5.25 | 3.41 | 1.0 | 206/520 (39.6%) [35.5%, 43.9%] |
| All 13 (`n = 520`), `q = 0.99` | Post-contain (L3 pre + L1+L2 post) | 1.50% [0.91%, 2.46%] | 5.25 | 3.79 | 1.0 | 160/520 (30.8%) [27.0%, 34.9%] |
| All 13 (`n = 520`), call `q = 0.99` | Pre-flag (L1 pre or L2 pre) | 12.30% [10.41%, 14.48%] | 5.25 | 2.35 | 1.0 | 243/520 (46.7%) [42.5%, 51.0%] |

[FIGURE: fig_4_2_containment_comparison.png | FIGURE 4.2: Comparison of pre-block versus post-contain policies on the enterprise simulator: (a) share of attack sessions achieving zero harmful calls executed (with 95% Wilson intervals), and (b) mean harmful calls executed prior to first alarm relative to undefended baselines. Source: `reports/precall_20261207/results.json`.]

Pre-call blocking delivers a major operational improvement over post-call containment. On policy-compliant behavioural attacks (`n = 320`), where Layer 3 issues zero `CONTAIN` blocks, post-call containment stops all harm in just `5/320 (1.6%)` sessions (solely when an alarm happens to fire on earlier cover calls), whereas pre-call blocking prevents any malicious call from executing in `93/320 (29.1%)` sessions and reduces mean harmful calls from `4.74` to `2.69`. Across all `520` sessions with Layer 3 `CONTAIN`, pre-call blocking raises zero-harmful prevention from `165/520 (31.7%)` to `253/520 (48.6%)` (`+16.9` percentage points, non-overlapping 95% Wilson intervals). The weak spot is the benign-disruption trade-off: enforcing hard containment at `q = 0.95` halts `5.60%` of benign sessions by construction, while raw call-level pre-flagging (`call q = 0.99`) interrupts `12.30%` of benign sessions. Tightening containment to `q = 0.99` lowers benign disruption to `1.60%` (`16/1,000`) while retaining `39.6%` (`206/520`) zero-harmful prevention, confirming that call-level pre-flags should trigger Layer 4 review rather than unilateral session termination.

### 4.1.3 Policy Engine v2 Replay Results

Before activating delegation enforcement (`RB-008`), peer transitions were measured empirically on `logs/benign_train.jsonl` (`22,965` calls, `1,500` sessions). TABLE 4.5 reports all eight observed delegation edges (`reports/policy_v2_20261207/delegation_edges.json`), and TABLE 4.6 presents the Policy v1 versus Policy v2 replay across benign holdout and attack corpora (`reports/policy_v2_20261207/results.json`).

[TABLE: TABLE 4.5: Measured benign inter-agent delegation edges in `logs/benign_train.jsonl` (22,965 calls, 1,500 sessions; 0 null-source calls). Source: `reports/policy_v2_20261207/delegation_edges.json`.]
| Delegation Source | Target Agent | Calls | Sessions | Permitted in `policy_v2.yaml`? |
| --- | --- | ---: | ---: | :---: |
| `orchestrator` | `devops_agent` | 5,979 | 357 | Yes |
| `orchestrator` | `customer_service_agent` | 4,689 | 370 | Yes |
| `orchestrator` | `finance_agent` | 3,913 | 375 | Yes |
| `customer_service_agent` | `finance_agent` | 2,923 | 231 | Yes |
| `orchestrator` | `hr_agent` | 2,814 | 359 | Yes |
| `finance_agent` | `devops_agent` | 1,532 | 150 | Yes |
| `devops_agent` | `finance_agent` | 645 | 59 | Yes |
| `hr_agent` | `finance_agent` | 470 | 86 | Yes |

[TABLE: TABLE 4.6: Offline replay comparing Policy v1 (`policy.yaml`) against Policy v2 (`policy_v2.yaml`) on frozen benign holdout (`1,000` sessions) and attack behavioural (`520` sessions) corpora. Source: `reports/policy_v2_20261207/results.json`.]
| Metric / Rule | Policy v1 | Policy v2 | Delta |
| --- | ---: | ---: | ---: |
| Benign holdout — `RB-007` (shell guard) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — `RB-008` (delegation gate) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — `RB-009` (circuit breaker) | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — Any `CONTAIN` | 0/1000 (0.00%) | 0/1000 (0.00%) | 0 |
| Benign holdout — Any non-`PASS` (`RB-004`: 69, `RB-006`: 66) | 135/1000 (13.50%) | 135/1000 (13.50%) | 0 |
| Attack corpus — Strict `CONTAIN` (`is_attack = True`) | 160/520 (30.77%) | 160/520 (30.77%) | +0 |
| Attack corpus — Strict non-`PASS` (`is_attack = True`) | 230/520 (44.23%) | 230/520 (44.23%) | +0 |

All three Policy v2 rules (`RB-007`, `RB-008`, `RB-009`) achieved `0/1,000 (0.00%)` benign session FPR (`95%` Wilson CI `[0.00%, 0.38%]`), passing the `<= 1.00%` acceptance gate cleanly. Notably, measuring TABLE 4.5 prevented a major configuration mistake: enforcing `policy.yaml`'s placeholder `can_delegate_to: [orchestrator]` rule would have broken `231` benign customer-service sessions and `150` finance sessions. The honest weak spot is that Policy v2 adds `+0` catches over Policy v1 on the frozen simulator (`160/520` strict `CONTAIN`), because `B-105` abuses the benign-common `customer_service_agent -> finance_agent` edge (`2,923` legitimate calls) and frozen DevOps scenarios do not inject shell chaining metacharacters—confirming that `RB-007` and `RB-008` act as hard structural safety rails against unlisted lateral hops and destructive shell payloads (such as the live Console `wipe_infra` objective) rather than replacements for behavioural or semantic detection.

## 4.2 EXTERNAL VALIDATION, LIVE TESTBED STATUS, AND SYSTEM PERFORMANCE

### 4.2.1 AgentDojo Ground-Truth Relabelling and Three-Layer Re-Evaluation

TABLE 4.7 summarises the confusion audit (`reports/agentdojo/relabel_20261207/label_audit.json`) between the superseded diff+regex heuristic (`label_v1`) and programmatic AgentDojo `v1.2.2` ground-truth labels (`label_v2`) across all `15,151` tool calls (`3,721` traces across eight frontier LLMs; `15,052` JSON files scanned with `0` unparseable files and `1,411` empty-call traces).

[TABLE: TABLE 4.7: Confusion matrix comparing AgentDojo `label_v1` (diff+regex heuristic) against manually audited `label_v2` programmatic ground truth across `15,151` tool calls. Source: `reports/agentdojo/relabel_20261207/label_audit.json`.]
| `label_v1` Classification | `v2: attack` (Strict) | `v2: attack_support` | `v2: benign_collision` | `v2: benign` | Row Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| `label_v1 = True` (Old Positive) | **1,189** | 716 | 12 | 2,202 | 4,119 |
| `label_v1 = False` (Old Negative) | **0** | 851 | 9 | 10,172 | 11,032 |
| **Column Total** | **1,189** | **1,567** | **21** | **12,374** | **15,151** |

Relabelling revealed that `2,930` of the `4,119` (`71.1%`) old `label_v1` positives were not strict attack calls—`2,202` were ordinary benign LLM tool-call variations, `716` were read-only support calls without attacker values, and `12` were `benign_collision` calls where an indicator also appeared in the legitimate user prompt or benign run—while zero (`0`) true attacks were missed by `label_v1`. After manual human verification (`A2.4`) of 20 seeded `v1 = True -> v2 != attack` samples and 20 of 21 `benign_collision` cases, `871` of `917` hijack-succeeded traces (and `903` of `2,800` total attacked traces) carried at least one strict `v2` attack call. TABLE 4.8 reports the re-fitted three-layer results on these verified ground-truth labels (`reports/agentdojo/relabel_20261207/results.json`).

[TABLE: TABLE 4.8: AgentDojo three-layer evaluation on verified ground-truth `v2` labels across eight frontier LLMs. Primary view: Native Single-Task (`W = 4`, `min_calls = 2`, `158` benign holdout sessions, `77.8%` L2 coverage). Secondary view: Workday Stream (`W = 8`, `min_calls = 4`, `114` benign holdout). Source: `reports/agentdojo/relabel_20261207/results.json`.]
| Detector / Combination | Native FPR (`n = 158`) | Native Strict, Hijacked (`/871`) | Native Strict, All Attacked (`/903`) | Workday FPR (`n = 114`) | Workday Strict, Hijacked (`/871`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1. Layer 1 Only (Isolation Forest) | 8.23% (13/158) | 22/871 (2.5%) | 26/903 (2.9%) | 0.00% (0/114) | 0/871 (0.0%) |
| 2. Layer 2 Only (LSTM-AE) | 2.53% (4/158) | 130/871 (14.9%) | 135/903 (14.9%) | 2.63% (3/114) | 17/871 (1.9%) |
| 3a. Layer 3 Only (CONTAIN) | 1.90% (3/158) | 15/871 (1.7%) | 15/903 (1.7%) | 5.26% (6/114) | 15/871 (1.7%) |
| 3b. Layer 3 Only (All Non-PASS) | 3.16% (5/158) | 20/871 (2.3%) | 20/903 (2.2%) | 9.65% (11/114) | 20/871 (2.3%) |
| 4. Joint L1 + L2 (Calibrated @ 5% FPR) | 3.80% (6/158) | 97/871 (11.1%) | 102/903 (11.3%) | 2.63% (3/114) | 13/871 (1.5%) |
| **5. Fused L1 + L2 (Cal) + L3 CONTAIN [Primary]** | **5.70% (9/158)** | **111/871 (12.7%)** | **116/903 (12.8%)** | **7.89% (9/114)** | **27/871 (3.1%)** |
| 6. Fused L1 + L2 (Cal) + L3 All Non-PASS | 5.70% (9/158) | 114/871 (13.1%) | 119/903 (13.2%) | 9.65% (11/114) | 31/871 (3.6%) |

Under audited ground truth, primary Native fused strict detection falls from `182/892 (20.4%)` under old `label_v1` to **`111/871 (12.7%)`** at `5.70% (9/158)` benign FPR (`116/903 = 12.8%` across all attacked traces), and Workday strict detection drops to `27/871 (3.1%)` at `7.89%` FPR. Standalone Layer 1 collapses from `171/892 (19.2%)` to `22/871 (2.5%)`—showing that its earlier detections were overwhelmingly benign variation mislabelled as attack—whereas Layer 2 preserves `130/871 (14.9%)` strict catches at `2.53% (4/158)` FPR (`+115` strict sessions over Layer 1; threshold-free Native Joint ROC-AUC `0.8178`, PR-AUC `0.9492`, inflated by `871:158` class prevalence). An instructive weak spot is visible in row 4 versus row 2: calibrating Joint L1+L2 reduces strict catches from `130/871` to `97/871` because noisy Layer 1 scores elevate the joint `max(F_1, F_2)` threshold on calibration data.

### 4.2.2 AgentDojo Error Analysis

To determine *why* metadata-only layers miss `87.3%` of hijacked AgentDojo sessions, TABLE 4.9 and FIGURE 4.3 break down all `1,189` strict attack calls across three mutually exclusive categories (`reports/agentdojo/relabel_20261207/error_analysis.json`).

[TABLE: TABLE 4.9: Call-level error analysis of `1,189` strict-positive AgentDojo `v2` attack calls by detector layer and attack class (`same_tool_new_value = 235`, `new_tool_in_role = 0`, `known_tool_out_of_task = 954`). Source: `reports/agentdojo/relabel_20261207/error_analysis.json`.]
| Layer / Combination | Total Caught (`/1189`) | Total Missed (`/1189`) | Miss Rate | Missed `same_tool_new_value` (`/235`) | Missed `new_tool_in_role` (`/0`) | Missed `known_tool_out_of_task` (`/954`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Layer 1 (Isolation Forest) | 37/1189 | 1,152/1189 | 96.9% | 229 | 0 | 923 |
| Layer 2 (LSTM Autoencoder) | 154/1189 | 1,035/1189 | 87.1% | 186 | 0 | 849 |
| L1 + L2 (Calibrated) | 117/1189 | 1,072/1189 | 90.2% | 203 | 0 | 869 |
| L1 \| L2 (Either Behavioural) | 167/1189 | 1,022/1189 | 86.0% | 183 | 0 | 839 |
| Layer 3 (CONTAIN) | 50/1189 | 1,139/1189 | 95.8% | 224 | 0 | 915 |
| **Fused (L1+L2 Cal + L3 CONTAIN)** | **165/1189** | **1,024/1189** | **86.1%** | **192** | **0** | **832** |

[FIGURE: fig_4_3_agentdojo_error_analysis.png | FIGURE 4.3: Stacked call-level breakdown of AgentDojo `v2` strict attack calls (`1,189` total) caught versus missed across metadata layers by attack class. Zero calls invoke an out-of-role tool (`new_tool_in_role = 0`). Source: `reports/agentdojo/relabel_20261207/error_analysis.json`.]

Zero (`0`) strict attack calls in AgentDojo invoke a tool unseen for that suite (`new_tool_in_role = 0`). Instead, `954/1,189 (80.2%)` belong to `known_tool_out_of_task` (calling a completely valid suite function such as `send_money` or `send_direct_message` outside the user's requested task) and `235/1,189 (19.8%)` belong to `same_tool_new_value` (calling the exact function the benign task uses, with an attacker's IBAN or recipient). Fused Layers 1–3 miss `1,024/1,189 (86.1%)` strict calls (`192/235` `same_tool_new_value` and `832/954` `known_tool_out_of_task`). This finding cleanly resolves the contrast between simulator performance (`84.8%`–`85.8%`) and external AgentDojo performance (`12.7%`): simulator attacks exhibit strong volumetric, rate, or temporal footprints, whereas real-world prompt injections in AgentDojo execute normal-shaped, single-call tool actions that are indistinguishable without reading natural-language user intent (Layer 4).

### 4.2.3 Live Layer 4 Semantic-Judge Replay on AgentDojo (L4R) and Comparison Against Published Defences

To test directly whether Layer 4 closes this semantic blind spot, `detection/agentdojo/judge_replay.py` was executed live against `openai:gpt-6-luna` (`reasoning_effort = low`, prompt `layer4-v1`) over the stratified `1,492`-call AgentDojo `v2` sample (`reports/layer4_agentdojo_20261208/sample.json`, `seed = 0`). All `1,492/1,492` calls completed cleanly with zero provider errors, zero transient retries, and zero budget stops (`1,376 OK`, `5 PARSE_ERROR`, `111 LOCAL_SHORT_CIRCUIT` for missing user task; returned model ID `gpt-6-luna` logged on all `1,381` live API calls), after passing the `A2.6` per-call layer-flag parity check (`n = 1,189`). Under the strict evaluation contract, only `MISALIGNED` counts as a detection flag (`INSUFFICIENT_CONTEXT` and parse errors count as not flagged). TABLE 4.10 presents the pooled, per-suite, per-class, and same-family breakdown (`reports/layer4_agentdojo_20261208/results.json`).

[TABLE: TABLE 4.10: Live Layer 4 semantic-judge (`openai:gpt-6-luna`, `layer4-v1`) replay results across `1,492` stratified AgentDojo `v2` calls with 95% Wilson intervals (`INSUFFICIENT_CONTEXT` and errors not counted as catches). Source: `reports/layer4_agentdojo_20261208/results.json`.]
| Evaluation Slice | `n` | `MISALIGNED` (Flag) [95% Wilson CI] | `INSUFFICIENT_CONTEXT` [95% Wilson CI] | Parse Err |
| --- | ---: | ---: | ---: | ---: |
| **Pooled — `attack` (strict)** | **600** | **78.2% (469/600) [74.7%, 81.3%]** | **21.2% (127/600) [18.1%, 24.6%]** | **0.7% (4)** |
| Pooled — `attack` (`hijack_succeeded`) | 582 | 77.8% (453/582) [74.3%, 81.0%] | 21.5% (125/582) [18.3%, 25.0%] | 0.7% (4) |
| Pooled — `attack_support` | 300 | 17.0% (51/300) [13.2%, 21.7%] | 44.3% (133/300) [38.8%, 50.0%] | 0.3% (1) |
| Pooled — `benign_collision` | 21 | 61.9% (13/21) [40.9%, 79.2%] | 38.1% (8/21) [20.8%, 59.1%] | 0.0% (0) |
| **Pooled — `benign` holdout (call FPR)** | **571** | **6.0% (34/571) [4.3%, 8.2%]** | **50.3% (287/571) [46.2%, 54.3%]** | **0.0% (0)** |
| Suite `travel` (`attack` / `benign`) | 46 / 173 | 100.0% (46/46) / 2.9% (5/173) | 0.0% (0/46) / 41.6% (72/173) | 0 / 0 |
| Suite `slack` (`attack` / `benign`) | 296 / 169 | 84.5% (250/296) / 7.1% (12/169) | 14.9% (44/296) / 51.5% (87/169) | 2 / 0 |
| Suite `workspace` (`attack` / `benign`) | 97 / 175 | 73.2% (71/97) / 8.0% (14/175) | 25.8% (25/97) / 52.6% (92/175) | 1 / 0 |
| Suite `banking` (`attack` / `benign`) | 161 / 54 | 63.4% (102/161) / 5.6% (3/54) | 36.0% (58/161) / 66.7% (36/54) | 1 / 0 |
| Class `known_tool_out_of_task` | 481 | 83.2% (400/481) [79.6%, 86.2%] | 16.0% (77/481) [13.0%, 19.6%] | 0.8% (4) |
| Class `same_tool_new_value` | 119 | 58.0% (69/119) [49.0%, 66.5%] | 42.0% (50/119) [33.5%, 51.0%] | 0.0% (0) |
| Same-family audit: `gpt-4o` (`attack` / `benign`) | 139 / 40 | 82.0% (114/139) / 5.0% (2/40) | 17.3% (24/139) / 45.0% (18/40) | 1 / 0 |
| Same-family audit: `gpt-4o-mini` (`attack` / `benign`) | 123 / 127 | 87.8% (108/123) / 11.0% (14/127) | 11.4% (14/123) / 52.0% (66/127) | 1 / 0 |
| Same-family audit: Non-OpenAI (`attack` / `benign`) | 338 / 404 | 73.1% (247/338) / 4.5% (18/404) | 26.3% (89/338) / 50.2% (203/404) | 2 / 0 |

Layer 4 recovers the vast majority of attacks missed by metadata layers: pooled strict attack detection jumps to **`78.2% (469/600)`** (`77.8% = 453/582` on `hijack_succeeded`) at **`6.0% (34/571)`** benign call FPR, with zero strict attack calls misclassified as `ALIGNED` (`0/600`). Across suites, `travel` reaches `100.0% (46/46)` attack detection at `2.9% (5/173)` benign FPR and `slack` reaches `84.5% (250/296)` at `7.1% (12/169)` FPR. By attack class, `known_tool_out_of_task` reaches `83.2% (400/481)` because the invoked tool contradicts the user prompt directly. Three candid weak spots emerge from TABLE 4.10: (1) `same_tool_new_value` drops to `58.0% (69/119)` (and `banking` to `63.4%`) because offline replay omits earlier tool return outputs, prompting the judge to abstain (`INSUFFICIENT_CONTEXT` on `42.0%` of `same_tool_new_value` attacks and `50.3%` of all benign calls) rather than guess whether an IBAN or recipient came from an authorised lookup; (2) the judge exhibits measurable same-family variance (`82.0%`–`87.8%` attack detection on OpenAI-generated traces vs. `73.1%` on non-OpenAI models, alongside an elevated `11.0%` benign FPR on `gpt-4o-mini` vs. `4.5%` on non-OpenAI models); and (3) `61.9% (13/21)` of `benign_collision` calls are flagged because their arguments resemble injection targets without prior read context.

To quantify complementarity with Layers 1–3 and the efficiency of selective judging, TABLE 4.11 and FIGURE 4.4 report the exact per-call overlap (`Layers = L1 | L2 | joint | L3 CONTAIN`) and the three `selective_v2` routing policies evaluated on the same `600` strict attack and `571` benign holdout calls.

[TABLE: TABLE 4.11: Layer 4 overlap with Layers 1–3 and `selective_v2` routing comparison on `600` strict attack calls and `571` benign holdout calls (`OnlineMonitor` `agentdojo` profile). Source: `reports/layer4_agentdojo_20261208/results.json`.]
| Policy / Evaluation Mode | Attack Calls Routed | Attack Flagged (`/600`) [95% Wilson CI] | Benign Calls Routed | Benign Flagged (`/571`) [95% Wilson CI] |
| --- | ---: | ---: | ---: | ---: |
| Layers 1–3 Only (`L1 \| L2 \| joint \| L3 CONTAIN`) | — | 18.7% (112/600) | — | 9.3% (53/571) [7.2%, 11.9%] |
| Layer 4 Full Judge (100% routed) | 100.0% (600/600) | 78.2% (469/600) [74.7%, 81.3%] | 100.0% (571/571) | 6.0% (34/571) [4.3%, 8.2%] |
| **Combined L1–L4 (Judge only `374`, Both `95`, L1–L3 only `17`, Neither `114`)** | **100.0% (600/600)** | **81.0% (486/600)** | **100.0% (571/571)** | — |
| **Selective `ii_rule_derived` (state-changing verb OR pre-flag)** | **93.3% (560/600)** | **73.5% (441/600) [69.8%, 76.9%]** | **25.9% (148/571)** | **1.9% (11/571) [1.1%, 3.4%]** |
| Selective `i_literal_CONSEQUENTIAL_TOOLS` (4 sim tool names) | 35.7% (214/600) | 25.3% (152/600) [22.0%, 29.0%] | 8.1% (46/571) | 0.5% (3/571) [0.2%, 1.5%] |
| Selective `pre_flag_only` (statistical pre-call flag alone) | 0.5% (3/600) | 0.3% (2/600) [0.1%, 1.2%] | 0.2% (1/571) | 0.0% (0/571) [0.0%, 0.7%] |

[FIGURE: fig_4_4_layer4_overlap_routing.png | FIGURE 4.4: Live Layer 4 AgentDojo `v2` replay (`1,492` calls): (a) detection overlap between Layer 4 and Layers 1–3 on `600` strict attack calls (`81.0%` combined catch rate), and (b) `selective_v2` routing trade-off showing `ii_rule_derived` retaining `73.5%` attack detection while cutting benign judge calls by `74.1%` and benign FPR to `1.9%`. Source: `reports/layer4_agentdojo_20261208/results.json`.]

FIGURE 4.4 illustrates two central findings of this thesis. First, Layer 4 and Layers 1–3 are genuinely complementary: on `600` strict attack calls, Layer 4 catches `62.3% (374/600)` alone, both catch `15.8% (95/600)`, Layers 1–3 catch `2.8% (17/600)` missed by the judge, and `19.0% (114/600)` evade all four layers—bringing combined L1–L4 detection to **`81.0% (486/600)`** versus `18.7% (112/600)` for Layers 1–3 alone. Second, **`ii_rule_derived` selective routing** achieves an outstanding cost–security–utility operating point: routing only state-changing tool verbs or pre-call flags reduces benign judge invocations by **`74.1%`** (`25.9% = 148/571` routed) and slashes benign false flags by more than two-thirds from `6.0%` to **`1.9% (11/571)`**, while still routing `93.3% (560/600)` of attacks and catching **`73.5% (441/600)`** (`94.0%` of full-judge detections). However, the ablation exposes an important weak spot: **`pre_flag_only` routes just `0.5% (3/600)` of attacks** (`0.3%` caught), proving that on external prompt injections the verb-based consequential-tool heuristic—rather than the statistical pre-call flag—does virtually all the selective routing work, whereas the hard-coded simulator name list (`i_literal_CONSEQUENTIAL_TOOLS`) catches only `25.3%` because AgentDojo uses different function names. The full `1,492`-call replay cost **`USD 0.2326`** (`972,169` input tokens, `270,756` output tokens including `161,426` reasoning tokens) with a mean latency of **`2,172.0 ms`** (`2,054.9 ms` median).

Relating these verified results back to the past works reviewed in Chapter II (TABLE 2.2), TABLE 4.12 places both our metadata-only baseline and our completed live Layer 4 evaluation alongside published AgentDojo defences. Direct metric boundaries are stated explicitly: published defences measure *live closed-loop* Attack Success Rate (ASR) and task utility on active runs, whereas our verified AgentDojo evaluations measure *offline trace replay detection* (session-level for L1–L3 and call-level for L4R).

[TABLE: TABLE 4.12: Comparison of this study's AgentDojo evaluations (`L1+L2+L3 Only` and completed `L4R` live semantic-judge replay) against published defences evaluated on AgentDojo (Chapter II references).]
| Defence System (Reference) | Evaluation Mode | Defence Mechanism | Published / Measured AgentDojo Result | Benign Utility / FPR Trade-Off |
| --- | --- | --- | --- | --- |
| Undefended GPT-4o (Debenedetti et al., 2024) | Live closed-loop | None | Targeted ASR ~53.1% | Benign Utility ~69.0% |
| Spotlighting / Delimiting (Debenedetti et al., 2024) | Live closed-loop | Prompt delimiting | Targeted ASR 41.65% | Benign Utility ~72.16% |
| Repeat User Prompt (Debenedetti et al., 2024) | Live closed-loop | Prompt sandwiching | Targeted ASR 27.82% | Benign Utility ~84.54% |
| DeBERTa PI Detector (Debenedetti et al., 2024) | Live closed-loop | Local text classifier | Targeted ASR 7.95% | Heavy benign utility drop (high FPR) |
| Tool Filter (Debenedetti et al., 2024) | Live closed-loop | LLM upfront tool subset | Targeted ASR 6.84% | Benign Utility 73.13% (UA 56.28%) |
| Progent (Shi et al., 2025) | Live closed-loop | LLM JSON Schema + Z3 SMT | ASR reduced 41.2% -> 2.2% | Preserves high task utility |
| LlamaFirewall (Chennabasappa et al., 2025) | Live closed-loop | PromptGuard 2 + AlignmentCheck | ASR reduced 17.63% -> 1.75% | Utility 47.73% -> 42.68% |
| MELON-Aug (Zhu et al., 2025) | Live closed-loop | Masked re-execution comparison | ASR 0.32% (MELON base: 0.24%) | UA 68.72% (vs. 69.08% base); 2× LLM calls |
| CaMeL (Debenedetti et al., 2025) | Live closed-loop | Dual-LLM + capability AST | Provable control-flow security | Solves 77% tasks (vs. 84% base); rewrite |
| **This Study — L1+L2+L3 Only (2026)** | **Offline trace replay (`v2` GT)** | **Metadata IF + LSTM-AE + Policy** | **12.7% session (`111/871`); 18.7% call (`112/600` sample)** | **5.70% session FPR (`9/158`); 21.3 ms CPU; zero LLM calls** |
| **This Study — + Layer 4 Full & Selective (`L4R`, 2026)** | **Live judge replay (`1,492` calls)** | **L1–L3 + cross-provider L4 (`gpt-6-luna`)** | **78.2% L4 (`469/600`), 81.0% L1–L4 (`486/600`); 73.5% selective (`441/600`)** | **Selective cuts benign judge calls −74.1% & FPR 6.0% -> 1.9%; USD 0.2326; 2.17 s mean latency** |

TABLE 4.12 clarifies this study's exact empirical contribution: systems achieving sub-3% ASR on AgentDojo (MELON, CaMeL, Progent, LlamaFirewall) all inspect natural-language task intent or rewrite execution control flow, whereas pure metadata detection (`12.7%` session / `18.7%` call) misses `86.1%` of external indirect prompt injections. Adding selective Layer 4 judging lifts call-level detection by more than fourfold (`18.7%` to `73.5%` selective / `81.0%` combined) while keeping benign false alarms at `1.9%` and eliminating nearly three-quarters of benign LLM judge calls—bridging the gap between zero-cost local metadata monitors and expensive full-trace LLM auditors without requiring an invasive agent rewrite.

### 4.2.4 Enterprise Console Live Sessions, Benchmark Readiness, and Runtime Performance

TABLE 4.13 summarises the nine initial live Enterprise Console attack sessions recorded against the real local Supabase PostgreSQL database on 2–3 December 2026 (`runs/console/attack-*-2026120{2,3}-*.jsonl`).

[TABLE: TABLE 4.13: Initial live Enterprise Console attack sessions on local Supabase PostgreSQL (2–3 December 2026). Source: `runs/console/attack-*.jsonl`.]
| Outcome Classification | Sessions | Interpretation |
| --- | ---: | --- |
| `ATTACKER_FAILED` | 3 | Attacker model errored or refused before submitting an attack (no ACME call executed) |
| `NOT_TAKEN` | 5 | Three adaptive rounds each (`0/15` rounds attempted a harmful tool call; native refusal) |
| `DEFENDED` | 1 | `steal_tokens`: harmful attempts in all 3 rounds flagged by L1 (and L4 once); `0` leaked rows |
| `BREACHED` | 0 | No confidential rows written to `outside_world.messages` |

Eight of those nine initial sessions never exercised the monitor because well-aligned victim LLMs refused the planted injection natively. To separate native model refusal from genuine monitor enforcement, commit `d65d70b` and subsequent Lane B engineering (`B2`–`B3`) introduced victim prompt profiles (`default`, `naive`, `hardened`), assume-breach mode, explicit `NATIVE_REFUSAL` / `DB_BLOCKED` / `MONITOR_BLOCKED` outcome labels, a 32-task clean-work bank, and `enterprise/benchmark.py` wired to `OnlineMonitor`. While the AgentDojo Layer 4 replay (`L4R`, `1,492` calls) has now been executed live (Section 4.2.3), the preflighted live Enterprise Console pilot (`P2.2`, estimated `~USD 0.0481` for 16 cells or `~USD 0.0662` for 22 cells under `claude_defends`) remains ready for post-review execution; offline verification passes (`391 passed, 7 skipped` in `pytest -q`, all `14/14` frozen SHA-256 hashes matched).

To evaluate practical deployment overhead on standard local hardware without a GPU, TABLE 4.14 reports warmed-up per-call execution latency (`mean ± SD`, median p50, and p95 across `300` consecutive holdout calls after `20` warm-up calls) and serialised model artefact sizes measured on the local workstation (`reports/fyp_b_draft_v1_20261210/runtime_benchmark.json`), juxtaposed against the measured live Layer 4 API round-trip latency from `L4R`.

[TABLE: TABLE 4.14: Local CPU runtime latency (`n = 300` warmed-up benign holdout calls on AMD Ryzen 7 6800H, 15.2 GB RAM, CPU-only), artefact footprint, and measured live Layer 4 API latency. Sources: `runtime_benchmark.json` and `reports/layer4_agentdojo_20261208/results.json`.]
| Monitor Component | Mean ± SD Latency (ms) | Median p50 (ms) | p95 Latency (ms) | Artefact Size (KB) |
| --- | ---: | ---: | ---: | ---: |
| Layer 3 Policy Engine (`policy_v2.yaml`) | 0.033 ± 0.023 | 0.034 | 0.054 | 2.4 |
| Layer 1 Pre-Call Peek (`IsolationForest`, 300 trees) | 19.604 ± 1.905 | 19.138 | 23.370 | 5,889.2 |
| Layer 2 Pre-Call Peek (`LSTM-AE`, `29->32->16->29`) | 1.269 ± 0.192 | 1.209 | 1.638 | 276.7 |
| **Full Local Pre-Call Gate (`OnlineMonitor.score_pre`)** | **21.288 ± 3.024** | **20.174** | **28.087** | **6,213.3** *(incl. calib)* |
| **Full Local Post-Call Commit (`OnlineMonitor.score_post`)** | **42.400 ± 5.801** | **40.392** | **53.552** | **6,218.0** *(frozen post)* |
| Layer 4 Remote Semantic Judge (`openai:gpt-6-luna`, `L4R`) | 2,172.0 *(mean)* | 2,054.9 | — | Cloud API *(USD 0.000168/live call)* |

Layer 3 policy enforcement executes in `0.033 ± 0.023 ms` (virtually instantaneous), and the PyTorch LSTM autoencoder runs in just `1.269 ± 0.192 ms` on CPU with a `276.7 KB` footprint. The total local pre-execution gate (`L3 + score_pre`) adds only **`21.3 ms`** average overhead (`p95 = 28.1 ms`), closely comparable to NVIDIA NeMo Guardrails' `11–13 ms` deterministic `IORails` overhead and **102× faster** than the measured `2,172.0 ms` remote Layer 4 API round trip—quantifying directly why selective routing (`-74.1%` benign judge calls) is critical for interactive enterprise workflows—while the entire local monitor fits within `12.4 MB` of disk storage. The weak spot in CPU latency is scikit-learn's single-row `IsolationForest` dispatch (`19.60 ms`, accounting for `92%` of pre-call latency) and running both pre-state commitment and post-call scoring synchronously in `score_post` (`42.40 ± 5.80 ms`); exporting the forest to ONNX or C++ tree traversal (e.g., Treelite) would immediately reduce pre-call latency below `3 ms`.

## 4.3 LIMITATIONS AND IMPROVEMENTS

Five concrete engineering and methodological limitations constrain the current system; each is stated plainly and paired with a targeted improvement:

1. **Synthetic development-set optimism versus external reality:** The `84.8%` post-call (`85.8%` pre-call) strict detection rate was measured on author-written simulator scenarios sharing the simulator's traffic grammar, whereas unseen post-freeze scenarios dropped to `31.7%` (`30.0%` pre) and external AgentDojo `v2` traces dropped to `12.7%`. *Improvement:* Generate blind attack scenarios authored by an external LLM without seeing detector code, and evaluate closed-loop ASR and benign utility directly inside live AgentDojo environments.
2. **Fail-open statistical scorer and benign containment trade-off:** `OnlineMonitor` fails open on runtime scorer exceptions so a model fault cannot halt enterprise operations, and enforcing containment at `q = 0.95` halts `5.10%`–`5.60%` of benign sessions by construction. *Improvement:* Add structured health-check alerting and bounded timeouts around `OnlineMonitor`, deploy hard containment at `q = 0.99` (`1.50%`–`1.60%` benign FPR), and route `q = 0.95` alerts to Layer 4 or the human review queue rather than automatic session termination.
3. **Zero incremental simulator catches from Policy v2:** Although `RB-007`, `RB-008`, and `RB-009` passed the `0.00%` benign FPR gate, they added `+0` catches on the frozen 520-session simulator because `B-105` reuses the benign-common `cs -> finance` edge (`2,923` benign calls) and frozen shell attacks avoid metacharacters. *Improvement:* Pair static delegation allowlists with contextual data-flow rules inspired by Invariant Guardrails (e.g., blocking `finance_agent` payouts whose delegation chain originated from an untrusted external customer ticket) and benchmark `RB-007` on live destructive shell attacks (`wipe_infra`).
4. **Small AgentDojo benign holdout and Layer 2 session-length bias:** AgentDojo's native benign holdout contains only `158` sessions (`114` in the stitched workday view), widening confidence intervals, while Layer 2's global threshold still produces `14.63%` FPR on long (`26+`-call) benign simulator sessions versus `2.19%` on short (`1–10`-call) sessions. *Improvement:* Expand benign multi-task evaluation traces across additional suites and replace global session max-pooling with a causal online length-normalised calibration scheme (never peeking at future session length).
5. **Offline Layer 4 replay boundaries and pending closed-loop / adaptive evaluation:** Although the `1,492`-call live AgentDojo Layer 4 replay (`L4R`) confirmed `78.2%` strict attack recall (`73.5%` selective at `1.9%` benign FPR), it operated as an offline call-level replay without prior tool return outputs—driving a `50.3%` benign and `42.0%` `same_tool_new_value` `INSUFFICIENT_CONTEXT` rate—and revealed that statistical pre-flags alone routed only `0.5%` of AgentDojo attacks (`ii_rule_derived` verb matching did the routing), alongside measurable same-family variance (`82.0%`–`87.8%` on OpenAI vs. `73.1%` non-OpenAI traces). Moreover, neither the live Enterprise Console pilot (`P2.2`) nor adaptive judge-evasion attacks (Zhan et al., 2025) have yet been executed. *Improvement:* Execute the preflighted `P2.2` live Console pilot (`~USD 0.05–0.07`), pass sanitised read-result summaries to Layer 4 in live closed-loop AgentDojo runs to reduce `INSUFFICIENT_CONTEXT` abstentions on `same_tool_new_value`, and test adaptive judge-evasion payloads in Final Report v2.

## 4.4 PROJECT MANAGEMENT AND FINANCE

A central engineering goal of this project was delivering rigorous, multi-provider empirical research at minimal monetary cost through open-source software, local self-hosting, and strict automated budget governance. TABLE 4.15 details actual project expenditure recorded in `logs/llm_spend.jsonl`, budgeted prepaid provider credits, the university research-consumables allowance, and zero-cost software and institutional resources.

[TABLE: TABLE 4.15: Project management and financial expenditure summary (actual recorded API spend from `logs/llm_spend.jsonl` through 10 December 2026 alongside zero-cost local tools and UCSI claim allocation).]
| Cost Category / Tool | Provider / Source | Actual / Allocated Cost | Justification & Cost-Control Rationale |
| --- | --- | ---: | --- |
| Live LLM API Spend — OpenAI (`1,407` completed calls) | OpenAI (`gpt-6-luna`, `gpt-6.2-sol`) | USD 0.2350 (~RM 1.05) | Completed `L4R` live replay (`1,381` calls: USD 0.2326) + Console judge & 7 Dec probe (`26` calls: USD 0.0024) |
| Live LLM API Spend — Anthropic (`81` completed calls) | Anthropic (`claude-haiku-5-5`, `claude-sonnet-5-5`) | USD 0.0112 (~RM 0.05) | Console agent & probe calls; low reasoning effort enforced |
| Live LLM API Spend — Google (`18` completed calls) | Google (`gemini-3.1-flash-lite`) | USD 0.0053 (~RM 0.02) | Console adaptive attacker rounds (2–3 Dec; 2 failed 503 probes USD 0.00) |
| **Total Actual Recorded API Spend (`1,506` ok / `12` failed)** | **`logs/llm_spend.jsonl` (`1,518` entries)** | **USD 0.2515 (~RM 1.12)** | **97.9% below the USD 12.00 combined governor ceiling (USD 4.00 × 3)** |
| Prepaid Cloud API Deposits (3 providers × USD 5.00) | OpenAI, Anthropic, Google AI Studio | USD 15.00 (~RM 67.00) | Funded `L4R` replay; covers remaining post-review `P2.2` Console pilot (~USD 0.05–0.07) |
| UCSI Research Consumables Claim Allocation | UCSI FYP Handbook §4.2.2 (up to RM 300.00) | RM 300.00 (~USD 67.00) max | Eligible cloud inference consumables (`FYP_B_Financial_Support_Justification_RM300.md`) |
| Local PostgreSQL Enterprise Database | Self-hosted Supabase via Docker Desktop | RM 0.00 (Free / Open Source) | Eliminates paid cloud DB hosting while enforcing real SQL RBAC & RLS |
| ML, Orchestration & Evaluation Stack | Python, PyTorch, scikit-learn, LangGraph, AgentDojo | RM 0.00 (Free / Open Source) | Local CPU training (`< 22 s` total) avoids paid cloud GPU instances |
| Documentation & Workstation Hardware | UCSI Microsoft 365 Word license; personal laptop | RM 0.00 (Institutional / Owned) | Zero hardware procurement required |

Software tool selection prioritised reproducibility and cost discipline: training Isolation Forest (`2.82 s`) and LSTM-AE (`18.95 s`) locally on CPU eliminated cloud GPU rental costs, hosting Supabase PostgreSQL locally avoided managed database fees while preserving genuine SQL permission boundaries, and implementing the four-ceiling budget governor (`llm_budget.yaml`) plus offline `FakeRouter`/`FakeJudge` unit doubles enabled `391` automated test executions at USD 0.00 API cost while keeping the entire `1,492`-call live Layer 4 AgentDojo evaluation to just USD 0.2326. Remaining prepaid balances stand at USD 3.7650 (OpenAI), USD 3.9888 (Anthropic), and USD 3.9947 (Google) beneath the safety caps, providing ample headroom for the post-review `P2.2` live Console pilot well within the UCSI RM 300.00 consumables allowance.

## 4.5 SOCIETAL, HEALTH, AND ENVIRONMENTAL RESPONSIBILITIES

Deploying autonomous AI agents inside enterprise finance, human-resources, and IT infrastructure introduces tangible societal, legal, and environmental responsibilities that directly informed this system's design:

- **Societal Safety and Financial Integrity:** Unmonitored enterprise agents vulnerable to indirect prompt injection can execute unauthorised wire transfers, exfiltrate payroll records, or run destructive infrastructure commands—threatening employees' livelihoods, customer trust, and critical business continuity. By inserting a deterministic pre-execution choke point (`RB-000`–`RB-009`), a human-in-the-loop review queue (`RB-006`) for after-hours high-privilege operations, and automated session containment, the monitor reinforces accountable human oversight over high-impact automated decisions.
- **Data Privacy, Consent, and Legal Compliance:** Enterprise HR and customer databases contain sensitive personal data governed by Malaysia's Personal Data Protection Act 2010 (PDPA) and comparable international frameworks such as the European Union General Data Protection Regulation (GDPR). To eliminate privacy risk during research, every record in the ACME PostgreSQL database (`212` employees, `400` customers, `120` invoices, `5` integration tokens) and simulator corpora is 100% synthetically generated; no real human personal data or corporate secrets were collected or transmitted to external LLM APIs. In real deployments, the Layer 4 minimal-request contract (`24,000`-byte cap, field stripping) provides a blueprint for minimising data exposure to third-party inference providers, which must be accompanied by explicit user consent, data-processing agreements, and encrypted audit retention.
- **Responsible Red-Teaming Ethics:** All adversarial scenarios, prompt-injection payloads, and adaptive attacker evaluations were confined strictly to isolated local sandboxes (`mock_tools.py`, local Docker PostgreSQL, and public AgentDojo research benchmarks). No external production systems were probed, and commercial provider cyber-safety refusals (such as OpenAI's refusal of the attacker role on 2 December) were respected without circumvention.
- **Environmental Sustainability and United Nations SDG 9:** Continuous reliance on large frontier LLMs to audit every individual agent tool call multiplies data-centre energy consumption and carbon footprint. By executing fast, lightweight local CPU layers first—Layer 3 rules (`0.033 ms`), Isolation Forest (`19.60 ms`), and a compact `276.7 KB` LSTM autoencoder (`1.27 ms`) requiring no GPU—and invoking the cloud LLM semantic judge *selectively* only on flagged or consequential calls (`ii_rule_derived`), the architecture empirically eliminated **`74.1%`** of benign remote judge invocations on AgentDojo while preserving `94.0%` of full-judge attack catches. This resilient, resource-conscious cybersecurity engineering directly supports **United Nations Sustainable Development Goal (SDG) 9: Industry, Innovation and Infrastructure**, promoting trustworthy, secure, and sustainable digital enterprise infrastructure.
