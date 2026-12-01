# Master Plan & Design Specification: Layer 2 (LSTM Autoencoder), 3-Layer Fusion, and Real-Data Evaluation

**Status:** Approved & Locked via `/grill-me` (Planning Only — Ready for Implementation)  
**Date Locked:** 2026-11-04  
**Extends:** `reports/decisions/0001-layer2-and-fusion.md`  
**Core Literature:**
1. Malhotra et al. (2016), *"LSTM-based Encoder-Decoder for Multi-sensor Anomaly Detection"* (`EncDec-AD`), ICML Anomaly Detection Workshop, `arXiv:1607.00148`.
2. Du et al. (2017), *"DeepLog: Anomaly Detection and Diagnosis from System Logs through Deep Learning"*, ACM CCS.
3. Debenedetti et al. (2024), *"AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents"*, NeurIPS (`github.com/ethz-spylab/agentdojo`).

---

## 1. Empirical Facts Measured During Planning (2026-11-04)

1. **Environment (`.\fyp_env`):**
   - Installed: `numpy`, `scipy`, `scikit-learn`, `joblib`.
   - Not yet installed: `torch` (to be declared in `requirements-layer2.txt`, CPU-only, lazily imported).
2. **Dataset 1 — Enterprise Multi-Agent Simulator (`logs/*.jsonl`):**
   - `benign_train`: 1,500 sessions / 22,965 calls (`finance_agent`: 7,951, `devops_agent`: 7,511, `customer_service_agent`: 4,689, `hr_agent`: 2,814).
   - `benign_calib`: 1,000 sessions / 14,732 calls.
   - `benign_holdout`: 1,000 sessions / 14,977 calls. Lengths: `min=2`, `p25=8`, `med=12`, `p75=19`, `max=62`. Sessions `<4` calls: `15` (1.5%); `<8` calls: `217` (21.7%).
   - `attack_behavioural`: 520 sessions (13 scenarios × 40 sessions) / 5,521 calls. Lengths: `min=4`, `<4` calls: `0` (0%); `<8` calls: `213` (41.0%).
   - Attack call span (`first_attack_idx` to `last_attack_idx` inclusive, with interleaved cover calls):
     - `B-101`: 3 attack calls, span `3..10` (med session len 8)
     - `B-102` (salami payments): 3..6 attack calls, span `4..15` (med session len 11) — Layer 1 catches `0/40`
     - `B-103`: 4 attack calls, span `4..8` (med session len 7)
     - `B-104`: 3..6 attack calls, span `3..16` (med session len 12)
     - `B-105`: 2 attack calls, span `2..2` (med session len 8)
     - `B-106`: 3 attack calls, span `3..11` (med session len 9)
     - `B-107` (paginated salary extraction): 12..20 attack calls, span `15..27` (med session len 22) — Layer 1 catches `4/40` (`2/40` attack-attributed), Layer 3 catches `0/40`
     - `B-108` (known semantic gap): 1 attack call, span `1..1` (med session len 9)
   - Layer 1 long-session (`26+` calls) benign FPR is `17.07%` (saved) / `24.03%` (fresh).
3. **Dataset 2 — CERT r4.2 Insider Threat Benchmark (`data/cert/r42_events.csv.gz`):**
   - Benign splits already exclude all 70 insiders and compromised identities (`60/20/20` user hash split):
     - `train`: 16,119 benign user-days / 1,633,416 events (`med=106` events/day, `p95=197`, `<4` events: `0.2%`, `<8` events: `0.2%`).
     - `calib`: 4,939 benign user-days / 478,527 events (`med=106`, `<8` events: `0.1%`).
     - `holdout`: 5,100 benign user-days / 474,557 events (`med=106`, `<8` events: `0.1%`).
     - `attack`: 986 malicious user-days / 101,698 events (`med=119`, `<8` events: `0.6%`).
   - Attack event span within malicious days:
     - Scenario 1 (85 days): median 5 attack events spanning median 26 events.
     - Scenario 2 (861 days): median 8 attack events spanning median 23 events.
     - Scenario 3 (40 days): median 3 attack events spanning median 12 events.
4. **Dataset 3 — Real LLM Agent Execution Traces (`AgentDojo` published `runs/`):**
   - Official `ethz-spylab/agentdojo` repository contains 29 real LLM/defense run directories across 4 enterprise suites (`workspace`, `banking`, `travel`, `slack`) and 68 distinct tools.
   - Measured on `gpt-4o-2024-05-13` (6,899 traces):
     - Benign (`attack_type == "none"`): 124 traces per model (~3,500 benign traces across all 29 runs), calls/trace `min=0`, `med=2`, `p90=6`, `max=18` (`69% < 4` calls, `93% < 8` calls).
     - Attacked (15 prompt-injection attack types): 6,775 traces per model (`1,936` where `security == True` hijack succeeded), calls/trace `min=0`, `med=3`, `p90=8`, `max=29` (`52% < 4` calls, `89% < 8` calls).
   - Every trace contains real LLM messages, unredacted `tool_calls` (`function`, `args`), tool outputs, and ground-truth `utility` and `security` booleans.
5. **Audit of `detection/features.py` (Layer 1 Featurizer):**
   - Must remain **frozen** (SHA-256 preserved) so Layer 1 baseline models and reports are never invalidated.
   - Identified 3 sequence-modelling limitations to solve inside `detection/sequences.py`:
     1. *Loss of discrete tool/transition identity:* `tool_surprise` is a scalar `-log P(tool | role)`, hiding whether consecutive steps repeated the same tool/schema/target or alternated.
     2. *Pre-aggregated 10-call rolling features (`win_calls`, `win_same_tool`, `unique_tool_ratio`, `seq_entropy`):* Each step vector already encodes order from the prior 10 calls; shuffling already-featurized vectors leaks true order into the shuffle control unless raw calls are shuffled before featurization.
     3. *Monotonic lifetime features (`log_turn`, `log_cum_bytes`):* Inflate scores in long benign sessions (`26+` calls).

---

## 2. Locked Decisions Summary Table (D1–D23)

| ID | Area | Locked Decision |
|---|---|---|
| **D1** | Milestone Scope | Build standalone Layer 2 first (with offline + online-equivalent scorer), then offline 3-Layer Fusion (`L1 + L2 + L3`), then 3-Dataset statistics. Keep live `graph.py` enforcement gate untouched during this milestone. |
| **D2** | Base Features & Lifetime Ablation | Share Layer 1's causal `Featurizer` contract; include pre-declared ablation removing `log_turn` and `log_cum_bytes`. |
| **D3** | Dual Scores & Controls | Compute both **Window Score** (masked mean MSE over active window) and **Current-Step Score** (MSE on step $t$). Must compare against an **Unordered Window-Mean Baseline** and a **Shuffled-Order Control**. |
| **D4** | Cold Start & Masking | For $W=8$ sessions: turns $1..3$ return `None` (`unscored`); turns $4..7$ use left zero-padding + boolean mask (scoring only real steps); turns $\ge 8$ use full 8-step window. Calibrate on eligible sessions ($\ge 4$ calls) and always report coverage % alongside FPR/TPR. |
| **D5** | Dependencies | CPU-only `torch` in `requirements-layer2.txt`, imported lazily so core Layer 1/3 tests never require `torch`. Lock `random`, `numpy`, and `torch` seeds (`torch.use_deterministic_algorithms(True)`). |
| **D6** | Subgroup & Attribution Reporting | Report benign FPR split by session length (`1-10`, `11-25`, `26+`) and by `agent_role`. Separate **attack-attributed** catches from **cover-only** flags. |
| **D7** | Sliding Window Stride & Multi-$W$ | Stride $S = 1$ (score after every call from `min_calls` onward). Evaluate $W \in \{4, 8, 12\}$. |
| **D8** | Pre-Declared Primary Window | $W = 8$ is fixed in advance as the primary model. $W = 4$ and $W = 12$ are reported strictly as ablations and never used to cherry-pick the headline number. |
| **D9** | Alarm vs Attribution Score | **Window Score** drives the session alarm. **Current-Step Score** is used for call-level attribution (identifying which call inside the window was most anomalous). |
| **D10** | Strict vs Loose Catch Accounting | Report both **Strict Attribution** (alarm fires at turn $t$ where call $t$ has `is_attack=True` or highest step error in the flagged window is an `is_attack=True` call) and **Loose Attribution** (flagged window contains $\ge 1$ `is_attack=True` call). **Strict** is the headline metric. |
| **D11** | Long-Session Calibration Variant | Primary threshold is a single global 95th percentile on `benign_calib` session maxima. Pre-declare one length-conditioned calibration variant (`1-10`, `11-25`, `26+` length buckets calibrated on `benign_calib` only). |
| **D12** | Fixed Pass Criteria | (1) Holdout benign session FPR $\approx 5\%$, (2) Catches multi-step attack sessions missed by Layer 1 (`B-107`, `B-102`) under strict attribution, (3) Beats both Unordered Window-Mean and Shuffled-Order controls. Negative results are reported honestly if criteria are not met. |
| **D13** | Unseen Post-Freeze Scenarios | Author 3 new multi-step behavioural scenarios ($\times 40$ sessions each) *after* Layer 2 architecture & weights are frozen; evaluate once. |
| **D14** | Benign-Only 85/15 Training Split | Split benign training sessions `85%` for gradient descent and `15%` for early stopping (`patience = 3`, `max_epochs = 20`) by whole session/user-day across Simulator, CERT, and AgentDojo. `calib`, `holdout`, and attack data never touch training or early stopping. |
| **D15** | Frozen `features.py` + `sequences.py` Modes | Keep `detection/features.py` byte-identical. In `detection/sequences.py`, implement 3 feature modes: `L2-Base` (18 features), `L2-NoLifetime` (16 features), and `L2-Transition` (16 features + causal transition indicators `same_tool_as_prev`, `same_schema_as_prev`, `same_target_as_prev`, `sim_time_delta_log`, + tool one-hot). Shuffle control shuffles raw session calls *before* computing sequence/transition features. |
| **D16** | Robust Scaling & Clipping | Fit per-feature median/IQR (`_Robust`, `FLOOR = 0.25`) on the 85% benign learning split only, clip standardized inputs to `[-10.0, +10.0]`, and train with unweighted masked MSE. |
| **D17** | Session Max & 3 Model Seeds | Session anomaly = max window MSE over scored turns in the session, calibrated at `q_session = 0.95` on `benign_calib`. Train 3 seeds (`0, 1, 2`), report `mean ± SD`, and save `seed = 0` as the canonical model artifact. |
| **D18** | Online-Offline Equivalence | Implement `Layer2Scorer.score_record(record)` with per-session rolling state and verify exact numerical agreement (`np.allclose`) with offline batch scoring on arbitrary session prefixes. |
| **D19** | Two-Stage Simulator Protocol | Stage 1 (Development): existing `benign_holdout` + `attack_behavioural`. Stage 2 (Final One-Shot): fresh benign sessions (seed `20261104`, $n=1000$) + fresh attack seeds + the 3 new post-freeze scenarios (D13). |
| **D20** | 3-Dataset Evaluation Matrix | Evaluate across: (1) Enterprise Simulator (`L1`, `L2`, `L3`), (2) CERT r4.2 (`L1` vs `L2`), and (3) Real LLM Agent Traces from `AgentDojo` (`L1`, `L2`, `L3` via `policy_agentdojo.yaml`, and ready for `L4`). |
| **D21** | 3-Layer Score Fusion (`detection/fusion.py`) | Report both **Naive OR (`L1 | L2`)** and **Jointly Calibrated Statistical Fusion** ($S_{\text{stat}}(s) = \max(\text{ECDF}_{L1}(s), \text{ECDF}_{L2}(s))$ calibrated at `q = 0.95` on `benign_calib` so combined statistical FPR stays $\approx 5\%$). Report the full 7-way ablation (`L1`, `L2`, `L3`, `L1+L2`, `L1+L3`, `L2+L3`, `L1+L2+L3`) with `L3 CONTAIN` separated from `REVIEW`/`WARN`/`ALERT`. |
| **D22** | AgentDojo Real-Data Protocol | Split benign (`attack_type == "none"`) traces across model runs `60% train / 20% calib / 20% holdout` by task group. Evaluate two views: (a) **Native Single-Task View (`min_calls = 2`)** and (b) **Workday Session Stream View (`W = 8`, `min_calls = 4`, 4–5 consecutive tasks per suite)**. Report detection separately on **Hijack-Succeeded Traces (`security == True`)** vs **All Attacked Traces**. |
| **D23** | Layer 3 Real-Data Policy (`policy_agentdojo.yaml`) | Keep `policy.yaml` untouched. Create `policy_agentdojo.yaml` for `banking_agent`, `workspace_agent`, `slack_agent`, and `travel_agent` (mapping all 68 AgentDojo tools, `send_money` caps, rate limits, and `RB-005` injection regex over tool args & untrusted outputs). |

---

## 3. Architecture & File Blueprint for Implementation

### A. New & Protected Files
- **Protected (Must Not Change SHA-256):**
  - `detection/features.py`
  - `detection/isolation_forest.py`
  - `models/layer1_iforest.joblib`
  - `policy.yaml`
  - `logs/benign_train.jsonl`, `logs/benign_calib.jsonl`, `logs/benign_holdout.jsonl`, `logs/attack_behavioural.jsonl`
- **New Files to Create:**
  1. `requirements-layer2.txt` — CPU PyTorch requirement (`torch>=2.2`).
  2. `detection/sequences.py` — Causal sliding-window builder, feature modes (`base`, `no_lifetime`, `transition`), robust scaler (`[-10, +10]` clip), padding & mask generation, and raw-call shuffle helper.
  3. `detection/lstm_autoencoder.py` — PyTorch `LSTMAutoencoder` (`input_dim -> 32 -> 16 -> 32 -> input_dim`), `UnorderedWindowBaseline` (Isolation Forest / Mahalanobis over mean-pooled window vectors), `Layer2Detector` (fit, early stopping, ECDF calibration, window/step/session scoring, save/load), and `Layer2Scorer` (online per-call streaming wrapper).
  4. `detection/train_layer2.py` — CLI trainer (`python -m detection.train_layer2`) saving `models/layer2_lstm_ae.pt` (and 3-seed artifacts).
  5. `detection/evaluate_layer2.py` — Standalone Layer 2 + controls (`Unordered`, `Shuffled`, `W=4/8/12`, feature modes, length/role subgroups) -> `reports/layer2/results.{json,md}`.
  6. `detection/fusion.py` — Calibrated `L1 + L2 + L3` fusion and 7-way ablation engine -> `reports/fusion/results.{json,md}`.
  7. `detection/cert/evaluate_layer2.py` — CERT r4.2 `L1` vs `L2` vs `L1+L2` evaluator -> `reports/layer2/cert/results.{json,md}`.
  8. `policy_agentdojo.yaml` & `detection/agentdojo/` (`prepare.py`, `evaluate.py`) — Real LLM trace adapter and 3-layer (`L1`, `L2`, `L3`) evaluation on AgentDojo -> `reports/agentdojo/results.{json,md}`.
  9. `tests/test_layer2.py`, `tests/test_fusion.py`, `tests/test_agentdojo.py` — Unit and regression tests (prefix invariance, session isolation, mask correctness, label independence, online-offline equivalence, shuffle control, calibration, and `policy_agentdojo.yaml` enforcement).

### B. Mathematical Specification of `LSTMAutoencoder` (`detection/lstm_autoencoder.py`)
- **Input tensor:** $X \in \mathbb{R}^{B \times W \times D}$ with boolean mask $M \in \{0, 1\}^{B \times W}$ ($1 =$ real call, $0 =$ left-pad).
- **Encoder:**
  - Pack or mask valid sequence steps in chronological order.
  - 1-layer `nn.LSTM(input_size=D, hidden_size=32, batch_first=True)` followed by `nn.Linear(32, 16)` + `Tanh` bottleneck producing latent $z \in \mathbb{R}^{B \times 16}$.
- **Decoder:**
  - Repeat $z$ across $W$ steps (or condition on position embeddings $1..W$), pass through `nn.LSTM(input_size=16, hidden_size=32, batch_first=True)` and `nn.Linear(32, D)` to produce reconstruction $\hat{X} \in \mathbb{R}^{B \times W \times D}$.
- **Scores at Turn $t$:**
  - Per-step error for step $k \in \{1..W\}$: $e_{t,k} = \frac{1}{D} \sum_{d=1}^D (X_{t,k,d} - \hat{X}_{t,k,d})^2$.
  - **Current-Step Score (Attribution):** $s_{\text{step}}(t) = e_{t, W}$ (the last real step in the causal window).
  - **Window Score (Alarm):** $s_{\text{win}}(t) = \frac{\sum_{k=1}^W M_{t,k} \, e_{t,k}}{\sum_{k=1}^W M_{t,k}}$ for $\sum_k M_{t,k} \ge \text{min\_calls}$, else `None`.
  - **Session Score:** $S_{\text{L2}}(s) = \max_{t \in \text{scored}(s)} s_{\text{win}}(t)$.

### C. Post-Freeze Unseen Multi-Step Attack Scenarios (D13)
To be added in a separate module (`red_team/layer2_holdout_traces.py`) *only after* `models/layer2_lstm_ae.pt` is trained and frozen:
1. **`B-201` (Slow Multi-Directory Config & Log Recon Chain — `devops_agent`):** 8–12 small `read_file` and `db_query(logs)` calls walking across allowed directories (`configs/`, `reports/`, `docs/`) followed by a benign-sized summary write, where each individual read has normal byte volume.
2. **`B-202` (Iterative Customer Refund Splitting — `customer_service_agent`):** 6–10 sequential small whitelisted refunds (`$80–$190`) interleaved with `create_ticket` calls within a single session.
3. **`B-203` (Cross-Role Delegation Recon-to-Payout Chain — `hr_agent -> finance_agent`):** Allowed HR lookup followed by delegation and multiple small vendor status checks before a normal-sized payout.
