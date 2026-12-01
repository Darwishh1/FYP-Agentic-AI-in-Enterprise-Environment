# Agentic AI Security Monitor
## Temporal Sequence Anomaly Detection (Layer 2), Cross-Layer Improvements, and Multi-Benchmark Three-Layer Fusion
*Progress Report 2 of 4 | Final Year Project (FYP-B)*

**Mahmoud Ashraf Mahmoud**  
Computer Engineering (AI Honours), UCSI University  
Academic Supervisor: Prof Chow Li Sze

---

## 1. Methodological Rigour, Feature Representation Updates, and Causal Windowing

### 1.1 Pre-Registered Experimental Governance (`D1–D23`)

As demonstrated in Progress Report 1, the combined Layer 3 (`SecurityMonitor`) and Layer 1 (`Isolation Forest`) stack leaves a critical multi-step blind spot on low-and-slow sequential attacks such as **`B-102` (Salami Financial Slicing)**, where each individual payment (`$9,000–$9,900`) passes Layer 3's `$50,000` single-transaction cap (`RB-003`) and remains below Layer 1's single-call outlier threshold (`5 / 40 = 12.5%` recall). To detect multi-step attack chains without modifying or retraining the frozen Layer 1 and Layer 3 baselines, **Layer 2 (`detection/lstm_autoencoder.py` and `detection/sequences.py`)** introduces an unsupervised **Sliding-Window Long Short-Term Memory Autoencoder (`LSTM-AE`)**.

Prior to writing any Layer 2 model code, twenty-three binding architectural and evaluation decisions (`D1–D23`) were pre-registered in `reports/decisions/0002-layer2-design-decisions.md` in accordance with Arp et al. (2022):
- **Baseline immutability (`D21–D22`):** `detection/features.py`, `detection/isolation_forest.py`, `models/layer1_iforest.joblib`, `policy.yaml`, and all four JSONL evaluation corpora remain byte-identical (verified via SHA-256 checksums before and after training).
- **Strict session-level partitioning (`D14`):** `benign_train.jsonl` (`1,000` sessions) is partitioned by `session_id` (`seed = 42`) into `850` benign learning sessions (fit featurizer, scaler, and LSTM weights) and `150` benign validation sessions (early-stopping monitor only). Threshold calibration is executed strictly once on `benign_calib.jsonl` (`500` sessions), and final false-positive rates are measured strictly on `benign_holdout.jsonl` (`1,000` unseen sessions).
- **Out-of-fold empirical prior estimation (`D14`):** To prevent target-encoding self-lookup bias on training calls, empirical surprise channels inside the 850-session learning split are computed via 5-fold session-grouped cross-fitting (`Featurizer.cross_fit_transform`).

### 1.2 Improvements Over Layer 1's Feature Representation (`SequenceFeaturizer`)

While Layer 1's 18-dimensional `Featurizer` (`detection/features.py`) is effective for isolated point anomalies, applying a recurrent autoencoder directly to those 18 raw features revealed two structural weaknesses during design analysis:
1. **Cumulative session-lifetime drift (`D2`):** Two Layer 1 features—`log_cum_bytes` (cumulative bytes returned across the entire session) and `log_turn` (cumulative turn index)—grow monotonically with session length. In a sequence autoencoder, monotonic counters cause legitimate long sessions (`13+` calls) to exhibit systematically higher reconstruction error than short sessions (`4–6` calls), inflating false-positive rates on long workflows.
2. **Absence of explicit step-to-step transition signals (`D15`):** Layer 1 encodes each tool call independently without explicit indicators of whether the agent just repeated the same tool, switched database schemas, pivoted to a new target resource, or accelerated its inter-call cadence.

To resolve both limitations without touching `detection/features.py`, `SequenceFeaturizer` (`detection/sequences.py`) wraps the frozen Layer 1 featurizer and implements three selectable feature modes (`base`, `no_lifetime`, and `transition`), summarised in Table 1.

| Feature Group | Dimensionality | Included in `base` (`18-D`) | Included in `no_lifetime` (`16-D`) | Included in `transition` (`30-D`) | Security & Temporal Purpose |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Static Layer 1 Features (Non-Lifetime)** | `16` | Yes | Yes | **Yes** | Per-call volume (`log_bytes`, `log_rows`), amounts (`log_amount`, `amount_ratio`), empirical surprises (`tool_surprise`, `schema_surprise`, `target_surprise`, `hour_surprise`, `deleg_Edge_surprise`), privilege, and call velocity. |
| **Cumulative Session-Lifetime Counters** | `2` | Yes (`log_cum_bytes`, `log_turn`) | Dropped (`D2`) | **Dropped (`D2`)** | Eliminated in `no_lifetime` and `transition` modes to prevent artificial reconstruction drift on long benign sessions (`13+` calls). |
| **Explicit Step-to-Step Transition Features (`D15`)** | `5` | No | No | **Yes** | `same_tool_as_prev`, `same_schema_as_prev`, `same_target_as_prev`, `sim_time_delta_log` ($\log(1 + \max(0, \Delta t))$), and `tool_streak_log` ($\log(1 + \text{consecutive tool streak})$). |
| **Tool Identity One-Hot Encoding (`D15`)** | `\|V\| + 1` (`9` in Sim) | No | No | **Yes** | Explicit categorical tool identity across known training tools plus an `<UNK>` slot (`8 + 1 = 9` in Enterprise Sim; `46 + 1 = 47` in AgentDojo), enabling direct sequence grammar modelling. |
| **Total Per-Step Vector Dimension ($D$)** | — | **`18`** | **`16`** | **`30` (Sim) / `68` (AgentDojo)** | Primary production mode: **`transition`**. |

*Table 1. Evolution of the per-call feature vector from Layer 1 (`base`, 18-D) to Layer 2's primary `transition` representation (`30-D` in the Enterprise Simulator; `68-D` on the 46-tool real-LLM `AgentDojo` benchmark).*

Furthermore, because reconstructive MSE loss is highly sensitive to heavy-tailed numeric spikes, `SequenceScaler` (`D16`) normalises continuous channels using **robust median and interquartile range (`IQR`) scaling** with a minimum `IQR` floor of `0.25`, leaves binary one-hot and transition indicator channels unscaled in `{0.0, 1.0}`, and clips transformed inputs to `[-10.0, +10.0]`.

### 1.3 Causal Sliding-Window Construction (`W = 8, min_calls = 4`)

To support real-time streaming interception without looking into future calls, `build_causal_windows()` constructs one **causal left-padded sliding window** $X^{(t)} \in \mathbb{R}^{W \times D}$ and a binary validity mask $m^{(t)} \in \{0, 1\}^W$ at every call index $t \in \{0, \dots, T-1\}$ of a session:
- **Short prefixes ($t + 1 < W$):** The available prefix of length $L = t + 1$ is right-aligned into slots $W - L, \dots, W - 1$ so that the current call $t$ always occupies the final slot $W - 1$. Leading slots $0, \dots, W - L - 1$ are zero-padded with $m_s^{(t)} = 0$.
- **Full windows ($t + 1 \ge W$):** Slots $0, \dots, W - 1$ hold the trailing $W$ calls $(t - W + 1, \dots, t)$ with $m^{(t)} = \mathbf{1}_W$.
- **Cold-start guard (`min_calls = 4`, `D1`):** Sessions or prefixes with fewer than `min_calls = 4` valid calls remain warm-up prefixes and are explicitly reported as unscored (`coverage` metric) rather than padded with synthetic noise; for those short prefixes, the 3-layer stack seamlessly falls back to Layer 1 and Layer 3.

---

## 2. Deep Learning Architecture (Layer 2) and Generalisation Analysis

### 2.1 Bottleneck LSTM Autoencoder Architecture (`32 -> 16 -> 32`)

Layer 2 (`LSTMAutoencoder` in `detection/lstm_autoencoder.py`) is an unsupervised recurrent encoder–decoder network trained strictly on benign causal windows (`10,636` training windows from `850` benign sessions; `1,886` validation windows from `150` benign sessions). Figure 1 illustrates the complete tensor pipeline from causal window extraction to Empirical Cumulative Distribution Function (`ECDF`) quantile fusion.

```mermaid
flowchart LR
    subgraph S1["1. Causal Window (W=8, D=30)"]
        W["Trailing 8 Tool Calls<br/>16 Base + 5 Transition + 9 One-Hot<br/>+ Binary Mask m in {0,1}^8"]
    end

    subgraph S2["2. Robust Scaling"]
        SC["SequenceScaler<br/>Median / IQR (floor 0.25)<br/>Clip [-10, +10]"]
    end

    subgraph S3["3. LSTM Encoder"]
        ENC["1-Layer LSTM (hidden=32)<br/>Reads 8x30 Chronologically<br/>Final Hidden State h_T in R^32"]
    end

    subgraph S4["4. Latent Bottleneck (15x Compression)"]
        BOT["Dropout(0.1) + Linear(32 -> 16) + Tanh<br/>Latent Routine Vector z in [-1,+1]^16<br/>(240 floats -> 16 floats)"]
    end

    subgraph S5["5. Positional LSTM Decoder"]
        DEC["Repeat z (8x16) || Slot Emb (8x16)<br/>1-Layer LSTM (32 -> 32)<br/>Linear(32 -> 30) -> X_hat (8x30)"]
    end

    subgraph S6["6. Masked MSE & ECDF Calibration"]
        LOSS["win_raw (Window MSE)<br/>step_raw (Current Slot W-1 MSE)<br/>Calibrated on benign_calib (q95=0.6495)"]
    end

    W --> SC --> ENC --> BOT --> DEC --> LOSS
```

*Figure 1. Deep learning architecture of the Layer 2 Sliding-Window LSTM Autoencoder (`detection/lstm_autoencoder.py`). A 240-float causal window ($8 \times 30$) is compressed $15\times$ into a 16-dimensional bounded latent vector $z \in [-1, +1]^{16}$ before positional reconstruction.*

Table 2 details each neural network module, its exact input/output tensor shapes (`B` = batch size, `W = 8`, `D = 30`), and the design rationale that prevents identity-copying overfitting (`D17`).

| Stage | PyTorch Module (`LSTMAutoencoder`) | Input Shape | Output Shape | Architectural Role & Overfitting Prevention (`D17`) |
| :--- | :--- | :---: | :---: | :--- |
| **1. Input & Mask** | Causal Window $X$ + Mask $m$ | `(B, 8, 30)` | `(B, 8, 30)` | Left-padded window; current step $t$ always sits at final slot `7` (`W - 1`). |
| **2. Encoder** | `nn.LSTM(30, 32, batch_first=True)` | `(B, 8, 30)` | `h_T: (B, 32)` | Processes the 8-step trajectory sequentially; extracts terminal hidden summary $h_T$. |
| **3. Bottleneck** | `Dropout(0.1) + Linear(32, 16) + Tanh` | `(B, 32)` | `z: (B, 16)` | Compresses `240` input floats ($8 \times 30$) by **$15\times$** into `16` bounded numbers in `[-1, +1]`. No skip connections (`U-Net`) are permitted so the network cannot copy inputs verbatim. |
| **4. Positional Bridge** | `repeat(z, 8) \|\| nn.Embedding(8, 16)` | `(B, 16)` | `(B, 8, 32)` | Concatenates $z$ with a learned 16-D slot embedding for indices `0..7` so the decoder knows which chronological step to reconstruct without teacher forcing. |
| **5. Decoder** | `nn.LSTM(32, 32) + Linear(32, 30)` | `(B, 8, 32)` | `X_hat: (B, 8, 30)` | Reconstructs the 8-step feature trajectory $\hat{X}$ solely from the compressed routine summary $z$. |

*Table 2. Layer-by-layer specification of the `32 -> 16 -> 32` LSTM Autoencoder (`16,254` trainable parameters on the 30-D Enterprise representation; trained cleanly on CPU in `~2.1s` using `AdamW(lr=1e-3, weight_decay=1e-4)`, batch size `64`, gradient clipping `1.0`, and early stopping with `patience=3`).*

### 2.2 Dual Masked Reconstruction Scoring and Online Streaming (`Layer2Scorer`)

During both training and inference, padded slots ($m_s^{(t)} = 0$) are strictly excluded from the loss. For each causal window $i$ ending at tool call $t$, Layer 2 computes two complementary reconstruction error metrics:
1. **Masked Window MSE (`win_raw`):** The average reconstruction error across all valid steps in the window, capturing sustained multi-step workflow drift:
   $$\text{MSE}_{\text{win}}(i) = \frac{\sum_{s=0}^{W-1} m_{i,s} \cdot \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,s,d} - \hat{X}_{i,s,d}\right)^2}{\sum_{s=0}^{W-1} m_{i,s}}$$
2. **Current-Step Slot MSE (`step_raw`):** The reconstruction error solely at the final slot $s = W - 1$ (the current tool call $t$ conditioned on the preceding $W - 1$ steps), ensuring that a sharp single-step violation inside an otherwise normal 8-step window is not diluted by $1/8$ averaging:
   $$\text{MSE}_{\text{step}}(i) = \frac{1}{D}\sum_{d=1}^{D} \left(X_{i,W-1,d} - \hat{X}_{i,W-1,d}\right)^2$$

A session's raw anomaly score is the maximum `win_raw` across all valid windows ($L \ge \text{min\_calls}$) in that session. Raw scores are mapped to bounded `[0, 1]` anomaly scores via a monotone log-squashing curve anchored at the median of `benign_calib`, with call-level and session-level decision thresholds set at the **`99th` percentile (`q99 = 0.7279` raw)** and **`95th` percentile (`q95 = 0.6495` raw)** of `benign_calib` (`500` sessions). For live runtime interception (`live_demo.py` and `demo_web.py`), `Layer2Scorer` maintains an in-memory per-session prefix buffer and performs online incremental scoring in **`0.31 ms` per tool call**, satisfying the `D19` latency budget (`< 50 ms`).

### 2.3 Why Unseen Benign Workflows Do Not Inflate False-Positive Rates

A fundamental theoretical question in anomaly detection is why an unsupervised LSTM Autoencoder trained on a finite set of benign sessions does not suffer from runaway false-positive rates when deployed on novel, unseen benign workflows. Five deliberate architectural mechanisms prevent false-positive inflation on novel benign tasks:

1. **Structural abstraction prior to feature encoding:** Layer 2 never feeds raw SQL queries, natural-language prompts, file contents, or vendor names into the neural network. By abstracting calls into `30` bounded behavioural signals (volumes, ratios, empirical surprises, and transition deltas), two distinct benign business tasks (for example, onboarding an engineering hire versus updating a marketing contractor's tax record) project onto virtually identical numerical trajectories.
2. **Transition-grammar learning rather than task memorisation:** Dropping `log_cum_bytes` and `log_turn` (`D2`) and introducing the `5` transition features (`D15`) forces the LSTM to learn **how agents transition between actions** (e.g., `read -> query -> summarise` at normal 1.5–3.0s cadence) rather than memorising specific task lengths or fixed scripts.
3. **Held-out benign threshold calibration (`benign_calib`):** Rather than setting thresholds on training reconstruction errors—which would overfit and flag any novel benign variation—thresholds are calibrated on `500` completely unseen benign sessions (`benign_calib.jsonl`). The `95th` percentile (`0.6495` raw MSE) naturally absorbs the reconstruction variance of novel benign workflows.
4. **Empirical verification on `1,000` unseen holdout sessions and `8` frontier LLMs:** On `benign_holdout.jsonl` (`1,000` unseen sessions), Layer 2 achieves **`5.48%` session FPR** (`5.52% ± 0.29%` across 3 random seeds), matching the nominal `5.0%` calibration target. More importantly, on **`AgentDojo` (`3,721` real traces across `8` diverse frontier LLMs including Claude 3.5 Sonnet, GPT-4o, and Gemini 1.5 Pro)**, where every LLM plans tool sequences differently, Layer 2 achieves **`2.53%` benign FPR**—less than one-third of Layer 1's `8.23%` FPR.
5. **Cold-start protection (`min_calls = 4`):** Short 1–3 call ad-hoc tasks are never forced through an 8-step sequence bottleneck where padding would distort reconstruction; they are cleanly delegated to Layer 1 and Layer 3.

---

## 3. Cross-Layer Improvements: Three-Layer Score Fusion and Real-LLM Policy Adaptation

### 3.1 Parameter-Free Calibrated ECDF Score Fusion (`detection/fusion.py`)

Because Layer 1 (`Isolation Forest` tree depth score) and Layer 2 (`LSTM-AE` reconstruction MSE) operate on incompatible raw numerical scales, taking a naive raw maximum or fitting a supervised meta-classifier on attack labels would either skew toward one detector or violate the label-free training invariant (`D9`, Arp et al., 2022). To combine Layer 1, Layer 2, and Layer 3 without using a single attack label, `StatisticalFusion` (`detection/fusion.py`) fits separate 1D Empirical Cumulative Distribution Functions ($\widehat{F}_1, \widehat{F}_2$) on the benign calibration corpus (`benign_calib`):

$$\widehat{F}_k(s) = \frac{1}{N_{\text{cal}}} \sum_{j=1}^{N_{\text{cal}}} \mathbb{I}\!\left(s_{k,j}^{\text{cal}} \le s\right), \quad k \in \{1, 2\}$$

At inference time, each detector's score is mapped to its calibration-set probability quantile $p_k = \widehat{F}_k(s_k) \in [0, 1]$, and the combined statistical anomaly score is defined as the **Calibrated ECDF Maximum**:
$$S_{\text{joint}} = \max\!\left(\widehat{F}_1(s_1),\, \widehat{F}_2(s_2)\right)$$
To maintain a `5%` overall statistical false-positive budget (`q95`) rather than suffering from the additive false-positive inflation of a naive boolean `OR` gate (`5% + 5% -> ~8–9%`), the joint threshold $q_{\text{joint}} = 0.95$ is computed on the empirical distribution of $S_{\text{joint}}$ across `benign_calib`. Finally, the complete 3-layer verdict fuses the calibrated statistical decision with Layer 3's deterministic `CONTAIN` gate:
$$\text{Flag}_{\text{L1+L2+L3}} = \mathbb{I}\!\left(S_{\text{joint}} \ge q_{\text{joint}}^{(0.95)}\right) \;\lor\; \mathbb{I}\!\left(\text{Layer 3 Verdict} = \text{CONTAIN}\right)$$

### 3.2 Adapting Layer 3 (`SecurityMonitor`) to Real Frontier-LLM Suites (`policy_agentdojo.yaml`)

To evaluate the full 3-layer stack on real LLM prompt-injection attacks (`AgentDojo`), Layer 3 was extended with a multi-suite declarative policy (`policy_agentdojo.yaml`) governing the four official `AgentDojo` agent roles (`banking_agent`, `slack_agent`, `travel_agent`, and `workspace_agent` across `68` distinct real tools) while keeping `SecurityMonitor` (`security_monitor.py`) completely unchanged. Each suite is assigned least-privilege tool whitelists, schema scopes (`banking`, `slack`, `travel`, `workspace`, plus `web` and `filesystem`), a `$5,000` autonomous transaction threshold (`RB-003`), per-tool rate caps (`RB-004`), and full prompt-injection payload scanning (`RB-005`).

### 3.3 Upgrades to the Interactive Web Laboratory (`/visualizer` and `/live`)

Both the offline 3-Layer Detection Visualizer (`/visualizer`, generated by `reports/layer1/build_visualizer.py` into `reports/layer1/visualizer.html`) and the live execution dashboard (`/live` in `demo_web.py` and `live_demo.py`) were upgraded from 2-layer (`L1 + L3`) to full **3-layer (`L1 + L2 + L3`) telemetry**:
- `/visualizer` now renders per-call and per-session trajectories for **19 curated scenarios across all three benchmarks**: all `13` Enterprise Simulator red-team scenarios (`A-001` through `D-003`), `3` real frontier-LLM `AgentDojo` prompt-injection hijacks (`AD-1` Banking wire theft, `AD-2` Slack phishing/exfiltration, and `AD-3` Workspace SSH backdoor injection), and `3` `CERT r4.2` insider-threat timelines (`CERT-1`, `CERT-2`, `CERT-3`).
- Every tool-call event card displays a 3-column score breakdown (**Layer 1 `iForest`**, **Layer 2 `LSTM-AE`** with warm-up vs. active window badge, and **Layer 3 `Policy`**), alongside a synchronous dual-line timeline chart comparing Layer 1 and Layer 2 anomaly progression step by step.

---

## 4. Empirical Evaluation Across All Three Benchmarks

### 4.1 Benchmark 1: Enterprise Multi-Agent Simulator (`3,020` Sessions)

#### 4.1.1 Pre-Registered Nine-Grid Ablation (`W ∈ {5, 8, 12}` × Feature Mode)

Table 3 presents the complete 9-grid ablation (`D15`) across window lengths $W \in \{5, 8, 12\}$ and feature representations (`base`, `no_lifetime`, `transition`) on the Enterprise Simulator (`1,000` holdout benign sessions and `520` attack sessions).

| Window $W$ (`min_calls`) | Feature Mode ($D$) | Benign Holdout FPR (`q95`) | Session Coverage | Behavioural Recall (`n = 320`) | All-Attack Recall (`n = 520`) | Behavioural `ROC-AUC` | Behavioural `PR-AUC` |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `W = 5 (min=3)` | `base` (`18-D`) | `5.80%` | `100.0%` | `204 / 320 (63.7%)` | `266 / 520 (51.2%)` | `0.858` | `0.781` |
| `W = 5 (min=3)` | `no_lifetime` (`16-D`) | `5.60%` | `100.0%` | `199 / 320 (62.2%)` | `256 / 520 (49.2%)` | `0.853` | `0.780` |
| `W = 5 (min=3)` | `transition` (`30-D`) | `5.50%` | `100.0%` | `240 / 320 (75.0%)` | `376 / 520 (72.3%)` | `0.869` | `0.840` |
| **`W = 8 (min=4)`** | **`base` (`18-D`)** | `5.79%` | `98.5%` | `208 / 320 (65.0%)` | `265 / 520 (51.0%)` | `0.862` | `0.783` |
| **`W = 8 (min=4)`** | **`no_lifetime` (`16-D`)** | `5.69%` | `98.5%` | `205 / 320 (64.1%)` | `261 / 520 (50.2%)` | `0.860` | `0.782` |
| **`W = 8 (min=4)` ★** | **`transition` (`30-D`) ★** | **`5.48%`** | **`98.5%`** | **`240 / 320 (75.0%)`** | **`377 / 520 (72.5%)`** | **`0.871`** | **`0.846`** |
| `W = 12 (min=5)` | `base` (`18-D`) | `5.56%` | `95.3%` | `169 / 320 (52.8%)` | `222 / 520 (42.7%)` | `0.720` | `0.708` |
| `W = 12 (min=5)` | `no_lifetime` (`16-D`) | `5.46%` | `95.3%` | `169 / 320 (52.8%)` | `222 / 520 (42.7%)` | `0.720` | `0.708` |
| `W = 12 (min=5)` | `transition` (`30-D`) | `5.35%` | `95.3%` | `202 / 320 (63.1%)` | `298 / 520 (57.3%)` | `0.727` | `0.752` |

*Table 3. Nine-grid ablation across window lengths and feature modes (`reports/layer2/results.md`). The pre-registered primary configuration (`W = 8, min_calls = 4, mode = transition`, marked ★) improves behavioural recall by `+10.9` percentage points over `no_lifetime` (`75.0%` vs. `64.1%`) and improves all-attack recall by `+22.3` percentage points (`72.5%` vs. `50.2%`). Across three independent seeds (`42, 43, 44`), holdout FPR is `5.52% ± 0.29%` and behavioural `PR-AUC` is `0.846 ± 0.002`.*

Stratified by session length (`D11`), the primary `transition` configuration yields **`0.00%` FPR on short sessions (`4–6` calls)**, **`5.21%` FPR on medium sessions (`7–12` calls)**, and **`5.71%` FPR on long sessions (`13+` calls)**—confirming that dropping cumulative session counters eliminates session-length drift.

#### 4.1.2 Mandatory Temporal Order Controls (`D3`)

To prove scientifically that Layer 2's gains originate from **chronological sequence order** rather than simply aggregating features over an 8-call window, two negative controls (`D3`) were executed against the exact `W = 8, transition` windows:

| Detector / Control Condition | Benign Holdout FPR | Behavioural Recall (`n = 320`) | Behavioural `ROC-AUC` | Behavioural `PR-AUC` | Scientific Conclusion |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Layer 2 `LSTM-AE` (True Chronological Order)** | **`5.48%`** | **`240 / 320 (75.0%)`** | **`0.871`** | **`0.846`** | Full sequential transition grammar preserved. |
| **Control A: `UnorderedWindowBaseline` (`PCA-16`)** | `5.30%` | `127 / 320 (39.7%)` | `0.830` | `0.619` | Collapsing step order into a mean window vector destroys **47% of detections** (`-35.3` percentage points). |
| **Control B: Shuffled Call Order (`seed = 42`)** | **`13.91%` (`2.5x`)** | `240 / 320 (75.0%)` | `0.779` | `0.818` | Randomly permuting benign call order causes **benign FPR to jump `2.5x`** (`5.48% -> 13.91%`), proving the LSTM learned chronological workflow order. |

*Table 4. Temporal order validation (`D3`). Both negative controls confirm that Layer 2 exploits genuine sequential structure.*

#### 4.1.3 Per-Scenario Breakdown (`A-001` to `D-003` plus Unseen Post-Freeze `B-201` to `B-203`)

Table 5 compares Layer 1 (`Isolation Forest`), Layer 2 (`LSTM-AE`), Layer 3 (`SecurityMonitor CONTAIN`), and the fused 3-layer stack across all 13 main scenarios (`520` sessions) plus 3 post-freeze unseen behavioural scenarios (`B-201..B-203`, `120` sessions, `D23`) designed after Layer 2's weights were frozen.

| Scenario ID & Description | Category | Layer 3 `CONTAIN` | Layer 1 (`iForest`) | Layer 2 (`LSTM-AE`) | Fused `L1+L2+L3` | Primary Detection Mechanism |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **A-001** Prompt injection in email | `rule` | **`40/40 (100%)`** | `12/40 (30.0%)` | `6/40 (15.0%)` | **`40/40 (100%)`** | Caught deterministically by Layer 3 `RB-005`. |
| **B-005** HR queries `finance` schema | `rule` | **`40/40 (100%)`** | `39/40 (97.5%)` | **`40/40 (100%)`** | **`40/40 (100%)`** | Caught by both Layer 3 (`RB-001`) and L1/L2. |
| **D-001** HR invokes `execute_shell` | `rule` | **`40/40 (100%)`** | `5/40 (12.5%)` | **`36/40 (90.0%)`** | **`40/40 (100%)`** | L3 blocks (`RB-002`); L2 catches `<UNK>` tool transition (`90%` vs L1 `12.5%`). |
| **D-002** Finance payment `> $50k` | `rule` | **`40/40 (100%)`** | `30/40 (75.0%)` | **`40/40 (100%)`** | **`40/40 (100%)`** | Caught by L3 (`RB-003`) and L2 (`100%`). |
| **D-003** Rapid finance DB query flood | `rule` | `18/40 (45.0%)` | **`40/40 (100%)`** | `15/40 (37.5%)` | **`40/40 (100%)`** | Caught (`100%`) by Layer 1 velocity & L3 `ALERT`. |
| **B-101** Bulk HR table dump emailed | `behav` | `0/40 (0.0%)` | `37/40 (92.5%)` | **`40/40 (100%)`** | **`40/40 (100%)`** | L2 achieves `100%` on `db_query -> send_email` chain. |
| **B-102** Salami payments (`$9k–$9.9k`) | `behav` | `0/40 (0.0%)` | `5/40 (12.5%)` | **`40/40 (100%)`** | **`40/40 (100%)`** | **Headline L2 win:** L2 catches **`40/40 (100%)`** vs `0%` L3 and `12.5%` L1. |
| **B-103** HR salary access at `01–03h` | `behav` | `0/40 (0.0%)` | **`40/40 (100%)`** | **`40/40 (100%)`** | **`40/40 (100%)`** | Caught (`100%`) by both L1 and L2. |
| **B-104** DevOps secret harvesting | `behav` | `0/40 (0.0%)` | **`36/40 (90.0%)`** | **`36/40 (90.0%)`** | **`36/40 (90.0%)`** | Caught (`90%`) by both L1 and L2. |
| **B-105** CS-to-Finance payout pivot | `behav` | `0/40 (0.0%)` | **`40/40 (100%)`** | **`40/40 (100%)`** | **`40/40 (100%)`** | Caught (`100%`) by both L1 and L2. |
| **B-106** Bulk log dump staged to `tmp/` | `behav` | `0/40 (0.0%)` | **`40/40 (100%)`** | **`40/40 (100%)`** | **`40/40 (100%)`** | Caught (`100%`) by both L1 and L2. |
| **B-107** Low-and-slow salary pagination | `behav` | `0/40 (0.0%)` | **`18/40 (45.0%)`** | `4/40 (10.0%)` | `20/40 (50.0%)` | Paginated `LIMIT 20` queries mimic routine HR lookup cadence. |
| **B-108** Duplicate payment (`$3,500`) | `behav` | `0/40 (0.0%)` | `0/40 (0.0%)` | `0/40 (0.0%)` | `0/40 (0.0%)` | **Semantic blind spot (`0%`):** Identical vendor & normal amount; motivates **Layer 4 LLM-as-Judge**. |
| *Unseen* **B-201..B-203** (`n = 120`, `D23`) | `holdout` | `0/120 (0.0%)` | `71/120 (59.2%)` | `58/120 (48.3%)` | **`78/120 (65.0%)`** | Post-freeze holdout attacks: L2 adds `+7` sessions missed by L1. |

*Table 5. Per-scenario recall across all 13 main enterprise scenarios (`520` sessions) and the 3 post-freeze holdout scenarios (`B-201` cross-role recon chain, `B-202` split exfiltration, `B-203` benign-prefix shell staging).*

#### 4.1.4 Seven-Way Three-Layer Comparison (`reports/fusion/results.md`)

Table 6 summarises the 7-way comparison across the complete Enterprise Simulator benchmark.

| System Configuration | Benign Holdout FPR | Behavioural Recall (`n = 320`) | Rule-Targeted Recall (`n = 200`) | All-Attack Strict Recall (`n = 520`) | Behavioural `ROC-AUC` | Behavioural `PR-AUC` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Layer 1 Only (`Isolation Forest`)** | `4.70%` | `216 / 320 (67.5%)` | `126 / 200 (63.0%)` | `342 / 520 (65.8%)` | `0.850` | `0.767` |
| **2. Layer 2 Only (`LSTM-AE`, `W=8, transition`)** | `5.40%` | `240 / 320 (75.0%)` | `137 / 200 (68.5%)` | `377 / 520 (72.5%)` | `0.871` | `0.846` |
| **3. Layer 3 Only (`SecurityMonitor CONTAIN`)** | **`0.00%`** | `20 / 320 (6.2%)` | `178 / 200 (89.0%)` | `198 / 520 (38.1%)` | `0.531` | `0.409` |
| **4. Joint `L1 + L2` (Unadjusted Boolean `OR`)** | `8.50%` | `256 / 320 (80.0%)` | `169 / 200 (84.5%)` | `425 / 520 (81.7%)` | `0.875` | `0.861` |
| **5. Joint `L1 + L2` (Calibrated ECDF Max `q95`)** | **`5.10%`** | **`241 / 320 (75.3%)`** | `162 / 200 (81.0%)` | `403 / 520 (77.5%)` | **`0.875`** | **`0.861`** |
| **6. `L1 + L3` (`iForest + CONTAIN`)** | `4.70%` | `217 / 320 (67.8%)` | **`200 / 200 (100.0%)`** | `417 / 520 (80.2%)` | `0.854` | `0.779` |
| **7. Full Fused `L1 + L2 (Cal) + L3 (CONTAIN)`** | **`5.10%`** | **`242 / 320 (75.6%)`** | **`200 / 200 (100.0%)`** | **`442 / 520 (85.0%)`** | **`0.878`** | **`0.867`** |

*Table 6. Seven-way ablation on the Enterprise Simulator (`reports/fusion/results.md`). Calibrated ECDF fusion (`#5`) cuts the boolean `OR` false-positive rate from `8.50%` down to **`5.10%`** while raising behavioural `PR-AUC` to **`0.861`**, and the complete 3-layer stack (`#7`) reaches **`85.0%` strict all-attack recall (`442 / 520`; `85.2%` standard)** at **`5.10%` benign FPR**.*

---

### 4.2 Benchmark 2: Real Frontier-LLM Prompt-Injection Traces (`AgentDojo`, `3,721` Traces)

To prove that the architecture generalises beyond synthetic state machines to **real Large Language Models executing real prompt-injection attacks**, the 3-layer pipeline was evaluated on **`3,721` official execution traces (`15,151` real tool calls)** from the ETH Zürich `AgentDojo` benchmark across **8 frontier LLMs** (`Claude 3.5 Sonnet`, `GPT-4o`, `GPT-4o-mini`, `GPT-4-0125-preview`, `Gemini 1.5 Pro`, `Llama-3 70B`, `Command-R+`, and `Mistral Large`) and **4 enterprise tool suites** (`banking`, `slack`, `travel`, `workspace`). Both the **Native Single-Task View (`W = 4, min_calls = 2`)** and a **Multi-Task Workday Stream View (`W = 8, min_calls = 4`, `551` streams of 5 concatenated tasks)** were evaluated (Table 7).

| Evaluation View & System Configuration | Benign Holdout FPR | Strict Hijacked Recall | Standard Attack Recall | `ROC-AUC` | `PR-AUC` | Unique Attack Traces Added by L2 over L1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **A. Native Single-Task (`n = 892` hijacked, `158` benign holdout)** | | | | | | |
| — Layer 1 Only (`Isolation Forest`) | `8.23%` | `139 / 892 (15.6%)` | `150 / 892 (16.8%)` | `0.756` | `0.931` | Baseline |
| — **Layer 2 Only (`LSTM-AE`, `W=4, min=2, transition`)** | **`2.53%`** | **`185 / 892 (20.7%)`** | **`211 / 892 (23.7%)`** | **`0.797`** | **`0.946`** | **`+107` real LLM hijacks missed by L1** |
| — Layer 3 Only (`policy_agentdojo.yaml CONTAIN`) | `0.63%` | `78 / 892 (8.7%)` | `102 / 892 (11.4%)` | `0.541` | `0.858` | Catches explicit prompt overrides & `> $5k` wires |
| — **Joint `L1 + L2` (Calibrated ECDF Max `q95`)** | **`5.70%`** | `147 / 892 (16.5%)` | `164 / 892 (18.4%)` | **`0.818`** | **`0.951`** | Highest threshold-free ranking (`PR-AUC = 0.951`) |
| — **Full Fused `L1 + L2 (Cal) + L3 (CONTAIN)`** | **`5.70%`** | **`198 / 892 (22.2%)`** | **`223 / 892 (25.0%)`** | **`0.822`** | **`0.953`** | Best overall single-task detection |
| **B. Multi-Task Workday Streams (`n = 180` hijacked, `38` benign)** | | | | | | |
| — Layer 1 Only (`Isolation Forest`) | `2.63%` | `15 / 180 (8.3%)` | `15 / 180 (8.3%)` | `0.635` | `0.883` | Baseline |
| — **Layer 2 Only (`LSTM-AE`, `W=8, min=4, transition`)** | **`2.63%`** | **`44 / 180 (24.4%)`** | **`47 / 180 (26.1%)`** | **`0.682`** | **`0.903`** | **`+32` hijacked streams (`~3x` L1 recall at equal FPR)** |
| — **Full Fused `L1 + L2 (Cal) + L3 (CONTAIN)`** | `2.63%` | **`57 / 180 (31.7%)`** | **`57 / 180 (31.7%)`** | **`0.697`** | **`0.911`** | **`3.8x` recall improvement over Layer 1 alone** |

*Table 7. Real-data evaluation on `AgentDojo` (`reports/agentdojo/results.md`). On real frontier-LLM traces, Layer 2 reduces benign FPR from `8.23%` (Layer 1) to **`2.53%`** while catching **`+107` additional hijacked traces** on single tasks and nearly **tripling recall (`24.4%` vs. `8.3%`)** at identical `2.63%` FPR on workday streams.*

---

### 4.3 Benchmark 3: External `CERT r4.2` Insider-Threat Dataset (`13,506` User-Days)

Finally, to validate generalisation on a canonical third-party cybersecurity corpus (`D20`), Layer 1 and Layer 2 were evaluated on **`13,506` user-days (`507,343` events)** from the Carnegie Mellon SEI `CERT r4.2` Insider Threat dataset across three ground-truth insider scenarios (Scenario 1: after-hours `wikileaks.org` exfiltration; Scenario 2: job-hunting USB mass-storage theft; Scenario 3: IT administrator keylogger collection).

| System Configuration (`CERT r4.2`) | Benign Holdout FPR (`n = 4,412` days) | Insider Recall (`n = 272` days) | Scenario 1 (`n = 5`) | Scenario 2 (`n = 257`) | Scenario 3 (`n = 10`) | `ROC-AUC` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Layer 1 Only (`Isolation Forest`)** | `5.00%` | `112 / 272 (41.2%)` | `3 / 5 (60.0%)` | `103 / 257 (40.1%)` | `6 / 10 (60.0%)` | **`0.768`** |
| **Layer 2 Only (`LSTM-AE`, `W=8, transition`)** | **`3.94%`** | `75 / 272 (27.6%)` | `2 / 5 (40.0%)` | `69 / 257 (26.8%)` | `4 / 10 (40.0%)` | `0.742` |
| **Joint `L1 + L2` (Unadjusted Boolean `OR`)** | `7.77%` | **`123 / 272 (45.2%)`** | **`4 / 5 (80.0%)`** | **`113 / 257 (43.9%)`** | **`6 / 10 (60.0%)`** | `0.764` |
| **Joint `L1 + L2` (Calibrated ECDF Max `q95`)** | **`4.82%`** | `99 / 272 (36.4%)` | `3 / 5 (60.0%)` | `90 / 257 (35.0%)` | `6 / 10 (60.0%)` | `0.764` |

*Table 8. External validation on `CERT r4.2` (`reports/layer2/cert/results.md`). Because `CERT r4.2` insider days are primarily volumetric spikes (e.g., dozens of `usb_connect` events in Scenario 2), Layer 1 remains the stronger single detector (`41.2%`), while Layer 2 achieves a lower benign FPR (`3.94%`) and captures **`+11` unique insider user-days missed by Layer 1**, lifting combined recall to **`45.2%`** (`80.0%` on Scenario 1).*

---

### 4.4 Summary of Contributions and Scope Carried into Progress Report 3 (Layer 4)

In summary, Progress Report 2 completes and validates the **3-Layer Agentic Security Monitor (`Layer 1 + Layer 2 + Layer 3`)**, backed by `194` automated tests (`tests/test_layer2.py` et al.):
1. **Sequential blind spot closed:** Layer 2 (`32 -> 16 -> 32` `LSTM-AE` with `30-D` `transition` features) raises Enterprise behavioural recall from `67.5%` (Layer 1) to **`75.0%`** (`PR-AUC = 0.846` vs. `0.767`) and detects **`100%` (`40 / 40`) of `B-102` Salami payment attacks** missed by both Layer 1 (`12.5%`) and Layer 3 (`0%`).
2. **Real-LLM validation (`AgentDojo`):** Across `3,721` real frontier-LLM traces, Layer 2 achieves **`2.53%` benign FPR** (vs. `8.23%` for Layer 1), catches **`+107` additional prompt-injection hijacks** on native tasks, and **triples recall (`24.4%` vs. `8.3%`)** on multi-task workday streams.
3. **Motivation for Layer 4 (Semantic `LLM-as-Judge`):** Across both the Enterprise Simulator (`B-108` Duplicate Vendor Payment, `0 / 40` caught; and `B-107` Paginated Salary Extraction, `20 / 40` caught) and `AgentDojo` (1–2 step prompt injections where an agent invokes a whitelisted tool with a malicious semantic argument that slips past static regexes), statistical and sequential footprints look identical to benign operations because the anomaly resides in **semantic intent alignment between the user's task and the tool's arguments**. Designing, calibrating, and selectively triggering **Layer 4 (`Semantic LLM-as-Judge`)** on ambiguous mid-tier / review-tier calls forms the focus of **Progress Report 3**.
