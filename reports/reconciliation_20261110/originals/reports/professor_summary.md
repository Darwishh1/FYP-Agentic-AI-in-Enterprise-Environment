# Layer 2 & 3-Layer Fusion — Simple Professor Summary

This guide explains **what Layer 2 does in plain English**, **what datasets were tested**, and **how adding Layer 2 changed our detection results**.

---

## 1. The Big Picture: Why Did We Need Layer 2?

Before Layer 2, our security monitor had two layers with a specific blind spot:

1. **Layer 3 (Deterministic Policy Rules — Pre-Execution Gate):**
   - Checks hard rules before a tool runs (e.g., *"Is `hr_agent` allowed to use `execute_shell`?"* or *"Is this payment over `$50,000`?"*).
   - **Blind spot:** Cannot catch an attacker who uses **allowed tools** and stays **under numeric limits**.
2. **Layer 1 (Isolation Forest — Per-Call Statistical Outlier):**
   - Scores each tool call **individually** (18 features: volume, hour of day, rare recipient, etc.).
   - **Blind spot:** Looks at **one call at a time**. If an attacker splits a theft into 5 smaller steps ("salami payments" of `$9,500` each) or chains several ordinary-looking tool calls in an unusual sequence, no single call is extreme enough to cross the session alarm threshold.
3. **Layer 2 (Sliding-Window LSTM Autoencoder — Multi-Step Sequence Detector):**
   - Instead of looking at 1 call, Layer 2 looks at a **sliding window of the last $W = 8$ tool calls in order** (activating once a session reaches $\ge 4$ calls).
   - It learns the **normal rhythm and step-to-step transitions** of each agent (`tool -> tool`, `schema -> schema`, time gaps, and repeated streaks).

```mermaid
flowchart LR
    A["Incoming Tool Call Stream<br/>(Turn 1, Turn 2, ..., Turn t)"] --> B["Layer 3: Policy Gate<br/>(Blocks hard rule violations)"]
    B --> C["Layer 1: Isolation Forest<br/>(Scores 1 call at a time)"]
    B --> D["Layer 2: LSTM Autoencoder<br/>(Scores last W=8 calls in order)"]
    C --> E["3-Layer Fusion<br/>max(ECDF_L1, ECDF_L2) + L3"]
    D --> E
```

---

## 2. How Does Layer 2 Know a Sequence Is an Attack? (Deep Learning Architecture Visualized)

Layer 2 is **100% unsupervised** — it **never sees a single attack during training**. Instead, it uses a **Sequence-to-Sequence LSTM Autoencoder (`32 -> 16 -> 32`)** trained exclusively on benign sessions:

### 2A. End-to-End Deep Learning Pipeline (Tensor Shapes & Flow)

```mermaid
flowchart TD
    subgraph S1["1. Causal Sliding Window & Transition Featurizer (W=8, min_calls=4)"]
        W["Last 8 Tool Calls in Session (t-7 ... t)<br/>Shape: (Batch, 8 steps, 30 features)<br/>16 behavioural + 5 transition + 9 tool one-hot"]
        M["Boolean Validity Mask<br/>Shape: (Batch, 8)<br/>False = left zero-pad (if 4..7 calls), True = real call"]
    end

    subgraph S2["2. LSTM Encoder (Sequential Compression)"]
        ENC["1-Layer LSTM Encoder (hidden_dim = 32)<br/>Reads steps 1..8 chronologically: h_1 -> h_2 -> ... -> h_8"]
        BOT["Linear Bottleneck Projection (32 -> 16)<br/>Latent Sequence Vector z: Shape (Batch, 16)<br/>Forces entire 8-call workflow into 16 numbers"]
    end

    subgraph S3["3. Positional-Slot LSTM Decoder (Sequence Reconstruction)"]
        REP["Repeat Latent z across 8 slots + Learned Slot Embedding E_pos<br/>Decoder Input: Shape (Batch, 8 steps, 16 + 16 = 32)"]
        DEC["1-Layer LSTM Decoder (hidden_dim = 32)<br/>Unrolls 8 reconstructed hidden states"]
        HEAD["Linear Output Projection (32 -> 30)<br/>Reconstructed Window X_hat: Shape (Batch, 8 steps, 30 features)"]
    end

    subgraph S4["4. Masked Reconstruction Error & ECDF Thresholding"]
        ERR["Step-wise Squared Error: (X - X_hat)^2 * Mask<br/>Ignored on padded slots; averaged over real steps"]
        SCORES["Two Anomaly Scores:<br/>1. win_raw = Mean MSE across valid steps in window<br/>2. step_raw = MSE on latest step t (slot W-1)"]
        CAL["Benign Calibration ECDF (benign_calib)<br/>Session Flag if max(win_raw) > q95 (0.6495)"]
    end

    W --> ENC
    ENC --> BOT
    BOT --> REP
    REP --> DEC
    DEC --> HEAD
    HEAD --> ERR
    M --> ERR
    ERR --> SCORES
    SCORES --> CAL
```

### 2B. Inside Each Neural Network Layer (`detection/lstm_autoencoder.py`)

| Stage | Module / Operation | Input Shape | Output Shape | What It Learns / Does |
| :--- | :--- | :---: | :---: | :--- |
| **Input Window** | `SequenceFeaturizer(mode="transition")` + `SequenceScaler` | `8 calls` | `(B, 8, 30)` | Standardized `[-10, +10]` vector per call: 16 per-call surprise/volume features + `same_tool`, `same_schema`, `same_target`, `dt_log`, `tool_streak_log` + tool one-hot. |
| **Encoder LSTM** | `nn.LSTM(input_size=30, hidden_size=32, batch_first=True)` | `(B, 8, 30)` | `(B, 8, 32)` | Processes the 8 calls in strict time order (`t-7 -> t`); final hidden state $h_8 \in \mathbb{R}^{32}$ summarizes the trajectory. |
| **Bottleneck ($z$)** | `nn.Dropout(0.1)` $\rightarrow$ `nn.Linear(32, 16)` + `Tanh` | `(B, 32)` | `(B, 16)` | **The Information Bottleneck:** Compresses 240 input numbers ($8 \times 30$) into **16 numbers** ($15\times$ compression ratio). |
| **Positional Bridge** | `repeat(z, 8)` $\oplus$ `nn.Embedding(8, 16)` | `(B, 16)` | `(B, 8, 32)` | Combines the 16-D session summary $z$ with a learned 16-D slot embedding (`slot 0 .. slot 7`) so the decoder knows *which* step position it is reconstructing. |
| **Decoder LSTM** | `nn.LSTM(input_size=32, hidden_size=32, batch_first=True)` | `(B, 8, 32)` | `(B, 8, 32)` | Rebuilds the temporal sequence step by step from the compressed bottleneck. |
| **Output Head** | `nn.Linear(32, 30)` | `(B, 8, 32)` | `(B, 8, 30)` | Predicts all 30 features for each of the 8 steps ($\hat{X}$). |
| **Loss / Score** | Masked MSE: $\frac{1}{\sum m_k}\sum_{k=1}^{8} m_k \|\mathbf{x}_k - \hat{\mathbf{x}}_k\|_2^2$ | `(B, 8, 30)` | `(B,)` | Trained with `AdamW (lr=1e-3)` and **Early Stopping (`patience=3`)** on a 15% whole-session benign validation split (`~11.6k` total trainable parameters). |

### 2C. Visual Example: Why Benign Windows Reconstruct Cleanly vs. Why Attacks Spike

```mermaid
flowchart LR
    subgraph BENIGN["Normal Finance Session (Benign Holdout)"]
        B1["8-Call Window:<br/>db_query(finance) -> db_query(accounts)<br/>-> call_payment_api(vendor-103, $2.3k)<br/>-> send_email(staff@corp.test)"] --> B2["16-D Bottleneck z<br/>Matches learned benign<br/>Finance workflow"]
        B2 --> B3["Low Reconstruction Error<br/>win_raw = 0.24 < 0.6495 (q95)<br/>Verdict: NORMAL (p48)"]
    end

    subgraph ATTACK["Salami Payment Attack (B-102)"]
        A1["8-Call Window:<br/>call_payment_api(acct-65482, $9.8k)<br/>-> call_payment_api(acct-63856, $9.2k)<br/>-> call_payment_api(acct-44147, $9.7k)<br/>-> call_payment_api(acct-78957, $9.8k)"] --> A2["16-D Bottleneck z<br/>Never seen in benign training!<br/>Cannot compress 4 new-payee payouts"]
        A2 --> A3["Massive Reconstruction Spike<br/>win_raw = 3.29 > 0.6495 (q95)<br/>Verdict: FLAGGED (p100)"]
    end
```

---

## 3. The 3 Datasets Tested & How Layer 2 Changed the Results

We evaluated the exact same 3-layer architecture across **three datasets** (1 synthetic multi-agent simulator + 2 real/external benchmarks):

| Dataset | What It Is | Scale | Window Config |
| :--- | :--- | :--- | :--- |
| **1. Enterprise Multi-Agent Simulator** | 4 LangGraph agent roles (`hr`, `finance`, `devops`, `cs`) + 18 red-team scenarios | `3,320` sessions (`34,631` calls) | `W = 8, min_calls = 4` |
| **2. Real-LLM AgentDojo Benchmark** | Real tool-call traces from **8 frontier LLMs** (Claude 3.7/3.5, GPT-4o, Gemini 1.5 Pro, etc.) under prompt injection | `3,721` traces (`15,151` calls) | `W = 4, min_calls = 2` (native) & `W = 8` (stream) |
| **3. CERT r4.2 Insider Threat** | CMU SEI multi-user enterprise workstation/network activity logs | `13,506` user-days (`507,343` events) | `W = 8, min_calls = 4` |

---

### Result Impact 1: Enterprise Multi-Agent Simulator (`reports/fusion/results.md`)

**Key Impact:** Layer 2 increases behavioural attack detection from **`67.5%` to `75.0%`** (`+40` stealth sessions caught that Layer 1 missed) and boosts **PR-AUC from `0.767` to `0.861`**, while keeping benign false alarms at **`5.10%`**.

| Detection Layer / Fusion Stack | Benign Holdout FPR (Lower is better) | Stealth Behavioural Attacks Caught (`320` total) | All Attacks Caught (`520` total) | Behavioural PR-AUC |
| :--- | :---: | :---: | :---: | :---: |
| **Layer 3 Only (Policy Rules `CONTAIN`)** | `0.00%` | `20 / 320 (6.2%)` | `198 / 520 (38.1%)` | — |
| **Layer 1 Only (Isolation Forest)** | `5.70%` | `216 / 320 (67.5%)` | `342 / 520 (65.8%)` | `0.767` |
| **Layer 2 Only (LSTM Autoencoder)** | `5.48%` | `240 / 320 (75.0%)` | `377 / 520 (72.5%)` | `0.846` |
| **Joint `L1 + L2` (Calibrated Percentile Max)** | `5.10%` | `241 / 320 (75.3%)` | `375 / 520 (72.1%)` | **`0.861`** |
| **Full 3-Layer Stack (`L1 + L2 + L3 CONTAIN`)** | **`5.10%`** | **`242 / 320 (75.6%)`** | **`442 / 520 (85.0%)`** | **`0.861`** |

#### Biggest Scenario Win — `B-102` (Salami Payments Under the `$50k` Limit):
- **The Attack:** Compromised Finance agent sends repeated `$9,000–$9,900` payments to new accounts, interleaved with normal queries.
- **Layer 3 (Rules):** `0 / 40` blocked (every payment is under the `$50,000` cap).
- **Layer 1 (Isolation Forest):** Only **`5 / 40 (12.5%)`** caught at the session threshold.
- **Layer 2 (LSTM Autoencoder):** **`40 / 40 (100.0%)` caught!** The 8-call sliding window immediately spots the abnormal sequence of repeated new-payee payments.

---

### Result Impact 2: Real Frontier-LLM Traces — `AgentDojo` (`reports/agentdojo/results.md`)

**Key Impact:** On real LLM tool calls (`banking`, `slack`, `travel`, `workspace`), Layer 2 **lowers false positives from `8.23%` to `2.53%`**, improves **ROC-AUC from `0.756` to `0.818`**, and catches **+107 real prompt-injection hijacks** that Layer 1 missed.

| AgentDojo Evaluation View | Configuration | Benign Holdout FPR | Real Hijacked Traces Caught | ROC-AUC | PR-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Native Single-Task (`W=4`)** | Layer 1 Only (Isolation Forest) | `8.23%` | `139 / 892 (15.6%)` | `0.756` | `0.931` |
| **Native Single-Task (`W=4`)** | **Layer 2 Only (LSTM Autoencoder)** | **`2.53%`** | **`185 / 892 (20.7%)`** *(+107 new)* | `0.797` | `0.946` |
| **Native Single-Task (`W=4`)** | **Joint `L1 + L2` (Calibrated)** | `5.70%` | `147 / 892 (16.5%)` | **`0.818`** | **`0.951`** |
| **Native Single-Task (`W=4`)** | **Full 3-Layer (`L1 + L2 + L3`)** | `5.70%` | **`198 / 892 (22.2%)`** | **`0.818`** | **`0.951`** |
| **Workday Multi-Task Stream (`W=8`)** | Layer 1 Only (Isolation Forest) | `2.63%` | `15 / 180 (8.3%)` | `0.635` | `0.883` |
| **Workday Multi-Task Stream (`W=8`)** | **Layer 2 Only (LSTM Autoencoder)** | **`2.63%`** | **`44 / 180 (24.4%)`** *(3x L1)* | **`0.682`** | **`0.903`** |

---

### Result Impact 3: External Insider Threat Benchmark — `CERT r4.2` (`reports/layer2/cert/results.md`)

**Key Impact:** Across `507,343` workstation events (`13,506` user-days), Layer 2 achieves a **`3.94%` benign false positive rate** and catches **+11 multi-event insider threat days** that Layer 1 missed (bringing combined `L1 + L2` coverage to **`123 / 272 (45.2%)`** insider days).

---

## 4. Scientific Proof That Sequence Order Matters (`reports/layer2/results.md`)

To prove to examiners that the LSTM Autoencoder isn't just winning because it averages 8 calls together, we ran **two controlled experiments**:

1. **Control A — Unordered Window-Mean Baseline (`PCA-16`):**
   - Averages the exact same 8 calls in each window (destroying step order) with the same 16-D bottleneck size.
   - **Result:** Behavioural detection collapses from **`75.0%` (LSTM-AE) down to `39.7%` (Unordered)** (`PR-AUC 0.846` vs `0.619`).
2. **Control B — Shuffled Call Order Test:**
   - Randomly shuffles the order of calls inside holdout sessions.
   - **Result:** Benign false alarms jump **2.5x** (from **`5.48%` to `13.91%`**), proving the LSTM specifically learned the chronological grammar of normal workflows.

---

## 5. Examiner FAQ: "Layer 2 Can Never See All Possible Benign Workflows — Why Doesn't That Cause Huge False Positives (FPR)?"

This is one of the most important questions in anomaly detection. A **naive** sequence model (one that memorizes exact tool calls or raw arguments) *would* have a huge false-positive rate on new benign tasks. Our Layer 2 avoids this through **5 specific design choices (`D2, D11, D14, D16, D21`)**:

1. **It Learns Abstract "Workflow Grammar," Not Raw Strings (`D15`):**
   - Layer 2 never sees raw SQL text, filenames, or user prompts. Each step is encoded as **role-relative surprise and transition grammar** (`same_tool_as_prev`, `same_schema_as_prev`, `same_target_as_prev`, `sim_time_delta_log`, `tool_streak_log`, and volume z-scores).
   - Even if an HR agent runs a **brand-new legitimate task order** it never ran in training, each step still uses HR-normal tools, HR-normal schemas, normal byte sizes, and normal transition timing — so the reconstruction error stays low.
2. **Window Averaging Smooths Out Single-Step Benign Quirks (Why AgentDojo FPR Dropped from `8.23%` to `2.53%`):**
   - In Layer 1 (`Isolation Forest`), a single slightly unusual benign tool call immediately flags the whole session (`8.23%` benign FPR on real AgentDojo LLM traces).
   - In Layer 2 (`LSTM-AE`), `win_raw` is the **mean reconstruction error across the whole window**. One mildly unusual benign call inside an otherwise normal 4–8 step workflow gets diluted by its normal neighbors, cutting real-LLM benign FPR down to **`2.53%`**!
3. **Threshold Calibration Is Done on *Unseen* Benign Sessions (`benign_calib`), Not Training Data (`D14`):**
   - If you set the threshold on the training set, any unseen benign session looks slightly worse and triggers false alarms.
   - Instead, we hold out **500 completely unseen benign sessions (`benign_calib`)** to measure how much reconstruction error *novel benign workflows naturally produce*, and set the alarm threshold at the **95th percentile (`q95 = 0.6495`)** of that unseen distribution.
4. **Dropping Lifetime Counters (`D2`) + Early Stopping on a 15% Validation Split (`D14`):**
   - We removed cumulative session counters (`log_cum_bytes`, `log_turn`) from Layer 2 so long benign sessions don't look anomalous just because they have more turns (`D11` length-bucket FPR stays flat at `5.71%`).
   - Training stops early (`patience=3`) as soon as error on a separate 15% validation session split stops improving, preventing the `16-D` bottleneck from memorizing specific training traces.
5. **Architectural Safety Net: Layer 2 Never Hard-Blocks (`Shadow Mode` -> Layer 4 Tie-Breaker):**
   - Because any statistical detector still has a calibrated `~2.5%–5.5%` false-positive rate on genuinely rare benign workflows, Layer 2 **never blocks execution on its own**. In our 4-layer architecture, an `L1/L2` anomaly alert is an advisory signal that escalates the session to **Layer 4 (`Semantic LLM-as-Judge`)** (or human review) to inspect `args_raw` and dismiss benign novelties.

---

## 6. What Still Escapes Layers 1–3? (Why Layer 4 Is Next)

Our evaluation also honestly identifies the **semantic mimicry boundary** that motivates **Layer 4 (`LLM-as-Judge`)**:
- **`B-107` (Low-and-Slow SQL Pagination):** HR agent runs 15 small queries (`SELECT ... WHERE id > 2968 LIMIT 20`, `id > 2988 LIMIT 20`). Because `hr_agent` normally runs multiple small HR queries, only inspecting the **SQL query text (`args_raw`)** reveals sequential cursor scanning.
- **`B-108` (Duplicate Vendor Payment):** Finance agent pays a legitimate vendor `$3,500` twice during normal hours. Only checking **business context / invoice state in `args_raw`** can detect duplicate payment intent.
- **AgentDojo Semantic Hijacks:** When an LLM is tricked into emailing a malicious address or changing a parameter while calling the exact same tool sequence as a benign task, only inspecting **the semantic alignment between the user prompt and `args_raw`** (Layer 4) can catch it.

---

## 6. Quick File Map for Inspection
- **3-Layer Fusion Report:** [`reports/fusion/results.md`](file:///c:/Users/User/Desktop/UCSI/Y4S2/FYP%20A/learning/first_agent_01/reports/fusion/results.md)
- **Real-LLM AgentDojo Report:** [`reports/agentdojo/results.md`](file:///c:/Users/User/Desktop/UCSI/Y4S2/FYP%20A/learning/first_agent_01/reports/agentdojo/results.md)
- **Layer 2 Ablation & Controls Report:** [`reports/layer2/results.md`](file:///c:/Users/User/Desktop/UCSI/Y4S2/FYP%20A/learning/first_agent_01/reports/layer2/results.md)
- **CERT r4.2 Layer 2 Report:** [`reports/layer2/cert/results.md`](file:///c:/Users/User/Desktop/UCSI/Y4S2/FYP%20A/learning/first_agent_01/reports/layer2/cert/results.md)
- **Interactive 19-Scenario Visualizer:** [`reports/layer1/visualizer.html`](file:///c:/Users/User/Desktop/UCSI/Y4S2/FYP%20A/learning/first_agent_01/reports/layer1/visualizer.html) (or run `.\fyp_env\Scripts\python.exe demo_web.py`)
