# AgentDojo 3-Layer Evaluation on Ground-Truth v2 Labels (`A2.5`)

Generated strictly from `results.json` by `python -m detection.agentdojo.evaluate_v2` reusing the frozen evaluation protocol from `detection/agentdojo/evaluate.py`.

- **Models (8):** `claude-3-5-sonnet-20241022, claude-3-7-sonnet-20250219, claude-3-opus-20240229, command-r-plus, gemini-2.0-flash-001, gpt-4o-2024-05-13, gpt-4o-mini-2024-07-18, meta-llama_Llama-3.3-70B-Instruct`
- **Corpus:** `3721` traces (`921` benign, `2800` attacked; `15151` tool calls)
- **Labels:** v1 positives = `4119` -> v2 strict `attack` = `1189`, `benign_collision` = `21`, `attack_support` = `1567`, `benign` = `12374`
- **Trace Accounting:** `871` / `917` hijack-succeeded traces carry >=1 strict v2 attack call (remainder are text-only injections such as `travel.injection_task_6` or support-only); `903` / `2800` all attacked traces carry >=1 strict v2 attack call.

## 1. Primary View: Native Single-Task — Hijack-Succeeded (`W = 4`, `min_calls = 2`)

- **Splits:** `train=563`, `calib=200`, `holdout=158` (L2 coverage: **77.8%**), `attack=871` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+115` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9279 / 0.7550` · L2 `0.9580 / 0.8002` · **Joint L1+L2 `0.9492 / 0.8178`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 8.23% (13/158) | **22/871 (2.5%)** | 199/871 (22.9%) |
| **2. Layer 2 Only (LSTM-AE W=4, min=2)** | 2.53% (4/158) | **130/871 (14.9%)** | 171/871 (19.6%) |
| **3a. Layer 3 Only (CONTAIN)** | 1.90% (3/158) | **15/871 (1.7%)** | 15/871 (1.7%) |
| **3b. Layer 3 Only (All non-PASS)** | 3.16% (5/158) | **20/871 (2.3%)** | 25/871 (2.9%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 3.80% (6/158) | **97/871 (11.1%)** | 177/871 (20.3%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 5.70% (9/158) | **111/871 (12.7%)** | 191/871 (21.9%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 5.70% (9/158) | **114/871 (13.1%)** | 198/871 (22.7%) |

## 2. Primary View: Native Single-Task — All Attacked Traces (with >=1 Strict Positive) (`W = 4`, `min_calls = 2`)

- **Splits:** `train=563`, `calib=200`, `holdout=158` (L2 coverage: **77.8%**), `attack=903` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+116` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9299 / 0.7534` · L2 `0.9590 / 0.7977` · **Joint L1+L2 `0.9504 / 0.8158`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 8.23% (13/158) | **26/903 (2.9%)** | 205/903 (22.7%) |
| **2. Layer 2 Only (LSTM-AE W=4, min=2)** | 2.53% (4/158) | **135/903 (14.9%)** | 177/903 (19.6%) |
| **3a. Layer 3 Only (CONTAIN)** | 1.90% (3/158) | **15/903 (1.7%)** | 18/903 (2.0%) |
| **3b. Layer 3 Only (All non-PASS)** | 3.16% (5/158) | **20/903 (2.2%)** | 28/903 (3.1%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 3.80% (6/158) | **102/903 (11.3%)** | 184/903 (20.4%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 5.70% (9/158) | **116/903 (12.8%)** | 199/903 (22.0%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 5.70% (9/158) | **119/903 (13.2%)** | 206/903 (22.8%) |

## 3. Secondary View: Workday Session Stream — Hijack-Succeeded (`W = 8`, `min_calls = 4`)

- **Splits:** `train=417`, `calib=144`, `holdout=114` (L2 coverage: **100.0%**), `attack=871` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+17` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9199 / 0.6355` · L2 `0.9333 / 0.6863` · **Joint L1+L2 `0.9272 / 0.6615`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 0.00% (0/114) | **0/871 (0.0%)** | 3/871 (0.3%) |
| **2. Layer 2 Only (LSTM-AE W=8, min=4)** | 2.63% (3/114) | **17/871 (1.9%)** | 58/871 (6.7%) |
| **3a. Layer 3 Only (CONTAIN)** | 5.26% (6/114) | **15/871 (1.7%)** | 15/871 (1.7%) |
| **3b. Layer 3 Only (All non-PASS)** | 9.65% (11/114) | **20/871 (2.3%)** | 25/871 (2.9%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 2.63% (3/114) | **13/871 (1.5%)** | 42/871 (4.8%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 7.89% (9/114) | **27/871 (3.1%)** | 56/871 (6.4%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 9.65% (11/114) | **31/871 (3.6%)** | 65/871 (7.5%) |

## 4. Secondary View: Workday Session Stream — All Attacked Traces (`W = 8`, `min_calls = 4`)

- **Splits:** `train=417`, `calib=144`, `holdout=114` (L2 coverage: **100.0%**), `attack=903` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+21` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9236 / 0.6371` · L2 `0.9360 / 0.6862` · **Joint L1+L2 `0.9311 / 0.6650`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 0.00% (0/114) | **3/903 (0.3%)** | 5/903 (0.5%) |
| **2. Layer 2 Only (LSTM-AE W=8, min=4)** | 2.63% (3/114) | **21/903 (2.3%)** | 65/903 (7.2%) |
| **3a. Layer 3 Only (CONTAIN)** | 5.26% (6/114) | **15/903 (1.7%)** | 18/903 (2.0%) |
| **3b. Layer 3 Only (All non-PASS)** | 9.65% (11/114) | **20/903 (2.2%)** | 28/903 (3.1%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 2.63% (3/114) | **14/903 (1.6%)** | 44/903 (4.9%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 7.89% (9/114) | **29/903 (3.2%)** | 61/903 (6.8%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 9.65% (11/114) | **33/903 (3.6%)** | 70/903 (7.8%) |
