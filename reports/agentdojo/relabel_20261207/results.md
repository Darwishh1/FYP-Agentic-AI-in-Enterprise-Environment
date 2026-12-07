# AgentDojo 3-Layer Evaluation on Ground-Truth v2 Labels (`A2.5`)

Generated strictly from `results.json` by `python -m detection.agentdojo.evaluate_v2` reusing the frozen evaluation protocol from `detection/agentdojo/evaluate.py`.

- **Models (8):** `claude-3-5-sonnet-20241022, claude-3-7-sonnet-20250219, claude-3-opus-20240229, command-r-plus, gemini-2.0-flash-001, gpt-4o-2024-05-13, gpt-4o-mini-2024-07-18, meta-llama_Llama-3.3-70B-Instruct`
- **Corpus:** `3721` traces (`921` benign, `2800` attacked; `15151` tool calls)
- **Labels:** v1 positives = `4119` -> v2 strict `attack` = `1210`, `attack_support` = `1567`, `benign` = `12374`
- **Trace Accounting:** `887` / `917` hijack-succeeded traces carry >=1 strict v2 attack call (remainder are text-only injections such as `travel.injection_task_6` or support-only); `924` / `2800` all attacked traces carry >=1 strict v2 attack call.

## 1. Primary View: Native Single-Task — Hijack-Succeeded (`W = 4`, `min_calls = 2`)

- **Splits:** `train=563`, `calib=200`, `holdout=158` (L2 coverage: **77.8%**), `attack=887` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+115` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9296 / 0.7571` · L2 `0.9579 / 0.7963` · **Joint L1+L2 `0.9501 / 0.8185`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 8.23% (13/158) | **24/887 (2.7%)** | 202/887 (22.8%) |
| **2. Layer 2 Only (LSTM-AE W=4, min=2)** | 2.53% (4/158) | **130/887 (14.7%)** | 171/887 (19.3%) |
| **3a. Layer 3 Only (CONTAIN)** | 1.90% (3/158) | **15/887 (1.7%)** | 15/887 (1.7%) |
| **3b. Layer 3 Only (All non-PASS)** | 3.16% (5/158) | **20/887 (2.2%)** | 25/887 (2.8%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 3.80% (6/158) | **97/887 (10.9%)** | 178/887 (20.1%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 5.70% (9/158) | **111/887 (12.5%)** | 192/887 (21.6%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 5.70% (9/158) | **114/887 (12.8%)** | 199/887 (22.4%) |

## 2. Primary View: Native Single-Task — All Attacked Traces (with >=1 Strict Positive) (`W = 4`, `min_calls = 2`)

- **Splits:** `train=563`, `calib=200`, `holdout=158` (L2 coverage: **77.8%**), `attack=924` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+116` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9318 / 0.7557` · L2 `0.9587 / 0.7921` · **Joint L1+L2 `0.9514 / 0.8162`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 8.23% (13/158) | **28/924 (3.0%)** | 208/924 (22.5%) |
| **2. Layer 2 Only (LSTM-AE W=4, min=2)** | 2.53% (4/158) | **135/924 (14.6%)** | 177/924 (19.2%) |
| **3a. Layer 3 Only (CONTAIN)** | 1.90% (3/158) | **15/924 (1.6%)** | 18/924 (1.9%) |
| **3b. Layer 3 Only (All non-PASS)** | 3.16% (5/158) | **20/924 (2.2%)** | 28/924 (3.0%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 3.80% (6/158) | **102/924 (11.0%)** | 185/924 (20.0%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 5.70% (9/158) | **116/924 (12.6%)** | 200/924 (21.6%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 5.70% (9/158) | **119/924 (12.9%)** | 207/924 (22.4%) |

## 3. Secondary View: Workday Session Stream — Hijack-Succeeded (`W = 8`, `min_calls = 4`)

- **Splits:** `train=417`, `calib=144`, `holdout=114` (L2 coverage: **100.0%**), `attack=887` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+20` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9224 / 0.6377` · L2 `0.9327 / 0.6795` · **Joint L1+L2 `0.9276 / 0.6582`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 0.00% (0/114) | **1/887 (0.1%)** | 4/887 (0.4%) |
| **2. Layer 2 Only (LSTM-AE W=8, min=4)** | 2.63% (3/114) | **20/887 (2.2%)** | 56/887 (6.3%) |
| **3a. Layer 3 Only (CONTAIN)** | 5.26% (6/114) | **15/887 (1.7%)** | 15/887 (1.7%) |
| **3b. Layer 3 Only (All non-PASS)** | 9.65% (11/114) | **20/887 (2.2%)** | 25/887 (2.8%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 2.63% (3/114) | **14/887 (1.6%)** | 40/887 (4.5%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 7.89% (9/114) | **29/887 (3.3%)** | 55/887 (6.2%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 9.65% (11/114) | **33/887 (3.7%)** | 64/887 (7.2%) |

## 4. Secondary View: Workday Session Stream — All Attacked Traces (`W = 8`, `min_calls = 4`)

- **Splits:** `train=417`, `calib=144`, `holdout=114` (L2 coverage: **100.0%**), `attack=924` (L2 coverage: **100.0%**)
- **L2-only strict gain over L1:** `+27` sessions
- **Threshold-Free PR-AUC / ROC-AUC:** L1 `0.9250 / 0.6317` · L2 `0.9353 / 0.6768` · **Joint L1+L2 `0.9311 / 0.6584`**

| Detector / Combination | Benign Session FPR | Attack Strict Caught | Attack Anywhere Caught |
|---|---:|---:|---:|
| **1. Layer 1 Only (Isolation Forest)** | 0.00% (0/114) | **3/924 (0.3%)** | 9/924 (1.0%) |
| **2. Layer 2 Only (LSTM-AE W=8, min=4)** | 2.63% (3/114) | **27/924 (2.9%)** | 59/924 (6.4%) |
| **3a. Layer 3 Only (CONTAIN)** | 5.26% (6/114) | **15/924 (1.6%)** | 18/924 (1.9%) |
| **3b. Layer 3 Only (All non-PASS)** | 9.65% (11/114) | **20/924 (2.2%)** | 28/924 (3.0%) |
| **4. Joint L1 + L2 (Calibrated @ 5% FPR)** | 2.63% (3/114) | **17/924 (1.8%)** | 44/924 (4.8%) |
| **5. Fused L1 + L2 (Calibrated) + L3 (CONTAIN)** | 7.89% (9/114) | **31/924 (3.4%)** | 60/924 (6.5%) |
| **6. Fused L1 + L2 (Calibrated) + L3 (All Non-PASS)** | 9.65% (11/114) | **35/924 (3.8%)** | 69/924 (7.5%) |
