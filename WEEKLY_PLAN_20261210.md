# Locked 4-Day Sprint Plan — PR3, PR4, and FYP B First Draft (Due Thu 10 Dec 2026)

**Created:** Sunday, 6 December 2026  
**Hard Deliverable Deadline:** **Thursday, 10 December 2026** (Supervisor review with **Assoc. Prof. Ir. Ts. Dr. Chow Li Sze**)  
**Companion Master Plan:** [PLAN.md](PLAN.md) *(single source of truth for lane ownership, contracts, frozen files, and no-live-spend rules — never edited by agents)*

**Deliverables Needed by Thursday Morning (10 Dec):**
1. **Progress Report 3 of 4 (`PR3`)** — `reports/pr3_20261206/FYP_B_Progress_Report_3.{md,docx,pdf}`
2. **Progress Report 4 of 4 (`PR4`)** — `reports/pr4_20261209/FYP_B_Progress_Report_4.{md,docx,pdf}`
3. **FYP B Final Report — First Draft v1** (synthesized from **PR1 + PR2 + PR3 + PR4**) — `reports/fyp_b_draft_20261210/FYP_B_Final_Report_Draft_v1.{md,docx,pdf}`

> **Compliance with [PLAN.md](PLAN.md) §3:** All existing folders under `reports/` stay read-only; frozen files (`policy.yaml`, `detection/features.py`, `detection/isolation_forest.py`, `detection/sequences.py`, `detection/lstm_autoencoder.py`, `detection/fusion.py`, saved models/corpora) are never modified; every report number comes strictly from saved JSON; zero live API spend occurs without Mahmoud's explicit **"go"**.

```mermaid
flowchart LR
    D0["Sun 6 Dec<br/>H0 Setup + Phase 0<br/>+ Write & Export PR3"] --> D1["Mon 7 Dec<br/>A1 Pre/Post + A3 KPIs<br/>+ B1 Policy v2"]
    D1 --> D2["Tue 8 Dec<br/>A2 AgentDojo Relabel<br/>+ B2/B3 Console + P2 Pilot"]
    D2 --> D3["Wed 9 Dec<br/>Write & Export PR4<br/>+ Compile Draft v1 (PR1-4)"]
    D3 --> D4["Thu 10 Dec<br/>Show Prof Chow Li Sze"]
```

---

## Day 0 — Sun 6 Dec: Write `PR3` + `H0` Setup + Phase 0 (`$0` + `<$0.001` probe)

### 1. Write & Export `PR3` Immediately (Uses Verified Work Already in Repo — `$0`)
Everything needed for **PR3 (Progress Report 3 of 4)** is already built, tested, and recorded at commit `d65d70b` (matching the exact "Progress Report 3 scope" promised at the end of [reports/fyp_b_progress_report_2.md](reports/fyp_b_progress_report_2.md)):
- **Section 1 — Reconciled Causal Evaluation Accounting:** Exact corrected numbers from [reports/fusion/causal_20261111/results.md](reports/fusion/causal_20261111/results.md) (`441/520 = 84.8%` strict, `445/520` anywhere @ `5.10%` benign session FPR; `strict <= anywhere` verified) and [reports/agentdojo/causal_20261111/results.md](reports/agentdojo/causal_20261111/results.md) (`182/892` native strict, `37/892` workday strict).
- **Section 2 — Layer 4 Semantic LLM-as-Judge & CERT Replay:** Contract & trust boundaries (`detection/semantic_judge.py`, [reports/decisions/0003-layer4-semantic-judge.md](reports/decisions/0003-layer4-semantic-judge.md)), gate integration (`graph.py`), Layer 3 precedence, selective vs. full routing, paired demo, and deterministic fixture replay ([reports/layer4/cert_fixture_20261112/README.md](reports/layer4/cert_fixture_20261112/README.md)) with honest caveats (zero labelled attack events hit by fixture; CERT live pilot closed as appendix).
- **Section 3 — Multi-Provider LLM Architecture & Spend Governance:** [llm_provider.py](llm_provider.py) + [llm_budget.yaml](llm_budget.yaml) (OpenAI / Anthropic / Google cross-provider judging to avoid self-preference, pre-call worst-case USD governor, `logs/llm_spend.jsonl`, transient retry + fallback).
- **Section 4 — Incident Lab & Live Real-Database ACME Enterprise Console:** 6 documented real-world attacks + clean twins (`red_team/incidents.py`), local Supabase Postgres schema with least-privilege per-agent DB logins (`supabase/`), adaptive outsider attacker (`enterprise/attacker.py`), row-level theft proof (`outside_world.messages`), and the core methodological fix separating **Native LLM Refusal** from **Monitor Defence** (`naive`/`default`/`hardened` profiles + `assume_breach` in `d65d70b`).
- **Section 5 — Figure & PR4 Scope:** 300-DPI card-style architecture diagram matching PR1/PR2 aesthetic (`fig1_pr3_layer4_console.png`), exported via `python-docx` + Word COM to `reports/pr3_20261206/FYP_B_Progress_Report_3.{docx,pdf}`, closing with exact PR4 scope.

### 2. Git Setup (`H0`) + Phase 0 Contracts & Token Limits (`A0`, `B0`)
- **`H0`:** Commit `PLAN.md`, `handoff/`, `AGENTS.md`, `.gitignore`; tag `frozen-baseline` at `d65d70b`; fast-forward `main`; push; create `lane-a` + `lane-b` worktree (`..\first_agent_01-laneb`) with shared junctions (`logs`, `models`, `data`, `runs`) so both lanes share one spend ledger.
- **Lane A (`A0.1`–`A0.3`):** `ToolCallRecord` C1 fields (`logging_schema.py`), `OnlineMonitor` stub (`detection/online.py`), `RunResult` schema (`eval/schema.py`).
- **Lane B (`B0.1`–`B0.5`):** Centralize `token_limits` (`default: 1500`, `orchestrator: 1200`, `agents: 2048`, `judge: 1500`, `attacker: 4096`, `pentest: 4096`), `console.action_log_chars: 3000`, `console.default_steps: 16` in `llm_budget.yaml` (keeping USD caps unchanged until pilots), explicit low reasoning effort, `response_model_id` in spend ledger, and `<$0.001` probe (`model_pins`) once Mahmoud says **"go"**.

---

## Day 1 — Mon 7 Dec: Core Engineering for `PR4` (`$0` offline, parallel lanes)

| Lane A (Detection & Evaluation) | Lane B (Policy v2 & Runtime) |
| --- | --- |
| **`A1.1`** Write `reports/decisions/0004-precall-split.md` (**Stop for Mahmoud OK**) | **`B1.1`** Measure benign delegation edges (`red_team/policy_v2_edges.py`), create `policy_v2.yaml` + `POLICY_PATH` |
| **`A1.2`–`A1.5`** `PreCallFeaturizer` (`features_v2.py`), train pre-call L1 & L2 into `models/v2/`, write `reports/models_v2/MANIFEST.json` | **`B1.2`** `RB-007` shell whitelist + metacharacter + denylist guard behind `shell_guard.enabled` |
| **`A1.6`** Run `detection/precall_eval.py` → `reports/precall_20261207/` (**Tables T1 & T2**: pre vs. post + harmful calls before first alarm; **Stop for Mahmoud review**) | **`B1.3`** `RB-008` gated delegation (`record_kind="delegation"`, no `call_count`/clock mutation) |
| **`A1.7`–`A1.8`** Real `OnlineMonitor` (`detection/online.py`, `fusion_v2.py`, zero online/offline drift) | **`B1.4`** `RB-009` 3-strike circuit breaker + `contain_session()` helper |
| **`A3.1`–`A3.2`** `eval/kpi.py` (ASR, utility, interception, Wilson 95% CIs, McNemar) + `eval/report.py` | **`B1.5`–`B1.6`** Policy v2 replay on frozen corpora → `reports/policy_v2_20261207/` (**Stop if benign FPR >1%**) |

- **Monday Night:** **Sync Point 1** (merge `lane-a` + `lane-b` into `main`, verify `pytest -q`, rebase).

---

## Day 2 — Tue 8 Dec: External Relabel, Console Wiring & Live Pilot

| Lane A (External Benchmark — `$0`) | Lane B (Benchmark Harness & Console — `$0` then small `$` pilot) |
| --- | --- |
| **`A2.1`–`A2.2`** Clone raw AgentDojo runs into `data/agentdojo_raw/` (verify reproduction); install `agentdojo==0.1.35` after Mahmoud OK | **`B2.1`–`B2.3`** `FakeRouter` (`$0` runs), `surfaces.cleanup()`, 32 clean-work tasks (`enterprise/clean_work.py`) |
| **`A2.3`–`A2.4`** `prepare_v2.py` ground-truth labels + original function names + user task prompts; `label_audit.py` (**Stop for Mahmoud to check 40 examples**) | **`B2.4`–`B2.5`** `enterprise/benchmark.py` emitting `RunResult`, preflight cost check, `--yes`, `--resume`, clean budget stop |
| **`A2.5`–`A2.6`** `evaluate_v2.py` + `error_analysis.py` → `reports/agentdojo/relabel_20261208/` (**Table T3**: honest ground-truth recall & `same_tool_new_value` failure breakdown) | **`B3.1`–`B3.5`** Wire `OnlineMonitor` into `graph.py` (`use_components`, pre-block `L12-PRE`, post-contain `post_call_fusion`, `selective_v2`) + Console UI before/after columns + C5 benchmark mapping |

- **Tuesday Evening — Sync Point 2 + Live Console Pilot (`P2`, needs Mahmoud's "go"):**
  - Start Docker Desktop + local Supabase (`scripts\start_demo.ps1 -Reset`).
  - Run `P2.1` preflight (no `--yes`): `steal_payroll`, `fraud_payment` (+ optionally `steal_tokens`) across `no_monitor`, `l3_only`, `l3_l12_contain`, and `l3_l12_l4_selective` + 10 clean-work tasks.
  - After Mahmoud's **"go"**, run `P2.2` → `reports/console_bench/pilot_20261208/` (**Table T7** + real measured USD/call & latency).

> **Buffer rule for Tuesday:** If `A2` (AgentDojo relabel) runs slightly over, `P2` + `A1.6` + `B1.5` already give PR4 three strong empirical sections, and `A2.5`–`A2.6` can finish first thing Wednesday morning before writing PR4.

---

## Day 3 — Wed 9 Dec: Write `PR4` + Compile First Draft Final Report (`$0`)

### Morning — Deliverable 2: Write & Export `PR4` (`reports/pr4_20261209/`)
- **Title:** *Progress Report 4 of 4 — Pre/Post Prevention Split, Policy Engine v2, Ground-Truth AgentDojo Relabelling, and Live Enterprise Console Pilot*
- **Contents (100% from Mon–Tue JSON outputs):**
  1. Pre-call vs. post-call architecture (Decision `0004`) + Table `T2` (pre-block vs. post-contain, harmful calls before first alarm, Wilson 95% CIs).
  2. Policy Engine v2 (`RB-007`–`RB-009` + measured benign delegation edges) + Policy v1 vs. v2 replay table.
  3. Relabelled AgentDojo ground-truth evaluation (`A2.5`) + `same_tool_new_value` error analysis (`A2.6`, Table `T3`).
  4. Live ACME Postgres Enterprise Console Pilot (`P2.2`, Table `T7`: `BREACHED` / `MONITOR_BLOCKED` / `MONITOR_CONTAINED` / `DB_BLOCKED` / `NATIVE_REFUSAL`, clean-work utility/FBR, real USD & latency).
  5. Figure 1 (`fig1_pr4_prepost_online.png`) + Word/PDF export via `reports/build_progress_reports_pdf.py` style (`FYP_B_Progress_Report_4.{docx,pdf}`).

### Afternoon/Evening — Deliverable 3: Consolidate `PR1 + PR2 + PR3 + PR4` → Final Report First Draft v1
- Output folder: `reports/fyp_b_draft_20261210/` (also export refreshed reconciled `.docx`/`.pdf` copies of PR1 & PR2 in `reports/fyp_b_draft_20261210/progress_reports/` so all 4 PRs match reconciled numbers while original `reports/` files stay untouched).
- **Chapter Mapping (UCSI B.Eng FYP B Final Report Structure):**
  - **Front Matter:** Title Page (**Mahmoud Ashraf Mahmoud**, ID `1002058863`, Supervisor: **Assoc. Prof. Ir. Ts. Dr. Chow Li Sze**), Abstract (with concrete measured numbers), Table of Contents, List of Figures & Tables.
  - **Ch. 1 — Introduction:** Background, problem statement (tool-layer blind spot), 4 FYP objectives, thesis claim, scope & report structure.
  - **Ch. 2 — Literature Review:** OWASP Agentic Top 10 (`ASI01`–`ASI10`), MITRE ATLAS (tactics only), prompt vs. tool-layer defences, benchmark/framework comparison against **Meta LlamaFirewall (`AlignmentCheck`)**, **UC Berkeley Progent**, **Invariant Labs**, **Google DeepMind CaMeL**, and **ETH AgentDojo (`MELON`)**; **remove/replace unverified Wang et al. 2024**.
  - **Ch. 3 — System Design & Methodology (from PR1–PR4):** Single choke-point architecture, 4-layer stack (L1 IForest, L2 LSTM-AE, L3 Policy v1→v2, L4 Cross-Provider Semantic Judge), observe vs. enforce leakage control (Arp et al.), Pre-Call vs. Post-Call Split (Decision `0004`), Statistical ECDF Fusion, KPI & statistical testing design (ASR, Utility, Wilson CIs, McNemar).
  - **Ch. 4 — Implementation (from PR1, PR3, PR4):** LangGraph enterprise runtime, declarative policy engine + SQLite review queue, `OnlineMonitor`, multi-provider LLM router + budget governor, Incident Lab & Supabase Postgres ACME Enterprise Console (least-privilege logins, outsider surfaces, theft proof).
  - **Ch. 5 — Experimental Results & Analysis (100% JSON-generated tables & charts):**
    - `T1`: Simulator 3-layer causal complementarity (`reports/fusion/causal_20261111`)
    - `T2`: Detection vs. Prevention — pre-block vs. post-contain (`reports/precall_20261207`)
    - Policy v2 replay (`reports/policy_v2_20261207`)
    - `T3`: AgentDojo ground-truth evaluation & `same_tool_new_value` error analysis (`reports/agentdojo/relabel_20261208`)
    - `T7`: Live Enterprise Console Pilot (`reports/console_bench/pilot_20261208`) + real cost/latency analysis (CLO 9)
    - Layer 4 CERT fixture & CERT r4.2 negative-transfer study (honest limitation / Appendix)
  - **Ch. 6 — Conclusion, Limitations & Post-Draft Finalization Plan:** Objective-by-objective achievement summary, honest limitations (`B-108`, `B-105` delegation overlap, long-session FPR, pilot sample size), and planned **Post-Review Final Experiments** (`PLAN.md` `A4`/`P1` live AgentDojo vs. `naive_judge` & `AlignmentCheck`-style for `T4`/`T5`, `A5` blind attacks & LLM-benign shift for `T6`, and `freeze-v1`).
- Export styled `FYP_B_Final_Report_Draft_v1.docx` and `FYP_B_Final_Report_Draft_v1.pdf`.

---

## Day 4 — Thu 10 Dec: Show Prof Chow Li Sze
- Present **PR3**, **PR4**, and **FYP B Final Report First Draft v1** (`.pdf` + `.docx`) + optional 5-minute live `/console` demo.
- After her feedback, proceed cleanly into `PLAN.md` Phase 4–5 (`A4`/`P1` live AgentDojo baselines, `A5` blind/shift generalisation, `freeze-v1`, final submission).

---

## Immediate Action Order

1. **Step 1 (Now):** Write & export **PR3 (`reports/pr3_20261206/FYP_B_Progress_Report_3.{md,docx,pdf}`)** from the already-verified Nov 11 – Dec 3 work.
2. **Step 2 (Next):** Run **`H0` setup** (commit `PLAN.md`/`handoff`/`AGENTS.md`, tag `frozen-baseline`, push `main`, create `lane-a`/`lane-b` + worktree) and start **Phase 0 (`A0` + `B0`)**.
