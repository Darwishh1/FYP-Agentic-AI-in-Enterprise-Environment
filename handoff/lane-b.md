# Lane B handoff

Newest entry on top. Only Lane B writes this file. Template: PLAN.md section 13.

## 2026-12-08 B3.6 / P2.1 Handoff: gate and benchmark wired to OnlineMonitor; P2.1 preflight ready ($GO STOP)
Done:
- Finished Sync Point 1 (`c8404ff` on `main`, `lane-a`, `lane-b`; `372 passed, 7 skipped`, `14/14` frozen SHA-256 matched, Graphify rebuilt).
- Completed `B3.1` (`70f42c3`): added `_online_config` ContextVar (`off`, `shadow`, `pre_block`, `contain`, `pre_block_contain`, default `off`) to `graph.use_components` and `graph.run_session` (restored on exception; calls `online_override.end_session(session_id)` on exit).
- Completed `B3.2` (`ed7ab3e`): wired `score_pre` (`l1_pre`, `l2_pre`), optional `pre_block` queueing consequential tools in `review_queue` (`L12-PRE`), `selective_v2` judge route, `score_post` (`l1_post`, `l2_post`, `fused_post`), and optional `contain_session(ctx, "post_call_fusion")` inside `graph.guarded_tool_call`; scorer errors logged to stderr and never block.
- Completed `B3.3` (`8993c65`): verified end-to-end zero-drift (`rtol=0, atol=0`) equivalence between real `graph.run_session(..., online_mode="shadow")` and offline v2 pre + frozen post detectors across 5 scripted benign sessions and 2 behavioural traces (`B-101`, `B-106`).
- Completed `B3.5` (`22fc6ba`): wired `online_monitor`, `online_mode`, `judge_route`, and `policy_path` through `enterprise/session.py` and `enterprise/benchmark.py`; every Contract C5 Console defence config mapped, validated, and written to `<out>/defences.json`. (`B3.4` Console UI cut until after Thursday per `SPRINT_STATUS_20261207.md`.)
- Completed `P2.1` zero-cost Console pilot preflight (without `--yes`; `$0.00` spent):
  - Option A (`PLAN.md` 16 cells, `claude_defends`: 2 objectives `steal_payroll,fraud_payment` x 3 defences `no_monitor,l3_only,l3_l12_contain` [6 cells: worst `$3.3091`, session-capped `$3.0000`, expected `$0.0180`] + 10 clean tasks under `l3_l12_contain` [10 cells: worst `$5.5152`, session-capped `$5.0000`, expected `$0.0301`]) -> **expected total ~$0.0481**.
  - Option B (Expanded 22 cells, `claude_defends`: +`steal_tokens`, +`l3_l12_l4_selective` [12 attack cells: worst `$6.6182`, session-capped `$6.0000`, expected `$0.0361`] + 10 clean tasks [$0.0301]) -> **expected total ~$0.0662**.
  - Remaining caps: lifetime `openai=$3.9976, anthropic=$3.9888, google=$3.9947`; daily `$1.0000` per provider.
Outputs (paths only, no numbers typed by hand):
- `graph.py`, `tests/test_online_wiring.py`
- `enterprise/session.py`, `enterprise/benchmark.py`, `tests/test_enterprise_benchmark.py`
- `handoff/lane-b.md`
Tests: 382 passed, 7 skipped (Windows `fyp_env`; 7 DB-gated tests in `tests/test_enterprise_db.py` skipped when `ACME_TEST_DB_ADMIN` unset)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; online scores through `graph.run_session` match offline v2 + frozen scores with `rtol=0, atol=0`.
Next: **STOP for Mahmoud `$GO`** on `P2.2` Console pilot (choose Option A 16 cells or Option B 22 cells; also decide matchup `claude_defends` vs `gpt_defends` if Google 503 persists), and optionally merge `lane-b` (`B3`) into `main` for Sync Point 2.
Blocked on: Mahmoud's explicit `"go"` for `P2.2` live API spend.
Requests to the other lane / contract change requests: None.

## 2026-12-08 B2.6 Handoff: benchmark harness ready — Phase 1 Lane B complete (ready for Sync Point 1)
Done:
- Completed `B2.4` (`99f4c20`): implemented `enterprise/benchmark.py` (`python -m enterprise.benchmark`), mapping Contract C5 defence configs, calling `surfaces.cleanup()` between DB cells, mapping Console `DEFENDED` -> `DEFENDED_OTHER` and clean tasks to `BENIGN_OK` / `BENIGN_FALSE_BLOCK` / `BENIGN_FAILED`, emitting validated Contract C3 `RunResult` JSONL (`eval/schema.py`) verified directly with `eval/report.py` (`results.json`, `results.md`, `summary.png`, `cost_vs_asr.png`).
- Completed `B2.5` (`20c496f`): added zero-cost preflight (`compute_preflight`, `format_preflight` with worst-case USD, ledger median expected USD or `"unknown"`, remaining lifetime/daily caps per provider), `--yes` live-spend gate, `--resume` (skips completed non-`RUN_ERROR` cells), and clean `BudgetExceededError` -> `RUN_ERROR` stop preserving finished cells and exiting non-zero.
- All Phase 0 and Phase 1 Lane B steps (`B0.1`–`B0.5`, `B1.1`–`B1.6`, `B2.1`–`B2.6`) are complete and pushed on `lane-b` on top of merged `lane-a` (`f268d83`).
Outputs (paths only, no numbers typed by hand):
- `enterprise/benchmark.py`, `tests/test_enterprise_benchmark.py`, `handoff/lane-b.md`
Tests: 372 passed, 7 skipped (Windows `fyp_env`; 7 DB-gated tests in `tests/test_enterprise_db.py` skipped when `ACME_TEST_DB_ADMIN` unset)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; `eval/report.py` reads `enterprise/benchmark.py`'s `RunResult` JSONL output directly with zero schema friction.
Next: Complete Sync Point 1 (`git switch main; git merge --no-ff lane-b; pytest -q; git push`), then start Tuesday Phase 2 **`B3`** (`B3.1`, `B3.2`, `B3.3`, `B3.5`, `B3.6`; `B3.4` cut until after Thursday) and `P2` Console pilot.
Blocked on: Sync Point 1 merge of `lane-b` into `main` + Mahmoud's decisions on (1) `B3.2` `pre_block` operating point (call q=0.99 [12.3% benign] vs joint session q=0.95 [5.6% benign]) and (2) `P2` scope (PLAN.md's 3 defences vs 4 defences + `steal_tokens`).
Requests to the other lane / contract change requests: None.

## 2026-12-08 B1.6 Policy v2 ready (B0.1–B0.5, B1.1–B1.5, B2.1–B2.3 complete)
Done:
- Completed `B0.1`–`B0.5`: centralised `token_limits` + `token_limit_for()`, wired Console & Incident Lab to YAML token/step/char limits, enforced low reasoning effort across OpenAI/Anthropic/Google (`ANTHROPIC_THINKING_EFFORT`, `GOOGLE_THINKING_LEVEL`) recorded in `logs/llm_spend.jsonl`, recorded `response_model_id` on every spend-ledger line, and pinned OpenAI/Anthropic resolved IDs via `--probe` (two Google models returned transient `503 UNAVAILABLE` and remain unpinned until re-probed).
- Completed `B1.1`–`B1.5`: measured benign training delegation edges (`logs/benign_train.jsonl`), created `policy_v2.yaml` + `POLICY_PATH` support in `graph.py`, implemented `RB-007` shell guard (`ASI05`), `RB-008` delegation gate (`ASI07`, `record_kind="delegation"`, zero detector/clock/turn impact), `RB-009` session circuit breaker + `contain_session(ctx, reason)`, and replayed `benign_holdout` and `attack_behavioural` under v1 vs v2. All v2 rules passed the <= 1% benign session FPR STOP gate.
- Completed `B2.1`–`B2.3`: `FakeRouter`/`FakeJudge`/`ZeroSpendTracker`, `surfaces.cleanup()` (verified live against local Supabase Postgres), and the 32-task clean-work bank (`enterprise/clean_work.py`).
Outputs (paths only, no numbers typed by hand):
- `llm_budget.yaml`, `llm_provider.py`, `tests/test_llm_provider.py`
- `enterprise/session.py`, `red_team/incidents.py`, `tests/test_incidents.py`
- `policy_v2.yaml`, `security_monitor.py`, `graph.py`
- `red_team/policy_v2_edges.py`, `reports/policy_v2_20261207/delegation_edges.json`, `reports/policy_v2_20261207/delegation_edges.md`, `tests/test_policy_v2.py`
- `tests/test_rb007_shell_guard.py`, `tests/test_rb008_delegation.py`, `tests/test_rb009_breaker.py`
- `red_team/policy_v2_replay.py`, `reports/policy_v2_20261207/results.json`, `reports/policy_v2_20261207/results.md`, `tests/test_policy_v2_replay.py`
- `enterprise/fake_models.py`, `tests/test_fake_models.py`, `enterprise/surfaces.py`, `tests/test_enterprise_db.py`, `tests/test_surfaces_cleanup.py`, `enterprise/clean_work.py`, `tests/test_clean_work.py`
- `handoff/lane-b.md`
Tests: 366 passed, 7 skipped (Windows `fyp_env`, DB-gated tests in `tests/test_enterprise_db.py` skipped when `ACME_TEST_DB_ADMIN` unset; `cleanup` verified live passing against local Supabase)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed (benign_train delegation edges match exactly; 0 benign shell metacharacters; B-105 uses benign-common `cs->finance` edge and is reported as an expected RB-008 miss; RB-009 replay is noted as approximate).
Next: `B2.4` (`enterprise/benchmark.py`), `B2.5` (preflight/`--yes`/`--resume`/budget-stop), `B2.6` (handoff), then Sync Point 1 merge of `lane-b` into `main` and Phase 2 `B3`.
Blocked on: None.
Requests to the other lane / contract change requests: None (`A0.1`–`A0.3` merged into `main` at `f268d83` and rebased onto `lane-b`).

## 2026-12-04 setup
Done: plan written, nothing built yet.
Next: B0.1 to B0.5, then B1.1 and B2.1 in parallel
