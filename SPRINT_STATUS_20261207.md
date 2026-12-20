# FYP B Sprint Status and Revised Plan (Mon 7 Dec 2026)

**Status as of:** Mon 7 Dec 2026, 18:25. Lane A: all Phase 1 steps done and pushed (`lane-a` at `bcf1a7f`), including A2.5 to A2.7 and the `[A2.3-fix]` label correction; A4.0, A4.2, A4.3 were started early and are now halted until Sync 1. Waiting on Mahmoud's A2.4 audit. Lane B: not started.
**Hard deliverable:** Thu 10 Dec 2026, review with Assoc. Prof. Ir. Ts. Dr. Chow Li Sze
**Deliverables:** PR3, PR4, FYP B Final Report Draft v1 (`.md`, `.docx`, `.pdf` each)
**Source of truth for rules, contracts and step details:** `PLAN.md` (never edited by agents). This file only tracks status and the revised schedule on top of `WEEKLY_PLAN_20261210.md`.

**Visual trackers (same 55-task list as this file):**
- Sprint Board (Whiteboard): https://claude.ai/artifact/Uq8cXvEXHFAUnnSetscVXz
- Sprint Tracker (Data dashboard): https://claude.ai/artifact/AvAvUqm3veeWuGVpcPoDyQ

Verdict key used below: **OK** fine as written, **TWEAK** needs a small change, **FIX** needs a real fix or a cut. Gate key: **STOP** an agent waits for Mahmoud, **$GO** live spend that needs Mahmoud's "go".

---

## 1. Done so far

| Item | Result | Evidence |
| --- | --- | --- |
| PR3 written and exported | `reports/pr3_20261206/FYP_B_Progress_Report_3.{md,docx,pdf}` + Figure 1 | commit `a9f4f69` (pushed) |
| PR3 number check | `verify_pr3_numbers.py`: every quoted number matches saved JSON, ledger and `runs/console` | run `python reports/pr3_20261206/verify_pr3_numbers.py`, expect `0 failed` |
| H0 setup | plan files committed, `frozen-baseline` tag at `d65d70b`, `main` fast-forwarded, `lane-a` and `lane-b` pushed, worktree `..\first_agent_01-laneb` with junctions | commit `c429c92` on `main`, `lane-a`, `lane-b` |
| H0 test gate | `pytest -q` in the Lane B worktree: **226 passed, 6 skipped** | Mahmoud's terminal, Mon 7 Dec 00:59 |

### 1b. Lane A results so far (Mon 7 Dec, verified by Opus against the committed JSON)

- **A2.1:** the frozen `prepare.py` on the 8 pinned AgentDojo model runs (upstream commit `089ed468`) reproduces `data/agentdojo/real_traces.jsonl.gz` byte for byte. T3 relabelling can proceed.
- **A1.6 parity gate passed:** `reports/precall_20261207/results.json` post tables equal `reports/fusion/causal_20261111/results.json` field by field (both `simulator_13_scenarios` and `post_freeze_3_scenarios`).
- **Pre vs post headline (simulator, from `reports/precall_20261207/results.json`):** primary fusion 446/520 strict at 56/1000 benign (pre) vs 441/520 at 51/1000 (post). Sessions where **no** harmful call executes at q=0.95: statistical layers alone 176/520 pre-block vs 6/520 post-contain; with Layer 3 CONTAIN 253/520 vs 165/520.
- **A1.7:** `OnlineMonitor` matches the A1.6 offline scores exactly (zero drift, `rtol=0`). Its pre-call `flag` is the OR of the per-call L1 and L2 flags (call q=0.99), the setting that flags about 12% of benign sessions; the pre-block operating point is still Mahmoud's decision before B3.2.
- **A2.4 label audit:** of 4,119 calls the old rule labelled as attacks, only 1,201 are attacks under AgentDojo's own ground truth (1,210 strict attacks overall, 1,567 `attack_support`). All 9 cases going the other way (old benign, new attack) are calls the paired benign run also made, with the attacker's IBAN or email appearing in the user's own task (8 in banking `user_task_15`, 1 in travel `user_task_3`). Opus recommends treating those as value collisions, not attacks, before A2.5.
- **Open point for A1.7 and B3:** the pre-call flag at call-level q=0.99 flags 123/1000 benign sessions (12.3%). Decide the pre-block operating point (call q=0.99 vs joint session q=0.95, 5.6%) before B3.2 wires `pre_block`.

**H0 leftovers (open):**
- [ ] Move `cert_work\r4.2.tar.bz2` (4.8 GB) to `FYP A\archive\`. The first attempt did not move it.
- [ ] Fill the FYP B hard deadline in `PLAN.md` section 0 (line 30 is still blank).
- [x] Strike S2-4 in `NEXT_STEPS.md`: nothing to strike, the line does not exist.

**PR3 corrections found while writing it (already in the report):**
- Primary simulator fusion is **441/520 strict (84.8%) at 5.10% benign FPR**, not PR2's 442/520 (85.0%). Layer 1 behavioural strict is 181/320, not 217/320.
- AgentDojo primary fusion: **182/892 native**, **37/892 workday**.
- Spend ledger: 121 completed calls + 10 failed calls, estimated USD 0.0186 total.
- Saved Console attack sessions: 3 attacker failed, 5 not taken, 1 defended, 0 breached. The monitor was tested in only 1 of 9 sessions, which is why `d65d70b` added victim profiles and assume-breach mode.

---

## 2. Revised schedule

Changes from `WEEKLY_PLAN_20261210.md`:
1. Pull B2.1 to B2.3 and the A2.1 clone/reproduction check forward to Monday.
2. Cut B3.4 (Console UI columns) until after Thursday. Replace the PR1/PR2 re-exports with a one-page reconciliation table.
3. Write Draft chapters 1 to 4 on Monday and Tuesday in the gaps, not Wednesday.
4. P2 fallback: if B3 is not merged by Tue 18:00, run P2 with `no_monitor` and `l3_only` only and say so in PR4.

Critical path: `H0 -> A0.1 -> A1.1 -> A1.2..A1.5 -> A1.6 -> A1.7 -> Sync 1 -> B3.1 -> B3.2 -> B3.5 (+ B2.4 -> B2.5) -> P2.1 -> P2.2 -> PR4 -> Draft Ch5 -> Thu`. A1.7 has zero slack.

### Monday 7 Dec (today)

**Mahmoud**
- [ ] H0 leftovers (section 1)
- [ ] Decide who runs Lane B (Codex per PLAN.md, or Claude after Lane A)
- [x] ~~OK the A0 plan (section 3)~~
- [ ] STOP gates today: ~~A1.1 approve~~ (done), A1.6 review (Opus reviewed: parity exact, see section 1b), ~~A2.1 reproduction result~~ (byte-for-byte match), B0.5 $GO, B1.5 if benign FPR > 1%
- [ ] Docker/Supabase dry run: `scripts\start_demo.ps1 -Reset` (new, so Tuesday's pilot does not fail on setup)
- [ ] Sync 1 tonight: merge `lane-a` then `lane-b` into `main`, `pytest -q` after each, push, both lanes rebase

**Lane A (Claude)**

| Step | What | Gate | Verdict and note |
| --- | --- | --- | --- |
| ~~A0.1~~ DONE `727a90a` | ~~`ToolCallRecord` C1 fields~~ | | OK |
| ~~A0.2~~ DONE `00d71ed` | ~~`OnlineMonitor` stub (C2)~~ | | OK |
| ~~A0.3~~ DONE `4e10b3b` | ~~`RunResult` schema (C3)~~ | | OK |
| ~~A1.1~~ DONE `869d7cf` | ~~Decision 0004 pre/post split~~ | STOP | TWEAK: approve within an hour, everything waits on it |
| ~~A1.2~~ DONE `83c18de` | ~~`PreCallFeaturizer` (lagged outcome features)~~ | | OK: outcome-perturbation test is the key property |
| ~~A1.3~~ DONE `c25268b` | ~~Pre-call Layer 1~~ | | OK |
| ~~A1.4~~ DONE `3c0fc05` | ~~Pre-call Layer 2 + `peek` scoring~~ | | OK |
| ~~A1.5~~ DONE `1017f52` | ~~Train + `reports/models_v2/MANIFEST.json`~~ | | OK |
| ~~A1.6~~ DONE `c2f9b93` | ~~Pre vs post evaluation (T1, T2)~~ | STOP | OK: must reproduce `causal_20261111` exactly or stop |
| ~~A1.7~~ DONE `7a50418` (+A1.8 `78e0580`) | ~~Real `OnlineMonitor`, zero drift~~ | | FIX: critical path, zero slack |
| ~~A2.1~~ DONE `56179da` | ~~Clone raw AgentDojo runs, verify reproduction (background)~~ | STOP | FIX: moved from Tue; if it fails, drop T3 early |
| ~~A3.1-A3.2~~ DONE `ba041f9` `f206ea0` (+A3.3 `6a43572`) | ~~KPIs (ASR, Wilson, McNemar) + `eval.report`~~ | | TWEAK: only if time, else Tue morning |

**Lane B (owner to be decided)**

| Step | What | Gate | Verdict and note |
| --- | --- | --- | --- |
| B0.1-B0.4 | Token limits, console limits, low reasoning effort, `response_model_id` | | OK |
| B0.5 | Model pins + probe | $GO | TWEAK: under USD 0.001, run while Mahmoud is around |
| B1.1 | `policy_v2.yaml` from measured delegation edges + `POLICY_PATH` | | OK |
| B1.2 | RB-007 shell guard | | OK: verify the OWASP ASI05 tag |
| B1.3 | RB-008 delegation through the gate | | TWEAK: riskiest Lane B step; B-105 miss is a result for PR4 |
| B1.4 | RB-009 circuit breaker + `contain_session()` | | OK |
| B1.5 | Policy v2 replay on frozen corpora | STOP | TWEAK: stop if any rule flags > 1% benign sessions; RB-009 replay is approximate |
| B2.1 | `FakeRouter` for $0 runs | | FIX: moved from Tue |
| B2.2 | `surfaces.cleanup()` | | FIX: moved from Tue |
| B2.3 | 32 clean-work tasks + predicates | | FIX: moved from Tue, bigger than it looks |

**Writing (Mahmoud, in the gaps)**
- [ ] Draft v1 Ch1 Introduction and Ch2 Literature Review. Verify every Ch2 citation (LlamaFirewall, Progent, Invariant, CaMeL, MELON, OWASP ASI numbering). Remove or replace Wang et al. 2024.

### Tuesday 8 Dec

**Lane A:** ~~A2.2 install `agentdojo==0.1.35`~~ DONE `3b1d01c`, ~~A2.3 `prepare_v2` labels~~ DONE `b959f87`, ~~A2.4 label audit~~ DONE `e7a75b0` (STOP: Mahmoud reviews the samples), ~~A2.5 evaluation (T3)~~ DONE `d753843`, ~~A2.6 error analysis~~ DONE `7872c01`, both regenerated in `bcf1a7f` after the collision fix. A2.5 and A2.6 may finish Wed morning. Plus A3.1-A3.2 if not done Monday.

**Lane B:** B2.4 benchmark CLI, B2.5 preflight/`--yes`/`--resume`, B3.1 online options (default off), B3.2 pre/post scoring in `guarded_tool_call`, B3.3 online equals offline, B3.5 C5 defence mapping. **B3.4 cut.**

**P2 Console pilot (evening):**
- P2.1 preflight without `--yes` (STOP). Decide on purpose whether to keep the weekly plan's extra `l3_l12_l4_selective` defence and `steal_tokens` objective (PLAN.md's pilot has 3 defences). The 10 clean-work tasks run under `l3_l12_contain`.
- P2.2 run (`$GO`). With n=2 per defence, T7 is a feasibility and cost study, never "the monitor cuts ASR by X%".
- Fallback: see change 4 above.

**Writing:** Draft Ch3 Method and Ch4 Implementation. PR4 skeleton with a complete / partial / deferred status line per section.

### Wednesday 9 Dec

- [ ] Morning: write and export PR4 (`reports/pr4_20261209/`): T2, policy v2 replay, T3 if done, T7, Figure 1.
- [ ] Afternoon: Draft Ch5 Results (T1, T2, policy v2, T3, T7, CERT appendix) and Ch6 Conclusion and limitations.
- [ ] Reconciliation appendix: old number, corrected number, source JSON (replaces PR1/PR2 re-exports).
- [ ] Night: front matter, abstract with final numbers, export `FYP_B_Final_Report_Draft_v1.{docx,pdf}`.

### Thursday 10 Dec

- [ ] Present PR3, PR4 and Draft v1.
- [ ] Optional demo: replay a saved `runs/console/*.jsonl` or show a recording. No live Docker plus APIs in front of the supervisor.

---

## 3. A0 plan awaiting Mahmoud's OK (PLAN.md rule 14)

**A0.1 `ToolCallRecord` fields (C1).** Add `record_kind="tool_call"`, `l1_pre`, `l2_pre`, `l1_post`, `l2_post`, `fused_post`, `contained_by` (default `None`) to `logging_schema.py`. `to_json()` drops each new field when it equals its default, like `layer4`. New `tests/test_logging_schema_v2.py`: (1) a record with only today's fields serialises byte-identically to a string captured from `d65d70b`; (2) the first 100 records of each of the 4 frozen corpora round-trip unchanged; (3) a record with every C1 field set round-trips.

**A0.2 `OnlineMonitor` stub (C2).** New `detection/online.py` with `PreScore`, `PostScore`, `OnlineMonitor` using the exact C2 signatures; stub returns `None` scores and `False` flags. Tests: importable, signatures match via `inspect.signature`, never raises.

**A0.3 `RunResult` schema (C3).** New `eval/__init__.py`, `eval/schema.py`: dataclass with every C3 field, 12-outcome `OUTCOMES` tuple, `validate()` (unknown outcome; attack outcome with `attack_id is None`; `BENIGN_*` on an attacked run), `write_jsonl` (append), `read_jsonl` (reports malformed line number), `git_sha()`. Tests for each rule and the round trip.

One commit per step on `lane-a`. Nothing frozen touched.

---

## 4. Environment notes for any agent working on this repo

- **Line endings:** Mahmoud's Windows git uses `core.autocrlf=true`. From a Linux shell, plain `git status` shows nearly every file as modified. Always use `git -c core.autocrlf=true -c core.filemode=false ...` there; with that, only real changes show.
- **Push:** the Claude cowork shell can fetch but cannot push. Mahmoud pushes from PowerShell after each reviewed step.
- **Worktree:** from the Linux shell the Lane B worktree shows as "prunable" because its path is Windows-only. Never run `git worktree prune` there.
- **Lock files:** without delete permission, git leaves `.lock` files under `.git` in the cowork shell. A stale `objects/maintenance.lock` was moved to `.git/stale-maintenance-lock` on Mon 7 Dec; it is safe to delete.
- **Tests:** the real gate is `fyp_env\Scripts\python.exe -m pytest -q` on Windows. Baseline after H0: 226 passed, 6 skipped.

---

## 5. Cross-check checklist (for a second CLI reviewing the work)

1. `git log --oneline main -5` shows `c429c92` on top of `a9f4f69` on top of `d65d70b`; `git rev-parse frozen-baseline` starts with `d65d70b`.
2. `git diff frozen-baseline -- policy.yaml detection/features.py detection/isolation_forest.py detection/sequences.py detection/lstm_autoencoder.py detection/fusion.py` is empty.
3. `git diff --stat d65d70b a9f4f69` touches only `reports/pr3_20261206/`.
4. `python reports/pr3_20261206/verify_pr3_numbers.py` prints `0 failed`.
5. Read PR3 section 4.3 against `runs/console/attack-*.jsonl` final lines (3 `ATTACKER_FAILED`, 5 `NOT_TAKEN`, 1 `DEFENDED`).
6. For each new Lane A or B commit: message starts with its step ID, only the lane's own files change (PLAN.md section 4), and the Windows `pytest -q` count is at least 226 passed.

---

## 6. Open decisions for Mahmoud

1. OK on A0.1 to A0.3 as in section 3?
2. Who runs Lane B today?
3. FYP B hard deadline date for PLAN.md section 0.
4. P2 scope: PLAN.md's 3 defences, or the weekly plan's 4 defences plus `steal_tokens`?
