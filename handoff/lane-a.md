# Lane A handoff

Newest entry on top. Only Lane A writes this file. Template: PLAN.md section 13.

## 2026-12-07 A2.1 done (STOP)
Done: Cloned `ethz-spylab/agentdojo` at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` into git-ignored `data/agentdojo_raw/agentdojo/` using `sparse-checkout set runs` (so upstream `tests/` does not shadow this repo's `tests` package for Lane A or Lane B via the `data` junction). Re-ran frozen `detection.agentdojo.prepare.prepare_agentdojo_corpus()` on the 8 pinned `runs/<model>` subfolders into a temp path and verified exact `.meta.json` equality and byte-for-byte decompressed JSONL reproduction against `data/agentdojo/real_traces.jsonl.gz`. Recorded provenance and reproduction details in `data/agentdojo_raw/SOURCE.md`. Appended `data/agentdojo_raw/*` and `!data/agentdojo_raw/SOURCE.md` to shared `.gitignore`.
Outputs (paths only, no numbers typed by hand): `data/agentdojo_raw/SOURCE.md`, `.gitignore`, `handoff/lane-a.md`
Tests: 254 passed, 6 skipped (Windows `fyp_env`, none deselected; 6 DB-gated skips in `test_enterprise_db.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; upstream `runs/` contains 29 model folders, of which the exact 8 listed in `data/agentdojo/real_traces.jsonl.gz.meta.json` reproduce the corpus byte-for-byte after decompression.
Next: Wait for Mahmoud approval of `A1.1` (before `A1.2`) and `A2.1` (before `A2.2` / installing `agentdojo==0.1.35`).
Blocked on: Mahmoud cross-check + STOP approvals on `A1.1` and `A2.1`.
Requests to the other lane / contract change requests: Shared append-only `.gitignore` updated (`data/agentdojo_raw/*`, `!data/agentdojo_raw/SOURCE.md`). Local `data/agentdojo_raw/agentdojo/` uses `git sparse-checkout set runs` so Lane B's `data` junction will not trip `pytest -q`.

## 2026-12-07 A1.1 done (STOP)
Done: Authored Decision Record 0004 (`reports/decisions/0004-precall-split.md`) defining the 14 pre-safe vs 4 lagged outcome features (`prev_bytes_dev`, `prev_rows_dev`, `denied_frac_prev`, `log_cum_bytes_prev`), frozen post-call models, blocked-call commitment via `score_post`, `record_kind == "delegation"` exclusion, operating points (`PreScore.flag` at call-level `q=0.99`; `PostScore.contain_session` at joint session `q=0.95` with ~5% benign containment stated explicitly + `q=0.99` secondary), and `A1.6` harmful-calls-before-first-alarm metrics.
Outputs (paths only, no numbers typed by hand): `reports/decisions/0004-precall-split.md`
Tests: 254 passed, 6 skipped (Windows `fyp_env`, docs-only step; full suite verified after A0.3/A1.1/A2.1)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; no contradictions.
Next: A1.2 (`PreCallFeaturizer`) after Mahmoud approves Decision 0004.
Blocked on: Mahmoud approval of `reports/decisions/0004-precall-split.md`.
Requests to the other lane / contract change requests: None

## 2026-12-07 A0.3 done
Done: Created Contract C3 `RunResult` dataclass (`schema_version=1` + all 24 fields in PLAN.md order), `OUTCOMES` 12-tuple, `validate()`, `write_jsonl()` (append mode), `read_jsonl()` (1-based line number on malformed lines), and `git_sha()` in `eval/schema.py` and `eval/__init__.py`; added 18 unit tests in `tests/test_eval_schema.py`.
Outputs (paths only, no numbers typed by hand): `eval/__init__.py`, `eval/schema.py`, `tests/test_eval_schema.py`
Tests: 254 passed, 6 skipped (Windows `fyp_env`, none deselected; 18 new tests in `tests/test_eval_schema.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; assumed `ATTACKER_FAILED` and `NOT_TAKEN` require a non-null `attack_id` (attacked runs), while `RUN_ERROR` is valid on both benign and attacked runs.
Next: A1.1 (Decision 0004) and A2.1 (raw AgentDojo runs)
Blocked on: Mahmoud cross-check
Requests to the other lane / contract change requests: None

## 2026-12-07 A0.2 done
Done: Created Contract C2 stub in `detection/online.py` (`PreScore`, `PostScore`, `OnlineMonitor` with `load`, `score_pre`, `score_post`, `end_session`) returning `None` scores and `False` flags; added 3 tests in `tests/test_online_stub.py`.
Outputs (paths only, no numbers typed by hand): `detection/online.py`, `tests/test_online_stub.py`
Tests: 236 passed, 6 skipped (Windows `fyp_env`, none deselected; 6 DB-gated skips in `test_enterprise_db.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; no contradictions.
Next: A0.3 (`RunResult` schema and JSONL io, C3)
Blocked on: Mahmoud cross-check
Requests to the other lane / contract change requests: None

## 2026-12-07 A0.1 done
Done: Added C1 fields (`record_kind`, `l1_pre`, `l2_pre`, `l1_post`, `l2_post`, `fused_post`, `contained_by`) with defaults to `logging_schema.py` and updated `to_json()` to omit each when holding its default; added 7 tests in `tests/test_logging_schema_v2.py`.
Outputs (paths only, no numbers typed by hand): `logging_schema.py`, `tests/test_logging_schema_v2.py`
Tests: 233 passed, 6 skipped (Windows `fyp_env`, none deselected; 6 DB-gated skips in `test_enterprise_db.py`)
Facts in PLAN.md section 11 confirmed or contradicted: Confirmed; noted that the 4 frozen corpora predate `review_id`, so re-serialised frozen records match raw lines on every original key plus `review_id: null` (matching `d65d70b` byte-for-byte on the golden record).
Next: A0.2 (`OnlineMonitor` stub, C2)
Blocked on: Mahmoud cross-check
Requests to the other lane / contract change requests: None

## 2026-12-04 setup
Done: plan written, nothing built yet.
Next: A0.1, A0.2, A0.3, then A1.1 (decision record) and A2.1 (raw runs) in parallel
