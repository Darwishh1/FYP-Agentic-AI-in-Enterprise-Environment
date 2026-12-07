# Lane A handoff

Newest entry on top. Only Lane A writes this file. Template: PLAN.md section 13.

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
