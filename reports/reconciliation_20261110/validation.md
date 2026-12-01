# Validation, 10 November 2026

- `reports/reconcile_saved_reports.py` ran successfully twice. Regenerated
  narratives and audit JSON were byte-identical on the second run.
- All 14 protected hashes in `audit.json` matched after editing and verification:
  saved result JSON, baseline feature/detector code, simulator models, policy,
  and four simulator corpora. Original narratives remain archived.
- vexp `verify_done` reported no parse errors or broken imports. Its impacted
  file list includes extensive pre-existing working-tree changes, not just this
  documentation task. Those changes were retained.
- The requested 13-file test run progressed without a reported failure, then
  stalled at `tests/test_live_demo.py::test_stream_routes_and_invalid_input`.
  Collection order confirmed the position. The run was interrupted; it is not
  a completed passing suite. The historical handoff documents this same test
  hanging in a network-isolated Windows sandbox; the precise cause was not
  re-established in this session.
- The remaining area was checked separately with:

  ```powershell
  .\fyp_env\Scripts\python.exe -m pytest tests/test_live_demo.py tests/test_long_session_experiment.py tests/test_review_queue.py tests/test_visualizer.py -q -k "not test_stream_routes_and_invalid_input"
  ```

  Result: **24 passed, 1 deselected**, one existing Starlette/httpx deprecation
  warning, 7.66 seconds. The deselected streaming test remains unverified.

No detector evaluation, retraining, paid model request, commit or push occurred.
Passing implementation tests do not resolve the metric-definition issues in
`audit.md`; those require explicit evaluator regression cases and a corrected rerun.
