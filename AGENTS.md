## vexp - Context-Aware AI Coding <!-- vexp v3.3.2 -->

### Context strategy: call run_pipeline ONCE at task start
If the task already names the files/symbols to touch, SKIP vexp. Otherwise one
`run_pipeline({ "task": "..." })` returns ranked pivot files with line ranges and
blast radius. Do NOT open files one by one to find your way around - every extra
tool call costs a turn. Call it again ONLY when the task moves to a new area.
`get_skeleton` for files to understand, not edit. `verify_done` before calling a
multi-file task complete, then RUN the tests it names.

### Query shape (do this)
Anchor the task on real identifiers (ClassName, functionName) or file paths:
`run_pipeline({ "task": "fix JWT expiry in AuthService.validateToken" })`

vexp runs entirely on this machine, index in `.vexp/`;
`run_pipeline` transmits nothing to any external service.
On `status: "degraded"` or 0 pivots the index is still building - use your own tools.
For literal string sweeps use your native search - do NOT route text sweeps through vexp.
Repo SOURCE only: logs, dist/, node_modules/ and files outside the repo are NOT indexed.
<!-- /vexp -->

## Project handoff and Graphify

For ongoing work, read [HANDOFF.md](HANDOFF.md) and use
[Graphify's project graph](graphify-out/graph.json) to find related files.
For the CERT Layer 4 work, start with the
[replay report and run commands](reports/layer4/cert_fixture_20261112/README.md).
The report links to the saved pilot and holdout JSON. Those runs used a
deterministic fixture. The live judge pilot is pending provider access.

## Two-agent work

This repo is worked on by two AI agents in parallel. Before any task, read
[PLAN.md](PLAN.md) and both files in `handoff/`. Lane ownership, frozen files and
the no-live-spend rule in PLAN.md section 3 override anything else in this repo.
