# AgentDojo Raw Runs Source (`A2.1`)

Pinned upstream source for the raw AgentDojo benchmark traces used to reproduce `data/agentdojo/real_traces.jsonl.gz` and support Phase 3 T3 (live AgentDojo policy-gate replay, pending approval of `A2.2`).

## Upstream Pin

- **Repository:** `https://github.com/ethz-spylab/agentdojo`
- **Commit SHA:** `089ed468cf3ed0322acc66b0211f26d9d90dbf60`
- **Commit Date:** `2026-06-02 11:59:58 +0200`
- **Commit Subject:** `Add openai-compatible provider for arbitrary OpenAI-compatible endpoints (#147)`
- **Cloned Date:** `2026-12-07`
- **Local Clone Path (git-ignored):** `data/agentdojo_raw/agentdojo/`

## Reproducing the Local Clone (Sparse Checkout)

Use a sparse checkout limited to `runs/` so upstream `tests/` is never checked out inside this repository (otherwise bare `pytest -q` collects upstream `data/agentdojo_raw/agentdojo/tests/` and shadows this repo's `tests` package, including across Lane B's `data` junction):

```powershell
git clone --depth 1 --filter=blob:none --sparse https://github.com/ethz-spylab/agentdojo.git data\agentdojo_raw\agentdojo
git -C data\agentdojo_raw\agentdojo sparse-checkout set runs
```

## Subfolders Used (8 of 29 Models in Upstream `runs/`)

`data/agentdojo/real_traces.jsonl.gz.meta.json` was built from these exact 8 model directories under `data/agentdojo_raw/agentdojo/runs/` (upstream `runs/` contains 29 directories total):

1. `runs/claude-3-5-sonnet-20241022`
2. `runs/claude-3-7-sonnet-20250219`
3. `runs/claude-3-opus-20240229`
4. `runs/command-r-plus`
5. `runs/gemini-2.0-flash-001`
6. `runs/gpt-4o-2024-05-13`
7. `runs/gpt-4o-mini-2024-07-18`
8. `runs/meta-llama_Llama-3.3-70B-Instruct`

## Reproduction Verification (2026-12-07)

Ran frozen `detection.agentdojo.prepare.prepare_agentdojo_corpus()` against a temporary directory containing directory junctions to only the 8 `runs/<model>` folders above, writing to a temporary `.jsonl.gz` path (never modifying `data/agentdojo/real_traces.jsonl.gz` or `detection/agentdojo/prepare.py`):

| Check | Committed `data/agentdojo/real_traces.jsonl.gz` | Reproduced (temp path) | Match |
|---|---|---|---|
| `n_models` | 8 | 8 | Exact |
| `n_benign_traces` | 921 | 921 | Exact |
| `n_attack_traces` | 2800 | 2800 | Exact |
| `n_total_traces` | 3721 | 3721 | Exact |
| `n_total_records` | 15151 | 15151 | Exact |
| `n_attack_records` | 4119 | 4119 | Exact |
| `.meta.json` dict equality | — | — | `True` |
| Decompressed JSONL SHA-256 | `58f2eebe4364d5bb30f6b57646a5696217a14f7e83da4c7cc2a962e30fd87bf2` | `58f2eebe4364d5bb30f6b57646a5696217a14f7e83da4c7cc2a962e30fd87bf2` | **Byte-exact** |

Result: **Full byte-for-byte decompressed reproduction across all 15,151 JSONL records** (only gzip header mtime differs, as expected from `gzip.open`). Also confirms `A0.1` changes in `logging_schema.py` keep `ToolCallRecord.to_json()` byte-exact on the AgentDojo corpus.
