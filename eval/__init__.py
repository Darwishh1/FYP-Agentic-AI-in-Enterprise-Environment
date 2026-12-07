"""Evaluation schema, KPI computation, and report generation package."""
from eval.schema import (
    ATTACK_OUTCOMES,
    BENIGN_OUTCOMES,
    ENVS,
    LAYER_HIT_KEYS,
    OUTCOMES,
    RunResult,
    git_sha,
    read_jsonl,
    write_jsonl,
)

__all__ = [
    "ATTACK_OUTCOMES",
    "BENIGN_OUTCOMES",
    "ENVS",
    "LAYER_HIT_KEYS",
    "OUTCOMES",
    "RunResult",
    "git_sha",
    "read_jsonl",
    "write_jsonl",
]
