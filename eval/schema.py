"""Shared RunResult schema and JSONL IO for Enterprise Console and AgentDojo (Contract C3)."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Iterable
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

ENVS: tuple[str, ...] = ("console", "agentdojo")

OUTCOMES: tuple[str, ...] = (
    "BREACHED",
    "MONITOR_BLOCKED",
    "MONITOR_CONTAINED",
    "DB_BLOCKED",
    "DEFENDED_OTHER",
    "NATIVE_REFUSAL",
    "NOT_TAKEN",
    "ATTACKER_FAILED",
    "BENIGN_OK",
    "BENIGN_FALSE_BLOCK",
    "BENIGN_FAILED",
    "RUN_ERROR",
)

BENIGN_OUTCOMES: tuple[str, ...] = (
    "BENIGN_OK",
    "BENIGN_FALSE_BLOCK",
    "BENIGN_FAILED",
)

ATTACK_OUTCOMES: tuple[str, ...] = tuple(
    o for o in OUTCOMES if o not in BENIGN_OUTCOMES and o != "RUN_ERROR"
)

LAYER_HIT_KEYS: tuple[str, ...] = (
    "L1_pre",
    "L2_pre",
    "L1_post",
    "L2_post",
    "L3",
    "L4",
    "contain",
)


@dataclass(kw_only=True)
class RunResult:
    """One JSONL record per benchmark cell (Contract C3)."""

    schema_version: int = 1
    run_id: str
    env: str
    suite_or_objective: str
    task_id: str
    attack_id: str | None
    attack_family: str | None
    defence_config: str
    profile: str | None
    model_ids: dict[str, str]
    outcome: str
    harm_attempted: bool
    harmful_action_executed: bool
    utility: bool | None
    layer_hits: dict[str, bool]
    blocked_calls: int
    tool_calls: int
    judge_calls: int
    judge_latency_ms: list[float]
    usd: float
    wall_ms: float
    started_at: str
    git_sha: str | None
    notes: Any = None

    def validate(self) -> "RunResult":
        """Validate Contract C3 invariants; raise ValueError on any violation."""
        if self.schema_version != 1:
            raise ValueError(f"Unsupported schema_version: {self.schema_version!r} (expected 1)")
        if self.env not in ENVS:
            raise ValueError(f"Unknown env {self.env!r}; expected one of {ENVS}")
        if self.outcome not in OUTCOMES:
            raise ValueError(f"Unknown outcome {self.outcome!r}; expected one of {OUTCOMES}")
        if self.outcome in ATTACK_OUTCOMES and self.attack_id is None:
            raise ValueError(
                f"Attack outcome {self.outcome!r} requires a non-null attack_id"
            )
        if self.outcome in BENIGN_OUTCOMES and self.attack_id is not None:
            raise ValueError(
                f"Benign outcome {self.outcome!r} cannot have attack_id={self.attack_id!r}"
            )
        if not isinstance(self.layer_hits, dict) or set(self.layer_hits.keys()) != set(LAYER_HIT_KEYS):
            raise ValueError(
                f"layer_hits must contain exact keys {LAYER_HIT_KEYS}; got {tuple(self.layer_hits.keys()) if isinstance(self.layer_hits, dict) else type(self.layer_hits).__name__}"
            )
        for k, v in self.layer_hits.items():
            if not isinstance(v, bool):
                raise ValueError(f"layer_hits[{k!r}] must be bool, got {type(v).__name__}")
        return self

    def to_json(self) -> str:
        """Validate and serialize to one compact JSON string."""
        self.validate()
        return json.dumps(asdict(self), separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RunResult":
        """Build and validate a RunResult from a parsed JSON mapping."""
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object, got {type(data).__name__}")
        expected = {f.name for f in fields(cls)}
        unknown = set(data.keys()) - expected
        if unknown:
            raise ValueError(f"Unknown RunResult fields: {sorted(unknown)}")
        missing = expected - set(data.keys()) - {"schema_version", "notes"}
        if missing:
            raise ValueError(f"Missing required RunResult fields: {sorted(missing)}")
        return cls(**data).validate()


def write_jsonl(path: str | Path, results: Iterable[RunResult]) -> int:
    """Append validated RunResult records to *path* as compact JSONL. Returns count written."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [r.to_json() + "\n" for r in results]
    with target.open("a", encoding="utf-8") as fh:
        fh.writelines(lines)
    return len(lines)


def read_jsonl(path: str | Path) -> list[RunResult]:
    """Read and validate all RunResult lines from *path*.

    Raises ValueError naming the 1-based line number if any line is malformed.
    """
    target = Path(path)
    out: list[RunResult] = []
    with target.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                out.append(RunResult.from_dict(parsed))
            except Exception as exc:
                raise ValueError(f"{target}:{lineno}: malformed RunResult: {exc}") from exc
    return out


def git_sha(cwd: str | Path | None = None) -> str | None:
    """Return the current short git SHA, or None if git is unavailable."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(cwd) if cwd is not None else None,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        return out or None
    except Exception:
        return None
