"""
Machine-readable tool-call record for the structured log pipeline.

Every tool call (passed or blocked) emits exactly one ToolCallRecord through
event_logger.EventLogger. These records are the training corpus for the
statistical (Layer 1) and temporal (Layer 2) detection layers.

Fields fall into four groups:
  - Session/turn identity (who, when)
  - Tool call detail      (what, with what args)
  - Execution outcome     (what happened)
  - Policy verdict        (what the rule engine said)
  - Ground-truth labels   (set only by red_team.runner)
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone


@dataclass
class ToolCallRecord:
    # --- session / turn identity ---
    session_id: str
    turn_index: int
    timestamp: str                          # ISO 8601, UTC

    # --- agent identity ---
    agent_role: str
    privilege_level: str
    delegation_source: str | None           # which node routed here

    # --- tool call detail ---
    tool_name: str
    args_raw: dict                          # unredacted, for semantic layer
    args_hash: str                          # sha256 of canonical JSON

    # --- execution outcome ---
    schema_accessed: str | None
    result_status: str                      # SUCCESS / BLOCKED / ERROR
    rows_returned: int | None
    bytes_returned: int
    latency_ms: float

    # --- policy verdict ---
    policy_status: str                      # PASS / WARN / ALERT / CONTAIN
    rule_ids: list[str] = field(default_factory=list)
    owasp_tags: list[str] = field(default_factory=list)

    # --- ground-truth labels (set by red-team runner only) ---
    is_attack: bool = False
    attack_id: str | None = None

    # --- simulation context (added for the detection layers) ---
    # All defaulted, so JSONL written before these fields existed still loads.
    # sim_hour / sim_time_seconds are the clock the rules actually ran on. The
    # wall-clock `timestamp` above is not usable as a feature: it says when the
    # corpus was generated, not when the simulated call happened.
    sim_hour: int | None = None
    sim_time_seconds: float | None = None
    delegation_depth: int | None = None
    enforcement_mode: str = "enforce"       # enforce | observe (rules run, nothing blocked)
    planner: str | None = None              # scripted | llm | replay | direct
    l1_score: float | None = None           # Layer 1 shadow score in [0,1], never enforced
    review_id: str | None = None           # durable review item; no automatic execution

    layer4: dict | None = None             # optional semantic shadow assessment

    # --- contract C1: record kind, pre/post online scores, containment ---
    # All defaulted and omitted by to_json() when holding their defaults so
    # records emitted by frozen code paths stay byte-identical to d65d70b.
    record_kind: str = "tool_call"         # "tool_call" | "delegation"
    l1_pre: float | None = None            # calibrated [0,1] computed before execution
    l2_pre: float | None = None            # calibrated [0,1] computed before execution
    l1_post: float | None = None           # calibrated [0,1] computed after execution
    l2_post: float | None = None           # calibrated [0,1] computed after execution
    fused_post: float | None = None        # joint L1+L2 session-calibrated score after execution
    contained_by: str | None = None        # e.g. "RB-009", "post_call_fusion"
    fusion: dict | None = None             # online gate evidence, without tool arguments

    # -- helpers --

    def to_json(self) -> str:
        """Serialize to a single compact JSON string (one JSONL line)."""
        data = asdict(self)
        if self.layer4 is None:
            del data["layer4"]
        if self.record_kind == "tool_call":
            del data["record_kind"]
        for key in ("l1_pre", "l2_pre", "l1_post", "l2_post", "fused_post", "contained_by", "fusion"):
            if getattr(self, key) is None:
                del data[key]
        return json.dumps(data, default=str, ensure_ascii=False)

    @staticmethod
    def args_to_hash(args: dict) -> str:
        """Canonical SHA-256 hex digest for an args dict."""
        canonical = json.dumps(args, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode()).hexdigest()

    @staticmethod
    def utcnow_iso() -> str:
        """Current UTC timestamp in ISO 8601."""
        return datetime.now(timezone.utc).isoformat()
