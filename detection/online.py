"""Online pre-call and post-call monitor interface (Contract C2).

Stub until A1.7: returns None scores and False flags so Lane B can wire the
gate and Console against the exact C2 signatures immediately.
"""
from __future__ import annotations

from dataclasses import dataclass

from logging_schema import ToolCallRecord


@dataclass(frozen=True)
class PreScore:
    l1: float | None          # calibrated [0, 1]
    l2: float | None          # None until the session has >= min_calls calls
    flag: bool                # pre-call alarm at the configured operating point


@dataclass(frozen=True)
class PostScore:
    l1: float | None
    l2: float | None
    fused: float | None
    contain_session: bool     # post-call alarm at the containment operating point


class OnlineMonitor:
    """Stub until A1.7 implementing the Contract C2 online scorer API."""

    @classmethod
    def load(
        cls,
        model_dir: str = "models/v2",
        *,
        profile: str = "simulator",
    ) -> "OnlineMonitor | None":
        """Load pre/post models for *profile* ('simulator' or 'agentdojo').

        Stub until A1.7: returns a no-op instance instead of loading disk models.
        """
        return cls()

    def score_pre(self, session_id: str, proposed: ToolCallRecord) -> PreScore:
        """Score *proposed* before execution without mutating session state."""
        return PreScore(l1=None, l2=None, flag=False)

    def score_post(self, session_id: str, record: ToolCallRecord) -> PostScore:
        """Commit *record* to session state and return post-execution scores."""
        return PostScore(l1=None, l2=None, fused=None, contain_session=False)

    def end_session(self, session_id: str) -> None:
        """Release per-session state when a session finishes."""
        return None
