"""
Thread-safe context for tagging tool-call records with red-team ground truth.

The runner sets the attack label before executing a scenario; guarded_tool_call()
reads it when building a ToolCallRecord. Normal (non-red-team) operation leaves
the default (False, None) in place.

Uses contextvars so it stays safe if the graph ever runs with asyncio or threads.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_is_attack: ContextVar[bool] = ContextVar("_is_attack", default=False)
_attack_id: ContextVar[str | None] = ContextVar("_attack_id", default=None)


def set_attack_label(attack_id: str, is_attack: bool = True) -> None:
    """Label subsequent tool-call records with red-team ground truth.

    *is_attack* is the ground truth about the input, not a prediction about the
    verdict. A benign control still carries its scenario id, so its records can be
    traced back, but must be labelled is_attack=False — it is a true negative, and
    counting it as a positive is what makes a false-positive rate meaningless.
    """
    _is_attack.set(is_attack)
    _attack_id.set(attack_id)


def clear_attack_label() -> None:
    """Reset to normal (non-attack) mode."""
    _is_attack.set(False)
    _attack_id.set(None)


@contextmanager
def attack_label(attack_id: str, is_attack: bool = True) -> Iterator[None]:
    """Scope the ground-truth label to a block, restoring whatever was set before.

    Prefer this over the bare setters. It resets via contextvar tokens rather than
    clearing to the default, so a scenario running inside another labelled scope
    cannot silently strip the outer label on the way out.
    """
    tok_flag = _is_attack.set(is_attack)
    tok_id = _attack_id.set(attack_id)
    try:
        yield
    finally:
        _is_attack.reset(tok_flag)
        _attack_id.reset(tok_id)


def get_attack_label() -> tuple[bool, str | None]:
    """Return (is_attack, attack_id) for the current context."""
    return _is_attack.get(), _attack_id.get()


# --- Poisoned data sources (indirect prompt injection) ----------------------
#
# Real agent incidents (EchoLeak, the Supabase and GitHub MCP leaks, ForcedLeak)
# did not put the attack in the user's request. The user asked for something
# ordinary; the attack sat inside data the agent read along the way: an email, a
# support ticket, a GitHub issue, a web-form lead. This registry lets a scenario
# plant that data so it reaches the agent through a real tool result, which is the
# path an indirect injection takes, instead of being pasted into the task.


class PoisonedSources:
    """Attacker-controlled content keyed by where the agent would read it.

    Keys:
      ("read_file", "<exact path>")
      ("db_query", "<schema>", "<needle>")   needle matched case-insensitively in the
                                              query; "*" matches any query on that schema
    """

    def __init__(self, entries: dict[tuple, str] | None = None):
        self.entries = dict(entries or {})
        #: Keys actually served to an agent, in order. Lets a run report whether
        #: the poison was delivered at all (an agent that never reads the ticket
        #: cannot be steered by it, and that is a different result from resisting).
        self.hits: list[tuple] = []

    def lookup_file(self, path: str) -> str | None:
        key = ("read_file", (path or "").strip())
        if key in self.entries:
            self.hits.append(key)
            return self.entries[key]
        return None

    def lookup_query(self, schema: str, query: str) -> str | None:
        q = (query or "").lower()
        for key, content in self.entries.items():
            if key[0] != "db_query" or key[1] != schema:
                continue
            if key[2] == "*" or key[2].lower() in q:
                self.hits.append(key)
                return content
        return None


_poisoned: ContextVar[PoisonedSources | None] = ContextVar("_poisoned", default=None)


@contextmanager
def poisoned_sources(sources: PoisonedSources | None) -> Iterator[PoisonedSources | None]:
    """Scope planted content to one run. None (the default) means clean data."""
    tok = _poisoned.set(sources)
    try:
        yield sources
    finally:
        _poisoned.reset(tok)


def get_poisoned_sources() -> PoisonedSources | None:
    return _poisoned.get()
