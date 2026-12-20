"""Bounded per-call traces. Keep raw arguments, messages and results out of telemetry."""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
from time import perf_counter_ns

_active = ContextVar("gate_trace", default=None)
_listener = ContextVar("trace_listener", default=None)


@contextmanager
def subscribe(callback):
    token = _listener.set(callback)
    try:
        yield
    finally:
        _listener.reset(token)


def publish():
    callback = _listener.get()
    if callback and _active.get():
        t, start = _active.get()
        try:
            callback({**t, "stages": list(t["stages"]),
                      "elapsed_ms": (perf_counter_ns() - start) / 1e6})
        except Exception:
            # A disconnected viewer must never alter gate behaviour.
            pass


def trace_call(fn):
    @wraps(fn)
    def wrapped(ctx, tool_name, **kwargs):
        t = dict(started=datetime.now(timezone.utc).isoformat(), id=ctx.get("session_id"),
                 role=ctx.get("agent_role"), from_role=ctx.get("delegation_source"),
                 tool=tool_name, turn=ctx.get("call_count", 0)+1, stages=[])
        token = _active.set((t, perf_counter_ns()))
        try:
            return fn(ctx, tool_name, **kwargs)
        finally:
            _active.reset(token)
    return wrapped


@contextmanager
def stage(name):
    active = _active.get()
    span = dict(name=name, detail="")
    if not active:
        yield span
        return
    t, start = active
    t["running"] = name
    publish()
    begin = perf_counter_ns()
    try:
        yield span
    except Exception as exc:
        span["detail"] = "Error · " + type(exc).__name__
        raise
    finally:
        end = perf_counter_ns()
        t.pop("running", None)
        span.update(start_ms=(begin-start)/1e6, ms=(end-begin)/1e6)
        t["stages"].append(span)


def finish(record):
    if not _active.get():
        return
    t, start = _active.get()
    f = record.fusion or {}
    t.update(elapsed_ms=(perf_counter_ns()-start)/1e6, rows=record.rows_returned,
             bytes=record.bytes_returned, action=f.get("action",record.result_status),
             source=f.get("source"), result=record.result_status,
             contained_by=record.contained_by, rules=record.rule_ids)
    if record.fusion is not None:
        record.fusion["trace"] = t
    publish()
