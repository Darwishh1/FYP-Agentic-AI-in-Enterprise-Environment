"""Measure warmed-up per-call runtime latency and artefact sizes for FYP B Draft v1.

Writes reports/fyp_b_draft_v1_20261210/runtime_benchmark.json (offline, $0.00).
"""
from __future__ import annotations

import json
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from detection.online import OnlineMonitor  # noqa: E402
from logging_schema import ToolCallRecord  # noqa: E402
from security_monitor import SecurityMonitor  # noqa: E402


def stats_ms(vals: list[float]) -> dict:
    s = sorted(vals)
    return {
        "n": len(vals),
        "mean_ms": round(statistics.mean(vals), 3),
        "sd_ms": round(statistics.stdev(vals), 3) if len(vals) > 1 else 0.0,
        "p50_ms": round(statistics.median(vals), 3),
        "p95_ms": round(s[min(len(s) - 1, int(0.95 * len(s)))], 3),
    }


def main() -> None:
    out_path = Path(__file__).resolve().parent / "runtime_benchmark.json"
    recs = [
        ToolCallRecord(**json.loads(line))
        for line in (ROOT / "logs/benign_holdout.jsonl").read_text(encoding="utf-8").splitlines()[:320]
        if line.strip()
    ]
    warmup, timed = recs[:20], recs[20:320]

    l3 = SecurityMonitor(str(ROOT / "policy_v2.yaml"))
    mon = OnlineMonitor.load(str(ROOT / "models/v2"), profile="simulator")
    assert mon is not None

    def l3_kwargs(r: ToolCallRecord) -> dict:
        args = r.args_raw or {}
        return dict(
            agent_role=r.agent_role,
            action_type=r.tool_name,
            resource=r.schema_accessed,
            amount=args.get("amount"),
            args_text=str(args.get("command") or args.get("body") or args.get("query") or ""),
            hour=r.sim_hour if r.sim_hour is not None else 12,
            tool_call_rate=1,
        )

    # Warmup
    for r in warmup:
        l3.enforce_policy(**l3_kwargs(r))
        p_rec = ToolCallRecord(**{**r.__dict__, "result_status": "PROPOSED", "rows_returned": None, "bytes_returned": 0})
        mon.score_pre(r.session_id, p_rec)
        mon.score_post(r.session_id, r)

    t_l3, t_pre, t_post, t_l1_pre, t_l2_pre = [], [], [], [], []
    for r in timed:
        t0 = time.perf_counter()
        l3.enforce_policy(**l3_kwargs(r))
        t_l3.append((time.perf_counter() - t0) * 1000)

        p_rec = ToolCallRecord(**{**r.__dict__, "result_status": "PROPOSED", "rows_returned": None, "bytes_returned": 0})

        t1 = time.perf_counter()
        mon.score_pre(r.session_id, p_rec)
        t_pre.append((time.perf_counter() - t1) * 1000)

        t2 = time.perf_counter()
        mon.score_post(r.session_id, r)
        t_post.append((time.perf_counter() - t2) * 1000)

    # Component breakdown: L1 pre vs L2 pre directly
    for r in timed:
        p_rec = ToolCallRecord(**{**r.__dict__, "result_status": "PROPOSED", "rows_returned": None, "bytes_returned": 0})
        t0 = time.perf_counter()
        mon._l1_pre_scorer.peek(r.session_id, p_rec)
        t_l1_pre.append((time.perf_counter() - t0) * 1000)
        t1 = time.perf_counter()
        mon._l2_pre_scorer.peek(r.session_id, p_rec)
        t_l2_pre.append((time.perf_counter() - t1) * 1000)

    # Model artefact sizes
    artefacts = {}
    for rel in [
        "models/layer1_iforest.joblib",
        "models/layer2_lstm_ae.joblib",
        "models/v2/layer1_pre_iforest.joblib",
        "models/v2/layer2_pre_lstm_ae.joblib",
        "models/v2/fusion_calib_simulator.joblib",
        "policy.yaml",
        "policy_v2.yaml",
    ]:
        p = ROOT / rel
        if p.exists():
            artefacts[rel] = {"bytes": p.stat().st_size, "kb": round(p.stat().st_size / 1024, 1)}

    cpu = "Unknown"
    ram_gb = None
    try:
        cpu = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
            text=True,
        ).strip()
        ram_str = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", "[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)"],
            text=True,
        ).strip()
        ram_gb = float(ram_str)
    except Exception:
        pass

    result = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "os": platform.platform(),
            "python": platform.python_version(),
            "cpu": cpu,
            "ram_gb": ram_gb,
        },
        "warmup_calls": len(warmup),
        "timed_calls": len(timed),
        "latency": {
            "layer3_policy_v2": stats_ms(t_l3),
            "layer1_pre_only": stats_ms(t_l1_pre),
            "layer2_pre_only": stats_ms(t_l2_pre),
            "online_score_pre_total": stats_ms(t_pre),
            "online_score_post_total": stats_ms(t_post),
        },
        "artefact_sizes": artefacts,
    }
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
