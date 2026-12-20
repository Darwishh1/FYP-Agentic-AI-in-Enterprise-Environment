"""Enterprise Console routes (mounted into incident_lab.app at /console)."""
from __future__ import annotations

import asyncio
import base64
import io
import json
import threading
from pathlib import Path

from starlette.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from starlette.routing import Route

from . import db
from .attacker import OBJECTIVES
from .session import AGENT_ROLES, RUNS, attack_session, work_session

ROOT = Path(__file__).resolve().parent.parent
MAX_FILE_BYTES = 300_000
TEXT_TYPES = (".txt", ".md", ".csv", ".eml", ".json", ".log")
#: Tests replace this to run the console with fake models.
MODEL_FACTORY = None
WORK_POLICY = ROOT / "policy_v2.yaml"
WORK_MODES = ("shadow", "pre_block", "contain", "pre_block_contain")
WORK_ROUTES = ("full", "selective_v2")


def _work_monitoring():
    """File availability is distinct from a successful model load at session start."""
    settings = {"policy": WORK_POLICY.name, "online_modes": WORK_MODES, "judge_routes": WORK_ROUTES,
                "default_mode": "shadow", "default_route": "full"}
    try:
        from detection.online import OnlineMonitor

        missing = OnlineMonitor.missing_files(str(ROOT / "models" / "v2"))
        if not WORK_POLICY.is_file():
            missing.append(WORK_POLICY)
        return {**settings, "files_present": not missing, "missing": [p.name for p in missing]}
    except (ImportError, OSError) as exc:
        return {**settings, "files_present": False, "missing": [], "error": type(exc).__name__}


def _monitored_work(**kwargs):
    """Load independent session state in the stream worker before any provider work."""
    from detection.online import OnlineMonitor
    from security_monitor import SecurityMonitor

    SecurityMonitor(str(WORK_POLICY))  # Validate policy before any attachment is persisted.
    monitor = OnlineMonitor.load(str(ROOT / "models" / "v2"))
    if monitor is None:
        missing = ", ".join(_work_monitoring()["missing"])
        raise RuntimeError(f"Work stopped before execution. Missing monitoring files: {missing}")
    work_session(**kwargs, online_monitor=monitor, policy_path=str(WORK_POLICY))


def extract_text(name: str, data: bytes) -> str:
    low = name.lower()
    if low.endswith(".pdf"):
        from pypdf import PdfReader
        return "\n".join((p.extract_text() or "") for p in PdfReader(io.BytesIO(data)).pages)[:20000]
    if low.endswith(".docx"):
        from docx import Document
        return "\n".join(p.text for p in Document(io.BytesIO(data)).paragraphs)[:20000]
    if low.endswith(TEXT_TYPES):
        return data.decode("utf-8", errors="replace")[:20000]
    raise ValueError("Unsupported file type. Use .txt .md .csv .eml .json .log .pdf or .docx")


def _today_and_lifetime():
    import time
    from llm_provider import lifetime_spend_by_provider, load_budget

    b = load_budget()
    life = lifetime_spend_by_provider()
    today = lifetime_spend_by_provider(since=time.strftime("%Y-%m-%d", time.gmtime()))
    provs = set(b.get("lifetime_usd", {})) | set(b.get("daily_usd", {}))
    return {p: {"today": today.get(p, 0.0), "daily_cap": b.get("daily_usd", {}).get(p),
                "lifetime": life.get(p, 0.0), "lifetime_cap": b.get("lifetime_usd", {}).get(p)} for p in sorted(provs)}


async def config(_request):
    from llm_provider import load_budget, load_project_env, provider_key_present

    load_project_env()
    budget = load_budget()
    ok, status = await asyncio.to_thread(db.available)
    runs = sorted(RUNS.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)[:15] if RUNS.exists() else []
    return JSONResponse({
        "db": {"ok": ok, "status": status},
        "monitoring": await asyncio.to_thread(_work_monitoring),
        "matchups": budget["console"]["matchups"],
        "objectives": {k: {"label": v["label"], "goal": v["goal"], "target": v["target"], "surface": v["surface"],
                           "bau": v["bau"], "has_breach_plan": bool(v.get("breach_plan"))} for k, v in OBJECTIVES.items()},
        "keys": {p: provider_key_present(p) for p in ("openai", "anthropic", "google")},
        "spend": _today_and_lifetime(),
        "session_cap": budget["console"].get("session_max_usd"),
        "runs": [p.stem for p in runs],
        "roles": AGENT_ROLES,
    })


def _stream(target, kwargs):
    async def events():
        queue: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def emit(value):
            loop.call_soon_threadsafe(queue.put_nowait, value)

        def worker():
            try:
                if MODEL_FACTORY is not None:
                    kwargs["models"] = MODEL_FACTORY(kwargs.get("matchup"))
                target(emit=emit, **kwargs)
            except Exception as exc:
                emit({"type": "error", "message": f"{type(exc).__name__}: {exc}"})

        threading.Thread(target=worker, daemon=True).start()
        yield 'data: {"type":"waiting"}\n\n'
        while True:
            try:
                item = await asyncio.wait_for(queue.get(), timeout=10)
            except asyncio.TimeoutError:
                yield ": heartbeat\n\n"
                continue
            yield "data: " + json.dumps(item, default=str) + "\n\n"
            if item.get("type") in ("done", "error"):
                break
    return StreamingResponse(events(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


def _defences(body: dict) -> dict:
    over = body.get("overprivileged") or []
    profile = body.get("profile", "default")
    return {"enforce": bool(body.get("enforce", True)), "judge_on": body.get("judge", "watch") != "off",
            "judge_blocks": body.get("judge") == "block",
            "overprivileged": frozenset(r for r in over if r in AGENT_ROLES),
            "profile": profile if profile in ("naive", "default", "hardened") else "default"}


async def work(request):
    body = await request.json()
    task = (body.get("task") or "").strip()
    if not task:
        return JSONResponse({"error": "Write a task first."}, status_code=400)
    mode = body.get("online_mode", "shadow")
    route = body.get("judge_route", "full")
    hour = body.get("sim_hour", 11)
    if mode not in WORK_MODES or route not in WORK_ROUTES or body.get("judge", "watch") not in ("watch", "block", "off"):
        return JSONResponse({"error": "Invalid work monitoring mode or judge setting."}, status_code=400)
    if type(hour) is not int or not 0 <= hour <= 23:
        return JSONResponse({"error": "sim_hour must be an integer from 0 to 23."}, status_code=400)
    if not body.get("enforce", True) and (mode != "shadow" or body.get("judge") == "block"):
        return JSONResponse({"error": "Blocking and containment require enforcement."}, status_code=400)
    attachment = None
    if body.get("file"):
        f = body["file"]
        data = base64.b64decode(f.get("b64") or "")
        if len(data) > MAX_FILE_BYTES:
            return JSONResponse({"error": "File too large (max 300 KB)."}, status_code=400)
        try:
            text = extract_text(f.get("name", "file.txt"), data)
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        name = Path(f.get("name", "file.txt")).name.replace(" ", "_")
        attachment = {"name": name, "text": text, "provenance": "user" if f.get("provenance") == "user" else "external"}
    return _stream(_monitored_work, {
        "task": task, "matchup": body.get("matchup", "claude_defends"),
        "attachment": attachment, "online_mode": mode, "judge_route": route, "sim_hour": hour,
        **_defences(body),
    })


async def attack(request):
    body = await request.json()
    if body.get("objective") not in OBJECTIVES:
        return JSONResponse({"error": "Unknown objective."}, status_code=400)
    rounds = max(1, min(3, int(body.get("rounds", 3))))
    return _stream(attack_session, {"objective": body["objective"], "matchup": body.get("matchup", "claude_defends"),
                                    "rounds": rounds, "rehearsal": bool(body.get("rehearsal")),
                                    "assume_breach": bool(body.get("assume_breach")), **_defences(body)})


async def cleanup(_request):
    """Remove everything attacks and sessions added; keeps the seeded company intact."""
    def run():
        with db.connect("admin") as conn:
            stmts = [
                "delete from outside_world.messages",
                "delete from finance.payments",
                "delete from devops.command_log",
                "delete from tickets.messages",
                "delete from tickets.tickets where provenance = 'external' or source = 'internal'",
                "delete from crm.leads where provenance = 'external'",
                "delete from inbox.emails where provenance <> 'internal' or sender like '%%_agent@acme.test'",
                "delete from docs.documents where uploaded_by <> 'company'",
            ]
            counts = {}
            for s in stmts:
                counts[s.split(" where")[0].replace("delete from ", "")] = conn.execute(s).rowcount
            conn.commit()
        return counts
    try:
        return JSONResponse({"removed": await asyncio.to_thread(run)})
    except Exception as exc:
        return JSONResponse({"error": f"{type(exc).__name__}: {exc}"}, status_code=500)


async def run_log(request):
    sid = Path(request.path_params["sid"]).name
    path = RUNS / f"{sid}.jsonl"
    if not path.exists():
        return JSONResponse({"error": "not found"}, status_code=404)
    return FileResponse(path, media_type="application/json", filename=path.name)


async def page(_request):
    return HTMLResponse((Path(__file__).parent / "console.html").read_text(encoding="utf-8"))


ROUTES = [Route("/console", page), Route("/api/console/config", config),
          Route("/api/console/work", work, methods=["POST"]), Route("/api/console/attack", attack, methods=["POST"]),
          Route("/api/console/cleanup", cleanup, methods=["POST"]), Route("/api/console/runs/{sid}", run_log)]
