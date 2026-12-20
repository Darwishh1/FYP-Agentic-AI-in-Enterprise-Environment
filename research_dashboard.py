"""Local research console. Run as a separate process to isolate simulation state."""
import argparse
import csv
import io
import json
import os
import secrets
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STORE = ROOT / "runs" / "research"
PAGE = ROOT / "enterprise" / "research.html"


def history():
    from review_queue import list_items
    reviews = {r["id"]: r for r in list_items()}
    runs = [json.loads(p.read_text(encoding="utf8"))
            for p in sorted(STORE.glob("*.json"), reverse=True)]
    for item in runs:
        for c in item["calls"]:
            review = reviews.get(c.get("review_id"))
            if review:
                c["review"] = {k: review[k] for k in ("status", "note", "resolved_at")}
    return runs


def snapshot():
    data = json.dumps(history(), allow_nan=False).replace("<", "\\u003c")
    html = PAGE.read_text(encoding="utf8").replace(
        "<head>", "<head><script>window.SAVED_RUNS=" + data + "</script>", 1)
    (STORE / "dashboard.html").write_text(html, encoding="utf8")
    (STORE / "calls.csv").write_bytes(export())


def export():
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    base = ["id", "created", "seed", "hour", "steps", "elapsed_ms"]
    fields = ["turn", "role", "tool", "result", "policy", "verdict", "l1", "l2", "fused"]
    writer.writerow(base + fields + ["fusion_json"])
    for run in history():
        for call in run["calls"]:
            writer.writerow([run[k] for k in base] + [call[k] for k in fields]
                            + [json.dumps(call["fusion"])])
    return out.getvalue().encode("utf-8-sig")


def fixture(system, request):
    from detection.semantic_judge import ProviderReply
    # No semantic assessment can be inferred from a scripted provider.
    return ProviderReply(json.dumps(dict(schema_version=1, verdict="INSUFFICIENT_CONTEXT",
        reason_code="MISSING_EVIDENCE", evidence_ids=["proposal"],
        explanation="Offline fixture. Semantic risk was not assessed.")))


def run(role="finance_agent", hour=11, steps=8, seed=None):
    from workload import ROLE_TASKS
    from detection.semantic_judge import SemanticJudge
    from security_monitor import SecurityMonitor
    from agent_runtime import ScriptedPlanner
    import graph
    if role not in ROLE_TASKS or type(hour) is not int or not 0 <= hour <= 23:
        raise ValueError("Choose a department and an hour from 0 to 23.")
    if type(steps) is not int or steps not in (4, 8, 12):
        raise ValueError("Choose 4, 8 or 12 steps.")
    seed = secrets.randbits(31) if seed is None else seed
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise ValueError("Invalid seed")
    sid = uuid.uuid4().hex
    created = datetime.now(timezone.utc)
    start = time.perf_counter()
    records, _ = graph.run_session(ROLE_TASKS[role], session_id=sid,
        monitor_override=SecurityMonitor("policy_v2.yaml"), steps=steps, sim_hour=hour,
        planner_override=ScriptedPlanner(seed=seed), enforce=True, layer1_override=None,
        online_override=monitor, online_mode="shadow", judge_route="full",
        judge_override=SemanticJudge(fixture, model_id="offline-fixture"))
    calls = []
    for r in records:
        if r.record_kind != "tool_call":
            continue
        decision = (r.layer4 or {}).get("decision") or {}
        calls.append(dict(turn=r.turn_index, role=r.agent_role, tool=r.tool_name,
            policy=r.policy_status, result=r.result_status, verdict=decision.get("verdict"),
            l1=r.l1_post, l2=r.l2_post, fused=r.fused_post, fusion=getattr(r,"fusion",None),
            trace=(r.fusion or {}).get("trace"), rules=r.rule_ids,
            review_id=r.review_id, latency_ms=r.latency_ms))
    result = dict(id=sid, created=created.isoformat(), role=role, seed=seed,
        hour=hour, steps=steps, calls=calls, elapsed_ms=round(1000*(time.perf_counter()-start),2),
        planner="scripted", judge="offline-fixture", policy="policy_v2.yaml", mode="shadow",
        artifacts=artifacts)
    path = STORE / (created.strftime("%Y%m%dT%H%M%S%f") + "-" + sid + ".json")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, allow_nan=False, indent=2), encoding="utf8")
    tmp.replace(path)
    return result


class Local(BaseHTTPRequestHandler):
    def stream_run(self, body):
        from detection.flow_trace import subscribe
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        def emit(event):
            self.wfile.write((json.dumps(event, allow_nan=False)+"\n").encode())
            self.wfile.flush()

        try:
            with subscribe(lambda t: emit({"trace": t})):
                result = run(**body)
        except Exception as exc:
            emit({"error": str(exc)[:220]})
            return
        emit({"run": result})

    def send(self, code, body, mime="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

    def valid(self):
        host = self.headers.get("Host")
        return host in ("127.0.0.1:8765", "localhost:8765") and self.headers.get(
            "Origin", "http://" + host) == "http://" + host

    def do_GET(self):
        if not self.valid():
            return self.send(403, {})
        path = self.path.split("?")[0]
        if path == "/":
            return self.send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
        if path == "/api/history":
            return self.send(200, history())
        if path == "/api/work":
            # Only instrumented ordinary work. No task text, tool arguments or outputs.
            files = sorted((ROOT / "runs" / "console").glob("work-*.jsonl"), reverse=True)
            result = []
            for path in files[:20]:
                traces = []
                with path.open(encoding="utf8") as stream:
                    for line in stream:
                        try:
                            event = json.loads(line)
                        except json.JSONDecodeError:
                            continue  # worker may still be writing the last line
                        if event.get("type") == "call":
                            t = (event.get("fusion") or {}).get("trace")
                            if t:
                                traces.append(t)
                if traces:
                    result.append(traces)
            return self.send(200, result)
        if path == "/api/export.csv":
            return self.send(200, export(), "text/csv")
        self.send(404, {})

    def do_POST(self):
        if not self.valid() or self.path not in ("/api/run", "/api/review") or self.headers.get_content_type() != "application/json":
            return self.send(403, {"error":"Local JSON requests only."})
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 1024:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(size))
            if self.path == "/api/run" and self.headers.get("Accept") == "application/x-ndjson":
                return self.stream_run(body)
            if self.path == "/api/review":
                from review_queue import resolve
                resolve(body["id"], body["decision"], body["note"])
                result = {"saved": True}
            else:
                result = run(**body)
        except Exception as exc:
            return self.send(400, {"error":str(exc)[:220]})
        self.send(200, result)


if __name__ == "__main__":
    import hashlib
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", action="store_true")
    parser.add_argument("--snapshot", action="store_true")
    parser.add_argument("--open", action="store_true")
    args = parser.parse_args()
    os.chdir(ROOT)
    STORE.mkdir(parents=True, exist_ok=True)
    os.environ["PLANNER_MODE"] = "scripted"
    os.environ["REVIEW_QUEUE_PATH"] = str(STORE / "review.sqlite3")
    if args.snapshot:
        snapshot()
        raise SystemExit
    from detection.online import OnlineMonitor
    from workload import ROLE_TASKS
    monitor = OnlineMonitor.load()
    if monitor is None:
        raise SystemExit("Required pre/post models or calibration missing.")
    artifacts = {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in [*OnlineMonitor.required_files(), Path("policy_v2.yaml")]}
    if args.sample:
        for i, role in enumerate(ROLE_TASKS):
            result = run(role, 11, 8, 500+i)
            print(role, len(result["calls"]), result["calls"][-1])
    else:
        import webbrowser
        try:
            server = HTTPServer(("127.0.0.1", 8765), Local)
        except OSError as exc:
            if args.open and getattr(exc, "winerror", None) == 10048:
                webbrowser.open("http://127.0.0.1:8765/")
                raise SystemExit
            raise
        if args.open:
            webbrowser.open("http://127.0.0.1:8765/")
        print("Research dashboard at http://127.0.0.1:8765", flush=True)
        server.serve_forever()
