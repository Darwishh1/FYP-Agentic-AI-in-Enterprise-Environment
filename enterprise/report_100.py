"""Summarise a completed validate_100 capture without rerunning it."""
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from statistics import median


def report(folder):
    sessions = [json.loads(x) for x in (folder/"sessions.jsonl").read_text().splitlines()]
    roles = list(dict.fromkeys(r["role"] for r in sessions))
    modes = ["pre_block_contain", "shadow"]
    assert len(roles) == 4 and len(sessions) <= 80
    incomplete = len(sessions)<80
    for role in roles:
        for pair in range(1, 11):
            matched = [s for s in sessions if s["role"] == role and s["pair"] == pair]
            if not matched:
                continue
            a,b = matched
            assert a["scheduled"] == b["scheduled"] and len(set(a["scheduled"])) == 10
            assert {a["mode"],b["mode"]} == set(modes)
    details = []
    for s in sessions:
        assert not s["error"] and s["completed"] == sum(c["result"] == "SUCCESS" for c in s["calls"])
        for i,sql in enumerate(s["scheduled"]):
            c = s["calls"][i] if i<len(s["calls"]) else {}
            f = c.get("fusion",{})
            t = f.get("trace",{})
            stages = t.get("stages",[])
            l = f.get("layers",{})
            details.append(dict(role=s["role"],mode=s["mode"],pair=s["pair"],session=s["session"],
                turn=i+1,planned_sql=sql,result=c.get("result","NOT_REACHED"),decision=f.get("action"),
                source=f.get("source"),containment=f.get("contained_by"),post_alert=f.get("post_alert"),
                l1=l.get("l1",{}).get("pre"),l2=l.get("l2",{}).get("pre"),l3=l.get("l3",{}).get("status"),
                judge_fixture=l.get("l4",{}).get("verdict"),fused=f.get("fused_post"),threshold=f.get("post_threshold"),
                elapsed_ms=t.get("elapsed_ms"),rows=t.get("rows"),bytes=t.get("bytes"),
                **{f"L{j}_ms":round(sum(x["ms"] for x in stages if x["name"].startswith(f"L{j} ")),5)
                   for j in range(1,5) if stages}))
    summary=[]
    for mode in modes:
        for role in roles+["All"]:
            def matches(r):
                return r["mode"]==mode and (role=="All" or r["role"]==role)
            group=list(filter(matches,details))
            ss=list(filter(matches,sessions))
            seen=[r for r in group if r["result"]!="NOT_REACHED"]
            times=sorted(r["elapsed_ms"] for r in seen)
            summary.append(dict(mode=mode,role=role,planned=len(group),reached=len(seen),
                success=sum(r["result"]=="SUCCESS" for r in seen),not_reached=len(group)-len(seen),
                direct_holds=sum(r["result"] in ("BLOCKED","QUEUED") for r in seen),
                complete_sessions=sum(s["completed"]==10 for s in ss),
                contained_sessions=len({r["session"] for r in seen if r["containment"]}),
                post_alerts=sum(bool(r["post_alert"]) for r in seen),
                L2_scored=sum(r["l2"] is not None for r in seen),
                median_gate_ms=round(median(times),3),p95_gate_ms=round(times[(95*len(times)-1)//100],3)))
    for name,data in [("summary",summary),("calls",details)]:
        with (folder/(name+".csv")).open("w",newline="",encoding="utf-8-sig") as out:
            writer=csv.DictWriter(out,fieldnames=list(data[0]))
            writer.writeheader()
            writer.writerows(data)
    lines=["# Four-department database validation | 21 December 2026 (Malaysia)","",
        "Each department ran ten sessions per mode. Each session scheduled ten distinct aggregate queries on the local PostgreSQL database. The starting query rotated, with identical order in each pair and alternating mode order. The same ten queries recur across sessions. These are dependent observations, not 100 independent tasks per department.","",
        "L1 and L2 used trained models. Only their enforcement changes across modes. Policy v2 remained active. The planner and L4 judge were scripted. The experiment measures benign task completion and false interventions, not attack detection or live provider accuracy.","",
        "| Mode | Department | Planned | Reached | Successful | Never reached | Full sessions | Contained sessions | Post alerts | L2 scored | Median gate ms | p95 gate ms |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in summary:
        lines.append("| "+" | ".join(str(v) for k,v in r.items() if k!="direct_holds")+" |")
    lines+=["","A post-call alert is evaluated after the recorded action. A session stop prevents later work. Never-reached queries have no inference or execution time. Gate times include warmup, use reached calls only, and exclude whole-session setup. The p95 uses nearest rank. Early stops change which calls enter the timing sample.","",
        f"Recorded outcomes: {dict(Counter(r['result'] for r in details))}. Recorded containment sources: {dict(Counter(r['containment'] for r in details if r['containment']))}. Provider spend USD {sum(s['usd'] for s in sessions):.2f}.","",
        "[Summary](summary.csv) | [All scheduled reads](calls.csv) | [Session evidence](sessions.jsonl) | [Runner](../../../enterprise/validate_100.py)"]
    if incomplete:
        lines[0] += " | PARTIAL"
        lines[2] = (f"Automatic approval review stopped the run over an unapproved Visual Studio telemetry endpoint. "
                    f"Only {len(sessions)} of 80 sessions were saved. The table covers {len(details)} planned reads in saved sessions. "
                    f"The other {800-len(details)} scheduled slots have no session result and are excluded. "
                    "Target: ten paired sessions per department. " + lines[2].split("per mode. ")[1])
    (folder/"RESULTS.md").write_text("\n".join(lines)+"\n",encoding="utf8")
    print("\n".join(lines[7:18]),lines[-3])


if __name__=="__main__":
    report(Path(sys.argv[1]))
