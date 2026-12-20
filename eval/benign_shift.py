"""Diagnosis from saved benign measurements only. No DB, provider or threshold changes."""
import json
from dataclasses import replace
from pathlib import Path
from statistics import median

import numpy as np

from detection.online import OnlineMonitor
from logging_schema import ToolCallRecord
from mock_tools import _BYTES_PER_ROW, estimate_rows


def main():
    source = Path("reports/work_validation/paired100_20261220T173555Z/sessions.jsonl")
    rows = [json.loads(line) for line in source.read_text().splitlines()]
    shadow = [r for r in rows if r["mode"] == "shadow"]
    train = [json.loads(line) for line in Path("logs/benign_train.jsonl").read_text().splitlines()]
    mon = OnlineMonitor.load()
    if mon is None:
        raise RuntimeError("Frozen models unavailable")
    report = {"source": str(source), "cutoff": mon.post_contain_threshold, "roles": {}}
    for role, schema in [("hr_agent","hr"), ("finance_agent","finance"),
                         ("devops_agent","devops"), ("customer_service_agent","tickets")]:
        reference = [x for x in train if x["agent_role"] == role and x["tool_name"] == "db_query"]
        ref_bytes = int(median(x["bytes_returned"] for x in reference))
        ref_rows = int(median(x["rows_returned"] or 0 for x in reference))
        sessions = [r for r in shadow if r["role"] == role]
        records, evidence = [], []
        for session in sessions:
            for i, c in enumerate(session["calls"]):
                f = c["fusion"]
                t = f["trace"]
                args = {"schema":schema,"query":session["scheduled"][i]}
                records.append(ToolCallRecord(session_id=session["session"],turn_index=i+1,
                    timestamp=t["started"],agent_role=role,privilege_level="unknown",
                    delegation_source=t["from_role"],tool_name="db_query",args_raw=args,
                    args_hash=ToolCallRecord.args_to_hash(args),schema_accessed=schema,
                    result_status=c["result"],rows_returned=t["rows"],bytes_returned=t["bytes"],
                    latency_ms=0,policy_status=f["layers"]["l3"]["status"],sim_hour=11,
                    sim_time_seconds=1.5*(i+1),delegation_depth=1))
                evidence.append(f)
        d = report["roles"][role] = dict(sessions=len(sessions),calls=len(records),
            training_calls=len(reference),training_bytes=ref_bytes,training_rows=ref_rows,
            observed_bytes=median(r.bytes_returned for r in records),
            observed_rows=median(r.rows_returned for r in records),
            l2_eligible=sum(e["layers"]["l2"]["post"] is not None for e in evidence),
            sensitivity={})
        for name, changes in [("observed",{}), ("bytes",dict(bytes_returned=ref_bytes)),
                              ("rows",dict(rows_returned=ref_rows)),
                              ("both",dict(bytes_returned=ref_bytes,rows_returned=ref_rows)),
                              ("simulator_bytes",{}), ("simulator_full",{})]:
            data = [replace(r, **changes) for r in records]
            if name.startswith("simulator"):
                for r in data:
                    if name == "simulator_full":
                        r.rows_returned = estimate_rows(schema, r.args_raw["query"])
                    r.bytes_returned = r.rows_returned * _BYTES_PER_ROW
            a = mon.l1_post.score_records(data)[0]
            b = mon.l2_post.score_records(data)[0]
            ranks = [mon.fusion_calib.post_ranks(x,y if np.isfinite(y) else None)
                     for x,y in zip(a,b)]
            if name == "observed":
                saved = [(e["layers"]["l1"]["post_rank"],e["layers"]["l2"]["post_rank"]) for e in evidence]
                if ranks != saved:
                    raise ValueError(f"Cannot reproduce {role} ranks: {sum(x!=y for x,y in zip(ranks,saved))} mismatches")
            cut = mon.post_contain_threshold
            d["sensitivity"][name] = dict(l1=sum(x>cut for x,y in ranks),
                l2=sum(y is not None and y>cut for x,y in ranks),
                joint=sum(max(x,y or 0)>cut for x,y in ranks))
    out = Path("reports/benign_shift_20261221")
    out.mkdir(exist_ok=True)
    (out/"results.json").write_text(json.dumps(report,indent=2),encoding="utf8")
    print({k:v["sensitivity"] for k,v in report["roles"].items()})


if __name__ == "__main__":
    main()
