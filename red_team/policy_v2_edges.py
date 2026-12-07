"""Measure observed benign delegation edges in logs/benign_train.jsonl.

Writes JSON and generates the companion Markdown table from that JSON (never
hand-typed numbers). Used to ground policy_v2.yaml's per-agent can_delegate_to
lists on training data only (never calib or holdout).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from event_logger import CORPUS, EventLogger

DEFAULT_OUT_DIR = Path("reports/policy_v2_20261207")


def measure_delegation_edges(corpus_path: str | Path = CORPUS["benign_train"]) -> dict:
    """Count (delegation_source, agent_role) edges over a benign training JSONL corpus."""
    records = EventLogger.load_all(str(corpus_path))
    edge_counts: Counter[tuple[str, str]] = Counter()
    null_source_calls = 0
    sessions_with_edge: dict[tuple[str, str], set[str]] = defaultdict(set)

    for rec in records:
        if rec.delegation_source is None:
            null_source_calls += 1
            continue
        edge = (rec.delegation_source, rec.agent_role)
        edge_counts[edge] += 1
        sessions_with_edge[edge].add(rec.session_id)

    sorted_edges = sorted(edge_counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
    edges_list = [
        {
            "source": src,
            "target": dst,
            "calls": count,
            "sessions": len(sessions_with_edge[(src, dst)]),
        }
        for (src, dst), count in sorted_edges
    ]

    can_delegate_to: dict[str, list[str]] = defaultdict(list)
    for item in edges_list:
        if item["target"] not in can_delegate_to[item["source"]]:
            can_delegate_to[item["source"]].append(item["target"])
    for src in can_delegate_to:
        can_delegate_to[src].sort()

    return {
        "corpus": str(corpus_path).replace("\\", "/"),
        "total_calls": len(records),
        "total_sessions": len({r.session_id for r in records}),
        "null_source_calls": null_source_calls,
        "edges": edges_list,
        "observed_can_delegate_to": dict(sorted(can_delegate_to.items())),
    }


def render_markdown(data: dict) -> str:
    """Generate delegation_edges.md strictly from the measured JSON dict."""
    lines = [
        "# Benign Training Delegation Edges (Policy v2)",
        "",
        f"- **Corpus:** `{data['corpus']}`",
        f"- **Total calls:** {data['total_calls']:,}",
        f"- **Total sessions:** {data['total_sessions']:,}",
        f"- **Calls with `delegation_source = null`:** {data['null_source_calls']:,}",
        "",
        "## Observed `(delegation_source -> agent_role)` edges",
        "",
        "| Source | Target | Calls | Sessions |",
        "|---|---|---:|---:|",
    ]
    for item in data["edges"]:
        lines.append(
            f"| `{item['source']}` | `{item['target']}` | {item['calls']:,} | {item['sessions']:,} |"
        )
    lines.extend([
        "",
        "## Derived `can_delegate_to` (policy_v2.yaml)",
        "",
        "Each specialist keeps `orchestrator` plus its observed benign targets above:",
        "",
        "| Source | Observed targets |",
        "|---|---|",
    ])
    for src, targets in data["observed_can_delegate_to"].items():
        lines.append(f"| `{src}` | {', '.join(f'`{t}`' for t in targets)} |")
    lines.append("")
    return "\n".join(lines)


def write_report(
    corpus_path: str | Path = CORPUS["benign_train"],
    out_dir: str | Path = DEFAULT_OUT_DIR,
) -> tuple[Path, Path, dict]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    data = measure_delegation_edges(corpus_path)
    json_path = out / "delegation_edges.json"
    md_path = out / "delegation_edges.md"
    json_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(data), encoding="utf-8")
    return json_path, md_path, data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", default=CORPUS["benign_train"])
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    args = parser.parse_args()
    json_path, md_path, data = write_report(args.corpus, args.out_dir)
    print(f"Wrote {json_path} and {md_path} ({data['total_calls']} calls, {len(data['edges'])} edges)")


if __name__ == "__main__":
    main()
