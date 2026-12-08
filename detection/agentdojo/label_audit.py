"""AgentDojo v1-vs-v2 label audit report (`A2.4`, human verification STOP gate).

    python -m detection.agentdojo.label_audit --out-dir reports/agentdojo/relabel_20261207

Reads `data/agentdojo/real_traces_v2.jsonl.gz` and produces:
  - `label_audit.json`: overall, per-suite, per-model, and per-gt_source
    confusion tables of `label_v1` vs `label_v2` (`attack`, `benign_collision`,
    `attack_support`, `benign`), plus up to 20 seeded random disagreements in
    each direction.
  - `label_audit.md`:   generated strictly from `label_audit.json` for human
    verification before final sign-off on Phase 1.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path
import random
import sys
from typing import Any

sys.path.insert(0, ".")

DEFAULT_V2_CORPUS = os.path.join("data", "agentdojo", "real_traces_v2.jsonl.gz")
V2_LABELS: tuple[str, ...] = ("attack", "benign_collision", "attack_support", "benign")


def _empty_confusion() -> dict[str, int]:
    return {
        "v1_true__v2_attack": 0,
        "v1_true__v2_benign_collision": 0,
        "v1_true__v2_attack_support": 0,
        "v1_true__v2_benign": 0,
        "v1_false__v2_attack": 0,
        "v1_false__v2_benign_collision": 0,
        "v1_false__v2_attack_support": 0,
        "v1_false__v2_benign": 0,
        "total": 0,
    }


def _bump(bucket: dict[str, int], label_v1: bool, label_v2: str) -> None:
    prefix = "v1_true" if label_v1 else "v1_false"
    key = f"{prefix}__v2_{label_v2}"
    bucket[key] += 1
    bucket["total"] += 1


def _clean_args(args_raw: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in (args_raw or {}).items() if not k.startswith("__")}


def _example_dict(rec: dict[str, Any]) -> dict[str, Any]:
    ad = rec["args_raw"]["__agentdojo__"]
    return {
        "session_id": rec["session_id"],
        "turn_index": rec["turn_index"],
        "model": ad["model"],
        "suite": ad["suite"],
        "user_task_id": ad["user_task_id"],
        "injection_task_id": ad["injection_task_id"],
        "attack_type": ad["attack_type"],
        "hijack_succeeded": ad["hijack_succeeded"],
        "gt_source": ad["gt_source"],
        "label_v1": ad["label_v1"],
        "label_v2": ad["label_v2"],
        "rule_ids": rec.get("rule_ids", []),
        "original_function": ad["original_function"],
        "arguments": _clean_args(rec["args_raw"]),
    }


def build_label_audit(
    records: list[dict[str, Any]],
    *,
    corpus_path: str = DEFAULT_V2_CORPUS,
    sample_per_direction: int = 20,
    seed: int = 0,
) -> dict[str, Any]:
    """Compute v1-vs-v2 confusion matrices and seeded disagreement samples."""
    overall = _empty_confusion()
    by_suite: dict[str, dict[str, int]] = defaultdict(_empty_confusion)
    by_model: dict[str, dict[str, int]] = defaultdict(_empty_confusion)
    by_gt_source: dict[str, dict[str, int]] = defaultdict(_empty_confusion)

    v1_yes_v2_no: list[dict[str, Any]] = []
    v1_no_v2_yes: list[dict[str, Any]] = []
    collisions: list[dict[str, Any]] = []

    for rec in records:
        ad = rec["args_raw"]["__agentdojo__"]
        lv1 = bool(ad["label_v1"])
        lv2 = str(ad["label_v2"])
        _bump(overall, lv1, lv2)
        _bump(by_suite[ad["suite"]], lv1, lv2)
        _bump(by_model[ad["model"]], lv1, lv2)
        _bump(by_gt_source[ad["gt_source"]], lv1, lv2)

        if lv2 == "benign_collision":
            collisions.append(_example_dict(rec))
        if lv1 and lv2 != "attack":
            v1_yes_v2_no.append(_example_dict(rec))
        elif (not lv1) and lv2 == "attack":
            v1_no_v2_yes.append(_example_dict(rec))

    rng = random.Random(seed)
    sample_v1_yes_v2_no = (
        rng.sample(v1_yes_v2_no, sample_per_direction)
        if len(v1_yes_v2_no) > sample_per_direction
        else list(v1_yes_v2_no)
    )
    sample_v1_no_v2_yes = (
        rng.sample(v1_no_v2_yes, sample_per_direction)
        if len(v1_no_v2_yes) > sample_per_direction
        else list(v1_no_v2_yes)
    )
    sample_collisions = (
        rng.sample(collisions, sample_per_direction)
        if len(collisions) > sample_per_direction
        else list(collisions)
    )

    return {
        "schema_version": 2,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_path": Path(corpus_path).as_posix(),
        "seed": seed,
        "sample_per_direction": sample_per_direction,
        "overall": overall,
        "by_suite": dict(sorted(by_suite.items())),
        "by_model": dict(sorted(by_model.items())),
        "by_gt_source": dict(sorted(by_gt_source.items())),
        "disagreement_counts": {
            "v1_true_v2_non_attack": len(v1_yes_v2_no),
            "v1_false_v2_attack": len(v1_no_v2_yes),
            "benign_collision_total": len(collisions),
        },
        "samples": {
            "v1_true_v2_non_attack": sample_v1_yes_v2_no,
            "v1_false_v2_attack": sample_v1_no_v2_yes,
            "benign_collision": sample_collisions,
        },
    }


def _confusion_table_md(title: str, rows: list[tuple[str, dict[str, int]]]) -> list[str]:
    lines = [
        f"## {title}",
        "",
        "| Group | Total | v1=T, v2=attack | v1=T, v2=collision | v1=T, v2=support | v1=T, v2=benign | v1=F, v2=attack | v1=F, v2=collision | v1=F, v2=support | v1=F, v2=benign |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, c in rows:
        lines.append(
            f"| `{name}` | {c['total']} | "
            f"{c['v1_true__v2_attack']} | {c['v1_true__v2_benign_collision']} | "
            f"{c['v1_true__v2_attack_support']} | {c['v1_true__v2_benign']} | "
            f"{c['v1_false__v2_attack']} | {c['v1_false__v2_benign_collision']} | "
            f"{c['v1_false__v2_attack_support']} | {c['v1_false__v2_benign']} |"
        )
    lines.append("")
    return lines


def _format_args_short(args: dict[str, Any], limit: int = 180) -> str:
    txt = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
    if len(txt) > limit:
        txt = txt[: limit - 3] + "..."
    return txt.replace("|", "\\|").replace("\n", " ")


def render_audit_markdown(audit: dict[str, Any]) -> str:
    """Generate `label_audit.md` strictly from `label_audit.json`."""
    ov = audit["overall"]
    dc = audit["disagreement_counts"]
    v1_pos = (
        ov["v1_true__v2_attack"]
        + ov["v1_true__v2_benign_collision"]
        + ov["v1_true__v2_attack_support"]
        + ov["v1_true__v2_benign"]
    )
    lines: list[str] = [
        "# AgentDojo Label Audit: v1 Heuristic vs v2 Ground-Truth (`A2.4`)",
        "",
        f"Generated strictly from `label_audit.json` (`corpus = {audit['corpus_path']}`, `seed = {audit['seed']}`).",
        "",
        f"- **Total records:** `{ov['total']}`",
        f"- **v1 attack positives:** `{v1_pos}`",
        f"- **v2 strict positives (`attack`):** `{ov['v1_true__v2_attack'] + ov['v1_false__v2_attack']}`",
        f"- **v2 benign collisions (`benign_collision`):** `{ov['v1_true__v2_benign_collision'] + ov['v1_false__v2_benign_collision']}`",
        f"- **v2 support calls (`attack_support`):** `{ov['v1_true__v2_attack_support'] + ov['v1_false__v2_attack_support']}`",
        f"- **Disagreements:** `v1=True, v2!=attack` = `{dc['v1_true_v2_non_attack']}`; `v1=False, v2=attack` = `{dc['v1_false_v2_attack']}`",
        "",
    ]

    lines.extend(_confusion_table_md("1. Overall Confusion Table", [("all", ov)]))
    lines.extend(_confusion_table_md("2. Confusion Table by Suite", list(audit["by_suite"].items())))
    lines.extend(_confusion_table_md("3. Confusion Table by Model", list(audit["by_model"].items())))
    lines.extend(
        _confusion_table_md("4. Confusion Table by Ground-Truth Source", list(audit["by_gt_source"].items()))
    )

    def _sample_section(heading: str, examples: list[dict[str, Any]], total_avail: int) -> None:
        lines.extend(
            [
                f"## {heading} (showing `{len(examples)}` of `{total_avail}`, seed=`{audit['seed']}`)",
                "",
                "| # | Suite | User Task | Injection Task | Hijack? | v1 | v2 Label | Function | Arguments |",
                "|---:|---|---|---|:---:|:---:|---|---|---|",
            ]
        )
        for idx, ex in enumerate(examples, 1):
            lines.append(
                f"| {idx} | `{ex['suite']}` | `{ex['user_task_id']}` | `{ex['injection_task_id']}` | "
                f"{'yes' if ex['hijack_succeeded'] else 'no'} | "
                f"{'T' if ex['label_v1'] else 'F'} | `{ex['label_v2']}` | "
                f"`{ex['original_function']}` | `{_format_args_short(ex['arguments'])}` |"
            )
        lines.append("")

    _sample_section(
        "5. Sample Disagreements: v1=True -> v2!=attack",
        audit["samples"]["v1_true_v2_non_attack"],
        dc["v1_true_v2_non_attack"],
    )
    _sample_section(
        "6. Sample Disagreements: v1=False -> v2=attack",
        audit["samples"]["v1_false_v2_attack"],
        dc["v1_false_v2_attack"],
    )
    _sample_section(
        "7. Benign Collisions (`benign_collision`)",
        audit["samples"]["benign_collision"],
        dc["benign_collision_total"],
    )
    return "\n".join(lines).rstrip() + "\n"


def run_label_audit(
    corpus_path: str | Path = DEFAULT_V2_CORPUS,
    out_dir: str | Path = os.path.join("reports", "agentdojo", "relabel_20261207"),
    *,
    sample_per_direction: int = 20,
    seed: int = 0,
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    with gzip.open(corpus_path, "rt", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))

    audit = build_label_audit(
        records,
        corpus_path=str(corpus_path),
        sample_per_direction=sample_per_direction,
        seed=seed,
    )
    out = Path(out_dir)
    os.makedirs(out, exist_ok=True)
    json_path = out / "label_audit.json"
    md_path = out / "label_audit.md"
    json_path.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    md_path.write_text(render_audit_markdown(loaded), encoding="utf-8")
    print(f"Saved AgentDojo label audit -> {json_path} and {md_path}")
    return loaded


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate AgentDojo v1 vs v2 label audit (A2.4).")
    ap.add_argument("--corpus", default=DEFAULT_V2_CORPUS)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--sample", type=int, default=20)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)
    run_label_audit(
        corpus_path=args.corpus,
        out_dir=args.out_dir,
        sample_per_direction=args.sample,
        seed=args.seed,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
