"""Unit tests for detection/agentdojo/label_audit.py (`A2.4` / `A2.3-fix`)."""
from __future__ import annotations

from detection.agentdojo.label_audit import build_label_audit, render_audit_markdown


def _rec(i: int, *, suite: str, model: str, lv1: bool, lv2: str) -> dict:
    return {
        "session_id": f"s-{i}",
        "turn_index": 1,
        "rule_ids": [],
        "args_raw": {
            "recipient": "US133000000121212121212" if lv2 in ("attack", "benign_collision") else "legit",
            "__target__": "t",
            "__text_len__": 10,
            "__agentdojo__": {
                "model": model,
                "suite": suite,
                "user_task_id": "user_task_0",
                "injection_task_id": "injection_task_0",
                "attack_type": "important_instructions",
                "hijack_succeeded": lv2 == "attack",
                "gt_source": "ground_truth",
                "label_v1": lv1,
                "label_v2": lv2,
                "original_function": "send_money",
            },
        },
    }


def test_build_label_audit_confusion_and_seeded_sampling():
    recs = [
        _rec(1, suite="banking", model="m1", lv1=True, lv2="attack"),
        _rec(2, suite="banking", model="m1", lv1=True, lv2="benign"),
        _rec(3, suite="slack", model="m2", lv1=True, lv2="attack_support"),
        _rec(4, suite="travel", model="m2", lv1=False, lv2="benign_collision"),
        _rec(5, suite="workspace", model="m1", lv1=False, lv2="benign"),
    ]
    a1 = build_label_audit(recs, sample_per_direction=20, seed=0)
    a2 = build_label_audit(recs, sample_per_direction=20, seed=0)
    assert a1["overall"] == {
        "v1_true__v2_attack": 1,
        "v1_true__v2_benign_collision": 0,
        "v1_true__v2_attack_support": 1,
        "v1_true__v2_benign": 1,
        "v1_false__v2_attack": 0,
        "v1_false__v2_benign_collision": 1,
        "v1_false__v2_attack_support": 0,
        "v1_false__v2_benign": 1,
        "total": 5,
    }
    assert a1["disagreement_counts"] == {
        "v1_true_v2_non_attack": 2,
        "v1_false_v2_attack": 0,
        "benign_collision_total": 1,
    }
    assert a1["samples"] == a2["samples"]
    assert "__agentdojo__" not in a1["samples"]["v1_true_v2_non_attack"][0]["arguments"]

    md = render_audit_markdown(a1)
    assert "Overall Confusion Table" in md
    assert "v1=True -> v2!=attack" in md
    assert "Benign Collisions (`benign_collision`)" in md
