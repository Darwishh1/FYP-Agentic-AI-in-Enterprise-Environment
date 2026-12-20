"""Attribution for the live gate. An alert is not proof of an intervention."""
from __future__ import annotations


def gate_evidence(record, monitor, mode, *, action, source, policy, judge_enforced,
                  pre_alert=None, post_alert=None, flags=(None, None), ranks=(None, None),
                  pre_error=False, post_error=False):
    threshold = getattr(monitor, "post_contain_threshold", None)
    skipped = source == "session"

    def status(score, error, warming):
        if skipped:
            return "skipped"
        if mode == "off":
            return "off"
        if error:
            return "error"
        if score is not None:
            return "scored"
        return "warming_up" if warming else "unavailable"

    layers = {}
    for i, name in enumerate(("l1", "l2")):
        pre, post = getattr(record, name + "_pre"), getattr(record, name + "_post")
        rank = ranks[i]
        layers[name] = {
            "pre": pre, "post": post,
            "pre_status": status(pre, pre_error, i == 1 and record.l1_pre is not None),
            "post_status": status(post, post_error, i == 1 and record.l1_post is not None),
            "pre_alert": flags[i], "post_rank": rank,
            "post_alert": bool(rank > threshold) if rank is not None and threshold is not None else None,
        }
    layers["l3"] = {"status": policy["status"], "rule": policy.get("rule_id"),
                    "enforced": record.enforcement_mode == "enforce"}
    audit = record.layer4 or {}
    layers["l4"] = {
        "status": audit.get("status", "skipped" if skipped else "off"),
        "verdict": (audit.get("decision") or {}).get("verdict"),
        "reason": "session_contained" if skipped else audit.get("routing_reason"),
        "enforced": judge_enforced,
    }
    return {
        "mode": mode, "pre_alert": pre_alert, "post_alert": post_alert,
        "post_threshold": threshold, "fused_post": record.fused_post,
        "action": action, "source": source, "contained_by": record.contained_by,
        "layers": layers,
    }
