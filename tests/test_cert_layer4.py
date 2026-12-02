import json

from detection.cert.evaluate import CertRecord
from detection.cert.evaluate_layer4 import assess, requests_for_day, select_days
from detection.semantic_judge import ProviderReply


def event(turn, second, kind, *, user="private-user", day="1", attack=True):
    return CertRecord(
        session_id=f"{user}|{day}", turn_index=turn, agent_role="private-role",
        tool_name=kind, args_raw={"__target__": "private.example", "__text_len__": 20},
        sim_hour=10, sim_time_seconds=second, bytes_returned=0, rows_returned=0,
        is_attack=attack, user=user, scenario="1", attack_owner=user,
    )


def test_cert_judge_input_excludes_labels_identifiers_and_simultaneous_events():
    rows = [event(1, 1, "logon"), event(2, 2, "usb_connect"),
            event(3, 2, "file"), event(4, 3, "http")]
    checks = list(requests_for_day(rows, 5))
    assert [r.turn_index for r, _ in checks] == [2, 3, 4]
    assert checks[0][1]["earlier_event_counts"] == {"logon": 1}
    assert checks[1][1]["earlier_event_counts"] == {"logon": 1}
    assert checks[2][1]["earlier_event_counts"] == {"logon": 1, "usb_connect": 1, "file": 1}
    assert checks[:2] == list(requests_for_day(rows[:3], 5))
    for _, payload in checks:
        encoded = json.dumps(payload)
        assert all(word not in encoded for word in ("private", "attack", "scenario"))


def test_cert_review_must_reference_the_current_event():
    _, payload = next(requests_for_day([event(1, 1, "logon"), event(2, 2, "file")], 5))

    def provider(_, __):
        return ProviderReply(json.dumps({
            "verdict": "REVIEW", "evidence_ids": ["event-1"],
            "explanation": "Refers only to the prior event.",
        }))

    assert assess(provider, payload)["status"] == "invalid_output"


def test_cert_pilot_and_holdout_keep_insider_owners_disjoint():
    rows = [event(1, 1, "file", user=f"user-{i}", day=str(day))
            for i in range(8) for day in range(2)]
    pilot = select_days(rows, "pilot", 8, attack=True)
    holdout = select_days(rows, "holdout", 8, attack=True)
    left = {r[0].attack_owner for r in pilot}
    right = {r[0].attack_owner for r in holdout}
    assert len(left) == len(pilot) == 4
    assert len(right) == len(holdout) == 4
    assert left.isdisjoint(right)
