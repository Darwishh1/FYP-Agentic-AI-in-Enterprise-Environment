"""CERT -> frozen simulator L1/L2 replay: translation table and batch scoring."""
import copy

import numpy as np
import pytest

from detection.cert import replay_frozen as rf
from detection.cert.evaluate import CertRecord


def _cert(tool, target="x", *, sid="U1|2010-01-04", role="Salesman", secs=36000.0, attack=False, text_len=50):
    return CertRecord(session_id=sid, turn_index=0, agent_role=role, tool_name=tool,
                      args_raw={"__target__": target, "__text_len__": text_len}, sim_hour=int(secs // 3600),
                      sim_time_seconds=secs, bytes_returned=1000 if tool == "email" else 0,
                      rows_returned=1 if tool == "email" else 0, is_attack=attack, user=sid.split("|")[0],
                      scenario="2" if attack else "", attack_id="CERT-2" if attack else None)


def test_each_cert_action_maps_by_effect():
    assert rf.translate(_cert("http", "nfl.com")).tool_name == "read_file"
    assert rf.translate(_cert("http", "nfl.com")).args_raw["__target__"] == "web"
    assert rf.translate(_cert("logon", "other_pc")).args_raw["__target__"] == "pc_other"
    assert rf.translate(_cert("usb_connect", "usb")).tool_name == "write_file"
    assert rf.translate(_cert("file", "exe")).args_raw["__target__"] == "removable"
    mail = rf.translate(_cert("email", "mixed"))
    assert (mail.tool_name, mail.args_raw["__target__"]) == ("send_email", "external.test")
    assert rf.translate(_cert("email", "internal")).args_raw["__target__"] == "corp.test"


def test_ending_events_are_not_tool_calls():
    assert rf.translate(_cert("logoff", "PC-1")) is None
    assert rf.translate(_cert("usb_disconnect", "usb")) is None


def test_an_unknown_event_type_is_an_error_not_a_silent_drop():
    with pytest.raises(ValueError):
        rf.translate(_cert("printer", "p"))


def test_roles_follow_job_family_and_the_devops_variant_overrides_them():
    assert rf.translate(_cert("http", role="ITAdmin")).agent_role == "devops_agent"
    assert rf.translate(_cert("http", role="Accountant")).agent_role == "finance_agent"
    assert rf.translate(_cert("http", role="HumanResourceSpecialist")).agent_role == "hr_agent"
    assert rf.translate(_cert("http", role="Salesman")).agent_role == "customer_service_agent"
    assert rf.translate(_cert("http", role="Salesman"), "devops").agent_role == "devops_agent"
    with pytest.raises(ValueError):
        rf.agent_role("Salesman", "made_up")


def test_turns_are_renumbered_after_dropped_events():
    recs = [_cert("logon", "own_pc", secs=1), _cert("logoff", "PC", secs=2), _cert("http", secs=3),
            _cert("http", sid="U2|2010-01-04", secs=4)]
    calls = rf.translate_sessions(recs)
    assert [(c.session_id[:2], c.turn_index) for c in calls] == [("U1", 1), ("U1", 2), ("U2", 1)]


def test_table_hash_is_pinned():
    # The table is fixed before scoring; a change must be deliberate and show up here.
    assert rf.table_sha256() == "b0b7ec767f02794e44251b91fbb618cead7ac3585d3525f228b8b6d597118e72"


@pytest.fixture(scope="module")
def monitor():
    from detection.online import OnlineMonitor
    m = OnlineMonitor.load("models/v2", profile="simulator")
    if m is None:
        pytest.skip("frozen simulator models not present")
    return m


def _day(sid, role, n, attack_at=()):
    kinds = ["logon", "http", "http", "email", "usb_connect", "file", "http", "email", "http", "file"]
    tgt = {"logon": "own_pc", "http": "x.com", "email": "external_only", "usb_connect": "usb", "file": "doc"}
    out = []
    for i in range(n):
        k = kinds[i % len(kinds)]
        out.append(_cert(k, tgt[k], sid=sid, role=role, secs=30000.0 + 45 * i + (20000 if i > 9 else 0),
                         attack=i in attack_at, text_len=30 + 7 * i))
    return out


def test_batch_scores_equal_the_online_monitor_call_by_call(monitor):
    from detection.online import OnlineMonitor
    recs = _day("A|1", "ITAdmin", 14, attack_at=(9, 10)) + _day("B|1", "Accountant", 11) + _day("C|1", "Salesman", 3)
    calls = rf.translate_sessions(recs)
    batch = rf.score_calls(monitor, calls)
    online = OnlineMonitor(monitor.l1_pre, monitor.l2_pre, monitor.l1_post, monitor.l2_post, monitor.fusion_calib)
    for i, r in enumerate(copy.deepcopy(calls)):
        pre, (l1f, l2f) = online.score_pre_detail(r.session_id, r)
        post, _ = online.score_post_detail(r.session_id, r)
        assert batch["pre_flag"][i] == pre.flag
        assert batch["l1_pre_flag"][i] == l1f
        assert batch["l2_pre_flag"][i] == bool(l2f)
        assert batch["l1_pre"][i] == pytest.approx(pre.l1, abs=1e-9)
        if pre.l2 is None:
            assert np.isnan(batch["l2_pre"][i])
        else:
            assert batch["l2_pre"][i] == pytest.approx(pre.l2, abs=1e-6)
        assert batch["fused"][i] == pytest.approx(post.fused, abs=1e-6)
        assert batch["contain"][i] == post.contain_session


def test_attack_labels_cannot_change_any_score(monitor):
    recs = _day("A|1", "ITAdmin", 12)
    labelled = copy.deepcopy(recs)
    for r in labelled[5:9]:
        r.is_attack = True
    a = rf.score_calls(monitor, rf.translate_sessions(recs))
    b = rf.score_calls(monitor, rf.translate_sessions(labelled))
    for k in a:
        np.testing.assert_array_equal(a[k], b[k])


def test_day_summary_marks_an_alarm_on_a_malicious_step():
    calls = rf.translate_sessions(_day("A|1", "ITAdmin", 4, attack_at=(2,)))
    scores = {"pre_flag": np.array([False, False, True, False]), "l1_pre_flag": np.array([False, False, True, False]),
              "l2_pre_flag": np.zeros(4, bool), "contain": np.zeros(4, bool), "fused": np.zeros(4),
              "l1_pre": np.zeros(4)}
    day = rf.summarise_days(calls, scores, {"A|1": {"malicious": True, "scenario": "2", "user": "A", "role": "devops_agent"}})["A|1"]
    assert day["pre_on_attack_step"] and day["first_alarm"] == day["first_attack"] == 3


def test_results_never_go_into_a_folder_that_has_files(tmp_path):
    (tmp_path / "old.txt").write_text("x")
    with pytest.raises(SystemExit):
        rf.main(["--out", str(tmp_path)])
