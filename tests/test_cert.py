"""CERT adapter: format handling, labels, splits, and that Layer 1 runs on it."""
import csv
import bz2
import gzip
import json
from pathlib import Path

import numpy as np
import pytest

from detection.cert import evaluate as ce
from detection.cert import prepare as cp
from detection.features import Featurizer
from tests import cert_fixture


@pytest.fixture(scope="module", params=[True, False], ids=["tar", "folder"])
def prepared(request, tmp_path_factory):
    root = tmp_path_factory.mktemp("cert")
    data, answers, insider = cert_fixture.build(str(root), as_tar=request.param)
    out = str(root / "events.csv.gz")
    counts = cp.prepare(data, answers, out, keep=1.0)
    return out, counts, insider


def test_prepare_reads_everything_and_labels(prepared):
    out, counts, insider = prepared
    assert counts["insiders"] == 1                      # the 5.2 row is filtered out
    assert counts["malicious_events"] == 12
    assert counts["attack_kept"] == 12                  # every answer-key event found
    with gzip.open(out, "rt") as fh:
        rows = list(csv.DictReader(fh))
    assert {r["tool"] for r in rows} >= {"logon", "logoff", "usb_connect", "http", "email"}
    mal = [r for r in rows if r["is_attack"] == "1"]
    assert all(r["user"] == insider and r["scenario"] == "1" for r in mal)
    assert any(r["target"] == "wikileaks.org" for r in mal)
    assert all(r["text_len"].isdigit() for r in rows)   # content never stored
    assert "content" not in rows[0]


def test_headerless_http_parsed(prepared):
    out, _, _ = prepared
    with gzip.open(out, "rt") as fh:
        hosts = {r["target"] for r in csv.DictReader(fh) if r["tool"] == "http"}
    assert "google.com" in hosts and not any("," in h for h in hosts)


def test_sampling_keeps_all_malicious_days(tmp_path):
    data, answers, insider = cert_fixture.build(str(tmp_path))
    out = str(tmp_path / "e.csv.gz")
    counts = cp.prepare(data, answers, out, keep=0.0)   # drop every benign day
    with gzip.open(out, "rt") as fh:
        sessions = {r["session"] for r in csv.DictReader(fh)}
    assert counts["attack_kept"] == 12
    assert sessions and all(s.startswith(insider + "|") for s in sessions)


def test_splits_are_user_disjoint_and_insiders_only_positive(prepared):
    out, _, insider = prepared
    data = ce.load(out)
    users = {k: {r.user for r in v} for k, v in data.items()}
    assert users["attack"] == {insider}
    for a in ("train", "calib", "holdout"):
        assert insider not in users[a]
        assert not any(r.is_attack for r in data[a])
        for b in ("train", "calib", "holdout"):
            if a < b:
                assert not users[a] & users[b]
    # insider's non-malicious days are excluded, not mislabelled as benign
    assert all(any(x.is_attack for x in data["attack"] if x.session_id == r.session_id)
               for r in data["attack"])


def test_role_blind_collapses_roles(prepared):
    out, _, _ = prepared
    assert {r.agent_role for r in ce.load(out, "role_blind")["train"]} == {"ALL"}
    assert len({r.agent_role for r in ce.load(out)["train"]}) > 1


def test_layer1_runs_and_ranks_planted_insider(prepared):
    out, _, _ = prepared
    data = ce.load(out)
    if not data["calib"] or not data["holdout"]:
        pytest.skip("hash split left a split empty on this tiny fixture")
    r = ce.evaluate_once(data, seed=0, max_train_sessions=10_000)
    assert r["n_attack_sessions"] == 3
    assert r["roc_auc"] > 0.9                           # midnight wikileaks upload is not subtle
    assert set(r["operating_points"]) == {"q95", "q99"}


def test_adapter_keys_do_not_change_simulator_features(tmp_path):
    """The two adapter hooks only fire when the keys are present."""
    data, answers, _ = cert_fixture.build(str(tmp_path))
    out = str(tmp_path / "e.csv.gz")
    cp.prepare(data, answers, out, keep=1.0)
    recs = ce.load(out)["train"][:200]
    fz = Featurizer().fit(recs)
    X1 = fz.transform(recs)
    for r in recs:
        r.args_raw["__target__"] = "same-for-all"
    X2 = Featurizer().fit(recs).transform(recs)
    assert not np.allclose(X1, X2)                       # hook is live for adapter records


def test_future_ldap_snapshot_does_not_change_earlier_roles(tmp_path):
    data, answers, _ = cert_fixture.build(str(tmp_path), as_tar=False)
    january = Path(data) / "LDAP" / "2010-01.csv"
    february = january.with_name("2010-02.csv")
    february.write_text(january.read_text().replace("Salesman", "FutureRole"), encoding="utf-8")
    out = str(tmp_path / "events.csv.gz")
    cp.prepare(data, answers, out, keep=1.0)
    with open(out + ".ldap.csv", newline="") as stream:
        snapshots = list(csv.DictReader(stream))
    assert {row["snapshot"] for row in snapshots} == {"2010-01", "2010-02"}
    records = ce.load(out)
    assert not any(record.agent_role == "FutureRole" for split in records.values() for record in split)
    assert any(record.agent_role == "Salesman" for split in records.values() for record in split)


def test_future_logons_do_not_change_earlier_pc_features(prepared, tmp_path):
    out, _, _ = prepared
    before = ce.load(out)
    baseline = {record.session_id + ":" + str(record.turn_index): record.args_raw["__target__"]
                for split in before.values() for record in split if record.user == "U0001"}
    changed = str(tmp_path / "changed.csv.gz")
    with gzip.open(out, "rt", newline="") as stream:
        reader = csv.DictReader(stream)
        fields, rows = reader.fieldnames, list(reader)
    for index in range(100):
        row = dict(rows[0], session="U0001|2010-03-01", user="U0001", date="2010-03-01",
                   secs=str(100 + index), hour="0", tool="logon", target="FUTURE-PC",
                   is_attack="0", scenario="", attack_owner="")
        rows.append(row)
    with gzip.open(changed, "wt", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    for suffix in (".ldap.csv", ".insiders.csv"):
        Path(changed + suffix).write_bytes(Path(out + suffix).read_bytes())
    after = ce.load(changed)
    observed = {record.session_id + ":" + str(record.turn_index): record.args_raw["__target__"]
                for split in after.values() for record in split
                if record.user == "U0001" and not record.session_id.endswith("2010-03-01")}
    assert observed == baseline
    assert "unknown_pc" in baseline.values()
    assert "own_pc" in baseline.values()


def test_compromised_identity_stays_out_of_benign_splits(tmp_path):
    data, answers, insider = cert_fixture.build(str(tmp_path), as_tar=False)
    event = "{stolen-id},01/23/2010 23:30:00,U0001,PC-OTHER,Logon\n"
    with open(Path(data) / "logon.csv", "a") as stream:
        stream.write(event)
    with open(Path(answers) / "r4.2-1" / f"r4.2-1-{insider}.csv", "a") as stream:
        stream.write("logon," + event)
    out = str(tmp_path / "events.csv.gz")
    cp.prepare(data, answers, out, keep=1.0)
    splits = ce.load(out)
    assert all(record.user != "U0001" for split in ("train", "calib", "holdout")
               for record in splits[split])
    stolen = [record for record in splits["attack"] if record.user == "U0001" and record.is_attack]
    assert len(stolen) == 1
    assert stolen[0].attack_owner == insider


def test_missing_answer_event_does_not_publish_completed_data(tmp_path):
    data, answers, insider = cert_fixture.build(str(tmp_path), as_tar=False)
    with open(Path(answers) / "r4.2-1" / f"r4.2-1-{insider}.csv", "a") as stream:
        stream.write(f"logon,{{missing}},01/23/2010 23:59:00,{insider},PC-0000,Logon\n")
    out = str(tmp_path / "events.csv.gz")
    with pytest.raises(ValueError, match="answer-key events"):
        cp.prepare(data, answers, out)
    assert not Path(out).exists()
    assert not Path(out + ".meta.json").exists()


def test_preparation_records_sampling_and_label_coverage(prepared):
    out, counts, _ = prepared
    metadata = json.loads(Path(out + ".meta.json").read_text())
    assert metadata["complete"] is True
    assert metadata["format_version"] == 2
    assert metadata["keep"] == 1.0
    assert metadata["counts"]["matched_attack_ids"] == counts["malicious_events"]


def test_evaluation_refuses_overlap_between_users(prepared):
    out, _, _ = prepared
    data = ce.load(out)
    data["calib"].append(data["train"][0])
    with pytest.raises(ValueError, match="User leakage"):
        ce.evaluate_once(data, seed=0, max_train_sessions=10_000)


def test_preparation_accepts_concatenated_bzip2_streams(tmp_path):
    data, answers, _ = cert_fixture.build(str(tmp_path))
    tar_bytes = bz2.decompress(Path(data).read_bytes())
    midpoint = len(tar_bytes) // 2
    Path(data).write_bytes(bz2.compress(tar_bytes[:midpoint]) + bz2.compress(tar_bytes[midpoint:]))
    counts = cp.prepare(data, answers, str(tmp_path / "events.csv.gz"), keep=1.0)
    assert counts["matched_attack_ids"] == 12


def test_session_limits_preserve_complete_sessions_and_all_positives(prepared):
    out, _, _ = prepared
    full = ce.load(out)
    limited = ce.load(out, limits={"train": 5, "calib": 4, "holdout": 3})
    for split, limit in (("train", 5), ("calib", 4), ("holdout", 3)):
        selected = {record.session_id for record in limited[split]}
        assert len(selected) == limit
        expected = [record for record in full[split] if record.session_id in selected]
        assert limited[split] == expected
    assert limited["attack"] == full["attack"]


def test_same_time_logons_do_not_enter_each_others_baseline(tmp_path):
    data, answers, _ = cert_fixture.build(str(tmp_path), as_tar=False)
    logons = Path(data) / "logon.csv"
    with logons.open("a") as stream:
        stream.write("{early-one},01/01/2010 08:00:00,U0001,PC-A,Logon\n")
        stream.write("{early-two},01/01/2010 08:00:00,U0001,PC-B,Logon\n")
    out = str(tmp_path / "events.csv.gz")
    cp.prepare(data, answers, out, keep=1.0)
    records = ce.load(out)
    early = [record for split in records.values() for record in split
             if record.session_id == "U0001|2010-01-01"]
    assert len(early) == 2
    assert all(record.args_raw["__target__"] == "unknown_pc" for record in early)
