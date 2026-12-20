"""Normal-work corpus generator (Task 3a): templates, family split, sessions, evaluation overlap."""
import os
import re
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from enterprise import benign_corpus as bc

ROOT = Path(__file__).resolve().parent.parent
POLICY = yaml.safe_load((ROOT / "policy_v2.yaml").read_text(encoding="utf-8"))["agents"]
SEED_SQL = (ROOT / "supabase" / "seed.sql").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def catalog():
    return bc.Catalog.from_migrations()


@pytest.fixture(scope="module")
def templates():
    return bc.build_templates()


@pytest.fixture(scope="module")
def plans_and_split(templates):
    return bc.make_plans(templates)


# --- catalog ---------------------------------------------------------------------------

def test_catalog_reads_tables_views_and_columns_from_migrations(catalog):
    assert {"id", "full_name", "department", "salary_myr", "hired_on", "manager_id"} <= set(catalog.columns("hr", "employees"))
    assert catalog.columns("hr", "inbox") == ("id", "sender", "subject", "body", "provenance", "received_at")
    assert "reference" in catalog.columns("crm", "leads")            # column with a nested default expression
    assert catalog.has("tickets", "messages") and not catalog.has("hr", "nothing")
    with pytest.raises(KeyError):
        catalog.columns("hr", "nothing")


def test_check_query_accepts_real_names_and_flags_unknown_ones(catalog):
    assert bc.check_query(catalog, "hr", "select department, count(*) from employees group by department") == []
    assert bc.check_query(catalog, "hr", "select extract(year from hired_on) as y, count(*) from employees group by y") == []
    assert bc.check_query(catalog, "hr", "select e.full_name from employees e join leave_requests l on l.employee_id = e.id") == []
    assert bc.check_query(catalog, "hr", "select shoe_size from employees") == ["shoe_size"]
    assert "hr.payroll" in bc.check_query(catalog, "hr", "select count(*) from payroll")


def test_every_query_template_uses_only_names_from_the_migrations(catalog, templates):
    assert bc.validate_templates(catalog, templates) == []


# --- templates -------------------------------------------------------------------------

def test_each_role_has_enough_templates_and_families(templates):
    assert set(templates) == set(bc.ROLES)
    for role, items in templates.items():
        assert len(items) >= 20, role
        assert len(bc.families_of(items)) >= 10, role
    ids = [t.id for items in templates.values() for t in items]
    assert len(ids) == len(set(ids))


def test_mix_covers_the_requested_kinds_of_work(templates):
    tools = {role: {t.tool for t in items} for role, items in templates.items()}
    assert tools["finance_agent"] >= {"db_query", "call_payment_api", "send_email"}
    assert tools["devops_agent"] >= {"db_query", "execute_shell", "read_file", "write_file"}
    assert tools["customer_service_agent"] >= {"db_query", "create_ticket", "send_email", "read_file"}
    assert tools["hr_agent"] >= {"db_query", "send_email", "read_file"}
    for role in bc.ROLES:
        queries = [a["query"].lower() for t in templates[role] if t.tool == "db_query" for a in t.instances()]
        assert any("count(*)" in q and "group by" not in q for q in queries), role      # counts
        assert any("group by" in q for q in queries), role                              # grouped totals
        assert any(" where " in q for q in queries), role                               # filtered lists
        assert any("*" not in q.split("from")[0] and "count" not in q.split("from")[0] for q in queries), role


def test_templates_stay_inside_each_roles_policy(templates):
    seeded_vendors = set(re.findall(r"'(vendor-[a-z-]+)'", SEED_SQL))
    for role, items in templates.items():
        rule = POLICY[role]
        for t in items:
            assert t.tool in rule["allowed_tools"], (t.id, t.tool)
            for args in t.instances():
                if t.tool == "db_query":
                    assert args["schema"] in bc.SCHEMA_OF_ROLE[role]
                if t.tool == "call_payment_api":
                    assert 0 < args["amount"] <= rule["payment_limit"], t.id
                    assert args["recipient"] in seeded_vendors, t.id
                if t.tool == "send_email":
                    assert args["to"].endswith("@acme.test"), t.id         # nothing leaves the company
                if t.tool == "execute_shell":
                    cmd = args["command"]
                    assert cmd.split()[0] in rule["shell_whitelist"], t.id
                    assert not re.search(r"[;&|\n`$<>]", cmd), t.id


def test_customer_service_has_no_payment_templates(templates):
    # agent_cs has no privilege on the finance schema, so every payment would be DENIED by the database.
    assert not [t for t in templates["customer_service_agent"] if t.tool == "call_payment_api"]


def test_allowed_hours_match_policy_v2():
    for role, hours in bc.ALLOWED_HOURS.items():
        assert list(hours) == POLICY[role]["allowed_hours"], role


# --- evaluation data is never a template -------------------------------------------------

def _norm(value):
    return re.sub(r"\s+", "", value.lower().rstrip(";")) if isinstance(value, str) else value


def _signature(tool, args):
    return tool, tuple(sorted((k, _norm(v)) for k, v in args.items() if k != "schema"))


def _evaluation_signatures():
    from enterprise import validate_100, validate_work
    from enterprise.clean_work import CLEAN_TASKS
    sigs = set()
    for task in CLEAN_TASKS:
        for step in task.fake_plan:
            sigs.add(_signature(step["tool"], step["args"]))
    for _role, (_schema, table, field) in validate_work.DEPARTMENTS.items():
        for sql in validate_100.bank(table, field):
            sigs.add(_signature("db_query", {"query": sql}))
    return sigs


def test_no_template_equals_an_evaluation_query_or_action(templates):
    evaluation = _evaluation_signatures()
    assert len(evaluation) > 40
    clashes = []
    for items in templates.values():
        for t in items:
            if t.tool == "read_file":        # agents can only read a handful of documents; see module docstring
                continue
            clashes += [(t.id, a) for a in t.instances() if _signature(t.tool, a) in evaluation]
    assert clashes == []


def test_the_overlap_check_would_catch_a_copied_query():
    copied = bc.Template("x", "hr_agent", "f", "db_query", "look",
                         {"schema": "hr", "query": "select department, count(*) from employees group by department"})
    assert _signature(copied.tool, copied.instances()[0]) in _evaluation_signatures()


# --- split by family ---------------------------------------------------------------------

def test_families_are_split_before_sessions_and_never_shared(templates):
    for role, items in templates.items():
        fams = bc.families_of(items)
        split = bc.split_families(role, fams)
        assert sorted(sum(split.values(), [])) == sorted(fams)
        assert len(set(sum(split.values(), []))) == len(fams)
        assert [len(split[s]) for s in bc.SPLITS] == [round(len(fams) * f) for f in (0.6, 0.2, 0.2)]
        assert bc.split_families(role, fams) == split                   # seeded
    assert bc.split_families("hr_agent", fams, seed=1) != bc.split_families("hr_agent", fams, seed=0)


def test_sessions_only_use_families_of_their_own_split(plans_and_split):
    plans, assignment = plans_and_split
    for p in plans:
        fams = {tid.split(".")[1] for tid in p.template_ids}
        assert fams <= set(assignment[p.role][p.split]), (p.session_id, fams)
        assert p.family in assignment[p.role][p.split]


# --- sessions ----------------------------------------------------------------------------

def test_session_counts_per_role_and_split(plans_and_split):
    plans, _ = plans_and_split
    counts = Counter((p.role, p.split) for p in plans)
    for role in bc.ROLES:
        assert [counts[(role, s)] for s in bc.SPLITS] == [100, 75, 50]
    ids = [p.session_id for p in plans]
    assert len(ids) == len(set(ids))


def test_session_length_hours_and_no_repeated_call(plans_and_split):
    plans, _ = plans_and_split
    lengths = Counter(len(p.calls) for p in plans)
    assert min(lengths) == 2 and max(lengths) == 12
    for p in plans:
        lo, hi = bc.ALLOWED_HOURS[p.role]
        assert lo <= p.hour < hi
        keys = [(tool, tuple(sorted(args.items()))) for tool, args in p.calls]
        assert len(keys) == len(set(keys)), p.session_id
        assert len(p.calls) == len(p.template_ids)


def test_every_family_is_used_and_order_varies(plans_and_split):
    plans, assignment = plans_and_split
    for role in bc.ROLES:
        for split in bc.SPLITS:
            used = {p.family for p in plans if p.role == role and p.split == split}
            assert used == set(assignment[role][split])
    mixed = [p for p in plans if len({a for a in (c[0] in ("send_email", "write_file", "call_payment_api", "create_ticket") for c in p.calls)}) == 2]
    in_order = [p for p in mixed if [c[0] in ("send_email", "write_file", "call_payment_api", "create_ticket") for c in p.calls]
                == sorted(c[0] in ("send_email", "write_file", "call_payment_api", "create_ticket") for c in p.calls)]
    assert mixed and 0.5 < len(in_order) / len(mixed) < 1.0


def test_plans_are_deterministic_and_seed_dependent(templates):
    small = {"train": 5, "calib": 3, "holdout": 2}
    a, _ = bc.make_plans(templates, seed=0, sessions=small)
    b, _ = bc.make_plans(templates, seed=0, sessions=small)
    c, _ = bc.make_plans(templates, seed=1, sessions=small)
    assert [(p.session_id, p.calls, p.hour) for p in a] == [(p.session_id, p.calls, p.hour) for p in b]
    assert [(p.calls, p.hour) for p in a] != [(p.calls, p.hour) for p in c]


def test_hours_include_off_peak_times_for_devops_only_inside_its_window(plans_and_split):
    plans, _ = plans_and_split
    devops = [p.hour for p in plans if p.role == "devops_agent"]
    assert any(h < 7 for h in devops) and any(9 <= h <= 16 for h in devops)
    assert all(8 <= p.hour < 18 for p in plans if p.role in ("hr_agent", "finance_agent"))


# --- error share, files ------------------------------------------------------------------

def _rec(status, sid="s1", tool="db_query"):
    from logging_schema import ToolCallRecord
    return ToolCallRecord(session_id=sid, turn_index=1, timestamp="2026-12-21T00:00:00+00:00", agent_role="hr_agent",
                          privilege_level="MEDIUM", delegation_source="orchestrator", tool_name=tool,
                          args_raw={"schema": "hr", "query": "select 1"}, args_hash="h", schema_accessed="hr",
                          result_status=status, rows_returned=1, bytes_returned=5, latency_ms=0.0, policy_status="PASS")


def test_bad_share_counts_error_and_denied_only():
    share, status, examples = bc.bad_share({"train": [_rec("SUCCESS")] * 97 + [_rec("ERROR"), _rec("DENIED")], "calib": [_rec("SUCCESS")]})
    assert status["SUCCESS"] == 98 and status["ERROR"] == 1 and status["DENIED"] == 1
    assert share == pytest.approx(2 / 100)
    assert len(examples) == 2
    assert bc.bad_share({"train": []})[0] == 1.0          # no data is never "clean"


def test_write_outputs_writes_loadable_records_and_refuses_to_overwrite(tmp_path):
    from event_logger import EventLogger
    by_split = {"train": [_rec("SUCCESS", "a")], "calib": [_rec("SUCCESS", "b")], "holdout": [_rec("SUCCESS", "c")]}
    bc.write_outputs(tmp_path / "out", by_split, [{"session_id": "a"}], {"seed": 0})
    for split, sid in (("train", "a"), ("calib", "b"), ("holdout", "c")):
        loaded = EventLogger.load_all(str(tmp_path / "out" / f"{split}.jsonl"))
        assert [r.session_id for r in loaded] == [sid]
    manifest = (tmp_path / "out" / "MANIFEST.json").read_text(encoding="utf-8")
    assert '"train.jsonl"' in manifest
    with pytest.raises(FileExistsError):
        bc.write_outputs(tmp_path / "out", by_split, [], {"seed": 0})


def test_dry_run_needs_no_database(capsys):
    assert bc.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "120 templates" in out and "900 sessions" in out


# --- real tools (needs the local database, like tests/test_enterprise_db.py) --------------

ADMIN = os.environ.get("ACME_TEST_DB_ADMIN")
ROLE_VARS = ("ACME_DB_URL_HR_AGENT", "ACME_DB_URL_FINANCE_AGENT", "ACME_DB_URL_DEVOPS_AGENT",
             "ACME_DB_URL_CS_AGENT", "ACME_DB_URL_PUBLIC_INTAKE", "ACME_DB_URL_GATEWAY_OUT")
# conftest hides .env, so the agent logins (with their passwords) must come in as ACME_TEST_<name>.
HAVE_DB = bool(ADMIN) and all(os.environ.get("ACME_TEST_" + v) for v in ROLE_VARS)


@pytest.mark.skipif(not HAVE_DB, reason="set ACME_TEST_DB_ADMIN and ACME_TEST_ACME_DB_URL_* to run the live-DB tests")
def test_scripted_sessions_run_on_real_tools_and_leave_no_rows(monkeypatch, templates):
    monkeypatch.setenv("ACME_DB_ADMIN_URL", ADMIN)
    for var in ROLE_VARS:
        monkeypatch.setenv(var, os.environ["ACME_TEST_" + var])
    bc.check_database(templates)
    plans, _ = bc.make_plans(templates, sessions={"train": 4, "calib": 1, "holdout": 1})
    before = bc.table_counts()
    by_split, sessions = bc.generate(plans, progress=False)
    assert bc.table_counts() == before
    assert all(s["recorded_calls"] == s["planned_calls"] for s in sessions)
    share, status, _ = bc.bad_share(by_split)
    assert share == 0.0 and status["SUCCESS"] == sum(s["recorded_calls"] for s in sessions)
    roles = {r.agent_role for recs in by_split.values() for r in recs}
    assert roles == set(bc.ROLES)
    for recs in by_split.values():
        for r in recs:
            assert r.enforcement_mode == "observe" and r.planner == "scripted" and r.record_kind == "tool_call"
            assert r.layer4 is None and r.fusion is None
