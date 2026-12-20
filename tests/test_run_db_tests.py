"""scripts/run_db_tests.py: reads only ACME_DB_* lines, localhost only, never shows a password."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "run_db_tests", Path(__file__).resolve().parents[1] / "scripts" / "run_db_tests.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

ENV_TEXT = """\
OPENAI_API_KEY=sk-should-never-be-read
# comment
ACME_DB_ADMIN_URL=postgresql://postgres:adminpw@127.0.0.1:54322/postgres
ACME_DB_URL_HR_AGENT="postgresql://agent_hr:hrpw9@127.0.0.1:54322/postgres"
ACME_DB_URL_FINANCE_AGENT=postgresql://agent_finance:finpw8@127.0.0.1:54322/postgres
UNRELATED=1
"""


def test_only_db_lines_are_read_and_quotes_are_stripped():
    got = mod.read_db_lines(ENV_TEXT)
    assert set(got) == {"ACME_DB_ADMIN_URL", "ACME_DB_URL_HR_AGENT", "ACME_DB_URL_FINANCE_AGENT"}
    assert got["ACME_DB_URL_HR_AGENT"].startswith("postgresql://agent_hr:")
    assert "sk-should-never-be-read" not in str(got)


def test_names_map_to_the_variables_the_tests_read():
    env = mod.build_test_env(mod.read_db_lines(ENV_TEXT))
    assert env["ACME_TEST_DB_ADMIN"].startswith("postgresql://postgres:")
    assert "ACME_TEST_ACME_DB_URL_HR_AGENT" in env  # tests read "ACME_TEST_" + "ACME_DB_URL_HR_AGENT"
    # every target variable is one the two test files actually look up
    root = Path(__file__).resolve().parent
    text = (root / "test_enterprise_db.py").read_text(encoding="utf-8") + (
        root / "test_fake_models.py").read_text(encoding="utf-8")
    assert "ACME_TEST_DB_ADMIN" in text and 'os.environ.get("ACME_TEST_" + var)' in text


def test_non_local_host_is_refused_without_echoing_the_url():
    urls = {"ACME_DB_ADMIN_URL": "postgresql://postgres:secretpw@db.example.com:5432/postgres"}
    with pytest.raises(ValueError) as exc:
        mod.check_local(urls)
    assert "ACME_DB_ADMIN_URL" in str(exc.value) and "secretpw" not in str(exc.value)
    mod.check_local(mod.read_db_lines(ENV_TEXT))  # localhost passes
    mod.check_local({"x": "postgresql://u:p@localhost:54322/postgres"})
    with pytest.raises(ValueError):
        mod.check_local({"x": "postgresql://u:p@10.0.0.5:54322/postgres"})


def test_scrub_removes_passwords_and_urls():
    urls = mod.read_db_lines(ENV_TEXT)
    out = mod.scrub("connect failed for postgresql://agent_hr:hrpw9@127.0.0.1:54322/postgres, bad pw finpw8", urls)
    assert "hrpw9" not in out and "finpw8" not in out and "adminpw" not in out
    assert "***" in out


def test_count_results_reads_junit():
    xml = '<testsuites><testsuite tests="5" failures="1" errors="0" skipped="2"/></testsuites>'
    assert mod.count_results(xml) == {"tests": 5, "failures": 1, "errors": 0, "skipped": 2, "passed": 2}
