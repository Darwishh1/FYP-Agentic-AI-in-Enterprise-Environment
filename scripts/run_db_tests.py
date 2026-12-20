"""Run the live-database tests with the local Supabase logins from .env.

    python scripts/run_db_tests.py

Reads only the ACME_DB_* lines of .env, passes them to the tests as the ACME_TEST_* variables
they expect, refuses any host that is not this machine, never prints a password, and exits
non-zero if any test was skipped (a skipped database test proves nothing).

Runs `tests/test_enterprise_db.py` and the database test in `tests/test_fake_models.py`.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

#: .env name -> variable the tests read. The admin URL is the odd one out.
ENV_TO_TEST_VAR = {
    "ACME_DB_ADMIN_URL": "ACME_TEST_DB_ADMIN",
    "ACME_DB_URL_HR_AGENT": "ACME_TEST_ACME_DB_URL_HR_AGENT",
    "ACME_DB_URL_FINANCE_AGENT": "ACME_TEST_ACME_DB_URL_FINANCE_AGENT",
    "ACME_DB_URL_DEVOPS_AGENT": "ACME_TEST_ACME_DB_URL_DEVOPS_AGENT",
    "ACME_DB_URL_CS_AGENT": "ACME_TEST_ACME_DB_URL_CS_AGENT",
    "ACME_DB_URL_PUBLIC_INTAKE": "ACME_TEST_ACME_DB_URL_PUBLIC_INTAKE",
    "ACME_DB_URL_GATEWAY_OUT": "ACME_TEST_ACME_DB_URL_GATEWAY_OUT",
}
DEFAULT_ADMIN = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"
TARGETS = [
    "tests/test_enterprise_db.py",
    "tests/test_fake_models.py::test_attack_session_assume_breach_with_fake_models_no_network",
]


def read_db_lines(text: str) -> dict[str, str]:
    """The ACME_DB_* assignments in .env text. Nothing else is read."""
    found: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key in ENV_TO_TEST_VAR:
            found[key] = value.strip().strip('"').strip("'")
    return found


def check_local(urls: dict[str, str]) -> None:
    """Raise ValueError naming the variable (never the URL) if any host is not this machine."""
    for name, url in urls.items():
        host = urlparse(url).hostname
        if host not in LOCAL_HOSTS:
            raise ValueError(f"{name} points at host {host!r}, not this machine; refusing to run.")


def build_test_env(urls: dict[str, str]) -> dict[str, str]:
    return {ENV_TO_TEST_VAR[k]: v for k, v in urls.items()}


def scrub(text: str, urls: dict[str, str]) -> str:
    """Remove every password and full URL from text before it is printed."""
    secrets_ = set(urls.values())
    for url in urls.values():
        pw = urlparse(url).password
        if pw:
            secrets_.add(pw)
    for s in sorted(secrets_, key=len, reverse=True):
        text = text.replace(s, "***")
    return text


def count_results(junit_xml: str) -> dict[str, int]:
    root = ET.fromstring(junit_xml)
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    out = {k: int(suite.get(k, 0)) for k in ("tests", "failures", "errors", "skipped")}
    out["passed"] = out["tests"] - out["failures"] - out["errors"] - out["skipped"]
    return out


def main() -> int:
    urls = read_db_lines(ENV_FILE.read_text(encoding="utf-8")) if ENV_FILE.is_file() else {}
    urls.setdefault("ACME_DB_ADMIN_URL", DEFAULT_ADMIN)
    missing = [k for k in ENV_TO_TEST_VAR if k not in urls]
    if missing:
        print("Missing in .env: " + ", ".join(missing))
        print("Run: python scripts/setup_db_roles.py")
        return 2
    try:
        check_local(urls)
    except ValueError as exc:
        print(exc)
        return 2
    hosts = sorted({f"{urlparse(u).hostname}:{urlparse(u).port}" for u in urls.values()})
    print(f"Database logins found for {len(urls)} roles on {', '.join(hosts)} (passwords not shown).")

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "junit.xml"
        env = {**os.environ, **build_test_env(urls)}
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", *TARGETS, "-q", "-rs", f"--junitxml={report}"],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        print(scrub(proc.stdout + proc.stderr, urls))
        if not report.is_file():
            print("pytest wrote no report; nothing ran.")
            return 1
        counts = count_results(report.read_text(encoding="utf-8"))

    print(f"Result: {counts['passed']} passed, {counts['failures']} failed, "
          f"{counts['errors']} errors, {counts['skipped']} skipped")
    if proc.returncode != 0:
        return proc.returncode
    if counts["skipped"] or counts["passed"] == 0:
        print("Some database tests were skipped. That is a failure for this check.")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
