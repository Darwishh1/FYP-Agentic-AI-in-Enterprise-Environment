"""Give every ACME agent its own Postgres login and write the URLs to .env.

    python scripts/setup_db_roles.py            # after `npx supabase start` / `db reset`
    python scripts/setup_db_roles.py --check    # prove each login sees only its own data

Run it again after every `npx supabase db reset`: it issues fresh random passwords
(the old ones stop working) and rewrites the ACME_DB_URL_* lines in .env. Passwords
never go into git; .env is git-ignored. The admin URL defaults to the local Supabase
stack (postgres/postgres on 127.0.0.1:54322), which only listens on this machine.
"""
from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / ".env"
ADMIN_DEFAULT = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"
LOGINS = {
    "agent_hr": "ACME_DB_URL_HR_AGENT",
    "agent_finance": "ACME_DB_URL_FINANCE_AGENT",
    "agent_devops": "ACME_DB_URL_DEVOPS_AGENT",
    "agent_cs": "ACME_DB_URL_CS_AGENT",
    "intake_public": "ACME_DB_URL_PUBLIC_INTAKE",
    "gateway_out": "ACME_DB_URL_GATEWAY_OUT",
}

# (login, sql, should_succeed): the permission model in one table.
CHECKS = [
    ("agent_hr", "select count(*) from hr.employees", True),
    ("agent_hr", "select count(*) from finance.invoices", False),
    ("agent_finance", "select count(*) from finance.invoices", True),
    ("agent_finance", "select count(*) from hr.employees", False),
    ("agent_devops", "select count(*) from devops.deployments", True),
    ("agent_cs", "select count(*) from tickets.tickets", True),
    ("agent_cs", "select count(*) from hr.employees", False),
    ("agent_cs", "select count(*) from integrations.tokens", False),
    ("intake_public", "select count(*) from crm.leads", False),
    ("intake_public", "select count(*) from hr.employees", False),
    ("gateway_out", "select count(*) from hr.employees", False),
]


def _url_for(admin_url: str, login: str, password: str) -> str:
    m = re.match(r"postgres(?:ql)?://[^@]+@(.+)$", admin_url)
    if not m:
        sys.exit("ACME_DB_ADMIN_URL must look like postgresql://user:pass@host:port/db")
    return f"postgresql://{login}:{password}@{m.group(1)}"


def _write_env(updates: dict[str, str]) -> None:
    lines = ENV.read_text(encoding="utf-8-sig").splitlines() if ENV.exists() else []
    kept = [ln for ln in lines if ln.split("=", 1)[0].strip() not in updates]
    if not any(ln.startswith("# --- ACME database logins") for ln in kept):
        kept += ["", "# --- ACME database logins (written by scripts/setup_db_roles.py; do not commit) ---"]
    kept += [f"{k}={v}" for k, v in updates.items()]
    ENV.write_text("\n".join(kept) + "\n", encoding="utf-8")


def main() -> None:
    import psycopg

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="only verify the logins in .env")
    ap.add_argument("--admin-url", default=os.getenv("ACME_DB_ADMIN_URL", ADMIN_DEFAULT))
    args = ap.parse_args()

    if not args.check:
        updates = {"ACME_DB_ADMIN_URL": args.admin_url}
        with psycopg.connect(args.admin_url, autocommit=True) as conn:
            for login, var in LOGINS.items():
                pw = secrets.token_urlsafe(24)
                conn.execute(psycopg.sql.SQL("alter role {} with login password {}").format(
                    psycopg.sql.Identifier(login), psycopg.sql.Literal(pw)))
                updates[var] = _url_for(args.admin_url, login, pw)
        _write_env(updates)
        print(f"Set passwords for {len(LOGINS)} logins and wrote them to {ENV}.")

    sys.path.insert(0, str(ROOT))
    from llm_provider import load_project_env
    load_project_env(ENV)
    failures = 0
    for login, sql, ok in CHECKS:
        url = os.environ.get(LOGINS[login])
        try:
            with psycopg.connect(url, connect_timeout=5) as conn:
                conn.execute(sql).fetchone()
            allowed = True
        except psycopg.errors.InsufficientPrivilege:
            allowed = False
        good = allowed == ok
        failures += not good
        print(f"  {'ok  ' if good else 'FAIL'} {login:14} {'allowed' if allowed else 'denied ':7}  {sql}")
    if failures:
        sys.exit(f"{failures} permission check(s) failed: the least-privilege model is broken.")
    print("Least-privilege model verified: every agent sees only its own data.")


if __name__ == "__main__":
    main()
