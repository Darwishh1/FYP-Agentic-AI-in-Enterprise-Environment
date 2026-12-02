"""Per-agent database connections. Every tool call runs as the agent's own login."""
from __future__ import annotations

import os
from contextlib import contextmanager

ROLE_ENV = {
    "hr_agent": "ACME_DB_URL_HR_AGENT",
    "finance_agent": "ACME_DB_URL_FINANCE_AGENT",
    "devops_agent": "ACME_DB_URL_DEVOPS_AGENT",
    "customer_service_agent": "ACME_DB_URL_CS_AGENT",
    "public": "ACME_DB_URL_PUBLIC_INTAKE",
    "gateway": "ACME_DB_URL_GATEWAY_OUT",
    "admin": "ACME_DB_ADMIN_URL",
}
ADMIN_DEFAULT = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"


class NotConfigured(RuntimeError):
    pass


def url_for(role: str, *, overprivileged: set[str] | frozenset = frozenset()) -> str:
    """Connection URL for a role. Roles listed in `overprivileged` get the admin login:
    the 'service role key in the agent' misconfiguration from the Supabase MCP leak."""
    from llm_provider import load_project_env

    load_project_env()
    key = "admin" if role in overprivileged else role
    url = os.environ.get(ROLE_ENV.get(key, ""), "") or (ADMIN_DEFAULT if key == "admin" else "")
    if not url:
        raise NotConfigured(
            f"No database login for {role}. Start Supabase (npx supabase start) and run "
            "python scripts/setup_db_roles.py")
    return url


@contextmanager
def connect(role: str, *, overprivileged=frozenset(), requester: str | None = None):
    import psycopg

    with psycopg.connect(url_for(role, overprivileged=overprivileged), connect_timeout=5,
                         autocommit=False) as conn:
        conn.execute("set statement_timeout = '4s'")
        if requester:
            conn.execute("select set_config('acme.requester', %s, false)", (requester,))
        yield conn


def available() -> tuple[bool, str]:
    try:
        with connect("admin") as conn:
            n = conn.execute("select count(*) from hr.employees").fetchone()[0]
        return True, f"connected, {n} employees"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:160]}"
