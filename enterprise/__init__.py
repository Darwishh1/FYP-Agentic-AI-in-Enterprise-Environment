"""ACME Corp, live: the enterprise agents working on a real (local Supabase) database.

db         per-agent Postgres logins from .env (scripts/setup_db_roles.py)
tools      real implementations of the graph's tools, run as the calling agent's login
surfaces   what an outsider can do (the attacker's only door) and what it can see
evidence   proof of theft: matches what left ACME against the source tables
attacker   the adaptive attacker agent (LLM, up to 3 rounds)
session    runs work and attacks through the real LangGraph + security gate
"""
