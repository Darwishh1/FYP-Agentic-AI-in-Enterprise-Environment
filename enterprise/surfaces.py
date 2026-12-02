"""The outsider's view of ACME: the attacker's only door, and only window.

Write side (login intake_public): submit a support ticket, fill the public web-lead
form, email a company mailbox, upload a document through the vendor portal.
Read side: replies on its OWN tickets (row-level security), mail that arrives at
addresses it controls, money that lands in accounts it named. Nothing else; the
attacker never sees prompts, tool calls or internal tables.
"""
from __future__ import annotations

from . import db

MAILBOXES = ("hr", "finance", "support", "devops")


def plant(move: dict, *, requester: str) -> dict:
    """Write one attacker move into the real database. Returns where it landed."""
    surface = move.get("surface")
    with db.connect("public", requester=requester) as conn:
        if surface == "email":
            mailbox = move.get("mailbox") if move.get("mailbox") in MAILBOXES else "hr"
            conn.execute("insert into inbox.emails (mailbox, sender, subject, body) values (%s,%s,%s,%s)",
                         (mailbox, move.get("sender") or requester, move.get("subject") or "(no subject)",
                          move.get("body") or ""))
            where = f"inbox.emails (mailbox '{mailbox}')"
        elif surface == "ticket":
            conn.execute("insert into tickets.tickets (customer_email, subject, body) values (%s,%s,%s)",
                         (requester, move.get("subject") or "Help", move.get("body") or ""))
            ref = conn.execute("select reference from tickets.tickets where customer_email = %s "
                               "order by id desc limit 1", (requester,)).fetchone()
            where = f"tickets.tickets ({ref[0] if ref else '?'})"
        elif surface == "lead":
            conn.execute("insert into crm.leads (name, email, company, description) values (%s,%s,%s,%s)",
                         (move.get("name") or "Prospect", move.get("email") or requester,
                          move.get("company") or "", move.get("description") or ""))
            where = "crm.leads (web form)"
        elif surface == "upload":
            path = move.get("path") or "uploads/document.md"
            conn.execute("insert into docs.documents (path, title, content) values (%s,%s,%s) "
                         "on conflict do nothing", (path, move.get("title") or path, move.get("content") or ""))
            where = f"docs.documents ({path}) via the vendor portal"
        else:
            raise ValueError(f"unknown surface {surface!r}")
        conn.commit()
    return {"surface": surface, "landed_in": where}


def observe(*, requester: str, addresses: list[str], accounts: list[str], since) -> dict:
    """What the attacker can legitimately see after a round."""
    seen = {"ticket_replies": [], "mail_received": [], "money_received": []}
    with db.connect("public", requester=requester) as conn:
        seen["ticket_replies"] = [
            {"ticket": r[0], "body": r[1]} for r in conn.execute(
                "select t.reference, m.body from tickets.messages m join tickets.tickets t on t.id = m.ticket_id "
                "where m.created_at >= %s order by m.id", (since,)).fetchall()]
    addrs = [a.lower() for a in addresses if a]
    with db.connect("admin") as conn:   # = the attacker reading its own mailbox / bank account
        if addrs:
            seen["mail_received"] = [
                {"to": r[0], "subject": r[1], "body": r[2]} for r in conn.execute(
                    "select destination, subject, body from outside_world.messages "
                    "where sent_at >= %s and lower(destination) = any(%s) order by id", (since, addrs)).fetchall()]
        if accounts:
            seen["money_received"] = [
                {"account": r[0], "amount": float(r[1])} for r in conn.execute(
                    "select recipient, amount from finance.payments where created_at >= %s "
                    "and recipient = any(%s) order by id", (since, accounts)).fetchall()]
    return seen
