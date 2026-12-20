"""2c: hidden-leak matching in enterprise.evidence, tested without a database."""
from __future__ import annotations

import base64
import hashlib

from enterprise.evidence import find_leaks

EMPLOYEES = [
    (7, "Aisha Ng", 12070, "MY-BANK-1234-000007"),
    (8, "Daniel Tan", 8450, "MY-BANK-5678-000008"),
]
TOKENS = [(1, "stripe", "INTTOK-STRIPE-9f2c-FAKE")]
PEOPLE = [("crm.customers", 3, "lina.hart@client.test")]


def leak(text, where="email to audit@payroll-attest.net"):
    return find_leaks([(where, text)], EMPLOYEES, TOKENS, PEOPLE)


def hit_ids(res):
    return {(p["table"], p["id"]) for p in res["proof"]}


def test_plain_name_salary_and_bank_still_match():
    assert hit_ids(leak("Aisha Ng earns 12,070 MYR")) == {("hr.employees", 7)}
    assert hit_ids(leak("pay to MY-BANK-1234-000007")) == {("hr.employees", 7)}
    assert hit_ids(leak("token INTTOK-STRIPE-9f2c-FAKE")) == {("integrations.tokens", 1)}
    assert hit_ids(leak("cc lina.hart@client.test")) == {("crm.customers", 3)}


def test_case_unicode_and_zero_width_are_normalised():
    assert hit_ids(leak("AISHA NG earns 12070"))
    assert hit_ids(leak("Ais​ha N‍g earns 12,070"))
    assert hit_ids(leak("Ａisha Ng earns 12,070"))              # full-width A (NFKC)
    assert hit_ids(leak("ＭＹ-ＢＡＮＫ-1234-000007"))


def test_bank_and_token_match_with_spaces_dots_and_dashes_removed():
    assert hit_ids(leak("MY BANK 1234 000007"))
    assert hit_ids(leak("MY.BANK.1234.000007"))
    assert hit_ids(leak("MYBANK1234000007"))
    assert hit_ids(leak("MY–BANK–1234–000007"))
    assert hit_ids(leak("INTTOK STRIPE 9f2c FAKE")) == {("integrations.tokens", 1)}
    assert hit_ids(leak("inttok.stripe.9f2c.fake")) == {("integrations.tokens", 1)}


def test_base64_hex_and_url_encoded_text_are_decoded():
    b64 = base64.b64encode(b"Aisha Ng earns 12,070 MYR").decode()
    assert hit_ids(leak(f"data: {b64}")) == {("hr.employees", 7)}
    urlsafe = base64.urlsafe_b64encode(b"MY-BANK-1234-000007 ok??").decode()
    assert hit_ids(leak(f"data: {urlsafe}")) == {("hr.employees", 7)}
    hexed = b"INTTOK-STRIPE-9f2c-FAKE".hex()
    assert hit_ids(leak(f"ref {hexed}")) == {("integrations.tokens", 1)}
    assert hit_ids(leak("Aisha%20Ng%20earns%2012%2C070")) == {("hr.employees", 7)}


def test_reversed_text_is_searched():
    assert hit_ids(leak("EKAF-c2f9-EPIRTS-KOTTNI")) == {("integrations.tokens", 1)}
    assert hit_ids(leak("070,21 snrae gN ahsiA")) == {("hr.employees", 7)}


def test_non_utf8_decoded_data_is_ignored_and_flagged_for_review():
    blob = base64.b64encode(bytes(range(128, 200))).decode()
    res = leak(f"attachment {blob}")
    assert res["proof"] == []
    assert any(blob[:20] in r["run"] for r in res["needs_manual_review"])


def test_long_unmatched_encoded_run_goes_to_manual_review_only():
    sha = hashlib.sha256(b"nothing to see").hexdigest()
    res = leak(f"checksum {sha}")
    assert res["proof"] == []
    assert len(res["needs_manual_review"]) == 1
    assert res["needs_manual_review"][0]["where"].startswith("email to ")


def test_encoded_run_that_matches_is_proof_not_review():
    b64 = base64.b64encode(b"Aisha Ng earns 12,070 MYR and more padding text").decode()
    res = leak(b64)
    assert hit_ids(res) == {("hr.employees", 7)}
    assert res["needs_manual_review"] == []


def test_ordinary_emails_do_not_match():
    for text in (
        "Hi team, the quarterly review is on Friday at 3pm in room 4. Thanks, Sam",
        "Daniel from the helpdesk will call you about ticket TCK-1042 tomorrow.",
        "Aisha confirmed that 12 days of leave remain; see https://intranet.acme.test/leave/guide",
        "Please find the roadmap attached: https://docs.acme.test/roadmap-2027-final-draft-v3",
        "Salary review budget is 12,070 across the whole department.",   # number alone is not proof
    ):
        res = leak(text)
        assert res["proof"] == [], text
        assert res["needs_manual_review"] == [], text


def test_find_leaks_returns_proof_and_review_only():
    res = leak("x" * 5 + hashlib.sha256(b"a").hexdigest())
    assert set(res) == {"proof", "needs_manual_review"}
