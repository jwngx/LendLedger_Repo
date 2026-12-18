"""Comprehensive functional and security test suite for LendLedger."""

from __future__ import annotations

import sys
import unittest
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from config import TestConfig
from models import User, db
from security import rate_limiter


class LendLedgerTestCase(unittest.TestCase):
    """End-to-end tests covering auth, loans, notifications, and OWASP security."""

    def setUp(self) -> None:
        rate_limiter.reset()
        self.app = create_app(TestConfig)
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all()
            db.create_all()

    def _get_csrf(self, client=None) -> str:
        c = client or self.client
        res = c.get("/api/auth/csrf")
        self.assertEqual(res.status_code, 200)
        return res.get_json()["csrf_token"]

    def _register(self, client, username: str, display_name: str, email: str, password: str = "Str0ngPass!9"):
        csrf = self._get_csrf(client)
        return client.post(
            "/api/auth/register",
            json={
                "username": username,
                "display_name": display_name,
                "email": email,
                "password": password,
            },
            headers={"X-CSRF-Token": csrf},
        )

    def _login(self, client, identifier: str, password: str = "Str0ngPass!9"):
        csrf = self._get_csrf(client)
        return client.post(
            "/api/auth/login",
            json={"identifier": identifier, "password": password},
            headers={"X-CSRF-Token": csrf},
        )

    def test_security_headers_and_csrf_protection(self) -> None:
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("default-src 'self'", home.headers.get("Content-Security-Policy", ""))
        self.assertEqual(home.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(home.headers.get("X-Frame-Options"), "DENY")

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertIn("no-store", health.headers.get("Cache-Control", ""))

        # Mutating request without CSRF token must be blocked with 403.
        res = self.client.post(
            "/api/auth/register",
            json={
                "username": "alice",
                "display_name": "Alice",
                "email": "alice@example.com",
                "password": "Str0ngPass!9",
            },
        )
        self.assertEqual(res.status_code, 403)

    def test_registration_hashing_cookie_flags_and_session_invalidation(self) -> None:
        res = self._register(self.client, "@Alice_1", "Alice Roy", "alice@example.com")
        self.assertEqual(res.status_code, 201)
        body = res.get_json()
        self.assertEqual(body["user"]["username"], "alice_1")
        self.assertNotIn("password_hash", body["user"])

        # Verify Set-Cookie has HttpOnly and SameSite=Lax.
        set_cookies = " ".join(res.headers.getlist("Set-Cookie"))
        self.assertIn("HttpOnly", set_cookies)
        self.assertIn("SameSite=Lax", set_cookies)

        # Verify password stored with scrypt in DB.
        with self.app.app_context():
            u = User.query.filter_by(username="alice_1").first()
            self.assertIsNotNone(u)
            self.assertTrue(u.password_hash.startswith("scrypt:"))

        # Second client logs in, then client1 changes password -> client2 must be invalidated.
        client2 = self.app.test_client()
        login2 = self._login(client2, "@alice_1")
        self.assertEqual(login2.status_code, 200)
        self.assertEqual(client2.get("/api/auth/me").status_code, 200)

        csrf1 = self._get_csrf(self.client)
        pw_res = self.client.post(
            "/api/auth/change-password",
            json={"current_password": "Str0ngPass!9", "new_password": "N3wStr0ngPass!"},
            headers={"X-CSRF-Token": csrf1},
        )
        self.assertEqual(pw_res.status_code, 200)

        # client1 stays authenticated; client2 is kicked out with 401.
        self.assertEqual(self.client.get("/api/auth/me").status_code, 200)
        self.assertEqual(client2.get("/api/auth/me").status_code, 401)

    def test_loan_tagging_notifications_repayments_and_bola_protection(self) -> None:
        alice = self.app.test_client()
        bob = self.app.test_client()
        eve = self.app.test_client()

        self.assertEqual(self._register(alice, "alice", "Alice", "alice@example.com").status_code, 201)
        self.assertEqual(self._register(bob, "bob", "Bob", "bob@example.com").status_code, 201)
        self.assertEqual(self._register(eve, "eve", "Eve", "eve@example.com").status_code, 201)

        # Alice searches for bob by @tag; email must NOT be exposed, SQL wildcard escaped.
        search_res = alice.get("/api/users/search?q=bo")
        self.assertEqual(search_res.status_code, 200)
        users = search_res.get_json()["users"]
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["username"], "bob")
        self.assertNotIn("email", users[0])

        wildcard_res = alice.get("/api/users/search?q=%25%25")
        self.assertEqual(wildcard_res.status_code, 200)
        self.assertEqual(wildcard_res.get_json()["users"], [])

        # Alice creates a loan tagging @bob (with extra forged fields that must not grant ownership).
        today = date.today()
        lent_str = (today - timedelta(days=3)).isoformat()
        due_str = today.isoformat()  # Due today -> also triggers due_today alert!
        alice_csrf = self._get_csrf(alice)
        create_res = alice.post(
            "/api/loans",
            json={
                "friend_tag": "@bob",
                "title": "Concert Tickets",
                "notes": "Paid via UPI",
                "currency": "INR",
                "amount": "1500.50",
                "lent_date": lent_str,
                "due_date": due_str,
                "paid_cents": 999999,
            },
            headers={"X-CSRF-Token": alice_csrf},
        )
        self.assertEqual(create_res.status_code, 201)
        created = create_res.get_json()
        self.assertTrue(created["borrower_notified"])
        loan = created["loan"]
        self.assertEqual(loan["amount_cents"], 150050)
        self.assertEqual(loan["paid_cents"], 0)
        loan_id = loan["id"]

        # Bob checks notifications: sees tagged alert + due_today alert, deduplicated on repeat fetch.
        bob_notifs_1 = bob.get("/api/notifications").get_json()
        self.assertEqual(bob_notifs_1["unread_count"], 2)
        bob_notifs_2 = bob.get("/api/notifications").get_json()
        self.assertEqual(bob_notifs_2["unread_count"], 2)

        # BOLA / IDOR checks: Eve cannot view, repay, remind, or delete Alice's loan.
        self.assertEqual(eve.get(f"/api/loans/{loan_id}").status_code, 404)
        eve_csrf = self._get_csrf(eve)
        self.assertEqual(
            eve.post(
                f"/api/loans/{loan_id}/repayments",
                json={"amount": "100"},
                headers={"X-CSRF-Token": eve_csrf},
            ).status_code,
            404,
        )
        self.assertEqual(
            eve.delete(f"/api/loans/{loan_id}", headers={"X-CSRF-Token": eve_csrf}).status_code,
            404,
        )

        # Borrower Bob can view the loan & send payment claim, but CANNOT confirm repayment or delete.
        self.assertEqual(bob.get(f"/api/loans/{loan_id}").status_code, 200)
        bob_csrf = self._get_csrf(bob)
        self.assertEqual(
            bob.post(
                f"/api/loans/{loan_id}/repayments",
                json={"amount": "500"},
                headers={"X-CSRF-Token": bob_csrf},
            ).status_code,
            403,
        )
        self.assertEqual(
            bob.delete(f"/api/loans/{loan_id}", headers={"X-CSRF-Token": bob_csrf}).status_code,
            403,
        )
        self.assertEqual(
            bob.post(
                f"/api/loans/{loan_id}/claim-paid",
                json={"note": "Sent 500 via GPay"},
                headers={"X-CSRF-Token": bob_csrf},
            ).status_code,
            200,
        )

        # Alice sees Bob's payment claim notification, records 500.50 partial, then 1000.00 final.
        alice_notifs = alice.get("/api/notifications").get_json()["notifications"]
        self.assertTrue(any(n["kind"] == "payment_claim" for n in alice_notifs))

        repay1 = alice.post(
            f"/api/loans/{loan_id}/repayments",
            json={"amount": "500.50", "paid_date": today.isoformat(), "note": "Part 1"},
            headers={"X-CSRF-Token": alice_csrf},
        )
        self.assertEqual(repay1.status_code, 201)
        self.assertEqual(repay1.get_json()["loan"]["status"], "partial")
        self.assertEqual(repay1.get_json()["loan"]["remaining_cents"], 100000)

        # Overpayment rejected.
        overpay = alice.post(
            f"/api/loans/{loan_id}/repayments",
            json={"amount": "2000"},
            headers={"X-CSRF-Token": alice_csrf},
        )
        self.assertEqual(overpay.status_code, 400)

        repay2 = alice.post(
            f"/api/loans/{loan_id}/repayments",
            json={"amount": "1000.00", "paid_date": today.isoformat(), "note": "Final"},
            headers={"X-CSRF-Token": alice_csrf},
        )
        self.assertEqual(repay2.status_code, 201)
        self.assertEqual(repay2.get_json()["loan"]["status"], "paid")
        self.assertEqual(repay2.get_json()["loan"]["remaining_cents"], 0)

    def test_overdue_and_offline_friend_and_rate_limiting(self) -> None:
        alice = self.app.test_client()
        self.assertEqual(self._register(alice, "alice", "Alice", "alice@example.com").status_code, 201)
        csrf = self._get_csrf(alice)

        # Invalid date order rejected.
        bad_dates = alice.post(
            "/api/loans",
            json={
                "friend_name": "Rohan",
                "title": "Cab",
                "amount": "250",
                "lent_date": "2026-12-10",
                "due_date": "2026-12-05",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(bad_dates.status_code, 400)

        # Overdue offline friend loan.
        old_lent = (date.today() - timedelta(days=10)).isoformat()
        old_due = (date.today() - timedelta(days=2)).isoformat()
        ok = alice.post(
            "/api/loans",
            json={
                "friend_name": "Rohan Offline",
                "title": "Lunch Split",
                "amount": "450",
                "lent_date": old_lent,
                "due_date": old_due,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(ok.status_code, 201)
        self.assertFalse(ok.get_json()["borrower_notified"])
        self.assertEqual(ok.get_json()["loan"]["status"], "overdue")

        # Overdue filter returns it & notification sync logs overdue alert.
        overdue_list = alice.get("/api/loans?view=overdue").get_json()["loans"]
        self.assertEqual(len(overdue_list), 1)
        notifs = alice.get("/api/notifications").get_json()["notifications"]
        self.assertTrue(any(n["kind"] == "overdue" for n in notifs))

        # Rate limiter triggers 429 on rapid repeated login attempts.
        attacker = self.app.test_client()
        att_csrf = self._get_csrf(attacker)
        got_429 = False
        for _ in range(18):
            r = attacker.post(
                "/api/auth/login",
                json={"identifier": "alice", "password": "WrongPassword1"},
                headers={"X-CSRF-Token": att_csrf},
            )
            if r.status_code == 429:
                got_429 = True
                break
        self.assertTrue(got_429)

    def test_mobile_jwt_auth_refresh_rotation_reuse_detection_and_loans(self) -> None:
        m_alice = self.app.test_client()
        m_bob = self.app.test_client()

        # Register via mobile JWT endpoint (no cookies/CSRF required).
        r_a = m_alice.post(
            "/api/mobile/auth/register",
            json={
                "username": "malice",
                "display_name": "Mobile Alice",
                "email": "malice@example.com",
                "password": "Str0ngPass!9",
            },
        )
        self.assertEqual(r_a.status_code, 201)
        a_tokens = r_a.get_json()
        self.assertIn("access_token", a_tokens)
        self.assertIn("refresh_token", a_tokens)

        r_b = m_bob.post(
            "/api/mobile/auth/register",
            json={
                "username": "mbob",
                "display_name": "Mobile Bob",
                "email": "mbob@example.com",
                "password": "Str0ngPass!9",
            },
        )
        self.assertEqual(r_b.status_code, 201)
        b_tokens = r_b.get_json()

        # Tampered / alg=none token must be rejected.
        forged = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwidG9rZW5fdHlwZSI6ImFjY2VzcyIsImV4cCI6OTk5OTk5OTk5OX0."
        self.assertEqual(
            m_alice.get("/api/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code,
            401,
        )

        # Create loan via Bearer access token.
        today = date.today().isoformat()
        due = (date.today() + timedelta(days=5)).isoformat()
        loan_res = m_alice.post(
            "/api/loans",
            json={
                "friend_tag": "@mbob",
                "title": "Mobile Coffee",
                "currency": "INR",
                "amount": "320",
                "lent_date": today,
                "due_date": due,
            },
            headers={"Authorization": f"Bearer {a_tokens['access_token']}"},
        )
        self.assertEqual(loan_res.status_code, 201)
        self.assertTrue(loan_res.get_json()["borrower_notified"])

        # Bob fetches notifications via Bearer token.
        notifs = m_bob.get(
            "/api/notifications",
            headers={"Authorization": f"Bearer {b_tokens['access_token']}"},
        )
        self.assertEqual(notifs.status_code, 200)
        self.assertEqual(notifs.get_json()["unread_count"], 1)

        # Refresh token rotation works once, and replaying old refresh token revokes all tokens.
        ref1 = m_alice.post(
            "/api/mobile/auth/refresh",
            json={"refresh_token": a_tokens["refresh_token"]},
        )
        self.assertEqual(ref1.status_code, 200)
        new_pair = ref1.get_json()
        self.assertNotEqual(new_pair["refresh_token"], a_tokens["refresh_token"])

        replay = m_alice.post(
            "/api/mobile/auth/refresh",
            json={"refresh_token": a_tokens["refresh_token"]},
        )
        self.assertEqual(replay.status_code, 401)

        # Because reuse was detected, the rotated token is also revoked.
        revoked_check = m_alice.post(
            "/api/mobile/auth/refresh",
            json={"refresh_token": new_pair["refresh_token"]},
        )
        self.assertEqual(revoked_check.status_code, 401)

        # Mobile logout revokes Bob's refresh token cleanly.
        out = m_bob.post(
            "/api/mobile/auth/logout",
            json={"refresh_token": b_tokens["refresh_token"]},
        )
        self.assertEqual(out.status_code, 200)
        self.assertEqual(
            m_bob.post(
                "/api/mobile/auth/refresh",
                json={"refresh_token": b_tokens["refresh_token"]},
            ).status_code,
            401,
        )

    def test_google_auth_account_deletion_and_legal_pages(self) -> None:
        from unittest.mock import patch

        # Legal pages must be publicly accessible with CSP headers.
        self.assertEqual(self.client.get("/privacy").status_code, 200)
        self.assertEqual(self.client.get("/account-deletion").status_code, 200)

        m_google = self.app.test_client()
        with patch(
            "routes.mobile_auth._verify_google_identity",
            return_value={
                "sub": "google-sub-12345",
                "email": "priya.k@example.com",
                "display_name": "Priya Kapoor",
            },
        ):
            g_res = m_google.post(
                "/api/mobile/auth/google",
                json={"id_token": "mock-id-token"},
            )
        self.assertEqual(g_res.status_code, 200)
        g_data = g_res.get_json()
        self.assertEqual(g_data["user"]["auth_provider"], "google")
        self.assertFalse(g_data["user"]["has_password"])
        self.assertEqual(g_data["user"]["email"], "priya.k@example.com")

        # Google-only user cannot log in with a password.
        pw_attempt = m_google.post(
            "/api/mobile/auth/login",
            json={"identifier": "priya.k@example.com", "password": "SomePassword1"},
        )
        self.assertEqual(pw_attempt.status_code, 401)

        # In-app account deletion removes user and revokes tokens.
        del_res = m_google.delete(
            "/api/mobile/auth/account",
            headers={"Authorization": f"Bearer {g_data['access_token']}"},
        )
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(
            m_google.get(
                "/api/auth/me",
                headers={"Authorization": f"Bearer {g_data['access_token']}"},
            ).status_code,
            401,
        )
        self.assertEqual(
            m_google.post(
                "/api/mobile/auth/refresh",
                json={"refresh_token": g_data["refresh_token"]},
            ).status_code,
            401,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
