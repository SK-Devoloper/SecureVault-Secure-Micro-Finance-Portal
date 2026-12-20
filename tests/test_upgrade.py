"""Regression tests for the complete SecureVault upgrade.

Temporary database/key paths are selected before importing the app when this
file is run alone.  When run after test_phase1.py, the already-selected
temporary paths are reused.
"""

import os
import re
import tempfile
import unittest
from pathlib import Path


_TEST_DIR = tempfile.TemporaryDirectory(prefix="securevault-upgrade-tests-")
os.environ.setdefault(
    "SECUREVAULT_SECRET_KEY", "test-only-secret-value-with-at-least-32-characters"
)
os.environ.setdefault("SECUREVAULT_DEBUG", "false")
os.environ.setdefault("SECUREVAULT_COOKIE_SECURE", "false")
os.environ.setdefault(
    "SECUREVAULT_DATABASE_PATH", str(Path(_TEST_DIR.name) / "test.db")
)
os.environ.setdefault(
    "SECUREVAULT_ENCRYPTION_KEY_PATH", str(Path(_TEST_DIR.name) / "test.key")
)

import pyotp  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402

import app as app_module  # noqa: E402
import database  # noqa: E402
import services  # noqa: E402
from audit import log_event, verify_audit_chain  # noqa: E402
from network_monitor import detect_arp_spoofing, parse_arp_table  # noqa: E402
from phishing_awareness import evaluate_answers  # noqa: E402
from threat_assessment import build_assessment  # noqa: E402


def tearDownModule():
    _TEST_DIR.cleanup()


PASSWORD = "Upgrade-Test-Password-2026"
MFA_SECRET = pyotp.random_base32()
USERS = {
    "upgrade_admin": "admin",
    "upgrade_officer": "loan_officer",
    "upgrade_auditor": "auditor",
    "upgrade_customer": "customer",
    "upgrade_customer2": "customer",
    "upgrade_replay": "customer",
}


def csrf_from(response):
    match = re.search(
        r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)
    )
    if not match:
        raise AssertionError("CSRF token not found")
    return match.group(1)


class SecureVaultUpgradeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        database.initialize_database()
        password_hash = PasswordHasher().hash(PASSWORD)
        for username, role in USERS.items():
            if not database.get_user_by_username(username):
                database.create_user(username, password_hash, role, MFA_SECRET)

    def setUp(self):
        app_module.app.config.update(TESTING=True)
        self.client = app_module.app.test_client()
        with database.database_connection() as connection:
            connection.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, "
                "last_totp_counter = NULL, is_active = 1"
            )

    def login(self, username):
        response = self.client.get("/")
        return self.client.post(
            "/",
            data={
                "csrf_token": csrf_from(response),
                "username": username,
                "password": PASSWORD,
                "otp": pyotp.TOTP(MFA_SECRET).now(),
            },
        )

    def post_form(self, path, data):
        # Fetch a page containing a CSRF token in the current session.
        page = self.client.get("/dashboard")
        return self.client.post(
            path, data={"csrf_token": csrf_from(page), **data}
        )

    def ensure_profile_and_loan(self):
        self.assertEqual(self.login("upgrade_customer").status_code, 302)
        response = self.post_form(
            "/customer/profile",
            {
                "full_name": "Test Customer",
                "email": "customer@example.test",
                "phone": "0300-0000000",
                "national_id": "35202-1234567-1",
                "monthly_income_pkr": "85000",
                "address": "Test address",
                "repayment_history": "No missed payments in test data",
            },
        )
        self.assertEqual(response.status_code, 302)
        response = self.post_form(
            "/customer/loans/new",
            {"amount_pkr": "250000", "term_months": "12",
             "purpose": "Small business equipment"},
        )
        self.assertEqual(response.status_code, 302)
        loan_id = int(response.headers["Location"].rstrip("/").split("/")[-1])
        return loan_id

    def test_customer_profile_sensitive_fields_encrypted_at_rest(self):
        self.ensure_profile_and_loan()
        user = services.get_user("upgrade_customer")
        with database.database_connection() as connection:
            row = connection.execute(
                "SELECT sensitive_ciphertext FROM customer_profiles WHERE user_id = ?",
                (user["id"],),
            ).fetchone()
        self.assertNotIn(b"35202-1234567-1", row["sensitive_ciphertext"])
        profile = services.get_customer_profile(user["id"], decrypt_sensitive=True)
        self.assertEqual(profile["national_id"], "35202-1234567-1")
        self.assertEqual(profile["monthly_income_pkr"], 85000)

    def test_loan_ownership_officer_decision_and_auditor_read_only(self):
        loan_id = self.ensure_profile_and_loan()

        # Another customer cannot view the application.
        self.client = app_module.app.test_client()
        self.assertEqual(self.login("upgrade_customer2").status_code, 302)
        self.assertEqual(
            self.client.get(f"/customer/loans/{loan_id}").status_code, 403
        )

        # Loan officer can decrypt the record and approve once.
        self.client = app_module.app.test_client()
        self.assertEqual(self.login("upgrade_officer").status_code, 302)
        detail = self.client.get(f"/loan-officer/applications/{loan_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("35202-1234567-1", detail.get_data(as_text=True))
        response = self.client.post(
            f"/loan-officer/applications/{loan_id}",
            data={
                "csrf_token": csrf_from(detail),
                "decision": "approved",
                "decision_reason": "Income and repayment history verified.",
            },
        )
        self.assertEqual(response.status_code, 302)
        loan = services.get_loan_application(loan_id)
        self.assertEqual(loan["status"], "approved")
        self.assertTrue(loan["integrity_valid"])
        self.assertFalse(
            services.decide_loan_application(
                loan_id, services.get_user("upgrade_officer")["id"],
                "rejected", "Second decision must fail.",
            )
        )

        # Auditor sees the decision/integrity but not sensitive fields.
        self.client = app_module.app.test_client()
        self.assertEqual(self.login("upgrade_auditor").status_code, 302)
        detail = self.client.get(f"/auditor/applications/{loan_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertNotIn("35202-1234567-1", detail.get_data(as_text=True))
        self.assertIn("Integrity: Valid", detail.get_data(as_text=True))

    def test_admin_user_and_system_management(self):
        self.assertEqual(self.login("upgrade_admin").status_code, 302)
        self.assertEqual(self.client.get("/admin/users").status_code, 200)
        self.assertEqual(self.client.get("/admin/system").status_code, 200)

        page = self.client.get("/admin/users/new")
        response = self.client.post(
            "/admin/users/new",
            data={
                "csrf_token": csrf_from(page),
                "username": "created_by_admin",
                "password": "Created-User-Password-2026",
                "role": "customer",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Authenticator setup key", response.get_data(as_text=True))
        created = database.get_user_by_username("created_by_admin")
        self.assertTrue(created["mfa_secret"].startswith("enc:v1:"))

        response = self.post_form(
            "/admin/users/created_by_admin/toggle-active", {}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            services.get_user("created_by_admin")["is_active"], 0
        )

    def test_mfa_replay_is_blocked(self):
        self.assertEqual(self.login("upgrade_replay").status_code, 302)
        dashboard = self.client.get("/dashboard")
        self.client.post(
            "/logout", data={"csrf_token": csrf_from(dashboard)}
        )
        # Same TOTP code in the same time step must not work again.
        response = self.login("upgrade_replay")
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Invalid login details or MFA code.",
            response.get_data(as_text=True),
        )

    def test_audit_chain_detects_tampering(self):
        log_event("upgrade_admin", "CHAIN_TEST", "original details")
        self.assertTrue(verify_audit_chain()["valid"])
        with database.database_connection() as connection:
            row = connection.execute(
                "SELECT id, details FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            connection.execute(
                "UPDATE audit_logs SET details = ? WHERE id = ?",
                ("tampered details", row["id"]),
            )
        try:
            result = verify_audit_chain()
            self.assertFalse(result["valid"])
            self.assertEqual(result["failed_id"], row["id"])
        finally:
            with database.database_connection() as connection:
                connection.execute(
                    "UPDATE audit_logs SET details = ? WHERE id = ?",
                    (row["details"], row["id"]),
                )
        self.assertTrue(verify_audit_chain()["valid"])

    def test_network_arp_detection(self):
        parsed = parse_arp_table(
            "192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic\n"
            "192.168.1.10 11:22:33:44:55:66 dynamic"
        )
        self.assertEqual(parsed["192.168.1.1"], "aa:bb:cc:dd:ee:ff")
        result = detect_arp_spoofing(
            {"192.168.1.1": "00:11:22:33:44:55"}, parsed
        )
        self.assertEqual(result["status"], "alert")

    def test_phishing_and_threat_assessment_content(self):
        summary = evaluate_answers([2, 3, 2])
        self.assertEqual(summary["correct_responses"], 3)
        assessment = build_assessment()
        self.assertEqual(len(assessment["threats"]), 3)
        for threat in assessment["threats"]:
            self.assertTrue(threat["mitigations"])
            self.assertTrue(threat["residual_risk"])


if __name__ == "__main__":
    unittest.main()
