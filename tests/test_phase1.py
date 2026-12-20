"""Baseline Phase 1 regression tests.

These tests use only Python's standard-library unittest framework.  A
temporary SQLite database is selected before importing the application, so
the developer's real securevault.db and securevault.key are never used.
"""

import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


_TEST_DIR = tempfile.TemporaryDirectory(prefix="securevault-phase1-tests-")
_TEST_DB = Path(_TEST_DIR.name) / "test-securevault.db"

os.environ["SECUREVAULT_SECRET_KEY"] = "test-only-secret-value-with-at-least-32-characters"
os.environ["SECUREVAULT_DEBUG"] = "false"
os.environ["SECUREVAULT_COOKIE_SECURE"] = "false"
os.environ["SECUREVAULT_DATABASE_PATH"] = str(_TEST_DB)
os.environ["SECUREVAULT_ENCRYPTION_KEY_PATH"] = str(
    Path(_TEST_DIR.name) / "test-securevault.key"
)

import pyotp  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

import app as app_module  # noqa: E402
import database  # noqa: E402
from audit import get_audit_logs  # noqa: E402
from encryption import (  # noqa: E402
    decrypt_data,
    encrypt_data,
    get_encrypted_record,
    save_encrypted_record,
)


def tearDownModule():
    """Delete the temporary test database after all connections close."""

    _TEST_DIR.cleanup()


PASSWORD = "Correct-Horse-Battery-Staple-2026"
MFA_SECRET = pyotp.random_base32()


def csrf_from(response) -> str:
    match = re.search(
        r'name="csrf_token" value="([^"]+)"',
        response.get_data(as_text=True),
    )
    if not match:
        raise AssertionError("CSRF token was not found in the response")
    return match.group(1)


class SecureVaultPhase1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        database.initialize_database()
        password_hash = PasswordHasher().hash(PASSWORD)
        for username, role in (
            ("admin_test", "admin"),
            ("customer_test", "customer"),
            ("lockout_test", "customer"),
        ):
            database.create_user(username, password_hash, role, MFA_SECRET)

    def setUp(self):
        app_module.app.config.update(TESTING=True)
        self.client = app_module.app.test_client()
        for username in ("admin_test", "customer_test", "lockout_test"):
            database.reset_failed_attempts(username)
        # Replay prevention is tested separately; reset counters so each
        # baseline login test can use the current TOTP code independently.
        with database.database_connection() as connection:
            connection.execute("UPDATE users SET last_totp_counter = NULL")

    def login(self, username="admin_test", password=PASSWORD, otp=None):
        response = self.client.get("/")
        token = csrf_from(response)
        return self.client.post(
            "/",
            data={
                "csrf_token": token,
                "username": username,
                "password": password,
                "otp": otp if otp is not None else pyotp.TOTP(MFA_SECRET).now(),
            },
        )

    def test_secret_and_debug_come_from_configuration(self):
        self.assertNotEqual(
            app_module.app.secret_key,
            "CHANGE-THIS-TO-A-LONG-RANDOM-SECRET",
        )
        self.assertFalse(app_module.settings.debug)
        self.assertFalse(app_module.app.config["SESSION_COOKIE_SECURE"])
        self.assertTrue(app_module.app.config["SESSION_COOKIE_HTTPONLY"])

    def test_database_initialisation_and_schema(self):
        self.assertTrue(_TEST_DB.exists())
        with database.database_connection() as connection:
            tables = {
                row["name"]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            columns = {
                row["name"]: row["type"]
                for row in connection.execute("PRAGMA table_info(users)")
            }
        self.assertTrue(
            {"users", "audit_logs", "encrypted_customers"}.issubset(tables)
        )
        self.assertEqual(columns["locked_until"], "TEXT")

    def test_legacy_numeric_lock_value_is_normalised(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy_path = Path(directory) / "legacy.db"

            # closing() is required because sqlite3.Connection.__exit__
            # commits/rolls back but does not close the file.  An open
            # connection prevents deletion on Windows (WinError 32).
            with closing(sqlite3.connect(legacy_path)) as connection:
                with connection:
                    connection.execute(
                        """
                        CREATE TABLE users (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            username TEXT UNIQUE NOT NULL,
                            password_hash TEXT NOT NULL,
                            role TEXT NOT NULL DEFAULT 'customer',
                            mfa_secret TEXT,
                            failed_attempts INTEGER DEFAULT 0,
                            locked_until REAL DEFAULT 0
                        )
                        """
                    )
                    connection.execute(
                        "INSERT INTO users "
                        "(username, password_hash, locked_until) "
                        "VALUES (?, ?, ?)",
                        ("legacy_user", "not-a-real-hash", 0),
                    )

            database.initialize_database(legacy_path)

            with closing(sqlite3.connect(legacy_path)) as connection:
                locked_until = connection.execute(
                    "SELECT locked_until FROM users WHERE username = ?",
                    ("legacy_user",),
                ).fetchone()[0]
        self.assertIsNone(locked_until)

    def test_login_page_has_csrf_token_and_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(csrf_from(response))
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post(
            "/",
            data={
                "username": "admin_test",
                "password": PASSWORD,
                "otp": pyotp.TOTP(MFA_SECRET).now(),
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_successful_login_dashboard_and_logout(self):
        response = self.login()
        self.assertEqual(response.status_code, 302)
        self.assertIn("/dashboard", response.headers["Location"])

        dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn("Welcome, admin_test", dashboard.get_data(as_text=True))

        token = csrf_from(dashboard)
        logout = self.client.post("/logout", data={"csrf_token": token})
        self.assertEqual(logout.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_wrong_password_and_wrong_mfa_are_rejected(self):
        wrong_password = self.login(password="wrong-password-value")
        self.assertEqual(wrong_password.status_code, 200)
        self.assertIn(
            "Invalid login details or MFA code.",
            wrong_password.get_data(as_text=True),
        )

        self.client = app_module.app.test_client()
        wrong_mfa = self.login(otp="000000")
        # A generated code could theoretically be 000000; retry once with a
        # different value in that extremely unlikely case.
        if wrong_mfa.status_code == 302:
            self.client = app_module.app.test_client()
            database.reset_failed_attempts("admin_test")
            wrong_mfa = self.login(otp="111111")
        self.assertEqual(wrong_mfa.status_code, 200)

    def test_customer_cannot_access_admin_or_audit_pages(self):
        self.assertEqual(self.login("customer_test").status_code, 302)
        self.assertEqual(self.client.get("/customer").status_code, 200)
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.assertEqual(self.client.get("/audit-logs").status_code, 403)
        events = [row["event"] for row in get_audit_logs(limit=20)]
        self.assertIn("ACCESS_DENIED", events)

    def test_admin_can_access_audit_and_network_pages(self):
        self.assertEqual(self.login("admin_test").status_code, 302)
        self.assertEqual(self.client.get("/admin").status_code, 200)
        self.assertEqual(self.client.get("/audit-logs").status_code, 200)

        original_monitor = app_module.monitor_network
        app_module.monitor_network = lambda actor="SYSTEM": {
            "total_connections": 3,
            "status_counts": {"ESTABLISHED": 2, "LISTEN": 1},
            "alert": False,
            "timestamp": "test",
            "threshold": 150,
            "alert_reasons": [],
            "listening_ports": [5000],
            "arp": {"status": "no_baseline", "message": "No baseline.", "changed": []},
        }
        try:
            response = self.client.get("/network-monitor")
        finally:
            app_module.monitor_network = original_monitor
        self.assertEqual(response.status_code, 200)
        self.assertIn("Total Connections", response.get_data(as_text=True))

    def test_account_lockout_after_five_wrong_passwords(self):
        for _ in range(5):
            response = self.login(
                "lockout_test", password="wrong-password-value"
            )
            self.assertEqual(response.status_code, 200)
            self.client = app_module.app.test_client()

        user = database.get_user_by_username("lockout_test")
        self.assertIsNotNone(user["locked_until"])

        blocked = self.login("lockout_test")
        self.assertEqual(blocked.status_code, 200)
        self.assertIn(
            "Invalid login details or MFA code.",
            blocked.get_data(as_text=True),
        )

    def test_encryption_round_trip_and_tamper_detection(self):
        key = AESGCM.generate_key(bit_length=256)
        nonce, ciphertext = encrypt_data(
            "test income record", key, "TEST-CUSTOMER"
        )
        save_encrypted_record("TEST-CUSTOMER", nonce, ciphertext)
        stored_nonce, stored_ciphertext = get_encrypted_record("TEST-CUSTOMER")

        self.assertEqual(
            decrypt_data(
                stored_nonce, stored_ciphertext, key, "TEST-CUSTOMER"
            ),
            "test income record",
        )

        tampered = bytearray(stored_ciphertext)
        tampered[0] ^= 1
        with self.assertRaises(ValueError):
            decrypt_data(
                stored_nonce, bytes(tampered), key, "TEST-CUSTOMER"
            )


if __name__ == "__main__":
    unittest.main()
