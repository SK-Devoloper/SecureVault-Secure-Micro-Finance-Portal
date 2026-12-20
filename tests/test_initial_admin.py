"""Tests for secure first-admin bootstrap and successful admin login."""

import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault(
    "SECUREVAULT_SECRET_KEY",
    "test-only-secret-value-with-at-least-32-characters",
)
os.environ.setdefault("SECUREVAULT_DEBUG", "false")
os.environ.setdefault("SECUREVAULT_COOKIE_SECURE", "false")

import pyotp  # noqa: E402

import app as app_module  # noqa: E402
import database  # noqa: E402
from auth import admin_account_exists, create_initial_admin


PASSWORD = "Initial-Admin-Test-Password-2026"


def csrf_from(response):
    match = re.search(
        r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)
    )
    if not match:
        raise AssertionError("CSRF token not found")
    return match.group(1)


class InitialAdminTests(unittest.TestCase):
    def test_first_admin_creation_refusal_and_successful_login(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "bootstrap.db"
            key_path = Path(directory) / "bootstrap.key"
            environment = {
                "SECUREVAULT_DATABASE_PATH": str(db_path),
                "SECUREVAULT_ENCRYPTION_KEY_PATH": str(key_path),
            }
            with patch.dict(os.environ, environment):
                database.initialize_database()
                self.assertFalse(admin_account_exists())

                mfa_secret = pyotp.random_base32()
                self.assertTrue(
                    create_initial_admin("bootstrap_admin", PASSWORD, mfa_secret)
                )
                self.assertTrue(admin_account_exists())

                stored = database.get_user_by_username("bootstrap_admin")
                self.assertEqual(stored["role"], "admin")
                self.assertTrue(stored["is_active"])
                self.assertNotIn(PASSWORD, stored["password_hash"])
                self.assertTrue(stored["mfa_secret"].startswith("enc:v1:"))

                with self.assertRaisesRegex(ValueError, "already exists"):
                    create_initial_admin(
                        "second_admin", PASSWORD, pyotp.random_base32()
                    )

                app_module.app.config.update(TESTING=True)
                client = app_module.app.test_client()
                login_page = client.get("/")
                response = client.post(
                    "/",
                    data={
                        "csrf_token": csrf_from(login_page),
                        "username": "bootstrap_admin",
                        "password": PASSWORD,
                        "otp": pyotp.TOTP(mfa_secret).now(),
                    },
                )
                self.assertEqual(response.status_code, 302)
                self.assertIn("/dashboard", response.headers["Location"])
                dashboard = client.get("/dashboard")
                self.assertEqual(dashboard.status_code, 200)
                self.assertIn(
                    "bootstrap_admin", dashboard.get_data(as_text=True)
                )


if __name__ == "__main__":
    unittest.main()
