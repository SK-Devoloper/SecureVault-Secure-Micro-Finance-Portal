"""Tests for the functionality merge: Ed25519 signatures and lab scripts.

Temporary database/key paths are selected before importing app modules when
this file runs first during discovery.  No real database or key is touched.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_TEST_DIR = tempfile.TemporaryDirectory(prefix="securevault-merge-tests-")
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
os.environ.setdefault(
    "SECUREVAULT_SIGNING_KEY_PATH",
    str(Path(_TEST_DIR.name) / "loan_signing_key.pem"),
)

import database  # noqa: E402
import services  # noqa: E402
from signatures import sign_message, verify_signature  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def tearDownModule():
    _TEST_DIR.cleanup()


class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        database.initialize_database()
        for username, role in (
            ("merge_customer", "customer"),
            ("merge_officer", "loan_officer"),
        ):
            if not database.get_user_by_username(username):
                database.create_user(username, "unused-test-hash", role, None)

    def test_sign_and_verify_rejects_altered_message(self):
        signature, public_key = sign_message("loan=1|status=approved")
        self.assertTrue(
            verify_signature("loan=1|status=approved", signature, public_key)
        )
        self.assertFalse(
            verify_signature("loan=1|status=rejected", signature, public_key)
        )
        self.assertFalse(verify_signature("loan=1", "", public_key))
        self.assertFalse(verify_signature("loan=1", signature, "not-a-key"))

    def test_decided_loan_is_signed_and_tampering_is_detected(self):
        customer = services.get_user("merge_customer")
        officer = services.get_user("merge_officer")
        loan_id = services.create_loan_application(
            customer["id"], 100000, "Merge signature test loan", 12
        )
        pending = services.get_loan_application(loan_id)
        self.assertEqual(pending["signature_status"], "pending")

        self.assertTrue(
            services.decide_loan_application(
                loan_id, officer["id"], "approved", "Verified in test."
            )
        )
        decided = services.get_loan_application(loan_id)
        self.assertEqual(decided["signature_status"], "valid")
        self.assertTrue(decided["signature_valid"])
        self.assertTrue(decided["hmac_valid"])
        self.assertTrue(decided["integrity_valid"])

        # Direct database edit, as an attacker with file access might do.
        with database.database_connection() as connection:
            connection.execute(
                "UPDATE loan_applications SET status = 'rejected' WHERE id = ?",
                (loan_id,),
            )
        tampered = services.get_loan_application(loan_id)
        self.assertEqual(tampered["signature_status"], "invalid")
        self.assertFalse(tampered["hmac_valid"])
        self.assertFalse(tampered["integrity_valid"])

    def test_legacy_decided_loan_is_reported_unsigned_not_valid(self):
        customer = services.get_user("merge_customer")
        loan_id = services.create_loan_application(
            customer["id"], 50000, "Legacy unsigned test loan", 6
        )
        with database.database_connection() as connection:
            connection.execute(
                "UPDATE loan_applications SET status = 'approved', "
                "decision_signature = NULL, decision_public_key = NULL "
                "WHERE id = ?",
                (loan_id,),
            )
            row = connection.execute(
                "SELECT * FROM loan_applications WHERE id = ?", (loan_id,)
            ).fetchone()
            from encryption import integrity_hmac

            connection.execute(
                "UPDATE loan_applications SET integrity_hmac = ? WHERE id = ?",
                (integrity_hmac(services._loan_integrity_message(row)), loan_id),
            )
        legacy = services.get_loan_application(loan_id)
        self.assertEqual(legacy["signature_status"], "legacy_unsigned")
        self.assertFalse(legacy["signature_valid"])
        self.assertTrue(legacy["hmac_valid"])


class LabScriptTests(unittest.TestCase):
    def test_windows_scripts_are_manual_reversible_and_read_only_where_claimed(self):
        setup = (ROOT / "firewall_setup.ps1").read_text(encoding="utf-8")
        undo = (ROOT / "firewall_undo.ps1").read_text(encoding="utf-8")
        harden = (ROOT / "harden_check.ps1").read_text(encoding="utf-8")
        self.assertIn("Administrator", setup)
        self.assertIn("SecureVault Lab HTTPS", setup)
        self.assertIn("Remove-NetFirewallRule", undo)
        self.assertIn("read-only", harden.lower())
        self.assertNotIn("New-NetFirewallRule", harden)
        self.assertNotIn("Remove-NetFirewallRule", harden)

    def test_crypto_demo_runs_without_real_keys(self):
        env = dict(os.environ)
        result = subprocess.run(
            [sys.executable, "crypto_demo.py"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Tampered ciphertext rejected: yes", result.stdout)
        self.assertIn("Altered decision rejected: yes", result.stdout)


if __name__ == "__main__":
    unittest.main()
