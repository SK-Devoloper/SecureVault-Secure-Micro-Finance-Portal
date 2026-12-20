"""Tamper-detection demo on a COPY of the database.

WHY a copy: demonstrating tampering must never damage the real records.
This script copies the configured database to a temporary file, changes a
loan decision and an audit record in the copy only, and shows that the
HMAC/signature and hash-chain checks detect both changes.  The original
database is opened read-only for the copy and is not modified.
Run after at least one loan has been decided:  python tamper_demo.py
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from database import get_database_path


def main() -> int:
    source = get_database_path()
    if not source.exists():
        print("No database yet. Create the initial admin and decide a loan first.")
        return 1

    with tempfile.TemporaryDirectory(prefix="securevault-tamper-") as folder:
        copy_path = Path(folder) / "tamper-copy.db"
        shutil.copy2(source, copy_path)

        with closing(sqlite3.connect(copy_path)) as connection:
            connection.row_factory = sqlite3.Row
            loan = connection.execute(
                "SELECT id, status FROM loan_applications "
                "WHERE status != 'pending' ORDER BY id LIMIT 1"
            ).fetchone()
            audit = connection.execute(
                "SELECT id FROM audit_logs WHERE entry_hash IS NOT NULL "
                "ORDER BY id LIMIT 1"
            ).fetchone()
            if loan is None:
                print("No decided loan yet; approve/reject one, then rerun.")
                return 1
            flipped = "rejected" if loan["status"] == "approved" else "approved"
            connection.execute(
                "UPDATE loan_applications SET status = ? WHERE id = ?",
                (flipped, loan["id"]),
            )
            if audit is not None:
                connection.execute(
                    "UPDATE audit_logs SET details = 'tampered in demo copy' "
                    "WHERE id = ?",
                    (audit["id"],),
                )
            connection.commit()
            loan_id = loan["id"]

        # Point the app modules at the copy only for verification.
        os.environ["SECUREVAULT_DATABASE_PATH"] = str(copy_path)
        from audit import verify_audit_chain
        from services import get_loan_application

        checked = get_loan_application(loan_id)
        chain = verify_audit_chain()
        print(f"Tampered loan {loan_id} in copy: HMAC valid = {checked['hmac_valid']}, "
              f"signature = {checked['signature_status']}, "
              f"integrity valid = {checked['integrity_valid']}")
        print(f"Tampered audit copy: chain valid = {chain['valid']}, "
              f"failed record = {chain['failed_id']}")
        detected = (not checked["integrity_valid"]) and (not chain["valid"])
        print("RESULT:", "tampering detected" if detected else "NOT detected")
        print("Original database was not modified.")
        return 0 if detected else 1


if __name__ == "__main__":
    sys.exit(main())
