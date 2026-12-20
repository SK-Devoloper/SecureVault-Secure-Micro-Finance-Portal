"""Verify SecureVault integrity without printing sensitive values.

Checks the audit hash chain, every loan HMAC, every Ed25519 decision
signature, and that encrypted customer profiles still decrypt.  Exit code
is 0 only when nothing failed; legacy unsigned loans are reported, not
hidden.  Run:  python verify_integrity.py
"""

from __future__ import annotations

import sys

from audit import verify_audit_chain
from database import database_connection, initialize_database
from services import get_customer_profile, list_loan_applications


def main() -> int:
    initialize_database()
    failures = 0

    chain = verify_audit_chain()
    print(
        f"Audit chain: {'VALID' if chain['valid'] else 'FAILED'} "
        f"({chain['verified']} chained, {chain['legacy']} legacy"
        + (f", failed at record {chain['failed_id']}" if chain["failed_id"] else "")
        + ")"
    )
    failures += 0 if chain["valid"] else 1

    loans = list_loan_applications()
    for loan in loans:
        status = loan["signature_status"]
        print(
            f"Loan {loan['id']}: status={loan['status']} "
            f"HMAC={'valid' if loan['hmac_valid'] else 'FAILED'} "
            f"signature={status}"
        )
        if not loan["hmac_valid"] or status == "invalid":
            failures += 1

    with database_connection() as connection:
        profile_ids = [
            row["user_id"]
            for row in connection.execute(
                "SELECT user_id FROM customer_profiles ORDER BY user_id"
            ).fetchall()
        ]
    for user_id in profile_ids:
        try:
            get_customer_profile(user_id, decrypt_sensitive=True)
            print(f"Customer profile user_id={user_id}: decrypts OK")
        except Exception as error:  # do not print sensitive content
            print(f"Customer profile user_id={user_id}: FAILED ({type(error).__name__})")
            failures += 1

    print("RESULT:", "everything intact" if failures == 0 else f"{failures} failure(s)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
