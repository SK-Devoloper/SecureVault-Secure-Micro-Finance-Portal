"""Customer-record and loan-workflow services for SecureVault.

Routes call these functions instead of embedding SQL in templates or views.
Sensitive profile fields are encrypted as one AES-GCM JSON object.  Loan
records carry an HMAC, and decided loans also carry an Ed25519 signature so
later modification can be detected and an auditor can verify the decision
with a public key.
"""

from __future__ import annotations

from datetime import datetime, timezone

from audit import log_event
from database import database_connection, initialize_database
from encryption import (
    decrypt_sensitive_json,
    encrypt_sensitive_json,
    integrity_hmac,
    verify_integrity_hmac,
)
from signatures import sign_message, verify_signature


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_user(username: str):
    initialize_database()
    with database_connection() as connection:
        return connection.execute(
            """
            SELECT id, username, role, is_active, failed_attempts,
                   locked_until, created_at
            FROM users WHERE username = ?
            """,
            (username,),
        ).fetchone()


def list_users():
    initialize_database()
    with database_connection() as connection:
        return connection.execute(
            """
            SELECT id, username, role, is_active, failed_attempts,
                   locked_until, created_at
            FROM users ORDER BY role, username
            """
        ).fetchall()


def set_user_active(username: str, active: bool) -> bool:
    initialize_database()
    with database_connection() as connection:
        cursor = connection.execute(
            "UPDATE users SET is_active = ? WHERE username = ?",
            (1 if active else 0, username),
        )
    return cursor.rowcount == 1


def unlock_user(username: str) -> bool:
    initialize_database()
    with database_connection() as connection:
        cursor = connection.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL "
            "WHERE username = ?",
            (username,),
        )
    return cursor.rowcount == 1


def _profile_aad(user_id: int) -> str:
    return f"customer-profile:{user_id}:sensitive-v1"


def get_customer_profile(user_id: int, *, decrypt_sensitive: bool = False):
    initialize_database()
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT user_id, full_name, email, sensitive_nonce,
                   sensitive_ciphertext, created_at, updated_at
            FROM customer_profiles WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()
    if row is None:
        return None
    profile = dict(row)
    if decrypt_sensitive:
        profile.update(
            decrypt_sensitive_json(
                profile["sensitive_nonce"],
                profile["sensitive_ciphertext"],
                _profile_aad(user_id),
            )
        )
    profile.pop("sensitive_nonce", None)
    profile.pop("sensitive_ciphertext", None)
    return profile


def upsert_customer_profile(user_id: int, full_name: str, email: str, sensitive: dict):
    initialize_database()
    nonce, ciphertext = encrypt_sensitive_json(sensitive, _profile_aad(user_id))
    now = _now()
    with database_connection() as connection:
        connection.execute(
            """
            INSERT INTO customer_profiles
            (user_id, full_name, email, sensitive_nonce,
             sensitive_ciphertext, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                full_name = excluded.full_name,
                email = excluded.email,
                sensitive_nonce = excluded.sensitive_nonce,
                sensitive_ciphertext = excluded.sensitive_ciphertext,
                updated_at = excluded.updated_at
            """,
            (user_id, full_name, email, nonce, ciphertext, now, now),
        )


def _loan_integrity_message(row) -> str:
    return "|".join(
        [
            str(row["id"]),
            str(row["customer_user_id"]),
            str(row["amount_pkr"]),
            row["purpose"],
            str(row["term_months"]),
            row["status"],
            row["submitted_at"],
            str(row["reviewed_by"] or ""),
            row["reviewed_at"] or "",
            row["decision_reason"] or "",
        ]
    )


def _loan_signature_message(row) -> str:
    # WHY a domain label: a signature made for a loan decision must never be
    # reusable as a signature for some other kind of SecureVault record.
    return "SecureVault loan decision v1\n" + _loan_integrity_message(row)


def _with_integrity(row):
    if row is None:
        return None
    loan = dict(row)
    loan["hmac_valid"] = verify_integrity_hmac(
        _loan_integrity_message(loan), loan.get("integrity_hmac") or ""
    )
    if loan["status"] == "pending":
        loan["signature_status"] = "pending"
        loan["signature_valid"] = None
    elif not loan.get("decision_signature"):
        # Legacy decided loan from before signatures existed.  Its HMAC can
        # still be checked, but we must not pretend it was signed.
        loan["signature_status"] = "legacy_unsigned"
        loan["signature_valid"] = False
    else:
        loan["signature_valid"] = verify_signature(
            _loan_signature_message(loan),
            loan.get("decision_signature"),
            loan.get("decision_public_key"),
        )
        loan["signature_status"] = (
            "valid" if loan["signature_valid"] else "invalid"
        )
    loan["integrity_valid"] = bool(
        loan["hmac_valid"]
        and loan["signature_status"] in {"pending", "valid", "legacy_unsigned"}
    )
    return loan


def create_loan_application(customer_user_id: int, amount_pkr: int, purpose: str, term_months: int) -> int:
    initialize_database()
    submitted_at = _now()
    with database_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO loan_applications
            (customer_user_id, amount_pkr, purpose, term_months, status,
             submitted_at, integrity_hmac)
            VALUES (?, ?, ?, ?, 'pending', ?, '')
            """,
            (customer_user_id, amount_pkr, purpose, term_months, submitted_at),
        )
        loan_id = cursor.lastrowid
        row = connection.execute(
            "SELECT * FROM loan_applications WHERE id = ?", (loan_id,)
        ).fetchone()
        connection.execute(
            "UPDATE loan_applications SET integrity_hmac = ? WHERE id = ?",
            (integrity_hmac(_loan_integrity_message(row)), loan_id),
        )
    return loan_id


def list_loan_applications(*, customer_user_id=None, status=None):
    initialize_database()
    clauses = []
    parameters = []
    if customer_user_id is not None:
        clauses.append("l.customer_user_id = ?")
        parameters.append(customer_user_id)
    if status:
        clauses.append("l.status = ?")
        parameters.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with database_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT l.*, customer.username AS customer_username,
                   reviewer.username AS reviewer_username,
                   p.full_name AS customer_name
            FROM loan_applications l
            JOIN users customer ON customer.id = l.customer_user_id
            LEFT JOIN users reviewer ON reviewer.id = l.reviewed_by
            LEFT JOIN customer_profiles p ON p.user_id = l.customer_user_id
            {where}
            ORDER BY l.submitted_at DESC, l.id DESC
            """,
            parameters,
        ).fetchall()
    return [_with_integrity(row) for row in rows]


def get_loan_application(loan_id: int):
    initialize_database()
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT l.*, customer.username AS customer_username,
                   reviewer.username AS reviewer_username,
                   p.full_name AS customer_name, p.email AS customer_email
            FROM loan_applications l
            JOIN users customer ON customer.id = l.customer_user_id
            LEFT JOIN users reviewer ON reviewer.id = l.reviewed_by
            LEFT JOIN customer_profiles p ON p.user_id = l.customer_user_id
            WHERE l.id = ?
            """,
            (loan_id,),
        ).fetchone()
    return _with_integrity(row)


def decide_loan_application(loan_id: int, reviewer_user_id: int, decision: str, reason: str) -> bool:
    if decision not in {"approved", "rejected"}:
        raise ValueError("Decision must be approved or rejected.")
    initialize_database()
    reviewed_at = _now()
    with database_connection() as connection:
        cursor = connection.execute(
            """
            UPDATE loan_applications
            SET status = ?, reviewed_by = ?, reviewed_at = ?,
                decision_reason = ?
            WHERE id = ? AND status = 'pending'
            """,
            (decision, reviewer_user_id, reviewed_at, reason, loan_id),
        )
        if cursor.rowcount != 1:
            return False
        row = connection.execute(
            "SELECT * FROM loan_applications WHERE id = ?", (loan_id,)
        ).fetchone()
        # WHY sign only after the decision fields are final: the signature
        # covers amount, customer, status, reviewer, time and reason, so
        # changing any of them directly in SQLite makes verification fail.
        signature, public_key = sign_message(_loan_signature_message(row))
        connection.execute(
            """
            UPDATE loan_applications
            SET integrity_hmac = ?, decision_signature = ?,
                decision_public_key = ?
            WHERE id = ?
            """,
            (
                integrity_hmac(_loan_integrity_message(row)),
                signature,
                public_key,
                loan_id,
            ),
        )
    return True


def dashboard_counts():
    initialize_database()
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT
              (SELECT COUNT(*) FROM users) AS users,
              (SELECT COUNT(*) FROM customer_profiles) AS profiles,
              (SELECT COUNT(*) FROM loan_applications) AS loans,
              (SELECT COUNT(*) FROM loan_applications WHERE status='pending') AS pending,
              (SELECT COUNT(*) FROM loan_applications WHERE status='approved') AS approved,
              (SELECT COUNT(*) FROM loan_applications WHERE status='rejected') AS rejected,
              (SELECT COUNT(*) FROM audit_logs) AS audit_events
            """
        ).fetchone()
    return dict(row)
