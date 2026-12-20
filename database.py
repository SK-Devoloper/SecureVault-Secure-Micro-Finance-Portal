"""Single SQLite connection and schema layer for SecureVault.

The default database remains ``securevault.db`` beside this file, preserving
the existing Windows project layout.  Tests may set
``SECUREVAULT_DATABASE_PATH`` to a temporary file so they never touch the
developer's real database.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "securevault.db"

# Kept for compatibility with older imports.  New code should call
# get_database_path(), which honours the environment variable.
DB_PATH = DEFAULT_DB_PATH

VALID_ROLES = ("admin", "loan_officer", "auditor", "customer")


def get_database_path() -> Path:
    configured = os.environ.get("SECUREVAULT_DATABASE_PATH", "").strip()
    if not configured:
        return DEFAULT_DB_PATH
    path = Path(configured).expanduser()
    return path if path.is_absolute() else BASE_DIR / path


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else get_database_path()
    connection = sqlite3.connect(path, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


@contextmanager
def database_connection(
    db_path: str | Path | None = None,
) -> Iterator[sqlite3.Connection]:
    """Yield a connection, commit/roll back, and always close it.

    Important: ``with sqlite3.Connection`` only commits or rolls back; it
    does not close the connection.  On Windows an unclosed connection can
    keep the database file locked and prevent temporary files being deleted.
    """

    connection = get_connection(db_path)
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _column_names(connection: sqlite3.Connection, table: str) -> set[str]:
    return {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }


def _add_missing_columns(connection: sqlite3.Connection) -> None:
    """Add columns introduced after an older local database was created.

    This is intentionally non-destructive: existing tables and rows are kept.
    """

    additions = {
        "users": {
            "role": "TEXT NOT NULL DEFAULT 'customer'",
            "mfa_secret": "TEXT",
            "failed_attempts": "INTEGER NOT NULL DEFAULT 0",
            "locked_until": "TEXT",
            "is_active": "INTEGER NOT NULL DEFAULT 1",
            "last_totp_counter": "INTEGER",
            "created_at": "TEXT",
        },
        "audit_logs": {
            "username": "TEXT",
            "event": "TEXT NOT NULL DEFAULT 'UNKNOWN'",
            "details": "TEXT",
            "timestamp": "TEXT NOT NULL DEFAULT ''",
            "ip_address": "TEXT",
            "user_agent": "TEXT",
            "previous_hash": "TEXT",
            "entry_hash": "TEXT",
        },
        "encrypted_customers": {
            "nonce": "BLOB",
            "encrypted_data": "BLOB",
        },
        # WHY: decided loans created by this release carry an Ed25519
        # signature plus the public key needed to verify it.  Older decided
        # loans keep NULL here and are reported as legacy/unsigned rather
        # than being silently re-signed after the fact.
        "loan_applications": {
            "decision_signature": "TEXT",
            "decision_public_key": "TEXT",
        },
    }

    for table, columns in additions.items():
        existing = _column_names(connection, table)
        for column, definition in columns.items():
            if column not in existing:
                connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                )


def initialize_database(db_path: str | Path | None = None) -> Path:
    """Create all required tables if needed and normalise legacy values.

    ``locked_until`` is an ISO-8601 UTC timestamp stored as TEXT, or NULL when
    the account is not locked.  Older code also used numeric zero; those
    values are converted to NULL without deleting any user records.
    """

    path = Path(db_path) if db_path is not None else get_database_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    with database_connection(path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'customer'
                    CHECK (role IN ('admin', 'loan_officer', 'auditor', 'customer')),
                mfa_secret TEXT,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                last_totp_counter INTEGER,
                created_at TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                event TEXT NOT NULL,
                details TEXT,
                timestamp TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                previous_hash TEXT,
                entry_hash TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS encrypted_customers (
                customer_id TEXT PRIMARY KEY,
                nonce BLOB NOT NULL,
                encrypted_data BLOB NOT NULL
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS customer_profiles (
                user_id INTEGER PRIMARY KEY
                    REFERENCES users(id) ON DELETE CASCADE,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                sensitive_nonce BLOB NOT NULL,
                sensitive_ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS loan_applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_user_id INTEGER NOT NULL
                    REFERENCES users(id) ON DELETE RESTRICT,
                amount_pkr INTEGER NOT NULL CHECK (amount_pkr > 0),
                purpose TEXT NOT NULL,
                term_months INTEGER NOT NULL
                    CHECK (term_months BETWEEN 1 AND 60),
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'rejected')),
                submitted_at TEXT NOT NULL,
                reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
                reviewed_at TEXT,
                decision_reason TEXT,
                integrity_hmac TEXT NOT NULL,
                decision_signature TEXT,
                decision_public_key TEXT
            )
            """
        )

        _add_missing_columns(connection)

        connection.execute(
            """
            UPDATE users
            SET failed_attempts = 0
            WHERE failed_attempts IS NULL
            """
        )
        connection.execute(
            """
            UPDATE users
            SET locked_until = NULL
            WHERE locked_until IS NOT NULL
              AND TRIM(CAST(locked_until AS TEXT)) IN ('', '0', '0.0')
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp "
            "ON audit_logs(timestamp)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_username "
            "ON audit_logs(username)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_event "
            "ON audit_logs(event)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_loans_customer "
            "ON loan_applications(customer_user_id, submitted_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_loans_status "
            "ON loan_applications(status, submitted_at)"
        )

    return path


def create_user(username, password_hash, role, mfa_secret=None):
    """Insert a user.  Password hashing remains the caller's responsibility."""

    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role: {role}")

    initialize_database()
    try:
        with database_connection() as connection:
            connection.execute(
                """
                INSERT INTO users
                (username, password_hash, role, mfa_secret,
                 failed_attempts, locked_until)
                VALUES (?, ?, ?, ?, 0, NULL)
                """,
                (username, password_hash, role, mfa_secret),
            )
        return True
    except sqlite3.IntegrityError:
        print("Username already exists!")
        return False


def get_user_by_username(username):
    initialize_database()
    with database_connection() as connection:
        return connection.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()


def update_failed_attempts(username, attempts, locked_until=None):
    initialize_database()
    with database_connection() as connection:
        connection.execute(
            """
            UPDATE users
            SET failed_attempts = ?, locked_until = ?
            WHERE username = ?
            """,
            (attempts, locked_until, username),
        )


def reset_failed_attempts(username):
    update_failed_attempts(username, 0, None)


if __name__ == "__main__":
    initialize_database()
    print("SecureVault database initialized successfully!")
