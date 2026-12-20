
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from getpass import getpass

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)

from audit import log_event
from database import database_connection, initialize_database
from encryption import decrypt_mfa_secret, encrypt_mfa_secret


# Database access is centralised in database.py so the web app, CLI,
# audit logging, and tests all use the same schema and file location.

password_hasher = PasswordHasher()

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5

VALID_ROLES = [
    "admin",
    "loan_officer",
    "auditor",
    "customer"
]



def _parse_locked_until(value):
    """Return a timezone-aware lock expiry, or None if not locked.

    New values are ISO-8601 text.  Numeric values are accepted only so an
    older local database cannot crash login during the Phase 1 migration.
    """

    if value in (None, "", 0, 0.0, "0", "0.0"):
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


# =====================================
# USER REGISTRATION
# =====================================

def _validate_new_account(username, password, role):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,50}", username or ""):
        raise ValueError(
            "Username must be 3-50 characters using letters, numbers, "
            "dots, hyphens, or underscores."
        )
    if len(password or "") < 12:
        raise ValueError("Password must contain at least 12 characters.")
    if role not in VALID_ROLES:
        raise ValueError("Invalid role.")


def create_user_account(username, password, role="customer"):
    """Create an account and return the one-time MFA setup secret.

    Only an encrypted form of the MFA secret is stored in SQLite.
    """

    username = (username or "").strip()
    _validate_new_account(username, password, role)
    password_hash = password_hasher.hash(password)
    mfa_secret = pyotp.random_base32()
    stored_secret = encrypt_mfa_secret(mfa_secret, username)
    initialize_database()
    try:
        with database_connection() as connection:
            connection.execute(
                """
                INSERT INTO users
                (username, password_hash, role, mfa_secret,
                 failed_attempts, locked_until, is_active, created_at)
                VALUES (?, ?, ?, ?, 0, NULL, 1, ?)
                """,
                (
                    username, password_hash, role, stored_secret,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
    except sqlite3.IntegrityError as exc:
        raise ValueError("Username already exists.") from exc
    log_event(username, "USER_REGISTERED", f"New account created with role: {role}")
    return mfa_secret


def admin_account_exists() -> bool:
    """Return True if any admin account already exists."""

    initialize_database()
    with database_connection() as connection:
        row = connection.execute(
            "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
    return row is not None


def create_initial_admin(username, password, mfa_secret):
    """Create the first admin only; never reset or replace an existing one.

    The caller must already have confirmed MFA enrolment with a valid TOTP
    code.  Only the Argon2 password hash and AES-GCM-encrypted MFA secret
    are stored.
    """

    username = (username or "").strip()
    _validate_new_account(username, password, "admin")
    if not mfa_secret:
        raise ValueError("MFA enrolment is required for the initial admin.")
    initialize_database()
    password_hash = password_hasher.hash(password)
    stored_secret = encrypt_mfa_secret(mfa_secret, username)
    try:
        with database_connection() as connection:
            # Serialise the check-and-insert so two bootstrap processes
            # cannot both create an initial admin.
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
            ).fetchone()
            if existing:
                raise ValueError(
                    "An admin account already exists; initial-admin "
                    "creation is disabled."
                )
            connection.execute(
                """
                INSERT INTO users
                (username, password_hash, role, mfa_secret,
                 failed_attempts, locked_until, is_active, created_at)
                VALUES (?, ?, 'admin', ?, 0, NULL, 1, ?)
                """,
                (
                    username, password_hash, stored_secret,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
    except sqlite3.IntegrityError as exc:
        raise ValueError("Username already exists.") from exc
    log_event(
        username,
        "INITIAL_ADMIN_CREATED",
        "Initial administrator created through the local bootstrap command.",
    )
    return True


def register_user(username, password, role="customer"):
    try:
        mfa_secret = create_user_account(username, password, role)
    except ValueError as exc:
        print(exc)
        return False

    print("User registered successfully!")
    print("Authenticator setup key:", mfa_secret)
    print("Add this key to your authenticator app.")

    return True


# =====================================
# FAILED LOGIN MANAGEMENT
# =====================================

def update_failed_attempts(username, attempts, locked_until):

    initialize_database()
    with database_connection() as connection:
        connection.execute("""
            UPDATE users
            SET failed_attempts = ?, locked_until = ?
            WHERE username = ?
        """, (
            attempts,
            locked_until,
            username
        ))


def reset_failed_attempts(username):

    initialize_database()
    with database_connection() as connection:
        connection.execute("""
            UPDATE users
            SET failed_attempts = 0,
                locked_until = NULL
            WHERE username = ?
        """, (username,))


def _record_failed_attempt(username, failed_attempts, event, details):
    failed_attempts += 1
    log_event(username, event, details)
    new_lock_time = None
    if failed_attempts >= MAX_FAILED_ATTEMPTS:
        new_lock_time = (
            datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)
        ).isoformat()
        log_event(
            username,
            "ACCOUNT_LOCKED",
            "Account locked after five failed authentication attempts",
        )
    update_failed_attempts(username, failed_attempts, new_lock_time)
    return failed_attempts


# =====================================
# USER LOGIN
# =====================================

def login_user(username, password, otp):

    initialize_database()
    with database_connection() as connection:
        user = connection.execute("""
            SELECT password_hash, role, mfa_secret,
                   failed_attempts, locked_until, is_active,
                   last_totp_counter
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

    if not user:
        log_event(
            username,
            "LOGIN_FAILED",
            "Login attempted for an unknown username"
        )
        return False

    (password_hash, role, stored_mfa_secret, failed_attempts,
     locked_until, is_active, last_totp_counter) = user
    failed_attempts = failed_attempts or 0

    if not is_active:
        log_event(username, "LOGIN_BLOCKED", "Login blocked for a disabled account")
        return False

    # Check account lockout.  locked_until is ISO-8601 UTC text or NULL.
    lock_time = _parse_locked_until(locked_until)
    if lock_time is not None:
        if lock_time > datetime.now(timezone.utc):
            log_event(
                username,
                "LOGIN_BLOCKED",
                "Login blocked because account is temporarily locked"
            )
            print("Account temporarily locked.")
            return False

        # Previous lockout expired
        failed_attempts = 0
        update_failed_attempts(username, 0, None)

    # Verify password
    try:
        password_hasher.verify(password_hash, password)

    except (VerifyMismatchError, VerificationError, InvalidHashError):
        _record_failed_attempt(
            username, failed_attempts, "LOGIN_FAILED",
            "Incorrect password entered",
        )
        return False

    # Verify authenticator code, including replay prevention.  A code from
    # the previous, current, or next 30-second step is accepted once only.
    try:
        mfa_secret = decrypt_mfa_secret(stored_mfa_secret, username)
    except Exception:
        log_event(username, "MFA_FAILED", "Stored MFA secret could not be decrypted")
        return False
    totp = pyotp.TOTP(mfa_secret)
    now = datetime.now(timezone.utc)
    matched_counter = None
    for offset in (-1, 0, 1):
        candidate_time = now + timedelta(seconds=30 * offset)
        if totp.at(candidate_time) == str(otp).strip():
            matched_counter = totp.timecode(candidate_time)
            break
    if matched_counter is None:
        _record_failed_attempt(
            username, failed_attempts, "MFA_FAILED",
            "Incorrect authenticator code entered",
        )
        return False
    if last_totp_counter is not None and matched_counter <= last_totp_counter:
        log_event(username, "MFA_REPLAY_BLOCKED", "Previously used authenticator code rejected")
        return False

    # Successful login: record the TOTP counter, migrate any legacy
    # plaintext MFA secret, and upgrade the password hash if parameters
    # have changed since it was created.
    initialize_database()
    with database_connection() as connection:
        connection.execute(
            "UPDATE users SET last_totp_counter = ? WHERE username = ?",
            (matched_counter, username),
        )
        if not str(stored_mfa_secret).startswith("enc:v1:"):
            connection.execute(
                "UPDATE users SET mfa_secret = ? WHERE username = ?",
                (encrypt_mfa_secret(mfa_secret, username), username),
            )
        if password_hasher.check_needs_rehash(password_hash):
            connection.execute(
                "UPDATE users SET password_hash = ? WHERE username = ?",
                (password_hasher.hash(password), username),
            )
    reset_failed_attempts(username)

    log_event(
        username,
        "LOGIN_SUCCESS",
        f"User logged in successfully with role: {role}"
    )

    print(f"Login successful! Welcome {username} ({role}).")

    return True


def reset_user_password(username, new_password):
    if len(new_password or "") < 12:
        raise ValueError("Password must contain at least 12 characters.")
    initialize_database()
    with database_connection() as connection:
        cursor = connection.execute(
            "UPDATE users SET password_hash = ?, failed_attempts = 0, "
            "locked_until = NULL WHERE username = ?",
            (password_hasher.hash(new_password), username),
        )
    return cursor.rowcount == 1


def reset_user_mfa(username):
    """Replace a user's MFA secret and return the new setup secret once."""

    mfa_secret = pyotp.random_base32()
    initialize_database()
    with database_connection() as connection:
        cursor = connection.execute(
            "UPDATE users SET mfa_secret = ?, last_totp_counter = NULL "
            "WHERE username = ?",
            (encrypt_mfa_secret(mfa_secret, username), username),
        )
    if cursor.rowcount != 1:
        raise ValueError("User not found.")
    return mfa_secret


# =====================================
# RBAC: GET USER ROLE
# =====================================

def get_user_role(username):

    if not username:
        return None
    initialize_database()
    with database_connection() as connection:
        result = connection.execute("""
            SELECT role
            FROM users
            WHERE username = ? AND COALESCE(is_active, 1) = 1
        """, (username,)).fetchone()

    if result:
        return result[0]

    return None


# =====================================
# COMMAND LINE MENU
# =====================================

if __name__ == "__main__":

    while True:

        print("\n===== SecureVault Authentication =====")
        print("1. Register new user")
        print("2. Login existing user")
        print("3. Exit")

        choice = input("Choose an option: ")

        if choice == "1":

            username = input("Enter username: ")
            password = getpass("Enter password: ")

            role = input(
                "Enter role (admin/loan_officer/auditor/customer): "
            ).strip().lower()

            register_user(username, password, role)

        elif choice == "2":

            username = input("Enter username: ")
            password = getpass("Enter password: ")
            otp = input("Enter authenticator code: ")

            if login_user(username, password, otp):
                print("Authentication successful!")
            else:
                print("Authentication failed!")

        elif choice == "3":

            print("Exiting SecureVault.")
            break

        else:
            print("Invalid option. Try again.")
