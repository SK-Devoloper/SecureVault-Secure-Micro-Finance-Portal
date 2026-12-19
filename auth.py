
import sqlite3
from pathlib import Path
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


# =====================================
# DATABASE CONFIGURATION
# =====================================

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "securevault.db"

password_hasher = PasswordHasher()

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5

VALID_ROLES = [
    "admin",
    "loan_officer",
    "auditor",
    "customer"
]


def get_connection():
    return sqlite3.connect(DB_PATH)


# =====================================
# USER REGISTRATION
# =====================================

def register_user(username, password, role="customer"):

    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return False

    if role not in VALID_ROLES:
        print("Invalid role.")
        return False

    password_hash = password_hasher.hash(password)
    mfa_secret = pyotp.random_base32()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO users
            (username, password_hash, role, mfa_secret,
             failed_attempts, locked_until)
            VALUES (?, ?, ?, ?, 0, NULL)
        """, (
            username,
            password_hash,
            role,
            mfa_secret
        ))

        connection.commit()

    except sqlite3.IntegrityError:
        print("Username already exists!")
        return False

    finally:
        connection.close()

    log_event(
        username,
        "USER_REGISTERED",
        f"New account created with role: {role}"
    )

    print("User registered successfully!")
    print("Authenticator setup key:", mfa_secret)
    print("Add this key to your authenticator app.")

    return True


# =====================================
# FAILED LOGIN MANAGEMENT
# =====================================

def update_failed_attempts(username, attempts, locked_until):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE users
        SET failed_attempts = ?, locked_until = ?
        WHERE username = ?
    """, (
        attempts,
        locked_until,
        username
    ))

    connection.commit()
    connection.close()


def reset_failed_attempts(username):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE users
        SET failed_attempts = 0,
            locked_until = NULL
        WHERE username = ?
    """, (username,))

    connection.commit()
    connection.close()


# =====================================
# USER LOGIN
# =====================================

def login_user(username, password, otp):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT password_hash, role, mfa_secret,
               failed_attempts, locked_until
        FROM users
        WHERE username = ?
    """, (username,))

    user = cursor.fetchone()
    connection.close()

    if not user:
        log_event(
            username,
            "LOGIN_FAILED",
            "Login attempted for an unknown username"
        )
        return False

    password_hash, role, mfa_secret, failed_attempts, locked_until = user

    # Check account lockout
    if locked_until:

        lock_time = datetime.fromisoformat(locked_until)

        # Handle timestamps with or without timezone information
        if lock_time.tzinfo is None:
            lock_time = lock_time.replace(tzinfo=timezone.utc)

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

        failed_attempts += 1

        log_event(
            username,
            "LOGIN_FAILED",
            "Incorrect password entered"
        )

        new_lock_time = None

        if failed_attempts >= MAX_FAILED_ATTEMPTS:

            new_lock_time = (
                datetime.now(timezone.utc)
                + timedelta(minutes=LOCKOUT_MINUTES)
            ).isoformat()

            log_event(
                username,
                "ACCOUNT_LOCKED",
                "Account locked after five failed password attempts"
            )

        update_failed_attempts(
            username,
            failed_attempts,
            new_lock_time
        )

        return False

    # Verify authenticator code
    totp = pyotp.TOTP(mfa_secret)

    if not totp.verify(otp, valid_window=1):

        log_event(
            username,
            "MFA_FAILED",
            "Incorrect authenticator code entered"
        )

        return False

    # Successful login
    reset_failed_attempts(username)

    log_event(
        username,
        "LOGIN_SUCCESS",
        f"User logged in successfully with role: {role}"
    )

    print(f"Login successful! Welcome {username} ({role}).")

    return True


# =====================================
# RBAC: GET USER ROLE
# =====================================

def get_user_role(username):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT role
        FROM users
        WHERE username = ?
    """, (username,))

    result = cursor.fetchone()

    connection.close()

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
