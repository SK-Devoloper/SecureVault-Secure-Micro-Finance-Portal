"""Secure first-admin bootstrap for SecureVault.

Run this locally, once, when a fresh database has no admin account:

    python create_initial_admin.py

Use --check to see whether an admin exists without displaying credentials:

    python create_initial_admin.py --check

The command never uses a default password.  It prompts for a password with
hidden input, displays the MFA setup secret once for enrolment, and creates
the account only after a valid authenticator code is entered.  If an admin
already exists, creation is refused and no account is reset.
"""

from __future__ import annotations

import argparse
import getpass
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pyotp

from auth import admin_account_exists, create_initial_admin
from database import database_connection, get_database_path, initialize_database


def backup_database() -> Path | None:
    """Back up an existing database before migration/bootstrap changes."""

    db_path = get_database_path()
    if not db_path.exists():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_path = db_path.with_name(
        f"{db_path.name}.before-initial-admin-{stamp}.bak"
    )
    with closing(sqlite3.connect(db_path)) as source:
        with closing(sqlite3.connect(backup_path)) as destination:
            source.backup(destination)
    return backup_path


def account_summary() -> dict:
    initialize_database()
    with database_connection() as connection:
        row = connection.execute(
            """
            SELECT
              COUNT(*) AS total_users,
              SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END) AS admins,
              SUM(CASE WHEN role = 'admin' AND COALESCE(is_active, 1) = 1
                       THEN 1 ELSE 0 END) AS active_admins,
              SUM(CASE WHEN role = 'admin' AND locked_until IS NOT NULL
                       THEN 1 ELSE 0 END) AS locked_admins
            FROM users
            """
        ).fetchone()
    return {
        "database": str(get_database_path()),
        "total_users": row["total_users"] or 0,
        "admins": row["admins"] or 0,
        "active_admins": row["active_admins"] or 0,
        "locked_admins": row["locked_admins"] or 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create the first SecureVault administrator securely."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Report user/admin counts without creating or changing accounts.",
    )
    args = parser.parse_args()

    backup_path = backup_database()
    if backup_path:
        print(f"Database backup created: {backup_path.name}")
        print("Keep this backup private; it contains password hashes.")

    summary = account_summary()
    print(f"Database: {summary['database']}")
    print(
        "Users: {total_users}; admins: {admins}; active admins: "
        "{active_admins}; locked admins: {locked_admins}".format(**summary)
    )

    if args.check:
        if summary["admins"] == 0:
            print("No admin account exists. Run without --check to create one.")
        return 0

    if admin_account_exists():
        print(
            "An admin account already exists. Initial-admin creation is "
            "disabled; no account was reset or changed."
        )
        return 1

    print("\nCreate the initial administrator")
    username = input("Admin username [admin]: ").strip() or "admin"
    password = getpass.getpass("Admin password (at least 12 characters): ")
    confirmation = getpass.getpass("Confirm admin password: ")
    if password != confirmation:
        print("Passwords do not match. No account was created.")
        return 1
    if len(password) < 12:
        print("Password must contain at least 12 characters. No account was created.")
        return 1

    mfa_secret = pyotp.random_base32()
    provisioning_uri = pyotp.TOTP(mfa_secret).provisioning_uri(
        name=username, issuer_name="SecureVault"
    )
    print("\nAdd this account to your authenticator app now.")
    print("Setup key (shown once; do not screenshot or commit it):")
    print(mfa_secret)
    print("\nAuthenticator URI (contains the same secret; keep private):")
    print(provisioning_uri)
    code = input("\nEnter the current 6-digit authenticator code: ").strip()
    if not pyotp.TOTP(mfa_secret).verify(code, valid_window=1):
        print("MFA code was not valid. No account was created; run the command again.")
        return 1

    try:
        create_initial_admin(username, password, mfa_secret)
    except ValueError as exc:
        print(exc)
        return 1

    print(f"\nInitial admin '{username}' created successfully.")
    print("Start the app with: python app.py")
    print("Log in at http://127.0.0.1:5000 with the password and a current MFA code.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
