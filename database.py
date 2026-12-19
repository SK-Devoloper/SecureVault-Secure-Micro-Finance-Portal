
import sqlite3
from pathlib import Path

# Database file location
DB_PATH = Path(__file__).with_name("securevault.db")


# Connect to database
def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


# Create database and users table
def initialize_database():
    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'customer',
                mfa_secret TEXT,
                failed_attempts INTEGER DEFAULT 0,
                locked_until REAL DEFAULT 0
            )
        """)

    print("SecureVault database initialized successfully!")


# Add a new user
def create_user(username, password_hash, role, mfa_secret=None):
    try:
        with get_connection() as connection:
            connection.execute("""
                INSERT INTO users
                (username, password_hash, role, mfa_secret)
                VALUES (?, ?, ?, ?)
            """, (username, password_hash, role, mfa_secret))

        return True

    except sqlite3.IntegrityError:
        print("Username already exists!")
        return False


# Find user by username
def get_user_by_username(username):
    with get_connection() as connection:
        user = connection.execute("""
            SELECT * FROM users WHERE username = ?
        """, (username,)).fetchone()

    return user


# Update failed login attempts
def update_failed_attempts(username, attempts, locked_until=0):
    with get_connection() as connection:
        connection.execute("""
            UPDATE users
            SET failed_attempts = ?, locked_until = ?
            WHERE username = ?
        """, (attempts, locked_until, username))


# Reset failed login attempts
def reset_failed_attempts(username):
    with get_connection() as connection:
        connection.execute("""
            UPDATE users
            SET failed_attempts = 0, locked_until = 0
            WHERE username = ?
        """, (username,))


if __name__ == "__main__":
    initialize_database()
