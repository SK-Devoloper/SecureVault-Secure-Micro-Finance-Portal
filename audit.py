
import sqlite3
from pathlib import Path
from datetime import datetime, timezone


# =====================================
# DATABASE CONFIGURATION
# =====================================

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "securevault.db"


# =====================================
# DATABASE CONNECTION
# =====================================

def get_connection():

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    return connection


# =====================================
# INITIALIZE AUDIT LOG TABLE
# =====================================

def initialize_audit_logs():

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                event TEXT NOT NULL,
                details TEXT,
                timestamp TEXT NOT NULL
            )
        """)

        connection.commit()

        print("Audit log table initialized successfully!")

    finally:
        connection.close()


# =====================================
# RECORD SECURITY EVENTS
# =====================================

def log_event(username, event, details=""):

    connection = get_connection()

    try:
        cursor = connection.cursor()

        timestamp = datetime.now(timezone.utc).isoformat()

        cursor.execute("""
            INSERT INTO audit_logs
            (username, event, details, timestamp)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            event,
            details,
            timestamp
        ))

        connection.commit()

    finally:
        connection.close()


# =====================================
# RETRIEVE AUDIT LOGS
# =====================================

def get_audit_logs():

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                id,
                username,
                event,
                details,
                timestamp
            FROM audit_logs
            ORDER BY id DESC
        """)

        logs = [
            dict(row)
            for row in cursor.fetchall()
        ]

        return logs

    finally:
        connection.close()


# =====================================
# COUNT AUDIT RECORDS
# =====================================

def get_audit_count():

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM audit_logs
        """)

        result = cursor.fetchone()

        return result["total"]

    finally:
        connection.close()


# =====================================
# TEST / INITIALIZATION
# =====================================

if __name__ == "__main__":

    initialize_audit_logs()

    print("Total audit records:", get_audit_count())

    print("\nLatest audit records:")

    for log in get_audit_logs()[:5]:

        print(
            log["id"],
            log["username"],
            log["event"],
            log["timestamp"]
        )
