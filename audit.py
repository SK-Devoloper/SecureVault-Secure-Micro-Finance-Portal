"""Tamper-evident SQLite audit logging for SecureVault.

Each new record contains the hash of the previous record and an HMAC-free
SHA-256 hash of its own canonical fields.  Changing or deleting a chained
record breaks verification.  This is tamper *detection*, not prevention:
database backups and restricted file permissions are still required.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from database import database_connection, initialize_database


GENESIS_HASH = "0" * 64


def _request_context():
    try:
        from flask import has_request_context, request

        if has_request_context():
            return request.remote_addr, request.headers.get("User-Agent", "")[:300]
    except Exception:
        pass
    return None, None


def _entry_hash(previous_hash, username, event, details, timestamp, ip, ua):
    canonical = json.dumps(
        {
            "previous_hash": previous_hash,
            "username": username,
            "event": event,
            "details": details,
            "timestamp": timestamp,
            "ip_address": ip,
            "user_agent": ua,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def initialize_audit_logs():
    initialize_database()
    print("Audit log table initialized successfully!")


def log_event(username, event, details=""):
    initialize_database()
    timestamp = datetime.now(timezone.utc).isoformat()
    ip_address, user_agent = _request_context()

    with database_connection() as connection:
        # BEGIN IMMEDIATE serialises chain appends in SQLite.
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT entry_hash FROM audit_logs "
            "WHERE entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous_hash = row["entry_hash"] if row else GENESIS_HASH
        entry_hash = _entry_hash(
            previous_hash, username, event, details, timestamp,
            ip_address, user_agent,
        )
        connection.execute(
            """
            INSERT INTO audit_logs
            (username, event, details, timestamp, ip_address, user_agent,
             previous_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                username, event, details, timestamp, ip_address, user_agent,
                previous_hash, entry_hash,
            ),
        )


def get_audit_logs(limit=None, offset=0, username=None, event=None):
    initialize_database()
    clauses = []
    parameters = []
    if username:
        clauses.append("username LIKE ?")
        parameters.append(f"%{username}%")
    if event:
        clauses.append("event = ?")
        parameters.append(event)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT id, username, event, details, timestamp, ip_address,
               user_agent, previous_hash, entry_hash
        FROM audit_logs
        {where}
        ORDER BY id DESC
    """
    if limit is not None:
        query += " LIMIT ? OFFSET ?"
        parameters.extend([int(limit), int(offset)])
    with database_connection() as connection:
        rows = connection.execute(query, parameters).fetchall()
    return [dict(row) for row in rows]


def count_audit_logs(username=None, event=None):
    initialize_database()
    clauses = []
    parameters = []
    if username:
        clauses.append("username LIKE ?")
        parameters.append(f"%{username}%")
    if event:
        clauses.append("event = ?")
        parameters.append(event)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with database_connection() as connection:
        row = connection.execute(
            f"SELECT COUNT(*) AS total FROM audit_logs {where}", parameters
        ).fetchone()
    return row["total"]


def get_audit_count():
    return count_audit_logs()


def list_audit_events():
    initialize_database()
    with database_connection() as connection:
        rows = connection.execute(
            "SELECT DISTINCT event FROM audit_logs ORDER BY event"
        ).fetchall()
    return [row["event"] for row in rows]


def verify_audit_chain():
    """Verify chained records in insertion order.

    Legacy records created before Phase 2 may have NULL hashes and are
    reported separately rather than silently treated as verified.
    """

    initialize_database()
    with database_connection() as connection:
        rows = connection.execute(
            """
            SELECT id, username, event, details, timestamp, ip_address,
                   user_agent, previous_hash, entry_hash
            FROM audit_logs ORDER BY id ASC
            """
        ).fetchall()

    previous_hash = GENESIS_HASH
    verified = 0
    legacy = 0
    for row in rows:
        if not row["entry_hash"]:
            legacy += 1
            continue
        expected = _entry_hash(
            row["previous_hash"], row["username"], row["event"],
            row["details"], row["timestamp"], row["ip_address"],
            row["user_agent"],
        )
        if row["previous_hash"] != previous_hash or expected != row["entry_hash"]:
            return {
                "valid": False,
                "verified": verified,
                "legacy": legacy,
                "failed_id": row["id"],
            }
        previous_hash = row["entry_hash"]
        verified += 1
    return {"valid": True, "verified": verified, "legacy": legacy, "failed_id": None}


if __name__ == "__main__":
    initialize_audit_logs()
    print("Total audit records:", get_audit_count())
    print("Audit chain:", verify_audit_chain())
    for log in get_audit_logs(limit=5):
        print(log["id"], log["username"], log["event"], log["timestamp"])
