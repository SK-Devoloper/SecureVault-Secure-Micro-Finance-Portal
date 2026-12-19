
import psutil
import json

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from audit import log_event

BASE_DIR = Path(__file__).resolve().parent
REPORT_FILE = BASE_DIR / "network_monitor_report.json"

MAX_CONNECTIONS_WARNING = 150


def monitor_network():

    print("\n===== SecureVault Network Monitor =====")

    connections = psutil.net_connections(kind="inet")
    total_connections = len(connections)

    status_counts = Counter(
        connection.status for connection in connections
    )

    timestamp = datetime.now(timezone.utc).isoformat()
    alert = total_connections > MAX_CONNECTIONS_WARNING

    if alert:
        log_event(
            "SYSTEM",
            "NETWORK_ALERT",
            f"High connection count: {total_connections}"
        )

    log_event(
        "SYSTEM",
        "NETWORK_SCAN",
        f"Connections checked: {total_connections}"
    )

    report = {
        "timestamp": timestamp,
        "total_connections": total_connections,
        "status_counts": dict(status_counts),
        "threshold": MAX_CONNECTIONS_WARNING,
        "alert": alert
    }

    # Preserve previous scan reports
    reports = []

    if REPORT_FILE.exists():
        try:
            with open(REPORT_FILE, "r", encoding="utf-8") as file:
                reports = json.load(file)
        except (json.JSONDecodeError, OSError):
            reports = []

    reports.append(report)

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(reports, file, indent=4)

    print(f"\nScan timestamp: {timestamp}")
    print(f"Total connections: {total_connections}")

    print("\nConnection Status Summary:")

    for status, count in status_counts.items():
        print(f"{status}: {count}")

    if alert:
        print("\nWARNING: Connection threshold exceeded!")
    else:
        print("\nConnection count is within the configured threshold.")

    print("\nReport saved successfully.")
    print("Monitoring completed.")

    return {
        "total_connections": total_connections,
        "status_counts": dict(status_counts),
        "alert": alert,
        "timestamp": timestamp
    }


if __name__ == "__main__":
    monitor_network()
