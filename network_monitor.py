"""Local network and endpoint monitoring for the SecureVault lab.

The monitor combines a psutil connection snapshot, listening-port review,
simple threshold alerts, and an ARP gateway-MAC baseline check.  It is a
defensive indicator for a small lab, not a full intrusion-detection system.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import psutil

from audit import log_event


BASE_DIR = Path(__file__).resolve().parent
REPORT_FILE = BASE_DIR / "network_monitor_report.json"
ARP_BASELINE_FILE = BASE_DIR / "arp_baseline.json"
MAX_CONNECTIONS_WARNING = 150
MAX_LISTENING_PORTS_WARNING = 40
MAX_SYN_SENT_WARNING = 20
MAX_REPORTS = 100


def parse_arp_table(output: str) -> dict[str, str]:
    """Parse Windows/Linux ``arp -a`` output into {IP: MAC}."""

    entries = {}
    pattern = re.compile(
        r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})"
    )
    for ip, mac in pattern.findall(output):
        entries[ip] = mac.replace("-", ":").lower()
    return entries


def read_arp_table() -> dict[str, str]:
    try:
        completed = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return parse_arp_table(completed.stdout)


def detect_arp_spoofing(current: dict, baseline: dict) -> dict:
    """Compare known IP/MAC pairs with a trusted baseline."""

    if not baseline:
        return {
            "status": "no_baseline",
            "message": "No trusted ARP baseline has been recorded yet.",
            "changed": [],
        }
    changed = [
        {"ip": ip, "expected_mac": mac, "observed_mac": current[ip]}
        for ip, mac in baseline.items()
        if ip in current and current[ip] != mac
    ]
    if changed:
        return {
            "status": "alert",
            "message": "A known IP address now has a different MAC address; "
                       "investigate possible ARP spoofing or a legitimate "
                       "router/interface change.",
            "changed": changed,
        }
    return {
        "status": "normal",
        "message": "Known ARP entries match the trusted baseline.",
        "changed": [],
    }


def load_arp_baseline() -> dict:
    if not ARP_BASELINE_FILE.exists():
        return {}
    try:
        data = json.loads(ARP_BASELINE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_arp_baseline(entries: dict | None = None) -> dict:
    entries = entries if entries is not None else read_arp_table()
    temporary = ARP_BASELINE_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(entries, indent=4), encoding="utf-8")
    temporary.replace(ARP_BASELINE_FILE)
    return entries


def _save_report(report: dict) -> None:
    reports = []
    if REPORT_FILE.exists():
        try:
            loaded = json.loads(REPORT_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                reports = loaded
        except (OSError, json.JSONDecodeError):
            reports = []
    reports.append(report)
    reports = reports[-MAX_REPORTS:]
    temporary = REPORT_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(reports, indent=4), encoding="utf-8")
    temporary.replace(REPORT_FILE)


def monitor_network(actor: str = "SYSTEM") -> dict:
    connections = psutil.net_connections(kind="inet")
    total_connections = len(connections)
    status_counts = Counter(connection.status for connection in connections)
    listening_ports = sorted(
        {
            connection.laddr.port
            for connection in connections
            if connection.status == psutil.CONN_LISTEN and connection.laddr
        }
    )
    remote_ips = {
        connection.raddr.ip
        for connection in connections
        if connection.raddr and connection.status == psutil.CONN_ESTABLISHED
    }

    alert_reasons = []
    if total_connections > MAX_CONNECTIONS_WARNING:
        alert_reasons.append(
            f"Total connections {total_connections} exceeded "
            f"{MAX_CONNECTIONS_WARNING}."
        )
    if len(listening_ports) > MAX_LISTENING_PORTS_WARNING:
        alert_reasons.append(
            f"{len(listening_ports)} listening ports exceeded "
            f"{MAX_LISTENING_PORTS_WARNING}."
        )
    if status_counts.get(psutil.CONN_SYN_SENT, 0) > MAX_SYN_SENT_WARNING:
        alert_reasons.append("Unusually many outbound connection attempts.")

    arp = detect_arp_spoofing(read_arp_table(), load_arp_baseline())
    if arp["status"] == "alert":
        alert_reasons.append("ARP baseline mismatch detected.")

    timestamp = datetime.now(timezone.utc).isoformat()
    alert = bool(alert_reasons)
    report = {
        "timestamp": timestamp,
        "actor": actor,
        "total_connections": total_connections,
        "status_counts": dict(status_counts),
        "listening_ports": listening_ports,
        "established_remote_ip_count": len(remote_ips),
        "threshold": MAX_CONNECTIONS_WARNING,
        "alert": alert,
        "alert_reasons": alert_reasons,
        "arp_status": arp["status"],
    }
    _save_report(report)

    if alert:
        log_event(actor, "NETWORK_ALERT", "; ".join(alert_reasons))
    log_event(
        actor,
        "NETWORK_SCAN",
        f"Connections checked: {total_connections}; "
        f"listening ports: {len(listening_ports)}; ARP: {arp['status']}",
    )
    return {**report, "arp": arp}


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureVault network monitor")
    parser.add_argument(
        "--set-arp-baseline",
        action="store_true",
        help="Record the current ARP table as the trusted lab baseline.",
    )
    args = parser.parse_args()
    if args.set_arp_baseline:
        entries = save_arp_baseline()
        print(f"Recorded {len(entries)} trusted ARP entries.")
        return
    result = monitor_network()
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
