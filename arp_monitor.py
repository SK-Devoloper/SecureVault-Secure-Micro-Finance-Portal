"""ARP-baseline monitor entry point for the SecureVault lab.

Thin wrapper around network_monitor's tested ARP logic so the demo command
is obvious:  python arp_monitor.py --set-baseline   (trusted network only)
             python arp_monitor.py                  (check for mismatch)
A mismatch is an indicator to investigate, not proof of an attack.
"""

from __future__ import annotations

import argparse
import json

from network_monitor import (
    detect_arp_spoofing,
    load_arp_baseline,
    read_arp_table,
    save_arp_baseline,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureVault ARP monitor")
    parser.add_argument("--set-baseline", action="store_true",
                        help="Record current ARP table as trusted baseline.")
    args = parser.parse_args()
    if args.set_baseline:
        entries = save_arp_baseline()
        print(f"Recorded {len(entries)} trusted ARP entries.")
        return
    result = detect_arp_spoofing(read_arp_table(), load_arp_baseline())
    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
