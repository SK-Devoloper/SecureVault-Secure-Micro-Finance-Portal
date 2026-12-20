"""Top-three threat and mitigation assessment for SecureVault.

The assessment is data plus explicit functions; importing this module has no
side effects.  Run it directly to regenerate threat_assessment.json.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
OUTPUT_FILE = BASE_DIR / "threat_assessment.json"


def build_assessment() -> dict:
    return {
        "project": "SecureVault - Secure Micro-Finance Portal",
        "assessment_date": datetime.now(timezone.utc).isoformat(),
        "assessment_type": "Top-three defensive threat and mitigation review",
        "scope": "Local Flask/SQLite application, customer records, loan workflow, office-network lab",
        "threats": [
            {
                "id": "T01",
                "threat": "Credential theft and account takeover through phishing, password reuse, or MFA-code disclosure",
                "stakeholders": ["Customers", "Loan officers", "IT operations"],
                "likelihood": "High",
                "impact": "High",
                "mitigations": [
                    "Argon2 password hashing",
                    "Mandatory TOTP MFA with replay prevention and failure lockout",
                    "Encrypted MFA-secret storage",
                    "Generic login errors, CSRF protection, secure session cookies",
                    "Consent-based phishing-awareness training",
                ],
                "residual_risk": "Medium: a user who discloses both password and a live MFA code can still be impersonated until the code expires or the account is disabled.",
                "evidence": "Login/MFA/lockout tests and phishing-exercise report",
            },
            {
                "id": "T02",
                "threat": "Unauthorised access to, disclosure of, or alteration of customer records and loan decisions",
                "stakeholders": ["Customers", "Compliance/audit", "Loan officers"],
                "likelihood": "Medium",
                "impact": "High",
                "mitigations": [
                    "Server-side RBAC plus customer ownership checks",
                    "AES-256-GCM encryption of sensitive profile fields",
                    "Auditor read-only access without sensitive-field decryption",
                    "HMAC integrity protection for loan records/decisions",
                    "Hash-chained audit trail for record access and decisions",
                ],
                "residual_risk": "Medium: compromise of both the database and encryption key, or a malicious authorised loan officer, remains possible and requires backups, least privilege, and review.",
                "evidence": "Ownership 403 test, encryption tamper test, audit-chain verification",
            },
            {
                "id": "T03",
                "threat": "Network interception or endpoint compromise on the office network, including ARP spoofing and exposed services",
                "stakeholders": ["IT operations", "Customers", "Compliance/audit"],
                "likelihood": "Medium",
                "impact": "High",
                "mitigations": [
                    "HTTPS lab mode with Secure cookies and HSTS",
                    "Least-privilege firewall policy for the application port",
                    "Listening-port and connection-threshold monitoring",
                    "ARP baseline mismatch detection",
                    "Debug mode off by default and browser security headers",
                ],
                "residual_risk": "Medium: monitoring is snapshot-based and can miss short attacks or produce false alarms after legitimate network changes.",
                "evidence": "Network monitor, ARP detector test, firewall configuration in docs/NETWORK_DEFENCE.md",
            },
        ],
        "out_of_scope": [
            "Nation-state attacks and physical theft of an unlocked server",
            "Full production payment processing and regulatory certification",
            "A complete intrusion-detection/prevention system",
            "Protection after both the database and encryption key are disclosed",
        ],
    }


def save_assessment() -> dict:
    assessment = build_assessment()
    temporary = OUTPUT_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(assessment, indent=4), encoding="utf-8")
    temporary.replace(OUTPUT_FILE)
    return assessment


def main() -> None:
    assessment = save_assessment()
    print("SecureVault top-three threat assessment generated.")
    for threat in assessment["threats"]:
        print(
            f"{threat['id']} | {threat['threat']} | "
            f"Likelihood: {threat['likelihood']} | Impact: {threat['impact']}"
        )
    print(f"Output file: {OUTPUT_FILE.name}")


if __name__ == "__main__":
    main()
