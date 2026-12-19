
import json
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

assessment = {
    "project": "SecureVault - Secure Micro-Finance Login",
    "assessment_date": datetime.now(timezone.utc).isoformat(),
    "assessment_type": "Defensive Threat and Vulnerability Assessment",
    "scope": "Local SecureVault application and its security components",
    "threats": [
        {
            "id": "T01",
            "area": "Authentication",
            "threat": "Unauthorized account access",
            "vulnerability": "Weak or reused passwords",
            "impact": "High",
            "likelihood": "Medium",
            "existing_control": "Argon2 password hashing and password policy",
            "recommendation": "Enforce strong unique passwords"
        },
        {
            "id": "T02",
            "area": "Multi-Factor Authentication",
            "threat": "Unauthorized MFA access",
            "vulnerability": "Exposure of MFA secrets",
            "impact": "High",
            "likelihood": "Medium",
            "existing_control": "TOTP verification",
            "recommendation": "Keep MFA secrets private and protect account recovery"
        },
        {
            "id": "T03",
            "area": "Data Protection",
            "threat": "Exposure of customer information",
            "vulnerability": "Unauthorized access to stored data",
            "impact": "High",
            "likelihood": "Medium",
            "existing_control": "AES-GCM encryption",
            "recommendation": "Protect encryption keys and restrict database access"
        },
        {
            "id": "T04",
            "area": "Access Control",
            "threat": "Unauthorized access to restricted pages",
            "vulnerability": "Incorrect role permissions",
            "impact": "High",
            "likelihood": "Low",
            "existing_control": "Role-based access control",
            "recommendation": "Test permissions for every user role"
        },
        {
            "id": "T05",
            "area": "Session Security",
            "threat": "Session misuse",
            "vulnerability": "Insecure session configuration",
            "impact": "High",
            "likelihood": "Medium",
            "existing_control": "HTTPOnly, SameSite and session timeout",
            "recommendation": "Use HTTPS and secure cookies in production"
        },
        {
            "id": "T06",
            "area": "Audit Logging",
            "threat": "Loss of security event records",
            "vulnerability": "Unauthorized modification of audit logs",
            "impact": "Medium",
            "likelihood": "Medium",
            "existing_control": "SQLite audit logging",
            "recommendation": "Restrict log access and maintain protected backups"
        },
        {
            "id": "T07",
            "area": "Network Monitoring",
            "threat": "Unusual network activity",
            "vulnerability": "Limited monitoring capabilities",
            "impact": "Medium",
            "likelihood": "Medium",
            "existing_control": "Local connection monitoring",
            "recommendation": "Use additional monitoring and investigate alerts"
        },
        {
            "id": "T08",
            "area": "Application Configuration",
            "threat": "Exposure of development information",
            "vulnerability": "Debug mode enabled",
            "impact": "High",
            "likelihood": "Medium",
            "existing_control": "Local development environment",
            "recommendation": "Disable debug mode before deployment"
        }
    ]
}

output_file = BASE_DIR / "threat_assessment.json"

with open(output_file, "w", encoding="utf-8") as file:
    json.dump(assessment, file, indent=4)

print("======================================")
print(" SECUREVAULT THREAT ASSESSMENT")
print("======================================")
print("Assessment generated successfully!")
print(f"Total threats assessed: {len(assessment['threats'])}")
print(f"Output file: {output_file.name}")
print("\nThreat Summary:")

for threat in assessment["threats"]:
    print(
        f"{threat['id']} | {threat['area']} | "
        f"Impact: {threat['impact']} | "
        f"Likelihood: {threat['likelihood']}"
    )

print("\nAssessment completed.")
