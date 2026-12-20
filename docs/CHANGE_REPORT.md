# Complete Change Report

## Summary

The existing Flask/SQLite SecureVault project was upgraded incrementally.
Phase 1 configuration, CSRF, security-header, database-initialisation, and
connection-closing fixes were preserved. The missing customer/loan workflow,
admin/auditor functions, encryption integration, MFA hardening, tamper-
evident audit, network defence, tests, and submission documents were added.

## Features completed

- Customer records with AES-256-GCM-encrypted sensitive fields.
- Customer loan submission, listing, detail view, and ownership enforcement.
- Loan-officer review, approval/rejection with reason, one-decision rule,
  and HMAC integrity verification.
- Auditor read-only loan/audit access without sensitive-field decryption.
- Admin user creation, enable/disable, unlock, password reset, MFA reset,
  and system/security status.
- Encrypted MFA-secret storage, legacy-secret migration, MFA failure
  lockout, TOTP replay prevention, disabled-account enforcement, and Argon2
  rehashing when parameters change.
- Hash-chained audit logs with IP/user-agent, filtering, pagination, and
  verification.
- Optional HTTPS lab mode and self-signed certificate generator.
- Network connection/listening-port monitoring, bounded atomic reports, and
  ARP-baseline mismatch detection.
- Three-scenario consent-based phishing exercise with appended aggregate
  history.
- Top-three threat assessment with likelihood, impact, mitigations,
  residual risk, evidence, and exclusions.
- Design note, threat table, phishing report, network-defence guide,
  demonstration checklist, presentation content/PPTX, and updated README.

## Files created

- `services.py`
- `generate_lab_certificate.py`
- `tests/test_upgrade.py`
- `docs/DESIGN_NOTE.md`
- `docs/DESIGN_NOTE.pdf`
- `docs/THREAT_MITIGATION_TABLE.md`
- `docs/PHISHING_AWARENESS_REPORT.md`
- `docs/NETWORK_DEFENCE.md`
- `docs/DEMONSTRATION_CHECKLIST.md`
- `docs/PRESENTATION.md`
- `docs/SecureVault_Presentation.pptx`
- `docs/CHANGE_REPORT.md`
- Templates: `customer_profile.html`, `loan_application_form.html`,
  `loan_applications.html`, `loan_application_detail.html`,
  `admin_users.html`, `admin_user_form.html`, `admin_user_created.html`,
  `admin_system.html`

## Files modified

- `app.py`, `auth.py`, `audit.py`, `config.py`, `database.py`,
  `encryption.py`, `network_monitor.py`, `phishing_awareness.py`,
  `threat_assessment.py`
- `templates/base.html`, `templates/dashboard.html`, `templates/panel.html`,
  `templates/audit_logs.html`, `templates/network_monitor.html`
- `static/css/style.css`
- `tests/test_phase1.py`
- `README.md`, `.env.example`, `.gitignore`, `threat_assessment.json`

## Removed from the submission copy

- Unrelated `.github/modernize/.runtime/` agent-hook/telemetry files. They
  were not application functionality and are preserved in the pre-upgrade
  backup.

## Database compatibility

Schema initialisation is non-destructive. Existing users/audit/encryption
tables are retained; missing columns and new profile/loan tables are added.
Legacy numeric lock values are normalised, and legacy plaintext MFA secrets
are encrypted after the next successful login. The original database, key,
and `.env` were not included in or overwritten by this package.

## Automated test result

Command:

```powershell
python -W error::ResourceWarning -m unittest discover -s tests -v
```

Actual result in the build environment: **18 tests ran and passed (`OK`)**.
The user should rerun the same command on Windows 11/Python 3.15.3 and use
that output as submission evidence.

## Not completed / deliberately limited

- No production banking/payment functionality or regulatory certification.
- No full IDS/IPS; network monitoring is snapshot-based.
- No digital signatures in that earlier package; HMAC plus authenticated
  accounts/audit records were chosen then. Superseded by the functionality
  merge below, which adds Ed25519 decision signatures.
- No recovery-code system; admin MFA reset is provided instead.
- Phishing team results must be completed after consenting teammates run the
  exercise; results were not fabricated.
- The self-signed HTTPS certificate is for lab demonstration only.

## Functionality merge (this release)

The sanitised Phase 1 upload was used as the baseline, excluding the private
database, encryption key, `.git`, caches, telemetry/hooks, and virtual
environments. The verified customer/loan/admin/auditor functionality above
was merged into that copy, and the following were added:

- Ed25519 loan-decision signatures (`signatures.py`) in addition to the
  existing HMAC and audit hash chain, with legacy decided loans reported as
  unsigned rather than re-signed.
- `crypto_demo.py`, `verify_integrity.py`, and `tamper_demo.py` (tampering
  is demonstrated on a database copy only).
- `arp_monitor.py`, manual reversible `firewall_setup.ps1` /
  `firewall_undo.ps1`, and read-only `harden_check.ps1`.
- Five additional tests in `tests/test_functionality_merge.py`.

Current automated result: **24 tests ran and passed (`OK`)** in the Linux
build environment with `ResourceWarning` treated as an error. The earlier
"18 tests" figure above is the historical result for the pre-initial-admin
package and is retained for that reason; current-facing documents say 24.
Windows 11 verification still needs to be run and confirmed on the target PC.
