# SecureVault – Secure Micro-Finance Portal

SecureVault is a CSC232 Information Security lab project: a small internal
Flask/SQLite application for customer records and a loan-approval workflow.
It demonstrates authentication, MFA, role- and ownership-based access
control, AES-256-GCM encryption, tamper-evident audit logging, network
monitoring, a consent-based phishing-awareness exercise, and threat review.

## Features

- Argon2 password hashing; mandatory TOTP MFA with replay prevention,
  encrypted MFA-secret storage, and lockout after five failed password or
  MFA attempts.
- Roles: admin, loan officer, auditor, and customer. Customers can access
  only their own record and loan applications.
- Customer profile with phone, national ID, income, address, and repayment
  history encrypted using AES-256-GCM.
- Loan submission, loan-officer approval/rejection with a reason, HMAC
  integrity protection plus an Ed25519 digital signature on each decision,
  and auditor read-only decision review without decrypting sensitive
  customer fields.
- Admin user creation, enable/disable, unlock, password reset, MFA reset,
  and system/security status.
- Hash-chained audit logs with filtering, pagination, IP/user-agent context,
  and chain verification.
- CSRF protection, security headers, secure session settings, optional
  HTTPS lab mode, network/listening-port monitoring, and ARP-baseline
  mismatch detection.
- Consent-based phishing-awareness exercise; no real email is sent and no
  password or MFA code is requested.
- 24 automated tests using temporary databases and keys.

## Windows 11 setup (VS Code + PowerShell)

1. Back up your existing project folder, including `securevault.db`,
   `securevault.key`, and `.env`. Extract this ZIP into a **separate**
   folder first; do not overwrite private files.
2. Open the extracted project in VS Code, then open **Terminal → New
   Terminal** (PowerShell).
3. Create and activate a virtual environment:

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks activation for the current terminal only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

4. Generate a Flask secret and set local configuration. Do not share or
   commit the secret:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:SECUREVAULT_SECRET_KEY = "PASTE_THE_GENERATED_SECRET_HERE"
$env:SECUREVAULT_DEBUG = "false"
$env:SECUREVAULT_COOKIE_SECURE = "false"
```

Alternatively copy `.env.example` to `.env` and put the same values there.
`.env` is ignored by Git.

5. Initialise/migrate the database. Existing users and rows are preserved;
   missing tables/columns are added:

```powershell
python database.py
```

6. Run the automated tests (temporary database/key only):

```powershell
python -W error::ResourceWarning -m unittest discover -s tests -v
```

Expected result for this release: `Ran 24 tests` and `OK`.

7. Run the application:

```powershell
python app.py
```

Open <http://127.0.0.1:5000>. Debug mode must remain off for demonstration
unless you are deliberately doing local development.

## Creating the initial administrator

A fresh database contains **no users and no default admin/password**.
`python database.py` creates/migrates tables only. MFA enrolment must be
completed before the first login.

First check whether an admin already exists:

```powershell
python create_initial_admin.py --check
```

If it reports `admins: 0`, create the first administrator:

```powershell
python create_initial_admin.py
```

The command backs up an existing database, prompts for a username and a
hidden password (at least 12 characters), displays the MFA setup key once,
and creates the account only after you enter a valid authenticator code.
Add the setup key to Microsoft Authenticator, Google Authenticator, or a
compatible TOTP app. Do not screenshot, share, or commit the setup key.

Then start the app and log in:

```powershell
python app.py
```

Open <http://127.0.0.1:5000> and enter the admin username, password, and a
current six-digit MFA code. If an admin already exists, the bootstrap
command refuses to create or reset another initial admin.

Existing accounts continue to work. Legacy plaintext MFA secrets are
re-encrypted after the next successful login. After the first admin is
created, use **User Management** to create staff/customer accounts; each MFA
setup key is shown once.

Customers must complete **My Customer Record** before submitting a loan.
Loan officers review under **Loan Applications**. Auditors use **Loan
Decision Records** and **Audit Records**.

## HTTPS lab mode

Generate a self-signed certificate for localhost demonstration:

```powershell
python generate_lab_certificate.py
$env:SECUREVAULT_SSL_CERT_FILE = "instance/certs/securevault-cert.pem"
$env:SECUREVAULT_SSL_KEY_FILE = "instance/certs/securevault-key.pem"
$env:SECUREVAULT_COOKIE_SECURE = "true"
python app.py
```

Open <https://127.0.0.1:5000>. The browser warning is expected because the
certificate is self-signed; explain that a real deployment requires a
certificate from a trusted CA or an internal PKI. Never commit the private
key. See `docs/NETWORK_DEFENCE.md` for firewall and endpoint-hardening steps.

## Network and phishing demonstrations

Record a trusted ARP baseline only on your own lab network:

```powershell
python network_monitor.py --set-arp-baseline
python network_monitor.py
```

Run the consent-based exercise with teammates only:

```powershell
python phishing_awareness.py
python threat_assessment.py
```

## Integrity, crypto and network demos

After deciding at least one loan, verify everything without printing
sensitive values, then show tamper detection on a **copy** of the database
(the original is not modified):

```powershell
python crypto_demo.py
python verify_integrity.py
python tamper_demo.py
python arp_monitor.py --set-baseline
python arp_monitor.py
```

Windows endpoint/firewall helpers are manual and lab-only. Review the lab
subnet in the script first; the setup/undo scripts require elevated
PowerShell and are reversible, and the hardening check is read-only:

```powershell
.\harden_check.ps1
.\firewall_setup.ps1 -LabSubnet 192.168.1.0/24
.\firewall_undo.ps1
```

Back up `instance/keys/loan_signing_key.pem` separately from the database,
restrict its Windows ACL to your account, and never commit or screenshot it.
Losing it does not break verification of old decisions (the public key is
stored with each signature), but new decisions would be signed by a new key.

## Important files

- `app.py` – Flask routes, CSRF, headers, RBAC/ownership enforcement.
- `auth.py` – Argon2, TOTP MFA, lockout, account creation/reset.
- `database.py` – SQLite connection management and non-destructive schema
  initialisation/migration.
- `services.py` – customer records, loan workflow, admin/system data.
- `encryption.py` – AES-256-GCM, MFA-secret encryption, loan HMAC.
- `signatures.py` – Ed25519 loan-decision signing/verification; the private
  key is generated locally under `instance/keys/` and never packaged.
- `audit.py` – hash-chained audit logging and verification.
- `network_monitor.py` – connection/listening-port/ARP monitoring.
- `docs/` – design note, threat table, phishing report, network defence,
  demonstration checklist, presentation, and change report.

## Security notes and limitations

- Back up `securevault.db` and `securevault.key` separately. Losing the key
  makes encrypted customer fields and MFA secrets unrecoverable; disclosure
  of both database and key defeats encryption at rest.
- SQLite and the built-in Flask server are appropriate for this small lab,
  not a production banking deployment.
- The network monitor is a snapshot indicator, not a full IDS/IPS.
- Do not commit `.env`, `securevault.db`, `securevault.key`, `instance/`,
  certificates, private/signing keys, passwords, or MFA secrets.
