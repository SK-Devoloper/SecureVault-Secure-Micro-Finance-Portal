# SecureVault Design Note

**Course:** CSC232 Information Security  
**Project:** SecureVault – Secure Micro-Finance Portal  
**Scope:** Small internal web application for login, customer records, and a
loan-approval workflow on a modest office network.

## 1. Problem and stakeholders

Loan officers need fast access to customer information and a clear
approve/reject workflow. Customers need confidentiality for national ID,
income, address, and repayment history, and protection from account takeover.
Compliance needs a complete trail of access and decisions. IT operations
needs resilience against credential theft, phishing, interception, and
endpoint compromise without unreasonable maintenance for a small office.

SecureVault therefore implements four roles—admin, loan officer, auditor,
and customer—over Flask and SQLite. Flask/SQLite were retained from the
existing project because they are understandable, portable to Windows, and
proportionate to a handful of staff and three lab machines. A larger
framework/database would improve production scalability but would add
operational complexity and rebuild risk without improving the assessed
security reasoning.

## 2. Authentication and credential security

Passwords are hashed with Argon2, a memory-hard password-hashing function,
rather than encrypted or hashed with a fast general-purpose hash. Argon2
makes offline guessing expensive if the database is disclosed; a fast hash
such as SHA-256 would be inappropriate for passwords. Password hashes are
upgraded when Argon2 parameters change.

Login also requires a TOTP code. The MFA secret is encrypted at rest with
AES-256-GCM, failed password and MFA attempts share a five-attempt/five-
minute lockout, and the last accepted TOTP counter is stored so the same
code cannot be replayed. Login errors are generic, sessions are cleared at
login, cookies are HttpOnly/SameSite=Lax, and state-changing forms require
CSRF tokens. The trade-off is usability: users need an authenticator and may
be locked out after mistakes. That friction is justified because account
takeover directly exposes customer financial data.

## 3. Data protection and cryptography choices

Sensitive customer fields—phone, national ID, monthly income, address, and
repayment history—are serialised as JSON and encrypted with AES-256-GCM
using a random 96-bit nonce and associated data binding the ciphertext to
the customer profile. GCM provides confidentiality and tamper detection.
Name/email remain searchable operational fields; encrypting every column
would complicate indexing and workflow while adding little protection in
this design.

Different algorithms are used for different purposes. Argon2 protects
passwords, AES-GCM protects stored records, TLS protects data in transit,
SHA-256 links audit records, HMAC-SHA256 protects loan-record integrity,
and Ed25519 signatures protect loan decisions. Using one algorithm everywhere would be incorrect: passwords
need slow one-way hashing, records need reversible authenticated encryption,
and integrity checks need a keyed MAC where forgery matters.

Symmetric cryptography is used for records because the server must decrypt
them for authorised loan review and AES-GCM is fast. Asymmetric cryptography
is used where it fits: TLS certificates authenticate the server, and an
Ed25519 key pair signs loan decisions so an auditor can verify with the
public key without holding a shared secret. Encrypting every database field
with RSA would be slower, size-limited, and harder to manage, so it was
rejected for records. The 256-bit data key is created
once with exclusive file creation, validated, and never overwritten or
displayed. Its limitation is clear: if both database and key are stolen,
encryption at rest no longer protects the records, so separate backup and
file permissions are required.

HTTPS lab mode uses a self-signed localhost certificate to demonstrate TLS,
Secure cookies, and HSTS. A browser warning is expected; production would
use a trusted CA/internal PKI and a production WSGI server.

## 4. Integrity, access control, and auditability

Access control is role-based plus ownership-based. Customers see only their
own profile/applications. Loan officers can decrypt the customer record for
a decision. Auditors can verify applications, decisions, HMAC/signature
integrity, and
audit events without decrypting sensitive fields. Admins manage accounts and
system status but do not decide loans. This separation balances
confidentiality against auditability: compliance can prove who decided what
without routine access to national IDs and income.

Loan records carry an HMAC over amount, purpose, term, status, reviewer,
time, and reason; when a loan is decided, the same canonical decision is
also signed with Ed25519 and the public key is stored beside the signature.
Audit events form a SHA-256 hash chain containing actor, event, details,
timestamp, IP address, and user agent. Modifying a chained audit record or
loan decision causes verification to fail. This detects tampering; it does
not prevent a privileged attacker from deleting the whole database, so
backups remain necessary. The signing private key is generated locally,
kept under `instance/keys/`, excluded from Git/packages, and never shown;
older decided loans without a signature are reported as legacy/unsigned
rather than silently re-signed.

## 5. Network, endpoint, and human-layer defence

The server should run with debug off, least-privilege accounts, updated
Windows/Python packages, endpoint anti-malware, and a firewall that allows
the application port only from the office/lab subnet. `docs/NETWORK_DEFENCE.md`
gives the policy and PowerShell examples. The monitor reports connection
states, listening ports, threshold alerts, and ARP-baseline mismatches. It is
a snapshot indicator, not a full IDS: thresholds can false-alarm after
legitimate changes and short attacks can be missed. That detection/false-
alarm trade-off is acceptable for a small lab if alerts are investigated
rather than treated as proof.

The phishing exercise is consent-based, sends no real email, and requests no
credentials. Three fictional scenarios test urgent links, MFA-code requests,
and macro attachments. Realism is deliberately limited for safety and ethics;
the measured outcome is recognition and reporting behaviour, not credential
capture.

## 6. Trade-offs, adverse conditions, and exclusions

Security was favoured over convenience for MFA, lockout, and auditor
non-decryption. Performance was favoured by using AES-GCM for records and
Argon2 only at login. Auditability was favoured by logging record access and
decisions, while minimising sensitive data in log details.

The design handles adverse cases gracefully: a cracked password alone is
insufficient without MFA; a replayed MFA code is rejected; another
customer's loan URL returns 403 and is audited; modified ciphertext fails
GCM verification; modified loan/audit data fails HMAC, signature, and hash-chain checks; and
an ARP MAC change raises an alert for investigation.

Deliberately not defended in this iteration are nation-state attacks,
physical theft of an unlocked server, production payment processing, full
IDS/IPS coverage, and compromise of both database and key. Those risks are
outside the fixed lab scope or require organisational controls beyond a
student prototype. Residual risk is documented rather than hidden.

## 7. Evaluation

Twenty-four automated tests use temporary databases/keys and cover Phase 1
regressions, encrypted profiles, ownership, officer approval, auditor
read-only access, Ed25519 signature/tamper and legacy-unsigned handling,
admin management, MFA replay, audit tampering, ARP
detection, phishing scoring, and the top-three threat table. The live demo
should show a successful workflow and at least one failure case, such as a
403 ownership attempt, replayed MFA code, or audit-chain verification.
