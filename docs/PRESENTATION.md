# SecureVault Presentation Content

## Slide 1 — Title
SecureVault: Secure Micro-Finance Portal  
CSC232 Information Security  
Customer records and loan approval with defence in depth.

## Slide 2 — Problem and stakeholders
Loan officers need speed; customers need confidentiality; compliance needs a
complete trail; IT needs resilience without heavy maintenance.

## Slide 3 — System workflow
Customer profile → loan submission → officer review/decision → auditor
verification → hash-chained audit trail.

## Slide 4 — Authentication
Argon2 passwords, mandatory TOTP MFA, encrypted MFA secrets, replay
prevention, lockout, generic errors, CSRF and session controls.

## Slide 5 — Access control
Admin manages accounts; officer decides loans; auditor verifies without
sensitive-field decryption; customer ownership checks prevent cross-access.

## Slide 6 — Encryption and integrity
AES-256-GCM for sensitive fields and MFA secrets; TLS for transit; HMAC
plus Ed25519 signatures for loan decisions; SHA-256 hash chain for audit
records. Different tools for
different security goals.

## Slide 7 — Network and endpoint defence
Firewall allows only the lab subnet; debug off; least-privilege files;
listening-port/connection monitoring; ARP-baseline mismatch detection.

## Slide 8 — Human layer
Consent-based fictional phishing scenarios; no real email or credential
collection; measure recognition, verification, and reporting.

## Slide 9 — Top three threats
Credential takeover; record disclosure/alteration; network interception or
endpoint compromise. Show likelihood, impact, mitigation, residual risk.

## Slide 10 — Trade-offs and rejected alternatives
MFA friction vs takeover risk; auditor access vs confidentiality; AES-GCM
performance vs Argon2 login cost; detection sensitivity vs false alarms;
Shared-key HMAC vs public-key signature verification and key custody.

## Slide 11 — Demonstration and testing
24 automated tests; successful signed loan workflow; ownership 403; MFA
replay blocked; audit chain and signature valid; tamper demo on a database
copy; network/ARP monitor.

## Slide 12 — Limitations and conclusion
Lab-scale Flask/SQLite; key custody is critical; monitoring is not a full
IDS; self-signed TLS is for demonstration. SecureVault meets the fixed scope
with documented residual risk.

## Speaker notes
Emphasise that controls were chosen for the stakeholder and threat, not added
as a feature list. Be explicit about what the system does not claim: it is
not production banking software and does not survive disclosure of both the
database and encryption key.
