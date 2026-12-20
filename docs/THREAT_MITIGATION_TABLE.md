# Top-Three Threat and Mitigation Table

| ID | Threat | Stakeholders | Likelihood | Impact | Mitigations implemented | Residual risk | Evidence |
|---|---|---|---|---|---|---|---|
| T01 | Credential theft/account takeover through phishing, password reuse, or MFA-code disclosure | Customers, loan officers, IT operations | High | High | Argon2; mandatory TOTP; encrypted MFA secrets; replay prevention; five-attempt lockout; generic login errors; CSRF/session controls; phishing training | Medium — disclosure of password plus a live MFA code can still permit impersonation | Login/MFA/lockout/replay tests; phishing report |
| T02 | Unauthorised access, disclosure, or alteration of customer records and loan decisions | Customers, compliance, loan officers | Medium | High | RBAC + ownership checks; AES-256-GCM sensitive fields; auditor non-decryption; loan HMAC + Ed25519 decision signature; hash-chained audit access/decision trail | Medium — malicious authorised officer or database+key compromise remains possible | Ownership 403, encryption, HMAC/signature, audit-chain tests |
| T03 | Network interception/endpoint compromise, including ARP spoofing and exposed services | IT operations, customers, compliance | Medium | High | HTTPS lab mode; Secure cookie/HSTS; firewall policy; debug off; listening-port/connection monitoring; ARP baseline detection; security headers | Medium — snapshot monitoring can miss short attacks or false-alarm after legitimate changes | Network monitor, ARP test, `NETWORK_DEFENCE.md` |

## Deliberately out of scope

Nation-state attacks, physical theft of an unlocked server, production
payment processing/regulatory certification, full IDS/IPS coverage, and
protection after both the database and encryption key are disclosed. These
require organisational/production controls beyond the fixed lab scope.
