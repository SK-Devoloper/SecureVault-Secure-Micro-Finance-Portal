# Demonstration Checklist

## Before the demo

- [ ] Back up the project, database, and key separately.
- [ ] Use fictional customer data only.
- [ ] Run `python -W error::ResourceWarning -m unittest discover -s tests -v`
      and confirm 24 tests pass.
- [ ] Set a strong Flask secret; confirm debug is off.
- [ ] Prepare admin, loan-officer, auditor, and two customer accounts with
      authenticator codes available. Do not display setup secrets.
- [ ] Customer 1 has a completed encrypted profile and pending loan.
- [ ] Decide HTTP local demo or HTTPS lab demo; if HTTPS, generate the
      certificate in advance and enable Secure cookies.
- [ ] Record the ARP baseline on the authorised lab network if demonstrating
      network monitoring.
- [ ] Keep the design note, threat table, phishing report, and presentation
      ready.

## Live workflow

- [ ] Show generic failure for a wrong password/MFA code.
- [ ] Log in as Customer 1 with password + MFA.
- [ ] Show/update the customer record and explain AES-256-GCM fields.
- [ ] Submit a loan application.
- [ ] Log in as Customer 2 and attempt Customer 1's loan URL; show 403.
- [ ] Log in as Loan Officer; open the application and decrypted record.
- [ ] Approve or reject with a reason; show status and integrity = Valid.
- [ ] Log in as Auditor; show the decision without sensitive fields.
- [ ] Open Audit Records; filter by event/username and show chain = Valid.
- [ ] Log in as Admin; show user management and system status without
      exposing hashes, MFA secrets, or the encryption key.
- [ ] Open Network Monitor; explain connections, listening ports, ARP
      status, thresholds, and false positives.

## Failure/attack cases (choose at least one)

- [ ] Reuse the same MFA code after logout; show it is rejected.
- [ ] Show the ownership 403 and corresponding audit event.
- [ ] Explain/show the automated audit-tamper and ciphertext-tamper tests.
- [ ] Explain an ARP mismatch alert without attacking a shared network.

## Evidence to capture

- [ ] Test output showing 24 tests and `OK`.
- [ ] Terminal showing debug off (secret hidden).
- [ ] Customer profile, loan submission, officer decision, auditor view.
- [ ] Audit page with chain verification.
- [ ] Network monitor page.
- [ ] Never capture passwords, MFA codes/setup keys, `.env`, database, or
      encryption key.

## Closing explanation

- [ ] State the top three threats and residual risks.
- [ ] Explain one rejected alternative and one trade-off.
- [ ] State limitations: SQLite/Flask lab scope, key custody, snapshot
      network monitoring, and self-signed certificate warning.
