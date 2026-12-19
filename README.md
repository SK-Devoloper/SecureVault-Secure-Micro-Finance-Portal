# SecureVault – Secure Micro-Finance Portal

## Project Overview
SecureVault is a Flask-based Information Security lab project
that demonstrates secure authentication, role-based access,
data encryption, audit logging, and basic network monitoring.

## Technologies Used
- Python
- Flask
- SQLite
- Argon2 Password Hashing
- PyOTP (Multi-Factor Authentication)
- AES-256-GCM Encryption
- Psutil (Network Monitoring)
- HTML and CSS

## Main Security Features
1. Password hashing using Argon2.
2. Time-based One-Time Password (TOTP) MFA.
3. Role-Based Access Control (RBAC).
4. AES-256-GCM customer data encryption.
5. Audit logging of security events.
6. Basic network connection monitoring.
7. Account lockout after repeated failed login attempts.
8. Preliminary security threat assessment.
9. Educational phishing-awareness simulation.

## User Roles
- Admin
- Loan Officer
- Auditor
- Customer

## Project Structure
- app.py – Main Flask application
- auth.py – Authentication and MFA
- database.py – Database operations
- encryption.py – Data encryption
- audit.py – Audit logging
- network_monitor.py – Network monitoring
- threat_assessment.py – Risk assessment
- phishing_awareness.py – Awareness simulation
- templates/ – HTML pages
- static/ – CSS and static assets

## Installation and Execution

1. Create and activate a Python virtual environment.
2. Install dependencies:

   pip install -r requirements.txt

3. Run the application:

   python app.py

4. Open your browser:

   http://127.0.0.1:5000

## Security Notes
- Keep securevault.key and securevault.db private.
- Never publish passwords, MFA secrets, or encryption keys.
- Flask debug mode is for local development only.
- Use HTTPS and secure configuration before deployment.

## Project Limitations
This is an educational security prototype.
Loan officer and customer panels demonstrate role-based
access and are not complete loan-processing systems.
Network monitoring uses basic connection counts and
is not a full intrusion detection system.