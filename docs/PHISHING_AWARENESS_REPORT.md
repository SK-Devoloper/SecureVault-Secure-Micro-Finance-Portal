# Phishing-Awareness Exercise Report

## Purpose and ethics

The exercise measures whether consenting teammates recognise common phishing
indicators and choose a safe reporting response. It is educational only:

- Participation is voluntary and consent is requested before starting.
- No real phishing email is sent.
- No password, MFA code, or other credential is requested or recorded.
- Scenarios are fictional and discussed immediately as learning points.
- Results should be reported in aggregate, without naming or shaming anyone.

## Exercise design

Run:

```powershell
python phishing_awareness.py
```

Each participant answers three scenarios:

1. **Urgent account-review link** — safe response: do not use the link;
   verify through the official portal/support channel and report it.
2. **Caller requesting an MFA code** — safe response: never share the code;
   end the call and contact IT through a known number.
3. **Unexpected macro attachment from a look-alike domain** — safe response:
   do not open/enable macros; verify through a trusted channel and report it.

The program records only scenario IDs, correctness, score, timestamp, and
countermeasures in `phishing_awareness_report.json`. It appends exercise
history rather than overwriting earlier runs.

## Results to complete with the team

Do not invent results. After each consenting teammate completes the exercise,
complete this table from the generated JSON/report:

| Measure | Result |
|---|---|
| Date | _Complete after team run_ |
| Number of consenting participants | _Complete after team run_ |
| Scenario 1 correct | _ / _ |
| Scenario 2 correct | _ / _ |
| Scenario 3 correct | _ / _ |
| Average score | _% |
| Main learning points | _Summarise without naming individuals_ |

The repository previously contained a single-scenario demonstration report;
that should be described as a prototype run, not as a representative team
result.

## Countermeasures

- Verify unexpected requests through official, independently reached
  channels.
- Never share passwords or MFA codes; legitimate support must not ask for
  them.
- Report suspicious messages to IT/audit instead of forwarding them.
- Keep MFA enabled and use unique passwords.
- Treat urgent links, look-alike domains, and macro attachments as high risk.
- Repeat the exercise after training and compare aggregate scores.

## Trade-off

A realistic credential-harvesting simulation would be more lifelike but
unsafe and ethically inappropriate for this assignment. The fictional
scenario format sacrifices some realism to protect participants while still
testing recognition, verification, and reporting decisions.
