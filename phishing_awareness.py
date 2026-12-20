"""Consent-based phishing-awareness exercise for the SecureVault team.

No email is sent and no password, OTP, or personal credential is requested.
Participants only choose the safest response to fictional scenarios.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
REPORT_FILE = BASE_DIR / "phishing_awareness_report.json"

SCENARIOS = [
    {
        "id": "urgent-account-review",
        "message": (
            "Subject: Urgent Account Security Notice\n"
            "Your SecureVault account requires immediate review. "
            "Use the link in this message and sign in now."
        ),
        "options": [
            "Use the link and sign in immediately.",
            "Do not use the link; verify through the official portal/support channel and report it.",
            "Reply asking whether the message is genuine.",
        ],
        "correct": 2,
        "lesson": "Urgency and unexpected links are warning signs; navigate independently.",
    },
    {
        "id": "mfa-code-request",
        "message": (
            "A caller claiming to be IT support asks for the six-digit code "
            "from your authenticator app to 'cancel a fraudulent login'."
        ),
        "options": [
            "Share the code because the caller knows your name.",
            "Share only the first three digits.",
            "Never share the code; end the call and contact IT through a known number.",
        ],
        "correct": 3,
        "lesson": "MFA codes are secrets and legitimate support must never request them.",
    },
    {
        "id": "loan-approval-attachment",
        "message": (
            "An unexpected email from a look-alike domain contains "
            "'Approved-Loans.xlsm' and asks you to enable macros."
        ),
        "options": [
            "Open it and enable macros to see the approvals.",
            "Do not open it; verify the sender through a trusted channel and report it.",
            "Forward it to colleagues so they can check it.",
        ],
        "correct": 2,
        "lesson": "Macro attachments and look-alike domains require verification and reporting.",
    },
]


def evaluate_answers(answers: list[int]) -> dict:
    results = []
    for scenario, answer in zip(SCENARIOS, answers):
        results.append(
            {
                "scenario": scenario["id"],
                "correct": answer == scenario["correct"],
                "lesson": scenario["lesson"],
            }
        )
    correct = sum(item["correct"] for item in results)
    return {
        "total_scenarios": len(SCENARIOS),
        "correct_responses": correct,
        "score_percent": round(100 * correct / len(SCENARIOS), 1) if SCENARIOS else 0,
        "results": results,
    }


def save_exercise_report(summary: dict) -> dict:
    report = {
        "exercise": "SecureVault Phishing Awareness",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "participation": "Voluntary and consent-based",
        "credentials_requested": False,
        "real_email_sent": False,
        **summary,
        "countermeasures": [
            "Verify unexpected requests through official channels.",
            "Never share passwords or MFA codes.",
            "Report suspicious messages to IT/audit.",
            "Keep MFA enabled and use unique passwords.",
            "Treat urgent links and macro attachments as high risk.",
        ],
    }
    history = []
    if REPORT_FILE.exists():
        try:
            loaded = json.loads(REPORT_FILE.read_text(encoding="utf-8"))
            history = loaded if isinstance(loaded, list) else [loaded]
        except (OSError, json.JSONDecodeError):
            history = []
    history.append(report)
    temporary = REPORT_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(history, indent=4), encoding="utf-8")
    temporary.replace(REPORT_FILE)
    return report


def run_awareness_exercise() -> None:
    print("=" * 55)
    print(" SECUREVAULT PHISHING AWARENESS TRAINING")
    print("=" * 55)
    print("Authorised educational exercise for consenting teammates only.")
    print("No real email will be sent. No password or MFA code is requested.")
    consent = input("Do you agree to participate? (yes/no): ").strip().lower()
    if consent != "yes":
        print("Exercise cancelled. No response recorded.")
        return

    answers = []
    for index, scenario in enumerate(SCENARIOS, start=1):
        print(f"\nScenario {index}: {scenario['message']}")
        for number, option in enumerate(scenario["options"], start=1):
            print(f"{number}. {option}")
        while True:
            choice = input("Enter your choice (1/2/3): ").strip()
            if choice in {"1", "2", "3"}:
                answers.append(int(choice))
                break
            print("Please enter 1, 2, or 3.")
        correct = answers[-1] == scenario["correct"]
        print("Correct." if correct else "Learning point:", scenario["lesson"])

    summary = evaluate_answers(answers)
    save_exercise_report(summary)
    print(
        f"\nCompleted: {summary['correct_responses']}/"
        f"{summary['total_scenarios']} correct "
        f"({summary['score_percent']}%)."
    )
    print(f"Report saved: {REPORT_FILE.name}")


if __name__ == "__main__":
    run_awareness_exercise()
