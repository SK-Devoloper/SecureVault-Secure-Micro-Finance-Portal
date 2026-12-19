
import json
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORT_FILE = BASE_DIR / "phishing_awareness_report.json"


def run_awareness_exercise():

    print("=" * 45)
    print(" SECUREVAULT PHISHING AWARENESS TRAINING")
    print("=" * 45)

    print("\nThis is an authorized educational exercise.")
    print("No passwords or MFA codes will be requested.")
    print("Participation must be voluntary.\n")

    consent = input(
        "Do you agree to participate? (yes/no): "
    ).strip().lower()

    if consent != "yes":
        print("\nExercise cancelled. No participant response recorded.")
        return

    scenario = """
    TRAINING MESSAGE

    Subject: Urgent Account Security Notice

    Your SecureVault account requires an immediate security review.
    Please verify the sender and contact the official support team
    using a trusted contact method.

    This is a fictional training message.
    """

    print(scenario)

    print("\nWhat should you do?")
    print("1. Trust the message immediately.")
    print("2. Verify the sender and report suspicious content.")
    print("3. Share your password with the sender.")

    answer = input("\nEnter your choice (1/2/3): ").strip()

    correct = answer == "2"

    if correct:
        print("\nCorrect! Always verify unexpected security messages.")
    else:
        print("\nLearning point: Verify the sender before taking action.")

    report = {
        "exercise": "SecureVault Phishing Awareness",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "participation": "Voluntary",
        "responses_recorded": 1,
        "correct_response": correct,
        "learning_topic": "Sender verification and suspicious messages"
    }

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\nAwareness exercise completed.")
    print(f"Report saved: {REPORT_FILE.name}")


if __name__ == "__main__":
    run_awareness_exercise()
