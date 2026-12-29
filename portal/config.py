"""All settings for the fake exam portal. Everything here is fake demo data."""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("EXHIBIT_DATA", ROOT / "data"))  # tests use a temporary folder
LIVE = DATA / "live"
TRUTH = DATA / "truth"  # answer key: the engine must never read this
EXPORTS = DATA / "exports"
MARKS = DATA / "marks.csv"
USERS = DATA / "users.json"
STATE = DATA / "state.json"  # next seq and record_no, kept outside the logs on purpose

HOST = "0.0.0.0"
PORT = int(os.environ.get("EXHIBIT_PORT", "8000"))

IST = timezone(timedelta(hours=5, minutes=30))
FIREWALL_CLOCK_ERROR_SECONDS = 7 * 60  # the simulated firewall's clock runs 7 minutes fast

# Weak on purpose. This is the way in for the demo, not a real secret.
WEAK_USER = "staff07"
WEAK_PASSWORD = f"ooty{datetime.now(IST).year}"  # follows the hint, whatever the year
HINT = f"{WEAK_USER}, your password is ooty + this year. Change it soon!"

STAFF = [f"staff{n:02d}" for n in range(1, 9)]  # only staff07 can log in, the rest appear in seed logs
SUBJECTS = ["Maths", "Physics", "Chemistry", "English"]
STUDENTS = [f"STU{n:03d}" for n in range(1, 31)]

RANDOM_SEED = 2026
NORMAL_ACTIONS = 1250  # each action writes one line to each of the 4 logs = about 5,000 events
LOGGING_FAILURE_RATE = 0.02  # share of normal actions that naturally miss one line in one log
# Two separate devices, so two unrelated counters
FIRST_RECORD_NO = 84001
FIRST_SEQ = 510001
