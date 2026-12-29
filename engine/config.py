"""Engine settings. The points and limits are judgement calls, not measured values."""
import os
from datetime import timedelta, timezone
from pathlib import Path

DATA = Path(os.environ.get("EXHIBIT_DATA", Path(__file__).resolve().parent.parent / "data"))
LIVE = DATA / "live"
CASES = DATA / "cases"
PORT = 8001
WEB = Path(__file__).resolve().parent.parent / "web" / "out"  # the built web screen

MAX_FILES = 4
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_LINE_CHARS = 10_000

LOCAL_ZONE = timezone(timedelta(hours=5, minutes=30))  # auth.log has no zone, we assume IST

# Clock check
PAIR_WINDOW_S = 15 * 60  # auth and firewall lines further apart than this are never paired
MIN_PAIRS = 3

SAME_ACTION_S = 2       # lines this close can describe the same action
SILENCE_S = 10 * 60     # a quiet stretch in one log...
SILENCE_ACTIONS = 3     # ...while the other logs show at least this many actions

# Score: rule points
POINTS_FAILED = 5
POINTS_EDIT = 5
POINTS_DOWNLOAD = 15
POINTS_NEW_ADDRESS_ACTIVE = 20
POINTS_MANY_FAILURES = 20
POINTS_LOGIN_AFTER_FAILURES = 20
POINTS_SEVERAL_USERS = 10
POINTS_NO_AUTH_LINE = 20
# Score: rarity points
POINTS_NEW_ADDRESS = 25
POINTS_RARE_HOUR = 15

FAILURE_WINDOW_S = 10 * 60
NEW_ADDRESS_S = 24 * 3600   # an address counts as new for a user for this long
MIN_USER_HISTORY = 20       # earlier actions needed before "new address" means anything
MIN_HISTORY = 100           # actions needed before "rare hour" means anything
RARE_HOUR_SHARE = 0.02
SUSPICIOUS = 40             # score that marks an event as suspicious
