"""Engine settings. The points and limits are judgement calls, not measured values."""
import os
from datetime import timedelta, timezone
from pathlib import Path

DATA = Path(os.environ.get("EXHIBIT_DATA", Path(__file__).resolve().parent.parent / "data"))
LIVE = DATA / "live"
CASES = DATA / "cases"
PORT = 8001
DATABASE = "exhibit.db"  # inside CASES, which is not in git
DATABASE_WAIT_S = 60       # how long one import waits for another one to finish writing
WEB = Path(__file__).resolve().parent.parent / "web" / "out"  # the built web screen

MAX_FILES = 4
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_LINE_CHARS = 10_000
IMPORT_FILE_BYTES = 512 * 1024 * 1024  # for python -m engine.import_logs, which has no browser that must stay quick

# What the browser gets first (brief.py), and the search
FIRST_ACTIONS = 500      # joined actions drawn on the evidence board. All others are dots
FIRST_GAPS = 200         # those linked to a finding come first
FIRST_GAP_LINES = 12     # lines behind one gap that the screen links to
FIRST_BAD_LINES = 50
BOARD_STEPS = 600        # the board is about 1,200 pixels wide, so more dots than this would cover each other
PAGE = 200               # lines in one page
CASES_LISTED = 100
SEARCH_CHARS = 300
SEARCH_STARS = 3         # each star makes the comparison slower
SEARCH_HINTS = 30

# Comparison with the previous run, for the screen (missing.py)
MISSING_LISTED = 200     # more deleted lines than this are only counted
EDITS_COMPARED = 400     # pairs of lines compared letter by letter in one place. More are matched in order
UNSAVED_KEPT = 2         # cases that could not be saved: this run and the one before it

# Windows event files only (engine/windows). One file holds many logs, so it may be larger. All other files keep the limits above
WINDOWS_FILE_BYTES = 64 * 1024 * 1024
WINDOWS_LINES = 200_000
WINDOWS_LINE_CHARS = 200_000
WINDOWS_PEEK = 1024 * 1024   # the start of a file, enough to recognise the format
WINDOWS_RAW_CHARS = 400      # lines that no finding cites are sent to the screen cut to this length
RIGHT_AFTER_S = 60           # a program started this soon after a remote login, in that login's own session
SAME_USER_S = 10             # the same without a session number: linked by account and time only
MANY_SKIPS = 50              # a log with more skips in its numbers than this gets one gap for all of them
# Password spraying: one source fails on many accounts, with 1 or 2 tries on each. The window is FAILURE_WINDOW_S, 10 minutes:
# a sprayer goes through the whole list at once and then waits, so that no account is locked
SPRAY_ACCOUNTS = 5           # one person has one or two accounts, a shared desk or classroom computer sees perhaps 3 or 4 people mistype
SPRAY_TRIES = 2              # more tries on one account are a forgotten password, or guessing, which has its own rule
# Kerberoasting: one account asks for weakly encrypted tickets of several service accounts
ROAST_SERVICES = 4           # most services run as a computer account ($) and do not count. An office user may start 2 or 3 old programs at login
ROAST_WINDOW_S = 10 * 60     # normal use of services is spread over the day
# Share discovery: one account opens shares on several computers. Only ever "needs review", so the limits may be sensitive
SHARE_COMPUTERS = 3          # normal is one file server, sometimes two. Shares that every login opens do not count
SHARE_WINDOW_S = 2 * 60      # a tool needs seconds. A person who opens folders by hand is slower
# Splunk exports, for python -m engine.import_logs only (parsers/splunk.py, windows/exports.py)
IMPORT_LINES = 2_000_000          # lines kept in one case. Everything is in memory while it is analysed
IMPORT_SIGMA_SECONDS = 60 * 60
EXPORT_BYTES = 64 * 1024 ** 3     # unpacked. Lines are read one by one, so this only bounds the time
EXPORT_RATIO = 100                # logs with many repeated field names pack about 20 times smaller. 1,000 times is a trap
EXPORT_RATIO_FROM = 64 * 1024 ** 2  # a small file cannot do harm, whatever its ratio
EXPORT_BAD_LINES = 10_000         # with more unreadable lines than this it is not an export
# Sigma rules (engine/windows/sigma)
SIGMA_FIELD_CHARS = 33_000   # a command line in Windows is never longer. More text in one field is not checked
SIGMA_REGEX_CHARS = 10_000   # regular expressions look at this much of a field
SIGMA_LOOP = 256             # a repeat with a higher limit counts as endless
SIGMA_CONDITION_WORDS = 300
SIGMA_SECONDS = 60           # then the remaining lines are not checked, and the case says so
SIGMA_FINDINGS = 60
WEAKER_SECONDS = 30          # for the medium rules, on top of SIGMA_SECONDS, so they never take time from the others
WEAKER_LEADS = 100           # listed. The rest is counted
WEAKER_LINES = 3             # lines kept for each of them
POINTS_SIGMA = 40            # enough to stand out on the board. Points never make an attack here
# One program changing very many user files quickly, as when files are encrypted for ransom (ATT&CK T1486). On its own only ever "needs review"
MANY_FILES = 100             # different files. A person saves a few in a minute, and a program with settings writes outside the user's own folders
MANY_FILES_S = 60            # a program that encrypts must be quicker than the person who could pull the plug
FIREWALL_MATCH_S = 60        # a computer and the firewall write whole seconds, and one of them may write late
SAME_CHANGE_S = 10           # lines about the same change of the logging. A script that clears every log takes a few seconds
POLICY_AGAIN_S = 60          # a group policy that is applied again takes a setting away and puts it back
POINTS_LOGGING = 45
CHAINS = 5                   # chains of programs that a case shows, the longest first
CHAIN_STEPS = 40             # steps shown in one of them. The rest is counted
# Ransomware removes the ways to restore files right before it starts on the files, or right after, so that nobody can undo the damage. Working through
# the files of one computer takes from minutes to about an hour, and which part of it is in the logs is not known. So: 1 hour between the two signs.
# Longer would join a nightly clean-up of old copies with a file sync of the same night. Chosen by this reasoning, not fitted to a dataset
RANSOM_WINDOW_S = 60 * 60
POINTS_RECOVERY = 45
POINTS_SERVICES = 45
POINTS_FILES = 45
POINTS_REMOTE_PROGRAM = 25
POINTS_NEW_ACCOUNT = 35
POINTS_SPRAYING = 45
POINTS_TICKETS = 45
POINTS_SHARES = 35

LOCAL_ZONE = timezone(timedelta(hours=5, minutes=30))  # auth.log has no zone, we assume IST

# Clock check
PAIR_WINDOW_S = 15 * 60  # auth and firewall lines further apart than this are never paired
MIN_PAIRS = 3
# Weaker check, by the pattern of times only, when the login log cannot give pairs
MIN_TIME_MATCHES = 10
MIN_TIME_SHARE = 0.5     # share of the lone events that must line up
TIME_MATCH_LEAD = 3      # the best clock error must fit this many times better than any other

LOST_SHARE = 0.5         # a log with fewer lines than this share of the busiest log counts as lost
MAX_CITED = 20           # most actions listed as evidence for one claim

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
POINTS_MASS_GUESSING = 40
POINTS_LOGIN_DURING_GUESSING = 40
# Score: rarity points
POINTS_OUTLIER = 40      # enough for a review, whatever else is there
POINTS_NEW_ADDRESS = 25
POINTS_RARE_HOUR = 15

FAILURE_WINDOW_S = 10 * 60
MANY_FAILURES = 3        # failed logins from one address in the window
ACCOUNT_FAILURES = 10    # failed logins for one account in the window, from any address
ALL_FAILURES = 30        # failed logins for all accounts together in the window, if they also outnumber logins that worked
NEAR_LOGIN_S = 3600      # failed logins within an hour belong to the same story
NEW_ADDRESS_S = 24 * 3600   # an address counts as new for a user for this long
MIN_USER_HISTORY = 20       # earlier actions needed before "new address" means anything
MIN_HISTORY = 100           # actions needed before "rare hour" means anything
RARE_HOUR_SHARE = 0.02
SUSPICIOUS = 40             # score that marks an event as suspicious

# Unusual amounts and hours (outliers.py). An account must stand out from its own other days and from other staff
AMOUNT_LEAST = {"edit": 10, "download": 5}  # fewer than this in one hour is never unusual
AMOUNT_TIMES = 3         # at least this many times the usual busiest hour
BUSY_COLLEAGUES = 2      # this many colleagues just as busy on the same day look like an exam day
HOUR_NEAR_MIN = 120      # work this close to the usual hours is never at an odd hour
COMPARE_DAYS = 3         # other days, and other accounts, needed before a comparison means anything
COMPARE_STAFF = 3
SESSION_S = 12 * 3600    # the login shown with unusual work is at most this much earlier
MANY_LISTED = 6          # with more equal actions than this, a finding gives the first and last time only

# ML side (ml.py). ML_LIMIT is set by tests/ml_limit.py on normal weeks that are used for nothing else
ML_LIMIT = 0.62          # score from 0 to 1 that only 1 in 20 normal work sessions reaches
ML_SEED = 7              # fixed, so the same logs always give the same answer
ML_TREES = 100
ML_SAMPLE = 64           # sessions shown to each tree. Fixed, so scores mean the same in small and large logs
ML_PAUSE_S = 3600        # a longer pause than this starts a new work session
ML_GROUPS = 10           # accounts are judged in at most this many groups, each by a forest that never saw them
ML_LEAST_SESSIONS = 30   # sessions of other accounts needed to learn what is normal
ML_MOST_SESSIONS = 5000  # more than this would take too long
ML_OFTEN = 0.95          # "rarely above" means above this share of normal sessions

# Defence Mode: where an innocent explanation becomes less likely
TYPING_MISTAKES = 5      # more failed logins in a row than this are many for typing mistakes
SLIP_LIKENESS = 0.8      # two user names at least this alike (0 to 1) can be a typing mistake
OWN_ADDRESSES = 3        # more addresses than this within minutes are many for one person
MANY_MISSING = 3         # this many lines missing from one log, all in the unusual activity

# AI Report
ENV_FILE = Path(__file__).resolve().parent.parent / ".env"  # GEMINI_API_KEY and GEMINI_MODEL
AI_SECONDS = 45          # then the offline report is used
AI_RETRY_PAUSES = (1, 2, 4)  # seconds between tries while Gemini is too busy
AI_ITEMS = 40            # most sentences sent in one request
