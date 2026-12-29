"""Random weeks of normal work with extra actions mixed in, for tests and for false_alarms.py."""
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from portal import config, seed

END = datetime.fromisoformat("2026-12-29T18:00:00+05:30")
FILES = ("auth.log", "file_audit.csv", "process.jsonl", "firewall.log")
STAFF = config.STAFF
MARKS = [f"{s}.{x}" for x in config.SUBJECTS for s in config.STUDENTS]


def at(clock, days_ago=0):
    """A time of day in IST, on the last day of the week or some days before."""
    return datetime.fromisoformat(f"2026-12-29T{clock}:00+05:30") - timedelta(days=days_ago)


def work(user, start, minutes, edits=0, downloads=0, views=1, login=True, marks=MARKS, wrong=0):
    """One sitting at the user's own computer, spread evenly over the minutes. Returns (when, user, action, mark)."""
    todo = [("login_failed", None)] * wrong + [("login_ok", None)] * login + [("view_marks", None)] * views
    todo += [("edit_mark", marks[i % len(marks)]) for i in range(edits)] + [("download_marks", None)] * downloads
    step = minutes * 60 / max(1, edits + downloads)
    lead = len(todo) - edits - downloads
    return [(start + timedelta(seconds=(i - lead) * (4 if i < lead else step)), user, action, mark) for i, (action, mark) in enumerate(todo)]


def week(number=0, extra=(), attack=False):
    """The four logs of one random week, as bytes. extra: lists made by work()."""
    normal = seed.normal_events

    def with_extra(rng, end):
        events = normal(rng, end)
        return events + [seed.make_event(rng, when, user, f"192.168.1.{21 + STAFF.index(user)}", action, mark)
                         for sitting in extra for when, user, action, mark in sitting]

    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        with patch.multiple(config, DATA=folder, LIVE=folder / "live", TRUTH=folder / "truth", EXPORTS=folder / "exports",
                            MARKS=folder / "marks.csv", USERS=folder / "users.json", STATE=folder / "state.json", RANDOM_SEED=1000 + number), \
                patch.object(seed, "normal_events", with_extra):
            seed.build(attack, END)
            return {n: (config.LIVE / n).read_bytes() for n in FILES}
