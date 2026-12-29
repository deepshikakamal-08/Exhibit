"""Measures how often innocent behaviour is reported, and how often the scripted attack is found, on many random weeks.

python tests/false_alarms.py [weeks]

All of it is synthetic data made by our own generator, so real networks will differ. Nothing here changes the engine.
"""
import os
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ["EXHIBIT_DATA"] = tempfile.mkdtemp()
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_engine import FILES, phone, run  # noqa: E402
from weeks import STAFF, at, work  # noqa: E402
from weeks import week as busy_week  # noqa: E402

from portal import config as portal_config  # noqa: E402
from portal import seed  # noqa: E402

WEEKS = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 20
WORKERS = max(1, min(6, (os.cpu_count() or 2) // 2))  # half of the computer stays free
END = datetime.fromisoformat("2026-12-29T18:00:00+05:30")


def week(number, attack=False):
    portal_config.RANDOM_SEED = 1000 + number
    seed.build(attack, END)
    return {n: (portal_config.LIVE / n).read_bytes() for n in FILES.values()}


def verdict(result):
    said = result["assessment"]["verdict"]
    return said if said in ("attack", "review") else "quiet"  # quiet: nothing unusual found, or a log is lost


def failed(n, user="staff02"):
    return [("login_failed", user)] * n


WORK = [("login_ok", "staff02"), ("view_marks", "staff02"), ("edit_mark", "staff02"), ("download_marks", "staff02")]
RUSH = [step for i in range(150) for step in ([("login_failed", f"t{i}")] if i % 4 == 0 else []) + [("login_ok", f"t{i}")]]
INNOCENT = {  # name: (steps from one address that is new to everyone, seconds between them)
    "new device, no typing mistake": (WORK, 5),
    "new device, 1 typing mistake": (failed(1) + WORK, 5),
    "new device, 2 typing mistakes": (failed(2) + WORK, 5),
    "new device, 3 typing mistakes": (failed(3) + WORK, 5),
    "forgotten password, 12 tries, gives up": (failed(12), 15),
    "busy morning, 150 people, 1 in 4 mistypes": (RUSH, 3),
    "password system down, 40 people fail": ([("login_failed", f"t{i}") for i in range(40)], 10),
}
OWN_COMPUTER = {  # innocent work at the user's own computer. The account is another one each week
    "exam day, everyone enters 30 marks": lambda u: [work(x, at("10:00", 1), 40, edits=30, downloads=1) for x in STAFF],
    "exam day, 3 of 8 people enter 30 marks": lambda u: [work(x, at("10:00", 1), 40, edits=30) for x in [u, *(s for s in STAFF if s != u)][:3]],
    "one person enters 30 marks after an exam": lambda u: [work(u, at("10:00", 1), 40, edits=30)],
    "enters 35 marks every day": lambda u: [work(u, at("09:30", d), 30, edits=35) for d in range(1, 7)],
    "a day with twice the work": lambda u: [work(u, at(f"{h:02d}:10", 1), 15, edits=3) for h in (9, 11, 14, 16)],
    "8 changes in 10 minutes": lambda u: [work(u, at("13:00", 1), 10, edits=8)],
    "3 downloads in 5 minutes": lambda u: [work(u, at("13:00", 1), 5, downloads=3)],
    "works 2 hours longer in the evening": lambda u: [work(u, at(t, 1), 15, edits=2, downloads=1) for t in ("19:50", "20:30", "21:15")],
    "works nearly every night": lambda u: [work(u, at("02:00", d), 20, edits=2, downloads=1) for d in range(6)],
    "one evening until 23:30 before a deadline": lambda u: [work(u, at("23:00", 1), 30, edits=3)],
    "results night, everyone is there": lambda u: [work(x, at("23:00", 1), 30, edits=3) for x in STAFF],
    "only looks at the marks at night": lambda u: [work(u, at("02:00", 1), 5, views=3)],
}
MISUSE = {
    "40 changes in 4 minutes": lambda u: [work(u, at("14:00", 1), 4, edits=40)],
    "15 changes in 1 minute": lambda u: [work(u, at("14:00", 1), 1, edits=15)],
    "90 changes in 3 hours": lambda u: [work(u, at("13:00", 1), 180, edits=90)],
    "15 downloads in 2 minutes": lambda u: [work(u, at("14:00", 1), 2, downloads=15)],
    "6 downloads in 40 minutes": lambda u: [work(u, at("14:00", 1), 40, downloads=6)],
    "login, change and download at 2 AM": lambda u: [work(u, at("02:00", 1), 3, edits=1, downloads=1)],
    "30 changes on 2 days": lambda u: [work(u, at("14:00", d), 5, edits=30) for d in (1, 3)],
    "30 changes on 4 days": lambda u: [work(u, at("14:00", d), 5, edits=30) for d in range(1, 5)],
    "7 changes in each of 5 hours": lambda u: [work(u, at(f"{h}:00", 1), 30, edits=7) for h in range(10, 15)],
}
ATTACK_LOST = {"all logs": (), **{f"{name} emptied afterwards": (name,) for name in FILES.values()},
               "auth.log and firewall.log emptied": ("auth.log", "firewall.log")}


def lose(logs, names):
    return {**logs, **dict.fromkeys(names, b"")}


def logs_of(kind, name, n):
    """The four logs of one scenario in random week n."""
    if kind == "ordinary":
        return lose(week(n), [f for f in FILES.values() if f in name])
    if kind == "phone":
        steps, gap = INNOCENT[name]
        return phone(week(n), *steps, gap=gap)
    if kind == "attack":
        return lose(week(n, attack=True), ATTACK_LOST[name])
    if kind == "first time":
        return phone(week(n), *WORK)
    return busy_week(n, {**OWN_COMPUTER, **MISUSE}[name](STAFF[n % len(STAFF)]))


def one_verdict(job):
    return job[:2], verdict(run(logs_of(*job)))


TABLES = [
    ("INNOCENT, {} random weeks each. Every 'attack' here is a false alarm",
     [("ordinary", "ordinary week")] + [("ordinary", f"ordinary week, {name} emptied") for name in FILES.values()] + [("phone", x) for x in INNOCENT]),
    ("INNOCENT, at the user's own computer, {} random weeks each. Every 'attack' or 'review' here is a false alarm", [("own", x) for x in OWN_COMPUTER]),
    ("MISUSE at the user's own computer, {} random weeks each. 'review' is right, 'quiet' is a miss", [("own", x) for x in MISUSE]),
    ("SCRIPTED ATTACK, {} random weeks each. Every 'review' or 'quiet' here is a miss",
     [("attack", x) for x in ATTACK_LOST] + [("first time", "right password first time, from a new device")]),
]

if __name__ == "__main__":
    jobs = [(*row, n) for _, rows in TABLES for row in rows for n in range(WEEKS)]
    counts = {}
    with ProcessPoolExecutor(WORKERS) as pool:
        for row, said in pool.map(one_verdict, jobs, chunksize=4):
            counts.setdefault(row, Counter())[said] += 1
    for title, rows in TABLES:
        print(title.format(WEEKS))
        for row in rows:
            print(f"  {row[1]:<46} attack {counts[row]['attack']:>3}   review {counts[row]['review']:>3}   quiet {counts[row]['quiet']:>3}")
