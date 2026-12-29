"""Measures how often innocent behaviour is reported, and how often the scripted attack is found, on many random weeks.

python tests/false_alarms.py [weeks]

All of it is synthetic data made by our own generator, so real networks will differ. Nothing here changes the engine.
"""
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ["EXHIBIT_DATA"] = tempfile.mkdtemp()
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_engine import FILES, phone, run  # noqa: E402

from portal import config as portal_config  # noqa: E402
from portal import seed  # noqa: E402

WEEKS = int(sys.argv[1]) if len(sys.argv) > 1 else 20
END = datetime.fromisoformat("2026-12-29T18:00:00+05:30")


def week(number, attack=False):
    portal_config.RANDOM_SEED = 1000 + number
    seed.build(attack, END)
    return {n: (portal_config.LIVE / n).read_bytes() for n in FILES.values()}


def verdict(result):
    if any(c["attack_ids"] for c in result["claims"]):
        return "attack"
    return "review" if any(c["stage"] == "review" for c in result["claims"]) else "quiet"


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
weeks = [week(n) for n in range(WEEKS)]
attacks = [week(n, attack=True) for n in range(WEEKS)]


def row(name, results):
    counts = Counter(map(verdict, results))
    print(f"  {name:<46} attack {counts['attack']:>3}   review {counts['review']:>3}   quiet {counts['quiet']:>3}")


print(f"INNOCENT, {WEEKS} random weeks each. Every 'attack' here is a false alarm")
row("ordinary week", [run(w) for w in weeks])
for source, name in FILES.items():
    row(f"ordinary week, {name} emptied", [run({**w, name: b""}) for w in weeks])
for name, (steps, gap) in INNOCENT.items():
    row(name, [run(phone(w, *steps, gap=gap)) for w in weeks])
print(f"SCRIPTED ATTACK, {WEEKS} random weeks each. Every 'review' or 'quiet' here is a miss")
row("all logs", [run(w) for w in attacks])
for source, name in FILES.items():
    row(f"{name} emptied afterwards", [run({**w, name: b""}) for w in attacks])
row("auth.log and firewall.log emptied", [run({**w, "auth.log": b"", "firewall.log": b""}) for w in attacks])
row("right password first time, from a new device", [run(phone(w, *WORK)) for w in weeks])
