"""Compares rules only, ML only and both together on the same random weeks, and writes the tables into docs/ML_RESULTS.md.

python tests/ml_results.py [weeks]

ML_LIMIT was set before this on other, normal weeks (ml_limit.py). Nothing here changes the engine.
"""
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import false_alarms as f
from weeks import STAFF, at, work

from engine import config, coordinator, ml

PAGE = Path(__file__).resolve().parent.parent / "docs" / "ML_RESULTS.md"
FIRST = 200  # weeks 0 to 9 and 100 to 109 were used for earlier measurements that led to a change, so they are not used again
START, STOP = "<!-- tables, written by tests/ml_results.py -->", "<!-- end of tables -->"
WEEKS = int(sys.argv[1]) if len(sys.argv) > 1 else 10
MORE = {  # chosen before the first measurement, and not changed afterwards
    "60 changes on each of 3 days": lambda u: [work(u, at("11:00", d), 12, edits=60) for d in (1, 2, 5)],
    "8 downloads on each of 4 days": lambda u: [work(u, at("15:00", d), 10, downloads=8) for d in range(1, 5)],
    "work at 2 AM on 3 nights": lambda u: [work(u, at("02:00", d), 15, edits=2, downloads=1) for d in (1, 3, 5)],
    "7 changes every 2 hours, 5 times": lambda u: [work(u, at(f"{h:02d}:00", 1), 30, edits=7) for h in range(9, 19, 2)],
    "20 changes on each of 7 days": lambda u: [work(u, at("14:00", d), 10, edits=20) for d in range(1, 8)],
}
f.MISUSE.update(MORE)
INNOCENT = [("ordinary", "ordinary week"), *(("own", x) for x in f.OWN_COMPUTER),
            *(("phone", x) for x in f.INNOCENT)]
MISUSE = [("attack", "all logs"), *(("own", x) for x in f.MISUSE)]
COLUMNS = ("Rules only", "ML only", "Both together", "Forest score alone", "Rules and numbers, no forest")


def flags(job):
    """Which of the COLUMNS flag this week. In misuse only the account that did it counts."""
    kind, name, n = job
    who = {"attack": "staff07", "own": STAFF[n % len(STAFF)]}[kind] if (kind, name) in MISUSE else None
    seen, judge = [], ml.judge

    def listen(*args):
        found = judge(*args)
        seen.extend(found)
        return found
    ml.judge = listen
    try:
        result = f.run(f.logs_of(kind, name, n))
    finally:
        ml.judge = judge
    assert result["ml"]["state"] != "off", result["ml"]
    mine = [(s, score) for s, score in seen if who in (None, s.user)]
    rules = any(a["verdict"] and who in (None, a["user"]) for a in result["actions"])
    numbers = [(s, score) for s, score in mine if s.far and not coordinator.is_normal(s)]
    score_alone = any(score >= config.ML_LIMIT for _, score in mine)
    with_ml = any(score >= config.ML_LIMIT for _, score in numbers)
    return job[:2], (rules, with_ml, rules or with_ml, score_alone, rules or bool(numbers))


def table(title, rows, counts):
    lines = [f"### {title}", "", f"| Case | {' | '.join(COLUMNS)} |", "|---|" + "---:|" * len(COLUMNS)]
    for row in rows:
        lines.append(f"| {'scripted attack from a phone' if row[0] == 'attack' else row[1]} | {' | '.join(str(counts[row][i]) for i in range(len(COLUMNS)))} |")
    return "\n".join([*lines, f"| **All cases, of {len(rows) * WEEKS}** | {' | '.join(f'**{sum(counts[r][i] for r in rows)}**' for i in range(len(COLUMNS)))} |", ""])


if __name__ == "__main__":
    jobs = [(*row, n) for row in INNOCENT + MISUSE for n in range(FIRST, FIRST + WEEKS)]
    counts = {row: Counter() for row in INNOCENT + MISUSE}
    with ProcessPoolExecutor(f.WORKERS) as pool:
        for row, found in pool.map(flags, jobs, chunksize=4):
            counts[row].update(i for i, yes in enumerate(found) if yes)
    text = table(f"Innocent work, weeks flagged of {WEEKS} (every one is a false alarm)", INNOCENT, counts) + "\n" \
        + table(f"Misuse, weeks found of {WEEKS} (the rest are misses)", MISUSE, counts)
    print(text)
    page = PAGE.read_text(encoding="utf-8") if PAGE.exists() else f"{START}\n{STOP}\n"
    before, _, after = page.partition(START)
    PAGE.write_text(before + START + "\n\n" + text + "\n" + STOP + after.partition(STOP)[2], encoding="utf-8", newline="\n")
