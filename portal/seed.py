"""Build synthetic logs and marks.

python -m portal.seed            normal activity only (same as python -m portal.reset)
python -m portal.seed --attack   normal activity + the scripted 12-step attack
Add --end 2026-12-29T18:00:00+05:30 to get exactly the same logs every time.
"""
import argparse
import json
import random
import shutil
from datetime import datetime, timedelta

from . import config as c
from . import logs, marks

SERVER_IP = "192.168.1.10"
ATTACKER_IP = "192.168.1.200"
PORTAL_PID = 4120
# Response sizes measured on the live portal
SIZES = {"login_ok": (37, 37), "login_failed": (1373, 1373), "view_marks": (5425, 5440),
         "edit_mark": (5480, 5492), "download_marks": (625, 640)}


def make_event(rng, when, user, ip, action, target=None):
    """One synthetic action, in the same shape the live portal logs."""
    e = {"when": when, "user": user, "action": action, "src_ip": ip, "src_port": rng.randint(49152, 65535),
         "dst_ip": SERVER_IP, "dst_port": 8000, "bytes": rng.randint(*SIZES[action]),
         "portal_pid": PORTAL_PID, "pid": PORTAL_PID, "ppid": 988, "command": f"portal {action}"}
    if action in ("login_ok", "login_failed"):
        e.update(file_action="read", path="data/users.json")
    elif action == "view_marks":
        e.update(file_action="read", path="data/marks.csv")
    elif action == "edit_mark":
        target = target or f"{rng.choice(c.STUDENTS)}.{rng.choice(c.SUBJECTS)}"
        e.update(file_action="modify", path=f"data/marks.csv#{target}")
    else:
        path = f"data/exports/marks_{when.astimezone(c.IST):%Y%m%d_%H%M%S}_{rng.randrange(65536):04x}.zip"
        e.update(file_action="export", path=path, pid=rng.randint(5000, 20000), ppid=PORTAL_PID,
                 command=f"python.exe portal/zip_marks.py data/marks.csv {path}")
    return e


def normal_events(rng, end):
    """Staff sessions between 8 AM and 8 PM over the last 7 days, each person from their own computer."""
    events = []
    while len(events) < c.NORMAL_ACTIONS:
        n = rng.randrange(len(c.STAFF))
        user, ip = c.STAFF[n], f"192.168.1.{21 + n}"
        day = (end - timedelta(days=rng.randint(0, 7))).replace(hour=8, minute=0, second=0)
        when = day + timedelta(seconds=rng.randint(0, 12 * 3600 - 1800))
        actions = ["login_failed"] if rng.random() < 0.08 else []
        actions += ["login_ok", "view_marks"]
        actions += rng.choices(["view_marks", "edit_mark", "download_marks"], [70, 27, 3], k=rng.randint(1, 5))
        for action in actions:
            when += timedelta(seconds=rng.randint(5, 150), milliseconds=rng.randint(0, 999))
            if end - timedelta(days=7) <= when <= end and len(events) < c.NORMAL_ACTIONS:
                events.append(make_event(rng, when, user, ip, action))
    return events


# (seconds after the attack starts, action, user, changed mark, new value, plain description)
ATTACK = [
    (0, "login_failed", "staff01", None, None, "Tries a password for staff01"),
    (22, "login_failed", "staff03", None, None, "Tries a password for staff03"),
    (47, "login_failed", "staff07", None, None, "Reads the hint, tries staff07"),
    (61, "login_failed", "staff07", None, None, "Second guess for staff07"),
    (78, "login_ok", "staff07", None, None, "Guesses the weak password and gets in"),
    (80, "view_marks", "staff07", None, None, "Opens the marks page"),
    (140, "edit_mark", "staff07", "STU012.Maths", 95, "Raises a Maths mark"),
    (171, "edit_mark", "staff07", "STU012.Physics", 91, "Raises a Physics mark"),
    (215, "edit_mark", "staff07", "STU027.Maths", 34, "Lowers another student's Maths mark"),
    (260, "download_marks", "staff07", None, None, "Downloads all marks as a zip"),
    (300, "view_marks", "staff07", None, None, "Checks the marks page again"),
]
# Step 12: lines removed from the logs afterwards, as (log file, attack step whose line is removed)
DELETED = [("process.jsonl", 10), ("file_audit.csv", 9)]


def build(attack=False, end=None):
    """Replace the live logs and marks. Same end time = same logs, because the random seed is fixed."""
    end = (end or datetime.now(c.IST)).astimezone(c.IST).replace(microsecond=0)
    rng = random.Random(c.RANDOM_SEED)
    events = normal_events(rng, end)
    # Natural logging failures: some normal actions miss one line in one log
    failure_rng = random.Random(c.RANDOM_SEED + 1)
    for e in failure_rng.sample(events, round(len(events) * c.LOGGING_FAILURE_RATE)):
        name = failure_rng.choice(logs.FILES)
        numbered = name in ("process.jsonl", "firewall.log")
        e.update(lost_in=name, number_used=failure_rng.random() < 0.5 if numbered else None)
    marks_rng = random.Random(c.RANDOM_SEED)  # separate, so the marks are the same whatever the end time
    rows = [{"id": s, "name": f"Demo Student {i:02d}", **{sub: marks_rng.randint(35, 98) for sub in c.SUBJECTS}}
            for i, s in enumerate(c.STUDENTS, 1)]

    if attack:
        start = end.replace(hour=2, minute=10, second=0)  # the last 2:10 AM that is fully in the past
        if start + timedelta(minutes=10) > end:
            start -= timedelta(days=1)
        for step, (delay, action, user, target, value, note) in enumerate(ATTACK, 1):
            e = make_event(rng, start + timedelta(seconds=delay, milliseconds=rng.randint(0, 999)), user, ATTACKER_IP, action, target)
            events.append({**e, "step": step, "note": note})
            if target:
                student, subject = target.split(".")
                next(r for r in rows if r["id"] == student)[subject] = value

    events.sort(key=lambda e: e["when"])
    output = {name: [] for name in logs.FILES}
    output["file_audit.csv"].append(logs.AUDIT_HEADER)
    steps, removed, failures = [], [], []
    seq, record_no = c.FIRST_SEQ, c.FIRST_RECORD_NO
    for e in events:
        written = logs.format_lines(e, seq, record_no)
        for name, line in written.items():
            if name == e.get("lost_in"):
                failures.append({"file": name, "line": line, "number_used": e["number_used"]})
            elif (name, e.get("step")) in DELETED:
                removed.append({"file": name, "belongs_to_step": e["step"], "line": line})
            else:
                output[name].append(line)
        if "step" in e:
            steps.append({"step": e["step"], "what": e["note"], "true_time": e["when"].isoformat(),
                          "action": e["action"], "user": e["user"], "src_ip": e["src_ip"],
                          "src_port": e["src_port"], "seq": seq, "record_no": record_no,
                          "lines": written})
        # A failed write sometimes uses up its number and sometimes does not
        skipped = e.get("lost_in") if e.get("number_used") is False else None
        seq += skipped != "firewall.log"
        record_no += skipped != "process.jsonl"
    if attack:
        steps.append({"step": 12, "what": "Deletes two log lines to hide tracks", "action": "delete_log_lines",
                      "removed": removed})

    for folder in (c.LIVE, c.TRUTH):
        folder.mkdir(parents=True, exist_ok=True)
    if c.EXPORTS.exists():
        shutil.rmtree(c.EXPORTS)
    c.EXPORTS.mkdir()
    for name, lines in output.items():
        (c.LIVE / name).write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    (c.TRUTH / "answer_key.json").write_text(
        json.dumps({"random_seed": c.RANDOM_SEED, "end": end.isoformat(), "attack_steps": steps,
                    "natural_failures": failures}, indent=2))
    marks.write_marks(rows)
    marks.write_users()
    logs.save_state(seq, record_no)
    return {name: len(lines) for name, lines in output.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build synthetic logs and marks")
    parser.add_argument("--attack", action="store_true", help="add the scripted 12-step attack")
    parser.add_argument("--end", type=datetime.fromisoformat, help="end time with zone (default: now)")
    options = parser.parse_args()
    for name, count in build(options.attack, options.end).items():
        print(f"{name}: {count} lines")
