"""Actions a second or two apart on one connection. One deleted line must be reported as exactly one missing line."""
import json
import random
from datetime import timedelta, timezone

import pytest
from test_engine import FILES, NOW, gap_shape, run, without

from engine import config

FAILED, LOGIN, VIEW, EDIT, ZIP = "login_failed", "login_ok", "view_marks", "edit_mark", "download_marks"
AUDIT = {FAILED: "read,data/users.json", LOGIN: "read,data/users.json", VIEW: "read,data/marks.csv",
         EDIT: "modify,data/marks.csv#STU012.Maths", ZIP: "export,data/exports/x.zip"}


def taps(steps):
    """Six older logins to check the clock with, then the taps. steps: (seconds from the start, action, user, port)."""
    old = [(-3600 + i * 60, FAILED, "staff01", 5000 + i) for i in range(6)]
    logs = {n: [] for n in FILES.values()}
    for i, (at, action, user, port) in enumerate([*old, *steps]):
        when = NOW.astimezone(config.LOCAL_ZONE) + timedelta(seconds=at)
        ip = "10.0.0.5" if at < 0 else "192.168.1.77"
        verb = {FAILED: "Failed password", LOGIN: "Accepted password"}.get(action, f"Authorized {action}")
        command = "python.exe portal/zip_marks.py a b" if action == ZIP else f"portal {action}"
        logs["auth.log"].append(f"{when:%b %d %H:%M:%S} h portal[1]: {verb} for {user} from {ip} port {port}")
        logs["file_audit.csv"].append(f"{when.isoformat(timespec='seconds')},{user},{AUDIT[action]}")
        logs["process.jsonl"].append(json.dumps({"time": when.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
                                                 "record_no": 70 + i, "pid": 1, "ppid": 0, "command": command, "user": user}))
        logs["firewall.log"].append(f"{int(when.timestamp()) + 420} seq={900 + i} src={ip}:{port} dst=10.0.0.1:8000 bytes=9")
    return {n: ("\n".join(rows) + "\n").encode() for n, rows in logs.items()}


# The rehearsal that showed the bug: log in, then tap on every 2 seconds
REHEARSAL = [(0, FAILED, "deepshika"), (3, FAILED, "deepshika"), (6, LOGIN, "staff07"), (6.01, VIEW, "staff07"),
             (8, EDIT, "staff07"), (8.01, VIEW, "staff07"), (10, ZIP, "staff07"), (13, ZIP, "staff07")]


def random_taps(seed):
    rng, at, steps = random.Random(seed), 0.1, []
    ports = [40001] if seed % 2 else [40001, 40002]
    for action in rng.choices([FAILED], k=rng.randint(0, 3)) + [LOGIN] + rng.choices([VIEW, EDIT, ZIP], k=6):
        steps.append((at, action, "staff07", rng.choice(ports)))
        at += rng.choice([0.02, 0.9, 1.0, 1.4, 2.0, 2.1, 3.0])
    return steps


def test_the_rehearsal_that_showed_the_bug():
    logs = taps([(*s, 40001) for s in REHEARSAL])
    assert run(logs)["gaps"] == []
    result = run(without(logs, "auth.log", 6 + 2))
    assert gap_shape(result) == [("auth", "orphan", 1)]
    assert "a login attempt as staff07" in result["gaps"][0]["note"]
    source = next(c for c in result["claims"] if c["text"].startswith("The login by staff07"))
    assert source["status"] == "single_source" and source["evidence"] == ["network-9"]


@pytest.mark.parametrize("name", FILES.values())
def test_one_deleted_line_is_one_missing_line(name):
    """Random fast tapping, 60 rounds, and every line of the taps deleted in turn."""
    source, wrong = next(s for s, n in FILES.items() if n == name), []
    for seed in range(60):
        steps = random_taps(seed)
        logs = taps(steps)
        assert run(logs)["gaps"] == []
        for n, (at, action, _, _) in enumerate(steps):
            gaps = [g for g in run(without(logs, name, 6 + n))["gaps"] if g["kind"] == "orphan"]
            when = (NOW.astimezone(config.LOCAL_ZONE) + timedelta(seconds=at)).strftime("%H:%M:%S")
            right = [(g["source"], g["missing_count"]) for g in gaps] == [(source, 1)] and when in gaps[0]["note"]
            if not right:
                wrong.append((seed, n, action, [(g["source"], g["note"][:110]) for g in gaps]))
    assert not wrong, (len(wrong), wrong[:3])


def test_actions_in_one_second_keep_the_order_they_were_written_in():
    steps = [(0.1 + i * 0.05, a, "staff07", 40001) for i, a in enumerate([VIEW, FAILED, LOGIN, EDIT, VIEW, FAILED, ZIP, VIEW])]
    rows = [[i for i in a["events"] if i.startswith("process")] for a in run(taps(steps))["actions"]]
    numbers = [int(r[0].split("-")[1]) for r in rows]
    assert numbers == sorted(numbers)
