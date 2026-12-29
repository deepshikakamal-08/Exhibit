"""Misuse by a real account on its own computer: too much in a short time, or at an hour when nobody works.
It is only ever "unusual, needs review", because it can be normal work."""
import json
import re

import pytest
from test_assessment import ACCUSING
from test_defence import challenge, states
from test_engine import one, run, without
from weeks import MARKS, STAFF, at, week, work

from engine import config


def said(result):
    return " ".join(result["assessment"]["reasons"])


def needs_review(result, user):
    assert result["assessment"]["verdict"] == "review", result["assessment"]
    assert user in said(result)
    assert all(c["review"] and not c["attack_ids"] for c in result["claims"])
    assert {a["verdict"] for a in result["actions"]} == {"review", None}
    assert {a["user"] for a in result["actions"] if a["verdict"]} == {user}
    assert all(e["score"] < config.SUSPICIOUS for e in result["events"])
    words = [c["text"] + c["why"] for c in result["claims"]] + result["assessment"]["reasons"] + [result["assessment"]["note"]]
    assert not [t for t in words if ACCUSING.search(t)]


# ---------- clear outliers, in different sizes and speeds ----------

@pytest.mark.parametrize("number,user,edits,minutes", [
    (1, "staff01", 15, 1), (2, "staff05", 25, 20), (3, "staff07", 40, 4), (4, "staff02", 60, 50), (5, "staff08", 90, 180), (6, "staff03", 300, 45)])
def test_many_changes(number, user, edits, minutes):
    result = run(week(number, [work(user, at("14:00", 1), minutes, edits=edits)]))
    needs_review(result, user)
    # An ordinary change of that day may fall inside the busy time
    amount = int(re.search(rf"{user} changed marks (\d+) times in ", said(result))[1])
    assert edits <= amount <= edits + 5
    assert "other staff" in said(result) and "other days" in said(result)


@pytest.mark.parametrize("number,user,downloads,minutes", [(1, "staff06", 6, 1), (2, "staff02", 15, 2), (3, "staff04", 10, 45), (4, "staff07", 30, 120)])
def test_many_downloads(number, user, downloads, minutes):
    result = run(week(number, [work(user, at("11:00", 2), minutes, downloads=downloads)]))
    needs_review(result, user)
    assert re.search(rf"{user} downloaded all marks \d+ times in ", said(result))


@pytest.mark.parametrize("clock,edits,downloads", [("02:00", 1, 1), ("03:40", 1, 0), ("00:20", 0, 1), ("23:50", 3, 0), ("04:30", 2, 2)])
def test_work_at_night(clock, edits, downloads):
    result = run(week(7, [work("staff03", at(clock, 1), 8, edits=edits, downloads=downloads)]))
    needs_review(result, "staff03")
    assert "almost nobody works" in said(result) and "other days" in said(result) and "other staff" in said(result)
    assert one(result, "staff03 logged in at")["status"] == "corroborated"


def test_two_people_on_one_day_do_not_hide_each_other():
    result = run(week(8, [work(u, at("15:00", 1), 6, edits=40) for u in ("staff01", "staff04")]))
    assert result["assessment"]["verdict"] == "review" and "staff01 changed" in said(result) and "staff04 changed" in said(result)


def test_a_second_day_does_not_make_it_normal():
    result = run(week(9, [work("staff06", at("12:00", d), 5, edits=30) for d in (1, 3)]))
    assert said(result).count("staff06 changed marks") == 2


def test_typing_mistakes_before_it_do_not_make_it_an_attack():
    for clock in ("14:00", "02:00"):
        result = run(week(10, [work("staff05", at(clock, 1), 5, edits=30, downloads=8, wrong=2)]))
        assert result["assessment"]["verdict"] == "review", clock
        assert not any(c["attack_ids"] for c in result["claims"])


def test_ordinary_work_shortly_before_does_not_blur_the_numbers():
    result = run(week(11, [work("staff02", at("14:00", 1), 1, edits=1), work("staff02", at("14:40", 1), 4, edits=40)]))
    assert re.search(r"4\d times in [45] minutes", said(result))


# ---------- innocent busy days stay quiet ----------

QUIET = {
    "exam day, everyone enters marks": [work(u, at("10:00", 1), 40, edits=30, downloads=1) for u in STAFF],
    "exam day, three people enter marks": [work(u, at("10:00", 1), 40, edits=30) for u in STAFF[:3]],
    "enters many marks every day": [work("staff04", at("09:30", d), 30, edits=35) for d in range(1, 7)],
    "a day with twice the work": [work("staff02", at(f"{h:02d}:10", 1), 15, edits=3) for h in (9, 11, 14, 16)],
    "six changes in ten minutes": [work("staff06", at("13:00", 1), 10, edits=6)],
    "three downloads in five minutes": [work("staff06", at("13:00", 1), 5, downloads=3)],
    "works two hours longer": [work("staff01", at(clock, 1), 15, edits=2, downloads=1) for clock in ("19:50", "20:30", "21:15")],
    "works nearly every night": [work("staff08", at("02:00", d), 20, edits=2, downloads=1) for d in range(0, 6)],
    "only looks at the marks at night": [work("staff03", at("02:00", 1), 5, views=3)],
}


@pytest.mark.parametrize("name", QUIET)
@pytest.mark.parametrize("number", [1, 2])
def test_innocent_busy_days(name, number):
    result = run(week(number, QUIET[name]))
    assert result["assessment"]["verdict"] == "nothing", result["assessment"]["reasons"]
    assert not any(a["verdict"] for a in result["actions"])


def test_results_night_with_everyone_there():
    """Hours are not unusual then. A naturally lost line at a rare hour can still ask for a review, by an older rule."""
    result = run(week(1, [work(u, at("23:00", 1), 30, edits=3) for u in STAFF]))
    assert not any(c["topic"] == "unusual" for c in result["claims"])


def test_too_little_to_compare_with_is_said():
    logs = week(1)
    alone = {n: b"\n".join(d.splitlines()[-12:] if n != "file_audit.csv" else d.splitlines()[:1] + d.splitlines()[-12:]) for n, d in logs.items()}
    result = run(alone)
    assert "could not be compared" in said(result)
    assert "could not be compared" not in said(run(logs))


# ---------- missing lines and lost logs ----------

BUSY = [work("staff02", at("17:30"), 4, edits=40)]


def test_found_with_missing_lines_and_lost_logs():
    logs = week(3, BUSY)
    cut = run(without(logs, "auth.log", -45, -30, -20))
    assert cut["assessment"]["verdict"] == "review" and "staff02 changed marks" in said(cut)
    for name in logs:
        lost = run({**logs, name: b""})
        assert lost["assessment"]["verdict"] == "review" and "staff02 changed marks" in said(lost), name
        assert "missing or incomplete" in said(lost)


# ---------- readable findings ----------

def test_forty_changes_are_a_few_short_findings():
    result = run(week(3, [work("staff02", at("17:30"), 4, edits=40, downloads=15)]))
    assert len(result["claims"]) < 20 and all(len(c["text"]) < 260 for c in result["claims"])
    changed = one(result, "staff02 changed marks 40 times, between")
    assert changed["status"] == "corroborated" and changed["topic"] == "edit"
    assert "40 different marks" in one(result, "The file log names")["text"]
    unusual = [c for c in result["claims"] if c["topic"] == "unusual"]
    assert len(unusual) == 2 and all(c["stage"] == "action" and c["evidence"] and c["status"] == "corroborated" for c in unusual)
    assert {c["text"] for c in unusual} <= set(result["assessment"]["reasons"])
    json.dumps(result)


def test_an_attack_in_the_same_week_is_still_an_attack():
    result = run(week(3, [work("staff02", at("14:00", 1), 4, edits=40)], attack=True))
    assert result["assessment"]["verdict"] == "attack"
    mine = [c for c in result["claims"] if c["text"].startswith("staff02")]
    assert mine and all(c["review"] and not c["attack_ids"] for c in mine)


# ---------- the innocent side ----------

def test_exam_work_fits_when_each_mark_is_changed_once():
    result = run(week(3, BUSY))
    for start in ("staff02 changed marks 40 times in", "staff02 changed marks 40 times, between"):
        found = challenge(result, start)
        assert states(found)["Exam work"] == "fits" and "40 different marks" in found["Exam work"]["why"]
        assert found["Exam work"]["evidence"] and found["Exam work"]["settle"]
        assert states(found)["Normal work"] == "weakened" and "Shared password" in found


def test_exam_work_is_less_likely_when_the_same_marks_change_again_and_again():
    result = run(week(3, [work("staff02", at("17:30"), 4, edits=40, marks=MARKS[:3])]))
    found = challenge(result, "staff02 changed marks 40 times in")["Exam work"]
    assert found["state"] == "weakened" and "3 different marks" in found["why"]


def test_downloads_and_night_work_have_an_innocent_side():
    result = run(week(4, [work("staff02", at("17:30"), 2, downloads=15)]))
    assert states(challenge(result, "staff02 downloaded all marks"))["Repeated clicks"] == "fits"
    result = run(week(4, [work("staff02", at("02:00", 1), 5, edits=2, downloads=1)]))
    late = next(c for c in result["claims"] if "almost nobody works" in c["text"])
    assert states(challenge(result, late["text"]))["Late work"] == "fits"


# ---------- the report ----------

@pytest.mark.parametrize("extra", [BUSY, [work("staff02", at("17:30"), 2, downloads=15)], [work("staff02", at("02:00", 1), 5, edits=2, downloads=1)]],
                         ids=["changes", "downloads", "night"])
def test_the_report_says_it_and_guards_the_numbers(extra, monkeypatch):
    from test_report import stored

    from engine import report
    from engine.report import gemini, template
    case = stored(week(4, extra))
    monkeypatch.setattr(gemini, "settings", lambda: (_ for _ in ()).throw(gemini.NoAnswer("No key.")))
    written = report.write(case)
    unusual = [c["text"] for c in case["claims"] if c["topic"] == "unusual"]
    assert unusual and set(unusual) <= {x["text"] for x in written["sections"]["summary"]} & {x["text"] for x in written["sections"]["findings"]}
    assert any(x["name"] in ("Exam work", "Repeated clicks", "Late work") for x in written["sections"]["explanations"])

    tokens = report.Tokens(case)
    hidden, sent = report.payload(template.items(case), tokens)
    assert "staff02" not in sent and "192.168" not in sent
    item = next(x for x in hidden if x["text"] == tokens.hide(unusual[0]))
    answer = {"item": item["id"], "status": item["status"], "evidence": item["evidence"][:1]}
    assert report.check.problem(item, {**answer, "text": item["text"]}) is None
    number = re.search(r"\d+", re.sub(r"USER_\d", "USER", item["text"]))[0]
    for lie in (item["text"].replace(number, "77"), item["text"] + " This is misuse.", item["text"] + " It is an attack.", item["text"].replace("USER_1", "USER_9")):
        assert report.check.problem(item, {**answer, "text": lie}), lie
