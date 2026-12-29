"""Hybrid scoring: the rules decide, ML is a second opinion that can only add a quiet note."""
import builtins
import json
import sys

import pytest
from test_assessment import ACCUSING
from test_engine import NOW, phone, run, small
from weeks import STAFF, at, week, work

from engine import coordinator, ml
from engine import config as c
from engine.actions import Action
from engine.models import Event
from engine.report import check, payload, template
from engine.report.tokens import Tokens


def repeated(number=25, user="staff03"):
    """Many changes on many days: the rules compare with the account's own days and stay quiet."""
    return run(week(number, [work(user, at("14:00", d), 6, edits=60) for d in (1, 2, 4, 5)]))


def only_rules(result):
    """The result without anything ML added."""
    return {**{k: v for k, v in result.items() if k != "ml"},
            "challenges": [x for x in result["challenges"] if not x["claim"].startswith("note-")]}


def no_ml(monkeypatch):
    """As on a computer where scikit-learn is not installed."""
    real = builtins.__import__

    def without_sklearn(name, *args, **more):
        if name.startswith("sklearn"):
            raise ImportError("No module named 'sklearn'")
        return real(name, *args, **more)
    for name in [n for n in sys.modules if n.split(".")[0] == "sklearn"]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setattr(builtins, "__import__", without_sklearn)


# ---------- who decides ----------

def test_only_ml_flags_it_gives_a_quiet_note_with_numbers():
    result = repeated()
    assert result["assessment"]["verdict"] == "nothing" and not [x for x in result["claims"] if x["status"] != "not_proven"]
    assert result["ml"]["state"] == "worth_a_look"
    note = next(n for n in result["ml"]["notes"] if n["user"] == "staff03")
    changes = next(x for x in note["numbers"] if x["name"] == "Changes")
    assert changes["value"] >= 60 and changes["usual"] < changes["often_up_to"] < 20
    assert "staff03" in note["text"] and str(changes["value"]) in note["text"]
    assert note["evidence"] and set(note["evidence"]) <= {e["id"] for e in result["events"]}
    assert "on 3 of 6 other days" in note["habit"]  # the four busy days, also if one of them has an ordinary download
    assert "status" not in note  # a note is not a finding and has no proof label


@pytest.mark.parametrize("make", [
    lambda: week(22, attack=True),
    lambda: week(23, [work("staff05", at("14:00", 1), 4, edits=40)]),
    lambda: week(25, [work("staff03", at("14:00", d), 6, edits=60) for d in (1, 2, 4, 5)]),
    lambda: week(24), lambda: {**week(22, attack=True), "auth.log": b""}])
def test_ml_never_changes_what_the_rules_say(make, monkeypatch):
    logs = make()
    with_ml = run(logs)
    assert with_ml["ml"]["state"] != "off"
    no_ml(monkeypatch)
    alone = run(logs)
    assert alone["ml"]["state"] == "off" and alone["ml"]["notes"] == []
    assert only_rules(with_ml) == only_rules(alone)


def test_both_flag_it():
    result = run(week(23, [work("staff05", at("14:00", 1), 4, edits=40)]))
    assert result["ml"]["state"] == "agree" and result["ml"]["text"].startswith("Rules and ML agree")
    assert result["assessment"]["verdict"] == "review"
    assert not [n for n in result["ml"]["notes"] if n["user"] == "staff05" and "40" in n["text"]]  # said once, by the rules


def test_only_the_rules_flag_it_is_said_openly():
    result = run(phone(week(25), ("login_ok", "staff02"), ("view_marks", "staff02")))
    assert result["assessment"]["verdict"] == "review"
    assert result["ml"]["state"] == "only_rules" and "Only the rules" in result["ml"]["text"]


def test_an_attack_by_one_does_not_agree_with_a_note_about_another():
    action = Action("edit", "staff02", NOW, {"file": Event("file-1", "file", "", NOW, "file_audit.csv", 1, "")})
    session = ml.Session("staff02", [action], (1,) * 7, ((0, 0),) * 7, (ml.CHANGES,), (0, 5))
    said = coordinator.combine([action], "attack", {"text": "", "sessions": [session]})
    assert said["state"] == "only_rules" and [n["user"] for n in said["notes"]] == ["staff02"]


def test_an_exam_day_is_normal_and_so_is_a_daily_habit():
    exam = run(week(29, [work(u, at("10:00", 1), 40, edits=30) for u in STAFF[:5]]))
    assert exam["assessment"]["verdict"] == "nothing" and not [n for n in exam["ml"]["notes"] if "28 Dec" in n["title"]]
    habit = run(week(29, [work("staff04", at("09:30", d), 30, edits=35) for d in range(8)]))
    assert not [n for n in habit["ml"]["notes"] if n["user"] == "staff04"]


# ---------- when ML cannot be used ----------

def test_ml_that_cannot_load_is_said_and_the_rules_go_on(monkeypatch):
    no_ml(monkeypatch)
    result = run(week(22, attack=True))
    assert result["assessment"]["verdict"] == "attack"
    assert result["ml"]["state"] == "off" and "Rules only" in result["ml"]["text"] and "could not be loaded" in result["ml"]["text"]


def test_too_little_history_is_said():
    result = run(small())
    assert result["ml"]["state"] == "off" and "too little history" in result["ml"]["text"].lower()


def test_no_logs_at_all():
    assert run({"auth.log": b""})["ml"]["state"] == "off"


# ---------- how it learns ----------

def test_it_never_learns_from_a_session_it_judges(monkeypatch):
    seen = []
    real = ml.judge
    monkeypatch.setattr(ml, "judge", lambda forest, learn, judged: seen.append((learn, judged)) or real(forest, learn, judged))
    run(week(26, [work("staff03", at("14:00", 1), 6, edits=60)]))
    judged = [id(s) for _, group in seen for s in group]
    assert len(judged) == len(set(judged)) > c.ML_LEAST_SESSIONS  # every session is judged once
    for learn, group in seen:
        assert not {s.user for s in learn} & {s.user for s in group}  # nor from other sessions of the same account


def test_the_same_logs_always_give_the_same_answer():
    assert repeated()["ml"] == repeated()["ml"]


def test_a_flood_of_guesses_is_not_work():
    steps = [("login_failed", f"nobody{i}") for i in range(200)]
    result = run(phone(week(27), *steps, gap=1))
    assert result["assessment"]["verdict"] == "attack" and not [n for n in result["ml"]["notes"] if n["user"].startswith("nobody")]


# ---------- Defence Mode and the report ----------

def test_a_note_can_be_challenged():
    result = repeated()
    note = next(n for n in result["ml"]["notes"] if n["user"] == "staff03")
    found = next(x for x in result["challenges"] if x["claim"] == note["id"])
    assert "Exam work" in {e["name"] for e in found["explanations"]}
    assert not [e for e in found["explanations"] if e["state"] == "ruled_out"]
    night = run(week(28, [work("staff06", at("02:00", d), 20, edits=30, downloads=6) for d in (1, 4)]))
    names = {e["name"] for x in night["challenges"] for e in x["explanations"]}
    assert {"Exam work", "Repeated clicks", "Late work"} <= names


def test_the_report_holds_the_note_without_a_proof_label():
    result = repeated()
    items = template.items(result)
    notes = [x for x in items if x["section"] == "worth_a_look"]
    assert notes and all(x["status"] is None for x in notes)
    assert template.VERDICT["nothing"] == items[0]["text"]  # the verdict still comes first
    assert any("Worth a look" in x["text"] for x in items if x["section"] == "summary")
    tokens = Tokens(result)
    _, data = payload(items, tokens)
    assert not [u for u in STAFF if u in data] and not tokens.leaks(data)
    hidden = {**notes[0], "text": tokens.hide(notes[0]["text"])}
    same = {"item": hidden["id"], "text": hidden["text"], "status": "none", "evidence": []}
    assert check.problem(hidden, same) is None
    assert check.problem(hidden, {**same, "text": hidden["text"] + " USER_1 is an attacker."})
    assert check.problem(hidden, {**same, "status": "corroborated"}) == "status"


def test_the_report_says_that_both_agree_or_that_ml_was_off(monkeypatch):
    logs = week(23, [work("staff05", at("14:00", 1), 4, edits=40)])
    assert any(x["text"].startswith("Rules and ML agree") for x in template.items(run(logs)))
    no_ml(monkeypatch)
    alone = run(logs)
    assert any("Rules only" in x for x in template.limitations(alone))


def test_a_note_accuses_nobody():
    for result in (repeated(), run(week(22, attack=True))):
        assert not ACCUSING.search(json.dumps([n["text"] for n in result["ml"]["notes"]]))
