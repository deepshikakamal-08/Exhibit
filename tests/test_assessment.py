"""What happened is kept apart from whether it was an attack. The facts must be the same for both."""
import json
import re

import pytest
from test_engine import PHONE, clean, one, phone, run, without  # noqa: F401
from test_review import STAFF, guesses

from engine import config

WORK = ["login_ok", "view_marks", "edit_mark", "view_marks", "download_marks"]
STAGES = ("entry", "action", "impact")
ACCUSING = re.compile(r"attack|got in|break|broke|hacker|intruder|suspicious", re.I)


def case(logs, wrong=0, cut=False, name="deepshika", user="staff07"):
    logs = phone(logs, *[("login_failed", name)] * wrong, *[(a, user) for a in WORK], gap=4)
    return run(without(logs, "auth.log", -len(WORK)) if cut else logs)


@pytest.mark.parametrize("cut", [False, True], ids=["all lines", "login line deleted"])
@pytest.mark.parametrize("wrong", [0, 1, 2, 3])
def test_the_facts_do_not_depend_on_the_assessment(clean, wrong, cut):  # noqa: F811
    result = case(clean, wrong, cut)
    verdict = "attack" if wrong >= 2 else "review"
    assert result["assessment"]["verdict"] == verdict and result["assessment"]["reasons"]
    login, source = one(result, "staff07 logged in at"), one(result, "The login by staff07")
    changed, zipped = one(result, "staff07 changed a mark"), one(result, "staff07 made a zip")
    impact, sent = one(result, "Stored marks were changed 1 time"), one(result, "The marks zip was sent")
    assert [c["stage"] for c in (login, source, changed, zipped, impact, sent)] == ["entry"] * 2 + ["action"] * 2 + ["impact"] * 2
    # Deleting the login line lowers the login, and nothing else
    assert login["status"] == source["status"] == ("single_source" if cut else "corroborated")
    assert bool(login["gaps"]) == cut
    assert {c["status"] for c in (changed, zipped, impact, sent)} == {"corroborated"}
    assert all(c["evidence"] for c in (login, source, changed, zipped, impact, sent))
    assert [login["topic"], changed["topic"], zipped["topic"], impact["topic"]] == ["login", "edit", "download", "edit"]
    assert not any("No impact" in c["text"] or "No suspicious" in c["text"] for c in result["claims"])
    assert one(result, "The old and new values")["status"] == "not_proven"
    if wrong:
        failed = one(result, f"{wrong} failed login{'s' * (wrong > 1)} from")
        assert failed["stage"] == "entry" and failed["status"] == "corroborated"
    # Only an attack gets ATT&CK tags. A review case accuses nobody
    assert any(c["attack_ids"] for c in result["claims"]) == (verdict == "attack")
    assert all(c["review"] == (verdict == "review") for c in result["claims"])
    flagged = {a["verdict"] for a in result["actions"]} - {None}
    assert flagged == {verdict}
    if verdict == "review":
        assert not [t for c in result["claims"] for t in (c["text"], c["why"]) if ACCUSING.search(t)]
        assert all(e["score"] < config.SUSPICIOUS for e in result["events"])


def test_the_same_texts_with_and_without_an_attack(clean):  # noqa: F811
    """So that a run can be compared with an earlier one, whatever the assessment was."""
    plain = lambda r: {re.sub(r"\d\d:\d\d:\d\d", "", c["text"]) for c in r["claims"] if "failed login" not in c["text"]}  # noqa: E731
    assert plain(case(clean, 1)) == plain(case(clean, 2))


def test_innocent_new_laptop(clean):  # noqa: F811
    result = case(clean, 0, user="staff02")
    assert result["assessment"]["verdict"] == "review"
    reasons = " ".join(result["assessment"]["reasons"])
    assert "staff02" in reasons and PHONE in reasons and "new" in reasons
    assert "real user" in result["assessment"]["note"]
    assert not any(c["attack_ids"] for c in result["claims"])


def test_no_impact_is_said_only_without_a_change_or_download(clean):  # noqa: F811
    for steps in ([("login_ok", "staff07"), ("view_marks", "staff07")],
                  [("login_failed", "x")] * 3 + [("login_ok", "staff07"), ("view_marks", "staff07")]):
        said = one(run(phone(clean, *steps)), "No impact can be shown")
        assert (said["stage"], said["status"]) == ("impact", "not_proven")


def test_quiet_week_and_lost_logs(clean):  # noqa: F811
    assert run(clean)["assessment"]["verdict"] == "nothing"
    for name in clean:
        lost = run({**clean, name: b""})
        assert lost["assessment"]["verdict"] == "unknown"  # never "nothing unusual" when a log is lost
    lost = run({**clean, "auth.log": b""})
    assert any("mark changes" in c["text"] for c in lost["claims"])
    assert not any("No impact" in c["text"] for c in lost["claims"])  # changes are recorded, they just cannot be judged


def test_an_attack_and_an_innocent_new_device_in_one_case(clean):  # noqa: F811
    logs = guesses(clean, 600, 600, STAFF[6:7], 20, success="staff07")
    logs = phone(logs, *[(a, "staff02") for a in WORK])
    result = run(logs)
    assert result["assessment"]["verdict"] == "attack"
    mine = [c for c in result["claims"] if PHONE in c["text"] or c["text"].startswith("staff02")]
    assert mine and all(c["review"] and not c["attack_ids"] for c in mine)
    json.dumps(result)


def test_reasons_say_only_what_was_checked(clean):  # noqa: F811
    said = lambda r: " ".join(r["assessment"]["reasons"])  # noqa: E731
    assert "no failed login" in said(case(clean, 0))
    assert "1 failed login came" in said(case(clean, 1)) and "too few" in said(case(clean, 1))
    assert "right after" not in said(case(clean, 2))  # the same sign is not said twice
    # Without the login log, guessing by address cannot be fully checked
    lost = run({**phone(clean, *[(a, "staff07") for a in WORK]), "auth.log": b""})
    assert lost["assessment"]["verdict"] == "review" and "cannot be fully checked" in said(lost)


def test_only_the_unusual_activity_is_cited_when_the_login_log_is_lost(clean):  # noqa: F811
    """The board draws the cited lines, so ordinary edits of the week must not be among them."""
    result = run({**phone(clean, *[(a, "staff07") for a in WORK]), "auth.log": b""})
    before = {e["raw"] for e in run(clean)["events"]}
    cited = {i for c in result["claims"] for i in c["evidence"]}
    assert cited and not [e for e in result["events"] if e["id"] in cited and e["raw"] in before]
