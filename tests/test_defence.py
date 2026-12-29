"""Defence Mode: innocent explanations for each main finding, and what the logs say about them."""
import pytest
from test_engine import REAL_CASE, attack, clean, phone, run, without  # noqa: F401
from test_review import STAFF, guesses

from engine import defence

FITS, WEAKENED, RULED_OUT = "fits", "weakened", "ruled_out"
WORK = [("login_ok", "staff02"), ("view_marks", "staff02"), ("edit_mark", "staff02"), ("download_marks", "staff02")]


def failed(n, user="staff02"):
    return [("login_failed", user)] * n


def challenge(result, start):
    """{name: explanation} for the finding whose text starts like this."""
    claim = next(c for c in result["claims"] if c["text"].startswith(start))
    found = next(x for x in result["challenges"] if x["claim"] == claim["id"])
    return {e["name"]: e for e in found["explanations"]} | {"not_relevant": found["not_relevant"]}


def states(found):
    return {name: e["state"] for name, e in found.items() if name != "not_relevant"}


def raw(result, explanation):
    lines = {e["id"]: e["raw"] for e in result["events"]}
    return [lines[i] for i in explanation["evidence"]]


# ---------- the known false alarms: the true explanation must still stand ----------

def test_new_device_with_two_typing_mistakes(clean):  # noqa: F811
    result = run(phone(clean, *failed(2), *WORK))
    assert result["assessment"]["verdict"] == "attack"  # the known false alarm
    found = challenge(result, "staff02 logged in at")
    assert states(found) == {"New device": FITS, "Typing mistakes": FITS, "Shared password": FITS, "System outage": WEAKENED}
    assert len(found["Typing mistakes"]["evidence"]) == 2 and "Failed password for staff02" in raw(result, found["Typing mistakes"])[0]
    assert "Accepted password" in raw(result, found["System outage"])[0]
    assert set(found["not_relevant"]) == {"Forgotten password", "Shared address", "Logging failure", "Normal work",
                                          "Exam work", "Repeated clicks", "Late work"}


def test_forgotten_password(clean):  # noqa: F811
    result = run(phone(clean, *failed(12), gap=15))
    found = challenge(result, "Password guessing: 12 failed logins")
    assert "first and last 4 of 12 lines" in found["Forgotten password"]["why"]
    assert states(found) == {"Forgotten password": FITS, "System outage": FITS, "Typing mistakes": WEAKENED}


def test_password_system_down(clean):  # noqa: F811
    result = run(phone(clean, *[("login_failed", f"t{i}") for i in range(40)], gap=10))
    found = challenge(result, "Password guessing: 40 failed logins")
    assert states(found) == {"System outage": FITS, "Shared address": FITS, "Typing mistakes": WEAKENED, "Forgotten password": WEAKENED}
    assert "40 accounts" in found["System outage"]["why"]


# ---------- a real attack and a deleted login ----------

def test_real_attack_weakens_what_the_logs_speak_against(clean):  # noqa: F811
    result = run(phone(clean, *REAL_CASE))
    found = challenge(result, "staff07 logged in at")
    assert states(found) == {"Shared address": FITS, "New device": WEAKENED, "Typing mistakes": WEAKENED,
                             "Shared password": WEAKENED, "System outage": WEAKENED}
    for name in ("New device", "Typing mistakes", "Shared password"):
        assert all("deepshika" in line for line in raw(result, found[name]))


def test_scripted_attack(attack):  # noqa: F811
    result = run(attack)
    assert "New device" in challenge(result, "staff07 logged in at")
    work = challenge(result, "staff07 changed")["Normal work"]  # the scripted attack is at 2 in the morning
    assert work["state"] == WEAKENED and "hour" in work["why"] and "02:1" in " ".join(raw(result, work))


def test_one_connection_speaks_against_two_people(clean):  # noqa: F811
    result = run(phone(clean, *failed(3, "staff01"), ("login_ok", "staff07"), ("view_marks", "staff07"), gap=0))  # one port
    shared = challenge(result, "staff07 logged in at")["Shared address"]
    assert shared["state"] == WEAKENED and "connection" in shared["why"]
    assert any("staff01" in x for x in raw(result, shared)) and any("staff07" in x for x in raw(result, shared))


def test_deleted_login(clean):  # noqa: F811
    whole = phone(clean, *REAL_CASE)
    result = run(without(whole, "auth.log", -4))
    before, after = challenge(run(whole), "staff07 logged in at"), challenge(result, "staff07 logged in at")
    assert "Logging failure" in before["not_relevant"]
    lost = after["Logging failure"]
    assert lost["state"] == FITS and "elsewhere" in lost["why"] and "login_ok" in " ".join(raw(result, lost))
    assert {n: s for n, s in states(after).items() if n != "Logging failure"} == states(before)


def test_many_missing_lines_in_one_place_are_less_likely_by_chance(clean):  # noqa: F811
    result = run(without(phone(clean, *REAL_CASE), "auth.log", -1, -2, -3, -4))
    lost = challenge(result, "staff07 logged in at")["Logging failure"]
    assert lost["state"] == WEAKENED and "4 lines" in lost["why"]


def test_an_empty_log_can_be_challenged_too(attack):  # noqa: F811
    result = run({**attack, "auth.log": b""})
    assert states(challenge(result, "The login log is empty")) == {"Logging failure": FITS}
    # Only the lost log is called lost, also when a single line is missing from another one
    assert "The login log is lost" in challenge(result, "staff07 changed")["Logging failure"]["why"]


# ---------- ruled out ----------

def test_an_outage_is_ruled_out_when_a_login_worked_in_between(clean):  # noqa: F811
    logs = phone(guesses(clean, 600, 600, STAFF[6:7], 20), ("login_ok", "staff02"))
    result = run(logs)
    outage = challenge(result, "Password guessing: 600")["System outage"]
    assert outage["state"] == RULED_OUT and not outage["settle"]
    assert any("Accepted password for staff02" in line for line in raw(result, outage))


def test_what_someone_did_can_be_normal_work(clean):  # noqa: F811
    result = run(phone(clean, *WORK))
    for start in ("staff02 changed a mark", "staff02 made a zip", "Stored marks were changed", "The marks zip was sent", "staff02 opened"):
        found = challenge(result, start)
        assert {"Normal work", "New device", "Shared password"} <= set(states(found))
        assert "Typing mistakes" not in found and found["Normal work"]["evidence"]


# ---------- promises that hold for every case ----------

def cases(clean, attack):  # noqa: F811
    real = phone(clean, *REAL_CASE)
    yield from (clean, attack, real, without(real, "auth.log", -4), phone(clean, *failed(2), *WORK), phone(clean, *WORK),
                phone(clean, *failed(12), gap=15), {**attack, "auth.log": b""}, {**attack, "firewall.log": b""},
                {**real, "process.jsonl": b""}, {**clean, "auth.log": b"", "firewall.log": b""},
                without(without(real, "auth.log", -4), "firewall.log", -4), without(without(real, "auth.log", -4), "process.jsonl", -4),
                guesses(clean, 600, 600, STAFF, 20, success="staff07"))


def test_promises(clean, attack):  # noqa: F811
    order = [FITS, WEAKENED, RULED_OUT]
    for logs in cases(clean, attack):
        result = run(logs)
        ids, claims = {e["id"] for e in result["events"]}, {c["id"]: c for c in result["claims"]}
        challenged = [x["claim"] for x in result["challenges"]]
        assert len(set(challenged)) == len(challenged) and set(challenged) <= set(claims)
        assert {i for i, c in claims.items() if c["topic"]} <= set(challenged)  # every main finding
        for x in result["challenges"]:
            found = x["explanations"]
            assert found and [e["state"] for e in found] == sorted((e["state"] for e in found), key=order.index)
            assert sorted([e["name"] for e in found] + x["not_relevant"]) == sorted(defence.NAMES)
            for e in found:
                assert set(e["evidence"]) <= ids and len(e["evidence"]) <= defence.MAX_LINES
                if e["state"] == FITS:
                    assert "Nothing in these logs rules it out." in e["why"] and e["settle"]
                elif e["state"] == WEAKENED:
                    assert "does not rule it out" in e["why"] and e["settle"] and e["evidence"]
                else:
                    assert e["evidence"] and not e["settle"]
    assert run(clean)["challenges"] == []


def test_a_challenge_never_changes_anything_else(clean, attack, monkeypatch):  # noqa: F811
    for logs in cases(clean, attack):
        with_it = run(logs)
        with monkeypatch.context() as m:
            m.setattr(defence, "challenge", lambda *a: [])
            without_it = run(logs)
        assert with_it.pop("challenges") is not None and without_it.pop("challenges") == []
        assert with_it == without_it


@pytest.mark.parametrize("name,same", [("stafff02", True), ("Staff02", True), ("staff2", True), ("deepshika", False), ("admin", False)])
def test_a_slip_of_a_name(name, same):
    assert defence.is_slip(name, "staff02") == same
