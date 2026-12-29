"""Three failures found by an outside review: a lost log, an innocent new device, and mass password guessing."""
import json
import random
from datetime import datetime, timezone

import pytest
from test_engine import FILES, NOW, PHONE, REAL_CASE, attack, clean, one, phone, run, without  # noqa: F401

from engine import config

LOST = {"auth": "login log", "file": "file log", "process": "program log", "network": "firewall log"}


def texts(result, *stages):
    return [c["text"] for c in result["claims"] if not stages or c["stage"] in stages]


def guesses(logs, attempts, addresses, accounts, minutes, success=None, seed=1):
    """Add failed logins spread over many addresses and accounts. success: an account that is entered at the end."""
    rng, start = random.Random(seed), int(NOW.timestamp()) + 60
    record = json.loads(logs["process.jsonl"].splitlines()[-1])["record_no"]
    seq = int(logs["firewall.log"].splitlines()[-1].split(b"seq=")[1].split()[0])
    out = {n: [] for n in FILES.values()}
    rows = [(start + i * minutes * 60 // attempts, accounts[i % len(accounts)], i % addresses, "failed") for i in range(attempts)]
    if success:
        rows.append((start + minutes * 60 + 20, success, addresses + 7, "ok"))
    for i, (t, user, n, result) in enumerate(rows, 1):
        ip, port = f"10.{n // 62500 + 1}.{n // 250 % 250}.{n % 250 + 1}", rng.randint(20000, 60000)
        when, utc = datetime.fromtimestamp(t, config.LOCAL_ZONE), datetime.fromtimestamp(t, timezone.utc)
        verb = "Failed" if result == "failed" else "Accepted"
        out["auth.log"].append(f"{when:%b %d %H:%M:%S} h portal[1]: {verb} password for {user} from {ip} port {port}")
        out["file_audit.csv"].append(f"{when.isoformat()},{user},read,data/users.json")
        out["process.jsonl"].append(json.dumps({"time": utc.isoformat(), "record_no": record + i, "pid": 1, "ppid": 0,
                                                "command": f"portal login_{result}", "user": user}))
        out["firewall.log"].append(f"{t + 420} seq={seq + i} src={ip}:{port} dst=192.168.1.10:8000 bytes=1808")
    return {n: d + ("\n".join(out[n]) + "\n").encode() for n, d in logs.items()}


STAFF = [f"staff{i:02d}" for i in range(1, 9)]


# ---------- 1. a lost log never makes a case look clean ----------

def lose(logs, source, how):
    name = FILES[source]
    if how == "not supplied":
        return {n: d for n, d in logs.items() if n != name}
    left = {"empty": b"", "blank lines": b"\r\n\r\n", "only the newest lines left": b"\n".join(logs[name].splitlines()[-2:]) + b"\n"}
    return {**logs, name: left[how]}


HOW = ["empty", "blank lines", "not supplied", "only the newest lines left"]


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("source", FILES)
def test_lost_log_after_an_attack(attack, source, how):  # noqa: F811
    result = run(lose(attack, source, how))
    said = [c for c in result["claims"] if c["text"].startswith(f"The {LOST[source]} ")]
    assert said and said[0]["status"] == "not_proven"
    assert not any("No suspicious" in t for t in texts(result))
    # The edits and the download are still reported from the logs that remain
    assert any("staff07 changed marks 3 times" in t for t in texts(result, "action"))
    assert any("staff07 made a zip" in t for t in texts(result, "action"))
    if source == "auth":
        assert "cannot be judged" in said[0]["text"] and said[0]["stage"] == "entry"
        # No claim may use the login log's own technique for getting in, or rate an address above one source
        assert not any("T1078" in c["attack_ids"] for c in result["claims"])
        named = [c for c in result["claims"] if "192.168.1.200" in c["text"]]
        assert named and all(c["status"] != "corroborated" for c in named)
        clock = next(c for c in result["clocks"] if c["source"] == "network")
        assert (clock["status"], clock["clock_fix_s"]) == ("estimated", -420) and "weaker" in clock["note"]


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("source", FILES)
def test_lost_log_on_a_quiet_week_is_not_called_clean_and_accuses_nobody(clean, source, how):  # noqa: F811
    result = run(lose(clean, source, how))
    assert any(c["text"].startswith(f"The {LOST[source]} ") for c in result["claims"])
    assert not any(t.startswith("No suspicious") for t in texts(result))
    assert not any(c["attack_ids"] for c in result["claims"])
    assert not any(e["score"] >= config.SUSPICIOUS for e in result["events"])


def test_login_log_and_firewall_log_both_lost(attack, clean):  # noqa: F811
    """No address is left anywhere, so nobody can be called an attacker. Work at 2 AM still stands out by its hour."""
    result = run({**attack, "auth.log": b"", "firewall.log": b""})
    assert result["assessment"]["verdict"] == "review" and "missing or incomplete" in " ".join(result["assessment"]["reasons"])
    assert one(result, "staff07 changed marks 3 times and")["review"] and not any(c["attack_ids"] for c in result["claims"])
    assert "cannot be judged" in one(result, "The login log ")["text"]
    # In a quiet week nobody stands out. The changes themselves are still reported
    result = run({**clean, "auth.log": b"", "firewall.log": b""})
    assert result["assessment"]["verdict"] == "unknown"
    assert any("mark changes by" in t for t in texts(result, "action"))
    assert any("downloads of all marks by" in t for t in texts(result, "action"))
    assert "cannot be judged" in one(result, "The login log ")["text"]
    assert all(len(c["evidence"]) <= 100 for c in result["claims"])


def test_everything_lost():
    result = run({n: b"" for n in FILES.values()})
    assert len([c for c in result["claims"] if " is empty" in c["text"]]) == 4
    assert not any("No suspicious" in t for t in texts(result))


def test_clock_is_not_estimated_from_too_little_or_from_a_regular_pattern(clean):  # noqa: F811
    from test_engine import small
    for count in (4, 60):  # 60 logins exactly one minute apart fit many clock errors equally well
        clock = next(c for c in run({**small(count=count), "auth.log": b""})["clocks"] if c["source"] == "network")
        assert (clock["status"], clock["clock_fix_s"]) == ("not_verified", 0)


# ---------- 2. an innocent new device is unusual, not an attack ----------

NEW_DEVICE = [("login_ok", "staff02"), ("view_marks", "staff02"), ("edit_mark", "staff02"), ("download_marks", "staff02")]


def test_new_device_needs_review_and_is_not_hidden(clean):  # noqa: F811
    result = run(phone(clean, *NEW_DEVICE))
    assert result["assessment"]["verdict"] == "review"
    said = result["assessment"]["reasons"][0]
    assert "staff02" in said and PHONE in said and "new" in said
    assert all(c["review"] for c in result["claims"]) and one(result, "staff02 logged in at")["evidence"]
    assert not any(c["attack_ids"] for c in result["claims"])
    assert all(e["score"] < config.SUSPICIOUS for e in result["events"])


@pytest.mark.parametrize("before", [[("login_failed", "staff02")], [("login_failed", "stafff02")]])
def test_one_typing_mistake_on_a_new_device_is_not_an_attack(clean, before):  # noqa: F811
    result = run(phone(clean, *before, *NEW_DEVICE))
    assert not any(c["attack_ids"] for c in result["claims"])
    assert result["assessment"]["verdict"] == "review"


def test_new_device_with_a_missing_login_line_is_still_only_unusual(clean):  # noqa: F811
    result = run(without(phone(clean, *NEW_DEVICE), "auth.log", -4))
    assert not any(c["attack_ids"] for c in result["claims"])
    login = one(result, "staff02 logged in at")
    assert (login["review"], login["status"]) == (True, "single_source") and login["gaps"]


def test_another_signal_makes_it_an_attack(clean):  # noqa: F811
    result = run(phone(clean, *REAL_CASE))
    assert one(result, "staff07 logged in at")["stage"] == "entry"
    assert result["assessment"]["verdict"] == "attack" and not any(c["review"] for c in result["claims"])


# ---------- 3. mass password guessing, whatever the address ----------

@pytest.mark.parametrize("attempts,addresses,accounts,minutes", [
    (5000, 5000, STAFF, 25), (900, 300, STAFF, 30), (40, 40, STAFF[:1], 12), (45, 1, STAFF[3:4], 5),
    (200, 200, [f"name{i}" for i in range(200)], 15)])
def test_mass_guessing_is_reported(clean, attempts, addresses, accounts, minutes):  # noqa: F811
    result = run(guesses(clean, attempts, addresses, accounts, minutes))
    claim = next(c for c in result["claims"] if "Password guessing" in c["text"])
    assert claim["stage"] == "entry" and claim["attack_ids"] == ["T1110"] and claim["status"] == "corroborated"
    assert f"{attempts:,} failed logins" in claim["text"]
    assert sum(e["score"] >= config.SUSPICIOUS for e in result["events"]) >= 4 * attempts
    # Thousands of addresses are one story, not thousands of claims
    assert len(result["claims"]) < 20 and all(len(c["evidence"]) <= 100 for c in result["claims"])


@pytest.mark.parametrize("gone", ["auth.log", "firewall.log", "process.jsonl"])
def test_mass_guessing_is_reported_with_a_log_lost(clean, gone):  # noqa: F811
    result = run({**guesses(clean, 800, 800, STAFF, 20), gone: b""})
    assert any("Password guessing" in t for t in texts(result, "entry"))


def test_a_login_that_worked_during_the_guessing(clean):  # noqa: F811
    result = run(guesses(clean, 600, 600, STAFF, 20, success="staff07"))
    link = next(c for c in result["claims"] if "logged in while" in c["text"])
    assert "staff07" in link["text"] and link["stage"] == "entry" and "time" in link["why"]
    assert one(result, "staff07 logged in at")["attack_ids"] == ["T1078"]


def test_normal_staff_are_not_blamed_for_a_flood(clean):  # noqa: F811
    """The flood must not make everyone else's normal hours look rare."""
    before = {e["raw"] for e in run(clean)["events"]}
    result = run(guesses(clean, 3000, 3000, STAFF, 25))
    assert not [e for e in result["events"] if e["raw"] in before and e["score"] >= config.SUSPICIOUS]


def test_busy_morning_and_a_forgetful_person_are_not_mass_guessing(clean):  # noqa: F811
    morning = [step for i in range(120) for step in
               ([("login_failed", f"teacher{i}")] if i % 4 == 0 else []) + [("login_ok", f"teacher{i}")]]
    forgetful = [("login_failed", "staff04")] * 5 + [("login_ok", "staff04")]
    for steps in (morning, forgetful):
        assert not any("Password guessing" in t for t in texts(run(phone(clean, *steps, gap=4))))
