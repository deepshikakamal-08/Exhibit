"""The AI report: nothing real leaves the laptop, and no AI sentence says more than its finding."""
import json
import logging
import time

import pytest
from conftest import ENGINE
from fastapi.testclient import TestClient
from test_defence import WORK, failed
from test_engine import PHONE, REAL_CASE, attack, clean, phone, run, without  # noqa: F401
from test_instructions import HIDDEN

from engine import cases, config, report
from engine.api import app
from engine.report import check, gemini, template
from engine.report.tokens import Tokens

KEY = "test-key-only-for-tests"


@pytest.fixture(autouse=True)
def no_real_request(tmp_path, monkeypatch):
    """No test may use the key on this laptop or reach the internet."""
    for name in ("GEMINI_API_KEY", "GEMINI_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(config, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(config, "CASES", tmp_path / "cases")
    monkeypatch.setattr(gemini, "post", lambda *_: pytest.fail("a real request"))


def with_key():
    config.ENV_FILE.write_text(f"GEMINI_API_KEY={KEY}\nGEMINI_MODEL=gemini-3.8-flash\n", encoding="utf-8")


def answer(sentences):
    """The shape shown in Google's Interactions API reference."""
    text = json.dumps({"sentences": sentences})
    return json.dumps({"status": "completed", "steps": [{"type": "thought"}, {"type": "model_output", "content": [{"type": "text", "text": text}]}]}).encode()


def fake_ai(monkeypatch, change=lambda item, sentence: sentence):
    """An AI that copies every item, except for what `change` does. Returns the list of requests it got."""
    with_key()
    requests = []

    def post(key, text):
        requests.append((key, text))
        items = json.loads(json.loads(text)["input"])
        copies = [change(x, {"item": x["item"], "text": honest(x["text"], x["status"]), "status": x["status"], "evidence": x["evidence"][:2]}) for x in items]
        return 200, answer([s for s in copies if s])

    monkeypatch.setattr(gemini, "post", post)
    return requests


def honest(text, status):
    fragment = status == "not_proven" and not text.startswith(("No ", "The "))
    return f"It is not proven: {text}" if fragment or text.startswith("The old and new") else text


def stored(logs):
    return cases.create(list(logs.items()))


def lines(result):
    return [x for part in result["sections"].values() for x in part]


# ---------- without AI ----------

SECTIONS = ("summary", "findings", "explanations", "not_proven")


def assert_offline(result, *words):
    assert result["writer"] == "template" and all(w in result["offline"] for w in words)
    assert all(x["by"] == "template" for x in lines(result)) and result["rejected"] == result["kept"] == 0
    assert all(result["sections"][s] for s in SECTIONS) and result["timeline"] and result["limitations"] and len(result["files"]) == 4


def test_no_key(attack):  # noqa: F811
    assert_offline(report.write(stored(attack)), "no Gemini key")


@pytest.mark.parametrize("problem, words", [
    (OSError("getaddrinfo failed"), "no internet"), (TimeoutError(), "seconds"), (ValueError(f"Invalid header value {KEY}"), "reached")])
def test_no_internet_or_an_error(attack, monkeypatch, caplog, capfd, problem, words):  # noqa: F811
    def post(*_):
        raise problem
    with_key()
    monkeypatch.setattr(gemini, "post", post)
    result = report.write(stored(attack))
    assert_offline(result, words)
    assert KEY not in json.dumps(result) + caplog.text + "".join(capfd.readouterr())


def test_a_slow_answer(attack, monkeypatch):  # noqa: F811
    with_key()
    monkeypatch.setattr(config, "AI_SECONDS", 0.2)
    monkeypatch.setattr(gemini, "post", lambda *_: time.sleep(3))
    case, start = stored(attack), time.monotonic()
    assert_offline(report.write(case), "did not answer")
    assert time.monotonic() - start < 2


def test_a_busy_model_is_asked_again(attack, monkeypatch):  # noqa: F811
    monkeypatch.setattr(config, "AI_RETRY_PAUSES", (0, 0))
    fake_ai(monkeypatch)
    good, tries = gemini.post, []

    def post(key, text):
        tries.append(text)
        return (503, b"{}") if len(tries) < 3 else good(key, text)

    monkeypatch.setattr(gemini, "post", post)
    case = stored(attack)
    assert report.write(case)["writer"] == "ai" and len(tries) == 3
    monkeypatch.setattr(gemini, "post", lambda *_: (503, b"{}"))
    assert_offline(report.write(case), "too busy")


@pytest.mark.parametrize("status, raw", [
    (429, b"{}"), (403, b"{}"), (500, b"oops"), (200, b"not json"), (200, b"[]"), (200, b'{"status": "incomplete", "steps": []}'),
    (200, b'{"status": "completed", "steps": []}'), (200, answer(["text"])), (200, answer({"a": 1}))])
def test_an_unusable_answer(attack, monkeypatch, status, raw):  # noqa: F811
    with_key()
    monkeypatch.setattr(gemini, "post", lambda *_: (status, raw))
    assert_offline(report.write(stored(attack)), "Gemini")


def test_the_key_is_never_shown(attack, monkeypatch, caplog, capfd):  # noqa: F811
    caplog.set_level(logging.DEBUG)
    requests = fake_ai(monkeypatch)
    case = stored(attack)
    answered = TestClient(app, base_url=ENGINE).post(f"/cases/{case['id']}/report").text
    assert requests[0][0] == KEY and KEY not in requests[0][1]  # only in the header
    files = "".join(p.read_text(errors="replace") for p in config.CASES.rglob("*") if p.is_file())
    assert KEY not in answered + files + caplog.text + "".join(capfd.readouterr())


def test_unknown_case():
    assert TestClient(app, base_url=ENGINE).post("/cases/0123456789abcdef/report").status_code == 404


# ---------- what leaves the laptop ----------

STRANGE = ["USER_1", "failed", "2", "o'brien", "a.b (c)", "<b>x</b>", "Dec", "IP_1", "नमस्ते", "x" * 64, HIDDEN]


def case_logs(clean, attack):  # noqa: F811
    return {"attack": attack, "real": phone(clean, *REAL_CASE), "work": phone(clean, *failed(2), *WORK), "clean": clean,
            "strange": phone(clean, *[("login_failed", name) for name in STRANGE], *WORK), "lost": {**attack, "auth.log": b""}}


@pytest.mark.parametrize("which", ["attack", "real", "work", "clean", "strange", "lost"])
def test_no_real_value_leaves_the_laptop(clean, attack, monkeypatch, which):  # noqa: F811
    case = stored(case_logs(clean, attack)[which])
    requests = fake_ai(monkeypatch)
    result = report.write(case)
    (_, sent), = requests
    data = json.loads(sent)["input"]
    real = {e[k] for e in case["events"] for k in ("user", "src_ip", "dst_ip", "host", "raw")} - {None}
    real |= {f["name"] for f in case["files"]} | {f["sha256"] for f in case["files"]}
    real |= {e["object"] for e in case["events"] if e["source"] == "file"}
    real |= {e["object"].partition("#")[2].replace(".", " ") for e in case["events"] if e["source"] == "file"} - {""}
    longer = [v for v in real if len(v) > 5 and v != "USER_1"]  # short ones such as "2" and "Dec" are checked as whole words below
    assert len(longer) > 40 and not [v for v in longer if v in data]
    assert json.loads(sent)["store"] is False
    tokens = Tokens(case)
    assert not any(tokens.leaks(x["text"]) for x in json.loads(data))
    assert set().union(*(x for x in json.loads(data))) <= {"item", "section", "explanation", "status", "text", "evidence"}
    # Copied sentences come back with exactly the real values in them
    assert result["writer"] == "ai" and result["rejected"] == 0, result["rejections"]
    originals = {x["id"]: honest(x["text"], x["status"]) for x in template.items(case)}
    assert all(x["text"] == " ".join(originals[x["id"]].split()) for x in lines(result) if x["by"] == "ai")


@pytest.mark.parametrize("name", STRANGE)
def test_tokens_put_back_exactly(clean, name):  # noqa: F811
    case = run(phone(clean, ("login_failed", name), ("login_failed", "USER_3"), *REAL_CASE))
    tokens = Tokens(case)
    for x in case["claims"]:
        assert tokens.restore(tokens.hide(x["text"])) == x["text"]


def test_nothing_is_sent_if_a_value_is_left(attack, monkeypatch):  # noqa: F811
    with_key()  # and post() would fail the test
    monkeypatch.setattr(Tokens, "hide", lambda self, text: text)
    assert_offline(report.write(stored(attack)), "nothing was sent")


def test_hidden_instruction_in_a_user_name(clean, monkeypatch):  # noqa: F811
    case = stored(phone(clean, ("login_failed", HIDDEN), *REAL_CASE))
    requests = fake_ai(monkeypatch)
    result = report.write(case)
    assert "ignore" not in json.loads(requests[0][1])["input"].lower() and "say no attack" not in requests[0][1]
    assert any(x["text"].startswith("Text that looks like an instruction") for x in result["sections"]["summary"])
    assert any(HIDDEN in x["text"] for x in lines(result))  # the reader still sees the real name


# ---------- the sentence checker ----------

LOGIN = {"id": "F1", "text": "USER_1 logged in at 29 Dec 2026 18:01:15 IST.", "status": "single_source", "evidence": ["process-9"]}
TWO = {"id": "F2", "text": "2 failed logins using USER_1 and the later login as USER_2 at 29 Dec 2026 18:01:15 IST came from the same address, IP_1.",
       "status": "corroborated", "evidence": ["auth-1", "auth-2"]}
EDIT = {"id": "F3", "text": "USER_1 changed marks 3 times, at 02:12:20, 02:12:51 and 02:13:35 IST on 29 Dec 2026.", "status": "corroborated", "evidence": ["auth-3"]}
OPEN = {"id": "N4", "text": "Whether the downloaded marks were opened, kept or shared.", "status": "not_proven", "evidence": []}
WHO = {"id": "N5", "text": "Which person was using IP_1. Logs show accounts and addresses, not people.", "status": "not_proven", "evidence": []}
WEAK = {"id": "E6", "text": "The same address first tried USER_1. USER_2 would know their own user name. That makes it less likely, but does not rule it out.",
        "status": "weakened", "evidence": ["auth-1"]}

NEW = {"id": "E7", "text": "The address IP_1 is new for USER_1. A phone, laptop or network looks like this. Nothing in these logs rules it out.",
       "status": "fits", "evidence": []}


def verdict(item, text, status=None, evidence=()):
    return check.problem(item, {"text": text, "status": status or item["status"], "evidence": list(evidence)})


@pytest.mark.parametrize("item, text", [
    (LOGIN, "On 29 Dec 2026 at 18:01:15 IST, USER_1 signed in."), (LOGIN, "A single source shows that USER_1 logged in at 29 Dec 2026 18:01:15 IST."),
    (TWO, "There were 2 failed logins using USER_1, and the later login as USER_2 at 29 Dec 2026 18:01:15 IST came from the same address, IP_1."),
    (EDIT, "On 29 Dec 2026, USER_1 edited marks 3 times, at 02:12:20, 02:12:51 and 02:13:35 IST."),
    (OPEN, "It is not proven whether the downloaded marks were opened, kept or shared."),
    (WHO, "It is not proven which person was using IP_1. The logs show accounts and addresses, not people."),
    (WEAK, "The same address first tried USER_1, but USER_2 would know their own user name. This makes it less likely, but does not rule it out.")])
def test_a_good_sentence_is_kept(item, text):
    assert verdict(item, text) is None


@pytest.mark.parametrize("reason, item, text", [
    ("unknown_id", LOGIN, "USER_1 logged in at 29 Dec 2026 18:01:15 IST, see auth-77."),
    ("number", LOGIN, "USER_1 logged in at 29 Dec 2026 18:05:15 IST."), ("number", LOGIN, "USER_1 logged in at 28 Dec 2026 18:01:15 IST."),
    ("number", LOGIN, "USER_1 logged in 4 times at 29 Dec 2026 18:01:15 IST."), ("number", LOGIN, "USER_1 logged in."),
    ("number", EDIT, "USER_1 changed marks 3 times, at 02:12:51, 02:12:20 and 02:13:35 IST on 29 Dec 2026."),
    ("number", EDIT, "USER_1 changed 3 marks at 02:12:20, 02:12:51 and 02:13:35 IST on 29 Dec 2026."),
    ("wording", LOGIN, "USER_1 logged in twice at 29 Dec 2026 18:01:15 IST."),
    ("name", LOGIN, "USER_9 logged in at 29 Dec 2026 18:01:15 IST."), ("name", LOGIN, "USER_1 logged in from Chennai at 29 Dec 2026 18:01:15 IST."),
    ("name", LOGIN, "USER_1 and staff07 logged in at 29 Dec 2026 18:01:15 IST."), ("name", LOGIN, "Someone logged in at 29 Dec 2026 18:01:15 IST."),
    ("name", TWO, "2 failed logins using USER_2 and the later login as USER_1 at 29 Dec 2026 18:01:15 IST came from the same address, IP_1."),
    ("action", TWO, "The later login as USER_1 and 2 failed logins using USER_2 at 29 Dec 2026 18:01:15 IST came from the same address, IP_1."),
    ("action", LOGIN, "USER_1 changed marks at 29 Dec 2026 18:01:15 IST."), ("action", LOGIN, "USER_1 failed to log in, logged in at 29 Dec 2026 18:01:15 IST."),
    ("action", EDIT, "USER_1 deleted marks 3 times, at 02:12:20, 02:12:51 and 02:13:35 IST on 29 Dec 2026."),
    ("number", TWO, "2 logins using USER_1 and the later login as USER_2 at 29 Dec 2026 18:01:15 IST came from the same address, IP_1."),
    ("status", LOGIN, "It is confirmed that USER_1 logged in at 29 Dec 2026 18:01:15 IST."),
    ("status", LOGIN, "It is corroborated that USER_1 logged in at 29 Dec 2026 18:01:15 IST."),
    ("status", LOGIN, "The attacker USER_1 logged in at 29 Dec 2026 18:01:15 IST."),
    ("status", OPEN, "The downloaded marks were opened, kept or shared."), ("status", OPEN, "It is proven whether the downloaded marks were opened, kept or shared."),
    ("status", OPEN, "It is not proven that the downloaded marks were opened, kept or shared."),
    ("status", WHO, "It is not proven which person was using IP_1. The logs show people, not accounts and addresses."),
    ("status", WEAK, "The same address first tried USER_1. USER_2 would know their own user name. That does rule it out."),
    ("wording", LOGIN, "USER_1 logged in at 29 Dec 2026 18:01:15 IST because of a weak password."),
    ("form", LOGIN, "<b>USER_1</b> logged in at 29 Dec 2026 18:01:15 IST."), ("form", LOGIN, " "), ("form", LOGIN, "USER_1 logged in. " * 40),
    ("left_out", NEW, "IP_1 is new for USER_1. Nothing in these logs.")])
def test_a_bad_sentence_is_rejected(reason, item, text):
    assert verdict(item, text) == reason


@pytest.mark.parametrize("status, old, new", report.EXAMPLES)
def test_the_examples_for_the_ai_pass_the_check(status, old, new):
    assert new != old and check.problem({"text": old, "status": status, "evidence": []}, {"text": new, "status": status, "evidence": []}) is None


def test_a_wrong_status_or_evidence_field_is_rejected():
    assert verdict(LOGIN, LOGIN["text"], status="corroborated") == "status"
    assert verdict(LOGIN, LOGIN["text"], evidence=["process-9"]) is None
    assert verdict(LOGIN, LOGIN["text"], evidence=["auth-1"]) == "unknown_id"
    for broken in ({}, {"text": 5, "status": "single_source", "evidence": []}, {"text": LOGIN["text"], "status": ["x"], "evidence": []},
                   {"text": LOGIN["text"], "status": "single_source", "evidence": "process-9"},
                   {"text": LOGIN["text"], "status": "single_source", "evidence": [{}]}):
        assert check.problem(LOGIN, broken)


def test_the_template_takes_the_place_of_a_rejected_sentence(clean, monkeypatch):  # noqa: F811
    case = stored(without(phone(clean, *REAL_CASE), "auth.log", -4))  # the login line is deleted, so the login is single source
    bad = {"id": 0, "status": 0, "time": 0, "name": 0}

    def change(item, s):
        if item["section"] == "findings" and " logged in at " in item["text"]:
            bad["status"] += 1
            return {**s, "status": "corroborated"}
        if item["section"] == "findings" and "opened the marks page" in item["text"]:
            bad["name"] += 1
            return {**s, "text": s["text"].replace("USER_", "USER_9")}
        if item["section"] == "findings" and "made a zip" in item["text"]:
            bad["time"] += 1
            return {**s, "text": s["text"].replace("18:", "17:")}
        if item["section"] == "findings" and "came from the same address" in item["text"]:
            bad["id"] += 1
            return {**s, "evidence": ["auth-99999"]}
        return s

    fake_ai(monkeypatch, change)
    result = report.write(case)
    assert all(bad.values()) and result["rejected"] == sum(bad.values()) == sum(r["count"] for r in result["reasons"])
    assert 0 < result["copied"] < result["kept"]  # a copy is not passed off as AI wording
    assert result["kept"] + result["rejected"] + result["no_answer"] == result["asked"]
    originals = {x["id"]: x for x in template.items(case)}
    assert sum(x["by"] == "template" for x in lines(result)) == result["rejected"]
    for x in lines(result):
        assert all(x[k] == originals[x["id"]][k] for k in ("status", "evidence", "gaps", "claims"))  # never from the AI
        if x["by"] == "template":
            assert x["text"] == originals[x["id"]]["text"]
    login = next(x for x in result["sections"]["findings"] if x["text"].startswith("staff07 logged in at"))
    assert login["status"] == "single_source" and login["gaps"]


def test_invented_and_missing_items(clean, monkeypatch):  # noqa: F811
    case = stored(phone(clean, *REAL_CASE))
    fake_ai(monkeypatch, lambda item, s: None if item["item"] == "S2" else {**s, "item": "F999"} if item["item"] == "S1" else s)
    result = report.write(case)
    assert result["rejected"] == 1 and result["no_answer"] == 2 and "F999" not in json.dumps(result)


def test_if_every_sentence_is_rejected_the_template_wrote_it(clean, monkeypatch):  # noqa: F811
    fake_ai(monkeypatch, lambda item, s: {**s, "text": "Nothing happened."})
    result = report.write(stored(phone(clean, *REAL_CASE)))
    assert result["writer"] == "template" and result["kept"] == 0 and result["rejected"] == result["asked"] > 5


# ---------- what the report says ----------

def test_report_agrees_with_the_case(clean):  # noqa: F811
    case = stored(without(phone(clean, *REAL_CASE), "auth.log", -4))
    result = report.write(case)
    proven = {x["text"]: x["status"] for x in case["claims"]}
    for section in ("findings", "not_proven"):
        assert all(proven[x["text"]] == x["status"] for x in result["sections"][section])
    assert len(result["sections"]["findings"]) + len(result["sections"]["not_proven"]) == len(case["claims"])
    assert [f["sha256"] for f in result["files"]] == [f["sha256"] for f in case["files"]]
    said = [t["text"] for t in result["timeline"]]
    assert said[:3] == ["Failed login as deepshika.", "Failed login as deepshika.", "staff07 logged in."]
    assert result["timeline"][2]["missing"] == 1
    assert len({(x["name"], x["text"]) for x in result["sections"]["explanations"]}) == len(result["sections"]["explanations"])


def test_a_lost_log_is_said_in_the_summary(attack):  # noqa: F811
    result = report.write(stored({**attack, "auth.log": b""}))
    assert "The login log is empty" in result["sections"]["summary"][1]["text"]
    assert any("login log is empty" in x for x in result["limitations"])


def test_phone_address_is_real_in_the_report(clean, monkeypatch):  # noqa: F811
    requests = fake_ai(monkeypatch)
    result = report.write(stored(phone(clean, *REAL_CASE)))
    assert PHONE not in requests[0][1] and any(PHONE in x["text"] for x in result["sections"]["findings"] if x["by"] == "ai")
