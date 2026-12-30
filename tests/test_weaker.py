"""Public rules of level medium: a list of its own that changes nothing else. Hand-made rules and lines only."""
import json
from pathlib import Path

import pytest
from test_sigma_findings import SETUP, quiet, simple
from test_windows import SYSMON, B, run, story

from engine import brief
from engine import config as c
from engine.windows import leads, sigma, weaker

EDITOR = simple("Editor seen", {"Image|endswith": "\\editor.exe"}, level="medium", falsepositives=["Everyone"])


def library(*rules, levels=("medium",)):
    found = sigma.Library()
    for n, raw in enumerate(rules):
        r = sigma.compile_rule({**raw, "id": f"id-{n}"}, levels)
        r.link = f"https://example.invalid/{n}"
        found.rules.append(r)
    return found


@pytest.fixture
def use(monkeypatch):
    def put(medium=(), high=()):
        monkeypatch.setattr(weaker, "library", lambda: library(*medium))
        monkeypatch.setattr(leads, "library", lambda: library(*high, levels=("high", "critical")))
    return put


def editors(log, n=1, path=r"C:\Apps\editor.exe"):
    for i in range(n):
        log.program(100 + i, path=path, pid=900 + i, logs=(SYSMON,))
    return log


def without(result):
    return {k: v for k, v in result.items() if k not in ("weaker", "limitations")}


def test_a_match_is_listed_with_its_source_and_lines(use):
    use([EDITOR])
    r = run(editors(quiet(), 5))
    (x,) = r["weaker"]["leads"]
    assert x["count"] == 5 and x["host"] == "SRV-B" and len(x["events"]) == c.WEAKER_LINES and x["rule"]["level"] == "medium"
    assert x["rule"]["author"] == "Somebody" and x["rule"]["innocent"] == ["Everyone"] and x["rule"]["link"]
    assert {e["id"] for e in r["events"]} >= set(x["events"])


def test_only_weaker_leads_give_no_finding_and_no_review(use):
    use([EDITOR])
    r = run(editors(quiet()))
    assert r["assessment"]["verdict"] == "nothing"
    assert r["assessment"]["reasons"][0].startswith("Nothing unusual found by the main rules. 1 weaker lead ")
    assert not any(e["score"] for e in r["events"]) and not any(a["verdict"] for a in r["actions"]) and not any(x["topic"] == "sigma" for x in r["claims"])


@pytest.mark.parametrize("log", [lambda: story(), lambda: editors(quiet(), path=r"C:\Tools\setup.exe")])
def test_nothing_else_of_an_unusual_case_changes(use, log):
    everything = simple("Any program", {"Image|contains": "\\"}, level="medium")
    use([], [SETUP])
    before = run(log())
    use([everything], [SETUP])
    after = run(log())
    assert after["weaker"]["leads"] and before["assessment"]["verdict"] == "review"
    assert json.dumps(without(before), default=str) == json.dumps(without(after), default=str)


def test_many_weaker_leads_push_no_stronger_match_out(use):
    use([simple(f"Weak {n}", {"Image|contains": "\\"}, level="medium") for n in range(c.WEAKER_LEADS + 20)], [SETUP])
    r = run(editors(quiet(), path=r"C:\Tools\setup.exe"))
    assert sum(x["topic"] == "sigma" for x in r["claims"]) == 1 and r["sigma"]["left_out"] == 0
    assert len(r["weaker"]["leads"]) == c.WEAKER_LEADS and r["weaker"]["found"] == c.WEAKER_LEADS + 20


def test_a_line_that_no_other_rule_reads_is_named_by_its_number(use):
    use([simple("Pipe", {"PipeName|contains": "odd"}, "pipe_created", level="medium")])
    log = quiet()
    log.add(B, SYSMON, 17, 5, PipeName=r"\odd", Image=r"C:\Apps\editor.exe")
    r = run(log)
    (x,) = r["weaker"]["leads"]
    assert x["events"] == [] and x["lines"] == [f"line {len(log.rows)}"] and r["files"][0]["other_events"] == 1


def test_its_time_limit_is_its_own(use, monkeypatch):
    monkeypatch.setattr(c, "WEAKER_SECONDS", 0)
    use([EDITOR], [SETUP])
    r = run(editors(quiet(), path=r"C:\Tools\setup.exe"))
    assert r["weaker"]["unchecked"] == 1 and r["sigma"]["unchecked"] == 0 and any(x["topic"] == "sigma" for x in r["claims"])


def test_time_spent_on_weaker_rules_is_not_taken_from_the_stronger_ones(use):
    use([EDITOR], [SETUP])
    checker = leads.Checker(5)
    checker.start -= 100
    checker.weaker.spent = 98
    row = {"EventID": 1, "Channel": SYSMON, "Hostname": B, "Image": r"C:\Tools\setup.exe"}
    assert checker(1, SYSMON.lower(), 1, row) is True and checker.unchecked == 0


def test_the_browser_gets_the_lines_first(use):
    use([EDITOR])
    r = run(editors(quiet()))
    assert set(r["weaker"]["leads"][0]["events"]) <= brief.choose(r)[0]


def test_the_real_medium_rules_load_and_are_credited():
    found, raw = weaker.library(), json.loads(sigma.WEAKER.read_text(encoding="utf-8"))
    assert not found.problem and raw["commit"] == json.loads(sigma.RULES.read_text(encoding="utf-8"))["commit"]
    assert len(raw["rules"]) == len(found.rules) + sum(found.skipped.values()) == 1029 and len(found.rules) > 800
    assert {r.level for r in found.rules} == {"medium"} and not {r.id for r in found.rules} & {r.id for r in leads.library().rules}
    notice = (Path(sigma.__file__).resolve().parents[3] / "NOTICE").read_text(encoding="utf-8")
    for r in raw["rules"]:
        assert f"{r['title']}\n  id: {r['id']}\n  author: {r['author']}\n  https://github.com/SigmaHQ/sigma/blob/{raw['commit']}/{r['path']}\n" in notice


def test_a_rule_of_level_medium_is_never_a_main_rule():
    with pytest.raises(sigma.Unsupported):
        sigma.compile_rule(EDITOR)
