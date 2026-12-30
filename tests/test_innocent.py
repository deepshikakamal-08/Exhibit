"""Defence Mode for the ransomware finding: backup software, a file sync, or an administrator who cleans up. All names are invented."""
import json

import pytest
from test_chains import Chain, guid
from test_ransom import COMMANDS
from test_windows import run

from engine import brief, windows

REMOVE = next(iter(COMMANDS))  # a command of the ransomware pattern, only as text in a log line
TOOL = rf"C:\Windows\System32\{COMMANDS[REMOVE]}"
INSTALLED = r"C:\Program Files\Keeper\keeper.exe"
SERVICES = r"C:\Windows\System32\services.exe"
SHELL = r"C:\Windows\System32\cmd.exe"


def case(path=INSTALLED, parent=SERVICES, office=False, same_chain=False, start=True, signs=2):
    log = Chain()
    if office:
        log.start(1, 1, 90, r"C:\Apps\WINWORD.EXE", parent_path=r"C:\Windows\explorer.exe")
        log.start(3, 2, 1, SHELL, parent_path=r"C:\Apps\WINWORD.EXE")
    if start:
        log.start(9, 3, 2 if office else 91, path, parent_path=SHELL if office else parent)
    log.burst(20, 3, path)
    if signs == 2:
        log.start(60, 4, 3 if same_chain else 95, TOOL, REMOVE, parent_path=path if same_chain else r"C:\Windows\explorer.exe")
    return run(log)


def answers(r):
    (x,) = r["challenges"]
    assert x["claim"] == next(c["id"] for c in r["claims"] if c["topic"] == "ransom")
    return {e["name"]: e for e in x["explanations"]}


def states(r):
    return {name: e["state"] for name, e in answers(r).items()}


def test_an_installed_program_that_a_service_started_leaves_everything_possible():
    r = case()
    assert states(r) == {"Backup software": "fits", "File sync": "fits", "Admin cleaning old copies": "fits"}
    assert all("Nothing in these logs rules it out" in e["why"] and e["settle"] and e["evidence"] for e in answers(r).values())


def test_a_chain_from_an_office_document_speaks_against_all_three():
    r = case(path=r"C:\Users\mira\AppData\Roaming\odd\tool.exe", office=True, same_chain=True)
    assert set(states(r).values()) == {"weakened"}
    lines = {e["id"]: e["raw"] for e in r["events"]}
    for e in answers(r).values():
        assert "WINWORD.EXE" in e["why"] and any(guid(1) in lines[i] for i in e["evidence"]) and "does not rule it out" in e["why"]


@pytest.mark.parametrize("more, weaker", [
    ({"path": r"C:\Users\mira\AppData\Local\Sync\sync.exe"}, {"Backup software"}),  # some sync programs are installed there
    ({"path": r"C:\Windows\Temp\x.exe"}, {"Backup software", "File sync"}),
    ({"parent": SHELL}, {"Backup software", "File sync"}),
    ({"same_chain": True}, {"File sync", "Admin cleaning old copies"})])  # backup software does remove old copies
def test_each_sign_speaks_only_against_what_it_makes_less_likely(more, weaker):
    assert {name for name, state in states(case(**more)).items() if state == "weakened"} == weaker


def test_a_start_that_was_not_logged_is_said():
    assert "The start of keeper.exe is not in the logs" in answers(case(start=False))["Backup software"]["why"]


def test_nothing_is_ever_ruled_out_and_every_line_exists():
    for r in (case(), case(office=True, same_chain=True), case(start=False)):
        ids = {e["id"] for e in r["events"]}
        for e in answers(r).values():
            assert e["state"] != "ruled_out" and set(e["evidence"]) <= ids and set(e["evidence"]) <= brief.choose(r)[0]


def test_only_the_ransomware_finding_can_be_challenged():
    assert case(signs=1)["challenges"] == []


def test_it_changes_nothing_else(monkeypatch):
    after = case(office=True, same_chain=True)
    monkeypatch.setattr(windows.innocent, "challenge", lambda *_: [])
    before = case(office=True, same_chain=True)

    def rest(r):
        return json.dumps({k: v for k, v in r.items() if k not in ("challenges", "events")}, default=str), [{**e, "raw": ""} for e in r["events"]]
    assert after["challenges"] and rest(before) == rest(after)
