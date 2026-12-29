"""One general rule: a program that changes very many user files quickly (ATT&CK T1486). Only ever "needs review"."""
import pytest
from test_splunk import PC, Export, investigate, own_folder  # noqa: F401
from test_windows import SYSMON, B, Log, claim, run

from engine import config as c

HOME = r"C:\Users\mira"


def change(x, n, start=10.0, step=0.1, path=HOME + r"\Documents\{0}.doc", pid=40, program=r"C:\Tools\tool.exe", number=2):
    for i in range(n):
        x.event(number, start + i * step, Image=program, ProcessId=str(pid), TargetFilename=path.format(i))


def case_of(tmp_path, *changes, connections=()):
    x = Export()
    x.program(1)
    for one in changes:
        change(x, **one)
    for one in connections:
        x.connection(**one)
    return investigate(x.write(tmp_path))


def bursts(case):
    return [x for x in case["claims"] if x["topic"] == "files"]


@pytest.mark.parametrize("number", [2, 11, 23, 26])
def test_very_many_user_files_in_a_minute(tmp_path, number):
    case = case_of(tmp_path, dict(n=300, number=number))
    [x] = bursts(case)
    assert x["text"].startswith("tool.exe changed 300 user files on pc7 as mira") and x["stage"] == "impact"
    assert x["status"] == "single_source" and x["review"] and x["attack_ids"] == [] and len(x["evidence"]) <= c.MAX_CITED
    assert case["assessment"]["verdict"] == "review" and any("300 user files" in r for r in case["assessment"]["reasons"])
    assert claim(case, "Whether these files were encrypted")["status"] == "not_proven"
    assert claim(case, "tool.exe was started on pc7 by mira")["status"] == "single_source"


def test_two_programs_are_two_findings(tmp_path):
    assert len(bursts(case_of(tmp_path, dict(n=200), dict(n=200, pid=41, program="b.exe")))) == 2


@pytest.mark.parametrize("name, changes", [
    ("a few files", dict(n=c.MANY_FILES - 1)),
    ("the same file again and again", dict(n=1000, step=0.01, path=HOME + r"\Documents\a.doc")),
    ("slowly", dict(n=400, step=2)),
    ("a software update", dict(n=3000, step=0.01, path=r"C:\Program Files\Suite\{0}.dll")),
    ("an update for one user", dict(n=3000, step=0.01, path=HOME + r"\AppData\Local\Suite\{0}.dll")),
    ("an update of Windows", dict(n=3000, step=0.01, path=r"C:\Windows\WinSxS\{0}.dll")),
    ("a backup that writes to another drive", dict(n=3000, step=0.01, path=r"E:\Backup\Users\mira\Documents\{0}.doc")),
    ("a file sync of a day's work", dict(n=40, path=HOME + r"\OneDrive\{0}.doc")),
])
def test_normal_work_is_quiet(tmp_path, name, changes):
    case = case_of(tmp_path, changes)
    assert not bursts(case) and case["assessment"]["verdict"] != "attack"


@pytest.mark.parametrize("name, changes", [
    ("the first run of a file sync", dict(n=800, path=HOME + r"\OneDrive\{0}.doc", number=11)),
    ("a backup that is played back", dict(n=800, path=HOME + r"\Documents\{0}.doc", number=11))])
def test_known_false_alarms_only_ask_for_a_review_and_say_what_it_may_be(tmp_path, name, changes):
    case = case_of(tmp_path, changes)
    [x] = bursts(case)
    assert case["assessment"]["verdict"] == "review" and "sync" in x["why"] and "backup" in x["why"]
    assert "sync" in case["assessment"]["note"] and "backup" in case["assessment"]["note"]


def test_a_process_number_used_by_another_program_is_not_added_up(tmp_path):
    half = c.MANY_FILES // 2 + 5
    assert not bursts(case_of(tmp_path, dict(n=half, path=HOME + r"\a\{0}"), dict(n=half, path=HOME + r"\b\{0}", program="b.exe")))


def test_its_connections_are_shown_with_the_firewall(tmp_path):
    seen = [dict(second=30 + i, port=50000 + i) for i in range(5)]
    case = case_of(tmp_path, dict(n=300), connections=[*seen, dict(second=40, port=50009, seen=("sysmon",)), dict(second=41, port=50010, pid=99, path="x.exe")])
    a = claim(case, "tool.exe on pc7 opened 5 connections")
    assert a["status"] == "corroborated" and "203.0.113.5" in a["text"] and "firewall" in a["why"]
    b = claim(case, "tool.exe on pc7 opened 1 more connection")
    assert b["status"] == "single_source"


def test_it_works_for_other_windows_files_too():
    log = Log()
    log.login(0, user="zoe", kind=2, ip="-", session="0x5")
    for i in range(200):
        log.add(B, "Security", 4663, 5 + i * 0.1, SubjectUserName="zoe", SubjectLogonId="0x5", ProcessId="0x20", ProcessName="b.exe", ObjectType="File",
                ObjectName=rf"C:\Users\zoe\{i}.txt", AccessMask="0x2" if i % 2 else "0x1")
    assert not [x for x in run(log)["claims"] if x["topic"] == "files"] or c.MANY_FILES <= 100  # 100 of them were only read
    for i in range(200):
        log.add(B, SYSMON, 11, 30 + i * 0.1, Image="b.exe", ProcessId=32, TargetFilename=rf"C:\Users\zoe\{i}.txt")
    [x] = [x for x in run(log)["claims"] if x["topic"] == "files"]
    assert "200 user files" in x["text"]


def test_rule_matches_on_lines_that_belong_to_no_program_start_are_kept(monkeypatch):
    """Found while adding this: a match on a connection or file line was lost when no program start was in the file."""
    from test_sigma_findings import found, library, quiet, simple

    from engine.windows import leads
    monkeypatch.setattr(leads, "library", lambda: library(simple("Odd port", {"DestinationPort": 4444}, "network_connection"),
                                                         simple("Odd file", {"TargetFilename|endswith": ".odd"}, "file_event")))
    log = quiet()
    log.add(B, SYSMON, 3, 5, Image="x.exe", ProcessId=9, SourceIp="10.0.0.22", SourcePort=50000, DestinationIp="203.0.113.9", DestinationPort=4444, Initiated="true")
    log.add(B, SYSMON, 11, 6, Image="x.exe", ProcessId=9, TargetFilename="a.odd")
    assert {x["rule"]["title"] for x in found(run(log))} == {"Odd port", "Odd file"}
