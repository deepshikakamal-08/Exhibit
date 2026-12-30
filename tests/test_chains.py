"""Programs joined into one chain: by the process IDs of Sysmon, and by a file that was written and then run. All names are invented."""
import json

import pytest
from test_windows import SYSMON, B, Log, claim, run

FILES = r"C:\Users\mira\Documents"


def guid(n):
    return f"{{00000000-1111-2222-3333-{n:012d}}}"


class Chain(Log):
    def start(self, second, n, parent, path, command=None, host=B, parent_path=None, **more):
        self.add(host, SYSMON, 1, second, User="LAB\\mira", LogonId="0x5", ProcessId=1000 + n, ParentProcessId=1000 + (parent or 0), Image=path, CommandLine=command or path,
                 ProcessGuid=guid(n), **({"ParentProcessGuid": guid(parent), "ParentImage": parent_path or r"C:\Apps\parent.exe"} if parent else {}), **more)

    def wrote(self, second, n, path, writer, target, host=B):
        self.add(host, SYSMON, 11, second, Image=writer, ProcessId=1000 + n, ProcessGuid=guid(n), TargetFilename=target)

    def burst(self, second, n, path, files=130):
        """Something the other rules notice, so that there is a reason to look at the chain."""
        for i in range(files):
            self.add(B, SYSMON, 2, second + i / 10, Image=path, ProcessId=1000 + n, ProcessGuid=guid(n), TargetFilename=rf"{FILES}\{i}.txt")


def simple():
    log = Chain()
    log.start(1, 1, 90, r"C:\Apps\editor.exe", parent_path=r"C:\Windows\explorer.exe")
    log.start(5, 2, 1, r"C:\Windows\System32\cmd.exe", parent_path=r"C:\Apps\editor.exe")
    log.start(9, 3, 2, r"C:\Temp\work.exe", parent_path=r"C:\Windows\System32\cmd.exe")
    log.burst(20, 3, r"C:\Temp\work.exe")
    log.start(60, 7, 91, r"C:\Apps\calc.exe", parent_path=r"C:\Windows\explorer.exe")
    return log


def names(chain):
    return [s["program"] for s in chain["steps"]]


def test_parents_are_joined_to_one_chain_in_time_order():
    r = run(simple())
    assert len(r["chains"]) == 1
    steps = r["chains"][0]["steps"]
    assert names(r["chains"][0]) == ["editor.exe", "cmd.exe", "work.exe"]
    assert [s["from"] for s in steps] == [[], [1], [2]]
    ids = {e["id"]: e for e in r["events"]}
    assert all(ids[s["event"]]["event_id"] == 1 and ids[s["event"]]["time_utc"] == s["time_utc"] for s in steps)
    assert "130 user files" in " ".join(d["text"] for d in steps[2]["did"])
    assert "Started by step 2" in steps[2]["link"]
    c = claim(r, "3 programs on SRV-B")
    assert c["topic"] == "chain" and c["status"] == "single_source" and c["review"] and not c["attack_ids"]


def test_the_first_link_that_is_not_recorded_is_said():
    log = simple()
    log.rows = [x for x in log.rows if x.get("ProcessGuid") != guid(1)]  # the start of the editor is not in the logs
    steps = run(log)["chains"][0]["steps"]
    assert steps[0]["program"] == "editor.exe" and steps[0]["time_utc"] is None and "Link not recorded" in steps[0]["link"]
    assert [s["program"] for s in steps[1:]] == ["cmd.exe", "work.exe"]
    log = simple()
    for x in log.rows:
        if x.get("ProcessGuid") == guid(2):
            x.pop("ParentProcessGuid", None)
    first = run(log)["chains"][0]["steps"][0]
    assert first["program"] == "cmd.exe" and "Link not recorded" in first["link"]


@pytest.mark.parametrize("bad", ["{00000000-0000-0000-0000-000000000000}", "", None, 5, "x" * 9000])
def test_an_empty_process_id_links_nothing(bad):
    log = simple()
    for x in log.rows:
        if "ParentProcessGuid" in x:
            x["ParentProcessGuid"] = bad
        if x.get("ProcessGuid") in (guid(1), guid(2)):
            x["ProcessGuid"] = bad
    assert not run(log)["chains"]


def test_the_same_process_number_alone_is_never_a_link():
    log = simple()
    for x in log.rows:
        x.pop("ProcessGuid", None), x.pop("ParentProcessGuid", None)
    assert not run(log)["chains"]


def dropped(run_second=30, target=r"C:\Temp\new.exe", path=r"C:\Temp\new.exe", command=None, **more):
    """One program writes a file. Later another program, started by something else, runs it."""
    log = Chain()
    log.start(1, 1, 90, r"C:\Apps\loader.exe", parent_path=r"C:\Windows\explorer.exe")
    log.wrote(10, 1, None, r"C:\Apps\loader.exe", target)
    log.start(run_second, 3, 91, path, command, parent_path=r"C:\Windows\System32\services.exe", **more)
    log.burst(50, 3, path)
    return log


def test_a_file_that_is_written_and_then_run_joins_two_programs():
    chain = run(dropped())["chains"][0]
    assert names(chain) == ["loader.exe", "new.exe"] and chain["steps"][1]["from"] == [1]
    assert "file that step 1 wrote" in chain["steps"][1]["link"]


def test_a_script_that_is_written_and_then_run_joins_too():
    script = r"C:\Temp\a b.vbs"
    chain = run(dropped(target=script, path=r"C:\Windows\System32\wscript.exe", command=rf'"C:\Windows\System32\WScript.exe" "{script}"'))["chains"][0]
    assert names(chain) == ["loader.exe", "wscript.exe"]


@pytest.mark.parametrize("case", ["run before it was written", "another file", "another computer", "only opened"])
def test_other_files_join_nothing(case):
    log = dropped(**{"run before it was written": {"run_second": 5}, "another file": {"target": r"C:\Temp\other.exe"}, "another computer": {},
                     "only opened": {"target": r"C:\Temp\a.txt", "path": r"C:\Apps\notepad.exe", "command": r"notepad.exe C:\Temp\a.txt"}}[case])
    if case == "another computer":
        for x in log.rows:
            if x["EventID"] == 11:
                x["Hostname"] = "SRV-C.lab.example"
    assert not run(log)["chains"]


def test_the_last_writer_counts():
    log = dropped()
    log.start(2, 5, 90, r"C:\Apps\second.exe", parent_path=r"C:\Windows\explorer.exe")
    log.wrote(12, 5, None, r"C:\Apps\second.exe", r"C:\Temp\new.exe")
    assert names(run(log)["chains"][0]) == ["second.exe", "new.exe"]


def test_programs_that_windows_or_the_desktop_starts_are_not_one_chain():
    """Everything a person opens is started by the desktop. That does not make it one story."""
    log = simple()
    log.start(0, 90, 95, r"C:\Windows\explorer.exe", parent_path=r"C:\Windows\System32\userinit.exe")
    steps = run(log)["chains"][0]["steps"]
    assert [s["program"] for s in steps] == ["editor.exe", "cmd.exe", "work.exe"]
    assert "explorer.exe" in steps[0]["link"] and "not recorded" not in steps[0]["link"]


def test_a_desktop_that_an_ordinary_program_started_is_followed():
    log = simple()
    log.start(10, 4, 2, r"C:\Windows\SysWOW64\explorer.exe")
    log.start(11, 5, 4, r"C:\Temp\late.exe", parent_path=r"C:\Windows\SysWOW64\explorer.exe")
    log.burst(200, 5, r"C:\Temp\late.exe")
    assert names(run(log)["chains"][0]) == ["editor.exe", "cmd.exe", "work.exe", "explorer.exe", "late.exe"]


def test_ordinary_programs_give_no_chain():
    log = Chain()
    log.start(1, 1, 90, r"C:\Apps\a.exe")
    log.start(2, 2, 1, r"C:\Apps\b.exe")
    assert run(log)["chains"] == []


def test_a_loop_or_a_program_that_is_its_own_parent_ends():
    log = simple()
    for x in log.rows:
        if x.get("ProcessGuid") == guid(1) and x["EventID"] == 1:
            x["ParentProcessGuid"], x["ParentImage"] = guid(3), r"C:\Temp\work.exe"
    assert len(run(log)["chains"][0]["steps"]) == 3
    for x in log.rows:
        if x.get("ProcessGuid") == guid(1) and x["EventID"] == 1:
            x["ParentProcessGuid"] = guid(1)
    assert len(run(log)["chains"][0]["steps"]) == 3


def test_a_very_long_chain_is_cut_and_says_so():
    log = Chain()
    log.start(1, 1, 90, r"C:\Apps\a.exe")
    for n in range(2, 200):
        log.start(n, n, 1, rf"C:\Apps\{n}.exe")
    log.burst(300, 1, r"C:\Apps\a.exe")
    r = run(log)
    chain = r["chains"][0]
    assert len(chain["steps"]) + chain["left_out"] == 199 and len(chain["steps"]) <= 40


def test_no_command_line_is_shown_and_every_line_id_exists():
    log = simple()
    for x in log.rows:
        if x["EventID"] == 1:
            x["CommandLine"] += " /secret hunter2"
    r = run(log)
    assert "hunter2" not in json.dumps([r["chains"], r["claims"]])
    ids = {e["id"] for e in r["events"]}
    assert {i for c in r["chains"] for s in c["steps"] for i in [s["event"], *(x for d in s["did"] for x in d["events"])] if i} <= ids
