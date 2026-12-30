"""Ways to restore files removed, and one program changing very many user files. Only both together, on one computer and close in time, are a likely attack."""
import json

import pytest
from test_chains import simple
from test_windows import SYSMON, A, B, Log, run

from engine import config as c

SYSTEM = r"C:\Windows\System32"


class Disk(Log):
    def command(self, second, line, program, host=B, logs=(SYSMON,), pid=5000):
        path = rf"{SYSTEM}\{program}"
        if SYSMON in logs:
            self.add(host, SYSMON, 1, second, User="LAB\\mira", LogonId="0x5", ProcessId=pid, ParentProcessId=16, Image=path, CommandLine=line)
        if "Security" in logs:
            self.add(host, "Security", 4688, second, SubjectUserName="mira", SubjectLogonId="0x5", TargetUserName="-", TargetLogonId="0x0", NewProcessId=hex(pid),
                     ProcessId="0x10", NewProcessName=path, CommandLine=line)

    def burst(self, second, host=B, files=c.MANY_FILES + 20, program=r"C:\Apps\sync.exe"):
        for i in range(files):
            self.add(host, SYSMON, 2, second + i / 10, Image=program, ProcessId=77, TargetFilename=rf"C:\Users\mira\Documents\{i}.doc")


def base():
    log = Disk()
    log.program(0, path=r"C:\Apps\editor.exe", pid=50)
    return log


COMMANDS = {
    "vssadmin.exe delete shadows /all /quiet": "vssadmin.exe", f'"{SYSTEM}\\vssadmin.exe" Delete Shadows /For=C: /oldest': "vssadmin.exe", "wmic shadowcopy delete /nointeractive": "WMIC.exe",
    r'wmic /node:localhost shadowcopy where "ID=1" delete': "WMIC.exe", "wbadmin delete catalog -quiet": "wbadmin.exe", "wbadmin DELETE SYSTEMSTATEBACKUP -keepVersions:0": "wbadmin.exe",
    "wbadmin delete backup -keepVersions:0": "wbadmin.exe", "bcdedit /set {default} recoveryenabled No": "bcdedit.exe", "bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures": "bcdedit.exe",
    "powershell -c Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }": "powershell.exe", "powershell Get-CimInstance Win32_ShadowCopy | Remove-CimInstance": "powershell.exe",
    "cmd /c vssadmin delete shadows /all & bcdedit /set recoveryenabled off": "cmd.exe",
}


def ransom(r):
    return next((x for x in r["claims"] if x["topic"] == "ransom"), None)


def recovery(r):
    return [x for x in r["claims"] if x["topic"] == "recovery"]


@pytest.mark.parametrize("line", COMMANDS)
def test_both_signs_together_are_a_likely_attack(line):
    log = base()
    log.command(100, line, COMMANDS[line])
    log.burst(400)
    r = run(log)
    assert r["assessment"]["verdict"] == "attack"
    assert any("Matches how ransomware behaves" in x for x in r["assessment"]["reasons"])
    x, kinds = ransom(r), {e["id"]: e["event_id"] for e in r["events"]}
    assert {kinds[i] for i in x["evidence"]} == {1, 2} and x["attack_ids"] == ["T1486", "T1490"] and not x["review"]
    assert x["status"] == "single_source" and "SRV-B" in x["text"]


@pytest.mark.parametrize("line", COMMANDS)
def test_a_command_alone_stays_for_review(line):
    """An administrator who deletes old shadow copies, or backup software that clears old backups."""
    log = base()
    log.command(100, line, COMMANDS[line])
    r = run(log)
    own = recovery(r)
    assert r["assessment"]["verdict"] == "review" and not ransom(r) and len(own) == 1 and own[0]["review"] and not own[0]["attack_ids"]
    assert "do not show whether it worked" in own[0]["why"]


def test_many_files_alone_stay_for_review():
    """A file sync."""
    log = base()
    log.burst(400)
    r = run(log)
    assert r["assessment"]["verdict"] == "review" and not ransom(r) and not any(x["attack_ids"] for x in r["claims"])


def test_the_two_signs_on_two_computers_stay_for_review():
    log = base()
    log.command(100, "vssadmin delete shadows /all", "vssadmin.exe", host=A)
    log.burst(400, host=B)
    r = run(log)
    assert r["assessment"]["verdict"] == "review" and not ransom(r) and recovery(r)


@pytest.mark.parametrize("apart, attack", [(c.RANSOM_WINDOW_S - 5, True), (c.RANSOM_WINDOW_S + 60, False)])
@pytest.mark.parametrize("first", ["command", "files"])
def test_the_signs_must_be_close_in_time_in_either_order(apart, attack, first):
    log = base()
    if first == "command":
        log.command(100, "vssadmin delete shadows /all", "vssadmin.exe")
        log.burst(100 + apart)
    else:
        log.burst(100)
        log.command(100 + (c.MANY_FILES + 19) / 10 + apart, "vssadmin delete shadows /all", "vssadmin.exe")
    assert (run(log)["assessment"]["verdict"] == "attack") == attack


INNOCENT = {
    "backup software": [("wbadmin start backup -backupTarget:D: -include:C: -quiet", "wbadmin.exe"), ("vssadmin create shadow /for=C:", "vssadmin.exe"), ("vssadmin list shadows", "vssadmin.exe")],
    "settings read": [("bcdedit /enum all", "bcdedit.exe"), ("wmic shadowcopy list brief", "WMIC.exe"), ("wbadmin get versions", "wbadmin.exe")],
    "recovery switched on": [("bcdedit /set {default} recoveryenabled Yes", "bcdedit.exe"), ("bcdedit /set {default} bootstatuspolicy displayallfailures", "bcdedit.exe")],
    "a text about it": [(r'notepad.exe "C:\Docs\vssadmin delete shadows.txt"', "notepad.exe")],
    "powershell reads": [("powershell Get-CimInstance Win32_ShadowCopy | Format-List", "powershell.exe")],
}


@pytest.mark.parametrize("name", INNOCENT)
def test_ordinary_commands_are_no_sign_even_beside_a_file_sync(name):
    log = base()
    for n, (line, program) in enumerate(INNOCENT[name]):
        log.command(100 + n, line, program, pid=5000 + n)
    log.burst(400)
    r = run(log)
    assert r["assessment"]["verdict"] == "review" and not ransom(r) and not recovery(r)


def test_too_few_files_are_no_second_sign():
    log = base()
    log.command(100, "vssadmin delete shadows /all", "vssadmin.exe")
    log.burst(400, files=c.MANY_FILES - 1)
    assert run(log)["assessment"]["verdict"] == "review"


def test_it_never_says_that_files_were_encrypted():
    log = base()
    log.command(100, "vssadmin delete shadows /all", "vssadmin.exe")
    log.burst(400)
    r = run(log)
    said = [x for x in r["claims"] if "encrypt" in x["text"].lower()]
    assert said and all(x["status"] == "not_proven" and not x["review"] for x in said)
    assert "encrypt" not in " ".join(r["assessment"]["reasons"]).lower() and "names of the files, not" in ransom(r)["why"]


def test_two_logs_about_each_command_do_not_lift_the_label_of_the_files():
    log = base()
    log.command(100, "vssadmin delete shadows /all", "vssadmin.exe", logs=(SYSMON, "Security"))
    log.burst(400)
    r = run(log)
    assert ransom(r)["status"] == "single_source" and recovery(r)[0]["status"] == "corroborated"


def test_a_clock_that_differs_does_not_matter():
    log = Disk(fast={B: 200})
    for i in range(4):
        log.connection(i, 50000 + i)
    log.command(100, "vssadmin delete shadows /all", "vssadmin.exe")
    log.burst(400)
    assert run(log)["assessment"]["verdict"] == "attack"


def test_no_command_line_is_shown_in_a_finding():
    log = base()
    log.command(100, "wbadmin delete catalog -quiet -password:hunter2", "wbadmin.exe")
    log.burst(400)
    r = run(log)
    assert "hunter2" not in json.dumps([r["claims"], r["assessment"], r["actions"]])


@pytest.mark.parametrize("apart, review", [(100, False), (c.RANSOM_WINDOW_S + 200, True)])
def test_only_the_chain_with_the_program_that_changed_the_files_belongs_to_the_attack(apart, review):
    log = simple()  # a chain of 3 programs. The last one changes 130 files from second 20
    log.start(20 + apart, 8, 3, r"C:\Windows\System32\vssadmin.exe", "vssadmin delete shadows /all", parent_path=r"C:\Temp\work.exe")
    r = run(log)
    assert [x["review"] for x in r["claims"] if x["topic"] == "chain"] == [review]
    assert r["assessment"]["verdict"] == ("review" if review else "attack")
