"""Logging that was switched off, cleared or moved, and ordinary work on the same settings. All names are invented."""
import json

import pytest
from test_windows import SYSMON, A, B, Log, run

SERVICE = r"HKLM\System\CurrentControlSet\Services\EventLog\Start"
COMMANDS = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled"
FILE = r"HKLM\System\CurrentControlSet\Services\EventLog\Security\File"


class Off(Log):
    def registry(self, second, key, value, program=r"C:\Windows\system32\services.exe", pid=600, host=B, **more):
        self.add(host, SYSMON, 13, second, EventType="SetValue", Image=program, ProcessId=pid, TargetObject=key, Details=value, **more)

    def audited(self, second, key, value, new, program=r"C:\Windows\System32\reg.exe", host=B, user="mira"):
        self.add(host, "Security", 4657, second, SubjectUserName=user, SubjectLogonId="0xabc", ObjectName=key, ObjectValueName=value, OldValue="2", NewValue=new,
                 ProcessName=program, ProcessId="0xfa0")

    def command(self, second, line, path=r"C:\Windows\System32\cmd.exe", logs=(SYSMON,), user="mira", host=B, pid=4000):
        if SYSMON in logs:
            self.add(host, SYSMON, 1, second, User=f"LAB\\{user}", LogonId="0xabc", ProcessId=pid, ParentProcessId=16, Image=path, CommandLine=line)
        if "Security" in logs:
            self.add(host, "Security", 4688, second, SubjectUserName=user, SubjectLogonId="0xabc", TargetUserName="-", TargetLogonId="0x0", NewProcessId=hex(pid),
                     ProcessId="0x10", NewProcessName=path, CommandLine=line)

    def service(self, second, now="disabled", name="Windows Event Log", short="EventLog", host=B, **more):
        self.add(host, "System", 7040, second, SourceName="Service Control Manager", AccountName="mira", Domain="LAB", param1=name, param2="auto start", param3=now, param4=short,
                 Message=f"The start type of the {name} service was changed from auto start to {now}.", **more)

    def policy(self, second, changes, kind="{0cce922b-69ae-11d9-bed3-505054503030}", user="mira", host=B):
        self.add(host, "Security", 4719, second, SubjectUserName=user, SubjectLogonId="0xabc", SubcategoryGuid=kind, AuditPolicyChanges=changes)


def base():
    log = Off()
    log.program(1, path=r"C:\Apps\calc.exe", pid=50)
    return log


def found(log):
    r = run(log)
    return r, [c for c in r["claims"] if c["topic"] == "logging"]


CASES = {
    "service, system log": (lambda x: x.service(10), "event log service was set to disabled"),
    "service, sysmon": (lambda x: x.registry(10, SERVICE, "DWORD (0x00000004)"), "event log service was set to disabled"),
    "service, security log": (lambda x: x.audited(10, r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EventLog", "Start", "4"), "event log service was set to disabled"),
    "command lines, sysmon": (lambda x: x.registry(10, COMMANDS, "DWORD (0x00000000)"), "command lines of new programs"),
    "command lines, security log": (lambda x: x.audited(10, "\\REGISTRY\\MACHINE" + COMMANDS[4:].rpartition("\\")[0], "ProcessCreationIncludeCmdLine_Enabled", "0"), "command lines of new programs"),
    "audit policy": (lambda x: x.policy(10, "%%8448, %%8450"), "audit policy was turned off for 1 kind"),
    "security log cleared": (lambda x: x.add(B, "Security", 1102, 10, SubjectUserName="mira", SubjectLogonId="0xabc", SourceName="Microsoft-Windows-Eventlog"), "Security log was cleared"),
    "other log cleared": (lambda x: x.add(B, "System", 104, 10, SubjectUserName="mira", SourceName="Microsoft-Windows-Eventlog", Message="The Application log file was cleared."), "Application log was cleared"),
    "log file moved": (lambda x: x.registry(10, FILE, r"C:\Temp\x.evtx"), "Security log was set to another file"),
}


@pytest.mark.parametrize("name", CASES)
def test_logging_that_is_switched_off_is_found(name):
    log = base()
    CASES[name][0](log)
    r, claims = found(log)
    assert len(claims) == 1 and CASES[name][1] in claims[0]["text"] and "SRV-B" in claims[0]["text"]
    assert claims[0]["status"] == "single_source" and claims[0]["review"] and not claims[0]["attack_ids"]
    assert r["assessment"]["verdict"] == "review" and CASES[name][1] in r["assessment"]["reasons"][0]
    assert "IST" in claims[0]["text"]


INTENT = {
    r"sc config eventlog start= disabled": "sc.exe", r'"C:\Windows\System32\sc.exe" \\srv config EventLog start=disabled': "sc.exe", "wevtutil cl Security": "wevtutil.exe",
    "wevtutil.exe clear-log Application": "wevtutil.exe", 'auditpol /set /category:"Logon/Logoff" /success:disable /failure:disable': "auditpol.exe", "auditpol /clear /y": "auditpol.exe",
    r"reg add HKLM\SYSTEM\CurrentControlSet\Services\EventLog /v Start /t REG_DWORD /d 4 /f": "reg.exe", f'reg add {COMMANDS.rpartition(chr(92))[0]} /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 0 /f': "reg.exe",
    "powershell -c Set-Service -Name EventLog -StartupType Disabled": "powershell.exe", "powershell Clear-EventLog -LogName Security": "powershell.exe",
    r"cmd /c move C:\Windows\System32\winevt\Logs\Security.evtx C:\Temp\a.evtx": "cmd.exe", r"wevtutil sl Security /lfn:C:\Temp\a.evtx": "wevtutil.exe",
}


@pytest.mark.parametrize("line", INTENT)
def test_a_command_alone_does_not_show_that_it_worked(line):
    log = base()
    log.command(10, line, rf"C:\Windows\System32\{INTENT[line]}")
    r, claims = found(log)
    assert len(claims) == 1 and INTENT[line] in claims[0]["text"] and "mira" in claims[0]["text"]
    assert "do not show whether it worked" in claims[0]["why"] and "with a command to" in claims[0]["text"]


INNOCENT = {
    "size changed, command": lambda x: x.command(10, "wevtutil sl Security /ms:209715200", r"C:\Windows\System32\wevtutil.exe"),
    "size changed, registry": lambda x: x.registry(10, SERVICE.replace("Start", r"Security\MaxSize"), "DWORD (0x0c800000)"),
    "size changed, powershell": lambda x: x.command(10, "powershell Limit-EventLog -LogName Security -MaximumSize 64MB", r"C:\Windows\System32\powershell.exe"),
    "service restarted": lambda x: (x.command(10, "net stop eventlog", r"C:\Windows\System32\net.exe"), x.add(B, "System", 7036, 11, param1="Windows Event Log", param2="stopped"),
                                    x.command(12, "net start eventlog", r"C:\Windows\System32\net.exe"), x.add(B, "System", 7036, 13, param1="Windows Event Log", param2="running")),
    "service set to start": lambda x: (x.service(10, "auto start"), x.registry(10, SERVICE, "DWORD (0x00000002)"), x.audited(10, r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EventLog", "Start", "2")),
    "another service disabled": lambda x: (x.service(10, name="Print Spooler", short="Spooler"), x.registry(10, SERVICE.replace("EventLog", "Spooler"), "DWORD (0x00000004)"),
                                           x.command(10, "sc config spooler start= disabled", r"C:\Windows\System32\sc.exe")),
    "group policy adds": lambda x: (x.command(9, "gpupdate /force", r"C:\Windows\System32\gpupdate.exe"), x.policy(10, "%%8449, %%8451", user="SRV-B$"), x.registry(10, COMMANDS, "DWORD (0x00000001)")),
    "group policy sets it again": lambda x: (x.policy(10, "%%8448, %%8450", user="SRV-B$"), x.policy(11, "%%8449, %%8451", user="SRV-B$")),
    "policy read": lambda x: x.command(10, "auditpol /get /category:*", r"C:\Windows\System32\auditpol.exe"),
    "policy on": lambda x: x.command(10, "auditpol /set /subcategory:Logon /success:enable /failure:enable", r"C:\Windows\System32\auditpol.exe"),
    "log exported": lambda x: x.command(10, r"wevtutil epl Security C:\Backup\s.evtx", r"C:\Windows\System32\wevtutil.exe"),
    "archive moved": lambda x: x.command(10, r"cmd /c move C:\Windows\System32\winevt\Logs\Archive-Security-2026-03-01.evtx D:\Archive", r"C:\Windows\System32\cmd.exe"),
    "log file in its usual place": lambda x: x.registry(10, FILE, r"%SystemRoot%\System32\winevt\Logs\Security.evtx"),
    "a text about it": lambda x: x.command(10, r'notepad.exe "C:\Docs\wevtutil cl Security.txt"', r"C:\Windows\notepad.exe"),
}


@pytest.mark.parametrize("name", INNOCENT)
def test_ordinary_work_is_not_flagged(name):
    log = base()
    INNOCENT[name](log)
    r, claims = found(log)
    assert not claims and not any(word in " ".join(r["assessment"]["reasons"]) for word in ("disabled", "cleared", "turned off", "another file"))


def test_one_change_in_several_logs_is_one_finding_with_the_person_and_the_program():
    log = base()
    log.command(10, "sc config eventlog start= disabled", r"C:\Windows\System32\sc.exe", logs=(SYSMON, "Security"))
    log.registry(10.2, SERVICE, "DWORD (0x00000004)")
    log.service(10.3)
    r, claims = found(log)
    assert len(claims) == 1 and claims[0]["status"] == "corroborated" and len(claims[0]["evidence"]) == 4
    assert "by mira" in claims[0]["text"] and "sc.exe" in claims[0]["text"]


def test_a_command_does_not_make_the_change_itself_better_proven():
    log = base()
    log.command(10, "sc config eventlog start= disabled", r"C:\Windows\System32\sc.exe", logs=("Security",))
    log.registry(10.2, SERVICE, "DWORD (0x00000004)")
    assert found(log)[1][0]["status"] == "single_source"


def test_other_computers_and_later_changes_are_findings_of_their_own():
    log = base()
    log.service(10)
    log.service(10, host=A)
    log.service(4000)
    assert len(found(log)[1]) == 3


def test_many_cleared_logs_are_one_finding():
    log = base()
    for i in range(60):
        log.add(B, "System", 104, 10 + i / 10, SubjectUserName="mira", SourceName="Microsoft-Windows-Eventlog", Message=f"The Lab/{i} log file was cleared.")
    claims = found(log)[1]
    assert len(claims) == 1 and "60 logs were cleared" in claims[0]["text"]


def test_it_is_never_said_to_be_the_cause_of_a_gap():
    log = base()
    log.service(10)
    for i in range(5):
        log.program(20 + i, path=r"C:\Apps\calc.exe", pid=60 + i)
    del log.rows[-4]
    r, claims = found(log)
    assert r["gaps"] and claims[0]["gaps"] == [] and "does not show that it caused" in claims[0]["why"]


def test_the_person_is_unknown_when_no_line_names_one():
    log = base()
    log.registry(10, SERVICE, "DWORD (0x00000004)")
    text = found(log)[1][0]["text"]
    assert "services.exe" in text and "mira" not in text


@pytest.mark.parametrize("odd", [None, 5, "", "x" * 9000, [], {}, "DWORD (0xzz)"])
def test_odd_values_are_never_a_finding_and_never_stop_it(odd):
    log = base()
    log.registry(10, SERVICE, odd)
    log.registry(10, odd, "DWORD (0x00000004)")
    log.service(10, odd)
    log.policy(10, odd)
    log.add(B, "System", 104, 10, Message=odd)
    log.audited(10, odd, odd, odd)
    assert not found(log)[1]


def test_no_command_line_is_shown_in_a_finding():
    log = base()
    log.command(10, "wevtutil cl Security /password:hunter2", r"C:\Windows\System32\wevtutil.exe")
    r = run(log)
    assert "hunter2" not in json.dumps([r["claims"], r["assessment"], r["actions"]])
