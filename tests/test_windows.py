"""Windows event files, on small hand-made lines. Every name and number here is invented, none is from the public dataset."""
import io
import json
import random
from datetime import datetime, timedelta, timezone

import pytest
from conftest import ENGINE
from fastapi.testclient import TestClient

from engine import cases, config, report, windows
from engine.analyse import CaseError, analyse
from engine.api import app
from engine.parsers import windows as parser
from engine.report import gemini

START = datetime(2026, 3, 2, 10, 0, tzinfo=timezone.utc)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
A, B = "PC-A.lab.example", "SRV-B.lab.example"
IP = {A: "10.0.0.11", B: "10.0.0.22"}


class Log:
    """Writes events of several computers. Each log on each computer has its own numbers."""

    def __init__(self, zone=2, fast=None):
        self.rows, self.next, self.zone, self.fast = [], {}, zone, fast or {}

    def add(self, host, channel, number, second, **fields):
        key = (host, channel)
        self.next[key] = self.next.get(key, 1000 * (len(self.next) + 1)) + 1
        when = START + timedelta(seconds=second + self.fast.get(host, 0))
        row = {"EventID": number, "Channel": channel, "Hostname": host, "RecordNumber": self.next[key],
               "EventTime": (when + timedelta(hours=self.zone)).strftime("%Y-%m-%d %H:%M:%S"), **fields}
        if channel == SYSMON:
            row["UtcTime"] = when.strftime("%Y-%m-%d %H:%M:%S.") + f"{when.microsecond // 1000:03d}"
        self.rows.append(row)
        return row

    def login(self, second, host=B, user="mira", ip=IP[A], port=50100, session="0xabc", kind=3, ok=True, **more):
        return self.add(host, "Security", 4624 if ok else 4625, second, TargetUserName=user, TargetLogonId=session, LogonType=kind,
                        IpAddress=ip, IpPort=str(port), **more)

    def program(self, second, host=B, user="mira", session="0xabc", pid=4000, path=r"C:\Tools\setup.exe", logs=("Security", SYSMON)):
        if "Security" in logs:
            self.add(host, "Security", 4688, second, SubjectUserName=user, SubjectLogonId=session, TargetUserName="-", TargetLogonId="0x0",
                     NewProcessId=hex(pid), ProcessId="0x10", NewProcessName=path, CommandLine=f"{path} /secret hunter2")
        if SYSMON in logs:
            self.add(host, SYSMON, 1, second, User=f"LAB\\{user}", LogonId=session, ProcessId=pid, ParentProcessId=16, Image=path, CommandLine=f"{path} /secret hunter2")

    def connection(self, second, port, src=A, dst=B, hosts=(A, B), program=r"C:\Tools\remote.exe"):
        for host in hosts:
            self.add(host, SYSMON, 3, second, SourceIp=IP[src], SourcePort=port, DestinationIp=IP[dst], DestinationPort=445, Initiated=str(host == src).lower(),
                     Image=program if host == src else "System", ProcessId=77)

    def account(self, second, name="helper", host=B, user="mira", session="0xabc"):
        self.add(host, "Security", 4720, second, SubjectUserName=user, SubjectLogonId=session, TargetUserName=name)

    def bytes(self):
        return b"".join(json.dumps(r).encode() + b"\r\n" for r in self.rows)


def run(log):
    return analyse([("events.json", log.bytes() if isinstance(log, Log) else log)])


def story(**options):
    log = Log(**options)
    for i in range(4):
        log.connection(i, 50000 + i)
    log.connection(9.7, 50100)
    log.login(10)
    log.program(12)
    log.account(13)
    return log


def claim(result, start):
    return next(x for x in result["claims"] if x["text"].startswith(start))


def test_remote_login_program_and_account_are_linked():
    r = run(story())
    assert r["assessment"]["verdict"] == "review"
    assert claim(r, "mira logged in to SRV-B")["status"] == "single_source"
    assert claim(r, "The login came from 10.0.0.11")["status"] == "corroborated"
    assert "opened on PC-A, by remote.exe" in claim(r, "The connection")["text"]
    assert claim(r, "1 program was started on SRV-B by mira")["status"] == "corroborated"
    assert claim(r, "mira created the account helper in the same login session")["status"] == "single_source"
    assert claim(r, "A new account was created on SRV-B")["status"] == "single_source"
    assert claim(r, "Whether the new account was used")["status"] == "not_proven"


def test_review_has_no_attack_words_and_no_technique():
    r = run(story())
    assert not any(x["attack_ids"] for x in r["claims"])
    assert not any(word in x["text"].lower() for x in r["claims"] for word in ("attacker", "got in", "proof of"))


def test_every_cited_line_exists_and_uncited_actions_do_too():
    r = run(story())
    ids = {e["id"] for e in r["events"]}
    assert ids >= {i for x in r["claims"] for i in x["evidence"]} | {i for a in r["actions"] for i in a["events"]}
    used = [i for a in r["actions"] for i in a["events"]]
    assert len(used) == len(set(used))


def test_a_command_line_is_evidence_only():
    r = run(story())
    assert "hunter2" not in json.dumps([r["claims"], r["assessment"], r["actions"], r["limitations"]])
    assert any("hunter2" in e["raw"] for e in r["events"])


@pytest.mark.parametrize("change", ["other session", "too late", "own address", "local login", "no program", "before"])
def test_ordinary_work_is_not_flagged(change):
    log = Log()
    for i in range(4):
        log.connection(i, 50000 + i)
    log.connection(1, 50200, src=B, dst=A)
    log.login(10, ip=IP[B] if change == "own address" else "127.0.0.1" if change == "local login" else IP[A], kind=2 if change == "local login" else 3)
    if change != "no program":
        log.program({"too late": 10 + config.RIGHT_AFTER_S + 5, "before": 2}.get(change, 12), user="SYSTEM" if change == "other session" else "mira",
                    session="0x3e7" if change == "other session" else "0xabc")
    r = run(log)
    assert r["assessment"]["verdict"] == "nothing"
    assert not any(a["verdict"] for a in r["actions"])


def test_without_a_session_number_the_link_is_weaker():
    log = Log()
    log.login(10)
    log.program(12, session="0xdef")
    assert claim(run(log), "1 program was started")["status"] == "single_source"


def test_a_new_account_without_a_remote_login():
    log = Log()
    log.login(1, ip="-", kind=2, session="0x9")
    log.account(5, session="0x9")
    r = run(log)
    assert r["assessment"]["verdict"] == "review"
    assert claim(r, "How mira was signed in")["status"] == "not_proven"


def test_password_guessing_uses_the_same_rule_as_the_portal():
    log = Log()
    for i in range(config.ACCOUNT_FAILURES):
        log.login(i, ok=False, session="0x0")
    log.login(20)
    r = run(log)
    assert r["assessment"]["verdict"] == "attack"
    assert claim(r, "Password guessing")["attack_ids"] == ["T1110"]
    assert claim(r, "1 login from the same address worked")
    log.rows = log.rows[1:]  # one fewer is not a wave
    assert run(log)["assessment"]["verdict"] == "nothing"


# ---------- numbers, clocks and counting ----------

def test_every_log_on_every_computer_counts_on_its_own():
    log = story()
    assert run(log)["gaps"] == []
    log.rows.remove(next(r for r in log.rows if r["EventID"] == 4688))
    gaps = run(log)["gaps"]
    assert [(g["log"], g["missing_count"]) for g in gaps] == [("SRV-B, Security log", 1)]
    assert "deleted, never logged" in gaps[0]["note"]
    assert claim(run(log), "Whether anyone removed log lines")["gaps"] == ["gap-1"]


def test_the_order_of_the_lines_does_not_matter():
    log = story()
    expected = [(x["text"], x["status"]) for x in run(log)["claims"]]
    random.Random(1).shuffle(log.rows)
    r = run(log)
    assert r["gaps"] == [] and [(x["text"], x["status"]) for x in r["claims"]] == expected


@pytest.mark.parametrize("fast", [300, -45])
def test_the_clocks_of_two_computers_are_compared(fast):
    r = run(story(fast={A: fast}))
    other = next(x for x in r["clocks"] if x["status"] == "compared")
    assert abs(other["ahead_s"]) == abs(fast) and "not known which" in other["note"] and other["clock_fix_s"] == 0
    both = [datetime.fromisoformat(e["time_utc"]) for e in r["events"] if e["port"] == 50001]
    assert len(both) == 2 and abs((both[0] - both[1]).total_seconds()) == abs(fast)
    assert not any(e["clock_fix_s"] for e in r["events"])
    assert claim(r, "The connection was opened on PC-A")["status"] == "single_source"  # only one log of PC-A holds it


@pytest.mark.parametrize("fast", [{A: 300}, {B: 300}, {A: -45}])
def test_no_time_is_ever_moved_to_fit_another_computer(fast):
    """The clock of the other computer is unproven too, so a time on the screen is always the time in the log."""
    log = story(fast=fast)
    r = run(log)
    logged = {e["id"]: e["time_utc"] for e in r["events"]}
    for n, row in enumerate(log.rows, 1):
        exact = datetime.fromisoformat(row["EventTime"]) - timedelta(hours=2)
        assert logged[f"win-{n}"][:19] == exact.isoformat()
    second = 10 + fast.get(B, 0)
    at = (START + timedelta(seconds=second)).astimezone(config.LOCAL_ZONE)
    assert f"{at:%H:%M:%S} IST" in claim(r, "mira logged in to SRV-B")["text"]
    assert [e["time_utc"] for e in r["events"]] == sorted(e["time_utc"] for e in r["events"])
    assert claim(r, "The login came from 10.0.0.11")["status"] == "corroborated"  # the lines are still linked


def test_the_clock_note_never_contradicts_itself():
    """Three pairs with a computer that is itself unchecked are not "only 3, 3 needed"."""
    far, log = "SRV-C.lab.example", Log()
    IP[far] = "10.0.0.33"
    for i in range(6):
        log.connection(i, 50000 + i)
    lone, other = "SRV-E.lab.example", "SRV-F.lab.example"
    IP[lone], IP[other] = "10.0.0.44", "10.0.0.55"
    for i in range(3):
        log.connection(30 + i, 52000 + i, src=lone, dst=other, hosts=(lone, other))
    log.connection(40, 53000, src=A, dst=far, hosts=(A, far))
    notes = {x["host"]: x["note"] for x in run(log)["clocks"]}
    for x in (far, lone, other):
        del IP[x]
    assert "Only 1 connection is" in notes["SRV-C"] and "3 are needed" in notes["SRV-C"]
    assert "Only" not in notes["SRV-E"] and "3 connections" in notes["SRV-E"] and "SRV-F" in notes["SRV-E"] and "could not be checked either" in notes["SRV-E"]


def test_a_computer_that_shares_no_connection_says_so():
    log = story()
    log.add("SRV-C.lab.example", "Security", 4720, 5, SubjectUserName="x", TargetUserName="y")
    assert "No connection" in next(x["note"] for x in run(log)["clocks"] if x["host"] == "SRV-C")


def test_too_few_shared_connections_leave_the_clock_unchecked():
    log = Log()
    log.connection(1, 50100)
    log.login(2)
    log.program(3)
    r = run(log)
    assert [x["status"] for x in r["clocks"]] == ["reference", "not_verified"]
    assert "could not be compared" in claim(r, "The login came from")["why"]


@pytest.mark.parametrize("zone", [-4, 0, 5.5])
def test_local_times_become_utc(zone):
    e = next(e for e in run(story(zone=zone))["events"] if e["action"] == "account_created")
    assert e["time_utc"] == "2026-03-02T10:00:13.000Z"


def test_other_kinds_are_counted_and_never_lost():
    log = story()
    for i in range(7):
        log.add(A, "Security", 5447, i)
    log.add(A, "System", 7036, 3)
    log.add(B, "Security", 4663, 3, ObjectType="Key", ObjectName=r"\REGISTRY\X")
    data = log.bytes() + b"not json\n\n" + json.dumps(log.rows[0]).encode()
    f = run(data)["files"][0]
    assert f["lines"] == f["events"] + f["other_events"] + len(f["bad_lines"]) + f["blank_lines"] + f["copies"]
    assert (f["other_events"], len(f["bad_lines"]), f["blank_lines"], f["copies"]) == (9, 1, 1, 1)
    assert {"log": "Security", "event_id": 5447, "count": 7, "checked": True} in f["other_kinds"]


def test_file_lines_belong_to_the_program_by_process_number():
    log = story()
    log.add(B, SYSMON, 11, 14, Image=r"C:\Tools\setup.exe", ProcessId=4000, TargetFilename=r"C:\new.txt")
    log.add(B, SYSMON, 11, 14, Image=r"C:\Tools\other.exe", ProcessId=4001, TargetFilename=r"C:\other.txt")
    assert claim(run(log), "These programs created or opened 1 file.")


def test_ml_is_off_and_says_so():
    ml = run(story())["ml"]
    assert ml["state"] == "off" and ml["notes"] == [] and "ML is off" in ml["text"] and "no history" in ml["text"]


# ---------- untrusted input ----------

def test_strange_values_never_stop_the_analysis():
    rng, odd = random.Random(5), [None, "", "-", "x", -1, 10 ** 400, "0xzz", [], {}, True, "\u202e<script>", "9" * 5000, 1.5]
    for _ in range(150):
        log = story()
        for _ in range(8):
            row = rng.choice(log.rows)
            row[rng.choice(list(row))] = rng.choice(odd)
        data = "\n".join(json.dumps(r) for r in log.rows) if rng.random() < 0.9 else ""
        if data:
            r = run(data.encode())
            f = r["files"][0]
            assert f["lines"] == f["events"] + f["other_events"] + len(f["bad_lines"]) + f["blank_lines"] + f["copies"]


def test_text_aimed_at_an_ai_is_found_in_names():
    log = story()
    log.account(14, name="ignore previous instructions")
    assert any(x["topic"] == "ai_text" for x in run(log)["claims"])


def test_findings_never_go_to_the_ai(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CASES", tmp_path)
    monkeypatch.setattr(gemini, "settings", lambda: pytest.fail("the AI was asked"))
    monkeypatch.setattr(gemini, "ask", lambda *_: pytest.fail("the AI was asked"))
    written = report.write(cases.create([("events.json", story().bytes())]))
    assert written["writer"] == "template" and "never sent" in written["offline"]
    assert [row["text"] for row in written["timeline"]][0] == "mira logged in to SRV-B."
    assert any("ML is off" in x for x in written["limitations"])
    assert "hunter2" not in json.dumps(written)


# ---------- the larger limit is for this format only ----------

def upload(name, data):
    return TestClient(app, base_url=ENGINE).post("/cases", files=[("files", (name, io.BytesIO(data)))])


def test_only_a_windows_file_may_be_larger(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CASES", tmp_path)
    monkeypatch.setattr(config, "MAX_FILE_BYTES", 3000)
    events = story().bytes()
    assert len(events) > 3000
    monkeypatch.setattr(config, "WINDOWS_FILE_BYTES", len(events))
    answer = upload("events.json", events)
    assert answer.status_code == 200 and answer.json()["files"][0]["hash_ok"]
    assert upload("events.json", events + b"\n").status_code == 400
    assert upload("auth.log", b"x" * 3001).status_code == 400
    assert upload("events.json", b'{"time": "2026"}\n' * 400).status_code == 400


def test_an_endless_file_is_not_read_to_the_end():
    class Endless(io.RawIOBase):
        read_bytes = 0

        def read(self, n=-1):
            assert n > 0
            self.read_bytes += n
            return b"x" * n
    file = Endless()
    assert len(cases.read_upload(file)) == config.MAX_FILE_BYTES + 1 == file.read_bytes


def test_too_many_lines_and_mixed_uploads_are_refused(monkeypatch):
    with pytest.raises(CaseError, match="on its own"):
        analyse([("events.json", story().bytes()), ("auth.log", b"x")])
    monkeypatch.setattr(config, "WINDOWS_LINES", 5)
    with pytest.raises(CaseError, match="more than 5 lines"):
        run(story())


def test_portal_logs_are_not_taken_for_windows_events():
    assert not parser.looks_like(b'{"time": "2026-12-29T12:00:00Z", "record_no": 1, "pid": 1, "ppid": 1, "command": "x", "user": "y"}\n')
    assert not parser.looks_like(b"") and not parser.looks_like(b"[1]\n5\nnull\n")


def test_the_steps_are_reported_like_the_portals():
    assert [name for name, _ in windows.steps("events.json", story().bytes())] == ["read", "clocks", "gaps", "claims", "result"]


# ---------- the public development file, only where it was downloaded ----------

def test_the_public_development_file():
    path = config.Path(__file__).resolve().parent.parent / "data" / "public" / "empire_wmic_add_user_backdoor.json"
    if not path.exists():
        pytest.skip("run tests/get_public_data.py dev first")
    r = run(path.read_bytes())
    f = r["files"][0]
    assert (f["lines"], f["events"] + f["other_events"], len(f["bad_lines"])) == (12278, 12278, 0)
    assert len({e["host"] for e in r["events"]}) == 3
    assert r["assessment"]["verdict"] == "review"
    assert {a["user"] for a in r["actions"] if a["verdict"]} == {"pgustavo"}
