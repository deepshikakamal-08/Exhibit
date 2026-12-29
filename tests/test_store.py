"""The database: what goes in comes out unchanged, searches are safe, and a problem never costs the analysis."""
import json
import re
import sqlite3
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest
import weeks
from conftest import ENGINE
from fastapi.testclient import TestClient
from test_windows import story

from engine import analyse, api, cases, config, import_logs, store

ROOT = Path(__file__).resolve().parent.parent
WEEK = weeks.week(302, attack=True)
NOW = datetime(2026, 12, 29, 12, 30, tzinfo=timezone.utc)
HOSTILE = "' OR 1=1; DROP TABLE events; --"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CASES", tmp_path / "cases")
    monkeypatch.setattr(cases, "_unsaved", {})
    return TestClient(api.app, base_url=ENGINE)


@pytest.fixture(scope="module")
def stored(tmp_path_factory):
    """One saved week for all tests that only read. Returns (client, short case, full case)."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(config, "CASES", tmp_path_factory.mktemp("stored"))
        reader = TestClient(api.app, base_url=ENGINE)
        case = send(reader, WEEK)
        folder = config.CASES
        yield reader, case, reader.get(f"/cases/{case['id']}").json(), folder


@pytest.fixture
def week(stored, monkeypatch):
    monkeypatch.setattr(config, "CASES", stored[3])
    return stored[:3]


def send(client, logs, query="?short=true"):
    answer = client.post(f"/cases{query}", files=[("files", (n, d)) for n, d in logs.items()])
    assert answer.status_code == 200, answer.text
    return answer.json()


def find(client, case, text="", **more):
    return client.get(f"/cases/{case['id']}/events", params={"search": text, **more})


def small(user="ada", extra=b""):
    lines = [f"Dec 29 12:{m:02d}:00 examportal portal[1]: Accepted password for {user} from 10.0.0.{m + 1} port 5000{m}" for m in range(5)]
    return {"auth.log": "\n".join(lines).encode() + b"\n" + extra}


# ---------- nothing changes on the way through the database ----------

@pytest.mark.parametrize("name", ["attack", "one log lost", "insider", "windows"])
def test_a_stored_case_is_exactly_what_the_engine_returned(client, name):
    logs = {"attack": WEEK, "one log lost": {k: v for k, v in WEEK.items() if k != "auth.log"},
            "insider": weeks.week(303, [weeks.work("staff03", weeks.at("15:00"), 20, edits=40)]), "windows": {"events.json": story().bytes()}}[name]
    stored = send(client, logs, "")
    direct = analyse.analyse(list(logs.items()), datetime.fromisoformat(stored["created_utc"]))
    for f in stored["files"]:
        for extra in ("size", "sha256", "stored_as", "sha256_now", "hash_ok"):
            f.pop(extra)
    assert {k: v for k, v in stored.items() if k not in ("id", "created_utc")} == json.loads(json.dumps(direct))


def test_the_short_case_keeps_every_finding_and_every_line_it_needs(week):
    _, short, full = week
    for same in ("claims", "challenges", "ml", "assessment", "clocks", "lost_logs", "suspicious_score"):
        assert short[same] == full[same]
    ids, whole = {e["id"] for e in short["events"]}, {e["id"]: e for e in full["events"]}
    assert all(e == whole[e["id"]] for e in short["events"]) and len(ids) < len(whole) / 2
    needed = {i for x in full["claims"] for i in x["evidence"]} | {i for a in full["actions"] if a["verdict"] for i in a["events"]}
    needed |= {i for x in full["challenges"] for e in x["explanations"] for i in e["evidence"]} | {i for n in full["ml"]["notes"] for i in n["evidence"]}
    needed |= {i for a in short["actions"] for i in a["events"]} | {e["id"] for e in full["events"] if e["score"] >= full["suspicious_score"]}
    assert needed <= ids
    assert short["counts"]["events"] == len(whole) and short["counts"]["gaps"] == len(full["gaps"])
    assert ids.isdisjoint(m[0] for m in short["marks"]) and {m[0] for m in short["marks"]} <= set(whole)
    assert {i for a in short["actions"] for i in a["gaps"]} <= {g["id"] for g in short["gaps"]}


def test_report_uses_the_stored_case(week):
    client, case, _ = week
    report = client.post(f"/cases/{case['id']}/report").json()
    assert report["writer"] == "template" and report["case"] == case["id"]


# ---------- pages and search ----------

def test_pages_of_200_give_every_line_once(week):
    client, case, full = week
    full = full["events"]
    pages = [find(client, case, page=n).json() for n in range(find(client, case).json()["pages"] + 1)]
    assert [e for p in pages for e in p["events"]] == full
    assert all(len(p["events"]) == 200 for p in pages[:-2]) and pages[-1]["events"] == []


@pytest.mark.parametrize("text, fits", [
    ("user=staff07", lambda e: e["user"] == "staff07"),
    ("USER=STAFF07 action=login_failed", lambda e: e["user"] == "staff07" and e["action"] == "login_failed"),
    ("ip=192.168.1.27", lambda e: "192.168.1.27" in (e["src_ip"], e["dst_ip"])),
    ("ip=192.168.1.2*", lambda e: any((x or "").startswith("192.168.1.2") for x in (e["src_ip"], e["dst_ip"]))),
    ("log=firewall", lambda e: e["source"] == "network"),
    ("log=auth.log user=staff0*", lambda e: e["source"] == "auth" and (e["user"] or "").startswith("staff0")),
    ('from="2026-12-28 09:00" to="2026-12-28 17:59"', lambda e: "2026-12-28T03:30" <= e["time_utc"] < "2026-12-28T12:30"),
    ("from=2026-12-28 to=2026-12-28 log=file", lambda e: e["source"] == "file" and "2026-12-27T18:30" <= e["time_utc"] < "2026-12-28T18:30"),
    ("from=2026-12-28 09:00 user=staff01", lambda e: e["user"] == "staff01" and e["time_utc"] >= "2026-12-28T03:30"),
    ("user=nobody", lambda e: False), ("from=2030-01-01", lambda e: False), ("to=2001-01-01", lambda e: False),
    ("user=staff_7", lambda e: False), ("user=%", lambda e: False)])
def test_search_finds_exactly_the_right_lines(week, text, fits):
    client, case, full = week
    expected = [e["id"] for e in full["events"] if fits(e)]
    got = find(client, case, text).json()
    assert got["total"] == len(expected) and [e["id"] for e in got["events"]] == expected[:200]


def test_only_the_flagged_lines(week):
    client, case, full = week
    flagged = {i for a in full["actions"] if a["verdict"] for i in a["events"]}
    assert {e["id"] for e in find(client, case, flagged=True).json()["events"]} == flagged


@pytest.mark.parametrize("text, message", [
    ("staff07", "not understood: staff07"), ("user=", "user= needs a value"), ('user=""', "user= needs a value"), ("name=ada", "not a search word"),
    ("user=a user=b", "twice"), ("ip=300.1.1.1", "not an IP address"), ("log=mail", "no log with this name"), ("from=yesterday", "not a time"),
    ("from=2026-13-45", "not a time"), ("from=2026-12-29 to=2026-12-28", "later than"), ("user=" + "a" * 5000, "too long"), ("user=a*b*c*d*e", "stars"),
    ('user="ada', "not understood"), ("user=ada OR 1=1", "not understood"), ("<script>alert(1)</script>", "not understood")])
def test_a_wrong_search_says_what_is_wrong(client, text, message):
    answer = find(client, send(client, small()), text)
    assert answer.status_code == 400 and message in answer.json()["detail"]


def test_windows_logs_are_searched_by_their_own_name(client):
    case = send(client, {"events.json": story().bytes()})
    rows = find(client, case, "log=sysmon").json()
    assert rows["total"] and all("Sysmon log" in e["log"] for e in rows["events"])
    assert find(client, case, 'log="srv-b, security"').json()["total"]


def test_lines_by_id(client):
    case = send(client, small())
    rows = client.post(f"/cases/{case['id']}/lines", json=["auth-3", "auth-1", "auth-99", HOSTILE]).json()["events"]
    assert [e["id"] for e in rows] == ["auth-1", "auth-3"]
    assert client.post(f"/cases/{case['id']}/lines", json=["x"] * 1001).status_code == 422
    assert client.post("/cases/0123456789abcdef/lines", json=[]).status_code == 404
    assert client.get("/cases/0123456789abcdef/events").status_code == 404


# ---------- untrusted text ----------

@pytest.mark.parametrize("word", ["user", "action", "log", "ip", "from"])
@pytest.mark.parametrize("attack", [HOSTILE, "x' UNION SELECT short FROM cases --", 'x"; DELETE FROM cases; --', "*' OR '1'='1"])
def test_sql_in_a_search_is_only_text(client, word, attack):
    case = send(client, small())
    for text in (f'{word}="{attack}"', f"{word}={attack}", attack):
        answer = find(client, case, text)
        assert answer.status_code == 400 or answer.json()["total"] == 0
    assert find(client, case).json()["total"] == 5 and client.get("/cases").json()["total"] == 1


def test_sql_and_script_inside_a_log_or_a_file_name(client):
    line = b"2026-12-29T12:00:00+05:30,\"" + HOSTILE.encode() + b"\",read,<script>alert(1)</script>\n"
    case = send(client, {"<script>x'); DROP TABLE cases;.csv": b"timestamp,user,action,path\n" + line, **small()})
    e = next(e for e in find(client, case).json()["events"] if e["source"] == "file")
    assert e["user"] == HOSTILE and e["object"] == "<script>alert(1)</script>"
    assert find(client, case, f'user="{HOSTILE}"').json()["total"] == 1
    listed = client.get("/cases")
    assert listed.headers["content-type"] == "application/json" and "<script>" in listed.json()["cases"][0]["names"][0]


def test_values_sqlite_cannot_hold(tmp_path, monkeypatch):
    """A huge number and half a character: the case is saved, and the values come back as they were."""
    monkeypatch.setattr(config, "CASES", tmp_path)
    case = {"id": "ab" * 8, "created_utc": "2026-12-29T12:30:00.000Z", **json.loads(json.dumps(analyse.analyse(list(small().items()), NOW)))}
    case["files"][0].update(size=1, sha256="")
    case["events"][0].update(record_no=10 ** 30, user="a\ud800b\x00c")
    db = store.open_file()
    store.save(db, case)
    assert store.load(db, case["id"], False) == case
    db.close()


@pytest.mark.parametrize("query", ["", "?short=true", "?short=true&stream=true"])
def test_half_a_character_does_not_hide_a_case(client, query):
    row = b'{"time": "2026-12-22T13:39:17.109Z", "record_no": 1, "pid": 1, "ppid": 1, "command": "portal login_ok", "user": "a\\ud800b"}\n'
    answer = client.post(f"/cases{query}", files=[("files", ("process.jsonl", row))])
    assert answer.status_code == 200
    case = client.get("/cases").json()["cases"][0]
    assert find(client, case).json()["events"][0]["user"] == client.get(f"/cases/{case['id']}").json()["events"][0]["user"] == "a\ud800b"


def test_no_value_is_ever_written_into_sql():
    """Only fixed names may be put into a statement. Checked by reading the code."""
    code = (ROOT / "engine/store.py").read_text(encoding="utf-8")
    inside = set(re.findall(r"\{([^{}]+)\}", "".join(re.findall(r'(?:execute|executemany)\(\s*f"([^\n]*)"', code))))
    assert inside == {"COLUMNS", "table", "only", "' AND '.join(where)", "VERSION:d", "', ?' * (3 + len(FIELDS))", "'AND sent_first = 1' if short else ''"}
    assert all("execute" not in p.read_text(encoding="utf-8") for p in (ROOT / "engine").rglob("*.py") if p.name != "store.py")


# ---------- many at once, stops and failures ----------

def test_two_uploads_at_once(client):
    answers = {}

    def upload(name):
        answers[name] = send(client, small(name))
    threads = [threading.Thread(target=upload, args=(f"user{n}",)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert client.get("/cases").json()["total"] == 6
    for name, case in answers.items():
        assert case["saved"] and {e["user"] for e in find(client, case).json()["events"]} == {name}


def test_a_new_database_opened_by_many_at_once(client, tmp_path, monkeypatch):
    """SQLite says "locked" at once when a new file is set up twice at the same moment. That must not cost anyone their case."""
    problems = []

    def go(start):
        start.wait()
        try:
            store.open_file().close()
        except sqlite3.Error as problem:
            problems.append(problem)
    for n in range(40):
        monkeypatch.setattr(config, "CASES", tmp_path / f"new{n}")
        start = threading.Barrier(8)
        threads = [threading.Thread(target=go, args=(start,)) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
    assert not problems


def test_past_cases_open_after_a_restart(client, tmp_path):
    case = send(client, WEEK)
    code = ("import sys, json; from pathlib import Path; from engine import config; config.CASES = Path(sys.argv[1]);"
            "from engine import cases; listed = cases.past()['cases'][0]; print(json.dumps([listed, cases.report_case(listed['id'], True)]))")
    done = subprocess.run([sys.executable, "-c", code, str(config.CASES)], cwd=ROOT, check=True, capture_output=True, text=True)
    listed, opened = json.loads(done.stdout)
    assert opened == case
    assert listed["lines"] == sum(f["events"] for f in case["files"]) and listed["verdict"] == "attack" and listed["findings"] == len(case["claims"])


@pytest.mark.parametrize("stop_at", [1, 700])
def test_a_stop_in_the_middle_leaves_no_case(client, stop_at):
    """The process is killed while it writes the lines. The database then has no trace of the case, and still works."""
    send(client, small())
    code = f"""
import os, sys
from pathlib import Path
sys.path.insert(0, "tests")
from engine import cases, config, store
config.CASES = Path(sys.argv[1])
import weeks
row, seen = store._row, []
def stop(e):
    seen.append(1)
    if len(seen) == {stop_at}:
        os._exit(9)
    return row(e)
store._row = stop
cases.create(list(weeks.week(1).items()))
"""
    assert subprocess.run([sys.executable, "-c", code, str(config.CASES)], cwd=ROOT).returncode == 9
    left = [p.name for p in config.CASES.iterdir() if p.is_dir()]
    assert len(left) == 2 and client.get("/cases").json()["total"] == 1  # its originals are there, but it is not a case
    answers = [client.get(f"/cases/{name}").status_code for name in left]
    assert sorted(answers) == [200, 404]
    assert send(client, small("eve"))["saved"] and client.get("/cases").json()["total"] == 2


def broken_file(folder):
    folder.mkdir()
    (folder / config.DATABASE).write_bytes(b"this is not a database" * 100)


def other_version(folder):
    folder.mkdir()
    db = sqlite3.connect(folder / config.DATABASE)
    db.execute("PRAGMA user_version = 99")
    db.close()


@pytest.mark.parametrize("damage", [broken_file, other_version, lambda folder: folder.write_text("a file where the folder should be")])
def test_the_analysis_survives_a_broken_database(client, damage):
    damage(config.CASES)
    case = send(client, WEEK)
    assert case["saved"] is False and case["not_saved_because"]
    assert case["assessment"]["verdict"] == "attack" and case["claims"]
    # Everything still works until the engine stops
    assert find(client, case, "user=staff07").json()["total"] and client.get(f"/cases/{case['id']}?short=true").json() == case
    assert client.post(f"/cases/{case['id']}/report").json()["case"] == case["id"]
    if config.CASES.is_dir():
        assert client.get("/cases").status_code == 503 and "cannot be read" in client.get("/cases").json()["detail"]
        assert not [p for p in config.CASES.iterdir() if p.is_dir()]  # no originals without a case


def test_a_full_disk_while_saving(client, monkeypatch):
    save = store.save

    def full(db, case):
        if db.execute("PRAGMA database_list").fetchone()[2]:  # the file, not the one in memory
            raise sqlite3.OperationalError("database or disk is full")
        save(db, case)
    monkeypatch.setattr(store, "save", full)
    case = send(client, small())
    assert case["saved"] is False and "disk is full" in case["not_saved_because"]
    monkeypatch.setattr(store, "save", save)
    assert send(client, small())["saved"] and client.get("/cases").json()["total"] == 1


def test_a_case_from_before_the_database_still_opens(client):
    case = client.get(f"/cases/{send(client, small())['id']}").json()
    old = {**case, "id": "0123456789abcdef"}
    folder = config.CASES / old["id"]
    folder.mkdir()
    (folder / "case.json").write_text(json.dumps(old))
    (folder / "original1.bin").write_bytes(small()["auth.log"])
    assert client.get(f"/cases/{old['id']}").json() == old
    assert client.get("/cases").json()["total"] == 2
    (config.CASES / "fedcba9876543210").mkdir()
    (config.CASES / "fedcba9876543210/case.json").write_text('{"events": []}')
    assert client.get("/cases/fedcba9876543210").status_code == 400


# ---------- the import command ----------

def test_import_command(client, tmp_path, capsys, monkeypatch):
    paths = []
    for name, data in WEEK.items():
        (tmp_path / name).write_bytes(data)
        paths.append(str(tmp_path / name))
    monkeypatch.setattr(config, "MAX_FILE_BYTES", 1000)  # the limit of the browser does not count here
    assert import_logs.main(paths) == 0
    listed = client.get("/cases").json()["cases"][0]
    assert listed["id"] in capsys.readouterr().out and listed["verdict"] == "attack"
    assert (tmp_path / "auth.log").read_bytes() == WEEK["auth.log"]
    monkeypatch.setattr(config, "IMPORT_FILE_BYTES", 1024 ** 2 // 10)
    assert import_logs.main(paths) == 1 and "larger than" in capsys.readouterr().err
    assert import_logs.main([str(tmp_path / "missing.log")]) == 1 and import_logs.main([]) == 2
    assert client.get("/cases").json()["total"] == 1


def test_import_command_says_when_it_was_not_saved(client, tmp_path, capsys):
    broken_file(config.CASES)
    (tmp_path / "auth.log").write_bytes(small()["auth.log"])
    assert import_logs.main([str(tmp_path / "auth.log")]) == 1
    assert "not saved" in capsys.readouterr().err


def test_the_database_is_not_in_git():
    path = "data/cases/" + config.DATABASE
    assert subprocess.run(["git", "check-ignore", "-q", path], cwd=ROOT).returncode == 0
