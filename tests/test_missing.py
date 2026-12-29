"""Which lines of the previous run are gone. Deleted lines must be found wherever they are, and an edited line is not a deleted one."""
import sqlite3

import pytest
import scale
import weeks
from conftest import ENGINE
from fastapi.testclient import TestClient

from engine import api, cases, config, store

LOGS = ("auth.log", "file_audit.csv", "process.jsonl", "firewall.log")
SOURCE = dict(zip(LOGS, ("auth", "file", "process", "network")))


@pytest.fixture(scope="module", params=[5000, 50000])
def base(request, tmp_path_factory):
    """(client, logs, id of the first run), on the size of the demo and on 50,000 lines."""
    logs = weeks.week(302, attack=True) if request.param == 5000 else scale.logs(request.param)
    folder = tmp_path_factory.mktemp("base")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(config, "CASES", folder)
        client = TestClient(api.app, base_url=ENGINE)
        yield client, logs, send(client, logs), folder


@pytest.fixture(autouse=True)
def same_folder(request, monkeypatch):
    if "base" in request.fixturenames:
        monkeypatch.setattr(config, "CASES", request.getfixturevalue("base")[3])


def send(client, logs):
    answer = client.post("/cases?short=true", files=[("files", (n, d)) for n, d in logs.items()])
    assert answer.status_code == 200, answer.text
    return answer.json()["id"]


def compare(client, before, logs):
    after = send(client, logs)
    answer = client.get(f"/cases/{after}/missing", params={"before": before})
    assert answer.status_code == 200, answer.text
    return answer.json()


def without(data, *places):
    lines = data.splitlines(True)
    gone = [lines[p] for p in places]
    return b"".join(x for i, x in enumerate(lines) if i not in {p % len(lines) for p in places}), sorted(x.decode().strip() for x in gone)


def place(logs, name, which):
    """Line numbers (from 0) to delete."""
    lines, first = logs[name].splitlines(), int(name == "file_audit.csv")  # the csv has a header
    suspicious = {"auth.log": b"192.168.1.200", "firewall.log": b"192.168.1.200", "process.jsonl": b"2026-12-28T20:4", "file_audit.csv": b"2026-12-29T02:1"}[name]
    attack = [i for i, x in enumerate(lines) if suspicious in x]
    middle = len(lines) // 3
    return {"suspicious": attack[2:3], "ordinary": [middle], "first": [first], "last": [len(lines) - 1],
            "three together": [middle, middle + 1, middle + 2], "three apart": [first + 5, middle, attack[3]]}[which]


CASES = [("auth.log", w) for w in ("suspicious", "ordinary", "first", "last", "three together", "three apart")]
CASES += [("file_audit.csv", "ordinary"), ("file_audit.csv", "last"), ("process.jsonl", "first"), ("process.jsonl", "three together"),
          ("firewall.log", "suspicious"), ("firewall.log", "last")]


@pytest.mark.parametrize("name, which", CASES)
def test_every_deleted_line_is_listed_with_its_ring(base, name, which):
    client, logs, before, _ = base
    changed, gone = without(logs[name], *place(logs, name, which))
    r = compare(client, before, {**logs, name: changed})
    assert sorted(x["raw"] for x in r["lines"]) == gone and r["total"] == len(gone)
    assert {x["source"] for x in r["lines"]} == {SOURCE[name]}
    # All that is needed to draw a ring comes along, also when it was not sent first
    actions, gaps, events = ({x["id"]: x for x in r[k]} for k in ("actions", "gaps", "events"))
    for x in r["lines"]:
        assert x["action"] in actions and x["gap"] in gaps and gaps[x["gap"]]["source"] == SOURCE[name]
        assert x["gap"] in actions[x["action"]]["gaps"] and set(actions[x["action"]]["events"]) <= set(events)
    assert len({x["action"] for x in r["lines"]}) == len(gone)


@pytest.mark.parametrize("name", LOGS)
@pytest.mark.parametrize("which", ["ordinary", "first", "last"])
@pytest.mark.parametrize("change", ["user", "time", "unreadable"])
def test_an_edited_line_is_not_a_deleted_one(base, name, which, change):
    client, logs, before, _ = base
    if len(logs["auth.log"]) > 10 ** 6 and (which, change) != ("ordinary", "user"):
        pytest.skip("on 50,000 lines one kind of edit in each log is enough")
    lines = logs[name].splitlines(True)
    i = place(logs, name, which)[0]
    lines[i] = {"user": lines[i].replace(b"staff0", b"admin9").replace(b"src=192", b"src=172"),
                "time": lines[i].replace(b"2026-12-2", b"2026-11-2").replace(b"Dec 2", b"Nov 2").replace(b"179", b"178", 1),
                "unreadable": b"xxxx\n"}[change]
    assert lines != logs[name].splitlines(True)
    r = compare(client, before, {**logs, name: b"".join(lines)})
    assert r["lines"] == [] and r["total"] == 0


def test_one_edited_and_one_deleted_side_by_side(base):
    client, logs, before, _ = base
    for name in LOGS:
        lines = logs[name].splitlines(True)
        i = len(lines) // 2
        gone = lines.pop(i + 1).decode().strip()
        lines[i] = lines[i].replace(b"staff0", b"staff9").replace(b"bytes=", b"bytes=9")
        assert [x["raw"] for x in compare(client, before, {**logs, name: b"".join(lines)})["lines"]] == [gone]
        if len(logs["auth.log"]) > 10 ** 6:
            break


# ---------- small cases, by hand ----------

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CASES", tmp_path / "cases")
    monkeypatch.setattr(cases, "_unsaved", {})
    return TestClient(api.app, base_url=ENGINE)


def auth(*rows):
    return {"auth.log": "".join(f"Dec 20 12:{m:02d}:00 examportal portal[1]: Accepted password for {user} from 10.0.0.1 port {5000 + m}\n" for m, user in rows).encode()}


def test_the_last_line_is_deleted_and_new_lines_arrive(client):
    """In the live demo the portal keeps writing. A line from after the first run is new, not an edited old one."""
    from datetime import datetime, timedelta

    before = send(client, auth((1, "ada"), (2, "ben"), (3, "cy")))
    later = (datetime.now(config.LOCAL_ZONE) + timedelta(seconds=1)).strftime("%b %d %H:%M:%S")
    new = f"{later} examportal portal[1]: Accepted password for cy from 10.0.0.1 port 5003\n".encode()
    r = compare(client, before, {"auth.log": auth((1, "ada"), (2, "ben"))["auth.log"] + new})
    assert [x["raw"].split()[8] for x in r["lines"]] == ["cy"]
    assert compare(client, before, {"auth.log": auth((1, "ada"), (2, "ben"), (3, "cy"))["auth.log"] + new})["total"] == 0


def test_a_line_that_leaves_no_trace_is_still_listed(client):
    """One log alone cannot show a gap. The comparison with the previous run still knows the line."""
    before = send(client, auth((1, "ada"), (2, "ben"), (3, "cy")))
    r = compare(client, before, auth((1, "ada"), (3, "cy")))
    assert [(x["gap"], x["action"], x["time_utc"][11:16]) for x in r["lines"]] == [(None, None, "06:32")] and r["gaps"] == []


def test_equal_lines_count_one_by_one(client):
    r = compare(client, send(client, auth((1, "ada"), (1, "ada"), (1, "ada"))), auth((1, "ada"), (1, "ada")))
    assert r["total"] == 1


def test_a_moved_line_and_other_logs(client):
    before = send(client, auth((1, "ada"), (2, "ben"), (3, "cy")))
    assert compare(client, before, auth((2, "ben"), (3, "cy"), (1, "ada")))["total"] == 0
    assert compare(client, before, auth((11, "dan"), (12, "eve")))["total"] == 0  # another log, not a changed one


def test_many_deleted_lines_are_counted_in_full(client, monkeypatch):
    monkeypatch.setattr(config, "MISSING_LISTED", 3)
    rows = [(m, "ada") for m in range(20)]
    r = compare(client, send(client, auth(*rows)), auth(*rows[:5], *rows[15:]))
    assert r["total"] == 10 and len(r["lines"]) == 3


def test_it_works_when_neither_run_could_be_saved(client):
    config.CASES.mkdir()
    (config.CASES / config.DATABASE).write_bytes(b"this is not a database" * 100)
    before = send(client, auth((1, "ada"), (2, "ben"), (3, "cy")))
    assert compare(client, before, auth((1, "ada"), (3, "cy")))["total"] == 1


def test_unknown_cases(client):
    case = send(client, auth((1, "ada")))
    for a, b in ((case, "0123456789abcdef"), ("0123456789abcdef", case), (case, "' OR 1=1")):
        assert client.get(f"/cases/{a}/missing", params={"before": b}).status_code == 404


def test_the_comparison_changes_nothing(client):
    """It only reads: both cases are the same afterwards. The analysis never sees an earlier run."""
    before = send(client, auth((1, "ada"), (2, "ben"), (3, "cy")))
    after = send(client, auth((1, "ada"), (3, "cy")))
    first = [client.get(f"/cases/{i}").json() for i in (before, after)]
    client.get(f"/cases/{after}/missing", params={"before": before})
    assert [client.get(f"/cases/{i}").json() for i in (before, after)] == first
    with sqlite3.connect(config.CASES / config.DATABASE) as db:
        assert store.find(db, after)
