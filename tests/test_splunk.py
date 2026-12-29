"""Splunk JSON exports, on small invented lines. Nothing here is copied from a real export, only the names of the fields."""
import gzip
import json
from datetime import timedelta

import pytest
from conftest import ENGINE
from fastapi.testclient import TestClient
from test_windows import START

from engine import cases, config as c, import_logs
from engine.analyse import CaseError
from engine.api import app
from engine.parsers import splunk

SOURCETYPE = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
PC, OTHER = "pc7.lab.example", "pc8.lab.example"
IP = {PC: "10.0.0.7", OTHER: "10.0.0.8"}


class Export:
    """Writes one export with Sysmon lines, and one with firewall lines. zone: hours the firewall's clock is from UTC. fast: its error in seconds."""

    def __init__(self, zone=-6, fast=0):
        self.sysmon, self.firewall, self.zone, self.fast, self.next = [], [], zone, fast, {}

    def event(self, number, second, host=PC, **fields):
        when = START + timedelta(seconds=second)
        self.next[host] = self.next.get(host, 500) + 1
        row = {"sourcetype": SOURCETYPE, "Computer": host, "EventCode": str(number), "EventChannel": "Microsoft-Windows-Sysmon/Operational", "RecordID": str(self.next[host]),
               "TimeCreated": when.strftime("%Y-%m-%dT%H:%M:%S.") + "123456789Z", "UtcTime": when.strftime("%Y-%m-%d %H:%M:%S.") + "123", "user": "lower", "_time": "x",
               "_raw": f"<Event>{number} {second}</Event>", **fields}
        self.sysmon.append({"preview": False, "offset": len(self.sysmon), "result": row})

    def program(self, second, pid=40, path=r"C:\Tools\tool.exe", host=PC, user="LAB\\mira", **more):
        self.event(1, second, host, Image=path, ProcessId=str(pid), ParentProcessId="4", CommandLine=f"{path} /x", User=user, LogonId="0x5", **more)

    def connection(self, second, port, dst="203.0.113.5", dst_port=443, host=PC, pid=40, path=r"C:\Tools\tool.exe", seen=("sysmon", "firewall"), duration=0, late=0, session=None, **more):
        if "sysmon" in seen:
            self.event(3, second, host, Image=path, ProcessId=str(pid), User="LAB\\mira", SourceIp=IP[host], SourcePort=str(port), DestinationIp=dst,
                       DestinationPort=str(dst_port), Initiated="true", Protocol="tcp")
        if "firewall" in seen:
            end = START + timedelta(hours=self.zone, seconds=second + self.fast + duration + late)
            row = {"sourcetype": "fgt_traffic", "type": "traffic", "devname": "gate", "date": end.strftime("%Y-%m-%d"), "time": end.strftime("%H:%M:%S"), "srcip": IP[host],
                   "srcport": str(port), "dstip": dst, "dstport": str(dst_port), "action": "close", "sessionid": str(session or port), "duration": str(duration),
                   "_raw": f"date={end:%Y-%m-%d} srcip={IP[host]} srcport={port}", **more}
            self.firewall.append({"preview": False, "offset": len(self.firewall), "result": row})

    def write(self, folder, packed=True):
        paths = []
        for name, rows in (("fw", self.firewall), ("sysmon", self.sysmon)):  # the firewall first on purpose: the order must not matter
            if rows:
                data = b"".join(json.dumps(r).encode() + b"\n" for r in rows) + b'{"preview":false,"lastrow":true}\n'
                paths.append(folder / f"{name}.json{'.gz' if packed else ''}")
                paths[-1].write_bytes(gzip.compress(data) if packed else data)
        return paths


@pytest.fixture(autouse=True)
def own_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(c, "CASES", tmp_path / "cases")


def investigate(paths, **options):
    *_, (_, case) = cases.create_from_exports(paths, **options)
    return case


def balanced(f):
    return f["lines"] == f["events"] + f["other_events"] + len(f["bad_lines"]) + f["blank_lines"] + f["copies"] + sum(x["count"] for x in f["left_out"])


def small():
    x = Export()
    x.program(0)
    for i in range(5):
        x.connection(5 + i, 50000 + i)
    x.event(7, 20, Image="a", ImageLoaded="b")
    return x


@pytest.mark.parametrize("packed", [True, False])
def test_sysmon_and_firewall_lines_are_read(tmp_path, packed):
    case = investigate(small().write(tmp_path, packed))
    sysmon = [e for e in case["events"] if e["host"] == PC]
    firewall = [e for e in case["events"] if e["host"] != PC]
    assert {e["event_id"] for e in sysmon} == {1, 3} and len(firewall) == 5
    e = next(e for e in sysmon if e["event_id"] == 3)
    assert (e["src_ip"], e["port"], e["dst_ip"], e["dst_port"], e["pid"], e["user"], e["record_no"]) == (IP[PC], 50000, "203.0.113.5", 443, 40, "mira", 502)
    assert e["raw"] == "<Event>3 5</Event>" and e["time_utc"].startswith("2026-03-02T10:00:05.123")
    f = firewall[0]
    assert (f["src_ip"], f["port"], f["dst_ip"], f["dst_port"]) == (IP[PC], 50000, "203.0.113.5", 443) and "close" in f["object"] and f["raw"].startswith("date=")
    assert all(balanced(f) for f in case["files"])
    assert [x["text"] for f in case["files"] for x in f["left_out"]] == ["not a result of the search"] * 2


def test_each_event_names_its_own_file_and_line(tmp_path):
    x = small()
    a, b = Export(), Export()
    a.sysmon, b.sysmon = x.sysmon[:3], x.sysmon[3:]
    paths = []
    for name, part in (("one", a), ("two", b)):
        (tmp_path / name).mkdir()
        part.write(tmp_path / name)[0].rename(tmp_path / f"{name}.json.gz")
        paths.append(tmp_path / f"{name}.json.gz")
    case = investigate(paths)
    assert [(e["file"], e["line"]) for e in case["events"]] == [("one.json.gz", 1), ("one.json.gz", 2), ("one.json.gz", 3), ("two.json.gz", 1), ("two.json.gz", 2), ("two.json.gz", 3)]
    assert len({e["id"] for e in case["events"]}) == 6 and all(balanced(f) for f in case["files"])


def test_unknown_sourcetypes_are_counted_and_never_guessed(tmp_path):
    x = small()
    for kind in ("suricata", "suricata", None, 5):
        x.sysmon.append({"result": {"sourcetype": kind, "EventCode": "1", "Computer": PC, "srcip": "10.0.0.1"}})
    case = investigate(x.write(tmp_path))
    f = next(f for f in case["files"] if f["name"].startswith("sysmon"))
    assert {"text": "unknown sourcetype suricata", "count": 2} in f["left_out"] and {"text": "no sourcetype", "count": 2} in f["left_out"]
    assert balanced(f) and any("suricata" in r for r in case["limitations"])


@pytest.mark.parametrize("line", [b"{", b"[]", b"5", b'"x"', b"\xff\xfe", b'{"result": 5}', b"[" * 5000, b'{"result": {"sourcetype": "fgt_traffic"}}',
                                  b'{"result": {"sourcetype": "fgt_traffic", "srcip": ["1.1.1.1"], "dstip": "x", "date": "2026-13-99", "time": "0"}}',
                                  b'{"result": {"sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational", "Computer": 5}}',
                                  b'{"result": {"sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational", "Computer": "a", "EventCode": {}, "TimeCreated": []}}'])
def test_broken_lines_are_reported_and_stop_nothing(tmp_path, line):
    [path] = [p for p in small().write(tmp_path, packed=False) if p.name.startswith("sysmon")]
    path.write_bytes(line + b"\n\n" + path.read_bytes())
    case = investigate([path])
    f = case["files"][0]
    assert [b["line"] for b in f["bad_lines"]] == [1] and f["blank_lines"] == 1 and balanced(f) and f["events"] == 6


# ---------- hostile archives ----------

def test_a_file_that_unpacks_to_a_huge_size_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "bomb.json.gz"
    path.write_bytes(gzip.compress(small_line() + b"\n" + b" " * 80_000_000))
    monkeypatch.setattr(c, "EXPORT_RATIO_FROM", 1_000_000)
    with pytest.raises(CaseError, match="unpacks to"):
        investigate([path])
    path.write_bytes(gzip.compress(b"\n".join([small_line()] * 2000)))
    monkeypatch.setattr(c, "EXPORT_BYTES", 100_000)
    with pytest.raises(CaseError, match="unpacks to"):
        investigate([path])
    assert not list((tmp_path / "cases").glob("*/*")) if (tmp_path / "cases").exists() else True


def small_line():
    return json.dumps(small().sysmon[0]).encode()


def test_a_very_long_line_is_not_kept_in_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(c, "WINDOWS_LINE_CHARS", 5000)
    path = tmp_path / "a.json"
    path.write_bytes(small_line() + b"\n" + b'{"result": "' + b"x" * 100_000 + b'"}\n' + small_line().replace(b'"501"', b'"999"') + b"\n")
    pieces = list(splunk.lines(path))
    assert [n for n, *_ in pieces] == [1, 2, 3] and max(len(d) for _, d, _ in pieces) <= 5000 and pieces[1][2]


@pytest.mark.parametrize("damage", [lambda d: d[:len(d) // 2], lambda d: d[:40] + b"zzzz" + d[44:], lambda d: b"\x1f\x8bnonsense", lambda d: d + b"trailing"])
def test_a_damaged_archive_is_refused_with_a_reason(tmp_path, damage):
    path = tmp_path / "a.json.gz"
    path.write_bytes(damage(gzip.compress(b"\n".join([small_line()] * 50))))
    with pytest.raises(CaseError, match="could not be unpacked"):
        investigate([path])


# ---------- filters and limits are always said ----------

def test_one_computer_and_its_own_firewall_lines(tmp_path):
    x = small()
    x.program(1, host=OTHER)
    for i in range(4):
        x.connection(30 + i, 51000 + i, host=OTHER)
    case = investigate(x.write(tmp_path), computer="PC7")
    assert {e["host"] for e in case["events"]} == {PC, "firewall gate"} and len([e for e in case["events"] if e["host"] != PC]) == 5
    left = {f["name"][:2]: {x["text"]: x["count"] for x in f["left_out"]} for f in case["files"]}
    assert left["sy"]["another computer"] == 5 and left["fw"]["another address"] == 4
    assert all(balanced(f) for f in case["files"])
    assert any("pc7" in r and IP[PC] in r for r in case["assessment"]["reasons"])


def test_a_computer_that_is_not_there(tmp_path):
    with pytest.raises(CaseError, match="No line of the computer pc9"):
        investigate(small().write(tmp_path), computer="pc9")


def test_a_computer_whose_address_is_not_in_its_own_lines(tmp_path):
    x = Export()
    x.program(0)
    x.connection(5, 50000, seen=("firewall",))
    case = investigate(x.write(tmp_path), computer="pc7")
    assert any("address" in r and "could not be learned" in r for r in case["assessment"]["reasons"])
    assert {e["host"] for e in case["events"]} == {PC}


def test_a_line_limit_is_said_in_the_case(tmp_path, monkeypatch):
    monkeypatch.setattr(c, "IMPORT_LINES", 4)
    case = investigate(small().write(tmp_path))
    assert len(case["events"]) == 4 and all(balanced(f) for f in case["files"])
    assert any("limit of 4 lines" in r for r in case["assessment"]["reasons"])


def test_the_import_command_checks_more_than_the_browser(tmp_path, monkeypatch):
    monkeypatch.setattr(c, "WINDOWS_LINES", 3)
    monkeypatch.setattr(c, "SIGMA_SECONDS", 0)
    case = investigate(small().write(tmp_path))
    assert case["sigma"]["unchecked"] == 0 and len(case["events"]) == 11
    monkeypatch.setattr(c, "IMPORT_SIGMA_SECONDS", 0)
    case = investigate(small().write(tmp_path))
    assert case["sigma"]["unchecked"] > 0 and any("not checked against the Sigma rules" in r for r in case["assessment"]["reasons"])


# ---------- the command ----------

def test_the_command_keeps_no_copy_of_the_export(tmp_path, capsys):
    paths = small().write(tmp_path)
    before = [p.read_bytes() for p in paths]
    assert import_logs.main(["--computer", "pc7", *map(str, paths)]) == 0
    assert [p.read_bytes() for p in paths] == before
    assert not list(c.CASES.glob("*/original*"))
    client = TestClient(app, base_url=ENGINE)
    case = client.get("/cases/" + client.get("/cases").json()["cases"][0]["id"]).json()
    assert case["id"] in capsys.readouterr().out
    for f in case["files"]:
        assert f["not_copied"] and len(f["sha256"]) == 64 and "stored_as" not in f and f["size"] > 0


@pytest.mark.parametrize("arguments", [["--computer"], ["--computer", "x"], ["--nonsense", "a.json"]])
def test_wrong_arguments(arguments, capsys):
    assert import_logs.main(arguments) == 2


def test_an_export_and_another_log_together_are_refused(tmp_path, capsys):
    paths = small().write(tmp_path)
    (tmp_path / "auth.log").write_text("Mar  2 10:00:00 a b: c\n")
    assert import_logs.main([str(tmp_path / "auth.log"), *map(str, paths)]) == 1 and "Splunk" in capsys.readouterr().err


def test_the_browser_says_where_an_export_belongs(tmp_path):
    client = TestClient(app, base_url=ENGINE)
    [_, path] = small().write(tmp_path, packed=False)
    reply = client.post("/cases", files={"files": ("a.json", path.read_bytes())}, headers={"origin": ENGINE})
    assert reply.status_code == 400 and "import_logs" in reply.text
