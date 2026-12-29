"""Starts the real portal on a spare port with a temporary data folder and tests every action over HTTP."""
import csv
import http.cookiejar
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from portal import config, logs  # noqa: E402

PORT = 8123
URL = f"http://127.0.0.1:{PORT}"
END = "2026-12-29T18:00:00+05:30"
FILES = ["auth.log", "file_audit.csv", "process.jsonl", "firewall.log"]


def run(folder, *args):
    env = {**os.environ, "EXHIBIT_DATA": str(folder)}
    subprocess.run([sys.executable, "-m", *args], cwd=ROOT, env=env, check=True, capture_output=True)


def lines(folder, name):
    return (folder / "live" / name).read_text(encoding="utf-8").splitlines()


class Browser:
    """A tiny browser with its own cookies."""
    def __init__(self):
        self.open_url = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())).open

    def go(self, path, **form):
        data = urllib.parse.urlencode(form).encode() if form else None
        try:
            with self.open_url(URL + path, data, timeout=15) as r:
                return r.status, r.url, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.url, e.read()

    def login(self, password=config.WEAK_PASSWORD, user="staff07"):
        return self.go("/login", username=user, password=password)


@pytest.fixture(scope="module")
def data(tmp_path_factory):
    folder = tmp_path_factory.mktemp("portal")
    run(folder, "portal.reset")
    env = {**os.environ, "EXHIBIT_DATA": str(folder), "EXHIBIT_PORT": str(PORT)}
    server = subprocess.Popen([sys.executable, "-m", "portal"], cwd=ROOT, env=env, stdout=subprocess.PIPE)
    try:
        for _ in range(100):
            assert server.poll() is None, "portal stopped at startup"
            try:
                urllib.request.urlopen(URL, timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("portal did not start")
        yield folder
    finally:
        # venv python.exe on Windows starts a second python.exe, so stop the whole tree
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(server.pid)], capture_output=True)


@pytest.fixture
def new(data):
    """Returns a function giving the lines added to each log since the test began."""
    before = {n: len(lines(data, n)) for n in FILES}
    return lambda: {n: lines(data, n)[before[n]:] for n in FILES}


def test_failed_login(data, new):
    status, _, _ = Browser().login("wrong")
    added = new()
    assert status == 401 and [len(v) for v in added.values()] == [1, 1, 1, 1]
    assert "Failed password for staff07 from 127.0.0.1 port" in added["auth.log"][0]


def test_login_and_view(data, new):
    status, url, body = Browser().login()
    added = new()
    assert status == 200 and url.endswith("/marks") and b"Demo system, fake data" in body
    assert "Accepted password for staff07" in added["auth.log"][0]
    assert "Authorized view_marks for staff07" in added["auth.log"][1]


def test_formats_and_firewall_clock(data, new):
    Browser().login()
    added = new()
    auth, audit, proc, fire = (added[n][0] for n in FILES)
    assert re.match(r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d examportal portal\[\d+\]: ", auth)
    row = next(csv.reader([audit]))
    assert len(row) == 4 and row[0].endswith("+05:30")
    process = json.loads(proc)
    assert set(process) == {"time", "record_no", "pid", "ppid", "command", "user"} and process["time"].endswith("Z")
    epoch = int(re.match(r"(\d+) seq=\d+ src=127\.0\.0\.1:\d+ dst=127\.0\.0\.1:8123 bytes=\d+$", fire).group(1))
    true_time = datetime.fromisoformat(row[0]).timestamp()
    assert epoch - true_time == 420


def test_edit(data, new):
    b = Browser()
    b.login()
    status, _, body = b.go("/edit", student="STU012", subject="Maths", mark="99")
    assert status == 200 and b"STU012 Maths is now 99" in body
    rows = list(csv.DictReader((data / "marks.csv").open(encoding="utf-8")))
    assert next(r for r in rows if r["id"] == "STU012")["Maths"] == "99"
    edit, view = new()["file_audit.csv"][-2:]  # after saving, the phone goes back to the marks page
    assert edit.endswith("staff07,modify,data/marks.csv#STU012.Maths") and view.endswith("staff07,read,data/marks.csv")


def test_every_refresh_is_logged_in_all_four_logs(data, new):
    b = Browser()
    b.login()
    b.go("/edit", student="STU012", subject="Maths", mark="50")
    start = {n: len(v) for n, v in new().items()}
    for _ in range(3):  # quick refreshes, all within a second or two
        assert b.go("/marks")[0] == 200
    added = {n: v[start[n]:] for n, v in new().items()}
    assert [len(v) for v in added.values()] == [3, 3, 3, 3]
    assert all("Authorized view_marks for staff07" in line for line in added["auth.log"])
    assert all(line.endswith("staff07,read,data/marks.csv") for line in added["file_audit.csv"])
    assert all('"portal view_marks"' in line for line in added["process.jsonl"])


def test_the_phone_may_not_keep_a_copy_of_the_marks_page(data):
    b = Browser()
    b.login()
    with b.open_url(URL + "/marks") as r:
        assert r.headers["Cache-Control"] == "no-store"


def test_login_page_on_a_phone(data):
    assert config.HINT == "staff07, your password is ooty + this year. Change it soon!"
    assert config.WEAK_PASSWORD == f"ooty{datetime.now(config.IST).year}"
    page = Browser().go("/")[2].decode()
    assert config.HINT in page and "Show password" in page
    assert page.count('autocapitalize="none"') == page.count('autocorrect="off"') == 2
    # The user name stays after a mistake, as harmless text
    again = Browser().login("wrong", '"><script>x</script>')[2].decode()
    assert 'value="&#34;&gt;&lt;script&gt;x&lt;/script&gt;"' in again and "<script>x" not in again


def test_account_is_never_locked(data):
    b = Browser()
    assert all(b.login("wrong")[0] == 401 for _ in range(15))
    assert b.login()[1].endswith("/marks")


@pytest.mark.parametrize("mark", ["101", "-1", "abc", "", "\u0665"])
def test_bad_mark_is_refused(data, mark):
    b = Browser()
    b.login()
    before = (data / "marks.csv").read_bytes()
    assert b.go("/edit", student="STU012", subject="Maths", mark=mark)[0] == 400
    assert (data / "marks.csv").read_bytes() == before


def test_download_runs_a_real_process(data, new):
    b = Browser()
    b.login()
    portal_pid = json.loads(new()["process.jsonl"][0])["pid"]
    status, _, body = b.go("/download")
    record = json.loads(new()["process.jsonl"][-1])
    assert status == 200
    assert zipfile.ZipFile(io.BytesIO(body)).read("marks.csv") == (data / "marks.csv").read_bytes()
    assert record["pid"] != portal_pid and record["ppid"] == portal_pid and "zip_marks.py" in record["command"]


def test_pages_need_login(data, new):
    b = Browser()
    for path in ("/marks", "/download"):
        assert b.go(path)[1] == URL + "/"
    assert b.go("/edit", student="STU001", subject="Maths", mark="1")[1] == URL + "/"
    assert not any(new().values())


def test_log_lines_cannot_be_forged(data, new):
    Browser().login("x", "evil\r\nDec 29 10:00:00 fake\u2028line\x00\x85<b>hi</b>")
    added = new()
    assert [len(v) for v in added.values()] == [1, 1, 1, 1]
    assert "evilDec 29 10:00:00 fakeline<b>hi</b>" in added["auth.log"][0]


def test_clean_keeps_normal_text():
    assert logs.clean("staff07") == "staff07"
    assert logs.clean("\n\x00") == "-"
    assert len(logs.clean("a" * 500)) == 64


def test_edit_log_while_portal_runs(data):
    """Do what Notepad does: rewrite the file without its last lines and without a final newline."""
    Browser().login("wrong")
    path = data / "live" / "process.jsonl"
    old = path.read_bytes().splitlines()
    last_number = json.loads(old[-1])["record_no"]
    path.write_bytes(b"\r\n".join(old[:-1]))
    Browser().login("wrong")
    after = lines(data, "process.jsonl")
    assert len(after) == len(old)
    assert json.loads(after[-1])["record_no"] == last_number + 1  # the deleted number is not reused


def test_reset_while_portal_runs(data):
    b = Browser()
    b.login()
    b.go("/edit", student="STU001", subject="English", mark="0")
    run(data, "portal.seed", "--end", END)
    clean = (data / "marks.csv").read_bytes()
    b.go("/edit", student="STU001", subject="English", mark="1")
    assert (data / "marks.csv").read_bytes() != clean
    run(data, "portal.reset")
    assert (data / "marks.csv").read_bytes() == clean
    failures = json.loads((data / "truth/answer_key.json").read_text())["natural_failures"]
    assert len(failures) == 25  # 2% of 1,250 normal actions
    for n in FILES:
        expected = 1250 - sum(f["file"] == n for f in failures) + (n == "file_audit.csv")  # + header
        assert len(lines(data, n)) == expected
    state = json.loads((data / "state.json").read_text())
    assert state["seq"] != state["record_no"]
    b.go("/marks")
    assert json.loads(lines(data, "process.jsonl")[-1])["record_no"] == state["record_no"]
    assert f"seq={state['seq']} " in lines(data, "firewall.log")[-1]


def test_seed_is_repeatable_and_has_12_steps(tmp_path):
    for name in ("a", "b"):
        run(tmp_path / name, "portal.seed", "--attack", "--end", END)
    for n in FILES:
        assert (tmp_path / "a/live" / n).read_bytes() == (tmp_path / "b/live" / n).read_bytes()
    key = json.loads((tmp_path / "a/truth/answer_key.json").read_text())
    assert [s["step"] for s in key["attack_steps"]] == list(range(1, 13))
    for gone in key["attack_steps"][-1]["removed"]:
        assert gone["line"] not in lines(tmp_path / "a", gone["file"])
    # Nothing in the seed lies in the future
    last = datetime.fromisoformat(lines(tmp_path / "a", "file_audit.csv")[-1].split(",")[0])
    assert last <= datetime.fromisoformat(END)
    assert last > datetime.fromisoformat(END) - timedelta(days=1)
