"""Writes one line per action to each of the four logs, each in its own format."""
import csv
import io
import json
import os
import threading
import time
import unicodedata
from datetime import datetime, timezone

from . import config as c

FILES = ["auth.log", "file_audit.csv", "process.jsonl", "firewall.log"]
AUDIT_HEADER = "time,user,action,path"
_lock = threading.Lock()


def clean(text, limit=64):
    """Remove newlines, control and invisible characters so nobody can forge a log line."""
    kept = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))
    return kept.strip()[:limit] or "-"


def format_lines(e, seq, record_no):
    """Turn one action (a dict) into four log lines."""
    when = e["when"]  # timezone-aware
    ist, utc = when.astimezone(c.IST), when.astimezone(timezone.utc)
    where = f"{e['user']} from {e['src_ip']} port {e['src_port']}"
    message = {
        "login_ok": f"Accepted password for {where}",
        "login_failed": f"Failed password for {where}",
    }.get(e["action"], f"Authorized {e['action']} for {where}")

    row = io.StringIO()
    csv.writer(row, lineterminator="").writerow(
        [ist.isoformat(timespec="seconds"), e["user"], e["file_action"], e["path"]])

    return {
        "auth.log": f"{ist:%b} {ist.day:2d} {ist:%H:%M:%S} examportal portal[{e['portal_pid']}]: {message}",
        "file_audit.csv": row.getvalue(),
        "process.jsonl": json.dumps({
            "time": utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z",
            "record_no": record_no, "pid": e["pid"], "ppid": e["ppid"],
            "command": e["command"], "user": e["user"]}),
        "firewall.log": f"{int(when.timestamp()) + c.FIREWALL_CLOCK_ERROR_SECONDS} seq={seq} "
                        f"src={e['src_ip']}:{e['src_port']} dst={e['dst_ip']}:{e['dst_port']} bytes={e['bytes']}",
    }


def _append(path, line):
    """Open, append, close. Notepad may hold the file for a moment while saving, so retry briefly."""
    for attempt in range(10):
        try:
            with open(path, "a+b") as f:
                # If someone deleted the last newline in Notepad, do not glue two lines together
                if f.seek(0, os.SEEK_END) > 0:
                    f.seek(-1, os.SEEK_END)
                    if f.read(1) != b"\n":
                        f.write(b"\n")
                f.write(line.encode("utf-8") + b"\n")
            return
        except PermissionError:
            if attempt == 9:
                raise
            time.sleep(0.05)


def save_state(seq, record_no):
    tmp = c.STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"seq": seq, "record_no": record_no}))
    os.replace(tmp, c.STATE)


def write(event):
    """Log one live action. Numbers come from state.json, so deleting log lines never reuses a number."""
    with _lock:
        state = json.loads(c.STATE.read_text())
        event = {**event, "when": datetime.now(timezone.utc), "portal_pid": os.getpid()}
        for name, line in format_lines(event, state["seq"], state["record_no"]).items():
            _append(c.LIVE / name, line)
        save_state(state["seq"] + 1, state["record_no"] + 1)
