"""Keeps finished cases in one SQLite file. It stores what the engine found and decides nothing.

A case is written in one transaction, so a case that was stopped half way does not exist.
Every value goes into SQL as a parameter. The only text put together here comes from the fixed lists in this file.
"""
import json
import sqlite3
import zlib
from datetime import datetime, timedelta, timezone
from time import monotonic, sleep

from . import brief
from . import config as c
from .models import iso
from .search import LOGS, SearchError

VERSION = 1
# Fields of an event that have their own column. time_utc is kept as whole milliseconds, and reasons as JSON
FIELDS = ("id", "source", "log", "host", "user", "raw_time", "clock_fix_s", "record_no", "action", "object", "src_ip", "dst_ip", "port", "pid", "ppid",
          "score", "file", "line", "raw")
KNOWN = {*FIELDS, "time_utc", "reasons"}
SCHEMA = f"""
CREATE TABLE cases (case_no INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, created_utc TEXT NOT NULL, kind TEXT, names TEXT NOT NULL,
    verdict TEXT NOT NULL, lines INTEGER NOT NULL, findings INTEGER NOT NULL, short TEXT NOT NULL, actions BLOB NOT NULL);
CREATE TABLE files (case_no INTEGER NOT NULL REFERENCES cases, n INTEGER NOT NULL, name TEXT, source TEXT, size INTEGER, sha256 TEXT, stored_as TEXT,
    details TEXT NOT NULL, PRIMARY KEY (case_no, n));
CREATE TABLE claims (case_no INTEGER NOT NULL REFERENCES cases, n INTEGER NOT NULL, id TEXT, stage TEXT, status TEXT, topic TEXT, text TEXT,
    details TEXT NOT NULL, PRIMARY KEY (case_no, n));
CREATE TABLE gaps (case_no INTEGER NOT NULL REFERENCES cases, n INTEGER NOT NULL, id TEXT, source TEXT, kind TEXT, missing_count INTEGER,
    sent_first INTEGER NOT NULL, details TEXT NOT NULL, PRIMARY KEY (case_no, n));
CREATE TABLE events (case_no INTEGER NOT NULL REFERENCES cases, position INTEGER NOT NULL, time INTEGER NOT NULL, sent_first INTEGER NOT NULL,
    flagged INTEGER NOT NULL, reasons TEXT, more TEXT, {', '.join(f'"{f}"' for f in FIELDS)});
CREATE UNIQUE INDEX events_position ON events (case_no, position);
CREATE INDEX events_id ON events (case_no, id);
CREATE INDEX events_time ON events (case_no, time);
CREATE INDEX events_user ON events (case_no, user COLLATE NOCASE, position);
CREATE INDEX events_src_ip ON events (case_no, src_ip, position);
CREATE INDEX events_dst_ip ON events (case_no, dst_ip, position);
CREATE INDEX events_log ON events (case_no, source, position);
CREATE INDEX events_action ON events (case_no, action COLLATE NOCASE, position);
CREATE INDEX events_sent_first ON events (case_no, position) WHERE sent_first = 1;
CREATE INDEX events_flagged ON events (case_no, position) WHERE flagged = 1
"""
COLUMNS = ", ".join(f'"{f}"' for f in ("time", "reasons", "more", *FIELDS))
START = datetime(1970, 1, 1, tzinfo=timezone.utc)


def open_file():
    """Opens the database file, and makes its tables the first time."""
    c.CASES.mkdir(parents=True, exist_ok=True)
    give_up = monotonic() + c.DATABASE_WAIT_S
    while True:
        try:
            return _prepare(sqlite3.connect(c.CASES / c.DATABASE, timeout=c.DATABASE_WAIT_S, isolation_level=None))
        except sqlite3.OperationalError as problem:
            # SQLite does not wait by itself when several programs or requests make a new file at the same moment
            if problem.sqlite_errorcode & 0xFF != sqlite3.SQLITE_BUSY or monotonic() > give_up:
                raise
            sleep(0.02)


def open_memory():
    """A database without a file, for a case that could not be saved. It is gone when the engine stops."""
    return _prepare(sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False))


def _prepare(db):
    try:
        if _version(db) == 0:
            db.execute("PRAGMA journal_mode = WAL")  # a case can be read while another one is written
            db.execute("BEGIN IMMEDIATE")
            if _version(db) == 0:  # nobody else made the tables meanwhile
                for statement in SCHEMA.split(";"):
                    db.execute(statement)
                db.execute(f"PRAGMA user_version = {VERSION:d}")
            db.execute("COMMIT")
        if _version(db) != VERSION:
            raise sqlite3.DatabaseError("the database was made by another version of Exhibit A")
        db.execute("PRAGMA foreign_keys = ON")
        return db
    except BaseException:
        db.close()
        raise


def _version(db):
    return db.execute("PRAGMA user_version").fetchone()[0]


# ---------- writing ----------

def save(db, case):
    """All or nothing."""
    first, first_gaps, flagged, short = brief.choose(case)
    db.execute("BEGIN IMMEDIATE")
    try:
        read = sum(f["events"] + len(f.get("bad_lines", [])) + f.get("other_events", 0) + f.get("copies", 0) for f in case["files"])
        no = db.execute("INSERT INTO cases (id, created_utc, kind, names, verdict, lines, findings, short, actions) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (case["id"], case["created_utc"], case.get("kind"), json.dumps([f["name"] for f in case["files"]]), case["assessment"]["verdict"],
                         read, len(case["claims"]), json.dumps(short), zlib.compress(json.dumps(case["actions"]).encode(), 1))).lastrowid
        db.executemany("INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            (no, n, _plain(f["name"]), f["source"], f["size"], f["sha256"], f.get("stored_as"), json.dumps(f)) for n, f in enumerate(case["files"])))
        db.executemany("INSERT INTO claims VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            (no, n, x["id"], x["stage"], x["status"], x["topic"], _plain(x["text"]), json.dumps(x)) for n, x in enumerate(case["claims"])))
        db.executemany("INSERT INTO gaps VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            (no, n, g["id"], g["source"], g["kind"], _plain(g["missing_count"]), g["id"] in first_gaps, json.dumps(g)) for n, g in enumerate(case["gaps"])))
        db.executemany(f"INSERT INTO events (case_no, position, sent_first, flagged, {COLUMNS}) VALUES (?, ?, ?, ?{', ?' * (3 + len(FIELDS))})", (
            (no, n, e["id"] in first, e["id"] in flagged, *_row(e)) for n, e in enumerate(case["events"])))
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def _plain(value):
    """What SQLite can hold. Logs are untrusted: a number can be too long, and a text can hold half a character."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, int) and not -2 ** 63 <= value < 2 ** 63:
        return str(value)
    return value


def _row(e):
    values = [e.get(f) for f in FIELDS]
    plain = [_plain(v) for v in values]
    more = {f: v for f, v, p in zip(FIELDS, values, plain) if v != p}  # the exact value, for the few that had to change
    more |= {f: v for f, v in e.items() if f not in KNOWN}  # Windows events have some fields of their own
    return brief.millis(e["time_utc"]), json.dumps(e["reasons"]) if e["reasons"] else None, json.dumps(more) if more else None, *plain


# ---------- reading ----------

def shown_time(time):
    return iso(START + timedelta(milliseconds=time))


def _event(row, windows):
    time, reasons, more, *values = row
    e = dict(zip(FIELDS, values))
    if not windows:
        del e["log"]
    e["time_utc"] = shown_time(time)
    e["reasons"] = json.loads(reasons) if reasons else []
    return {**e, **json.loads(more)} if more else e


def find(db, case_id):
    """(case_no, kind) of a finished case, or None."""
    return db.execute("SELECT case_no, kind FROM cases WHERE id = ?", (case_id,)).fetchone()


def load(db, case_id, short):
    """The case as the engine returned it, or with short=True only what the browser needs first."""
    found = db.execute("SELECT case_no, created_utc, kind, short, actions FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not found:
        return None
    no, created, kind, first, actions = found

    def details(table, only=""):
        return [json.loads(x) for (x,) in db.execute(f"SELECT details FROM {table} WHERE case_no = ? {only} ORDER BY n", (no,))]
    case = {"id": case_id, "created_utc": created, **json.loads(first), "files": details("files"), "claims": details("claims"),
            "gaps": details("gaps", "AND sent_first = 1" if short else "")}
    case["events"] = [_event(r, kind) for r in db.execute(
        f"SELECT {COLUMNS} FROM events WHERE case_no = ? {'AND sent_first = 1' if short else ''} ORDER BY position", (no,))]
    if short:
        for f in case["files"]:
            f["bad_lines_total"] = len(f["bad_lines"])
            f["bad_lines"] = f["bad_lines"][:c.FIRST_BAD_LINES]
    else:
        for extra in ("marks", "counts", "known"):
            del case[extra]
        case["actions"] = json.loads(zlib.decompress(actions))
    return case


def listing(db):
    """The newest cases, and how many there are in all."""
    rows = db.execute("SELECT id, created_utc, kind, names, verdict, lines, findings FROM cases ORDER BY case_no DESC LIMIT ?", (c.CASES_LISTED,))
    cases = [{**dict(zip(("id", "created_utc", "kind", "names", "verdict", "lines", "findings"), r)), "names": json.loads(r[3])} for r in rows]
    return {"cases": cases, "total": db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]}


def whole(db, case_id):
    """What missing.py compares: all lines in the order of their file, unreadable ones too, with the actions and gaps."""
    no, created, kind, actions = db.execute("SELECT case_no, created_utc, kind, actions FROM cases WHERE id = ?", (case_id,)).fetchone()
    names = ("id", "source", "line", "record_no", "time", "raw")
    found = [dict(zip(names, r)) for r in db.execute("SELECT id, source, line, record_no, time, raw FROM events WHERE case_no = ?", (no,))]
    for f in map(json.loads, (x for (x,) in db.execute("SELECT details FROM files WHERE case_no = ?", (no,)))):
        found += [dict(zip(names, (None, f["source"], b["line"], None, None, _plain(b["raw"])))) for b in f["bad_lines"]]
    return {"created_utc": created, "kind": kind, "lines": sorted(found, key=lambda x: (x["source"], x["line"])),
            "actions": json.loads(zlib.decompress(actions)),
            "gaps": [json.loads(x) for (x,) in db.execute("SELECT details FROM gaps WHERE case_no = ? ORDER BY n", (no,))]}


def lines(db, case_id, ids):
    """Some lines by their id."""
    no, kind = find(db, case_id)
    rows = db.execute(f"SELECT {COLUMNS} FROM events WHERE case_no = ? AND id IN (SELECT value FROM json_each(?)) ORDER BY position", (no, json.dumps(ids)))
    return [_event(r, kind) for r in rows]


# One fixed condition for each search word
SAME = {"user": "user = ? COLLATE NOCASE", "action": "action = ? COLLATE NOCASE", "ip": "(src_ip = ? OR dst_ip = ?)", "log": "source = ?"}
LIKE = {"user": r"user LIKE ? ESCAPE '\'", "action": r"action LIKE ? ESCAPE '\'", "ip": r"(src_ip LIKE ? ESCAPE '\' OR dst_ip LIKE ? ESCAPE '\')",
        "log": r"log LIKE ? ESCAPE '\'"}


def page(db, case_id, wanted, flagged, number):
    """One page of lines in time order. wanted: from search.parse()."""
    no, kind = find(db, case_id)
    where, values = ["case_no = ?"], [no]
    # Lines are numbered in time order, so a time range is a range of positions
    low, high = 0, db.execute("SELECT COALESCE(MAX(position), -1) FROM events WHERE case_no = ?", (no,)).fetchone()[0]
    if "from" in wanted:
        found = db.execute("SELECT position FROM events WHERE case_no = ? AND time >= ? ORDER BY time, position LIMIT 1", (no, wanted["from"])).fetchone()
        low = found[0] if found else high + 1
    if "to" in wanted:
        found = db.execute("SELECT position FROM events WHERE case_no = ? AND time > ? ORDER BY time, position LIMIT 1", (no, wanted["to"])).fetchone()
        high = found[0] - 1 if found else high
    if flagged:
        where.append("flagged = 1")
    for word in ("user", "action", "ip", "log"):
        if word not in wanted:
            continue
        value, sql = _plain(wanted[word]), SAME[word]
        if word == "log" and value.lower() in LOGS:
            value = LOGS[value.lower()]
        elif word == "log" and not kind:
            raise SearchError("There is no log with this name. Use log=login, log=file, log=program or log=firewall.")
        elif word == "log" or "*" in value:
            sql = LIKE[word]
            value = value.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_").replace("*", "%")
            value = f"%{value}%" if word == "log" else value
        where.append(sql)
        values += [value] * sql.count("?")

    if len(where) == 1:  # no condition but the time: count by subtraction, and go straight to the page
        total = max(0, high - low + 1)
        low += number * c.PAGE
        skip = 0
    else:
        total = db.execute(f"SELECT COUNT(*) FROM events WHERE {' AND '.join(where)} AND position BETWEEN ? AND ?", (*values, low, high)).fetchone()[0]
        skip = number * c.PAGE
    rows = db.execute(f"SELECT {COLUMNS} FROM events WHERE {' AND '.join(where)} AND position BETWEEN ? AND ? ORDER BY position LIMIT ? OFFSET ?",
                      (*values, low, high, c.PAGE, skip))
    return {"events": [_event(r, kind) for r in rows], "total": total, "page": number, "pages": -(-total // c.PAGE), "size": c.PAGE}


