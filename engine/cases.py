"""Keeps each case: read-only originals with their SHA-256 on disk, and the result in the database (store.py)."""
import hashlib
import json
import re
import secrets
import sqlite3
import stat
import threading
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone

from . import config as c
from . import missing, search, store
from .analyse import CaseError, steps, steps_of_exports
from .models import iso
from .parsers import PARSERS, split_lines
from .parsers.windows import looks_like


def size_limit(data):
    """Only a file that starts with Windows events may be larger. data: the file or its start."""
    return c.WINDOWS_FILE_BYTES if looks_like(data) else c.MAX_FILE_BYTES


def read_upload(file):
    """Reads one byte more than allowed at most, so a file that is too large is noticed without reading it all."""
    data = file.read(c.MAX_FILE_BYTES + 1)
    if len(data) > c.MAX_FILE_BYTES and size_limit(data) > c.MAX_FILE_BYTES:
        data += file.read(c.WINDOWS_FILE_BYTES + 1 - len(data))
    return data


def create(files):
    """files: list of (name, bytes). Returns the finished case."""
    *_, (_, case) = create_steps(files)
    return case


def create_steps(files, short=False, most=None):
    """Hash first, analyse, then keep the originals and the result. Yields each finished step and its count, and last the case.
    short: only what the browser needs first. most: another size limit for one file, in bytes."""
    if not 1 <= len(files) <= c.MAX_FILES:
        raise CaseError(f"Send 1 to {c.MAX_FILES} files.")
    # The name is only a label. It is never used as a path
    files = [(re.split(r"[\\/]", name)[-1][:100] or f"file{i}", data) for i, (name, data) in enumerate(files, 1)]
    if len({name for name, _ in files}) != len(files):
        raise CaseError("Two files have the same name.")
    for _, data in files:
        limit = most or size_limit(data)
        if len(data) > limit:
            raise CaseError(f"A file is larger than {limit // 1024 ** 2} MB.")
    hashes = [hashlib.sha256(data).hexdigest() for _, data in files]
    now = datetime.now(timezone.utc)
    for step, value in steps(files, now, imported=bool(most)):
        if step != "result":
            yield step, value
    for (_, data), digest, report in zip(files, hashes, value["files"]):
        report.update(size=len(data), sha256=digest)
    case = {"id": secrets.token_hex(8), "created_utc": iso(now), **value}
    yield "case", _keep(case, files, short)


def create_from_exports(paths, computer=None, short=False):
    """Splunk exports, for the import command. They can be very large, so they are read as a stream and no copy is kept: only size and hash."""
    if not 1 <= len(paths) <= c.MAX_FILES:
        raise CaseError(f"Give 1 to {c.MAX_FILES} files.")
    if len({p.name for p in paths}) != len(paths):
        raise CaseError("Two files have the same name.")
    facts = [{"size": p.stat().st_size, "sha256": _hash(p), "not_copied": True} for p in paths]
    now = datetime.now(timezone.utc)
    for step, value in steps_of_exports(paths, computer):
        if step != "result":
            yield step, value
    if [p.stat().st_size for p in paths] != [f["size"] for f in facts]:
        raise CaseError("A file changed while it was read. Try again.")
    for report, fact in zip(value["files"], facts):
        report.update(fact)
    yield "case", _keep({"id": secrets.token_hex(8), "created_utc": iso(now), **value}, None, short)


# ---------- keeping a case ----------

# The last cases that could not be saved: id -> (a database in memory, why). They can be searched until the engine stops
_unsaved = {}
_one_at_a_time = threading.RLock()  # those databases are shared by all requests


def _keep(case, files, short):
    """Saves the case. A problem with the disk or the database never costs the analysis: it is said on the screen instead."""
    folder = c.CASES / case["id"]
    try:
        folder.mkdir(parents=True)
        for i, ((_, data), report) in enumerate(zip(files or (), case["files"]), 1):
            original = folder / f"original{i}.bin"
            original.write_bytes(data)
            original.chmod(stat.S_IREAD)
            report["stored_as"] = original.name
        with closing(store.open_file()) as db:
            store.save(db, case)  # last, so a case in the database always has its originals
        return report_case(case["id"], short)
    except (sqlite3.Error, OSError) as problem:
        _remove(folder)
        reason = f"{(problem.strerror if isinstance(problem, OSError) else None) or problem}"
    for report in case["files"]:
        report.pop("stored_as", None)
    with _one_at_a_time:
        db = store.open_memory()
        store.save(db, case)
        _unsaved[case["id"]] = (db, reason)
        while len(_unsaved) > c.UNSAVED_KEPT:
            _unsaved.pop(next(iter(_unsaved)))[0].close()
        return report_case(case["id"], short)


def _remove(folder):
    """The originals of a case that was not saved."""
    for path in folder.glob("original*.bin"):
        path.chmod(stat.S_IREAD | stat.S_IWRITE)
        path.unlink()
    if folder.is_dir():
        folder.rmdir()


@contextmanager
def _database(case_id):
    """The database that holds this case, or None if there is no such case."""
    with _one_at_a_time:
        if case_id in _unsaved:
            yield _unsaved[case_id][0]
            return
    if not re.fullmatch(r"[0-9a-f]{16}", case_id) or not (c.CASES / case_id).is_dir():
        yield None
        return
    with closing(store.open_file()) as db:
        if not store.find(db, case_id):
            _adopt(db, case_id)
        yield db if store.find(db, case_id) else None


def _adopt(db, case_id):
    """Cases made before there was a database are in a case.json. The first time one is opened, it moves into the database."""
    path = c.CASES / case_id / "case.json"
    if path.exists():
        try:
            store.save(db, json.loads(path.read_text(encoding="utf-8")))
        except (KeyError, ValueError):
            raise CaseError("This case was made by an older version of Exhibit A and cannot be opened.") from None


def report_case(case_id, short=False):
    """Load a case and hash the stored originals again. Returns None if there is no such case."""
    with _database(case_id) as db:
        case = db and store.load(db, case_id, short)
    if not case:
        return None
    unsaved = _unsaved.get(case_id)
    if short or unsaved:
        case.update(saved=not unsaved, not_saved_because=unsaved[1] if unsaved else "")
    for f in case["files"]:
        original = c.CASES / case_id / f["stored_as"] if "stored_as" in f else None
        f["sha256_now"] = _hash(original) if original and original.exists() else None
        f["hash_ok"] = f["sha256_now"] == f["sha256"]
    return case


def _hash(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def page(case_id, text, flagged, number):
    """One page of the lines that fit the search. None if there is no such case."""
    wanted = search.parse(text)
    with _database(case_id) as db:
        return db and store.page(db, case_id, wanted, flagged, number)


def lines(case_id, ids):
    with _database(case_id) as db:
        return db and store.lines(db, case_id, ids)


def gone_since(before, case_id):
    """The lines of an earlier case that this case does not have, with all the screen needs to draw them. None if a case is unknown."""
    runs = []
    for i in (before, case_id):
        with _database(i) as db:
            if not db:
                return None
            runs.append(store.whole(db, i))
    old, new = runs
    # Windows event files are not two states of one log, so there is nothing to compare
    found = [] if old["kind"] or new["kind"] else missing.compare(old, new)
    shown = found[:c.MISSING_LISTED]
    wanted, gap_ids = {x["action"] for x in shown}, {x["gap"] for x in shown}
    actions = [a for a in new["actions"] if a["id"] in wanted]
    gaps = [g for g in new["gaps"] if g["id"] in gap_ids or any(g["id"] in a["gaps"] for a in actions)]
    ids = {i for a in actions for i in a["events"]} | {i for g in gaps for i in (g["after_event"], g["before_event"], *g["evidence"][:c.FIRST_GAP_LINES]) if i}
    return {"total": len(found), "actions": actions, "gaps": gaps, "events": lines(case_id, sorted(ids)),
            "lines": [{"source": x["source"], "line": x["line"], "raw": x["raw"], "time_utc": store.shown_time(x["time"]), "action": x["action"], "gap": x["gap"]} for x in shown]}


def past():
    """The saved cases, newest first."""
    if not (c.CASES / c.DATABASE).exists():
        return {"cases": [], "total": 0}
    with closing(store.open_file()) as db:
        return store.listing(db)


def snapshot():
    """Copy the live logs. Read again if the portal wrote something in the middle."""
    names = [p.FILENAME for p in PARSERS]

    def sizes():
        return {n: ((s := (c.LIVE / n).stat()).st_size, s.st_mtime_ns) for n in names if (c.LIVE / n).exists()}

    for _ in range(20):
        before = sizes()
        files = [(n, (c.LIVE / n).read_bytes()) for n in before]
        time.sleep(0.1)
        if sizes() == before:
            if not files:
                raise CaseError("No live logs found.")
            return files
    raise CaseError("The live logs keep changing. Try again in a moment.")


def live_status():
    """Line count and newest event of each live log, for the start screen. Times are as the log itself shows them."""
    now, logs = datetime.now(timezone.utc), []
    for p in PARSERS:
        log = {"name": p.FILENAME, "source": p.SOURCE, "found": True, "lines": 0, "last_event_utc": None}
        logs.append(log)
        try:
            rows = [text for _, text, _ in split_lines((c.LIVE / p.FILENAME).read_bytes()) if text.strip()]
        except (FileNotFoundError, PermissionError):  # not created yet, or Notepad is saving it right now
            log["found"] = False
            continue
        log["lines"] = len(rows) - (p.SOURCE == "file" and rows[:1] == [",".join(p.HEADER)])
        for text in reversed(rows[-20:]):  # skip unreadable lines at the end
            try:
                fields = p.parse_line(text, now)
            except ValueError:
                continue
            if fields:
                log["last_event_utc"] = iso(fields["when"])
                break
    return {"logs": logs}
