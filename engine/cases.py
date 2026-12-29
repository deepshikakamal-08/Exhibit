"""Stores each case: read-only originals, their SHA-256, and the result."""
import hashlib
import json
import re
import secrets
import stat
import time
from datetime import datetime, timezone

from . import config as c
from .analyse import CaseError, analyse
from .models import iso
from .parsers import PARSERS


def create(files):
    """files: list of (name, bytes). Hash first, keep the original, then analyse."""
    if not 1 <= len(files) <= c.MAX_FILES:
        raise CaseError(f"Send 1 to {c.MAX_FILES} files.")
    # The name is only a label. It is never used as a path
    files = [(re.split(r"[\\/]", name)[-1][:100] or f"file{i}", data) for i, (name, data) in enumerate(files, 1)]
    if len({name for name, _ in files}) != len(files):
        raise CaseError("Two files have the same name.")
    if any(len(data) > c.MAX_FILE_BYTES for _, data in files):
        raise CaseError("A file is larger than 20 MB.")
    hashes = [hashlib.sha256(data).hexdigest() for _, data in files]
    now = datetime.now(timezone.utc)
    result = analyse(files, now)

    case_id = secrets.token_hex(8)
    folder = c.CASES / case_id
    folder.mkdir(parents=True)
    for i, ((_, data), digest, report) in enumerate(zip(files, hashes, result["files"]), 1):
        original = folder / f"original{i}.bin"
        original.write_bytes(data)
        original.chmod(stat.S_IREAD)
        report.update(size=len(data), sha256=digest, stored_as=original.name)
    case = {"id": case_id, "created_utc": iso(now), **result}
    (folder / "case.json").write_text(json.dumps(case), encoding="utf-8")
    return report_case(case_id)


def report_case(case_id):
    """Load a case and hash the stored originals again. Returns None if there is no such case."""
    path = c.CASES / case_id / "case.json"
    if not re.fullmatch(r"[0-9a-f]{16}", case_id) or not path.exists():
        return None
    case = json.loads(path.read_text(encoding="utf-8"))
    for f in case["files"]:
        original = path.parent / f["stored_as"]
        f["sha256_now"] = hashlib.sha256(original.read_bytes()).hexdigest() if original.exists() else None
        f["hash_ok"] = f["sha256_now"] == f["sha256"]
    return case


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
