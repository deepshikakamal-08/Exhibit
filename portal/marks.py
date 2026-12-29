"""Fake marks and fake user storage."""
import csv
import hashlib
import hmac
import json
import os
import secrets
import threading

from . import config as c

_lock = threading.Lock()


def read_marks():
    with open(c.MARKS, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_marks(rows):
    tmp = c.MARKS.with_suffix(".tmp")
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, ["id", "name", *c.SUBJECTS])
        writer.writeheader()
        writer.writerows(rows)
    os.replace(tmp, c.MARKS)


def set_mark(student, subject, mark):
    with _lock:
        rows = read_marks()
        next(r for r in rows if r["id"] == student)[subject] = mark
        write_marks(rows)


def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8", "replace"), bytes.fromhex(salt), 100_000).hex()


def write_users():
    salt = secrets.token_hex(16)
    c.USERS.write_text(json.dumps({c.WEAK_USER: {"salt": salt, "hash": _hash(c.WEAK_PASSWORD, salt)}}))


def password_ok(user, password):
    entry = json.loads(c.USERS.read_text()).get(user)
    return bool(entry) and hmac.compare_digest(_hash(password, entry["salt"]), entry["hash"])
