"""Reads a search such as: user=staff07 log=login from="2026-12-29 18:00" to="2026-12-29 18:30"

It returns values only. store.py has a fixed piece of SQL for each word, so nothing typed here ever becomes SQL.
"""
import ipaddress
import re
from datetime import datetime, timedelta

from . import config as c

HELP = 'Write it like this: user=staff07 ip=192.168.1.27 log=login action=login_ok from="2026-12-29 18:00" to="2026-12-29 18:30"'
WORDS = ("user", "ip", "log", "action", "from", "to")
LOGS = {"auth": "auth", "login": "auth", "auth.log": "auth", "file": "file", "file_audit.csv": "file", "process": "process", "program": "process",
        "process.jsonl": "process", "network": "network", "firewall": "network", "firewall.log": "network"}
TIME = r"\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d(?::\d\d)?)?(?!\S)"
PART = re.compile(rf'\s*([A-Za-z_]+)=("[^"]*"|(?<=from=){TIME}|(?<=to=){TIME}|[^\s"]\S*)(?!\S)', re.I)


class SearchError(ValueError):
    """The message is safe to show."""


def parse(text):
    """Returns {word: value}. from and to are milliseconds since 1970, both included."""
    if len(text) > c.SEARCH_CHARS:
        raise SearchError(f"The search is too long. At most {c.SEARCH_CHARS} characters.")
    found, place = {}, 0
    while text[place:].strip():
        part = PART.match(text, place)
        if not part:
            rest = text[place:].split()[0]
            empty = re.fullmatch(r"(\w+)=", rest)
            raise SearchError(f"{empty[1]}= needs a value." if empty else f"This part was not understood: {_short(rest)}. {HELP}")
        word, value, place = part[1].lower(), part[2].strip('"').strip(), part.end()
        if word not in WORDS:
            raise SearchError(f"{_short(word)}= is not a search word. Use {', '.join(w + '=' for w in WORDS)}.")
        if word in found:
            raise SearchError(f"{word}= is there twice. Use it once.")
        if not value:
            raise SearchError(f"{word}= needs a value.")
        if value.count("*") > c.SEARCH_STARS:
            raise SearchError(f"Use at most {c.SEARCH_STARS} stars in one value.")
        found[word] = _time(word, value) if word in ("from", "to") else _address(value) if word == "ip" else value
    if "from" in found and "to" in found and found["from"] > found["to"]:
        raise SearchError("The time after from= is later than the time after to=.")
    return found


def _short(text):
    return text if len(text) <= 40 else text[:40] + "..."


def _address(value):
    if "*" in value:
        return value
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise SearchError(f"{_short(value)} is not an IP address. Example: ip=192.168.1.27 or ip=192.168.1.*") from None


def _time(word, value):
    """IST. to= includes the whole day, minute or second it names."""
    for form, length in (("%Y-%m-%d", timedelta(days=1)), ("%Y-%m-%d %H:%M", timedelta(minutes=1)), ("%Y-%m-%d %H:%M:%S", timedelta(seconds=1))):
        try:
            when = datetime.strptime(value.replace("T", " "), form).replace(tzinfo=c.LOCAL_ZONE)
            return int(when.timestamp()) * 1000 + (int(length.total_seconds()) * 1000 - 1 if word == "to" else 0)
        except (ValueError, OverflowError, OSError):
            continue
    raise SearchError(f'{_short(value)} is not a time. Example: {word}="2026-12-29 18:00", in IST.')
