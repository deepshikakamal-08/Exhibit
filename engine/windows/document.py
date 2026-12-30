"""How a likely attack began, if its chain of programs starts with an Office program that started a command or script program.

Only links that chains.py found in the logs are used. The name of a document comes from the command line, without its folder.
"""
import re

from .. import config as c
from .chains import RUNS_SCRIPTS

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe", "msaccess.exe", "visio.exe"}
KINDS = r"\.(?:doc[xm]?|dot[xm]?|rtf|xls[xmb]?|xlt[xm]?|xlam|csv|pp[ts][xm]?|pot[xm]?|one|pub|mdb|accdb|vsdx?|msg|eml)"
PROGRAM = re.compile(r'^\s*(?:"[^"]*"|.*?\.exe\b)', re.IGNORECASE)
NAMED = re.compile(rf'"([^"]+{KINDS})"|((?:[a-z]:\\|\\\\)[^"<>|?*:]*?{KINDS})(?=\s|$)|([^\s"]+{KINDS})(?=\s|$)', re.IGNORECASE)


def named_in(line):
    """The file name of the first document in a command line, or None."""
    found = NAMED.search(PROGRAM.sub("", (line or "")[:c.WINDOWS_LINE_CHARS], count=1))
    return re.split(r"[\\/]", next(x for x in found.groups() if x))[-1] if found else None


def find(chain, removals):
    """(the Office program, the programs it started that lead to the attack), or None."""
    first = chain.programs[0]
    if first.name.lower() not in OFFICE:
        return None
    todo = [(r.burst.files[0].host, r.burst.files[0].guid) for r in removals if r.burst]
    todo += [p.key for p in chain.programs if p.start and p.start.verdict == "attack"]
    leads_there = set()
    while todo:
        key = todo.pop()
        if key in chain.before and key not in leads_there:
            leads_there.add(key)
            todo += chain.before[key]
    started = [p for p in chain.programs if p.start and p.parent == first.key and p.key in leads_there and p.name.lower() in RUNS_SCRIPTS]
    return (first, started) if started else None
