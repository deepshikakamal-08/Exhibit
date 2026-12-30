"""Defence Mode for the ransomware finding: could there be an innocent explanation? Fixed rules, no AI.

It runs after the claims are finished and only reads them, so it can never change a claim, a label or the assessment. Four things are checked:
the folder the program ran from, what started it, whether an Office program is earlier in its chain, and whether its chain also removed the backups.
Nothing is ever "ruled out" here. Each of these explanations stays possible, because the logs show names of programs and files, not what they were for.
"""
import re

from ..defence import END, STATES
from ..models import in_words
from ..parsers.windows import base
from .chains import RUNS_SCRIPTS
from .document import OFFICE

TEMPORARY = re.compile(r"\\(?:temp|tmp|\$recycle\.bin)\\", re.IGNORECASE)
OWN_FOLDER = re.compile(r"^[a-z]:\\users\\", re.IGNORECASE)


def challenge(claims, removals, chains):
    """One entry for each ransomware finding. findings.py writes them in the order of the removals."""
    both = [r for r in removals if r.burst]
    return [{"claim": x.id, "explanations": _explanations(r, chains), "not_relevant": []} for x, r in zip((x for x in claims if x.topic == "ransom"), both)]


def _explanations(r, chains):
    first, start = r.burst.files[0], r.burst.start
    program = base(first.program) or "the program"
    before, chain = _came_from((first.host, first.guid), chains)
    commands = [e for a in r.actions for e in a.lines]
    same_chain = [e for e in commands if chain and e.guid and (e.host, e.guid) in chain.before]

    temporary = own = started = office = both = None  # (sentence, lines)
    if first.program and TEMPORARY.search(first.program):
        temporary = f"{program} ran from a folder for temporary files.", [first]
    elif first.program and OWN_FOLDER.search(first.program):
        own = f"{program} ran from a user's own folder. Backup software is usually installed for the whole computer.", [first]
    line = next((e for e in start.lines if e.parent), None) if start else None
    if line and base(line.parent).lower() in RUNS_SCRIPTS:
        started = f"It was started by {base(line.parent)}, a program that runs commands or scripts.", [line]
    if above := next((p for p in before if p.name.lower() in OFFICE), None):
        office = f"The Office program {above.name} is earlier in its chain.", [above.start.first if above.start else above.named_in]
    if same_chain:
        both = "The commands that remove ways to restore files belong to the same chain of programs.", same_chain

    unknown = "" if start else f" The start of {program} is not in the logs."
    users = in_words(list(dict.fromkeys(a.user for a in r.actions if a.user))) or "the administrator of this computer"
    found = [
        _say("Backup software", [temporary, own, started, office], f"Backup software deletes old copies, and changes many files when it restores them.{unknown}", first,
             "Ask who runs the backups of this computer, and look in the backup program's own log for this time."),
        _say("File sync", [temporary, started, office, both and (f"{both[0]} A file sync has no need to remove them.", both[1])],
             f"The first run of a file sync changes many files, and somebody else may have removed the old copies.{unknown}", first,
             "Look at the history of the sync service, and open some of these files to see whether they can still be read."),
        _say("Admin cleaning old copies", [office, both and (f"{both[0]} An administrator's clean-up does not explain why that chain also changed user files.", both[1])],
             "An administrator may have removed old copies by hand, while another program changed the files.", commands[0],
             f"Ask {users} whether these commands were planned, and look for a record of the work.")]
    return sorted(found, key=lambda e: STATES.index(e["state"]))


def _came_from(key, chains):
    """The programs before this one, and its chain. ([], None) if it is in none."""
    chain = next((x for x in chains if key in x.before), None)
    seen, todo = set(), list(chain.before[key]) if chain else []
    while todo:
        k = todo.pop()
        if k not in seen:
            seen.add(k)
            todo += chain.before.get(k, ())
    return [p for p in chain.programs if p.key in seen and p.key != key] if chain else [], chain


def _say(name, against, otherwise, line, settle):
    against = [x for x in against if x]
    state = "weakened" if against else "fits"
    lines = [e for _, group in against for e in group] or [line]
    return {"name": name, "state": state, "why": (" ".join(text for text, _ in against) or otherwise) + END[state], "evidence": list(dict.fromkeys(e.id for e in lines)), "settle": settle}
