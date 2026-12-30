"""Joins programs into one chain, and lists it as simple steps. Two links count, and both are written in the logs:

  started by   Sysmon gives every program its own ID (ProcessGuid) and writes the ID of the program that started it. Unlike a process number it is not used again.
  same file    one program wrote a file (Sysmon event 11), and later that same file is run, as a program or as the script of a program that runs scripts.

A chain begins at programs that another rule already marked, goes back to where they came from, and shows what the marked ones started.
Where no link is written, the step says "Link not recorded". Nothing is joined by time, account or process number.
"""
import re
from collections import defaultdict
from dataclasses import dataclass, field

from .. import config as c
from ..claims import count
from ..models import in_words, iso
from ..parsers.windows import base
from .links import logged

# Windows and the desktop start nearly everything, so having one of them in common links nothing. If an ordinary program started them, they are followed
STARTS_EVERYTHING = {"explorer.exe", "userinit.exe", "winlogon.exe", "wininit.exe", "services.exe", "svchost.exe", "smss.exe", "csrss.exe", "taskeng.exe", "taskhostw.exe",
                     "sihost.exe", "runtimebroker.exe", "system"}
RUNS_SCRIPTS = {"wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "python.exe", "java.exe"}
WINDOW = "conhost.exe"  # the window of a console program. It says nothing of its own
WORDS = re.compile(r'"([^"]+)"|(\S+)')


@dataclass
class Program:
    key: tuple                     # computer and ID
    name: str
    start: object = None           # the action. None: its start is not in the logs, only another line names it
    parent: tuple | None = None
    parent_name: str | None = None
    wrote_it: object = None        # the line about the file it runs
    named_in: object = None        # for a program without a start: the line that names it


@dataclass
class Chain:
    host: str
    programs: list                 # in time order, at most CHAIN_STEPS
    left_out: int
    before: dict = field(default_factory=dict)  # key -> the keys it was started or written by
    did: dict = field(default_factory=dict)     # key -> [(text, lines)]


def find(actions, events, hits, patterns):
    """events: every line, also those that only a Sigma rule reads. Returns the chains, the longest first."""
    known, written = {}, defaultdict(list)
    for a in actions:
        if a.kind == "program":
            for e in a.lines:
                if e.guid:
                    known.setdefault((e.host, e.guid), Program((e.host, e.guid), (base(e.program) or "unknown program"), a, (e.host, e.parent_guid) if e.parent_guid else None, base(e.parent)))
    for e in events:
        if e.event_id == 11 and e.guid and e.object:
            written[e.host, e.object.lower()].append(e)
    marked = {(e.host, e.guid) for e in events if e.guid and e.score}
    if not marked:
        return []
    for p in list(known.values()):
        p.wrote_it = _writer(p, written)
        for key, name, line in ((p.parent, p.parent_name, p.start.first), (p.wrote_it and (p.wrote_it.host, p.wrote_it.guid), p.wrote_it and base(p.wrote_it.program), p.wrote_it)):
            if key and key not in known:
                known[key] = Program(key, name or "unknown program", named_in=line)

    def before(key):
        p = known[key]
        near = [p.parent, p.wrote_it and (p.wrote_it.host, p.wrote_it.guid)]
        return [k for k in dict.fromkeys(near) if k and k != key and _is_followed(k, known)]

    after = defaultdict(list)
    for key in known:
        for k in before(key):
            after[k].append(key)
    wanted, todo = set(), [k for k in marked if k in known]
    while todo:
        key = todo.pop()
        if key not in wanted:
            wanted.add(key)
            todo += before(key)
    wanted |= {k for m in marked if m in known and _is_followed(m, known) for k in after[m] if known[k].name.lower() != WINDOW}

    found, seen = [], set()
    for first in sorted(wanted):
        group, todo = [], [first]
        while todo:
            key = todo.pop()
            if key not in seen:
                seen.add(key)
                group.append(key)
                todo += [k for k in (*before(key), *after[key]) if k in wanted]
        if len(group) > 1 and any(known[k].start for k in group):
            found.append(_cut(group, known, marked, before, after))
    found.sort(key=lambda x: (-len(x.programs) - x.left_out, x.host, x.programs[0].key))
    _what_they_did(found[:c.CHAINS], events, hits, patterns)
    return found[:c.CHAINS]


def _writer(p, written):
    """The last line that wrote the file this program runs, if that was before the start."""
    e = next(x for x in p.start.lines if x.guid == p.key[1])
    files = [e.program or ""]
    if (base(e.program) or "").lower() in RUNS_SCRIPTS:
        files += [a or b for a, b in WORDS.findall((e.object or "")[:c.WINDOWS_LINE_CHARS])]
    lines = [w for f in files for w in written.get((e.host, f.lower()), ()) if w.when <= e.when and w.guid != e.guid]
    return max(lines, key=lambda w: w.when, default=None)


def _is_followed(key, known):
    seen = set()
    while key in known and key not in seen:
        seen.add(key)
        if known[key].name.lower() not in STARTS_EVERYTHING:
            return True
        key = known[key].parent
    return False


def _when(p):
    """A program without a start comes just before the first line that names it."""
    return (p.start.when, 1) if p.start else (p.named_in.when, 0)


def _cut(group, known, marked, before, after):
    """At most CHAIN_STEPS programs. Those that no rule marked and that lead to nothing go first."""
    order = sorted((known[k] for k in group), key=lambda p: (_when(p), p.key))
    leads_on = {k for k in group for k in before(k)}
    ranked = sorted(order, key=lambda p: (p.key not in marked, p.key not in leads_on))
    kept = {p.key for p in ranked[:c.CHAIN_STEPS]}
    chain = Chain(group[0][0], [p for p in order if p.key in kept], len(group) - len(kept))
    chain.before = {k: [b for b in before(k) if b in kept] for k in kept}
    return chain


def _what_they_did(chains, events, hits, patterns):
    lines = {p.key: defaultdict(list) for x in chains for p in x.programs}
    titles = defaultdict(dict)
    for e in events:
        own = lines.get((e.host, e.guid)) if e.guid else None
        if own is None:
            continue
        for rule in hits.get(e.id, ()):
            titles[e.host, e.guid].setdefault(rule.title, []).append(e)
        kind = "connections" if e.source == "network" and e.dst_ip else {11: "created", 2: "retimed", 23: "deleted", 26: "deleted"}.get(e.event_id)
        if kind:
            own[kind].append(e)
    bursts = {(p.files[0].host, p.files[0].guid): p.files for p in patterns if p.kind == "files" and p.files[0].guid}
    for x in chains:
        for p in x.programs:
            own, did = lines[p.key], []
            if files := bursts.get(p.key):
                did.append((f"Changed {len(files):,} user files in a short time", files))
            for title, found in titles[p.key].items():
                did.append((f'Matches the Sigma rule "{title}"', found))
            if found := own["connections"]:
                to = list(dict.fromkeys(e.dst_ip for e in found))
                did.append((f"Opened {len(found):,} connection{'' if len(found) == 1 else 's'} to "
                            f"{in_words(to) if len(to) <= 3 else f'{len(to):,} addresses'}", found))
            for kind, text in (("created", "Created {}"), ("deleted", "Deleted {}"), ("retimed", "Changed the creation time of {}")):
                if (found := own[kind]) and not (kind == "retimed" and files):
                    did.append((text.format(count(len({(e.object or "").lower() for e in found}), "file")), found))
            x.did[p.key] = did


def show(chains, short):
    """The chains for the screen. A step's number is its place in time, and `from` holds the steps it came from."""
    result = []
    for n, x in enumerate(chains, 1):
        place = {p.key: i for i, p in enumerate(x.programs, 1)}
        steps = []
        for i, p in enumerate(x.programs, 1):
            came_from = sorted(place[k] for k in x.before[p.key])
            steps.append({"step": i, "time_utc": iso(logged(p.start)) if p.start else None, "program": p.name, "user": p.start.user if p.start else None,
                          "event": next(e.id for e in p.start.lines if e.guid == p.key[1]) if p.start else None, "from": came_from, "link": _link(p, x, place),
                          "did": [{"text": text, "events": [e.id for e in lines[:c.MANY_LISTED]]} for text, lines in x.did[p.key]]})
        result.append({"id": f"chain-{n}", "host": short[x.host], "steps": steps, "left_out": x.left_out})
    return result


def _link(p, chain, place):
    if not p.start:
        return "Link not recorded: the start of this program is not in the logs, only another line names it."
    said = []
    if p.parent in chain.before[p.key]:
        said.append(f"Started by step {place[p.parent]}.")
    elif p.parent == p.key or not p.parent:
        said.append("Link not recorded: the line does not say which program started it.")
    elif (p.parent_name or "").lower() in STARTS_EVERYTHING:
        said.append(f"Started by {p.parent_name}, which starts many programs. Not followed further.")
    else:
        said.append(f"Started by {p.parent_name or 'an unknown program'}, which is not listed here.")
    writer = p.wrote_it and (p.wrote_it.host, p.wrote_it.guid)
    if writer in chain.before[p.key]:
        said.append(f"Runs the file that step {place[writer]} wrote.")
    elif writer:
        said.append(f"Runs a file that {base(p.wrote_it.program) or 'an unknown program'} wrote.")
    return " ".join(said)
