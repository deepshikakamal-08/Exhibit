"""Logging that was switched off, cleared or moved. Administrators do all of it too, so it is only ever "needs review".

Two kinds of line count, and they are never mixed up:
  the change   Windows recorded that a setting changed or a log was cleared: Security 1102, 4657, 4719, System 104, 7040, Sysmon 13
  a command    a program was started to do it: Security 4688, Sysmon 1. That does not show that it worked
Changes that keep logging on are left alone: another size, a restart of the service, a group policy that sets the same thing again.
"""
from dataclasses import dataclass, field

from .. import config as c
from ..parsers.logging_changes import COMMAND_LOGGING, DISABLED_SERVICE, POLICY_OFF, POLICY_ON, base, command_of
from .links import Action, seconds
from .patterns import is_person


@dataclass
class Change:
    kind: str                                     # service | commands | policy | cleared | moved
    host: str
    things: dict = field(default_factory=dict)    # which log or which part of the policy -> its lines
    commands: list = field(default_factory=list)  # program starts
    user: str | None = None
    program: str | None = None

    @property
    def lines(self):
        return [e for x in self.things.values() for e in x]


def find(actions, events):
    """Marks and adds actions, and returns the changes in order of time."""
    owner = {e.id: a for a in actions for e in a.lines}
    starts = {}
    for a in actions:
        if a.kind == "program":
            for e in a.lines:
                starts.setdefault((e.host, e.pid), []).append(a)
    again = [e for e in events if e.logging and e.logging[0] == POLICY_ON]
    seen = []
    for e in events:
        what = e.logging or (command_of(e.program, e.object) if e.action == "run" else None)
        if not what or what[0] == POLICY_ON:
            continue
        if what[0] == POLICY_OFF and any(x.host == e.host and x.logging[1] == what[1] and 0 <= seconds(e, x) <= c.POLICY_AGAIN_S for x in again):
            continue  # a group policy that is applied again takes a setting away and puts it back
        seen.append((e, *what))

    changes, last = [], {}
    for e, kind, thing in seen:
        x = last.get((e.host, kind))
        if not x or seconds(x[1], e) > c.SAME_CHANGE_S:
            x = last[e.host, kind] = [Change(kind, e.host), e]
            changes.append(x[0])
        x[1] = e
        (x[0].commands if e.action == "run" else x[0].things.setdefault(thing, [])).append(e)
        if e.action == "run":
            x[0].things.setdefault(thing, [])
    new = []
    for x in changes:
        _who(x, starts)
        for e in [*x.lines, *x.commands]:
            e.score, e.reasons = max(e.score, c.POINTS_LOGGING), [*e.reasons, f"+{c.POINTS_LOGGING} Logging was switched off, cleared or moved, or a command to do so"]
            if a := owner.get(e.id):
                a.verdict = a.verdict or "review"
        if lines := x.lines:
            new.append(Action("logging", x.host, x.user, lines[0].when, lines, verdict="review", title=words(x)))
    actions += new
    actions.sort(key=lambda a: (a.when, a.first.line))
    return changes


def _who(x, starts):
    """The account and the program: from the command if there is one, else from the line of the change, else from the start of the program that made it."""
    lines = [*x.commands, *x.lines]
    for e in lines:
        begun = [a for a in starts.get((e.host, e.pid), ()) if seconds(a, e) >= -c.SAME_ACTION_S and
                 (base(a.first.program) or "").lower() == (base(e.program) or "").lower()] if e.pid is not None else []
        user = e.user or (begun[-1].user if begun else None)
        if user and (not x.user or is_person(user) and not is_person(x.user)):
            x.user = user
        x.program = x.program or base(e.program)


def aim(x):
    """What the command asks for, when no line shows that it happened."""
    names = [t for t in x.things if t]
    which = "" if not names else f"the {names[0]} log" if len(names) == 1 else f"{len(names):,} logs"
    return {DISABLED_SERVICE: "disable the Windows event log service", COMMAND_LOGGING: "stop logging the command lines of new programs", POLICY_OFF: "turn off parts of the audit policy",
            "cleared": f"clear {which or 'a log'}", "moved": f"move the file of {which or 'a log'}"}[x.kind]


def words(x):
    """What the lines show, without who and when."""
    names = [t for t, found in x.things.items() if found] or list(x.things)
    if x.kind == DISABLED_SERVICE:
        return "the Windows event log service was set to disabled"
    if x.kind == COMMAND_LOGGING:
        return "the command lines of new programs are no longer logged"
    if x.kind == POLICY_OFF:
        return f"the audit policy was turned off for {len(names):,} kind{'' if len(names) == 1 else 's'} of events"
    done = "cleared" if x.kind == "cleared" else "set to another file"
    return f"the {names[0]} log was {done}" if len(names) == 1 else f"{len(names):,} logs were {done}"
