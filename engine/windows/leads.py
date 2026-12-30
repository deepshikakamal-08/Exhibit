"""Lines that match a public Sigma rule. A match is a lead for a person, never proof, so on its own it only ever asks for a review.

Repeats become one lead: the same rule, on the same computer, by the same account. Each lead is linked, where the numbers allow it,
to the program that did it (process number) and to the login it was done in (session number, or account and time only).
"""
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from time import monotonic

from .. import config as c
from ..claims import count
from ..parsers.windows import base
from . import sigma, weaker
from .links import Action, seconds
from .patterns import account, is_person


@lru_cache(maxsize=1)
def library():
    return sigma.load()


class Checker:
    """Given to the parser, which shows it every line once. Remembers the rules that each line matches."""

    def __init__(self, seconds=None):
        self.library, self.start, self.hits, self.unchecked = library(), monotonic(), {}, 0
        self.seconds = c.SIGMA_SECONDS if seconds is None else seconds
        self.weaker = weaker.Checker(seconds)

    def __call__(self, number, channel, kind, row):
        self.weaker(number, channel, kind, row)
        return self._main(number, channel, kind, row)

    def _main(self, number, channel, kind, row):
        """None: no rule asks for this kind. Else whether the line matches."""
        plain, renamed = self.library.for_kind(channel, kind)
        if not plain and not renamed:
            return None
        if monotonic() - self.start - self.weaker.spent >= self.seconds:
            self.unchecked += 1
            return None
        found = self.library.find(channel, kind, row)
        if found:
            self.hits[f"win-{number}"] = found
        # Rules that only search for words in any log do not make a kind of line a checked one
        return bool(found) or (False if any(not r.any_log for r in (*plain, *renamed)) else None)


@dataclass
class Lead:
    rule: object
    host: str
    user: str | None
    items: list = field(default_factory=list)     # one list of lines for each thing that matched
    starts: int = 0                               # how many of them are program starts
    programs: dict = field(default_factory=dict)  # linked by process number: id -> action
    logins: dict = field(default_factory=dict)    # linked by session number
    guessed: dict = field(default_factory=dict)   # linked by account and time only

    @property
    def when(self):
        return self.items[0][0].when


def find(actions, events, others, hits):
    """events: lines the engine reads itself. others: matching lines of kinds that nothing else reads. Marks the actions, adds one for each other line,
    and returns (leads, the most serious first and only up to the limit, how many were left out)."""
    owner = {e.id: a for a in actions for e in a.lines}
    alone = {e.id: Action("rule", e.host, e.user, e.when, [e]) for e in others}
    programs, logins, sessions = defaultdict(list), defaultdict(list), {}
    for a in actions:
        if a.kind == "program":
            for pid in {e.pid for e in a.lines if e.pid is not None}:
                programs[a.host, pid].append(a)
        elif a.kind == "login" and a.login_result == "login_ok":
            logins[a.host, account(a.user)].append(a)
            for s in {a.first.session, a.first.other_session} - {None}:
                sessions.setdefault((a.host, s), a)

    def program_of(e):
        near = [a for a in programs[e.host, e.pid] if seconds(a, e) >= -c.SAME_ACTION_S and
                (not e.program or (base(e.program) or "").lower() == (base(a.first.program) or "").lower())]
        return near[-1] if near else None

    leads, seen = {}, {}
    lines = [e for e in events if e.id in hits] + others  # also lines that belong to no action, such as a lone connection
    for e in sorted(lines, key=lambda e: (e.when, e.line)):
        own = owner.get(e.id)
        start = own if own and own.kind == "program" else None
        program = start or program_of(e)
        user = (own and own.user) or e.user or (program and program.user)
        for rule in hits[e.id]:
            lead = leads.setdefault((rule.id, e.host, account(user)), Lead(rule, e.host, user))
            thing = (id(lead), id(own) if own else e.id)
            if thing in seen:
                seen[thing].append(e)  # the other log about the same action
                continue
            seen[thing] = [e]
            lead.items.append(seen[thing])
            lead.starts += bool(start)
            if program and not start:
                lead.programs[id(program)] = program
            login = next((sessions[e.host, s] for s in (e.session, *(x.session for x in program.lines if program)) if (e.host, s) in sessions), None) \
                if program else sessions.get((e.host, e.session))
            if login and seconds(login, e) >= -c.SAME_ACTION_S:
                lead.logins[id(login)] = login
            elif is_person(user):
                earlier = [a for a in logins[e.host, account(user)] if seconds(a, e) >= 0]
                if earlier:
                    lead.guessed[id(earlier[-1])] = earlier[-1]
        _mark(own or alone.setdefault(e.id, Action("rule", e.host, user, e.when, [e])), e, hits[e.id], user)
    actions += alone.values()
    actions.sort(key=lambda a: (a.when, a.first.line))
    ordered = sorted(leads.values(), key=lambda x: (x.rule.level != "critical", x.when, x.rule.title))
    return ordered[:c.SIGMA_FINDINGS], max(0, len(ordered) - c.SIGMA_FINDINGS)


def _mark(action, e, rules, user):
    if action.kind == "rule":
        action.user, action.title = user, rules[0].title + (f" and {count(len(rules) - 1, 'other rule')}" if len(rules) > 1 else "")
    action.verdict = action.verdict or "review"
    if e.score < c.POINTS_SIGMA:
        e.score = c.POINTS_SIGMA
    e.reasons = [*e.reasons, *(f"Sigma rule: {r.title}" for r in rules[:c.MANY_LISTED])]


def shown(checker, left_out):
    """What the screen says about the rules as a whole."""
    lib = checker.library
    return {"loaded": len(lib.rules), "skipped": sum(lib.skipped.values()), "reasons": [{"text": k, "count": n} for k, n in lib.skipped.most_common()],
            "commit": lib.commit, "problem": lib.problem, "unchecked": checker.unchecked, "left_out": left_out}


def unchecked(about):
    """Said in the assessment too, because an incomplete check must not look complete."""
    n = about["unchecked"]
    return [f"{count(n, 'line')} {'was' if n == 1 else 'were'} not checked against the Sigma rules, because the time for it was used up."] if n else []


def limits(about):
    """The same as sentences for the report."""
    if about["problem"]:
        return [f"{about['problem']} No line was checked against them."]
    found = [f"{about['loaded']:,} public Sigma rules (levels high and critical) were used. {about['skipped']:,} more were not, because they need logs or functions "
             "Exhibit A does not have. A rule match is a lead, not proof, and an attack that no rule describes is missed."]
    if about["left_out"]:
        found.append(f"Only the first {c.SIGMA_FINDINGS} rule matches are findings. {about['left_out']:,} more are left out.")
    if about["unchecked"]:
        found.append(f"{count(about['unchecked'], 'line')} not checked against the rules, because the time for it was used up.")
    return found
