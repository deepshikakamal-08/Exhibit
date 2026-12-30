"""Weaker leads: lines that match a public Sigma rule of level medium. Many of these rules also match ordinary work.

They are a list of their own and no findings: no proof label, no points, no card, and they never change the assessment or the matches
of the stronger rules. Same rules commit, licence and matcher as those.
"""
from dataclasses import dataclass, field
from functools import lru_cache
from time import monotonic

from .. import config as c
from ..claims import count
from . import sigma


@lru_cache(maxsize=1)
def library():
    return sigma.load(sigma.WEAKER, ("medium",))


@dataclass
class Weak:
    rule: object
    host: str
    count: int = 0
    first: list = field(default_factory=list)  # numbers of the first lines


class Checker:
    """Sees every line once, next to the check of the stronger rules. Has its own time limit, so it takes none of theirs."""

    def __init__(self, seconds=None):
        self.library, self.found, self.spent, self.unchecked = library(), {}, 0.0, 0
        self.seconds = c.WEAKER_SECONDS if seconds is None else seconds

    def __call__(self, number, channel, kind, row):
        plain, renamed = self.library.for_kind(channel, kind)
        if not plain and not renamed:
            return
        if self.spent >= self.seconds:
            self.unchecked += 1
            return
        start = monotonic()
        host = row.get("Hostname") or row.get("Computer")
        for rule in self.library.find(channel, kind, row):
            lead = self.found.setdefault((rule.id, host), Weak(rule, host))
            lead.count += 1
            if len(lead.first) < c.WEAKER_LINES:
                lead.first.append(number)
        self.spent += monotonic() - start


def shown(checker, events, exports, short):
    """For the screen. A line that is kept in the case is named by its ID, any other by its file and number."""
    lib = checker.library
    leads = []
    for x in sorted(checker.found.values(), key=lambda x: x.first[0]):
        r = x.rule
        lines = []
        for n in x.first:
            if f"win-{n}" not in events:
                source = exports.source_of(n) if exports else None
                lines.append(f"{source.name}, line {n - source.start:,}" if source else f"line {n:,}")
        leads.append({"rule": {"title": r.title, "id": r.id, "author": r.author, "level": r.level, "link": r.link, "attack_ids": r.attack_ids, "innocent": r.innocent},
                      "host": short.get(x.host, x.host), "count": x.count, "events": [f"win-{n}" for n in x.first if f"win-{n}" in events], "lines": lines})
    return {"loaded": len(lib.rules), "skipped": sum(lib.skipped.values()), "problem": lib.problem, "unchecked": checker.unchecked, "found": len(leads),
            "leads": leads[:c.WEAKER_LEADS]}


def limits(about):
    """The same as sentences for the report."""
    if about["problem"]:
        return [f"{about['problem']} The weaker rules were not checked."]
    found = [f"{about['loaded']:,} public Sigma rules of level medium were also checked, {about['skipped']:,} could not be used. {count(about['found'], 'weaker lead')} from them "
             f"{'is' if about['found'] == 1 else 'are'} listed on the screen only, because ordinary work often matches such rules."]
    if about["unchecked"]:
        found.append(f"{count(about['unchecked'], 'line')} not checked against the rules of level medium, because the time for it was used up.")
    return found
