"""Public detection rules from SigmaHQ (levels high and critical in rules.json, medium in weaker.json), at one fixed commit. Both are made by tests/get_sigma.py, see NOTICE.

A match is a lead for a person, not proof. findings.py says so, and a match alone never makes a case an attack.
"""
import json
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from .matcher import SYSMON, Line, Unsupported, as_sysmon, compile_rule  # noqa: F401  SYSMON and Unsupported are for the tests

RULES = Path(__file__).parent / "rules.json"
WEAKER = Path(__file__).parent / "weaker.json"


class Library:
    """The rules that can be used, and a count of those that cannot, with the reason."""

    def __init__(self):
        self.rules, self.skipped, self.commit, self.problem, self._kinds = [], Counter(), "", "", {}

    def for_kind(self, channel, number):
        """(rules with the field names of the log, rules with the names of Sysmon) that can match this kind of event."""
        key = channel, number
        if key not in self._kinds:
            able = [r for r in self.rules if r.reads(channel, number)]
            self._kinds[key] = [r for r in able if not r.renames(channel)], [r for r in able if r.renames(channel)]
        return self._kinds[key]

    def find(self, channel, number, row):
        """The rules that this line matches."""
        plain, renamed = self.for_kind(channel, number)
        found = []
        for rules, line in ((plain, Line(row)), (renamed, as_sysmon(row) if renamed else None)):
            found += [r for r in rules if r.fits(line)]
        return found


def load(path=RULES, levels=("high", "critical")):
    """Broken rules are counted and left out. Without a readable file there are no rules, and the case says so."""
    library = Library()
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        library.commit, rules = str(data["commit"]), list(data["rules"])
    except (OSError, ValueError, KeyError, TypeError) as problem:
        library.problem = f"The Sigma rules could not be read ({type(problem).__name__})."
        return library
    for raw in rules:
        try:
            rule = compile_rule(raw, levels)
        except Unsupported as reason:
            library.skipped[str(reason)] += 1
            continue
        rule.link = f"https://github.com/SigmaHQ/sigma/blob/{library.commit}/{quote(rule.path)}"
        library.rules.append(rule)
    return library
