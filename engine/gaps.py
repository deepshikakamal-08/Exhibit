"""Finds evidence gaps. A gap is never proof of deletion: the line may never have been logged."""
from bisect import bisect_left, bisect_right
from collections import defaultdict

from . import config as c
from .models import LOG_NAMES, Gap, clock_time, in_words

CAUSE = "The missing data was deleted or never logged. The logs alone cannot tell which."


def describe(a):
    """The action in plain words."""
    what = {"login": f"a login attempt as {a.user}", "view": f"{a.user} opening the marks page",
            "edit": f"{a.user} changing a mark", "download": f"{a.user} downloading the marks"}
    return f"{what.get(a.kind, f'a connection from {a.ip}')} at {clock_time(a.when)}"


def number_gaps(events, bad_lines):
    """Skipped numbers. Process record_no and firewall seq are separate counters, so each is checked alone."""
    for source in ("process", "network"):
        rows = sorted((e for e in events if e.source == source), key=lambda e: e.line)
        for a, b in zip(rows, rows[1:]):
            step = b.record_no - a.record_no
            if step == 1:
                continue
            unreadable = sum(a.line < n < b.line for n in bad_lines.get(source, []))
            if step > 1:
                note = f"Numbers jump from {a.record_no} to {b.record_no}. {CAUSE}"
                if unreadable:
                    note += f" {unreadable} unreadable line(s) sit here and may hold some of these numbers."
            else:
                note = f"Numbers go from {a.record_no} to {b.record_no} instead of up by one. " \
                       f"The order or the numbers changed. {CAUSE}"
            yield Gap("", source, "record_number", a.id, b.id, max(step - 1, 0), note), []


def place(rows, times, t):
    """Where in a log the missing line belongs. If the numbers skip within the same moment, it belongs there."""
    normal = bisect_right(times, t)
    if rows[0].record_no is None:
        return normal
    near = range(max(1, bisect_left(times, t - c.SAME_ACTION_S)),
                 min(len(rows) - 1, bisect_right(times, t + c.SAME_ACTION_S)) + 1)
    skips = [i for i in near if rows[i].record_no - rows[i - 1].record_no > 1]
    return min(skips, key=lambda i: abs(i - normal), default=normal)


def missing_lines(events, actions, sources, network_clock_ok):
    """Actions that appear in some logs but not in another log that should have them."""
    can_check = [s for s in ("auth", "file", "process", "network") if s != "network" or network_clock_ok]
    seen_sources = {e.source for e in events}
    for source in can_check:
        # A lone firewall line has no known action, so only the auth line is clearly expected
        missed = [a for a in actions if source not in a.lines
                  and (a.kind or (source == "auth" and network_clock_ok))]
        if not missed:
            continue
        if source not in seen_sources:
            state = "is empty or unreadable" if source in sources else "was not supplied"
            yield Gap("", source, "orphan", None, None, len(missed),
                      f"The whole {LOG_NAMES[source]} {state}. {len(missed)} actions seen in other logs "
                      f"cannot be checked against it. {CAUSE}"), missed
            continue
        rows = [e for e in events if e.source == source]
        times = [int(e.when.timestamp()) for e in rows]
        places = defaultdict(list)
        for a in missed:
            places[place(rows, times, int(a.when.timestamp()))].append(a)
        for i, group in places.items():
            after, before = rows[i - 1] if i else None, rows[i] if i < len(rows) else None
            start = after.when if after else group[0].when
            end = before.when if before else group[-1].when
            ids = (after.id if after else None, before.id if before else None)
            if len(group) >= c.SILENCE_ACTIONS and (end - start).total_seconds() > c.SILENCE_S:
                minutes = round((end - start).total_seconds() / 60)
                yield Gap("", source, "silence", *ids, len(group),
                          f"The {LOG_NAMES[source]} is silent for {minutes} minutes while other logs show "
                          f"{len(group)} actions. {CAUSE}", [e.id for a in group for e in a.lines.values()]), group
                continue
            for a in group:
                others = in_words([LOG_NAMES[s] for s in a.lines])
                note = f"The {others} recorded {describe(a)}. The {LOG_NAMES[source]} has no line for it. {CAUSE}"
                if source in ("process", "network") and after and before:
                    skips = before.record_no - after.record_no != 1
                    note += " The numbers also skip here." if skips else " The numbers do not skip here."
                yield Gap("", source, "orphan", *ids, 1, note, [e.id for e in a.lines.values()]), [a]


def find(events, actions, sources, bad_lines, network_clock_ok):
    """Returns the gaps, and which actions each gap touches (gap id -> actions)."""
    found = [*number_gaps(events, bad_lines), *missing_lines(events, actions, sources, network_clock_ok)]
    touched = {}
    for number, (gap, group) in enumerate(found, 1):
        gap.id = f"gap-{number}"
        touched[gap.id] = group
    return [gap for gap, _ in found], touched
