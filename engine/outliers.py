"""Too much in a short time, or at an hour when nobody works, by a real account on any computer.

Each account is compared with its own other days and with other staff. It must stand out from both.
The result is only ever "unusual, needs review". It is never a sign of attack, because it can be normal work.
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass
from statistics import median_high

from . import config as c

DONE = {"edit": "changed marks", "download": "downloaded all marks"}
HOUR, DAY = 3600, 24 * 60


@dataclass
class Outlier:
    kind: str    # amount | hour
    text: str    # what stands out, with the numbers
    group: list  # its actions, in time order


def _count(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _seconds(a, b):
    return (b.when - a.when).total_seconds()


def _date(a):
    return a.when.astimezone(c.LOCAL_ZONE).date()


def _minute(a):
    t = a.when.astimezone(c.LOCAL_ZONE)
    return t.hour * 60 + t.minute


class _Normal:
    """What each account did on each day. Failed logins are left out: a flood of guesses is nobody's work."""

    def __init__(self, actions):
        self.of = defaultdict(list)       # (user, kind) -> actions
        self.days = defaultdict(set)      # user -> days with any activity
        self.minutes = defaultdict(Counter)  # user -> minute of the day -> actions
        self.seen = defaultdict(lambda: defaultdict(set))  # user -> minute of the day -> days
        self.near = {}                    # part of the answers of _near, kept
        for a in actions:
            self.days[a.user].add(_date(a))
            self.minutes[a.user][_minute(a)] += 1
            self.seen[a.user][_minute(a)].add(_date(a))
            if a.kind in DONE:
                self.of[a.user, a.kind].append(a)
        self.usual = {}                   # answers of _usual, kept
        self.total = sum(self.minutes.values(), Counter())
        self.busiest = defaultdict(Counter)  # (user, kind) -> day -> most in one hour
        for key, group in self.of.items():
            for a, n in zip(group, _in_the_last_hour(group)):
                self.busiest[key][_date(a)] = max(n, self.busiest[key][_date(a)])

    def enough(self, user):
        """(enough other days of this account, enough other staff) to compare with."""
        return len(self.days[user]) > c.COMPARE_DAYS, len(self.days) > c.COMPARE_STAFF


def _in_the_last_hour(group):
    """For each action, how many of the same group fall in the hour that ends with it."""
    times, start, found = [a.when.timestamp() for a in group], 0, []
    for end, t in enumerate(times):
        while t - times[start] > HOUR:
            start += 1
        found.append(end - start + 1)
    return found


def find(actions):
    """Returns the outliers, and whether there was enough to compare anyone with."""
    normal = _Normal([a for a in actions if a.user and a.login_result != "login_failed"])
    if not any(any(normal.enough(user)) for user in normal.days):
        return [], False
    found = [o for (user, kind), group in normal.of.items() for o in _amounts(normal, user, kind, group)]
    for user in normal.days:
        found += _hours(normal, user)
    return sorted(found, key=lambda o: o.group[0].when), True


# ---------- how many in a short time ----------

def _amounts(normal, user, kind, group):
    counts = _in_the_last_hour(group)
    if max(counts) < c.AMOUNT_LEAST[kind]:
        return
    marked = set()
    for end, n in enumerate(counts):
        if n >= c.AMOUNT_LEAST[kind] and _stands_out(normal, user, kind, n, {_date(group[end - n + 1]), _date(group[end])}):
            marked.update(range(end - n + 1, end + 1))
    for run in _runs([group[i] for i in sorted(marked)], HOUR):
        run = _busy_part(run, c.AMOUNT_LEAST[kind])
        most, days = max(_in_the_last_hour(run)), {_date(run[0]), _date(run[-1])}
        own, others = _usual(normal, user, kind, days)
        seconds = round(_seconds(run[0], run[-1]))
        took = _count(seconds, "second") if seconds < 120 else _count(round(seconds / 60), "minute")
        text = f"{user} {DONE[kind]} {len(run):,} times in {took} on {_date(run[0]):%d %b %Y}"
        text += f", up to {most:,} of them in one hour." if most < len(run) else "."
        text += _compared(user, own, others)
        yield Outlier("amount", text, run)


def _compared(user, own, others):
    parts = ([f"{own:,} on other days of {user}"] if own is not None else []) + ([f"{others:,} for other staff"] if others is not None else [])
    return f" The busiest hour usually has {' and '.join(parts)}."


def _usual(normal, user, kind, days):
    """The busiest hour of this account on a typical other day, and of a typical colleague on that colleague's busiest day."""
    key = user, kind, frozenset(days)
    if key not in normal.usual:
        normal.usual[key] = _work_out_usual(normal, user, kind, days)
    return normal.usual[key]


def _work_out_usual(normal, user, kind, days):
    enough_days, enough_staff = normal.enough(user)
    other_days = normal.days[user] - days
    own = median_high(normal.busiest[user, kind][d] for d in other_days) if enough_days and other_days else None
    peaks = [max(normal.busiest[u, kind].values(), default=0) for u in normal.days if u != user]
    active = [n for n in peaks if n]  # people who do this kind of work, if there are enough of them
    return own, median_high(active if len(active) >= c.COMPARE_STAFF else peaks) if enough_staff else None


def _stands_out(normal, user, kind, n, days):
    usual = [x for x in _usual(normal, user, kind, days) if x is not None]
    if not usual or n < c.AMOUNT_TIMES * max(usual):
        return False
    # An exam day: colleagues were unusually busy with the same on that day too. One colleague is not enough to hide behind
    least = max(c.AMOUNT_LEAST[kind], n / c.AMOUNT_TIMES)
    busy = sum(max(normal.busiest[u, kind][d] for d in days) >= least for u in list(normal.days) if u != user)
    return busy < c.BUSY_COLLEAGUES


def _runs(group, pause):
    runs = []
    for a in group:
        if runs and _seconds(runs[-1][-1], a) <= pause:
            runs[-1].append(a)
        else:
            runs.append([a])
    return runs


def _busy_part(run, least):
    """Without the few ordinary actions some time before or after, which would blur the numbers."""
    densest = max(_runs(run, c.FAILURE_WINDOW_S), key=len)
    return densest if len(densest) >= max(least, len(run) / 2) else run


# ---------- at what hours ----------

def _hours(normal, user):
    """Changes and downloads far from the hours when other staff work, and when this account usually works."""
    odd = [a for kind in DONE for a in normal.of[user, kind] if _odd(normal, user, a)]
    for run in _runs(sorted(odd, key=lambda a: a.when), c.HOUR_NEAR_MIN * 60):
        done = [f"{DONE[k]} {_count(sum(a.kind == k for a in run), 'time')}" for k in DONE if any(a.kind == k for a in run)]
        start, end = (f"{a.when.astimezone(c.LOCAL_ZONE):%H:%M}" for a in (run[0], run[-1]))
        when = f"at {start}" if start == end else f"between {start} and {end}"
        around, total, days, other_days = _near(normal, user, run[0])
        enough_days, enough_staff = normal.enough(user)
        text = f"{user} {' and '.join(done)} {when} IST on {run[0].when.astimezone(c.LOCAL_ZONE):%d %b %Y}, when almost nobody works."
        parts = []
        if enough_staff and total >= c.MIN_HISTORY:
            parts.append(f"{around:,} of {total:,} actions by other staff")
        if enough_days:
            parts.append(f"{days:,} of {_count(other_days, 'other day')} of {user}")
        text += f" Within {c.HOUR_NEAR_MIN // 60} hours of that time of day there is activity in {' and '.join(parts)}."
        yield Outlier("hour", text, run)


def _near(normal, user, a):
    """How much happens near this time of day: actions by others, all actions by others, other days of this account, all its other days."""
    key = user, _minute(a)
    if key not in normal.near:  # the same for every action at this minute of the day
        minutes = [(_minute(a) + i) % DAY for i in range(-c.HOUR_NEAR_MIN, c.HOUR_NEAR_MIN + 1)]
        mine = normal.minutes[user]
        normal.near[key] = (sum(normal.total[m] - mine[m] for m in minutes), normal.total.total() - mine.total(),
                            set().union(*(normal.seen[user].get(m, ()) for m in minutes)))
    around, others, days = normal.near[key]
    own_days = normal.days[user]
    # The same night counts as one day, also when it runs over midnight
    tonight = {d for d in own_days if abs((d - _date(a)).days) <= (1 if min(_minute(a), DAY - _minute(a)) <= c.HOUR_NEAR_MIN else 0)}
    return around, others, len(days) - len(days & tonight), len(own_days) - len(tonight)


def _odd(normal, user, a):
    enough_days, enough_staff = normal.enough(user)
    around, total, days, other_days = _near(normal, user, a)
    checks = []
    if enough_staff and total >= c.MIN_HISTORY:
        checks.append(around < c.RARE_HOUR_SHARE * total)
    if enough_days:
        checks.append(days * 2 < other_days)  # it does not work then on at least half of its other days
    return bool(checks) and all(checks)
