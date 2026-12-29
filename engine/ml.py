"""The ML side of hybrid scoring: an Isolation Forest looks for work sessions that differ from everybody else's.

It gets the same joined actions as the rules, and knows nothing about what the rules said.
To judge an account, a forest learns only from the sessions of other accounts, never from the ones it judges.
It gives an opinion and no verdict. coordinator.py decides what is done with it.
"""
import logging
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from math import atan2, cos, pi, sin

from . import config as c

NAMES = ("Changes", "Downloads", "Page views", "Actions", "Most actions in 10 minutes", "Hours from the middle of the usual working day",
         "Other days without the same, in percent")
CHANGES, DOWNLOADS, VIEWS, ACTIONS, SPEED, AWAY, RARE = range(len(NAMES))


@dataclass(eq=False)
class Session:
    """One stretch of work by one account, without a pause of more than an hour."""
    user: str
    actions: list
    numbers: tuple = ()  # one value for each of NAMES
    normal: tuple = ()   # (usual, often up to) for each of NAMES, in the sessions the forest learned from
    high: tuple = ()     # the NAMES that are above "often up to"
    far: tuple = ()      # those of changes, downloads and hours that are far above it, not just a little
    other_days: tuple = (0, 0)  # (other days on which the account did the same, its other days)
    colleagues: int = 0  # other accounts that did about the same on the same day


def find(actions):
    """Returns {"text": why ML was not used, or "", "sessions": the sessions that stand out}."""
    sessions = _sessions(actions)
    if len(sessions) > c.ML_MOST_SESSIONS:
        return _off(f"there are more than {c.ML_MOST_SESSIONS:,} work sessions")
    accounts = sorted({s.user for s in sessions})
    group_of = {user: n % c.ML_GROUPS for n, user in enumerate(accounts)}
    pairs = []
    for n in sorted(set(group_of.values())):
        learn = [s for s in sessions if group_of[s.user] != n]
        if len(learn) >= c.ML_LEAST_SESSIONS and len({s.user for s in learn}) >= c.COMPARE_STAFF:
            pairs.append((learn, [s for s in sessions if group_of[s.user] == n]))
    if not pairs:
        return _off(f"too little history. It needs {c.ML_LEAST_SESSIONS} work sessions of at least {c.COMPARE_STAFF} other accounts")
    IsolationForest = load()
    if not IsolationForest:
        return _off("scikit-learn could not be loaded")
    found = []
    for learn, judged in pairs:
        forest = IsolationForest(n_estimators=c.ML_TREES, max_samples=min(c.ML_SAMPLE, len(learn)), random_state=c.ML_SEED)
        found += judge(forest, learn, judged)
    _compare_days([s for s, _ in found])
    return {"text": "", "sessions": sorted((s for s, score in found if score >= c.ML_LIMIT and s.far), key=lambda s: s.actions[0].when)}


def _compare_days(sessions):
    """For what is far from normal in a session: on how many other days the account did the same, and how many colleagues did it that day."""
    for s in sessions:
        if s.far:
            alike = [o for o in sessions if all(_same(o.numbers, s.numbers, i) for i in s.far)]
            days = {_date(o) for o in sessions if o.user == s.user} - {_date(s)}
            s.other_days = len({_date(o) for o in alike if o.user == s.user} - {_date(s)}), len(days)
            s.colleagues = len({o.user for o in alike if o.user != s.user and _date(o) == _date(s)})


def load():
    """scikit-learn's forest, or None. Loaded only here, so the rules work without it."""
    try:
        from sklearn.ensemble import IsolationForest
        return IsolationForest
    except (ImportError, OSError) as problem:
        logging.getLogger(__name__).error("scikit-learn could not be loaded: %s", problem)
        return None


def _off(why):
    return {"text": f"Rules only. ML was not used: {why}.", "sessions": []}


def judge(forest, learn, judged):
    """Trains on `learn` and returns (session, score) for `judged`. Score: 0 to 1, higher is more unusual."""
    middle = _middle(learn)
    known, new = _table(learn, middle), _table(judged, middle)
    forest.fit(known)
    columns = [sorted(column) for column in zip(*known)]
    normal = tuple((column[len(column) // 2], column[int(len(column) * c.ML_OFTEN)]) for column in columns)
    scores = -forest.score_samples(new)
    for s, row in zip(judged, new):
        s.numbers, s.normal = row, normal
        s.high = tuple(i for i, (value, (_, often)) in enumerate(zip(row, normal)) if value > often)
        # A forest gives a long normal session almost the same score as 50 changes, because both lie outside what it has seen.
        # So a high score is not enough: the numbers must also be far from normal, by the same limits as in outliers.py
        s.far = tuple(i for i, least in zip((CHANGES, DOWNLOADS), c.AMOUNT_LEAST.values()) if row[i] >= max(least, c.AMOUNT_TIMES * normal[i][1]))
        if row[AWAY] >= normal[AWAY][1] + c.HOUR_NEAR_MIN / 60:
            s.far += (AWAY,)
    return list(zip(judged, scores.tolist()))


# ---------- from actions to one row per session ----------

def _sessions(actions):
    of = defaultdict(list)
    for a in actions:  # in time order. Failed logins are not work
        if a.kind and a.user and a.login_result != "login_failed":
            groups = of[a.user]
            if groups and (a.when - groups[-1][-1].when).total_seconds() <= c.ML_PAUSE_S:
                groups[-1].append(a)
            else:
                groups.append([a])
    return [Session(user, group) for user, groups in of.items() for group in groups]


def _hour(when):
    t = when.astimezone(c.LOCAL_ZONE)
    return t.hour + t.minute / 60


def _middle(sessions):
    """The middle of the usual working day, as an hour on the 24-hour clock."""
    angles = [_hour(a.when) * pi / 12 for s in sessions for a in s.actions]
    return atan2(sum(map(sin, angles)), sum(map(cos, angles))) * 12 / pi % 24


def _table(sessions, middle):
    """The numbers of each session, one for each of NAMES."""
    rows, of = [], defaultdict(lambda: defaultdict(list))
    for s in sessions:
        kinds = [a.kind for a in s.actions]
        times, start, speed = [a.when.timestamp() for a in s.actions], 0, 0
        for end, t in enumerate(times):
            while t - times[start] > c.FAILURE_WINDOW_S:
                start += 1
            speed = max(speed, end - start + 1)
        away = max(min(d, 24 - d) for d in (abs(_hour(a.when) - middle) for a in s.actions))
        row = (kinds.count("edit"), kinds.count("download"), kinds.count("view"), len(kinds), speed, round(away, 1))
        rows.append(row)
        of[s.user][_date(s)].append(row)
    table = []
    for s, row in zip(sessions, rows):
        days = [found for day, found in of[s.user].items() if day != _date(s)]
        same = sum(any(all(_same(other, row, i) for i in (CHANGES, DOWNLOADS, AWAY)) for other in found) for found in days)
        # Without other days there is nothing to say, so it does not count against anyone
        table.append((*row, round(100 * (1 - same / len(days))) if days else 0))
    return table


def _date(session) -> datetime:
    return session.actions[0].when.astimezone(c.LOCAL_ZONE).date()


def _same(other, row, i):
    """At least half as many changes or downloads. For hours: not much closer to the middle of the day."""
    return other[i] + c.HOUR_NEAR_MIN / 60 >= row[i] if i == AWAY else other[i] * 2 >= row[i]
