"""Finds mass password guessing: many failed logins close together, whatever address they come from."""
from bisect import bisect_left, bisect_right
from collections import defaultdict

from . import config as c


def _dense(failed, limit, worked=()):
    """Failed logins that sit in any 10-minute window with at least `limit` of them, and more of them than logins that worked."""
    times, ok = [a.when.timestamp() for a in failed], [a.when.timestamp() for a in worked]
    found, start, done = [], 0, 0
    for end, t in enumerate(times):
        while t - times[start] > c.FAILURE_WINDOW_S:
            start += 1
        number = end - start + 1
        if number >= limit and number > bisect_right(ok, t) - bisect_left(ok, times[start]):
            found += failed[max(start, done):end + 1]
            done = end + 1
    return found


def find(actions):
    """Returns a list of waves. Each wave is a list of failed logins in time order."""
    failed = [a for a in actions if a.login_result == "login_failed"]
    accounts = defaultdict(list)
    for a in failed:
        accounts[a.user].append(a)
    hits = {id(a): a for group in accounts.values() for a in _dense(group, c.ACCOUNT_FAILURES)}
    worked = [a for a in actions if a.login_result == "login_ok"]
    hits.update((id(a), a) for a in _dense(failed, c.ALL_FAILURES, worked))

    waves = []
    for a in sorted(hits.values(), key=lambda a: a.when):
        if waves and (a.when - waves[-1][-1].when).total_seconds() <= c.FAILURE_WINDOW_S:
            waves[-1].append(a)
        else:
            waves.append([a])
    return waves
