"""Finds how far the firewall clock is from the auth.log clock, using connections both logs recorded."""
from collections import Counter, defaultdict
from datetime import timedelta
from statistics import median

from . import config as c


def find_pairs(events):
    """Same client address and port in both logs, in the same order, close in time."""
    lines = defaultdict(lambda: {"auth": [], "network": []})
    for e in events:
        if e.source in ("auth", "network"):
            lines[e.src_ip, e.port][e.source].append(e)
    pairs = []
    for both in lines.values():
        auth, network = (sorted(both[s], key=lambda e: e.when) for s in ("auth", "network"))
        if len(auth) == len(network):  # otherwise it is unclear which line belongs to which
            pairs += [(a, n) for a, n in zip(auth, network)
                      if abs((n.when - a.when).total_seconds()) <= c.PAIR_WINDOW_S]
    return pairs


def _alone(times):
    """Moments with nothing else within 2 seconds. Only these can be told apart by time."""
    times = sorted(times)
    return [t for i, t in enumerate(times) if (i == 0 or t - times[i - 1] > c.SAME_ACTION_S)
            and (i + 1 == len(times) or times[i + 1] - t > c.SAME_ACTION_S)]


def estimate(events):
    """The weaker way: slide the firewall times over the program log (or file log) times and see where they line up.
    Returns (seconds ahead, matches), or None when no clock error fits clearly better than all others."""
    def times(source):
        return [int(e.when.timestamp()) for e in events if e.source == source]
    known, firewall = _alone(max(times("process"), times("file"), key=len)), _alone(times("network"))
    if min(len(known), len(firewall)) < c.MIN_TIME_MATCHES:
        return None
    hits, start = Counter(), 0
    for t in known:
        while start < len(firewall) and firewall[start] < t - c.PAIR_WINDOW_S:
            start += 1
        for n in range(start, len(firewall)):
            if firewall[n] > t + c.PAIR_WINDOW_S:
                break
            hits[firewall[n] - t] += 1
    if not hits:
        return None
    near = {s: hits[s - 1] + hits[s] + hits[s + 1] for s in hits}  # whole-second logs can be one second apart
    best = max(hits, key=lambda s: (hits[s], near[s]))
    other = max((n for s, n in near.items() if abs(s - best) > c.SAME_ACTION_S + 1), default=0)
    enough = max(c.MIN_TIME_MATCHES, c.MIN_TIME_SHARE * min(len(known), len(firewall)), c.TIME_MATCH_LEAD * other)
    return (best, near[best]) if near[best] >= enough else None


def _shift(events, ahead):
    for e in events:
        if e.source == "network":
            e.when -= timedelta(seconds=ahead)
            e.clock_fix_s = -ahead


def correct(events, sources):
    """Fix the firewall times in place. Returns the clock report."""
    report = []
    for source in sources:
        clock = {"source": source, "status": "assumed", "clock_fix_s": 0, "pairs": None,
                 "note": "Assumed to share the auth.log clock. Not checked, because no field links them exactly."}
        if source == "auth":
            clock.update(status="reference", note="Other clocks are compared with this one. "
                         "Its own error is unknown. IST and the year are assumed, the log does not say.")
        if source == "network":
            pairs = find_pairs(events)
            clock["pairs"] = len(pairs)
            guess = estimate(events) if len(pairs) < c.MIN_PAIRS else None
            if guess:
                ahead, matches = guess
                clock.update(status="estimated", clock_fix_s=-ahead, matches=matches,
                             note=f"Estimated, weaker than a real check: only {len(pairs)} connections are in both the login "
                                  f"log and the firewall log. {matches} firewall times line up with another log if the firewall "
                                  f"clock is {abs(ahead)} seconds {'slow' if ahead < 0 else 'fast'}. Matched by time only.")
                _shift(events, ahead)
            elif len(pairs) < c.MIN_PAIRS:
                clock.update(status="not_verified", note=f"Clock not verified: only {len(pairs)} matching pairs, "
                             f"{c.MIN_PAIRS} needed. Times are left as logged and not compared with other logs.")
            else:
                ahead = round(median((n.when - a.when).total_seconds() for a, n in pairs))
                clock.update(status="corrected", clock_fix_s=-ahead,
                             note=f"Firewall clock is {abs(ahead)} seconds {'slow' if ahead < 0 else 'fast'} compared "
                                  f"with auth.log. Middle value of {len(pairs)} matching pairs.")
                _shift(events, ahead)
        report.append(clock)
    return report
