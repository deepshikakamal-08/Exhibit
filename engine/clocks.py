"""Finds how far the firewall clock is from the auth.log clock, using connections both logs recorded."""
from collections import defaultdict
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
            if len(pairs) < c.MIN_PAIRS:
                clock.update(status="not_verified", note=f"Clock not verified: only {len(pairs)} matching pairs, "
                             f"{c.MIN_PAIRS} needed. Times are left as logged and not compared with other logs.")
            else:
                ahead = round(median((n.when - a.when).total_seconds() for a, n in pairs))
                clock.update(status="corrected", clock_fix_s=-ahead,
                             note=f"Firewall clock is {abs(ahead)} seconds {'slow' if ahead < 0 else 'fast'} compared "
                                  f"with auth.log. Middle value of {len(pairs)} matching pairs.")
                for e in events:
                    if e.source == "network":
                        e.when -= timedelta(seconds=ahead)
                        e.clock_fix_s = -ahead
        report.append(clock)
    return report
