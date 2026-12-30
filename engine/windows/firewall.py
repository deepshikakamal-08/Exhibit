"""Puts the firewall beside the computers: first its clock, then which line is about which connection.

Its lines have no time zone. Connections that both sides recorded show how far its clock is from UTC. That difference is split into
whole quarters of an hour, which is the time zone, and the rest, which is the clock error. An error above 7 minutes would look like another zone.
"""
from collections import defaultdict
from datetime import timedelta
from statistics import median

from .. import config as c
from .links import is_single, seconds

FURTHEST_ZONE_S = 14 * 3600


def correct_clocks(firewall, events):
    """Fixes the times of the firewall lines in place. Returns (clock report, names of the firewalls whose clock was checked)."""
    seen = defaultdict(lambda: defaultdict(list))  # connection -> computer -> its lines
    for e in complete(events):
        seen[e.ends][e.host].append(e)
    by_device = defaultdict(list)
    for e in firewall:
        by_device[e.host].append(e)
    report, checked = [], set()
    for device, lines in sorted(by_device.items()):
        once = defaultdict(list)
        for e in complete(lines):
            once[e.ends].append(e)
        ahead = []
        for ends, own in once.items():
            if len(own) > 1:
                continue  # a port that is used again would give wrong pairs
            other = next((x[0] for x in seen.get(ends, {}).values() if len(x) == 1), None)
            if other:
                ahead.append(seconds(other, own[0]) - own[0].seconds)
        best = _densest(sorted(ahead))
        off = median(best) if best else 0
        rest = [x for x in ahead if abs(x - off) > 2 * c.FIREWALL_MATCH_S]
        clear = len(best) >= max(c.MIN_PAIRS, c.TIME_MATCH_LEAD * len(_densest(sorted(rest)))) and abs(off) <= FURTHEST_ZONE_S + 450
        zone = round(off / 900) * 900 if clear else 0
        error = round(off - zone) if clear else 0
        for e in lines:
            e.when -= timedelta(seconds=zone + error + e.seconds)  # the error only for linking. links.logged() gives it back
            e.clock_fix_s = -error
        clock = {"source": "network", "host": device, "clock_fix_s": 0, "ahead_s": error if clear else None, "pairs": len(best) if clear else len(ahead), "zone_s": zone if clear else None}
        if clear:
            checked.add(device)
            sign, minutes = "-" if zone < 0 else "+", abs(zone) // 60
            says = f"its clock is {abs(error)} seconds {'ahead of' if error > 0 else 'behind'} the computers beside that" if error else "no difference to the computers beside that"
            which = " It is not known which is right, so only the time zone is taken out of its times." if error else ""
            clock.update(status="compared", note=f"{device}: time zone UTC{sign}{minutes // 60:02d}:{minutes % 60:02d}, and {says}. Middle value of {len(best):,} "
                                                  f"connections that the firewall and a computer both recorded once. {len(ahead) - len(best):,} other pairs did not fit.{which}")
        else:
            clock.update(status="not_verified", note=f"{device}: its lines have no time zone, and {len(ahead):,} connections also recorded by a computer do not show one clearly. "
                                                     "Its times are read as UTC, which may be wrong, and its lines are not matched with others.")
        report.append(clock)
    return report, checked


def complete(events):
    return [e for e in events if e.source == "network" and e.src_ip and e.dst_ip and e.port and e.dst_port and is_single(e.src_ip) and is_single(e.dst_ip)]


def _densest(values):
    """The most values that lie within FIREWALL_MATCH_S of each other. values: sorted."""
    best, start = (0, 0), 0
    for end, value in enumerate(values, 1):
        while value - values[start] > c.FIREWALL_MATCH_S:
            start += 1
        if end - start > best[1] - best[0]:
            best = start, end
    return values[slice(*best)]


def match(firewall, events, checked):
    """{id of a computer's connection line: the firewall line about it}: both addresses, both ports, and at most FIREWALL_MATCH_S apart.
    Each line is used once for each computer. Both lists are in time order."""
    own = defaultdict(list)
    for e in complete(firewall):
        if e.host in checked:
            own[e.ends].append(e)
    seen = defaultdict(list)
    for e in complete(events):
        if e.ends in own:
            seen[e.ends, e.host].append(e)
    found = {}
    for (ends, _), lines in seen.items():
        a, b, others = 0, 0, own[ends]
        while a < len(lines) and b < len(others):
            apart = seconds(lines[a], others[b])
            if abs(apart) <= c.FIREWALL_MATCH_S:
                found[lines[a].id] = others[b]
                a, b = a + 1, b + 1
            elif apart > 0:
                a += 1
            else:
                b += 1
    return found
