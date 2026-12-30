"""Chooses what the browser gets first: the findings, the lines they cite, and the unusual activity. Everything else comes in pages.

It only chooses. No finding, label or score is changed here, and the full case stays in the database.
"""
from collections import Counter
from datetime import datetime

from . import config as c


def millis(time_utc):
    """'2026-12-29T13:39:17.109Z' to whole milliseconds since 1970."""
    seconds, _, rest = time_utc.partition(".")
    return int(datetime.fromisoformat(seconds + "+00:00").timestamp()) * 1000 + int(rest[:3])


def choose(case):
    """Returns (ids of the lines to send first, ids of the gaps to send first, ids of flagged lines, the short case)."""
    events, actions, gaps = case["events"], case["actions"], case["gaps"]
    flagged = {i for a in actions if a["verdict"] for i in a["events"]}
    cited = {i for x in case["claims"] for i in x["evidence"]}
    loud = {e["id"] for e in events if e["score"] >= case["suspicious_score"]}
    main = [a for a in actions if any(i in cited or i in loud for i in a["events"])]
    main_ids = {i for a in main for i in a["events"]}

    # The most telling actions first, up to the limit, then back in time order
    start, end = _window(events, main_ids)

    def rank(a):
        near = start <= millis(a["time_utc"]) <= end
        return (not any(i in cited for i in a["events"]), not a["verdict"], not main_ids.intersection(a["events"]), not near, not a["gaps"])
    wanted = [a for a in actions if a["verdict"] or a["gaps"] or main_ids.intersection(a["events"]) or start <= millis(a["time_utc"]) <= end]
    kept = {a["id"] for a in sorted(wanted, key=rank)[:c.FIRST_ACTIONS]}
    kept_actions = [a for a in actions if a["id"] in kept]

    claimed = {i for x in case["claims"] for i in x["gaps"]}
    touching = {i for a in kept_actions for i in a["gaps"]}
    order = sorted(gaps, key=lambda g: (g["id"] not in claimed, flagged.isdisjoint(g["evidence"]), g["id"] not in touching))
    first_gaps = {g["id"] for g in order[:c.FIRST_GAPS]}

    first = cited | {i for a in kept_actions for i in a["events"]}
    first |= {i for x in case["challenges"] for e in x["explanations"] for i in e["evidence"]}
    first |= {i for x in case.get("chains", []) for s in x["steps"] for i in (s["event"], *(e for d in s["did"] for e in d["events"])) if i}
    first |= {i for n in case["ml"]["notes"] for i in n["evidence"]}
    first |= {i for x in case.get("weaker", {}).get("leads", []) for i in x["events"]}
    for g in gaps:
        if g["id"] in first_gaps:
            first.update(i for i in (g["after_event"], g["before_event"], *g["evidence"][:c.FIRST_GAP_LINES]) if i)

    short = {k: v for k, v in case.items() if k not in ("id", "created_utc", "files", "events", "claims", "gaps")}
    short["actions"] = [{**a, "gaps": [i for i in a["gaps"] if i in first_gaps]} for a in kept_actions]
    short["marks"] = _marks(events, first, main_ids)
    short["counts"] = {"events": len(events), "flagged": sum(e["id"] in flagged for e in events), "gaps": len(gaps),
                       "actions": len(actions), "sources": Counter(e["source"] for e in events)}
    short["known"] = {"user": _common(e["user"] for e in events), "action": _common(e["action"] for e in events),
                      "log": _common(e.get("log") for e in events),
                      "from": events[0]["time_utc"] if events else None, "to": events[-1]["time_utc"] if events else None}
    return first, first_gaps, flagged, short


def _window(events, main_ids):
    """The time of the main actions with a little room, as on the evidence board."""
    times = [millis(e["time_utc"]) for e in events if e["id"] in main_ids]
    if not times:
        return 0, -1
    room = max(5000, (times[-1] - times[0]) * 0.06)
    return times[0] - room, times[-1] + room


def _marks(events, first, main_ids):
    """Dots for the board: at most one line for each log and each small step of time. [id, log, time, line, 1 if it is a main one]"""
    if not events:
        return []
    start = millis(events[0]["time_utc"])
    step = (millis(events[-1]["time_utc"]) - start) / c.BOARD_STEPS or 1
    marks, seen = [], set()
    for e in events:
        time = millis(e["time_utc"])
        place = (e["source"], e["id"] in main_ids, int((time - start) / step))
        if place not in seen and e["id"] not in first:
            seen.add(place)
            marks.append([e["id"], e["source"], time, e["line"], int(place[1])])
    return marks


def _common(values):
    """The most common values, as hints for the search box."""
    return [v for v, _ in Counter(v for v in values if v).most_common(c.SEARCH_HINTS)]
