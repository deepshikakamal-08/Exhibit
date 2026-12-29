"""Which lines of the previous run are gone in this one. For the screen only: it shows them with a new ring.

It runs after both cases are finished and only reads them. The analysis never sees an earlier run, so no finding can change through this.
A line that is there but reads differently was edited, not deleted.
"""
from collections import Counter, defaultdict
from difflib import SequenceMatcher

from . import config as c
from .brief import millis


def compare(old, new):
    """old, new: from store.whole(). Returns the missing lines, each with the gap and the action of this run that show it, or None."""
    kept, gone = {}, []  # id in the old run -> id in the new run, and the lines that are gone
    sources = {x["source"] for x in old["lines"]}
    for source in sorted(sources):
        a, b = ([x for x in run["lines"] if x["source"] == source] for run in (old, new))
        same, missing = _match(a, b, millis(old["created_utc"]))
        if same:  # a log with nothing in common is another log, or lost, and the screen says that anyway
            kept.update(same)
            gone += [x for x in missing if x["id"]]
    return _with_gaps(old, new, kept, gone)


def _match(old, new, first_run):
    """One log, in the order of the file. Returns ({old id: new id} of equal lines, lines that are gone)."""
    places = defaultdict(list)
    for x in reversed(new):
        places[x["raw"]].append(x)
    same, partner, after = {}, set(), 0
    gone, added = defaultdict(list), defaultdict(list)  # place -> lines. A place is the equal line just before
    for x in old:
        if places[x["raw"]]:
            y = places[x["raw"]].pop()
            same[x["id"]] = y["id"]
            partner.add(id(y))
            after = id(y)
        else:
            gone[after].append(x)
    after = 0
    for y in new:
        if id(y) in partner:
            after = id(y)
        else:
            added[after].append(y)
    end = after  # behind the last equal line, where the portal writes new lines too
    added[end] = [y for y in added[end] if y["time"] is None or y["time"] <= first_run]

    # An edited line keeps its number, or stands in the same place. The most alike belong together
    numbers = Counter(y["record_no"] for ys in added.values() for y in ys if y["record_no"] is not None)
    edited = set()
    for xs in gone.values():
        for x in xs:
            if x["record_no"] is not None and numbers[x["record_no"]]:
                numbers[x["record_no"]] -= 1
                edited.add(id(x))
    used = Counter(x["record_no"] for xs in gone.values() for x in xs if id(x) in edited)
    for place, xs in gone.items():
        xs = [x for x in xs if id(x) not in edited]
        ys = []
        for y in added.get(place, []):
            if used[y["record_no"]]:
                used[y["record_no"]] -= 1
            else:
                ys.append(y)
        for _ in range(min(len(xs), len(ys))):
            if len(xs) * len(ys) > c.EDITS_COMPARED:
                x, y = xs[0], ys[0]
            else:
                x, y = max(((x, y) for x in xs for y in ys), key=lambda p: SequenceMatcher(None, p[0]["raw"], p[1]["raw"], autojunk=False).ratio())
            edited.add(id(x))
            xs = [z for z in xs if z is not x]
            ys = [z for z in ys if z is not y]
    return same, [x for xs in gone.values() for x in xs if id(x) not in edited]


def _with_gaps(old, new, kept, gone):
    """Finds the ring of each line: the action in this run that lost it. Without one, the skipped number in the same place."""
    source_of = {x["id"]: x["source"] for x in old["lines"]}
    before = {i: a for a in old["actions"] for i in a["events"]}
    now = {i: a for a in new["actions"] for i in a["events"]}
    gaps = {g["id"]: g for g in new["gaps"]}
    back = {b: a for a, b in kept.items()}
    by_second = defaultdict(list)
    for a in new["actions"]:
        if a["gaps"]:
            by_second[millis(a["time_utc"]) // 1000].append(a)
    skips = {(g["source"], g["after_event"], g["before_event"]): g["id"] for g in new["gaps"] if g["kind"] == "record_number"}
    neighbours = _neighbours(old["lines"], kept)
    taken = set()

    def gap_in(action, source):
        """The gap for this log, but not one for a whole log: the lane itself shows that."""
        return next((i for i in action["gaps"] if gaps[i]["source"] == source and (gaps[i]["after_event"] or gaps[i]["before_event"])), None)

    def had_it(action, source):
        return any(source_of[i] == source for e in action["events"] if e in back and back[e] in before for i in before[back[e]]["events"])

    found = []
    for x in sorted(gone, key=lambda x: (x["time"], x["line"])):
        source, second = x["source"], x["time"] // 1000
        beside = [now[kept[i]] for i in before.get(x["id"], {"events": []})["events"] if i in kept and kept[i] in now]
        # Actions in the same moment can swap their lines when one is gone, so look at those next
        near = [a for s in range(second - c.SAME_ACTION_S, second + c.SAME_ACTION_S + 1) for a in by_second[s] if had_it(a, source)]
        near.sort(key=lambda a: abs(millis(a["time_utc"]) - x["time"]))
        action = next((a for a in [*beside, *near] if (a["id"], source) not in taken and gap_in(a, source)), None)
        if action:
            taken.add((action["id"], source))
        gap = gap_in(action, source) if action else skips.get((source, *neighbours[x["id"]]))
        found.append({**x, "action": action and action["id"], "gap": gap})
    return found


def _neighbours(lines, kept):
    """For each old line, the ids in this run of the nearest lines before and after it that are still there."""
    around, logs = {}, defaultdict(list)
    for x in lines:
        logs[x["source"]].append(x["id"])
    for ids in logs.values():
        for order, side in ((ids, 0), (ids[::-1], 1)):
            last = None
            for i in order:
                around.setdefault(i, [None, None])[side] = last
                last = kept.get(i, last)
    return around
