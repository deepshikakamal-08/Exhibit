"""Joins lines from different logs that describe the same action."""
from collections import defaultdict
from dataclasses import dataclass, field

from . import config as c


@dataclass
class Action:
    kind: str | None  # login | view | edit | download, None if unknown
    user: str | None
    when: object
    lines: dict = field(default_factory=dict)  # source -> Event
    ip: str | None = None
    ip_by_time_only: bool = False  # address taken from a firewall line that matches in time, nothing else
    verdict: str | None = None     # guessing | attack | review, set by scoring.py
    unusual: list = field(default_factory=list)  # plain words, for actions that need review
    outliers: list = field(default_factory=list)  # from outliers.py: too many, or at an odd hour
    signs: dict = field(default_factory=dict)    # signs of password guessing that support the verdict, in plain words
    during: list | None = None     # the wave of password guessing this login happened in

    @property
    def login_result(self):
        """login_ok, login_failed or None. file_audit cannot tell, it only shows the user list was read."""
        if self.kind != "login":
            return None
        if "auth" in self.lines:
            return self.lines["auth"].action
        if "process" in self.lines:
            return self.lines["process"].object.removeprefix("portal ")
        return None


def kind_of(e):
    """What sort of action a line describes, or None if we do not know."""
    names = {"login_ok": "login", "login_failed": "login", "view_marks": "view",
             "edit_mark": "edit", "download_marks": "download"}
    if e.source == "auth":
        return names.get(e.action)
    if e.source == "process":
        if "zip_marks.py" in e.object:
            return "download"
        return names.get(e.object.removeprefix("portal "))
    if e.source == "file":
        if e.action == "read":
            return {"data/users.json": "login", "data/marks.csv": "view"}.get(e.object)
        return {"modify": "edit", "export": "download"}.get(e.action)
    return None


def apart(a, b):
    """Whole seconds between two times. Some logs keep only whole seconds."""
    return abs(int(a.timestamp()) - int(b.timestamp()))


def join(events, network_clock_ok):
    """Closest times first, everywhere: a line never takes the place of one that fits better."""
    groups = defaultdict(list)
    for e in events:  # already in time order
        kind = kind_of(e)
        if kind:
            groups[kind, e.user].append(e)
    actions = [a for (kind, user), lines in groups.items() for a in _join_one(kind, user, lines)]
    if network_clock_ok:
        _join_network(actions, [e for e in events if e.source == "network"])
    written = {e.id: i for i, e in enumerate(events)}  # settles the order inside one second
    return sorted(actions, key=lambda a: (a.when, min(written[e.id] for e in a.lines.values())))


def _join_one(kind, user, lines):
    """Join the login, file and program lines of one user and one kind of action."""
    actions, by_second = [], defaultdict(list)
    for e in lines:
        second = by_second[int(e.when.timestamp())]
        action = next((a for a in second if e.source not in a.lines), None)
        if not action:
            action = Action(kind, user, e.when)
            actions.append(action)
            second.append(action)
        action.lines[e.source] = e
    # Then lines a second or two apart, but only between actions that miss exactly each other's lines
    for limit in range(1, c.SAME_ACTION_S + 1):
        joined, recent = [], []
        for b in actions:
            recent = [a for a in recent if apart(a.when, b.when) <= limit]
            a = next((a for a in recent if apart(a.when, b.when) == limit and not a.lines.keys() & b.lines.keys()), None)
            if a:
                a.lines.update(b.lines)
                continue
            joined.append(b)
            if len(b.lines) < 3:
                recent.append(b)
        actions = joined
    for a in actions:
        if "auth" in a.lines:
            a.ip = a.lines["auth"].src_ip
    return actions


def _written_order(action, actions):
    """Several actions can share one connection within a second or two, so times cannot say which firewall line
    belongs to which action. Each log is written in order, so give the lines out in that order."""
    line = action.lines["network"]
    same = [a for a in actions if apart(a.when, action.when) <= c.SAME_ACTION_S and "network" in a.lines
            and (a.lines["network"].src_ip, a.lines["network"].port) == (line.src_ip, line.port)]
    for source in ("process", "file"):
        if all(source in a.lines for a in same):
            same.sort(key=lambda a: a.lines[source].line)
            network = sorted((a.lines["network"] for a in same), key=lambda e: e.line)
            for a, e in zip(same, network):
                a.lines["network"] = e
            return


def _join_network(actions, network):
    by_client, no_auth = defaultdict(list), defaultdict(list)
    for a in actions:
        if "auth" in a.lines:
            by_client[a.ip, a.lines["auth"].port].append(a)
        else:
            no_auth[int(a.when.timestamp())].append(a)
    by_second = defaultdict(list)
    for a in actions:
        by_second[int(a.when.timestamp())].append(a)
    left = network
    for limit in range(c.SAME_ACTION_S + 1):
        waiting, left = left, []
        for e in waiting:
            match = next((a for a in by_client[e.src_ip, e.port]
                          if "network" not in a.lines and apart(a.when, e.when) == limit), None)
            if match:
                match.lines["network"] = e
            else:
                left.append(e)

    # No auth line means no address to match on. Accept a time match only when every spare firewall line
    # near that moment comes from one address, so the address is not a choice between several
    def near(e):
        second = int(e.when.timestamp())
        return [a for s in range(second - c.SAME_ACTION_S, second + c.SAME_ACTION_S + 1) for a in no_auth.get(s, [])]

    spare = defaultdict(set)  # second -> addresses that could belong to an action without an auth line
    for e in left:
        if near(e):
            spare[int(e.when.timestamp())].add(e.src_ip)
    for e in left:
        candidates = [a for a in near(e) if "network" not in a.lines]
        second, reach = int(e.when.timestamp()), 2 * c.SAME_ACTION_S
        addresses = set().union(*(spare.get(s, ()) for s in range(second - reach, second + reach + 1)))
        if candidates and len(addresses) == 1:
            action = min(candidates, key=lambda a: apart(a.when, e.when))
            action.lines["network"] = e
            action.ip, action.ip_by_time_only = e.src_ip, True
            second = int(action.when.timestamp())
            _written_order(action, [a for s in range(second - c.SAME_ACTION_S, second + c.SAME_ACTION_S + 1)
                                    for a in by_second.get(s, [])])
        else:
            actions.append(Action(None, None, e.when, {"network": e}, e.src_ip))
