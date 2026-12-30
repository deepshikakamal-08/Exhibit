"""Joins lines of a Windows event file: the same connection, the same program, and what was done in which login.

Two logs of one computer, and logs of two computers, are different witnesses. Everything here links by numbers that
both lines hold (address and port, process number, logon number), and uses the time only to rule out a reused number.
"""
import ipaddress
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from functools import lru_cache
from statistics import median

from .. import config as c
from ..models import in_words
from ..parsers.windows import base

REMOTE_TYPES = (3, 8, 10)  # over the network, over the network with a readable password, remote desktop
LOG_NAMES = {"fortigate traffic": "Firewall log", "security": "Security log", "microsoft-windows-sysmon/operational": "Sysmon log"}


def log_name(channel):
    return LOG_NAMES.get(channel.lower(), f"{channel} log")


@dataclass
class Action:
    """The lines about one login, program start, new account or connection."""
    kind: str  # login | program | account | connection | check (a password that was right) | ticket | share | files | logging | rule
    host: str
    user: str | None
    when: object
    lines: list = field(default_factory=list)      # what shows the action itself
    network: list = field(default_factory=list)    # logins, tickets, shares: the connection it came over, seen by either computer
    touched: list = field(default_factory=list)    # programs only: file lines
    verdict: str | None = None                     # attack | review | guessing
    login_result: str | None = None
    source: str | None = None                      # the computer it came from, or its address
    title: str = ""                                # of the Sigma rule, for a line that only a rule reads

    @property
    def first(self):
        return self.lines[0]

    @property
    def ip(self):
        return self.first.src_ip


def seconds(a, b):
    return (b.when - a.when).total_seconds()


def logged(x):
    """The time as the log has it. `when` may be moved to compare computers whose clocks differ, but nothing shown ever is."""
    return x.when - timedelta(seconds=(x.lines[0] if isinstance(x, Action) else x).clock_fix_s)


class Network:
    """All connection lines, by their two ends. Ends that many computers share, such as ::1, say nothing between computers."""

    def __init__(self, events):
        self.confirmed = {}  # line of a computer -> the firewall line about the same connection
        self.by_ends, self.by_end, self.addresses = defaultdict(list), defaultdict(list), defaultdict(set)
        for e in events:
            if e.source != "network" or None in (e.src_ip, e.port, e.dst_ip, e.dst_port):
                continue
            self.by_ends[e.ends].append(e)
            for end in e.ends:
                self.by_end[end].append(e)
            if e.outbound and is_single(e.src_ip):
                self.addresses[e.host].add(e.src_ip)  # a computer opens connections from its own address

    def owner(self, ip):
        """The one computer in the file that uses this address, or None."""
        owners = [h for h, own in self.addresses.items() if ip in own]
        return owners[0] if len(owners) == 1 else None

    def of_login(self, login, checked):
        """Lines about the connection a login came over: same client address and port, and the other end is this computer."""
        e, found = login.first, []
        if not e.src_ip or not e.port:
            return found
        for n in self.by_end[e.src_ip, e.port]:
            here = n.host == e.host
            if not here and (not is_single(e.src_ip) or not self._reaches(n, e)):
                continue
            late = c.SAME_ACTION_S if here or {n.host, e.host} <= checked else c.PAIR_WINDOW_S
            if -late <= seconds(n, e) <= c.PAIR_WINDOW_S:  # a connection is opened before the login that uses it
                found.append(n)
        return found

    def _reaches(self, n, login):
        """Does this line of another computer show a connection to the computer of the login?"""
        others = {ip for ip, port in n.ends if (ip, port) != (login.src_ip, login.port)}
        return bool(others & self.addresses.get(login.host, set())) or any(x.host == login.host for x in self.by_ends[n.ends])


def is_single(ip):
    """An address that belongs to one computer only."""
    address = ipaddress.ip_address(ip)
    return not (address.is_loopback or address.is_multicast or address.is_unspecified or ip == "255.255.255.255")


def is_inside(ip):
    """An address of a private network, of the computer itself or for many receivers. All others are outside."""
    address = ipaddress.ip_address(ip)
    return address.is_private or address.is_link_local or address.is_multicast


def same_program(events):
    """Event 4688 and Sysmon event 1 about one start: same computer, process number and program, at most 2 seconds apart."""
    waiting, actions = defaultdict(list), []
    for e in events:
        if e.action != "run":
            continue
        key = (e.host, e.pid, (base(e.program) or "").lower())
        match = next((a for a in waiting[key] if e.pid is not None and all(x.channel != e.channel for x in a.lines)
                      and abs(seconds(a.first, e)) <= c.SAME_ACTION_S), None)
        if match:
            match.lines.append(e)
            continue
        action = Action("program", e.host, e.user, e.when, [e])
        waiting[key].append(action)
        actions.append(action)
    files = defaultdict(list)
    for e in events:
        if e.source == "file" and e.pid is not None and e.event_id in (11, 4663):
            files[e.host, e.pid, (base(e.program) or "").lower()].append(e)
    for key, starts in waiting.items():
        for a, following in zip(starts, [*starts[1:], None]):  # a process number is used again later
            a.touched = [e for e in files[key] if seconds(a, e) >= -c.SAME_ACTION_S and (following is None or e.when < following.when)]
    return actions


# ---------- clocks ----------

def _clock_pairs(events, network):
    """Connections and logins that two computers both recorded: {(host, host): [seconds the second is ahead]}.
    The first line of each computer counts, once per connection."""
    first = defaultdict(dict)  # connection -> computer -> its first line
    for ends, lines in network.by_ends.items():
        if all(is_single(ip) for ip, _ in ends) and all(port for _, port in ends):
            for e in lines:
                known = first[ends].get(e.host)
                if not known or e.when < known.when:
                    first[ends][e.host] = e
    for e in events:  # a login line names only one end, so it needs a line of the other computer that names both
        if e.action not in ("login_ok", "login_failed") or not e.src_ip or not e.port or not is_single(e.src_ip):
            continue
        for n in network.by_end[e.src_ip, e.port]:
            if n.host != e.host and network._reaches(n, e) and e.host not in first[n.ends]:
                first[n.ends][e.host] = e
    pairs = defaultdict(list)
    for seen in first.values():
        hosts = sorted(seen)
        for i, a in enumerate(hosts):
            for b in hosts[i + 1:]:
                if abs(ahead := seconds(seen[a], seen[b])) <= c.PAIR_WINDOW_S:
                    pairs[a, b].append(ahead)
    return pairs


def correct_clocks(events, lines_by_host, short):
    """Compares the computers' clocks. The computer with the most shared connections is the one the others are compared with.
    Its own clock is unproven, so the times are only put on one scale inside the engine, to link lines. logged() gives them back for the screen.
    Returns (clock report, computers whose clock was compared)."""
    pairs = _clock_pairs(events, Network(events))
    total = {h: sum(len(p) for hosts, p in pairs.items() if h in hosts) for h in lines_by_host}
    reference = max(sorted(total), key=lambda h: (total[h], lines_by_host[h]))
    ahead, count, todo = {reference: 0}, {reference: total[reference]}, [reference]
    while todo:  # a computer may only be linked to the reference through a third one
        known = todo.pop(0)
        for (a, b), found in sorted(pairs.items(), key=lambda p: -len(p[1])):
            other = b if a == known else a if b == known else None
            if other is None or other in ahead or len(found) < c.MIN_PAIRS:
                continue
            ahead[other] = round(ahead[known] + median(found if a == known else [-x for x in found]))
            count[other] = len(found)
            todo.append(other)
    checked = set(ahead) if len(ahead) > 1 else set()
    for e in events:
        if ahead.get(e.host):
            e.when -= timedelta(seconds=ahead[e.host])
            e.clock_fix_s = -ahead[e.host]
    report = []
    for host in sorted(lines_by_host, key=lambda h: (h != reference, short[h])):
        clock = {"source": "network", "host": short[host], "status": "reference", "clock_fix_s": 0, "pairs": None,
                 "note": f"{short[host]}: the clocks of the others are compared with this one. Its own error is unknown."}
        if host != reference and host in ahead:
            off = ahead[host]
            says = f"is {abs(off)} seconds {'behind' if off < 0 else 'ahead of'}" if off else "agrees to the second with"
            which = " It is not known which of the two is right, so the times stay as logged." if off else ""
            clock.update(status="compared", ahead_s=off, pairs=count[host],
                         note=f"{short[host]}: its clock {says} that of {short[reference]}. Middle value of {count[host]:,} connections both sides recorded.{which}")
        elif host != reference:
            n, other = max(((len(p), b if a == host else a) for (a, b), p in pairs.items() if host in (a, b)), default=(0, None))
            shared = "1 connection is" if n == 1 else f"{n} connections are"
            why = "No connection in its log is also in the log of another computer." if not n else \
                f"Only {shared} also in the log of {short[other]}, and {c.MIN_PAIRS} are needed." if n < c.MIN_PAIRS else \
                f"{shared} also in the log of {short[other]}, but the clock of that computer could not be checked either."
            clock.update(status="not_verified", pairs=n, note=f"{short[host]}: clock not verified. {why} Its times are left as logged.")
        report.append(clock)
    return report, checked


def zone_note(zones, short):
    """How local times became UTC, in words."""
    notes = []
    for (offset, how), hosts in _group(zones).items():
        sign, minutes = "-" if offset < 0 else "+", abs(offset) // 60
        zone = f"UTC{sign}{minutes // 60:02d}:{minutes % 60:02d}"
        names = in_words([short[h] for h in hosts])
        notes.append({"utc": f"Times of {names} have no time zone. {zone} is used, because Sysmon lines hold both the local and the UTC time.",
                      "arrival": f"Times of {names} have no time zone. {zone} is an estimate from when the collector received the lines.",
                      "unknown": f"Times of {names} have no time zone and nothing shows it. They are read as UTC, which may be wrong."}[how])
    return notes


def _group(zones):
    groups = defaultdict(list)
    for host, zone in zones.items():
        groups[zone].append(host)
    return groups


# ---------- actions ----------

def _source(e, network, short):
    """Where a login, ticket or share came from: a computer in the file if the address or name fits one, else as written, or None."""
    if e.src_ip and is_single(e.src_ip):
        owner = network.owner(e.src_ip)
        return short[owner] if owner else e.src_ip
    if e.src_ip:  # its own loopback address
        return short[e.host]
    if e.workstation:
        name = e.workstation.partition(".")[0].lower()
        return next((s for s in short.values() if s.partition(".")[0].lower() == name), e.workstation)
    return short[e.host] if e.program else None  # a program on this computer tried it


def _may_be_one(a, b):
    """The same source, or an address and a name that nothing in the file ties to different computers."""
    return a is not None and b is not None and (a == b or is_address(a) != is_address(b))


@lru_cache(maxsize=10_000)
def is_address(source):
    try:
        return bool(ipaddress.ip_address(source))
    except ValueError:
        return False


def _neighbours(tries, check):
    """The last try before the check and the first one after it that may be the same try. Looking at neighbours only keeps a flood fast."""
    middle = bisect_left(tries, check.when, key=lambda a: a.when)
    for steps in (range(middle - 1, -1, -1), range(middle, len(tries))):
        for i in steps:
            if abs(seconds(tries[i], check)) > c.SAME_ACTION_S:
                break
            if _may_be_one(tries[i].source, check.source):
                yield i
                break


def _join_checks(logins, checks):
    """Event 4776 on the domain controller and event 4625 on the computer that was tried are one try:
    same account, at most 2 seconds apart, and no other source. One line may give the source as an address and the other as a name."""
    waiting = defaultdict(lambda: defaultdict(list))  # account -> computer -> its failed logins in time order, not joined yet
    for a in sorted(logins, key=lambda a: a.when):
        if a.login_result == "login_failed":
            waiting[(a.user or "").lower()][a.host].append(a)
    left = []
    for check in checks:
        near = [(host, i) for host, tries in waiting[(check.user or "").lower()].items() if host != check.host for i in _neighbours(tries, check)]
        if near:
            host, i = min(near, key=lambda x: abs(seconds(waiting[check.user.lower()][x[0]][x[1]], check)))
            waiting[check.user.lower()][host].pop(i).lines.append(check.first)
        else:
            left.append(check)
    return left


def _shares(events, network, short, checked):
    """Events 5140 and 5145 about one opening. A share used for thousands of files is one action every 2 seconds."""
    last, actions = {}, []
    for e in events:
        if e.action != "share":
            continue
        name = (e.object or "").upper()
        key = (e.host, (e.user or "").lower(), e.src_ip, name)
        a = last.get(key)
        if a and seconds(a, e) <= c.SAME_ACTION_S:
            same = next((x for x in a.lines if x.event_id == e.event_id), None)
            if not same:
                a.lines.append(e)
                continue
            if name != "IPC$" or same.detail == e.detail:
                continue
        a = last[key] = Action("share", e.host, e.user, e.when, [e], source=_source(e, network, short))
        a.network = network.of_login(a, checked)
        actions.append(a)
    return actions


def build(events, checked, short):
    """Returns (actions in time order, network). events: in time order, clocks corrected."""
    network = Network(events)
    actions = same_program(events)
    logins, checks = [], []
    for e in events:
        if e.event_id == 4776 and e.action in ("password_ok", "login_failed"):
            failed = e.action == "login_failed"
            checks.append(Action("login" if failed else "check", e.host, e.user, e.when, [e], login_result="login_failed" if failed else "login_ok",
                                 source=_source(e, network, short)))
        elif e.action in ("login_ok", "login_failed", "ticket"):
            a = Action("ticket" if e.action == "ticket" else "login", e.host, e.user, e.when, [e], source=_source(e, network, short),
                       login_result=None if e.action == "ticket" else e.action)
            a.network = network.of_login(a, checked)
            (actions if e.action == "ticket" else logins).append(a)
        elif e.action == "account_created":
            actions.append(Action("account", e.host, e.user, e.when, [e]))
    actions += [*logins, *_join_checks(logins, [a for a in checks if a.kind == "login"]), *(a for a in checks if a.kind == "check")]
    actions += _shares(events, network, short, checked)
    return sorted(actions, key=lambda a: (a.when, a.first.line)), network


def is_remote(login, network):
    """A login that worked and names an address that is not this computer's own."""
    e = login.first
    return (login.login_result == "login_ok" and e.logon_type in REMOTE_TYPES and e.src_ip is not None
            and is_single(e.src_ip) and e.src_ip not in network.addresses.get(e.host, set()))
