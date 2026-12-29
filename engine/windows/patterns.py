"""Three patterns that only show when many lines are read together. The limits and their reasons are in config.py.

  spraying  one source fails on many accounts, with few tries on each (ATT&CK T1110.003)
  tickets   one account asks for weakly encrypted tickets of several service accounts (T1558.003, Kerberoasting)
  shares    one account opens shares on several computers (T1135)
Backups, monitoring tools and servers with old saved passwords do the same, so all three are only for review.
The IDs were checked on attack.mitre.org on 30 December 2026.
"""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass

from .. import config as c
from .links import is_single, seconds

SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon"}
RIGHT_PASSWORD = {0xC0000071, 0xC0000224, 0xC0000193, 0xC0000072, 0xC000006F, 0xC0000070, 0xC000015B}  # expired, disabled, not now, not here
WEAK = 0x17                              # RC4, which is quick to guess offline
EVERY_LOGIN = {"SYSVOL", "NETLOGON", "PRINT$"}  # Windows opens these by itself
LIST_SHARES = "srvsvc"                   # the pipe behind "show me your shares". IPC$ alone serves many other things


@dataclass
class Pattern:
    kind: str           # spraying | tickets | shares
    user: str | None    # who, for tickets and shares
    source: str | None  # the computer or address behind it, if one is known
    group: list         # actions in time order


def account(user):
    """'LAB\\ada', 'ada@lab.example' and 'Ada' are one account."""
    return (user or "").rpartition("\\")[2].partition("@")[0].lower()


def is_person(user):
    """Computers and Windows itself log in to each other all day."""
    name = account(user)
    return bool(name) and not name.endswith("$") and name not in SERVICE_ACCOUNTS


def find(actions, network):
    known = [a for a in actions if is_person(a.user)]
    return [*_spraying(known), *_tickets(known), *_shares(known, network)]


def _by(actions, key):
    groups = defaultdict(list)
    for a in actions:
        if key(a):
            groups[key(a)].append(a)
    return groups


def _spraying(actions):
    failed = _by([a for a in actions if a.login_result == "login_failed" and a.first.status not in RIGHT_PASSWORD], lambda a: a.source)
    worked = _by([a for a in actions if a.login_result == "login_ok"], lambda a: a.source)
    for source, tries in failed.items():
        if group := _few_tries_each(tries, worked.get(source, [])):
            yield Pattern("spraying", None, source, group)


def _few_tries_each(tries, worked):
    """The tries in any window that holds enough accounts with few tries each, and more of them than accounts that got in.
    Without the second part, a server that many people use would look like spraying every Monday morning."""
    inside, ok, marked = defaultdict(deque), Counter(), {}
    low = end = ok_start = ok_end = 0
    before = False
    for start, first in enumerate(tries):
        entered = []
        while end < len(tries) and seconds(first, tries[end]) <= c.FAILURE_WINDOW_S:
            own = inside[account(tries[end].user)]
            low += (len(own) == 0) - (len(own) == c.SPRAY_TRIES)
            own.append(tries[end])
            entered.append(account(tries[end].user))
            end += 1
        while ok_end < len(worked) and seconds(first, worked[ok_end]) <= c.FAILURE_WINDOW_S:
            ok[account(worked[ok_end].user)] += 1
            ok_end += 1
        while ok_start < ok_end and worked[ok_start].when < first.when:
            ok[account(worked[ok_start].user)] -= 1
            ok_start += 1
        now = low >= c.SPRAY_ACCOUNTS and low > sum(n > 0 for n in ok.values())
        if now:
            for name in (entered if before else list(inside)):
                if 0 < len(inside[name]) <= c.SPRAY_TRIES:
                    marked.update((id(a), a) for a in inside[name])
        before = now
        own = inside[account(first.user)]
        own.popleft()
        low += (len(own) == c.SPRAY_TRIES) - (len(own) == 0)
    return sorted(marked.values(), key=lambda a: a.when)


def _many_different(group, key, least, window):
    """All actions in any window that holds at least `least` different keys."""
    inside, found, end, done = Counter(), [], 0, 0
    for start, first in enumerate(group):
        while end < len(group) and seconds(first, group[end]) <= window:
            inside[key(group[end])] += 1
            end += 1
        if len(inside) >= least:
            found += group[max(start, done):end]
            done = end
        inside[key(first)] -= 1
        if not inside[key(first)]:
            del inside[key(first)]
    return found


def _tickets(actions):
    asked = [a for a in actions if a.kind == "ticket" and a.first.encryption == WEAK and a.first.status == 0
             and is_person(a.first.object) and account(a.first.object) != "krbtgt"]
    for group in _by(asked, lambda a: account(a.user)).values():
        if found := _many_different(group, lambda a: account(a.first.object), c.ROAST_SERVICES, c.ROAST_WINDOW_S):
            yield Pattern("tickets", found[0].user, _one_source(found), found)


def _shares(actions, network):
    opened = [a for a in actions if a.kind == "share" and _counts(a, network)]
    for group in _by(opened, lambda a: account(a.user)).values():
        if found := _many_different(group, lambda a: a.host, c.SHARE_COMPUTERS, c.SHARE_WINDOW_S):
            yield Pattern("shares", found[0].user, _one_source(found), found)


def _counts(a, network):
    """Another computer's share, and not one that every login opens."""
    name, ip = (a.first.object or "").upper(), a.ip
    if not name or not ip or not is_single(ip) or ip in network.addresses.get(a.host, set()) or name in EVERY_LOGIN:
        return False
    return name != "IPC$" or any((e.detail or "").lower() == LIST_SHARES for e in a.lines)


def _one_source(group):
    sources = {a.source for a in group}
    return sources.pop() if len(sources) == 1 else None
