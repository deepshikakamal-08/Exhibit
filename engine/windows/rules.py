"""Two rules about what follows a login, plus the password guessing rule of the exam portal, unchanged. patterns.py holds the others.

1. A program started right after a remote login, in that login's own session.
2. A new account was created.
Administrators do both every day, so on their own they are "unusual, needs review" and never an attack.
"""
from dataclasses import dataclass, field

from .. import config as c
from .. import guessing
from . import patterns
from .links import is_remote, seconds
from .patterns import is_person


@dataclass
class Story:
    """What one account did on one computer after logging in from one address."""
    host: str
    user: str | None
    ip: str | None = None
    logins: list = field(default_factory=list)
    programs: list = field(default_factory=list)
    accounts: list = field(default_factory=list)
    in_session: set = field(default_factory=set)  # ids of the accounts created in one of these login sessions
    by_time_only: bool = False                    # programs linked by account and time, not by session number

    @property
    def group(self):
        return sorted([*self.logins, *self.programs, *self.accounts], key=lambda a: a.when)


def _sessions(login):
    return {(login.host, s) for s in (login.first.session, login.first.other_session) if s}


def find(actions, network, events=()):
    """Marks actions and returns (stories, waves of password guessing, patterns)."""
    bursts = list(patterns.many_files(events, actions))
    found = [*patterns.find(actions, network), *bursts]
    actions += [a for p in bursts for a in p.group]
    actions.sort(key=lambda a: (a.when, a.first.line))
    how = {"spraying": ("review", c.POINTS_SPRAYING, "One source failed on many accounts, with few tries on each"),
           "tickets": ("review", c.POINTS_TICKETS, "One account asked for weakly encrypted tickets of several services"),
           "shares": ("review", c.POINTS_SHARES, "One account opened shares on several computers"),
           "services": ("review", c.POINTS_SERVICES, "Another computer asked for the service control of this one"),
           "files": ("review", c.POINTS_FILES, "One program changed very many user files in a short time")}
    for p in found:
        for a in p.group:
            _mark(a, *how[p.kind])
    sprayed = {id(a) for p in found if p.kind == "spraying" for a in p.group}
    waves = guessing.find([a for a in actions if a.kind in ("login", "check")])
    waves = [w for w in waves if not all(id(a) in sprayed for a in w)]  # already told as spraying
    for wave in waves:
        for a in wave:
            _mark(a, "guessing", c.POINTS_FAILED + c.POINTS_MASS_GUESSING, f"One of {len(wave):,} failed logins in a wave of password guessing")

    remote = [a for a in actions if a.kind == "login" and is_remote(a, network)]
    by_session = {}
    for login in remote:
        for key in _sessions(login):
            by_session.setdefault(key, login)
    stories = {}

    def story(host, user, ip):
        return stories.setdefault((host, (user or "").lower(), ip), Story(host, user, ip))

    def session_of(action):
        return next((by_session[action.host, e.session] for e in action.lines if (action.host, e.session) in by_session), None)

    def add_login(s, login):
        if login not in s.logins:
            s.logins.append(login)
            _mark(login, "review", c.POINTS_REMOTE_PROGRAM, "Remote login followed by a program start or a new account")

    for a in actions:
        if a.kind != "program":
            continue
        login, by_time = session_of(a), False
        if login and not -c.SAME_ACTION_S <= seconds(login, a) <= c.RIGHT_AFTER_S:
            continue
        if not login and is_person(a.user):
            login = next((x for x in reversed(remote) if x.host == a.host and (x.user or "").lower() == a.user.lower()
                          and 0 <= seconds(x, a) <= c.SAME_USER_S), None)
            by_time = bool(login)
        if login:
            s = story(login.host, login.user, login.ip)
            add_login(s, login)
            s.programs.append(a)
            s.by_time_only |= by_time
            _mark(a, "review", c.POINTS_REMOTE_PROGRAM, f"Started {max(0, int(seconds(login, a)))} seconds after a remote login by {login.user}")
    for a in actions:
        if a.kind != "account":
            continue
        login = session_of(a)
        s = story(login.host, login.user, login.ip) if login else story(a.host, a.user, None)
        if login:
            add_login(s, login)
            s.in_session.add(id(a))
        s.accounts.append(a)
        _mark(a, "review", c.POINTS_NEW_ACCOUNT, "A new account was created")
    for s in stories.values():
        s.logins.sort(key=lambda a: a.when)
    return sorted(stories.values(), key=lambda s: (not s.accounts, s.group[0].when)), waves, found


def _mark(action, verdict, points, why):
    if action.verdict:
        return
    action.verdict = verdict
    for e in action.lines:
        e.score, e.reasons = points, [f"+{points} {why}"]
