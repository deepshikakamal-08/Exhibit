"""Score = rule points + rarity points. Every point has a reason in plain English.

A high score alone is only "unusual". It counts as suspicious when the same address also shows a sign of attack,
which means password guessing. A new device, an odd hour or a missing line is not a sign of attack.
"""
from collections import Counter, defaultdict

from . import config as c
from . import guessing, outliers

RARE_HOUR = "almost nobody works at this hour"


def score(actions, sources):
    """Sets the points and the verdict of every action. Returns the waves of mass password guessing, and whether amounts could be compared."""
    known = [a for a in actions if a.kind]
    waves = guessing.find(known)
    wave_of = {id(a): w for w in waves for a in w}
    ordinary = [a for a in known if id(a) not in wave_of]  # a flood must not change what counts as normal
    hours = Counter(a.when.astimezone(c.LOCAL_ZONE).hour for a in ordinary)
    accounts = [(w, {a.user for a in w}) for w in waves]

    history = defaultdict(int)   # user -> earlier actions
    first_seen = {}              # (user, address) -> (first time, earlier actions by the user at that moment)
    failures = defaultdict(list) # address -> failed logins
    signs = defaultdict(list)    # address -> (time, kind, plain words) of each sign of attack
    all_points = []

    for a in known:
        points = []
        failed = a.login_result == "login_failed"
        in_wave = id(a) in wave_of

        # Rules
        if failed:
            points.append((c.POINTS_FAILED, "Failed login"))
        if in_wave:
            points.append((c.POINTS_MASS_GUESSING, f"One of {len(wave_of[id(a)]):,} failed logins in a wave of password guessing"))
        if a.kind == "edit":
            points.append((c.POINTS_EDIT, "Changed a mark"))
        if a.kind == "download":
            points.append((c.POINTS_DOWNLOAD, "Downloaded all marks"))
        if "auth" in sources and "auth" not in a.lines:
            points.append((c.POINTS_NO_AUTH_LINE, "No matching line in auth.log"))
            a.unusual.append("the login log has no line for some of it")
        if a.ip and a.kind == "login":
            recent = [f for f in failures[a.ip] if (a.when - f.when).total_seconds() <= c.FAILURE_WINDOW_S]
            if failed:
                recent.append(a)
                failures[a.ip] = recent
                if len(recent) >= c.MANY_FAILURES:
                    points.append((c.POINTS_MANY_FAILURES, f"{len(recent)} failed logins from {a.ip} in 10 minutes"))
                    signs[a.ip].append((a.when, "many", f"{a.ip} had {len(recent)} failed logins within 10 minutes."))
            elif a.login_result == "login_ok" and len(recent) >= 2:
                points.append((c.POINTS_LOGIN_AFTER_FAILURES, f"Login worked after {len(recent)} failures from {a.ip}"))
                signs[a.ip].append((a.when, "after", f"The login as {a.user} worked after {len(recent)} failed logins from {a.ip}."))
            if recent and len({x.user for x in [*recent, a]}) >= 2:
                points.append((c.POINTS_SEVERAL_USERS, f"{a.ip} tried more than one user name in 10 minutes"))

        # Logged in right after failed guesses, even if every login line is gone
        elif a.ip and sum(0 <= (a.when - f.when).total_seconds() <= c.FAILURE_WINDOW_S for f in failures[a.ip]) >= 2:
            signs[a.ip].append((a.when, "right after", f"{a.user} was active from {a.ip} right after failed logins from there."))

        # Rarity
        new = False
        if a.ip:
            first, earlier = first_seen.setdefault((a.user, a.ip), (a.when, history[a.user]))
            new = earlier >= c.MIN_USER_HISTORY and (a.when - first).total_seconds() <= c.NEW_ADDRESS_S
            if new:
                how = " (address matched by time only)" if a.ip_by_time_only else ""
                points.append((c.POINTS_NEW_ADDRESS,
                               f"{a.ip} is new for {a.user}, who had {earlier} earlier actions from elsewhere{how}"))
                a.unusual.append("the address is new for this account")
                if a.login_result == "login_ok" or a.kind != "login":
                    points.append((c.POINTS_NEW_ADDRESS_ACTIVE, "Logged-in activity from that new address"))
        hour = a.when.astimezone(c.LOCAL_ZONE).hour
        if len(ordinary) >= c.MIN_HISTORY and hours[hour] / len(ordinary) < c.RARE_HOUR_SHARE:
            points.append((c.POINTS_RARE_HOUR, f"Only {hours[hour]} of {len(ordinary)} actions happen between "
                                               f"{hour:02d}:00 and {hour:02d}:59 IST"))
            a.unusual.append(RARE_HOUR)

        # A login that worked while the same account was being guessed, from an address that is not the user's usual one
        if a.login_result == "login_ok" and a.ip:
            during = [w for w, users in accounts if a.user in users
                      and 0 <= (a.when - w[0].when).total_seconds()
                      and (a.when - w[-1].when).total_seconds() <= c.FAILURE_WINDOW_S]
            if during and (new or sum(f.ip == a.ip for f in during[0]) >= c.MANY_FAILURES):
                points.append((c.POINTS_LOGIN_DURING_GUESSING, f"Login worked while {a.user} was being guessed"))
                signs[a.ip].append((a.when, "during", f"{a.user} logged in from {a.ip} while that account was being guessed."))
                a.during = during[0]
        history[a.user] += not in_wave
        all_points.append((a, points))

    found, compared = outliers.find(ordinary)
    for o in found:
        for a in o.group:
            a.outliers.append(o)
        _mark_login(o, ordinary)

    for a, points in all_points:
        total = sum(p for p, _ in points)
        # An unusual amount or hour can be normal work, so it asks for a review and never helps to make an attack
        points += [(c.POINTS_OUTLIER, o.text) for o in a.outliers]
        reasons = [f"+{p} {why}" for p, why in points]
        if total >= c.SUSPICIOUS:
            a.signs = {kind: text for t, kind, text in signs.get(a.ip, []) if abs((a.when - t).total_seconds()) <= c.NEW_ADDRESS_S}
            a.verdict = "guessing" if id(a) in wave_of else "attack" if a.signs else "review"
        elif a.outliers:
            a.verdict, total = "review", sum(p for p, _ in points)
        if a.verdict == "review":
            if total >= c.SUSPICIOUS:
                reasons.append(f"Held at {c.SUSPICIOUS - 1}, not {total}: unusual, but nothing else supports an attack")
                total = c.SUSPICIOUS - 1
        for e in a.lines.values():
            e.score, e.reasons = total, reasons
    return waves, compared


def _mark_login(outlier, actions):
    """The login that the unusual work belongs to, so the case shows how it began."""
    first = outlier.group[0]
    logins = [a for a in actions if a.login_result == "login_ok" and a.user == first.user and a.ip == first.ip
              and 0 <= (first.when - a.when).total_seconds() <= c.SESSION_S]
    if logins and not logins[-1].verdict:
        logins[-1].verdict = "review"
