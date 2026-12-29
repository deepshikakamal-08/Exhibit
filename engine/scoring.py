"""Score = rule points + rarity points. Every point has a reason in plain English."""
from collections import Counter, defaultdict

from . import config as c


def score(actions, sources):
    history = defaultdict(int)   # user -> earlier actions
    first_seen = {}              # (user, address) -> (first time, earlier actions by the user at that moment)
    failures = defaultdict(list) # address -> failed logins
    known = [a for a in actions if a.kind]
    hours = Counter(a.when.astimezone(c.LOCAL_ZONE).hour for a in known)

    for a in known:
        points = []
        failed = a.login_result == "login_failed"

        # Rules
        if failed:
            points.append((c.POINTS_FAILED, "Failed login"))
        if a.kind == "edit":
            points.append((c.POINTS_EDIT, "Changed a mark"))
        if a.kind == "download":
            points.append((c.POINTS_DOWNLOAD, "Downloaded all marks"))
        if "auth" in sources and "auth" not in a.lines:
            points.append((c.POINTS_NO_AUTH_LINE, "No matching line in auth.log"))
        if a.ip and a.kind == "login":
            recent = [f for f in failures[a.ip] if (a.when - f.when).total_seconds() <= c.FAILURE_WINDOW_S]
            if failed:
                recent.append(a)
                failures[a.ip] = recent
                if len(recent) >= 3:
                    points.append((c.POINTS_MANY_FAILURES, f"{len(recent)} failed logins from {a.ip} in 10 minutes"))
            elif a.login_result == "login_ok" and len(recent) >= 2:
                points.append((c.POINTS_LOGIN_AFTER_FAILURES, f"Login worked after {len(recent)} failures from {a.ip}"))
            if recent and len({x.user for x in [*recent, a]}) >= 2:
                points.append((c.POINTS_SEVERAL_USERS, f"{a.ip} tried more than one user name in 10 minutes"))

        # Rarity
        if a.ip:
            first, earlier = first_seen.setdefault((a.user, a.ip), (a.when, history[a.user]))
            if earlier >= c.MIN_USER_HISTORY and (a.when - first).total_seconds() <= c.NEW_ADDRESS_S:
                how = " (address matched by time only)" if a.ip_by_time_only else ""
                points.append((c.POINTS_NEW_ADDRESS,
                               f"{a.ip} is new for {a.user}, who had {earlier} earlier actions from elsewhere{how}"))
                if a.login_result == "login_ok" or a.kind != "login":
                    points.append((c.POINTS_NEW_ADDRESS_ACTIVE, "Logged-in activity from that new address"))
        hour = a.when.astimezone(c.LOCAL_ZONE).hour
        if len(known) >= c.MIN_HISTORY and hours[hour] / len(known) < c.RARE_HOUR_SHARE:
            points.append((c.POINTS_RARE_HOUR, f"Only {hours[hour]} of {len(known)} actions happen between "
                                               f"{hour:02d}:00 and {hour:02d}:59 IST"))
        history[a.user] += 1
        for e in a.lines.values():
            e.score = sum(p for p, _ in points)
            e.reasons = [f"+{p} {why}" for p, why in points]
