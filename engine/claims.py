"""Writes the conclusions: how they got in, what they did, what changed, and what cannot be proven.

ATT&CK IDs were checked on attack.mitre.org (content v20.2) on 29 December 2026:
T1110.001 Password Guessing, T1078 Valid Accounts, T1213 Data from Information Repositories,
T1560 Archive Collected Data, T1565.001 Stored Data Manipulation.
"""
from collections import defaultdict

from . import config as c
from .models import Claim


def clock_time(a):
    return a.when.astimezone(c.LOCAL_ZONE).strftime("%d %b %Y %H:%M:%S IST")


def count(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def address_logs(a):
    """How many logs tie the address to this action. A match by time only counts as one."""
    return 1 if a.ip_by_time_only else ("auth" in a.lines) + ("network" in a.lines)


def build(actions, gaps, touched):
    claims = []

    def add(stage, text, group=(), sources=(), attack=(), extra_gaps=(), proven=True, address=False):
        """Status comes only from how many different logs hold a line that supports this exact claim.
        address=True: the claim names an address, which only auth.log and the firewall can support."""
        evidence = [e for a in group for s, e in a.lines.items() if s in sources]
        # Judge by the weakest action in the group
        logs = min((sum(s in a.lines for s in sources) for a in group), default=0)
        if address and logs:
            logs = min(logs, *(address_logs(a) for a in group))
            if any(a.ip_by_time_only for a in group):
                text += " The address was matched by time only."
        status = "not_proven" if not proven or logs == 0 else "single_source" if logs == 1 else "corroborated"
        linked = [g.id for g in gaps if any(a is b for a in touched[g.id] for b in group)]
        claims.append(Claim(f"claim-{len(claims) + 1}", stage, text, status, [e.id for e in evidence],
                            list(dict.fromkeys([*linked, *extra_gaps])),
                            list(attack) if status != "not_proven" else []))

    suspects = defaultdict(list)
    for a in actions:
        if any(e.score >= c.SUSPICIOUS for e in a.lines.values()):
            suspects[a.ip].append(a)

    if not suspects:
        add("entry", "No suspicious login stands out in these logs. That does not show that none happened.",
            extra_gaps=[g.id for g in gaps])
        add("action", "No suspicious actions stand out in these logs. That does not show that none happened.")
        add("impact", "No impact can be shown from these logs. Marks values are not logged.")
        return claims

    for ip, group in suspects.items():
        where = ip or "an unknown address"
        _entry(add, ip, where, group, actions)
        _actions(add, where, group)
        _impact(add, where, group, _nearby(group, gaps, touched, actions))
    return claims


def _nearby(group, gaps, touched, actions):
    """Gaps inside the suspicious period: by touched action, or by the lines on either side."""
    start, end = group[0].when, group[-1].when
    times = {e.id: e.when for a in actions for e in a.lines.values()}
    near = []
    for g in gaps:
        after, before = times.get(g.after_event), times.get(g.before_event)
        inside = g.kind != "orphan" and after and before and after <= end and before >= start
        if inside or any(start <= a.when <= end for a in touched[g.id]):
            near.append(g.id)
    return near


def _entry(add, ip, where, group, actions):
    first = group[0].when
    failed = [a for a in actions if ip and a.ip == ip and a.login_result == "login_failed"
              and abs((a.when - first).total_seconds()) <= 3600]
    if failed:
        users = ", ".join(sorted({a.user for a in failed}))
        add("entry", f"{count(len(failed), 'failed login')} from {where} for: {users}.",
            failed, ("auth", "process", "network"), ["T1110.001"], address=True)
    logins = [a for a in group if a.login_result == "login_ok"]
    for a in logins:
        # file_audit only shows the user list was read, not that the login worked, so it does not count.
        # A firewall line matched by time only cannot support the login either
        sources = ("auth", "process") if a.ip_by_time_only else ("auth", "process", "network")
        add("entry", f"{a.user} was logged in from {where} at {clock_time(a)}.", [a], sources, ["T1078"], address=True)
    active = [a for a in group if a.kind in ("view", "edit", "download")]
    if active and not logins:
        unclear = [a for a in actions if a.kind == "login" and a.login_result is None and a.ip == ip
                   and abs((a.when - first).total_seconds()) <= 3600]
        add("entry", f"How {where} got into the account is not shown: no successful login line was found.",
            unclear, proven=False)
    add("entry", f"Which person was using {where}. Logs show accounts and addresses, not people.", proven=False)


def _actions(add, where, group):
    logs = ("auth", "file", "process", "network")
    views = [a for a in group if a.kind == "view"]
    if views:
        users = ", ".join(sorted({a.user for a in views}))
        add("action", f"{users} opened the marks page {count(len(views), 'time')} from {where}.", views, logs, ["T1213"],
            address=True)
    for a in (a for a in group if a.kind == "edit"):
        # Only file_audit says which mark. The other logs only show that some mark was edited
        if "file" in a.lines:
            target = a.lines["file"].object.partition("#")[2] or "an unknown mark"
            add("action", f"{a.user} changed a mark at {clock_time(a)}.", [a], logs, ["T1565.001"])
            add("action", f"The mark changed at {clock_time(a)} was {target}.", [a], ("file",), ["T1565.001"])
        else:
            add("action", f"{a.user} changed a mark at {clock_time(a)}.", [a], logs, ["T1565.001"])
            add("action", f"Which mark was changed at {clock_time(a)} is unknown: no file_audit line.", [a],
                proven=False)
    for a in (a for a in group if a.kind == "download"):
        add("action", f"{a.user} made a zip of all marks at {clock_time(a)}.", [a],
            ("auth", "file", "process"), ["T1213", "T1560"])


def _impact(add, where, group, nearby):
    edits = [a for a in group if a.kind == "edit"]
    if edits:
        add("impact", f"Stored marks were changed {count(len(edits), 'time')} from {where}.", edits,
            ("auth", "file", "process"), ["T1565.001"], address=True)
        add("impact", "The old and new values of the changed marks. No log records mark values.", edits, proven=False)
    for a in (a for a in group if a.kind == "download"):
        size = a.lines["network"].object.split(", ")[-1] if "network" in a.lines else "an unknown number of bytes"
        add("impact", f"The marks zip was sent to {where} at {clock_time(a)} ({size}).", [a], ("auth", "network"),
            address=True)
        add("impact", "Whether the downloaded marks were opened, kept or shared.", [a], proven=False)
    if nearby:
        add("impact", f"Whether anyone removed log lines. {count(len(nearby), 'evidence gap')} in this period, "
                      "but each line was deleted or never logged, and the logs cannot tell which.",
            extra_gaps=nearby, proven=False)
