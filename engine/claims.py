"""Writes the facts: how someone got in, what they did, what changed, and what cannot be proven.
Whether it was an attack is a separate question, answered in assess.py. The facts read the same either way.

ATT&CK IDs were checked on attack.mitre.org (content v20.2) on 29 December 2026:
T1110 Brute Force, T1110.001 Password Guessing, T1078 Valid Accounts, T1213 Data from Information Repositories,
T1560 Archive Collected Data, T1565.001 Stored Data Manipulation.
"""
from collections import defaultdict

from . import config as c
from .models import LOG_NAMES, Claim, clock_time, in_words

ALL_LOGS = ("auth", "file", "process", "network")
NO_IMPACT = "No impact can be shown: no mark change or download is recorded"


def count(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def times(group):
    """'at 29 Dec 2026 15:52:12 IST', 'at 15:52:12 and 15:52:19 IST on 29 Dec 2026', or 'between ...' for many."""
    local = [a.when.astimezone(c.LOCAL_ZONE) for a in group]
    if len(group) == 1:
        return f"at {clock_time(group[0].when)}"
    if len(group) > c.MANY_LISTED:
        first, last = local[0], local[-1]
        if first.date() == last.date():
            return f"between {first:%H:%M:%S} and {last:%H:%M:%S} IST on {first:%d %b %Y}"
        return f"between {first:%d %b %Y %H:%M:%S} and {last:%d %b %Y %H:%M:%S} IST"
    if len({t.date() for t in local}) == 1:
        return f"at {in_words([f'{t:%H:%M:%S}' for t in local])} IST on {local[0]:%d %b %Y}"
    return f"at {in_words([f'{t:%d %b %Y %H:%M:%S}' for t in local])} IST"


def repeat(group):
    return "" if len(group) == 1 else f" {len(group)} times"


def by(group, key):
    """Split a list of actions into {key: actions}, in the order they first appear."""
    parts = defaultdict(list)
    for a in group:
        parts[key(a)].append(a)
    return parts


def address_logs(a):
    """How many logs tie the address to this action. A match by time only counts as one."""
    return 1 if a.ip_by_time_only else ("auth" in a.lines) + ("network" in a.lines)


def build(actions, gaps, touched, waves, lost, clock_status):
    """Returns the claims, and what each main finding is about (claim id -> kind and actions) for Defence Mode."""
    claims, subjects = [], {}
    touched_ids = {gap_id: {id(a) for a in group} for gap_id, group in touched.items()}

    def add(stage, text, group=(), sources=(), attack=(), extra_gaps=(), proven=True, address=False, why="",
            topic="", review=False, about=None):
        """Status comes only from how many different logs hold a line that supports this exact claim.
        A claim about several actions is only as strong as the weakest of them.
        address=True: the claim names an address, which only the login log and the firewall can support.
        about: kind and actions of a main finding that has no topic, because it is not supported."""
        group = list(group)
        cited = group if len(group) <= c.MAX_CITED else group[:c.MAX_CITED // 2] + group[-c.MAX_CITED // 2:]
        evidence = [e for a in cited for s, e in a.lines.items() if s in sources]
        # A firewall line matched by time only can support an address, never what was done
        support = [sum(s in a.lines and (address or s != "network" or not a.ip_by_time_only) for s in sources) for a in group]
        if address:
            support = [min(n, address_logs(a)) for n, a in zip(support, group)]
        logs = min(support, default=0)
        status = "not_proven" if not proven or logs == 0 else "single_source" if logs == 1 else "corroborated"
        if status != "not_proven" and not why:
            if address and any(a.ip_by_time_only for a in group):
                why = "For at least one of these, the address was matched by time only."
            elif min(logs, 2) < min(max(support), 2):
                why = "Rated by the weakest part: at least one of these is in a single log."
        if len(cited) < len(group) and evidence:
            why = f"{why} Only the first and last {c.MAX_CITED // 2} of {len(group):,} are listed as evidence.".strip()
        ids = {id(a) for a in group}
        linked = [g.id for g in gaps if ids & touched_ids[g.id]]
        claims.append(Claim(f"claim-{len(claims) + 1}", stage, text, status,
                            list(dict.fromkeys(e.id for e in evidence)),
                            list(dict.fromkeys([*linked, *extra_gaps])),
                            list(attack) if status != "not_proven" else [], why, topic, review))
        if topic or about:
            subjects[claims[-1].id] = about or (topic, group)

    def add_review(stage, text, group=(), sources=(), attack=(), **more):
        """The same facts, but no attack technique: nothing supports an attack."""
        add(stage, text, group, sources, review=True, **more)

    _lost(add, lost, gaps, clock_status)
    attack = [a for a in actions if a.verdict == "attack"]
    review = [a for a in actions if a.verdict == "review"]
    near = {}
    for wave in waves:
        _guessing(add, wave, attack)
        near.update(dict.fromkeys(_nearby(wave, gaps, touched, actions)))
    for ip, group in by(attack, lambda a: a.ip).items():
        _facts(add, ip, group, actions, lost)
        near.update(dict.fromkeys(_nearby(group, gaps, touched, actions)))
    if attack or waves:
        _unknowns(add, attack, list(near))
    # Changes and downloads matter most, so the account with the most of them comes first
    near_review = {}
    groups = by(review, lambda a: (a.ip, a.user)).items()
    for (ip, _), group in sorted(groups, key=lambda g: -sum(a.kind in ("edit", "download") for a in g[1])):
        _facts(add_review, ip, group, actions, lost)
        near_review.update(dict.fromkeys(_nearby(group, gaps, touched, actions)))
    if review:
        _unknowns(add_review, review, list(near_review))
    if not attack:
        _nothing_found(add, actions, waves, review, lost)
    return claims, subjects


def _facts(add, ip, group, actions, lost):
    where = ip or "an unknown address"
    _entry(add, ip, where, group, actions, lost)
    _actions(add, where, group)
    _impact(add, where, group)


def _lost(add, lost, gaps, clock_status):
    """A log that is gone is said first. It must never look like a clean result."""
    means = {
        "auth": ("entry", "How anyone signed in cannot be judged."),
        "network": ("entry", "Addresses cannot be checked against a second log."),
        "file": ("action", "Which marks were changed cannot be shown."),
        "process": ("action", "What ran on the server cannot be checked."),
    }
    for source, state in lost.items():
        stage, meaning = means[source]
        why = "Lines were deleted or never logged. This is not a clean result."
        if source == "auth" and clock_status == "estimated":
            why += " Addresses in this case come from the firewall log by time only, using an estimated clock."
        whole = [g.id for g in gaps if g.source == source and g.kind != "record_number"
                 and (g.kind == "silence" or g.after_event is g.before_event is None)]
        add(stage, f"The {LOG_NAMES[source]} {state}. {meaning}", extra_gaps=whole, proven=False, why=why, about=("lost", []))


def _nothing_found(add, actions, waves, review, lost):
    """No attack story. Say how little that means, and more so when a log is gone."""
    only_review = review and not waves  # then the facts about the unusual activity fill the screen

    def say(stage, thing, usual):
        if only_review:
            return
        if lost:
            logs = in_words([LOG_NAMES[s] for s in lost])
            add(stage, f"The logs that remain do not mark any {thing} as an attack. This is not a clean result, "
                       f"because the {logs} {'is' if len(lost) == 1 else 'are'} missing or incomplete.")
        elif review:
            add(stage, f"No {thing} is linked to the password guessing. Some other activity is unusual and needs review.")
        else:
            add(stage, usual)

    if "auth" not in lost and not waves:
        say("entry", "login", "No suspicious login stands out in these logs. That does not show that none happened.")
    if "auth" in lost and not only_review:
        for kind, thing in (("edit", "mark changes"), ("download", "downloads of all marks")):
            group = [a for a in actions if a.kind == kind]
            if group:
                add("action", f"{len(group):,} {thing} by {count(len({a.user for a in group}), 'account')} are recorded in the "
                              "logs that remain.", group, ALL_LOGS,
                    why="Without the login log, none of them can be called normal or suspicious.")
    say("action", "action", "No suspicious actions stand out in these logs. That does not show that none happened.")
    if "auth" in lost and not only_review and any(a.kind in ("edit", "download") for a in actions):
        add("impact", "Whether any of the recorded mark changes and downloads were harmful. Without the login log they cannot be judged.",
            proven=False)
    elif not only_review:
        add("impact", f"{NO_IMPACT} for any unusual activity.")


def _guessing(add, wave, attack):
    """Many failed logins close together, whatever the address."""
    users, addresses = sorted({a.user for a in wave}), sorted({a.ip for a in wave if a.ip})
    against = in_words(users) if len(users) <= 3 else f"{len(users):,} accounts"
    add("entry", f"Password guessing: {len(wave):,} failed logins against {against} between "
                 f"{clock_time(wave[0].when)} and {clock_time(wave[-1].when)}.", wave, ("auth", "process"), ["T1110"],
        why="Far more failures in a short time than normal use. A few may be honest typing mistakes.", topic="guessing")
    if addresses:
        source = addresses[0] if len(addresses) == 1 else f"{len(addresses):,} different addresses"
        add("entry", f"These failed logins came from {source}.", wave, ("auth", "network"), address=True)
    else:
        add("entry", "Where these failed logins came from.", wave, proven=False, why="No remaining line names an address.")
    inside = [a for a in attack if a.during is wave]
    for a in inside:
        add("entry", f"{a.user} logged in while that account was being guessed, {times([a])}.", [a],
            ("auth", "process", "network"), ["T1110"], why="Linked by account and time only. It could be the real user.")
    if not inside:
        add("entry", "Whether any of these guesses worked. No login could be linked to them.", proven=False)


def _nearby(group, gaps, touched, actions):
    """Gaps inside the suspicious period: by touched action, or by the lines on either side."""
    start, end = group[0].when, group[-1].when
    when = {e.id: e.when for a in actions for e in a.lines.values()}
    near = []
    for g in gaps:
        after, before = when.get(g.after_event), when.get(g.before_event)
        inside = g.kind != "orphan" and after and before and after <= end and before >= start
        if inside or any(start <= a.when <= end for a in touched[g.id]):
            near.append(g.id)
    return near


def _entry(add, ip, where, group, actions, lost):
    first = group[0].when
    logins = [a for a in group if a.login_result == "login_ok"]
    failed = [a for a in actions if ip and a.ip == ip and a.login_result == "login_failed"
              and abs((a.when - first).total_seconds()) <= c.NEAR_LOGIN_S]
    if failed:
        users = ", ".join(sorted({a.user for a in failed}))
        add("entry", f"{count(len(failed), 'failed login')} from {where} for: {users}.",
            failed, ("auth", "process", "network"), ["T1110.001"], address=True)

    # Same address, any user name: people often guess several names before one works
    success = next((a for a in logins if any(f.when < a.when for f in failed)), None)
    if success:
        before = [f for f in failed if f.when < success.when
                  and (success.when - f.when).total_seconds() <= c.NEAR_LOGIN_S]
        if before:
            users = in_words(sorted({a.user for a in before}))
            add("entry", f"{count(len(before), 'failed login')} using {users} and the later login as {success.user} "
                         f"{times([success])} came from the same address, {where}.",
                [*before, success], ("auth", "network"), ["T1110.001"], address=True,
                why="Linked by address only. More than one person can share an address."
                    + (" The later login was matched to it by time only." if success.ip_by_time_only else ""))

    active = [a for a in group if a.kind in ("view", "edit", "download")]
    if active and not logins:
        # The login may have lost its address in every log. The account and time can still be shown
        logins = [a for a in actions if a.login_result == "login_ok" and a.ip is None and a.user == active[0].user
                  and 0 <= (active[0].when - a.when).total_seconds() <= c.NEAR_LOGIN_S][-1:]
    for a in logins:
        # Without the login log, entry is not judged: no technique, and the card leads with the lost log
        _login(add, a, where, *([], "") if "auth" in lost else (["T1078"], "login"))
    if active and not logins:
        unclear = [a for a in actions if a.kind == "login" and a.login_result is None and a.ip == ip
                   and (ip or a.user == active[0].user)
                   and abs((a.when - first).total_seconds()) <= c.NEAR_LOGIN_S]
        add("entry", f"How {where} came to use the account is not shown: no successful login line was found.",
            unclear, proven=False, about=("login", active))
    add("entry", f"Which person was using {where}. Logs show accounts and addresses, not people.", proven=False)


def _login(add, a, where, attack=(), topic="login"):
    """That the account logged in, and where from, are two facts with different evidence."""
    # The file log only shows the user list was read, not that the login worked, so it does not count.
    # A firewall line matched by time only cannot support the login either
    sources = ("auth", "process") if a.ip_by_time_only else ("auth", "process", "network")
    logs = in_words([LOG_NAMES[s] for s in sources if s in a.lines])
    missing = "" if "auth" in a.lines else "The login log has no line for it. "
    only = "Only the" if missing else "Shown by the"
    add("entry", f"{a.user} logged in {times([a])}.", [a], sources, attack,
        why=f"{missing}{only} {logs}{' shows that it worked' if missing else ''}.", topic=topic, about=("login", [a]))

    if a.ip_by_time_only:
        why = "The login log has no line for it. The firewall saw only this address at that moment, a match by time alone."
    elif address_logs(a) == 2:
        why = "The login log and the firewall log name the same address and port."
    else:
        why = "Only the login log names the address."
    if a.ip:
        add("entry", f"The login by {a.user} {times([a])} came from {where}.", [a], ("auth", "network"),
            address=True, why=why)
    else:
        add("entry", f"Where the login by {a.user} {times([a])} came from.", [a], proven=False,
            why="No remaining line names an address for it.")


def _actions(add, where, group):
    for o in {id(o): o for a in group for o in a.outliers}.values():
        add("action", o.text, o.group, ALL_LOGS, topic="unusual", about=("unusual", o.group),
            why="Fixed rules compare amounts and hours. This may be normal work.")
    for user, views in by([a for a in group if a.kind == "view"], lambda a: a.user).items():
        add("action", f"{user} opened the marks page {count(len(views), 'time')} from {where}.", views, ALL_LOGS,
            ["T1213"], address=True, topic="view")
    edits = [a for a in group if a.kind == "edit"]
    for user, mine in by(edits, lambda a: a.user).items():
        what = "a mark" if len(mine) == 1 else f"marks{repeat(mine)},"
        add("action", f"{user} changed {what} {times(mine)}.", mine, ALL_LOGS, ["T1565.001"], topic="edit")
    # Only the file log says which mark. The other logs only show that some mark was edited
    marks = by(edits, _target)
    if len(marks) > c.MANY_LISTED:  # one sentence instead of one for each mark
        named = [a for a in edits if _target(a)]
        add("action", f"The file log names {len(marks) - (None in marks):,} different marks in {len(named):,} of these changes.",
            named, ("file",), ["T1565.001"])
        marks = {None: marks[None]} if None in marks else {}
    for target, same in marks.items():
        if target:
            add("action", f"The changed mark was {target}, {times(same)}.", same, ("file",), ["T1565.001"])
        else:
            add("action", f"Which mark was changed {times(same)} is unknown.", same, proven=False,
                why="The file log is the only log that names the mark, and it has no line for this.")
    for user, mine in by([a for a in group if a.kind == "download"], lambda a: a.user).items():
        add("action", f"{user} made a zip of all marks{repeat(mine)} {times(mine)}.", mine,
            ("auth", "file", "process"), ["T1213", "T1560"], topic="download")


def _target(a):
    """'STU012 Maths', or None when no line names the mark."""
    if "file" not in a.lines:
        return None
    return a.lines["file"].object.partition("#")[2].replace(".", " ") or None


def _impact(add, where, group):
    edits = [a for a in group if a.kind == "edit"]
    if edits:
        add("impact", f"Stored marks were changed {count(len(edits), 'time')} from {where}.", edits,
            ("auth", "file", "process"), ["T1565.001"], address=True, topic="edit")
    downloads = [a for a in group if a.kind == "download"]
    if downloads:
        sizes = [a.lines["network"].object.split(", ")[-1] if "network" in a.lines else "size unknown" for a in downloads]
        if len(sizes) > c.MANY_LISTED:
            known = sorted({int(s.split()[0]) for s in sizes if s != "size unknown"})
            sizes = ["size unknown for some"] * ("size unknown" in sizes)
            if known:
                sizes.insert(0, f"{known[0]} bytes each" if len(known) == 1 else f"{known[0]} to {known[-1]} bytes each")
        sizes = in_words(sizes)
        add("impact", f"The marks zip was sent to {where}{repeat(downloads)} {times(downloads)} ({sizes}).", downloads,
            ("auth", "network"), address=True, topic="download")
    if not edits and not downloads:
        add("impact", f"{NO_IMPACT} from {where}.")


def _unknowns(add, suspicious, nearby):
    """What the logs can never show. Said once for the whole case."""
    edits = [a for a in suspicious if a.kind == "edit"]
    downloads = [a for a in suspicious if a.kind == "download"]
    if edits:
        add("impact", "The old and new values of the changed marks. No log records mark values.", edits, proven=False)
    if downloads:
        add("impact", "Whether the downloaded marks were opened, kept or shared.", downloads, proven=False)
    if nearby:
        add("impact", f"Whether anyone removed log lines. {count(len(nearby), 'evidence gap')} in this period, "
                      "but each line was deleted or never logged, and the logs cannot tell which.",
            extra_gaps=nearby, proven=False)
