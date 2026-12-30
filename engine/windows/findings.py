"""Writes the facts of a Windows event file, with the same three proof labels as the exam portal.

A label counts different logs: the Security log and the Sysmon log of one computer, or logs of two computers.
Command lines can hold passwords, so a finding names the program only. The full line is in the evidence.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .. import config as c
from ..claims import count
from ..claims import times as all_times
from ..models import Claim, in_words
from ..parsers.windows import base
from . import document, logging_off
from .links import is_inside, log_name, logged, seconds
from .patterns import account


@dataclass
class RuleClaim(Claim):
    """A finding that comes from a Sigma rule, with what the rule's author says. The exam portal has no such claims."""
    rule: dict = field(default_factory=dict)


@dataclass
class Moment:
    when: object


def times(group):
    """As logged. One time per second, because many lines here share one."""
    return all_times([Moment(t) for t in sorted({logged(a).replace(microsecond=0) for a in group})])


def build(stories, waves, patterns, matches, actions, gaps, network, short, checked, chains=(), switched_off=(), removals=()):
    claims = []

    def add(stage, text, items=(), why="", topic="", proven=True, extra_gaps=(), review=True, attack=(), most=None, rule=None):
        """items: one list of lines for each thing the claim says. Rated by the item with the fewest logs behind it."""
        items = [list(x) for x in items]
        logs = min((len({(e.host, e.channel.lower()) for e in lines}) for lines in items), default=0)
        logs = min(logs, most or logs)
        status = "not_proven" if not proven or not logs else "single_source" if logs == 1 else "corroborated"
        cited = items if len(items) <= c.MAX_CITED else items[:c.MAX_CITED // 2] + items[-c.MAX_CITED // 2:]
        if len(cited) < len(items):
            why = f"{why} Only the first and last {c.MAX_CITED // 2} of {len(items):,} are listed as evidence.".strip()
        claims.append((RuleClaim if rule else Claim)(
            f"claim-{len(claims) + 1}", stage, text, status, list(dict.fromkeys(e.id for x in cited for e in x)),
            list(extra_gaps), list(attack) if status != "not_proven" else [], why, topic, review, **({"rule": rule} if rule else {})))

    def logs_of(items):
        """'the Security log and the Sysmon log of WORKSTATION6' for the lines behind a claim."""
        found = Counter((e.host, log_name(e.channel)) for x in items for e in x)
        hosts = list(dict.fromkeys(h for h, _ in found))
        return in_words([f"the {in_words([name for host, name in found if host == h])} of {short[h]}" for h in hosts])

    for r in removals:
        _recovery(add, r, short, logs_of)
    joined = {id(r.burst) for r in removals if r.burst}
    for x in switched_off:
        _logging(add, x, short, logs_of)
    for wave in waves:
        _guessing(add, wave, actions, short)
    for p in patterns:
        {"spraying": _spraying, "tickets": _tickets, "shares": _shares, "services": _services, "files": _files}[p.kind](add, p, actions, short, logs_of, **({"review": id(p) not in joined} if p.kind == "files" else {}))
    for s in stories:
        _entry(add, s, network, short, logs_of, checked)
        _work(add, s, short, logs_of)
        _impact(add, s, actions, short)
    near = _nearby(stories, [*waves, *(p.files or p.group for p in patterns), *([e for x in m.items for e in x] for m in matches), *(r.actions for r in removals)], gaps, network)
    if stories or waves or patterns or removals:
        if near:
            add("impact", f"Whether anyone removed log lines. {count(len(near), 'evidence gap')} in this period, but each line was deleted or "
                          "never logged, or left out of this file, and the logs cannot tell which.", proven=False, extra_gaps=near)
    else:
        add("entry", "No remote login is followed by a program start or a new account. That does not show that nothing happened.", review=False)
        add("action", "No program was started right after a remote login. That does not show that none was.", review=False)
        add("impact", "No impact can be shown: no new account is recorded.", review=False)
    for x in chains:
        if began := document.find(x, removals):
            _document(add, x, *began, short)
        starts = [p.start for p in x.programs if p.start]
        n, began = len(x.programs) + x.left_out, f" {times(starts[:1])}" if x.programs[0].start else ", whose own start is not in the logs"
        add("action", f"{n} programs on {short[x.host]} are linked in one chain. It begins with {x.programs[0].name}{began}.", [a.lines for a in starts],
            "Linked by the ID that Sysmon gives each program, or by a file that one wrote and another ran. Only Sysmon records these links. An installer also starts many programs.",
            "chain", most=1, review=not any((r.burst.files[0].host, r.burst.files[0].guid) in {p.key for p in x.programs} for r in removals if r.burst))
    for m in matches:
        _match(add, m, short, logs_of)
    if network.confirmed:
        _connections(add, patterns, matches, network, short)
    return claims


def _document(add, chain, office, started, short):
    """The first card of a likely attack. The link between the two programs is only in the Sysmon log."""
    line = next((e.object for e in office.start.lines if e.guid == office.key[1]), None) if office.start else None
    name = document.named_in(line)
    opened = f'was started{f' with the document "{name}"' if name else ""} on {short[chain.host]} {times([office.start])}' if office.start else f"ran on {short[chain.host]}. Its own start is not in the logs"
    ran = [p.start for p in started]
    add("entry", f"{office.name} {opened}{', and it' if office.start else '. It'} started {in_words(list(dict.fromkeys(p.name for p in started)))} {times(ran)}.",
        [*([office.start.lines] if office.start else []), *(a.lines for a in ran)],
        f"{'' if name else 'The logs do not name a document. ' if not office.start else 'The command line does not name a document. '}The logs do not show how the document reached this computer. "
        "The programs are linked by the ID that Sysmon gives each one.", "document", most=1, review=False)


def _match(add, m, short, logs_of):
    """One Sigma rule on one computer by one account. The rule's title is quoted, and says nothing about what really happened."""
    n = len(m.items)
    what = count(n, "program start" if m.starts == n else "line")
    why = ["A rule match is a lead, not proof."]
    if m.programs:
        why.append(f"Linked by process number to {_names(list(m.programs.values()))}.")
    for logins, how in ((m.logins, "session number"), (m.guessed, "account and time only")):
        if logins:
            why.append(f"Linked by {how} to {count(len(logins), 'login')} as {_names_of(a.user or 'unknown' for a in logins.values())} "
                       f"from {_names_of(a.ip or 'an address that was not logged' for a in logins.values())}.")
    if not m.logins and not m.guessed:
        why.append("No login in this file could be linked to it.")
    r = m.rule
    add("action", f'The Sigma rule "{r.title}" matches {what} on {short[m.host]}{f" by {m.user}" if m.user else ""} {times([x[0] for x in m.items])}.', m.items,
        " ".join(why), "sigma", rule={"title": r.title, "id": r.id, "author": r.author, "level": r.level, "link": r.link, "attack_ids": r.attack_ids,
                                      "innocent": r.innocent})


def _guessing(add, wave, actions, short):
    users, hosts = sorted({a.user or "unknown" for a in wave}), sorted({short[a.host] for a in wave})
    against = in_words(users) if len(users) <= 3 else f"{len(users):,} accounts"
    add("entry", f"Password guessing: {len(wave):,} failed logins against {against} recorded on {in_words(hosts)} {times(wave)}.", [a.lines for a in wave],
        "Far more failures in a short time than normal use.", "guessing", review=False, attack=["T1110"])
    ips = {a.ip for a in wave if a.ip}
    worked = [a for a in actions if a.login_result == "login_ok" and a.user in users and a.ip in ips
              and 0 <= seconds(wave[0], a) and seconds(wave[-1], a) <= c.FAILURE_WINDOW_S]
    if worked:
        names = in_words(sorted({a.user for a in worked})[:c.MANY_LISTED])
        add("entry", f"{count(len(worked), 'login')} from the same address worked during or soon after the guessing, as {names}.", [a.lines for a in worked],
            "Linked by account, address and time only. It could be the real user.", review=False, attack=["T1110"])
    else:
        add("entry", "Whether any of these guesses worked. No login could be linked to them.", proven=False, review=False)


def _spraying(add, p, actions, short, logs_of):
    tried = {account(a.user) for a in p.group}
    items = [a.lines for a in p.group]
    add("entry", f"Possible password spraying: {len(items):,} failed logins on {len(tried):,} accounts from {p.source} {times(p.group)}.", items,
        f"More accounts than one person has, with few tries on each. A server with old saved passwords looks the same. Recorded in {logs_of(items)}.", "spraying")
    worked = [a for a in actions if a.login_result == "login_ok" and a.source == p.source and account(a.user) in tried
              and 0 <= seconds(p.group[0], a) and seconds(p.group[-1], a) <= c.FAILURE_WINDOW_S]
    if worked:
        names = list(dict.fromkeys(a.user for a in worked))
        shown = in_words(names) if len(names) <= c.MANY_LISTED else f"{len(names):,} accounts"
        add("entry", f"{count(len(worked), 'login')} from the same source worked during or soon after, as {shown}.", [a.lines for a in worked],
            "Linked by account, source and time only. It could be the real user.")
    else:
        add("entry", "Whether any of these passwords worked. No login from the same source could be linked to them.", proven=False)


def _files(add, p, actions, short, logs_of, review=True):
    host, n = short[p.group[0].host], len(p.files)
    add("impact", f"{p.source} changed {n:,} user files on {host}{f' as {p.user}' if p.user else ''} {times(p.files)}.", [[e] for e in p.files],
        "Encrypting files for ransom looks like this. So do the first run of a file sync, a backup that is played back, and an archive being unpacked.", "files", review=review)
    add("impact", "Whether these files were encrypted. The lines hold the names of the files, not what is in them.", proven=False, review=review)
    if p.start:
        add("action", f"{p.source} was started on {host}{f' by {p.start.user}' if p.start.user else ''} {times([p.start])}.", [p.start.lines],
            f"Linked by process number to the {n:,} changed files. Shown by {logs_of([p.start.lines])}.", "program", review=review)
    else:
        add("action", f"When and by whom {p.source} was started on {host}. Its start is not in this file.", proven=False, review=review)


def _recovery(add, r, short, logs_of):
    """What was asked for, never that it worked. Together with many changed files it matches how ransomware behaves."""
    host, users = short[r.host], list(dict.fromkeys(a.user for a in r.actions if a.user))
    commands = [a.lines for a in r.actions]
    if r.burst:
        add("impact", f"Matches how ransomware behaves: on {host}, commands to {in_words(r.aims)} {times(r.actions)}, and {r.burst.source} changed {len(r.burst.files):,} user files "
                      f"{times(r.burst.files)}.", [*commands, *([e] for e in r.burst.files)],
            f"Two signs on one computer, at most {c.RANSOM_WINDOW_S // 60} minutes apart. The logs show the names of the files, not what was done to their contents.", "ransom",
            review=False, attack=["T1486", "T1490"])
    add("action", f"{count(len(r.actions), 'command')} on {host}{f' by {_names_of(users)}' if users else ''} to {in_words(r.aims)} {times(r.actions)}, with {_names(r.actions)}.", commands,
        f"The logs do not show whether it worked. Backup software and administrators also delete old copies. Shown by {logs_of(commands)}.", "recovery",
        review=not r.burst, attack=["T1490"] if r.burst else [])


def _logging(add, x, short, logs_of):
    """What Windows recorded, or only the command. Whether it is why lines are missing is never said, because no log shows that."""
    host, by = short[x.host], f" by {x.user}" if x.user else ""
    never = "This does not show that it caused any missing line. Administrators do this too."
    if not x.lines:
        add("action", f"{x.program} was started on {host}{by} with a command to {logging_off.aim(x)} {times(x.commands)}.", [[e] for e in x.commands],
            f"The logs do not show whether it worked. {never}", "logging")
        return
    items = [found for found in x.things.values() if found]
    logs = min(len({e.channel.lower() for e in found}) for found in items)
    text = logging_off.words(x)
    who = f"{by}{f' with {x.program}' if x.program else ''}" or ", and no line says by whom"
    add("action", f"On {host}, {text} {times(x.lines)}{who}.", [[*found, *x.commands] for found in items],
        f"Recorded in {logs_of(items)}.{' The command that asks for it is listed too.' if x.commands else ''} {never}", "logging", most=logs)


def _connections(add, patterns, matches, network, short):
    """Connections of the programs named in the findings above, with the firewall as a second log. Linked by process number and program."""
    programs = {}
    for e in [e for p in patterns if p.kind == "files" for e in p.files[:1]] + [x[0] for m in matches for x in m.items]:
        if e.pid is not None and e.program:
            programs.setdefault((e.host, e.pid, base(e.program).lower()), base(e.program))
    own = defaultdict(list)
    for same in network.by_ends.values():
        for e in same:
            if (key := (e.host, e.pid, (base(e.program) or "").lower())) in programs:
                own[key].append(e)
    for key, lines in list(own.items())[:c.MANY_LISTED]:
        lines.sort(key=lambda e: (e.when, e.line))
        both = [[e, network.confirmed[e.id]] for e in lines if e.id in network.confirmed]
        alone = [[e] for e in lines if e.id not in network.confirmed]
        for items, more, why in ((both, "", "The computer and the firewall both recorded them: same addresses, same ports, close in time."),
                                 (alone, " more" if both else "", _only_here([x[0] for x in alone]))):
            if items:
                add("action", f"{programs[key]} on {short[key[0]]} opened {len(items):,}{more} connection{'' if len(items) == 1 else 's'} "
                              f"to {_names_of(x[0].dst_ip for x in items)} {times([x[0] for x in items])}.", items, why, "connections")


def _only_here(lines):
    """Only what is known: no line was found, and whether the addresses are inside or outside."""
    outside = sum(not (is_inside(e.src_ip) and is_inside(e.dst_ip)) for e in lines)
    inside = len(lines) - outside
    said = ["Only the computer recorded them. The firewall log in this case holds no line with the same addresses and ports close in time."]
    if outside:
        said.append(f"{f'{outside:,} of them went' if inside else 'They went'} to or came from an outside address, and the log does not show why the firewall has no line.")
    if inside:
        said.append(f"{f'{inside:,} of them stayed' if outside else 'They stayed'} inside one network or between private ones. Such traffic often never reaches a firewall.")
    return " ".join(said)


def _names_of(values):
    names = list(dict.fromkeys(values))
    return in_words(names) if len(names) <= c.MANY_LISTED else f"{', '.join(names[:c.MANY_LISTED])} and {len(names) - c.MANY_LISTED:,} more"


def _came_from(add, p, what):
    if p.source:
        add("entry", f"{what} came from {p.source}.", [[*a.lines, *a.network] for a in p.group], "Rated by the line with the fewest logs behind it.")
    else:
        add("entry", f"Which computer {what[0].lower()}{what[1:]} came from. The lines name none, or more than one.", proven=False)


def _tickets(add, p, actions, short, logs_of):
    services = _names_of(a.first.object for a in p.group)
    n = len({account(a.first.object) for a in p.group})
    add("action", f"{p.user.partition('@')[0]} asked for weakly encrypted tickets of {n:,} service accounts {times(p.group)}: {services}.", [a.lines for a in p.group],
        "This is how Kerberoasting starts: the password of a service can be guessed from such a ticket. Old programs and monitoring tools also ask for them.",
        "tickets")
    _came_from(add, p, "The ticket requests")
    add("impact", "Whether the tickets were used to guess the passwords of these services. That happens outside these logs.", proven=False)


def _shares(add, p, actions, short, logs_of):
    hosts = list(dict.fromkeys(short[a.host] for a in p.group))
    add("action", f"{p.user} opened shares on {len(hosts):,} computers {times(p.group)}: {_names_of(hosts)}.", [a.lines for a in p.group],
        "Looking for shared folders looks like this. So do backups and administrators at work.", "shares")
    _came_from(add, p, "The share connections")
    add("impact", "Whether anything was copied from these shares. Opening a share does not show it.", proven=False)


def _services(add, p, actions, short, logs_of):
    hosts = list(dict.fromkeys(short[a.host] for a in p.group))
    where = hosts[0] if len(hosts) == 1 else f"{len(hosts):,} computers ({_names_of(hosts)})"
    add("action", f"{p.user} asked for the service control of {where} over the network {times(p.group)}.", [[e for e in a.lines if e.event_id == 5145] for a in p.group],
        "With it, services on another computer are listed, started, stopped or created. Administrators and management tools use it every day.", "services", most=1)
    _came_from(add, p, "The requests for service control")
    add("action", "Whether a service was created, started or changed this way. The line shows the request, not what was done with it.", proven=False)


def _entry(add, s, network, short, logs_of, checked):
    host = short[s.host]
    if not s.logins:
        add("entry", f"How {s.user or 'the account'} was signed in on {host}. No remote login in this file belongs to it.", proven=False, topic="login")
        return
    add("entry", f"{s.user} logged in to {host} over the network {times(s.logins)}.", [a.lines for a in s.logins],
        f"Only the Security log of {host} records that a login worked.", "login")
    seen = [[*a.lines, *a.network] for a in s.logins]
    others = [a.network for a in s.logins if a.network]
    why = f"The address and port of the login are also in {logs_of(others)}." if others else "Only the login line names the address."
    if len(others) not in (0, len(s.logins)):
        why += " Not for every one of these logins."
    if any(n.host != s.host and not {n.host, s.host} <= checked for n in sum(others, [])):
        why += " The clocks of these computers could not be compared."
    add("entry", f"The login came from {s.ip}.", seen, why)

    # The other end of the same connection, recorded by the computer that opened it
    origin = network.owner(s.ip)
    opened = [[n for n in a.network if n.host == origin and n.outbound] for a in s.logins]
    known = [x for x in opened if x]
    if origin and known:
        names = {base(n.program).lower(): base(n.program) for x in known for n in x if n.program}  # one log may write it in small letters
        programs = in_words([names[k] for k in sorted(names)]) or "an unknown program"
        some = "" if len(known) == len(opened) else f" This is recorded for {len(known)} of {len(opened)} logins."
        add("entry", f"The connection was opened on {short[origin]}, by {programs}.", known, f"Shown by {logs_of(known)}: same address and port as the login.{some}")
    else:
        add("entry", f"Which computer {s.ip} is. No computer in this file recorded the other end of the connection.", proven=False)
    add("entry", f"Which person was using the account {s.user}. Logs show accounts and addresses, not people.", proven=False)


def _names(programs):
    names = list(dict.fromkeys(base(a.first.program) or "unknown" for a in programs))
    return in_words(names) if len(names) <= c.MANY_LISTED else f"{', '.join(names[:c.MANY_LISTED])} and {len(names) - c.MANY_LISTED:,} more"


def _work(add, s, short, logs_of):
    host = short[s.host]
    if s.programs:
        items = [a.lines for a in s.programs]
        many = len(s.programs) > 1
        text = f"{count(len(s.programs), 'program')} {'were' if many else 'was'} started on {host} by {s.user} right after the remote login: {_names(s.programs)}."
        if s.by_time_only:
            add("action", text, items, "At least one is linked to the login by account and time only.", "program", most=1)
        else:
            add("action", text, items, f"Linked to the login by its session number. Shown by {logs_of(items)}.", "program")
        files = [e for a in s.programs for e in a.touched]
        if files:
            add("action", f"These programs created or opened {count(len({(e.object or '').lower() for e in files}), 'file')}.", [[e] for e in files],
                "Linked by process number.")
        add("action", "What these programs did beyond the lines cited here. A program start does not show its result.", proven=False)
    inside = [a for a in s.accounts if id(a) in s.in_session]
    if inside:
        login = s.logins[-1]
        add("action", f"{s.user} created {_accounts(inside)} in the same login session as the remote login.", [[*a.lines, *login.lines] for a in inside],
            "Linked by the session number, which only the Security log holds.", most=1)
    if not s.programs and not inside:
        add("action", f"{s.user or 'An unknown account'} created {_accounts(s.accounts)} on {host}.", [a.lines for a in s.accounts],
            f"Only the Security log of {host} records it.")


def _accounts(group):
    names = list(dict.fromkeys(a.first.object or "an unnamed account" for a in group))
    shown = in_words(names) if len(names) <= 3 else f"{len(names):,} accounts"
    return f"the account {shown}" if len(names) == 1 else shown if len(names) > 3 else f"the accounts {shown}"


def _impact(add, s, actions, short):
    host = short[s.host]
    if not s.accounts:
        add("impact", f"No impact can be shown: no new account is recorded for this activity on {host}.")
        return
    names = list(dict.fromkeys(a.first.object or "unnamed" for a in s.accounts))
    shown = in_words(names) if len(names) <= 3 else f"{len(names):,} in total"
    add("impact", f"{'A new account was' if len(s.accounts) == 1 else 'New accounts were'} created on {host} by {s.user or 'an unknown account'} "
                  f"{times(s.accounts)}: {shown}.", [a.lines for a in s.accounts], f"Only the Security log of {host} records it.", "account")
    used = [a for a in actions if a.login_result == "login_ok" and (a.user or "").lower() in {n.lower() for n in names} and a.when >= s.accounts[0].when]
    if used:
        add("impact", f"{count(len(used), 'later login')} used a new account.", [a.lines for a in used], "Linked by account name only.")
    else:
        add("impact", "Whether the new account was used, changed or removed later. No login with it is in this file, and changes to accounts are not read.",
            proven=False)


def _nearby(stories, waves, gaps, network):
    """Gaps in the logs of the computers involved, in the period of the unusual activity."""
    periods = []
    for s in stories:
        group = s.group
        periods.append(({s.host, network.owner(s.ip) if s.ip else None}, group[0].when, group[-1].when))
    periods += [({a.host for a in w}, w[0].when, w[-1].when) for w in waves]
    near = []
    for g in gaps:
        if any(g["_host"] in hosts and g["_from"] <= end and g["_to"] >= start for hosts, start, end in periods):
            near.append(g["id"])
    return near
