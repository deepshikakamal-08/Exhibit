"""Investigates one Windows event file: many logs, several computers. The exam portal's analysis is not touched by this.

  parsers/windows.py  lines to events, and a count of every kind that is not read
  links.py            clocks of the computers, and lines that belong together
  rules.py            two general rules, and the password guessing rule of the exam portal
  patterns.py         password spraying, Kerberoasting and share discovery
  exports.py          Splunk exports: Sysmon lines, and firewall lines beside them
  firewall.py         time zone and clock error of the firewall, and which of its lines is about which connection
  weaker.py           lines that match a public rule of level medium. A list of its own, no finding
  innocent.py         innocent explanations for the ransomware finding ("Challenge this")
  ransom.py           commands that remove ways to restore files, and whether many files were changed close to them
  logging_off.py      logging that was switched off, cleared or moved
  chains.py           programs that started each other, or ran a file that another one wrote
  sigma/, leads.py    public detection rules, and what their matches are linked to
  findings.py         the facts with their proof labels
The result has the same shape as an exam portal case, plus "kind": "windows".
"""
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import timedelta

from .. import config as c
from .. import instructions
from ..claims import count
from ..models import in_words, iso
from ..parsers import windows as parser
from . import chains as chain_steps
from . import findings, firewall, innocent, leads, links, logging_off, ransom, rules, weaker
from .exports import Exports
from .patterns import account

CAUSE = "The missing data was deleted, never logged, or left out of this file. The logs alone cannot tell which."


def steps(name, data, imported=False):
    """imported: by the import command, which has no browser that must stay quick."""
    checker = leads.Checker(c.IMPORT_SIGMA_SECONDS if imported else None)
    yield from _investigate(name, parser.parse(name, data, checker, c.IMPORT_LINES if imported else None), checker)


def steps_of_exports(paths, computer=None):
    """Splunk exports. computer: read only this one, and the firewall lines with its address."""
    exports, checker = Exports(paths, computer), leads.Checker(c.IMPORT_SIGMA_SECONDS)
    yield from _investigate("", exports.read(checker), checker, exports)


def _investigate(name, found, checker, exports=None):
    events, others, lines, report, zones = found
    walls = exports.firewall if exports else []
    yield "read", len(lines) + len(report["bad_lines"]) + report["copies"] + len(walls)
    lines_by_host = Counter(x.host for x in lines)
    short = short_names(lines_by_host)
    clocks, checked = links.correct_clocks(events + others, lines_by_host, short) if lines else ([], set())
    wall_clocks, sure = firewall.correct_clocks(walls, events)
    clocks += wall_clocks
    yield "clocks", sum(x["pairs"] or 0 for x in clocks)

    fixes = {h: next((x["clock_fix_s"] for x in clocks if x["host"] == short[h]), 0) for h in lines_by_host}
    gaps, beside = number_gaps(name, lines, zones, fixes, {int(e.id[4:]): e for e in events + others}, short)
    if exports:
        for e in beside:
            exports.place(e)
        short.update({x["host"]: x["host"] for x in wall_clocks})
        report["events"] += len(walls)
    walls.sort(key=lambda e: e.when)
    events += beside + walls
    events.sort(key=lambda e: (e.when, e.line))  # links.build needs them in this order
    yield "gaps", len(gaps)

    actions, network = links.build(events, checked | sure, short)
    network.confirmed = firewall.match(walls, [e for e in events if not e.id.startswith("fw-")], sure)
    stories, waves, patterns = rules.find(actions, network, events)
    switched_off = logging_off.find(actions, events)
    removals = ransom.find(actions, patterns)
    matches, left_out = leads.find(actions, events, others, checker.hits)
    events = sorted(events + others, key=lambda e: (e.when, e.line))
    chains = chain_steps.find(actions, events, checker.hits, patterns)
    claims = findings.build(stories, waves, patterns, matches, actions, gaps, network, short, checked, chains, switched_off, removals)
    about_rules = leads.shown(checker, left_out)
    weak = weaker.shown(checker.weaker, {e.id for e in events}, exports, short)
    # Only names and command lines are checked: the fixed English text of Windows events is not written by anyone in the case
    ai_text = instructions.find((_words(e) for e in events), [(b.get("file", name), b["line"], b["raw"]) for b in report["bad_lines"]], claims, [])
    challenges = innocent.challenge(claims, removals, chains)
    yield "claims", len(claims)

    raw_wanted = {i for x in claims for i in x.evidence} | {i for g in gaps for i in (g["after_event"], g["before_event"])}
    raw_wanted |= {i for x in challenges for e in x["explanations"] for i in e["evidence"]}
    raw_wanted |= {i for x in weak["leads"] for i in x["events"]}
    raw_wanted |= {e.id for a in actions if a.verdict for e in a.lines}
    span = max(e.when for e in events) - min(e.when for e in events) if events else timedelta(0)
    result = {
        "kind": "windows",
        "files": exports.files if exports else [report],
        "suspicious_score": c.SUSPICIOUS,
        "lost_logs": [],
        "clocks": clocks,
        "gaps": [{k: v for k, v in g.items() if not k.startswith("_")} for g in gaps],
        "assessment": assess(stories, waves, patterns, matches, events, report, ai_text, short, (exports.filters() if exports else []) + leads.unchecked(about_rules), switched_off, removals, weak["found"]),
        "ml": {"state": "off", "notes": [], "text": f"Rules only. ML is off for Windows event files. This one covers {_length(span)}, "
                                                    "so there is no history to learn from." if span < timedelta(days=c.COMPARE_DAYS) else
               "Rules only. ML is off for Windows event files, because it was built and measured on exam portal logs only."},
        "claims": [asdict(x) for x in claims],
        "challenges": challenges,
        "chains": chain_steps.show(chains, short),
        "actions": show_actions(actions, network, gaps, short),
        "sigma": about_rules,
        "weaker": weak,
        "limitations": leads.limits(about_rules) + weaker.limits(weak) + (exports.limitations() + _seen_by_firewall(events, network) if exports else [])
        + limitations(report, zones, clocks, short)}
    # A big import holds a million lines. Each is freed as soon as it is written down, so they are never in memory twice
    del found, others, lines, walls, stories, waves, patterns, matches, claims, actions, network, ai_text, chains, switched_off, removals
    if exports:
        exports.firewall = []
    for i, e in enumerate(events):
        events[i] = _shown(e, short, e.id in raw_wanted)
    events.sort(key=lambda d: (d["time_utc"], d["line"]))
    result["events"] = events
    yield "result", result


def short_names(hosts):
    """'WORKSTATION5' for 'WORKSTATION5.theshire.local', unless two computers would then look the same."""
    first = Counter(h.partition(".")[0].lower() for h in hosts)
    return {h: h.partition(".")[0] if first[h.partition(".")[0].lower()] == 1 else h for h in hosts}


def _seen_by_firewall(events, network):
    """How many connections of the computers the firewall also recorded."""
    if not any(e.id.startswith("fw-") for e in events):
        return []
    own = [e for e in firewall.complete(events) if not e.id.startswith("fw-")]
    left = [e for e in own if e.id not in network.confirmed]
    outside = sum(not (links.is_inside(e.src_ip) and links.is_inside(e.dst_ip)) for e in left)
    return [f"The firewall log also holds {len(own) - len(left):,} of {len(own):,} connections of the computers: both addresses, both ports, and at most "
            f"{c.FIREWALL_MATCH_S} seconds apart. The others: {outside:,} with an outside address and {len(left) - outside:,} without. The logs do not show why the firewall has no line about them, "
            "so they are not counted as evidence gaps."]


def _length(span):
    minutes = round(span.total_seconds() / 60)
    return "about 1 minute" if minutes <= 1 else f"about {minutes} minutes" if minutes < 120 else f"about {round(minutes / 60)} hours"


def _words(e):
    """The event with only the parts a person can write."""
    return parser.WindowsEvent(id=e.id, source=e.source, raw_time="", when=e.when, file=e.file, line=e.line, raw="", user=e.user,
                               object=e.object, host=e.host, channel=e.channel)


def _shown(e, short, whole):
    e.when, e.clock_fix_s = links.logged(e), 0
    d = e.report()
    for name in ("guid", "parent_guid", "parent", "logging"):  # used up by chains.py, and still in the raw line
        del d[name]
    d["log"] = f"{short[e.host]}, {links.log_name(e.channel)}"
    if not whole and len(e.raw) > c.WINDOWS_RAW_CHARS:
        d["raw"] = f"{e.raw[:c.WINDOWS_RAW_CHARS]}... (cut here for the screen, the whole line is line {e.line} of the stored file)"
    return d


# ---------- gaps ----------

def number_gaps(name, lines, zones, fixes, events, short):
    """Skipped record numbers. Every computer and every log on it counts on its own.
    The collector mixes the logs and does not keep the order, so lines are put in order of their numbers first."""
    logs = defaultdict(list)
    for x in lines:
        if x.record_no is not None:
            logs[x.host, x.channel].append(x)
    gaps, beside = [], {}

    def when(x):
        return parser.when_of(x, zones.get(x.host.lower(), (0, ""))[0]) + timedelta(seconds=fixes[x.host])

    def event_id(x):
        if x.number not in events and x.number not in beside:
            e = beside[x.number] = parser.bare_event(name, x, zones.get(x.host.lower(), (0, ""))[0])
            e.when, e.clock_fix_s = when(x), fixes[x.host]
        return f"win-{x.number}"

    for (host, channel), rows in sorted(logs.items()):
        rows.sort(key=lambda x: x.record_no)
        skips = [(a, b) for a, b in zip(rows, rows[1:]) if b.record_no - a.record_no > 1]
        log = f"{short[host]}, {links.log_name(channel)}"
        if len(skips) > c.MANY_SKIPS:
            missing = sum(b.record_no - a.record_no - 1 for a, b in skips)
            first, last = skips[0][0], skips[-1][1]
            gaps.append({"note": f"Numbers skip in {len(skips):,} places between {first.record_no} and {last.record_no}, {missing:,} numbers in all. {CAUSE}",
                         "after_event": None, "before_event": None, "missing_count": missing, "log": log, "_host": host, "_from": when(first), "_to": when(last)})
            continue
        for a, b in skips:
            gaps.append({"note": f"Numbers jump from {a.record_no} to {b.record_no}. {CAUSE}", "after_event": event_id(a), "before_event": event_id(b),
                         "missing_count": b.record_no - a.record_no - 1, "log": log, "_host": host, "_from": when(a), "_to": when(b)})
    for number, g in enumerate(gaps, 1):
        source = events[int(g["after_event"][4:])].source if g["after_event"] and int(g["after_event"][4:]) in events else "other"
        g.update(id=f"gap-{number}", source=source, kind="record_number", evidence=[])
    return gaps, list(beside.values())


# ---------- assessment and what the screens need ----------

def assess(stories, waves, patterns, matches, events, report, ai_text, short, incomplete=(), switched_off=(), removals=(), weak=0):
    """The same verdicts as for the exam portal. Only password guessing, or both signs of ransom.py together, make it "attack"."""
    both = [r for r in removals if r.burst]
    reasons = [f"Matches how ransomware behaves: on {short[r.host]}, commands to {in_words(r.aims)}, and {r.burst.source} changed {len(r.burst.files):,} user files, "
               f"at most {c.RANSOM_WINDOW_S // 60} minutes apart." for r in both]
    reasons += [f"On {short[r.host]}, {count(len(r.actions), 'command')} to {in_words(r.aims)}." for r in removals if not r.burst]
    reasons += [f"On {short[x.host]}, {logging_off.words(x)}." if x.lines else f"On {short[x.host]}, {x.program} was started with a command to {logging_off.aim(x)}. The logs do not show whether it worked."
               for x in switched_off[:c.MANY_LISTED]]
    if len(switched_off) > c.MANY_LISTED:
        reasons.append(f"{len(switched_off) - c.MANY_LISTED:,} more changes that switch off, clear or move logs.")
    reasons += incomplete
    for wave in waves:
        users = {a.user for a in wave}
        reasons.append(f"{len(wave):,} failed logins against {count(len(users), 'account')} came close together.")
    for p in patterns:
        n = len({counted(a, p.kind) for a in p.group})
        if p.kind == "files":
            reasons.append(f"{p.source} changed {len(p.files):,} user files on {short[p.group[0].host]} in a short time.")
            continue
        reasons.append({"spraying": f"Possible password spraying: {p.source} failed on {n:,} accounts, with few tries on each.",
                        "tickets": f"Possible Kerberoasting: {(p.user or '').partition('@')[0]} asked for weakly encrypted tickets of {n:,} service accounts.",
                        "shares": f"{p.user} opened shares on {n:,} computers.",
                        "services": f"{p.user} asked for the service control of {short[p.group[0].host] if n == 1 else f'{n:,} computers'} from {p.source or 'another computer'}."}[p.kind])
    kinds = {p.kind for p in patterns}
    for s in stories:
        where = f"on {short[s.host]}"
        if s.programs:
            text = f"{count(len(s.programs), 'program')} started {where} right after a remote login by {s.user} from {s.ip}."
            reasons.append(text)
        if s.accounts:
            reasons.append(f"{count(len(s.accounts), 'new account')} {'was' if len(s.accounts) == 1 else 'were'} created {where} by {s.user or 'an unknown account'}.")
    if matches:
        titles, critical = {}, {m.rule.id for m in matches if m.rule.level == "critical"}
        for m in matches:
            titles[m.rule.id] = m.rule.title
        many = len(titles) != 1
        reasons.append(f"{count(len(titles), 'Sigma rule')} {'match' if many else 'matches'}{f', {len(critical)} of them critical' if critical and many else ''}: "
                       + in_words([f'"{t}"' for t in list(titles.values())[:3]] + ([f"{len(titles) - 3} more"] if len(titles) > 3 else [])) + ".")
    logins = [e for e in events if e.action == "login_ok"]
    if waves:
        verdict, note = "attack", "Fixed rules decide this. It is not proof: a broken program or an old system can look the same."
    elif both:
        verdict, note = "attack", ("Fixed rules decide this. It is not proof: the logs show the names of files, not what was done to their contents. "
                                   "Backup software that removes old copies while it restores files could look the same.")
    elif stories or patterns:
        verdict, note = "review", "It may be normal administration, such as remote support or an installation. A person should check."
        innocent = {"spraying": "a server with old saved passwords", "tickets": "a monitoring tool or an old program", "shares": "a backup or an administrator at work",
                    "services": "an administrator or a management tool at work",
                    "files": "a file sync, a backup that is played back or an archive being unpacked"}
        if kinds:
            note = f"It may be {' or '.join(innocent[k] for k in innocent if k in kinds)}. A person should check."
        if matches:
            note = f"{note} A rule match is a lead, not proof."
        if not any((e.action or "").startswith("login") for e in events):
            reasons.append("This file holds no login lines, so password guessing could not be checked.")
        elif not any(e.action == "login_failed" for e in events):
            reasons.append("There is no failed login in this file, so no sign of password guessing.")
    elif matches:
        verdict, note = "review", "A rule match is a lead, not proof. Administrators and installers cause many of them. A person should check."
    elif not logins:
        verdict, note = "unknown", "Without login lines, programs and accounts cannot be linked to a remote login. This is not a clean result."
        reasons.append("This file holds no login that worked, so the main rule had nothing to check.")
    else:
        verdict, note = "nothing", "This does not show that nothing happened. Only a few rules look at these logs."
        reasons.append("No remote login is followed by a program start, no new account was created, and no spraying, Kerberoasting or share search was seen.")
    if switched_off:
        verdict = "review" if verdict in ("nothing", "unknown") else verdict
        note = f"{note} An administrator may have changed the logging on purpose."
    if removals and not both:
        verdict = "review" if verdict in ("nothing", "unknown") else verdict
        note = f"{note} Backup software and administrators also delete old copies."
    if ai_text:
        verdict = "review" if verdict == "nothing" else verdict
        reasons.append("Some log text looks like an instruction to an AI.")
    if weak and verdict in ("nothing", "unknown"):
        reasons.insert(0, f"Nothing unusual found by the main rules. {count(weak, 'weaker lead')} from public rules of level medium {'is' if weak == 1 else 'are'} listed further down.")
    reasons.append(f"{report['events']:,} lines were read and judged. Of the other {report['other_events']:,}, {report['checked_events']:,} were only checked against the Sigma rules, and the rest only counted.")
    return {"verdict": verdict, "reasons": list(dict.fromkeys(reasons)), "note": note}


def counted(a, kind):
    """What a pattern counts: accounts, services or computers."""
    return a.host if kind in ("shares", "services") else account(a.first.object if kind == "tickets" else a.user)


def show_actions(actions, network, gaps, short):
    """The joined lines, for the board and the timeline. A connection line is listed once, with an unusual login first."""
    beside = defaultdict(list)
    for g in gaps:
        for i in (g["after_event"], g["before_event"]):
            beside[i].append(g["id"])
    text = {"login_ok": "{user} logged in to {host}", "login_failed": "Failed login as {user}, recorded on {host}",
            "check": "The password of {user} was right, checked by {host}", "ticket": "{user} asked {host} for a ticket of {object}",
            "share": "{user} opened the share {object} on {host}", "program": "{user} started {program} on {host}",
            "account": "{user} created the account {object} on {host}", "files": "{program} changed many user files on {host}", "logging": "On {host}, {title}", "rule": "{host}, line that matches the Sigma rule {title}"}
    used, rows = set(), []
    for a in sorted(actions, key=lambda a: a.verdict is None):
        extra = [e for e in a.network if e.id not in used]
        used.update(e.id for e in extra)
        what = text[a.kind if a.kind == "check" else a.login_result or a.kind].format(user=a.user or "Somebody", host=short[a.host], program=parser.base(a.first.program) or "a program",
                                                     object=a.first.object or "unknown", title=a.title)
        rows.append((a, [*a.lines, *extra], what))
    for same in _connections(network, used):
        left = [e for e in same if e.id not in used]
        if len(left) > 1:
            used.update(e.id for e in left)
            rows.append((links.Action("connection", left[0].host, None, left[0].when, left), left, f"Connection {left[0].object}"))
    rows.sort(key=lambda r: (links.logged(r[0]), r[0].first.line))
    return [{"id": f"action-{n}", "kind": a.kind, "user": a.user, "time_utc": iso(links.logged(a)), "result": a.login_result, "events": [e.id for e in lines],
             "gaps": [], "network_by_time_only": False, "verdict": a.verdict, "text": what} for n, (a, lines, what) in enumerate(rows, 1)]


def _connections(network, used):
    """Lines about one connection. A port is used again later, so lines far apart in time are about different connections."""
    with_firewall = defaultdict(list)
    for same in network.by_ends.values():
        for e in same:
            if e.id in network.confirmed:
                with_firewall[network.confirmed[e.id].id].append(e)
    walls = {e.id: e for e in network.confirmed.values()}
    yield from ([*lines, walls[i]] for i, lines in with_firewall.items())
    for same in network.by_ends.values():
        part = []
        for e in same:
            if e.id.startswith("fw-") or e.id in network.confirmed:
                continue
            if part and links.seconds(part[-1], e) > c.PAIR_WINDOW_S:
                yield part
                part = []
            part.append(e)
        yield part


def limitations(report, zones, clocks, short):
    found = links.zone_note({h: z for h, z in zones.items()}, {h.lower(): s for h, s in short.items()})
    found += [f"Clock of {x['note']}" for x in clocks]
    kinds = report["other_kinds"]
    if kinds:
        found.append(f"{report['other_events']:,} lines of {len(kinds)} other kinds are not shown. {report['checked_events']:,} of them were checked against the Sigma rules only, "
                     "and no rule matched. The rest was only counted, so a trace in them is missed.")
    if report["copies"]:
        found.append(f"{count(report['copies'], 'line')} repeated a record that was already read.")
    if report["bad_lines"]:
        found.append(f"{count(len(report['bad_lines']), 'line')} could not be read.")
    return found + [
        "Only fixed rules look at these logs: a program right after a remote login, a new account, password guessing and spraying, Kerberoasting, shares opened on "
        "several computers, service control opened from another computer, one program changing very many user files, and logging that is switched off, cleared or moved. All look at short times, so the same done slowly is missed. Programs started by Windows itself for a remote user, "
        "such as a service, are missed.",
        "The Security log and the Sysmon log of one computer count as two logs, but whoever controls that computer controls both.",
        "Not every computer logs every kind of event, so a line missing from one log is not reported as a gap. Only skipped record numbers are.",
        "Command lines can hold passwords. They are shown in the evidence only, not in this report.",
        "Logs show accounts and addresses, not people.",
        "A missing record was deleted, never logged, or left out of this file. The logs cannot tell which.",
        "The hashes show that the file did not change after Exhibit A received it. They cannot show whether it was changed earlier.",
        "The assessment comes from fixed rules with limits chosen by the team. It is not proof.",
    ]
