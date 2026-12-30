"""The offline report: every sentence comes from fixed rules and finished findings. No AI and no internet.

An item is one sentence of the report with the finding behind it. The AI may only reword items, never add one.
Its label, evidence and missing records always come from here.
"""
from collections import Counter
from datetime import datetime
from itertools import groupby

from .. import instructions
from ..models import LOG_NAMES, clock_time, in_words

LEAD = {"entry": ("guessing", "spraying", "login", "document"), "action": ("edit", "download", "view", "tickets", "recovery", "program", "shares"),
        "impact": ("ransom", "edit", "download", "account", "files")}  # as on the cards
SAME_IN_A_ROW = 4   # this many equal actions in a row become one line of the timeline
MAX_TIMELINE = 60
MOST_RULES = 2      # matches of public rules in the summary, critical ones first
MOST_UNUSUAL = 4    # unusual amounts and hours in the summary. All of them are in the findings
NO_ML = {"state": "", "text": "", "notes": []}  # cases stored before ML was added
VERDICT = {
    "attack": "The logs point to a likely attack. Fixed rules decide this, and it is not proof.",
    "review": "The logs show unusual activity that needs review. Nothing in these logs marks it as an attack.",
    "nothing": "Nothing unusual was found. This does not show that nothing happened.",
    "unknown": "This case cannot be judged, because a log is missing or incomplete.",
}


def count(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def items(case):
    """The sentences an AI may reword, most important first."""
    claims, found = case["claims"], []

    def add(section, text, status=None, **more):
        found.append({"id": f"{section[0].upper()}{len(found) + 1}", "section": section, "text": text, "status": status, "claims": [],
                      "name": "", "why": "", "evidence": [], "gaps": [], "attack_ids": [], "settle": "", **more})

    def add_claim(section, x):
        add(section, x["text"], x["status"], claims=[x["id"]], **{k: x[k] for k in ("why", "evidence", "gaps", "attack_ids")})
        if rule := x.get("rule"):  # the licence of the public rules asks for this
            found[-1]["why"] += f" Sigma rule {rule['id']} by {rule['author']}, {rule['link']}"
            if rule["attack_ids"]:
                found[-1]["why"] += f". The rule names ATT&CK {in_words(rule['attack_ids'])}."

    add("summary", VERDICT[case["assessment"]["verdict"]])
    lost = [x for x in claims if any(x["text"].startswith(f"The {LOG_NAMES[s['source']]} {s['state']}.") for s in case["lost_logs"])]
    main = [x for x in claims if case["assessment"]["verdict"] != "attack" or not x["review"]]
    leads = [_lead([x for x in main if x["stage"] == stage and x["topic"] not in (instructions.TOPIC, "sigma", "logging")], stage) for stage in LEAD]
    hidden = [x for x in claims if x["topic"] == instructions.TOPIC]
    unusual = [x for x in main if x["topic"] == "unusual"][:MOST_UNUSUAL]
    matches = [x for x in claims if x["topic"] == "sigma"][:MOST_RULES]
    switched_off = [x for x in claims if x["topic"] == "logging"][:MOST_RULES]
    second = case.get("ml", NO_ML)
    if second["state"] == "agree":
        add("summary", second["text"])
    for x in {x["id"]: x for x in [*lost, *switched_off, *unusual, *leads, *matches, *hidden] if x}.values():
        add_claim("summary", x)
    open_claims = [x for x in claims if x["status"] == "not_proven"]
    if len(open_claims) < len(claims):
        add("summary", f"{len(open_claims):,} of {count(len(claims), 'finding')} {'is' if len(open_claims) == 1 else 'are'} not proven.")
    if notes := second["notes"]:
        add("summary", f"Worth a look: {count(len(notes), 'note')} from ML about work that no rule flags. This does not change the assessment.")
    for x in claims:
        if x["status"] != "not_proven":
            add_claim("findings", x)
    for x in notes:  # no proof label, because a note is not a finding
        add("worth_a_look", x["text"], claims=[x["id"]], evidence=x["evidence"])
    for x in open_claims:
        add_claim("not_proven", x)
    same = {}  # findings about one login often share an explanation, so it is said once
    for x in case["challenges"]:
        for e in x["explanations"]:
            same.setdefault((e["name"], e["state"], e["why"]), (e, []))[1].append(x["claim"])
    for e, about in same.values():
        text, listed, note = e["why"].partition(" The first and last ")  # which lines are listed is not part of the explanation
        add("explanations", text, e["state"], claims=about, why=(listed + note).strip(), name=e["name"], evidence=e["evidence"], settle=e["settle"])
    return found


def _lead(claims, stage):
    """The same choice as the large sentence on each card (web/src/lib/compare.ts)."""
    for topic in LEAD[stage]:
        for x in claims:
            if x["topic"] == topic and x["status"] != "not_proven":
                return x
    unproven = [x for x in claims if stage == "entry" and x["status"] == "not_proven"]
    return next(iter([*unproven, *claims]), None)


def timeline(case):
    """Every unusual action, and the failed logins behind a finding, in order of time. Always written by rules, because one wrong time would spoil it."""
    when = lambda a: clock_time(datetime.fromisoformat(a["time_utc"]))  # noqa: E731
    rows = []
    if case.get("kind") == "windows":
        rows = [(a["time_utc"], {"time": when(a), "text": f"{a['text']}.", "evidence": a["events"], "missing": len(a["gaps"])}) for a in case["actions"] if a["verdict"]]
        told = {i for _, r in rows for i in r["evidence"]}
        rows += [(s["time_utc"], {"time": when(s), "text": f"{s['program']} was started on {x['host']}, step {s['step']} of a chain. {s['link']}", "evidence": [s["event"]], "missing": 0})
                 for x in case.get("chains", []) for s in x["steps"] if s["event"] and s["event"] not in told]
        return _shorten([r for _, r in sorted(rows, key=lambda r: r[0])])
    cited = {i for x in case["claims"] if x["stage"] == "entry" for i in x["evidence"]}
    flagged = [a for a in case["actions"] if a["verdict"] or a["result"] == "login_failed" and cited & set(a["events"])]
    for (kind, result, user), run in groupby(flagged, lambda a: (a["kind"], a["result"], None if a["verdict"] == "guessing" else a["user"])):
        run = list(run)
        for part in [run] if len(run) >= (2 if run[0]["verdict"] == "guessing" else SAME_IN_A_ROW) else [[a] for a in run]:
            users = {a["user"] for a in part}
            who = user or (part[0]["user"] if len(users) == 1 else f"{len(users):,} accounts")
            text = {"view": f"{who} opened the marks page", "edit": f"{who} changed a mark", "download": f"{who} made a zip of all marks",
                    "login": {"login_ok": f"{who} logged in", "login_failed": f"Failed login as {who}"}.get(result, f"Login by {who}, result not shown")}[kind]
            if len(part) > 1:
                text += f", {len(part):,} times, the last at {when(part[-1])}"
            rows.append({"time": when(part[0]), "text": f"{text}.", "evidence": [i for a in (part if len(part) < 9 else [part[0], part[-1]]) for i in a["events"]],
                         "missing": len({g for a in part for g in a["gaps"]})})
    return _shorten(rows)


def _shorten(rows):
    if len(rows) > MAX_TIMELINE:
        cut = len(rows) - MAX_TIMELINE
        rows = [*rows[:MAX_TIMELINE], {"time": "", "text": f"{count(cut, 'later line')} of this timeline not listed here.",
                                      "evidence": [], "missing": 0}]
    return rows


def limitations(case):
    if case.get("kind") == "windows":
        return [case["ml"]["text"], *case["limitations"]]
    found = [f"The {LOG_NAMES[x['source']]} {x['state']}." for x in case["lost_logs"]]
    found += [f"Clock of the {LOG_NAMES[x['source']]}: {x['note']}" for x in case["clocks"]]
    unread = Counter({f["name"]: len(f["bad_lines"]) for f in case["files"] if f["bad_lines"]})
    if unread:
        found.append(f"{count(unread.total(), 'line')} could not be read, in {in_words(list(unread))}.")
    if case.get("ml", NO_ML)["state"] in ("off", "only_rules"):
        found.append(case["ml"]["text"])
    found += [f"{f['name']}: {f['note']}" for f in case["files"] if f.get("note")]
    return found + [
        "Logs show accounts and addresses, not people.",
        "A missing line was deleted or never logged. The logs cannot tell which.",
        "An action removed from every log, with nothing after it, leaves no trace.",
        "No log records the value of a mark before or after a change.",
        "The hashes show that the files did not change after Exhibit A received them. They cannot show whether a log was changed earlier.",
        "ML compares work sessions with those of other accounts in the same logs. It can flag normal work and miss misuse, and never decides the assessment.",
        "The assessment and the innocent explanations come from fixed rules with limits chosen by the team. They are not proof.",
    ]
