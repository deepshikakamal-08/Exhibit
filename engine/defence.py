"""Defence Mode: could there be an innocent explanation? Fixed rules, no AI.

It runs after the claims are finished and only reads them, so it can never change a claim or its status.
Each explanation ends in one of three states:
  fits       nothing in the logs speaks against it
  weakened   some lines make it less likely, but it is still possible
  ruled_out  it cannot be true if the cited lines are genuine. Used rarely, because logs seldom show that much
"""
from collections import Counter
from difflib import SequenceMatcher

from . import config as c
from . import ml
from .models import LOG_NAMES, in_words
from .scoring import RARE_HOUR

NAMES = ("New device", "Typing mistakes", "Forgotten password", "Shared address", "Shared password", "System outage",
         "Logging failure", "Normal work", "Exam work", "Repeated clicks", "Late work")
STATES = ("fits", "weakened", "ruled_out")
MAX_LINES = 8
END = {"fits": " Nothing in these logs rules it out.", "weakened": " That makes it less likely, but does not rule it out.",
       "ruled_out": " If these lines are genuine, this cannot be the explanation."}  # how far the logs go


def challenge(claims, subjects, actions, gaps, touched, lost):
    """subjects: claim id -> (kind of finding, its actions), noted by claims.py. Returns one entry per main finding."""
    logs = _Logs(actions, gaps, touched, lost)
    by_id = {x.id: x for x in claims}
    result = []
    for claim_id, (kind, group) in subjects.items():
        found = [e for e in _explanations(logs, by_id[claim_id], kind, group) if e]
        if found:
            found.sort(key=lambda e: STATES.index(e["state"]))
            listed = {e["name"] for e in found}
            result.append({"claim": claim_id, "explanations": found, "not_relevant": [n for n in NAMES if n not in listed]})
    return result


def challenge_note(note_id, session):
    """The innocent side of a note by ML. session: from ml.py. The same rules as for a finding, and it changes nothing either."""
    who, group, high = session.user, session.actions, session.high
    edits, downloads = ([a for a in group if a.kind == kind] for kind in ("edit", "download"))
    same, days = session.other_days
    settle = f"Ask {who} and the exam office whether this was expected."
    if same or not days:
        why = f"{who} did much the same on {same:,} of {_count(days, 'other day')}, so it can be part of the job." if days else "There is no other day to compare with."
        usual = _say("Normal work", "fits", why, settle=settle)
    else:
        usual = _say("Normal work", "weakened", f"{who} did not do as much on any of {_count(days, 'other day')}.", edits + downloads or group, settle)
    found = [usual, *_innocent_side(who, edits if ml.CHANGES in high else [], downloads if ml.DOWNLOADS in high else [], group if ml.AWAY in high else [])]
    found.sort(key=lambda e: STATES.index(e["state"]))
    listed = {e["name"] for e in found}
    return {"claim": note_id, "explanations": found, "not_relevant": [n for n in NAMES if n not in listed]}


class _Logs:
    """What the rules need to look up again and again."""

    def __init__(self, actions, gaps, touched, lost):
        self.actions = [a for a in actions if a.kind]
        self.failed = [a for a in self.actions if a.login_result == "login_failed"]
        self.worked = [a for a in self.actions if a.login_result == "login_ok"]
        self.accounts = {a.user for a in self.actions if a.verdict is None and a.login_result != "login_failed"}
        self.gaps = {g.id: g for g in gaps}
        self.touched, self.lost = touched, lost


def _explanations(logs, claim, kind, group):
    if kind == "lost":
        return [_logging_failure(logs, claim, group)]
    if kind == "guessing":
        return [_typing_wave(group), _forgotten(group), _shared_address(logs, group, group), _outage(logs, group),
                _logging_failure(logs, claim, group)]
    first = group[0]
    failed = [f for f in logs.failed if first.ip and f.ip == first.ip and 0 <= _seconds(f, first) <= c.NEAR_LOGIN_S]
    others = _other_names(logs, failed, first.user)
    same = [_new_device(logs, group, others), _shared_password(first.user, failed, others), _logging_failure(logs, claim, group)]
    if kind in ("view", "edit", "download", "unusual"):
        return [_normal_work(logs, kind, group), *_unusual_work(group), *same]
    own = [f for f in failed if f.user == first.user]
    return [*same, _typing(first, failed, others), _forgotten(own) if len(own) >= c.MANY_FAILURES else None,
            _shared_address(logs, [*failed, first], group), _outage(logs, failed, first)]


# ---------- how an explanation is written ----------

def _say(name, state, why, actions=(), settle="", sources=("auth", "process", "file", "network")):
    """The last sentence always says how far the logs go. actions: whose lines to cite, one line for each."""
    end = END[state]
    actions = list(actions)
    listed = ""
    if len(actions) > MAX_LINES:
        listed = f" The first and last {MAX_LINES // 2} of {len(actions):,} lines are listed."
        actions = actions[:MAX_LINES // 2] + actions[-MAX_LINES // 2:]
    lines = [next((a.lines[s].id for s in sources if s in a.lines), None) for a in actions]
    return {"name": name, "state": state, "why": why + end + listed, "evidence": [i for i in dict.fromkeys(lines) if i],
            "settle": "" if state == "ruled_out" else settle}


def _seconds(a, b):
    return (b.when - a.when).total_seconds()


def _count(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _names(actions):
    """User names in the order they were tried, at most three of them written out."""
    names = list(dict.fromkeys(a.user for a in actions))
    return in_words(names) if len(names) <= 3 else f"{', '.join(names[:3])} and {len(names) - 3:,} more"


def _users(group):
    return in_words(list(dict.fromkeys(a.user for a in group)))


def is_slip(name, user):
    """A user name that looks like a typing mistake for another one."""
    return SequenceMatcher(None, name.lower(), user.lower()).ratio() >= c.SLIP_LIKENESS


def _other_names(logs, failed, user):
    """Failed logins with a name that is not just a slip of this user's own name."""
    other = [f for f in failed if f.user != user]
    several = len({f.user for f in other}) > 1
    return [f for f in other if several or f.user in logs.accounts or not is_slip(f.user, user)]


# ---------- the rules, one per explanation ----------

def _new_device(logs, group, others):
    first, who = group[0], _users(group)
    settle = f"Ask {who} about the device, and check which device had the address {first.ip or 'in use'} at that time."
    if not first.ip:
        return _say("New device", "fits", f"No remaining line names an address, so the device of {who} cannot be checked.", settle=settle)
    mine = [a for a in logs.actions if a.user == first.user and a.ip]
    if any(a.ip == first.ip and _seconds(a, first) > c.NEW_ADDRESS_S for a in mine):
        return None  # the account has used this address for longer, so there is no new device to explain
    if others:
        return _say("New device", "weakened", f"The same address first tried {_names(others)}. {who} would know their own user name.",
                    others, settle)
    during = next((a.during for a in group if a.during), None)
    if during:
        return _say("New device", "weakened", f"{who} came from a new address just while that account was being guessed.", during, settle)
    usual = [a for a in mine if a.ip != first.ip and a.verdict is None]
    before = [a for a in usual if 0 <= _seconds(a, first) <= c.FAILURE_WINDOW_S]
    after = [a for a in usual if 0 <= _seconds(group[-1], a) <= c.FAILURE_WINDOW_S]
    if before and after:
        return _say("New device", "weakened", f"{who} was also active from {before[-1].ip} just before and just after this.",
                    [before[-1], after[0]], settle)
    timed = " The address was matched by time only." if first.ip_by_time_only else ""
    return _say("New device", "fits", f"The address {first.ip} is new for {who}. A new phone, laptop or network looks the same.{timed}",
                group, settle)


def _typing(login, failed, others):
    if not failed:
        return None
    settle = f"Ask {login.user} whether they mistyped. The logs never hold what was typed as a password."
    if others:
        return _say("Typing mistakes", "weakened", f"The failed logins used {_names(others)}, which is not a slip of {login.user}.", others, settle)
    if len(failed) > c.TYPING_MISTAKES:
        return _say("Typing mistakes", "weakened", f"{len(failed)} failed logins in a row are many for typing mistakes.", failed, settle)
    return _say("Typing mistakes", "fits", f"{_count(len(failed), 'failed login')} with the same or almost the same name came just before "
                                           "the login. That is what a mistyped password looks like.", failed, settle)


def _typing_wave(wave):
    tries = Counter(a.user for a in wave)
    settle = "Ask the account holders whether they tried to log in at that time."
    if len(tries) == 1:
        why = f"{len(wave):,} failed logins on one account are many for typing mistakes."
    else:
        why = f"Failed logins on {len(tries):,} accounts came close together. So many people rarely mistype at the same time."
    return _say("Typing mistakes", "weakened", why, wave, settle)


def _forgotten(failed):
    tries, addresses = Counter(a.user for a in failed), {a.ip for a in failed if a.ip}
    settle = f"Ask {_names(failed) if len(tries) <= 3 else 'the account holders'}, and look for a password reset or a call for help at that time."
    if len(tries) > 1:
        why = f"A forgotten password explains failures on one account, not on {len(tries):,}."
    elif len(addresses) > c.OWN_ADDRESSES:
        why = f"The tries came from {len(addresses):,} different addresses. One person rarely uses so many."
    elif len(failed) >= c.ALL_FAILURES:
        why = f"{len(failed):,} tries are more than most people make before they ask for help."
    else:
        return _say("Forgotten password", "fits", f"All {len(failed)} tries are on one account, {failed[0].user}. Someone trying to remember a "
                                                  "password, or an app sending an old saved one, looks the same.", failed, settle)
    return _say("Forgotten password", "weakened", why, failed, settle)


def _shared_address(logs, tried, group):
    """Several people behind one address, for example an office or school network."""
    addresses = {a.ip for a in tried if a.ip}
    if len(addresses) != 1:
        return None
    ip = addresses.pop()
    earlier = [a for a in logs.actions if a.ip == ip and a.user != group[0].user and _seconds(a, tried[0]) > c.NEAR_LOGIN_S]
    if len({a.user for a in tried}) < 2 and not earlier:
        return None  # only one name was ever used there, so there is no second person to explain
    settle = f"Check the router or Wi-Fi records: which devices were behind {ip} at that time?"
    ports = {}
    for a in tried:
        line = a.lines.get("auth") or a.lines.get("network")
        if line:
            ports.setdefault(line.port, {}).setdefault(a.user, a)
    same = next((users for users in ports.values() if len(users) > 1), None)
    if same:
        return _say("Shared address", "weakened", f"{_names(same.values())} came over one and the same connection, which points to a "
                                                  "single device.", same.values(), settle, ("auth", "network"))
    if earlier:
        return _say("Shared address", "fits", f"Other accounts used {ip} before, so several people may share it.", earlier, settle)
    return _say("Shared address", "fits", f"{_names(tried)} came from {ip}, but over different connections. They may be different people "
                                          "on one network.", tried, settle)


def _shared_password(user, failed, others):
    settle = f"Ask {user} who else knows the password."
    if others:
        return _say("Shared password", "weakened", f"The same address first failed with {_names(others)}. Someone who was given the login "
                                                   f"of {user} would not need to try that.", others, settle)
    if len(failed) > c.TYPING_MISTAKES:
        return _say("Shared password", "weakened", f"Someone who was given the password would not need {len(failed)} failed tries.", failed, settle)
    return _say("Shared password", "fits", f"The logs show the account {user}, not the person. A colleague who was given the password looks "
                                           "the same.", settle=settle)


def _outage(logs, failed, login=None):
    if len(failed) < 2:
        return None
    settle = "Check the error log of the login system, and ask whether others could not log in at that time."
    between = [a for a in logs.worked if failed[0].when < a.when < failed[-1].when]
    if between:
        return _say("System outage", "ruled_out", f"{_count(len(between), 'login')} worked between the first and the last of these failures, "
                                                  "so the login system was not down.", between)
    if login:
        return _say("System outage", "weakened", f"A login worked {_count(round(_seconds(failed[-1], login)), 'second')} after the last failure.",
                    [login], settle)
    accounts = len({a.user for a in failed})
    return _say("System outage", "fits", f"No login by anyone worked between the first and the last of these failures, on "
                                         f"{_count(accounts, 'account')}. A broken login system looks the same.", failed, settle)


def _logging_failure(logs, claim, group):
    """Only where a record is missing. It is the innocent side of 'deleted or never logged'."""
    settle = "Compare with a second copy of the log, such as a backup or a central log server, and the error log of the logging program."
    if not claim.gaps:
        return None
    missing = {logs.gaps[g].source for g in claim.gaps}
    lost = [LOG_NAMES[s] for s in LOG_NAMES if s in missing and s in logs.lost]
    if lost:
        return _say("Logging failure", "fits", f"The {in_words(lost)} {'is' if len(lost) == 1 else 'are'} lost as a whole. A stopped logging program or an emptied file looks the same.", settle=settle)
    affected = [a for a in group if missing - set(a.lines)] or list(group)
    for source in LOG_NAMES:
        together = [a for a in logs.actions if a.verdict and source not in a.lines]
        if source in missing and len(together) >= c.MANY_MISSING:
            return _say("Logging failure", "weakened", f"{len(together)} lines are missing from the {LOG_NAMES[source]}, all within this unusual "
                                                       "activity. Chance failures are usually spread out.", together, settle, ("process", "file", "auth", "network"))
    elsewhere = {id(a) for g, touched in logs.touched.items() if logs.gaps[g].kind == "orphan" for a in touched if not a.verdict}
    why = f"{_count(len(elsewhere), 'other action')} elsewhere in these logs also miss a line, with nothing unusual about them, so this system does " \
          "lose lines by itself." if elsewhere else "A single line can fail to be written."
    return _say("Logging failure", "fits", why, affected, settle, ("process", "file", "auth", "network"))


def _unusual_work(group):
    """The innocent side of too many actions in a short time, and of work at an odd hour."""
    much = [a for a in group if any(o.kind == "amount" for o in a.outliers)]
    edits, downloads = ([a for a in much if a.kind == kind] for kind in ("edit", "download"))
    late = [a for a in group if any(o.kind == "hour" for o in a.outliers)]
    return _innocent_side(_users(group), edits, downloads, late)


def _innocent_side(who, edits, downloads, late):
    if edits:
        settle = f"Ask the exam office whether {who} had marks to enter then, and compare them with the paper mark lists."
        named = [a for a in edits if "file" in a.lines]
        marks = len({a.lines["file"].object for a in named})
        went = f"{_count(len(named), 'change')} went to {'' if marks * 2 >= len(named) else 'only '}{_count(marks, 'different mark')}."
        if not named:
            yield _say("Exam work", "fits", "Entering a list of marks after an exam looks the same. No remaining line names the marks.", edits, settle)
        elif marks * 2 >= len(named):
            yield _say("Exam work", "fits", f"{went} Entering a list of marks after an exam looks the same.", named, settle, ("file",))
        else:
            yield _say("Exam work", "weakened", f"{went} A list entered after an exam usually has each mark once.", named, settle, ("file",))
    if downloads:
        yield _say("Repeated clicks", "fits", "A download that seems to do nothing is often clicked again. The logs do not show whether the "
                                              "files were saved.", downloads, f"Ask {who}, and look in the download folder of that computer.")
    if late:
        yield _say("Late work", "fits", "Work before a deadline, or from home at night, looks the same.", late,
                   f"Ask {who} and the exam office whether there was a deadline.")


def _normal_work(logs, kind, group):
    who = _users(group)
    kind = group[0].kind if kind == "unusual" else kind
    what = {"view": "opened the marks page", "edit": "changed marks", "download": "downloaded all marks"}[kind]
    settle = f"Ask {who} and the exam office whether this was expected."
    earlier = [a for a in logs.actions if a.user == group[0].user and a.verdict is None and a.when < group[0].when]
    same = [a for a in earlier if a.kind == kind]
    odd = [a for a in group if RARE_HOUR in a.unusual or any(o.kind == "hour" for o in a.outliers)]
    many = [a for a in group if any(o.kind == "amount" for o in a.outliers)]
    if odd:
        return _say("Normal work", "weakened", f"{group[0].user} {what} at an hour when almost nobody works.", odd, settle)
    if many:
        return _say("Normal work", "weakened", f"{group[0].user} {what} far more often in a short time than on usual days.", many, settle)
    if same:
        return _say("Normal work", "fits", f"{group[0].user} also {what} {_count(len(same), 'time')} earlier in these logs, so it can be part of the job.",
                    same, settle)
    if len(earlier) >= c.MIN_USER_HISTORY:
        return _say("Normal work", "weakened", f"{group[0].user} never {what} in {len(earlier)} earlier actions.", earlier, settle)
    return _say("Normal work", "fits", f"There are too few earlier actions by {group[0].user} to compare with.", settle=settle)
