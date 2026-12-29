"""Puts the rules and ML together. The rules always decide the verdict.

ML can only add words next to it: that it agrees, or a quiet note about a work session the rules did not flag.
Nothing here can change a verdict, a score, a finding or a proof label.
"""
from . import config as c
from . import ml
from .models import in_words

FLAGGED = ("attack", "review", "guessing")


def combine(actions, verdict, opinion):
    """state: agree | only_rules | worth_a_look | quiet | off. opinion: from ml.find(). sessions: the one behind each note."""
    both = [s for s in opinion["sessions"] if any(a.verdict in FLAGGED for a in s.actions)]
    alone = [s for s in opinion["sessions"] if s not in both and not is_normal(s)]
    notes = [note(n, s) for n, s in enumerate(alone, 1)]
    if opinion["text"]:
        state, text = "off", opinion["text"]
    elif both:
        users = list(dict.fromkeys(s.user for s in both))
        who = in_words(users) if len(users) <= 3 else f"{len(users):,} accounts"
        state, text = "agree", f"Rules and ML agree. ML also finds the work of {who} unusual."
    elif verdict == "attack" or any(a.verdict in FLAGGED for a in actions):
        state = "only_rules"
        text = "Only the rules flag this. For ML it does not stand out from normal work, and ML does not look at failed logins."
    elif notes:
        state, text = "worth_a_look", "The rules flag no account. ML has a quiet note, which does not change this assessment."
    else:
        state, text = "quiet", "ML found no work session that stands out."
    return {"state": state, "text": text, "notes": notes, "sessions": alone}


def is_normal(session):
    """What an account does on at least half of its other days, or what several colleagues did on the same day, such as an exam day."""
    same, days = session.other_days
    return days >= c.COMPARE_DAYS and same * 2 >= days or session.colleagues >= c.BUSY_COLLEAGUES


def note(number, session):
    """The numbers of one session next to normal ones, in plain words."""
    first, last = session.actions[0], session.actions[-1]
    start, end = (a.when.astimezone(c.LOCAL_ZONE) for a in (first, last))
    listed = [i for i in session.high if i != ml.RARE]
    numbers = [{"name": ml.NAMES[i], "value": session.numbers[i], "usual": session.normal[i][0], "often_up_to": session.normal[i][1]} for i in listed]
    parts = [f"{x['name'].lower()} {x['value']:,}, usually {x['usual']:,} and rarely above {x['often_up_to']:,}" for x in numbers]
    title = f"Work of {session.user} on {start:%d %b %Y} from {start:%H:%M} to {end:%H:%M} IST"
    same, days = session.other_days
    habit = f"{session.user} did about the same on {same:,} of {days:,} other days." if days else "There is no other day to compare with."
    text = f"{title} differs from normal sessions of other staff: {'; '.join(parts)}. {habit}"
    work = [a for a in session.actions if a.kind in ("edit", "download")] or session.actions
    if len(work) > c.MAX_CITED:
        work = work[:c.MAX_CITED // 2] + work[-c.MAX_CITED // 2:]
    lines = [next(a.lines[s].id for s in ("file", "process", "auth", "network") if s in a.lines) for a in work]
    return {"id": f"note-{number}", "user": session.user, "title": title, "text": text, "habit": habit, "numbers": numbers, "evidence": lines}
