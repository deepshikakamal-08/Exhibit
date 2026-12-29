"""Was it an attack? A judgement from fixed rules, kept apart from the facts in claims.py. It never changes a claim."""
from .models import LOG_NAMES, in_words
from .scoring import RARE_HOUR


def assess(actions, waves, lost, ai_text=False, compared=True):
    """verdict: attack | review | nothing | unknown (a log is lost, so silence means nothing).
    ai_text: a line holds text that looks like an instruction to an AI. That needs a person, but is not a sign of guessing.
    compared: there was enough to compare amounts and hours with."""
    attack = [a for a in actions if a.verdict == "attack"]
    review = [a for a in actions if a.verdict == "review"]
    reasons = []
    if attack or waves:
        verdict = "attack"
        for wave in waves:
            accounts = len({a.user for a in wave})
            reasons.append(f"{len(wave):,} failed logins against {accounts:,} account{'s' * (accounts > 1)} came close together.")
        # "Active right after failures" is only news when no stronger sign is there
        reasons += [text for a in attack for kind, text in a.signs.items() if kind != "right after" or len(a.signs) == 1]
        reasons += _unusual(attack)
        note = "Fixed rules decide this. It is not proof: an honest person who mistypes a password can look the same."
    elif review:
        verdict = "review"
        reasons = [*_unusual(review), _failures(actions, review, lost)]
        note = "It may be the real user, for example on a new device. A person should check."
        if any(a.outliers for a in review):
            note = "It may be normal work, such as entering marks after an exam or before a deadline. A person should check."
    elif lost:
        verdict, note = "unknown", "This is not a clean result. Nothing unusual was found in what remains, which shows very little."
    elif ai_text:
        verdict, note = "review", "No account behaves unusually, but a person should read these lines."
    else:
        verdict, reasons = "nothing", ["No activity in these logs breaks the rules for unusual behaviour."]
        note = "This does not show that nothing happened. Some deletions leave no trace."
    if not compared and verdict != "attack":
        reasons.append("Amounts and hours could not be compared: there are too few accounts and days in these logs.")
    if ai_text:
        reasons.append("Some log text looks like an instruction to an AI.")
    if lost:
        logs = in_words([LOG_NAMES[s] for s in lost])
        reasons.append(f"The {logs} {'is' if len(lost) == 1 else 'are'} missing or incomplete, so part of this case cannot be judged.")
    return {"verdict": verdict, "reasons": list(dict.fromkeys(reasons)), "note": note}


def _failures(actions, review, lost):
    """How many failed logins came from the same addresses, and why that is not a sign of guessing."""
    if "auth" in lost:
        return "Password guessing cannot be fully checked without the login log."
    addresses = {a.ip for a in review if a.ip}
    n = sum(a.login_result == "login_failed" and a.ip in addresses for a in actions)
    if not n:
        return "There is no failed login from there, so no sign of password guessing."
    return f"{n:,} failed login{'s' * (n > 1)} came from there, too few or too far apart to point to password guessing."


def _unusual(group):
    """One sentence for each unusual amount or hour, then one for each account and address with other reasons."""
    texts = list(dict.fromkeys(o.text for a in group for o in a.outliers))
    outlying = {(a.user, a.ip) for a in group if a.outliers}
    found = {}
    for a in group:
        # An outlier has said it already, and the login before it is shown only to tell how the work began
        if (a.user, a.ip) in outlying and not set(a.unusual) - {RARE_HOUR}:
            continue
        found.setdefault((a.user, a.ip or "an unknown address"), {}).update(dict.fromkeys(a.unusual))
    return texts + [f"{user} was active from {where}: {in_words(list(why)) or 'several small things add up'}."
            for (user, where), why in found.items()]
