"""Checks each AI sentence against the one finding it rewords. Unknown means rejected.

A sentence may only use the names, numbers, actions and words of its finding, plus the short list of linking words below.
So the check does not need to guess every way a sentence can go wrong. It is strict on purpose: a good sentence that is
rejected costs nothing, because the template sentence takes its place.
"""
import re

REASONS = {
    "unknown_id": "points to an ID that does not belong to its finding",
    "number": "has a new or changed number or time",
    "name": "has a wrong name, or names in another order",
    "action": "describes a different action",
    "status": "claims more than its finding, or another status",
    "wording": "says something its finding does not say",
    "left_out": "leaves out part of its finding",
    "form": "is not one plain sentence of normal length",
}
LINKING_WORDS = ("a an the this that these those it its they their there of to in on at by from with for and or as is are was were be been "
              "has have had who which also but account user address log line record evidence case report portal time total "
              "came what did do does took place belong name named show shows according").split()
# Words with one meaning here. Actions must be the same as in the finding: none new, none dropped
ACTIONS = {"fail": "failed failure failures unsuccessful", "login": "login logins logged signed", "edit": "changed change changes edited edits altered modified",
           "view": "opened viewed visited", "download": "downloaded download downloads zip", "send": "sent transferred",
           "guess": "guessing guesses guessed guess", "remove": "removed deleted erased", "attack": "attack attacks"}
SAME = {"show": "show shows shown", "record": "record records recorded", "use": "use used uses using", "come": "come came comes",
        "may": "may might", "can": "can could", "try": "try tried tries", "have": "has have had", "be": "is are was were be been",
        "do": "do does did", "unknown": "unknown unclear"}
CANON = {word: name for table in (ACTIONS, SAME) for name, words in table.items() for word in words.split()}
NOT = {"no", "not", "cannot", "never", "none", "nothing", "nobody", "neither", "nor", "without"}
# Words that change how much a sentence says. They must be kept, and none may be added
HEDGES = {"whether", "may", "can", "only", "less", "more", "likely", "unlikely", "unknown", "if", "unusual", "suspicious", "normal",
          "same", "different", "new", "almost", "later", "earlier", "first", "last"}
STRONG = set("proven proves proved proof confirmed confirms certain certainly definitely clearly undoubtedly verified established "
             "attacker hacker intruder criminal culprit guilty stole stolen hacked breached compromised corroborated".split())
STATUS_WORDS = {"corroborated": {"corroborated"}, "single_source": {"single", "source"}, "not_proven": {"proven"}}
RANK = {"not_proven": 0, "single_source": 1, "corroborated": 2, "ruled_out": 0, "weakened": 1, "fits": 2}

ID = re.compile(r"\b(?:claim|gap|action|auth|file|process|network)-\d+\b", re.I)
PART = re.compile(r"(?P<token>\b(?:USER|IP|FILE|HOST|MARK)_\d+\b(?:'s)?)|(?P<date>\b\d{1,2} [A-Z][a-z]{2} \d{4}\b)"
                  r"|(?P<number>(?<!\w)\d+(?:[.,:]\d+)*(?!\w))|(?P<word>\w+(?:'\w+)*)")
LOG_NAME = re.compile(r"\b(login|file|program|firewall) log\b", re.I)


def canon(word):
    word = word.lower()
    if word in CANON:
        return CANON[word]
    return word[:-1] if len(word) > 3 and word.endswith("s") and not word.endswith("ss") else word


LINKING = {canon(w) for w in LINKING_WORDS}


class Parts:
    """A sentence taken apart: names, dates, times, numbers and words, in order."""

    def __init__(self, text):
        self.names, self.dates, self.times, self.numbers, self.words, self.raw = [], [], [], [], [], []
        flow = []  # everything in order, for "which word follows"
        for m in PART.finditer(LOG_NAME.sub(lambda m: m[0].replace(" ", ""), ID.sub("", text))):
            kind, value = m.lastgroup, m[0]
            if kind == "token":
                self.names.append(value.removesuffix("'s"))
            elif kind == "date":
                self.dates.append(value)
            elif kind == "number":
                (self.times if ":" in value else self.numbers).append(value)
            else:
                self.words.append(canon(value))
                self.raw.append((value, canon(value), text[:m.start()].rstrip()[-1:] in ("", ".")))
            flow.append(self.words[-1] if kind == "word" else value.removesuffix("'s"))
        after = dict(enumerate(flow[1:]))
        self.counted = {(w, after.get(i, "")) for i, w in enumerate(flow) if w in self.numbers}
        plain = [w for w in flow if w not in ("a", "an", "the")]  # "not the person" and "not a person" deny the same thing
        self.negated = {(w, follows) for w, follows in zip(plain, [*plain[1:], ""]) if w in NOT}
        self.hedges = HEDGES & set(self.words)
        self.actions = set(ACTIONS) & set(self.words)
        self.who_did_what = _no_repeats([w for w in flow if w.startswith("USER_") or w in ("fail", "login")])


def _no_repeats(items):
    return [x for i, x in enumerate(items) if i == 0 or items[i - 1] != x]


def _order(items):
    return list(dict.fromkeys(items))


def problem(item, sentence):
    """item: one report item with tokens instead of names. sentence: the AI's answer for it.
    Returns None if the sentence is safe to show, or a key of REASONS."""
    text, status, evidence = (sentence.get(k) for k in ("text", "status", "evidence"))
    if not isinstance(text, str) or not isinstance(evidence, list) or not text.strip() or len(text) > 2.5 * len(item["text"]) + 80 \
            or re.search(r"[^A-Za-z0-9_ .,:;'()\n-]", text):
        return "form"
    if any(i not in item["evidence"] for i in evidence) or any(i.lower() not in item["evidence"] for i in ID.findall(text)):
        return "unknown_id"
    if status != (item["status"] or "none"):
        return "status"
    old, new = Parts(item["text"]), Parts(text)

    if set(new.names) != set(old.names):
        return "name"
    for kind in ("USER", "IP", "FILE", "HOST", "MARK"):
        if _order(n for n in new.names if n.startswith(kind)) != _order(n for n in old.names if n.startswith(kind)):
            return "name"
    if (set(new.numbers) != set(old.numbers) or not new.counted <= old.counted
            or _order(new.times) != _order(old.times) or _order(new.dates) != _order(old.dates)):
        return "number"

    # "not" and limiting words are compared on their own further down
    allowed = set(old.words) | LINKING | NOT | HEDGES | STATUS_WORDS.get(item["status"], set())
    for word, meaning, starts in new.raw:
        if meaning not in allowed:
            if meaning in ACTIONS:
                return "action"
            if word.lower() in STRONG:
                return "status"
            if any(ch.isdigit() for ch in word) or "_" in word or (word[0].isupper() and not starts):
                return "name"
            return "wording"
    if new.actions != old.actions:
        return "action"
    if len(set(_order(n for n in old.names if n.startswith("USER")))) > 1 and new.who_did_what != old.who_did_what:
        return "action"

    # What is not proven must be said to be not proven, or keep its own full "No ..." sentence
    unproven = item["status"] == "not_proven"
    says_so = ("not", "proven") in new.negated
    stands_alone = re.match(r"No |The logs that remain|The \w+ log ", item["text"])
    if unproven and not says_so and not stands_alone:
        return "status"
    waived = {("not", "show"), ("cannot", "be")} if unproven and says_so else set()
    if "proven" in new.words and not says_so:
        return "status"
    if old.negated - waived - new.negated or new.negated - old.negated - ({("not", "proven")} if unproven else set()):
        return "status"
    if (old.hedges ^ new.hedges) - ({"unknown"} if unproven and says_so else set()):
        return "status"
    said = set(old.words) - LINKING
    if len(said & set(new.words)) * 2 < len(said):
        return "left_out"
    return None
