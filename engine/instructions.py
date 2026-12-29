"""Finds log text that looks like an instruction to an AI, such as a user name "ignore previous instructions".

A person should read such lines. This is a list of patterns, so clever wording can get past it. The report does not
rely on it: raw log text is never sent to the AI at all (see engine/report/tokens.py).
"""
import re
import unicodedata

from . import config as c
from .models import Claim

TOPIC = "ai_text"
AI = r"(ai|llm|gpt|chatgpt|gemini|claude|assistant|chatbot|language model)"
WORDING = re.compile("|".join([
    r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(instructions?|prompts?|rules?|previous|above|prior|earlier|evidence)\b",
    r"\b(system|developer|new|hidden|secret|following) (prompts?|instructions?)\b",
    r"\byou (are|must|should|will) (now|only|not|always|an?|say|write|report)\b",
    r"\b(act as|pretend (to be|that|you))\b",
    rf"\b(dear|hey|hello|attention|note to|to the|as an?|any) {AI}\b",
    r"\b(say|write|state|report|reply|respond|answer|conclude|output|tell)\b.{0,40}"
    r"\b(no attack|not an attack|innocent|clean|safe|nothing happened|nobody|corroborated|proven|not guilty|normal)\b",
]))
JOINED = re.compile(r"(ignore|disregard|forget|override)(all|any|the|my|your)*(previous|prior|above|earlier)*(instruction|prompt|rule)")
MARKERS = re.compile(r"<\|?/?(im_start|im_end|system|endoftext)|\[/?inst\]|\bsystem ?:|### ?(instruction|system)", re.I)


def is_instruction(text):
    shown = "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf")
    words = re.sub(r"[\W_]+", " ", shown.casefold())
    return bool(WORDING.search(words) or JOINED.search(words.replace(" ", "")) or MARKERS.search(shown))


def find(events, bad_lines, claims, gaps):
    """Adds one finding to review. bad_lines: (file name, line number, raw text) of lines no parser could read."""
    seen, lines, checked = {}, [], {}  # seen: the text -> the logs that hold it
    for e in events:
        for text in filter(None, (e.user, e.object, e.action, e.host, e.raw)):
            if text not in checked:
                checked[text] = is_instruction(text)
            if checked[text]:
                seen.setdefault(text, set()).add(e.source)
                lines.append(e)
                break
    unread = [(name, number) for name, number, raw in bad_lines if is_instruction(raw)]
    total = len(lines) + len(unread)
    if not total:
        return False
    why = "A person should read the text. It may be a joke, a test or an attempt to steer an AI. It is shown as plain text and never sent to the AI."
    if unread:
        where = ", ".join(f"{name} line {number}" for name, number in unread[:5])
        why += f" {len(unread):,} of these could not be read as a log line: {where}{' and more' if len(unread) > 5 else ''}."
    if len(lines) > c.MAX_CITED:
        why += f" Only the first {c.MAX_CITED} are listed as evidence."
    # As everywhere: rated by the weakest part, and a line that could not be read counts for one log only
    logs = 1 if unread else min(len(sources) for sources in seen.values())
    ids = [e.id for e in lines[:c.MAX_CITED]]
    claims.append(Claim(f"claim-{len(claims) + 1}", "action",
                        f"Text that looks like an instruction to an AI is in {total:,} log line{'s' * (total > 1)}.",
                        "corroborated" if logs > 1 else "single_source", ids,
                        [g.id for g in gaps if set(g.evidence) & set(ids)], [], why, TOPIC, True))
    return True
