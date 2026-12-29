"""AI Report. The engine decides every fact. The AI may only reword finished sentences, and code checks each one.

  template.py  the full report without AI, always built first
  tokens.py    replaces names, addresses and file names before sending
  gemini.py    the one request that leaves the laptop
  check.py     rejects a sentence that says anything its finding does not say
"""
import json
from collections import Counter
from datetime import datetime, timezone

from .. import config as c
from ..models import clock_time
from . import check, gemini, template
from .tokens import Tokens

RULES = f"""You reword finished findings of a log investigation in clear, simple English for a reader without technical knowledge.
You get a JSON list of items. For each item return one entry with the same item, status and evidence, and your text.
Use only what the item says. Code checks every text and drops it if it breaks one of these rules:
- Copy every name (USER_1, IP_1, MARK_1, FILE_1), number, date and time exactly, and keep them all, in the same order. Write numbers as digits.
- Keep "failed", "logged in", "changed", "opened", "zip" and all other actions. Keep the order of who did what.
- Keep every negative phrase and every limiting word, such as not, only, less likely, may, same, different, whether.
- If the status is not_proven and the text is not a full "No ..." sentence, begin with "It is not proven" and keep words like which or whether.
- Do not add causes, opinions or conclusions, and never make a finding sound more certain.
- Besides the words of the item, use only these: {', '.join(check.LINKING_WORDS)}.
- Plain text only. At most 2 or 3 short sentences for an item. Do not put evidence IDs into the text."""


def payload(items, tokens):
    """Everything about the case that leaves the laptop. Finished sentences, statuses and evidence ids, with tokens. No raw log text."""
    hidden = [{**x, "text": tokens.hide(x["text"])} for x in items]
    data = [{"item": x["id"], "section": x["section"], **({"explanation": x["name"]} if x["name"] else {}), "status": x["status"] or "none",
             "text": x["text"], "evidence": x["evidence"]} for x in hidden]
    return hidden, json.dumps(data)


def write(case):
    items = template.items(case)
    rejected, texts, asked = [], {}, 0
    model, offline = None, ""
    try:
        gemini.settings()  # without a key there is nothing to prepare
        tokens = Tokens(case)
        hidden, data = payload(items[:c.AI_ITEMS], tokens)
        if any(tokens.leaks(x["text"]) for x in hidden):
            raise gemini.NoAnswer("A real name or address could not be replaced, so nothing was sent.")
        asked = len(hidden)
        model, sentences = gemini.ask(RULES, data)
        texts, rejected = review(hidden, sentences, tokens)
    except gemini.NoAnswer as problem:
        offline = str(problem)

    lines = [{**x, "text": texts.get(x["id"], x["text"]), "by": "ai" if x["id"] in texts else "template"} for x in items]
    count = len(rejected)
    return {
        "case": case["id"], "written": clock_time(datetime.now(timezone.utc)), "investigated": clock_time(datetime.fromisoformat(case["created_utc"])),
        "writer": "ai" if texts else "template", "model": model, "offline": offline,
        "asked": asked if model else 0, "kept": len(texts), "rejected": count,
        "no_answer": len({x["id"] for x in items[:asked]} - set(texts) - {r["item"] for r in rejected}) if model else 0,
        "reasons": [{"text": check.REASONS[k], "count": n} for k, n in Counter(r["reason"] for r in rejected).most_common()],
        "rejections": [{"text": r["text"], "why": check.REASONS[r["reason"]]} for r in rejected[:c.AI_ITEMS]],
        "sections": {name: [x for x in lines if x["section"] == name] for name in ("summary", "findings", "explanations", "not_proven")},
        "timeline": template.timeline(case), "limitations": template.limitations(case),
        "files": [{k: f[k] for k in ("name", "source", "events", "size", "sha256", "hash_ok")} for f in case["files"]],
    }


def review(items, sentences, tokens):
    """Returns the texts to use {item id: text} and the rejected sentences, both with the real names back."""
    by_id, texts, rejected = {x["id"]: x for x in items}, {}, []
    for s in sentences:
        name = s.get("item") if isinstance(s.get("item"), str) else ""
        reason = "unknown_id" if name not in by_id or name in texts else check.problem(by_id[name], s)
        if reason:
            rejected.append({"item": name, "reason": reason, "text": tokens.restore(str(s.get("text", ""))[:400])})
        else:
            texts[name] = tokens.restore(" ".join(s["text"].split()))
    return texts, rejected
