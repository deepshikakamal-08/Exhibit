"""One request to the Gemini API, and nothing else. Any problem ends in NoAnswer, and the offline report is used.

Checked on ai.google.dev on 29 December 2026: Interactions API, header x-goog-api-key, store=false (Google keeps no copy for
later retrieval), structured JSON output. On the free tier Google may use requests to improve its products, so nothing real is sent.
"""
import http.client
import json
import os
import re
import threading
import time

from .. import config as c

HOST, PATH = "generativelanguage.googleapis.com", "/v1beta/interactions"
MAX_ANSWER = 2 * 1024 * 1024
SCHEMA = {"type": "object", "required": ["sentences"], "properties": {"sentences": {"type": "array", "items": {
    "type": "object", "required": ["item", "text", "status", "evidence"], "properties": {
        "item": {"type": "string"}, "text": {"type": "string"}, "status": {"type": "string"},
        "evidence": {"type": "array", "items": {"type": "string"}}}}}}}


class NoAnswer(Exception):
    """The message is safe to show. It never holds the key."""


def settings():
    """(key, model) from .env, read each time so a new key works without a restart. Never print or store the key."""
    values = {}
    try:
        for line in c.ENV_FILE.read_text(encoding="utf-8-sig").splitlines():
            name, sign, value = line.partition("=")
            if sign and not name.lstrip().startswith("#"):
                values[name.strip()] = value.strip().strip("\"'")
    except (OSError, UnicodeDecodeError):
        pass
    key, model = (os.environ.get(n) or values.get(n, "") for n in ("GEMINI_API_KEY", "GEMINI_MODEL"))
    if not key:
        raise NoAnswer("There is no Gemini key in .env.")
    if not re.fullmatch(r"[\x21-\x7e]+", key):
        raise NoAnswer("The Gemini key in .env has characters that a key cannot have.")
    if not re.fullmatch(r"[\w.-]+", model):
        raise NoAnswer("There is no Gemini model name in .env.")
    return key, model


def body(model, rules, data):
    return json.dumps({"model": model, "store": False, "system_instruction": rules, "input": data,
                       "generation_config": {"thinking_level": "low"},
                       "response_format": {"type": "text", "mime_type": "application/json", "schema": SCHEMA}})


def post(key, text):
    """Returns (HTTP status, bytes). Talks to one fixed host and follows no redirect, so the key cannot go elsewhere."""
    connection = http.client.HTTPSConnection(HOST, timeout=c.AI_SECONDS)
    try:
        connection.request("POST", PATH, text.encode(), {"Content-Type": "application/json", "x-goog-api-key": key,
                                                         "Api-Revision": "2026-05-20"})
        answer = connection.getresponse()
        return answer.status, answer.read(MAX_ANSWER)
    finally:
        connection.close()


def ask(rules, data):
    """Returns (model, sentences)."""
    key, model = settings()
    result = {}

    def work():
        try:
            text = body(model, rules, data)
            for pause in (*c.AI_RETRY_PAUSES, None):
                answer = post(key, text)
                if answer[0] != 503 or pause is None:  # 503: too busy. Google asks to try again with growing pauses
                    break
                time.sleep(pause)
            result["answer"] = answer
        except TimeoutError:
            result["problem"] = "slow"
        except Exception:  # the text of an error can hold the key, so it is dropped here
            result["problem"] = "offline"

    # The limit covers everything, also a server that sends one byte at a time
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(c.AI_SECONDS)
    if "answer" not in result:
        if result.get("problem") == "offline":
            raise NoAnswer("Gemini could not be reached. There may be no internet.")
        raise NoAnswer(f"Gemini did not answer within {c.AI_SECONDS} seconds.")
    status, raw = result["answer"]
    if status != 200:
        why = {400: "It did not accept the request or the key", 401: "It did not accept the key", 403: "It did not accept the key",
               404: "It does not know the model name in .env", 429: "The free limit is used up for now", 503: "This model is too busy right now"}.get(status, "It has a problem of its own")
        raise NoAnswer(f"Gemini returned error {status}. {why}.")
    try:
        answer = json.loads(raw)
        if answer["status"] != "completed":
            raise ValueError
        parts = [p["text"] for s in answer["steps"] if s["type"] == "model_output" for p in s["content"] if p["type"] == "text"]
        sentences = json.loads("".join(parts))["sentences"]
        if not isinstance(sentences, list) or not all(isinstance(s, dict) for s in sentences):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise NoAnswer("The answer from Gemini was incomplete or could not be read.") from None
    return model, sentences
