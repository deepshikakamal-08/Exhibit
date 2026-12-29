"""Replaces real values with tokens such as USER_1 before anything is sent, and puts them back afterwards.

The real values come from the parsed logs, not from guessing what a name looks like. So a name like "2 failed" is found too.
"""
import re

ADDRESS = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)|[0-9a-fA-F]{0,4}::[0-9a-fA-F:]*|(?:[0-9a-fA-F]{1,4}:){7}")
TOKEN = re.compile(r"\b(?:USER|IP|FILE|HOST|MARK)_\d+\b")


class Tokens:
    def __init__(self, case):
        kinds = {}  # real value -> kind. The first kind wins

        def add(kind, value):
            # A value of one or two signs and no letters, such as ".", tells nobody anything and would break every sentence
            if value and (re.search(r"[^\W_]", value) or len(value.strip()) > 2):
                kinds.setdefault(value, kind)

        for e in case["events"]:
            add("USER", e["user"])
            add("IP", e["src_ip"])
            add("IP", e["dst_ip"])
            add("HOST", e["host"])
            if e["source"] == "file":
                mark = e["object"].partition("#")[2]
                add("MARK", mark.replace(".", " "))  # as claims.py writes it
                add("MARK", mark)
                add("FILE", e["object"])
        for f in case["files"]:
            add("FILE", f["name"])
        self._kinds, self._tokens, self._real, self._used = kinds, {}, {}, {}
        longest_first = sorted(kinds, key=len, reverse=True)
        whole = (("(?<!\\w)" if v[0].isalnum() or v[0] == "_" else "") + re.escape(v)
                 + ("(?!\\w)" if v[-1].isalnum() or v[-1] == "_" else "") for v in longest_first)
        self._values = re.compile("|".join(whole) or r"(?!)")

    def _token(self, value):
        if value not in self._tokens:
            kind = self._kinds[value]
            while True:
                n = self._used[kind] = self._used.get(kind, 0) + 1
                token = f"{kind}_{n}"
                if token not in self._kinds:  # somebody may really be called USER_1
                    break
            self._tokens[value], self._real[token] = token, value
        return self._tokens[value]

    def hide(self, text):
        return self._values.sub(lambda m: self._token(m[0]), text)

    def restore(self, text):
        return TOKEN.sub(lambda m: self._real.get(m[0], m[0]), text)

    def leaks(self, text):
        """A last look before sending: any real value or address left?"""
        return bool(self._values.search(text) or ADDRESS.search(text))
