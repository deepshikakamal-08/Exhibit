"""Turns one Sigma rule into a test for one log line. Small on purpose: what it does not know, it refuses, and nothing is guessed.

A rule is data. It is never run as code: every part becomes one of the few functions below.
A test answers True, False or None. None means the log cannot say, for example the original file name in event 4688.
"""
import base64
import ipaddress
import json
import re
from re import _constants as sre
from re import _parser as sre_parser

from ... import config as c

SYSMON, SECURITY, SYSTEM = "microsoft-windows-sysmon/operational", "security", "system"
POWERSHELL, OLD_POWERSHELL = "microsoft-windows-powershell/operational", "windows powershell"
SERVICES = {"sysmon": SYSMON, "security": SECURITY, "system": SYSTEM, "powershell": POWERSHELL, "powershell-classic": OLD_POWERSHELL}
CATEGORIES = {  # kind of rule -> the events it looks at
    "process_creation": {SYSMON: {1}, SECURITY: {4688}}, "file_change": {SYSMON: {2}}, "network_connection": {SYSMON: {3}}, "sysmon_status": {SYSMON: {4, 16}},
    "driver_load": {SYSMON: {6}}, "image_load": {SYSMON: {7}}, "create_remote_thread": {SYSMON: {8}}, "raw_access_thread": {SYSMON: {9}},
    "process_access": {SYSMON: {10}}, "file_event": {SYSMON: {11}}, "registry_add": {SYSMON: {12}}, "registry_delete": {SYSMON: {12}},
    "registry_set": {SYSMON: {13}}, "registry_event": {SYSMON: {12, 13, 14}}, "create_stream_hash": {SYSMON: {15}}, "pipe_created": {SYSMON: {17, 18}},
    "wmi_event": {SYSMON: {19, 20, 21}}, "dns_query": {SYSMON: {22}}, "file_delete": {SYSMON: {23, 26}}, "process_tampering": {SYSMON: {25}},
    "sysmon_error": {SYSMON: {255}}, "ps_script": {POWERSHELL: {4104}}, "ps_module": {POWERSHELL: {4103}},
    "ps_classic_start": {OLD_POWERSHELL: {400}}, "ps_classic_provider_start": {OLD_POWERSHELL: {600}}}
LOGS = set(SERVICES.values())
OTHER_NAMES = {"Provider_Name": "SourceName", "Data": "Message"}  # as NXLog writes them
INTEGRITY = {"S-1-16-4096": "Low", "S-1-16-8192": "Medium", "S-1-16-8448": "Medium", "S-1-16-12288": "High", "S-1-16-16384": "System"}
DASHES = "-/\u2013\u2014\u2015"
UNKNOWN = object()


class Unsupported(ValueError):
    """Why a rule is not used."""


# ---------- one log line ----------

def as_text(value):
    if value is None or isinstance(value, str):
        return value
    return str(value).lower() if isinstance(value, bool) else str(value) if isinstance(value, (int, float)) else json.dumps(value)


def _number(value):
    try:
        return int(value, 0) if isinstance(value, str) else value if type(value) is int else None
    except ValueError:
        return None


class Line:
    """The fields of one line, as text. Small letters are kept, because many rules ask for the same field."""

    def __init__(self, row, missing=None):
        self.row, self.missing, self.small = row, missing, {}

    def text(self, name):
        value = as_text(self.row.get(name))
        if value is None and name in OTHER_NAMES:
            value = as_text(self.row.get(OTHER_NAMES[name]))
        return self.missing if value is None else value[:c.SIGMA_FIELD_CHARS]

    def lower(self, name):
        if name not in self.small:
            text = self.text(name)
            self.small[name] = text.lower() if isinstance(text, str) else text
        return self.small[name]

    def words(self):
        """Every value, for rules that search the whole line. The names of the fields do not count."""
        return [self.lower(name) for name in self.row if self.row[name] is not None]


class KindOnly(Line):
    """A line of which only the kind is known. It shows which kinds of event a rule can match at all."""

    def __init__(self, number):
        super().__init__({"EventID": number}, UNKNOWN)

    def words(self):
        return UNKNOWN


def as_sysmon(row):
    """Event 4688 with the names of Sysmon event 1. What it does not hold is unknown, not absent."""
    user, domain, label = (as_text(row.get(n)) for n in ("SubjectUserName", "SubjectDomainName", "MandatoryLabel"))
    new = {"Image": row.get("NewProcessName"), "ParentImage": row.get("ParentProcessName"), "CommandLine": row.get("CommandLine"),
           "ProcessId": row.get("NewProcessId"), "ParentProcessId": row.get("ProcessId"), "LogonId": row.get("SubjectLogonId"),
           "User": f"{domain}\\{user}" if domain and user else user, "IntegrityLevel": INTEGRITY.get(label, label), "EventID": row.get("EventID")}
    return Line({k: v for k, v in new.items() if v not in (None, "")}, UNKNOWN)


# ---------- True, False or unknown ----------

def every(tests):
    def test(line):
        answers = True
        for t in tests:
            one = t(line)
            if one is False:
                return False
            answers = answers and one
        return answers
    return tests[0] if len(tests) == 1 else test


def at_least(n, tests):
    def test(line):
        yes = unknown = 0
        for t in tests:
            one = t(line)
            yes, unknown = yes + (one is True), unknown + (one is None)
            if yes >= n:
                return True
        return None if yes + unknown >= n else False
    return tests[0] if len(tests) == n == 1 else test


def opposite(one):
    def test(line):
        answer = one(line)
        return None if answer is None else not answer
    return test


# ---------- text with wildcards ----------

def pieces(value):
    """'a*b?' to ['a', 'b?'], cut at every star. A question mark is None inside a piece.
    A backslash takes away the meaning of a star, question mark or backslash behind it, and is a plain character elsewhere."""
    found, i = [[]], 0
    while i < len(value):
        char = value[i]
        if char == "\\" and value[i + 1:i + 2] in ("*", "?", "\\"):
            i += 1
            found[-1].append(value[i])
        elif char == "*":
            found.append([])
        else:
            found[-1].append(None if char == "?" else char)
        i += 1
    return found


def wildcard(found):
    """A test for text in small letters. It walks through the text once for each piece, so no text can make it slow."""
    if not any(None in p for p in found):
        words = ["".join(p) for p in found]
        if len(words) == 1:
            return lambda text, word=words[0]: text == word
        if len(words) == 2 and "" in words:
            return (lambda text, word=words[1]: text.endswith(word)) if not words[0] else (lambda text, word=words[0]: text.startswith(word))
        if len(words) == 3 and words[0] == words[2] == "":
            return lambda text, word=words[1]: word in text
    parts = [(re.compile("".join("." if x is None else re.escape(x) for x in p), re.DOTALL), len(p)) for p in found]

    def test(text):
        (first, start), (last, size) = parts[0], parts[-1]
        if len(parts) == 1:
            return len(text) == size and bool(first.match(text))
        end = len(text) - size
        if end < start or not first.match(text) or not last.match(text, end):
            return False
        for piece, _ in parts[1:-1]:
            match = piece.search(text, start, end)
            if not match:
                return False
            start = match.end()
        return True
    return test


def base64_forms(value):
    """The text inside a longer base64 text looks different at each of three offsets."""
    raw = value.encode()
    return [base64.b64encode(b" " * i + raw)[(0, 2, 3)[i]:(None, -3, -2)[(len(raw) + i) % 3]].decode() for i in range(3)]


# ---------- regular expressions ----------

ANYTHING = {sre.ANY, sre.NOT_LITERAL}


def _is_wide(item):
    """Matches nearly every character, such as . or [^x]"""
    op, value = item
    return op in ANYTHING or op is sre.IN and any(x[0] is sre.NEGATE or x == (sre.CATEGORY, sre.CATEGORY_NOT_SPACE) for x in value)


def _wide_loops(tree, inside=False):
    """How many endless loops over nearly every character. Each one more multiplies the work on hostile text, so one is the limit.
    A loop inside a loop, and looking back or ahead, are refused at once."""
    total = 0
    for op, value in tree:
        if op in (sre.ASSERT, sre.ASSERT_NOT, sre.GROUPREF, sre.GROUPREF_EXISTS):
            raise Unsupported("its regular expression can be slow")
        if op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            low, high, body = value
            endless = high is sre.MAXREPEAT or high > c.SIGMA_LOOP
            if inside and low != high:
                raise Unsupported("its regular expression can be slow")
            total += _wide_loops(body, inside or endless) * (1 if endless else max(1, high))
            total += endless and any(_is_wide(x) for x in body)
        elif op is sre.SUBPATTERN:
            total += _wide_loops(value[3], inside)
        elif op is sre.BRANCH:
            if inside:
                raise Unsupported("its regular expression can be slow")
            total += max(_wide_loops(x, inside) for x in value[1])
    return total


def pattern(value, flags):
    if not isinstance(value, str):
        raise Unsupported("a value does not fit its field")
    try:
        if _wide_loops(sre_parser.parse(value, flags)) > 1:
            raise Unsupported("its regular expression can be slow")
        return re.compile(value, flags)
    except (re.error, RecursionError, OverflowError):
        raise Unsupported("its regular expression cannot be read") from None


# ---------- one field ----------

def _values(value):
    found = value if isinstance(value, list) else [value]
    if not found or any(isinstance(x, (dict, list)) for x in found):
        raise Unsupported("a value does not fit its field")
    return found


def field(key, value):
    """'CommandLine|contains|all': [...] to one test."""
    if not isinstance(key, str):
        raise Unsupported("a field has no name")
    name, *how = key.split("|")
    values, need_all = _values(value), "all" in how
    how = [x for x in how if x != "all"]
    if how in (["re"], ["re", "i"]):
        found = [pattern(x, re.IGNORECASE if "i" in how else 0) for x in values]
        tests = [_asks(name, lambda text, p=p: bool(p.search(text, 0, c.SIGMA_REGEX_CHARS)), small=False) for p in found]
    elif how == ["cidr"]:
        tests = [_asks(name, _network(x)) for x in values]
    elif how in ([], ["contains"], ["startswith"], ["endswith"], ["contains", "windash"], ["windash", "contains"], ["base64offset", "contains"]):
        tests = [_plain(name, x, how) for x in values]
    else:
        raise Unsupported(f"'{'|'.join(how)}' is not supported")
    return every(tests) if need_all else at_least(1, tests)


def _asks(name, fits, small=True):
    """A test of one field. Without a name, every value of the line is searched."""
    def test(line):
        text = line.lower(name) if small else line.text(name)
        return None if text is UNKNOWN else text is not None and fits(text)

    def anywhere(line):
        words = line.words()
        return None if words is UNKNOWN else any(fits(w) for w in words)
    return test if name else anywhere


def _plain(name, value, how):
    if value is None:
        if how:
            raise Unsupported("a value does not fit its field")
        return lambda line: None if (text := line.text(name)) is UNKNOWN else text in (None, "")
    if isinstance(value, int) and not isinstance(value, bool) and not how:
        return _asks(name, lambda text: _number(text) == value or text == str(value))
    text = as_text(value)
    forms = [text]
    if "windash" in how:
        forms = [text, *(re.sub(r"\B[-/]\b", lambda _, dash=dash: dash, text) for dash in DASHES)]
    elif "base64offset" in how:
        forms = base64_forms(text)
    tests = []
    for form in dict.fromkeys(forms):
        found = pieces(form.lower())
        if not name or "contains" in how or "endswith" in how:
            found = [[], *found]
        if not name or "contains" in how or "startswith" in how:
            found = [*found, []]
        tests.append(_asks(name, wildcard(found)))
    return at_least(1, tests)


def _network(value):
    try:
        network = ipaddress.ip_network(value) if isinstance(value, str) else None
    except ValueError:
        network = None
    if network is None:
        raise Unsupported("a value does not fit its field")

    def fits(text):
        try:
            return ipaddress.ip_address(text) in network
        except ValueError:
            return False
    return fits


# ---------- parts and the condition ----------

def part(found):
    """A map: every field must fit. A list of maps: one of them. Words without a field: one of them, anywhere in the line."""
    if isinstance(found, dict) and found:
        return every([field(k, v) for k, v in found.items()])
    if isinstance(found, list) and found:
        return at_least(1, [part(x) if isinstance(x, dict) else field("", x) for x in found])
    if isinstance(found, str) and found:
        return field("", found)
    raise Unsupported("a part is empty")


class Condition:
    """Reads 'selection and not 1 of filter_*'. Not binds first, then and, then or."""

    def __init__(self, text, parts):
        if not isinstance(text, str):
            raise Unsupported("the condition cannot be read")
        self.words, self.parts, self.at = re.findall(r"[()|]|[^\s()|]+", text), parts, 0
        if "|" in self.words:
            raise Unsupported("it counts lines, which is not supported")
        if len(self.words) > c.SIGMA_CONDITION_WORDS:  # also keeps the depth of brackets small
            raise Unsupported("the condition is too long")

    def read(self):
        test = self.either()
        if self.at < len(self.words):
            raise Unsupported("the condition cannot be read")
        return test

    def next_is(self, *wanted):
        if self.at < len(self.words) and self.words[self.at].lower() in wanted:
            self.at += 1
            return True
        return False

    def take(self):
        if self.at == len(self.words):
            raise Unsupported("the condition cannot be read")
        self.at += 1
        return self.words[self.at - 1]

    def either(self):
        tests = [self.both()]
        while self.next_is("or"):
            tests.append(self.both())
        return at_least(1, tests)

    def both(self):
        tests = [self.single()]
        while self.next_is("and"):
            tests.append(self.single())
        return every(tests)

    def single(self):
        if self.next_is("not"):
            return opposite(self.single())
        if self.next_is("("):
            test = self.either()
            if not self.next_is(")"):
                raise Unsupported("the condition cannot be read")
            return test
        word = self.take()
        if self.next_is("of"):
            return self.some_of(word.lower(), self.take())
        if word not in self.parts:
            raise Unsupported("the condition cannot be read")
        return self.parts[word]

    def some_of(self, how_many, names):
        fits = wildcard(pieces("*" if names.lower() == "them" else names))
        found = [test for name, test in self.parts.items() if fits(name) and not (names.lower() == "them" and name.startswith("_"))]
        if not found or not (how_many in ("all", "any") or how_many.isdecimal() and int(how_many) > 0):
            raise Unsupported("the condition cannot be read")
        return every(found) if how_many == "all" else at_least(1 if how_many == "any" else int(how_many), found)


# ---------- the whole rule ----------

class Rule:
    def __init__(self, raw, levels):
        if not isinstance(raw, dict) or "correlation" in raw:
            raise Unsupported("it is not a rule for single lines")
        if any(not isinstance(raw.get(k), str) or not raw[k] for k in ("title", "id", "author", "path")):
            raise Unsupported("it has no title, id, author or link")
        if raw.get("level") not in levels or not isinstance(raw.get("tags", []), list):
            raise Unsupported("its level or tags cannot be read")
        self.title, self.id, self.author, self.path, self.level = (raw[k] for k in ("title", "id", "author", "path", "level"))
        self.link = ""  # set by load(), which knows the commit
        self.attack_ids = [t.upper() for x in raw.get("tags", []) if (t := str(x).removeprefix("attack.")) != x and re.fullmatch(r"t\d{4}(\.\d{3})?", t)]
        innocent = raw.get("falsepositives") or []
        self.innocent = [str(x) for x in (innocent if isinstance(innocent, list) else [innocent])]
        self.category, self.logs = self._logs(raw.get("logsource"))
        self.any_log = len(self.logs) == len(LOGS)  # it only searches for words, whatever the log
        self.test = self._test(raw.get("detection"))

    @staticmethod
    def _logs(source):
        if not isinstance(source, dict) or source.get("product") != "windows":
            raise Unsupported("it is not for Windows logs")
        category, service = source.get("category"), source.get("service")
        if category:
            if category not in CATEGORIES:
                raise Unsupported(f"a kind of log that is not read: {category}")
            return category, CATEGORIES[category]
        if service and service not in SERVICES:
            raise Unsupported(f"a kind of log that is not read: {service}")
        return None, dict.fromkeys([SERVICES[service]] if service else LOGS)

    @staticmethod
    def _test(detection):
        if not isinstance(detection, dict) or "condition" not in detection:
            raise Unsupported("it has no condition")
        if "timeframe" in detection:
            raise Unsupported("it counts lines, which is not supported")
        parts = {str(name): part(found) for name, found in detection.items() if name != "condition"}
        if not parts:
            raise Unsupported("a part is empty")
        conditions = detection["condition"] if isinstance(detection["condition"], list) else [detection["condition"]]
        return at_least(1, [Condition(x, parts).read() for x in conditions] or [part(None)])

    def looks_at(self, channel, number):
        return channel in self.logs and (self.logs[channel] is None or number in self.logs[channel])

    def reads(self, channel, number):
        """Can a line of this kind match at all?"""
        return self.looks_at(channel, number) and self.test(KindOnly(number)) is not False

    def fits(self, line):
        return self.test(line) is True

    def matches(self, channel, row):
        number = _number(row.get("EventID"))
        return self.looks_at(channel, number) and self.fits(as_sysmon(row) if self.renames(channel) else Line(row))

    def renames(self, channel):
        return self.category == "process_creation" and channel == SECURITY


def compile_rule(raw, levels=("high", "critical")):
    return Rule(raw, levels)
