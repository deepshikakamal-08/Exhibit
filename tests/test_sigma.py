"""The Sigma matcher, on hand-made rules and lines. No text here comes from a real rule or a real log.

What each feature means follows the Sigma specification 2: matching ignores upper and lower case, except in regular expressions.
"""
import base64
import json
import random
import time

import pytest

from engine import config as c
from engine.windows import sigma
from engine.windows.sigma import SYSMON, Unsupported, compile_rule, load

SECURITY = "security"


def rule(detection, category="process_creation", **more):
    source = {"product": "windows", **({"category": category} if category else {})}
    return {"title": "Test rule", "id": "0" * 8, "author": "Somebody", "level": "high", "path": "x.yml", "tags": ["attack.t1047"], "logsource": source,
            "detection": detection, **more}


def hit(selection, row, condition="selection", **parts):
    """Does this rule match this Sysmon line?"""
    return compile_rule(rule({"selection": selection, **parts, "condition": condition})).matches(SYSMON, {"EventID": 1, **row})


# ---------- values ----------

@pytest.mark.parametrize("field, value, text, expected", [
    ("Image", "C:\\a.exe", "c:\\A.EXE", True), ("Image", "a.exe", "C:\\a.exe", False), ("Image", ["x", "y"], "Y", True),
    ("Image|contains", "TOOL", "my tool here", True), ("Image|contains", ["no", "ool"], "tool", True), ("Image|contains", "tools", "tool", False),
    ("Image|startswith", "C:\\T", "c:\\temp", True), ("Image|startswith", "temp", "c:\\temp", False),
    ("Image|endswith", "\\cmd.exe", "C:\\Windows\\CMD.exe", True), ("Image|endswith", "\\cmd", "C:\\cmd.exe", False),
    ("Image|contains|all", ["a", "b"], "xbxa", True), ("Image|contains|all", ["a", "b"], "xa", False),
    # wildcards
    ("Image", "*\\tool?.exe", "C:\\x\\tool1.exe", True), ("Image", "*\\tool?.exe", "C:\\x\\tool.exe", False), ("Image", "a*b*c", "a--c--b--c", True),
    ("Image", "a*b*c", "a--c--b", False), ("Image", "a*a", "a", False), ("Image|contains", "a*z", "--a--z--", True), ("Image", "*", "anything", True),
    ("Image|endswith", "b*b", "-b-b", True), ("Image|startswith", "a?c", "abcd", True), ("Image", "a\nb*", "a\nb\nc", True),
    # a backslash before a star or question mark takes away its meaning. Elsewhere it is a plain backslash
    ("Image", "a\\*b", "a*b", True), ("Image", "a\\*b", "axb", False), ("Image", "a\\?b", "a?b", True), ("Image", "a\\?b", "axb", False),
    ("Image", "C:\\\\*", "C:\\anything", True), ("Image|contains", "\\\\\\\\server", "\\\\server\\x", True), ("Image", "end\\", "end\\", True),
    # numbers, however they are written
    ("Port", 445, "445", True), ("Port", 445, 445, True), ("Port", 0x17, "0x17", True), ("Port", 445, "4450", False), ("Port", "0x17", "0x17", True), ("Port", True, "true", True),
    ("Image|re", "to{2}l", "a tool", True), ("Image|re", "to{2}l", "a TOOL", False), ("Image|re|i", "to{2}l", "a TOOL", True), ("Image|re", "^x$", "axa", False),
    ("Ip|cidr", "10.0.0.0/8", "10.1.2.3", True), ("Ip|cidr", ["10.0.0.0/8", "::1/128"], "::1", True), ("Ip|cidr", "10.0.0.0/8", "11.1.2.3", False),
    ("Ip|cidr", "10.0.0.0/8", "not an address", False), ("Ip|cidr", "10.0.0.0/8", "::1", False),
    ("Cmd|contains|windash", " -enc ", "x /enc y", True), ("Cmd|contains|windash", " -enc ", "x \u2013enc y", True), ("Cmd|contains|windash", " -enc ", "x -enc y", True),
    ("Cmd|contains|windash", " a-b ", "x a/b y", False),
])
def test_one_value(field, value, text, expected):
    assert hit({field: value}, {field.partition("|")[0]: text}) is expected


@pytest.mark.parametrize("shift", ["", "x", "xy", "xyz"])
def test_base64_at_any_offset(shift):
    hidden = base64.b64encode(f"{shift}Secret word{shift}".encode()).decode()
    assert hit({"Cmd|base64offset|contains": "Secret word"}, {"Cmd": f"run {hidden} now"})
    assert not hit({"Cmd|base64offset|contains": "Other words"}, {"Cmd": f"run {hidden} now"})


@pytest.mark.parametrize("row, expected", [({}, True), ({"X": None}, True), ({"X": ""}, True), ({"X": "a"}, False)])
def test_null_means_missing_or_empty(row, expected):
    assert hit({"X": None}, row) is expected
    assert hit({"X": [None, "b"]}, row) is expected
    assert hit({"X": [None, "b"]}, {"X": "b"})


def test_a_missing_field_never_matches_a_value():
    assert not hit({"X": "a"}, {}) and not hit({"X|contains": "a"}, {}) and not hit({"X|re": "a"}, {}) and not hit({"X": "*"}, {}) and not hit({"X": 0}, {})


# ---------- parts and conditions ----------

def test_a_map_needs_all_fields_and_a_list_needs_one_map():
    assert hit({"A": "1", "B": "2"}, {"A": "1", "B": "2"}) and not hit({"A": "1", "B": "2"}, {"A": "1"})
    assert hit([{"A": "1"}, {"B": "2"}], {"B": "2"}) and not hit([{"A": "1"}, {"B": "2"}], {"B": "1"})


def test_words_without_a_field_are_searched_in_every_value():
    assert hit(["needle", "pin"], {"Whatever": "a NEEDLE here"}) and not hit(["needle"], {"needle": "only the name of the field"})
    assert hit({"|all": ["needle", "hay"]}, {"A": "needle", "B": "hay"}) and not hit({"|all": ["needle", "hay"]}, {"A": "needle"})
    assert hit("needle", {"A": "needle"})


@pytest.mark.parametrize("condition, true", [
    ("a", "a ab ac abc"), ("a and b", "ab abc"), ("a or b", "a b ab ac bc abc"), ("a and not b", "a ac"), ("not a", " b c bc"), ("not a and not b", " c"),
    ("a or b and c", "a ab ac bc abc"), ("(a or b) and c", "ac bc abc"), ("not (a or b)", " c"), ("NOT a AND b", "b bc"),
    ("1 of them", "a b c ab ac bc abc"), ("all of them", "abc"), ("any of them", "a b c ab ac bc abc"), ("2 of them", "ab ac bc abc"), ("not 1 of them", " "),
    ("1 of a* and c", "ac abc"), ("all of a*", "a ab ac abc"), ("( a and( b ))", "ab abc"), (["a and b", "c"], "ab c ac bc abc")])
def test_conditions(condition, true):
    r = compile_rule(rule({**{x: {"F|contains": x} for x in "abc"}, "condition": condition}))
    wanted = set(true.split(" ")) if true != " " else {""}
    for letters in ("", "a", "b", "c", "ab", "ac", "bc", "abc"):
        assert r.matches(SYSMON, {"EventID": 1, "F": letters}) is (letters in wanted), (condition, letters)


def test_a_part_with_an_underscore_is_not_one_of_them():
    r = compile_rule(rule({"_a": {"F": "1"}, "b": {"F": "2"}, "condition": "1 of them"}))
    assert not r.matches(SYSMON, {"EventID": 1, "F": "1"}) and r.matches(SYSMON, {"EventID": 1, "F": "2"})


# ---------- which lines a rule looks at ----------

def test_event_4688_is_read_like_a_sysmon_line():
    row = {"EventID": "4688", "NewProcessName": "C:\\a\\Tool.exe", "ParentProcessName": "C:\\cmd.exe", "CommandLine": "tool /x", "NewProcessId": "0x10", "ProcessId": "0x20",
           "SubjectUserName": "mira", "SubjectDomainName": "LAB", "SubjectLogonId": "0x5", "MandatoryLabel": "S-1-16-12288"}
    for selection in ({"Image|endswith": "\\tool.exe"}, {"ParentImage": "C:\\cmd.exe"}, {"CommandLine|contains": "/x"}, {"User": "LAB\\mira"}, {"IntegrityLevel": ["High", "S-1-16-12288"]},
                      {"ProcessId": 16}, {"ParentProcessId": 32}, {"LogonId": "0x5"}):
        assert compile_rule(rule({"s": selection, "condition": "s"})).matches(SECURITY, row), selection
    assert not compile_rule(rule({"s": {"Image": "C:\\cmd.exe"}, "condition": "s"})).matches(SECURITY, row)
    # A rule for the Security log itself keeps the names of that log
    raw = compile_rule(rule({"s": {"EventID": 4688, "NewProcessName|endswith": "tool.exe", "ProcessId": "0x20"}, "condition": "s"}, None, logsource={"product": "windows", "service": "security"}))
    assert raw.matches(SECURITY, row) and not raw.matches(SYSMON, row)


@pytest.mark.parametrize("condition, expected", [("s and not f", False), ("s and f", False), ("s or f", True), ("s", True), ("s and not (f and g)", True), ("s and not 1 of f*", False)])
def test_what_event_4688_cannot_say_is_unknown_not_absent(condition, expected):
    """4688 has no OriginalFileName. "Not from Microsoft" must not match only because the log does not say."""
    r = compile_rule(rule({"s": {"Image": "a.exe"}, "f": {"OriginalFileName": "a.exe"}, "g": {"Image": "b.exe"}, "condition": condition}))
    assert r.matches(SECURITY, {"EventID": 4688, "NewProcessName": "a.exe"}) is expected
    assert not compile_rule(rule({"s": {"Company": None}, "condition": "s"})).matches(SECURITY, {"EventID": 4688, "NewProcessName": "a.exe"})


@pytest.mark.parametrize("source, channel, number", [
    ({"category": "registry_set"}, SYSMON, 13), ({"category": "process_access"}, SYSMON, 10), ({"category": "image_load"}, SYSMON, 7), ({"category": "pipe_created"}, SYSMON, 18),
    ({"category": "ps_script"}, "microsoft-windows-powershell/operational", 4104), ({"category": "ps_module"}, "microsoft-windows-powershell/operational", 4103),
    ({"category": "ps_classic_start"}, "windows powershell", 400), ({"service": "system"}, "system", 7045), ({"service": "security"}, "security", 4697),
    ({"service": "sysmon"}, SYSMON, 255), ({}, "system", 1)])
def test_logs(source, channel, number):
    r = compile_rule(rule({"s": {"X": "1"}, "condition": "s"}, logsource={"product": "windows", **source}))
    assert r.matches(channel, {"EventID": number, "X": "1"})
    if source:
        assert not r.matches("security" if channel != "security" else "system", {"EventID": number, "X": "1"})
    if "category" in source:
        assert not r.matches(channel, {"EventID": 9999, "X": "1"})


def test_only_the_kinds_a_rule_asks_for_are_read():
    r = compile_rule(rule({"s": {"EventID": [4697, 4698], "X": "1"}, "f": {"EventID": 4698}, "condition": "s and not f"}, logsource={"product": "windows", "service": "security"}))
    assert r.reads("security", 4697) and not r.reads("security", 4698) and not r.reads("security", 1) and not r.reads("system", 4697)


def test_names_that_other_collectors_use():
    r = compile_rule(rule({"s": {"Provider_Name": "Service Control Manager"}, "condition": "s"}, logsource={"product": "windows", "service": "system"}))
    assert r.matches("system", {"EventID": 7045, "SourceName": "Service Control Manager"})
    r = compile_rule(rule({"s": {"Data|contains": "EngineVersion=2."}, "condition": "s"}, "ps_classic_start"))
    assert r.matches("windows powershell", {"EventID": 400, "Message": "x EngineVersion=2.0"})


# ---------- rules that are broken or not supported ----------

GOOD = {"s": {"A": "1"}, "condition": "s"}


@pytest.mark.parametrize("bad", [
    {}, {"detection": None}, {"detection": []}, {"detection": {"condition": "s"}}, {"detection": {"s": {"A": "1"}}}, {"detection": {**GOOD, "condition": ""}},
    {"detection": {**GOOD, "condition": "s and"}}, {"detection": {**GOOD, "condition": "(s"}}, {"detection": {**GOOD, "condition": "s)"}}, {"detection": {**GOOD, "condition": "s t"}},
    {"detection": {**GOOD, "condition": "unknown"}}, {"detection": {**GOOD, "condition": "1 of x*"}}, {"detection": {**GOOD, "condition": "s | count() > 5"}},
    {"detection": {**GOOD, "condition": 5}}, {"detection": {**GOOD, "condition": "(" * 5000 + "s" + ")" * 5000}}, {"detection": {**GOOD, "condition": "not " * 5000 + "s"}},
    {"detection": {**GOOD, "timeframe": "5m"}}, {"detection": {**GOOD, "s": {}}}, {"detection": {**GOOD, "s": []}}, {"detection": {**GOOD, "s": {"A": []}}}, {"detection": {**GOOD, "s": {"A": {"b": 1}}}},
    {"detection": {**GOOD, "s": {"A|expand": "%x%"}}}, {"detection": {**GOOD, "s": {"A|fieldref": "B"}}}, {"detection": {**GOOD, "s": {"A|nonsense": "1"}}}, {"detection": {**GOOD, "s": {"A|re": "("}}},
    {"detection": {**GOOD, "s": {"A|re": 5}}}, {"detection": {**GOOD, "s": {"A|cidr": "10.0.0.0/99"}}}, {"detection": {**GOOD, "s": {"A|cidr": 5}}}, {"detection": {**GOOD, "s": {"A|contains": None}}},
    {"logsource": None}, {"logsource": {"product": "linux"}}, {"logsource": {"product": "windows", "service": "windefend"}}, {"logsource": {"product": "windows", "category": "antivirus"}},
    {"correlation": {"type": "event_count"}}, {"title": None}, {"id": ""}, {"author": None}, {"path": None}, {"level": "medium"}, {"tags": "x"}])
def test_a_broken_or_unsupported_rule_is_refused_with_a_reason(bad):
    changed = {**rule(GOOD), **bad} if bad else {}
    with pytest.raises(Unsupported) as problem:
        compile_rule(changed)
    assert str(problem.value)


@pytest.mark.parametrize("pattern", ["(a+)+$", "(a*)*b", "(a|aa)+$", "(.*a){9}", "a.*b.*c", "(?=a+)b", r"(a)\1", "(\\w+\\s?)+$", ".{1,9999}b.{1,9999}c", ".+x.+y"])
def test_a_regular_expression_that_hostile_text_can_slow_down_is_refused(pattern):
    with pytest.raises(Unsupported, match="slow"):
        compile_rule(rule({"s": {"A|re": pattern}, "condition": "s"}))


def test_broken_rules_never_stop_the_good_ones(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"commit": "abc", "rules": [rule(GOOD), {}, None, 5, rule({**GOOD, "condition": "("}), rule({"s": {"A": "2"}, "condition": "s"})]}))
    found = load(path)
    assert len(found.rules) == 2 and sum(found.skipped.values()) == 4
    for broken in ("", "{", "[]", '{"rules": 5}', None):
        if broken is None:
            path.unlink()
        else:
            path.write_text(broken)
        found = load(path)
        assert found.rules == [] and found.problem  # said on the screen, and the rest of the analysis goes on


# ---------- untrusted lines ----------

def test_strange_values_never_raise():
    rng, odd = random.Random(3), [None, "", [], {}, [1, "a"], 10 ** 400, -1, 1.5, True, "\ud800", "\0", "\u202e", "a" * 5000, "((((", "%s{0}", "<script>", {"a": [None]}]
    tests = [{"F": "a*"}, {"F|contains": "b"}, {"F|re": "a.*b"}, {"F|cidr": "10.0.0.0/8"}, {"F": 5}, {"F": None}, {"F|contains|windash": "-a"}, ["word"], {"F|base64offset|contains": "abc"}]
    rules = [compile_rule(rule({"s": x, "condition": "s"}, category)) for x in tests for category in ("process_creation", "registry_set")]
    for value in odd:
        for r in rules:
            for channel, number in ((SYSMON, 1), (SECURITY, 4688), (SYSMON, 13)):
                r.matches(channel, {"EventID": number, "F": value, "NewProcessName": value, rng.choice("xyz"): value})


def test_text_in_a_line_is_never_run_as_a_pattern():
    assert not hit({"F": "abc"}, {"F": ".*"}) and not hit({"F|contains": "abc"}, {"F": "a*c"}) and not hit({"F|re": "abc"}, {"F": ".*"})


def test_wildcards_stay_fast_on_hostile_text():
    r = compile_rule(rule({"s": {"F": "*" + "a*" * 30 + "b"}, "condition": "s"}))
    start = time.perf_counter()
    assert not r.matches(SYSMON, {"EventID": 1, "F": "a" * 200_000})
    assert time.perf_counter() - start < 1


def test_the_code_has_no_eval():
    code = "".join(p.read_text(encoding="utf-8") for p in c.Path(sigma.__file__).parent.glob("*.py"))
    for danger in ("eval(", "exec(", "__import__", "pickle", "yaml.load(", "subprocess", "getattr("):
        assert danger not in code


# ---------- the real rules, only counted here ----------

def test_the_real_rules_load():
    found = load()
    total = len(found.rules) + sum(found.skipped.values())
    assert found.commit.startswith("7e5653f") and total == 1232 and not found.problem
    assert len(found.rules) > 1100
    for r in found.rules:
        assert r.title and r.id and r.author and r.link.startswith("https://github.com/SigmaHQ/sigma/blob/7e5653f") and r.level in ("high", "critical")
    assert len({r.id for r in found.rules}) == len(found.rules)


def test_the_notice_names_every_rule():
    notice = (c.Path(__file__).resolve().parent.parent / "NOTICE").read_text(encoding="utf-8")
    raw = json.loads(sigma.RULES.read_text(encoding="utf-8"))
    assert "DRL) 1.1" in notice and raw["commit"] in notice
    for r in raw["rules"]:
        assert f"{r['title']}\n  id: {r['id']}\n  author: {r['author']}\n  https://github.com/SigmaHQ/sigma/blob/{raw['commit']}/{r['path']}\n" in notice


def expressions():
    """Every regular expression in the rules that are used."""
    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                yield from walk(v, k)
        elif isinstance(value, list):
            for v in value:
                yield from walk(v, key)
        elif "|re" in key:
            yield value
    used = {r.id for r in load().rules}
    return sorted({x for r in json.loads(sigma.RULES.read_text(encoding="utf-8"))["rules"] if r["id"] in used for x in walk(r["detection"])})


def nearly(tree, rng):
    """Text that fits an expression, made from its own parts. Its beginnings are the worst text for it."""
    out = ""
    for op, value in tree:
        name = str(op)
        if name == "LITERAL":
            out += chr(value)
        elif name == "IN":
            kind = [x for x in value if str(x[0]) in ("LITERAL", "RANGE")]
            pick = rng.choice(kind) if kind and str(value[0][0]) != "NEGATE" else None
            out += rng.choice("a1 ") if pick is None else chr(pick[1] if str(pick[0]) == "LITERAL" else pick[1][0])
        elif name in ("MAX_REPEAT", "MIN_REPEAT"):
            out += "".join(nearly(value[2], rng) for _ in range(min(value[0] + 1, value[1] if isinstance(value[1], int) else 99)))
        elif name == "SUBPATTERN":
            out += nearly(value[3], rng)
        elif name == "BRANCH":
            out += nearly(rng.choice(value[1]), rng)
        elif name in ("ANY", "NOT_LITERAL"):
            out += "a"
    return out


def test_no_real_expression_is_slow_on_hostile_text():
    """For each: its own beginnings, repeated until the field is full."""
    from re import _parser

    rng, slowest = random.Random(1), 0
    for text in expressions():
        full = nearly(_parser.parse(text), rng)
        fits = compile_rule(rule({"s": {"F|re": text}, "condition": "s"}))
        for size in {1, 2, len(full) // 2, len(full) - 1}:
            for fill in (full[:size], full[:size] + " ", " ", "a", "\\", "`a"):
                row = {"EventID": 1, "F": (full[:size] + (fill or "x") * c.SIGMA_REGEX_CHARS)[:c.SIGMA_REGEX_CHARS]}
                start = time.perf_counter()
                fits.matches(SYSMON, row)
                took = time.perf_counter() - start
                slowest = max(slowest, took)
                assert took < 2, (text, size, fill)
    print(f"slowest {slowest:.2f} s")
