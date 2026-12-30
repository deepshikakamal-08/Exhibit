"""How ransomware behaves: ways to restore files are removed (ATT&CK T1490), and one program changes very many user files quickly (T1486).

Each sign alone is only for review: backup software removes old copies, and a file sync changes many files. Both on one computer within
RANSOM_WINDOW_S are a likely attack. The IDs were checked on attack.mitre.org on 30 December 2026. This is our own rule, not one of the Sigma rules.
Missed: commands that are disguised, other tools, and programs that ask Windows directly, without a command.
"""
import re
from dataclasses import dataclass, field

from .. import config as c
from ..parsers.windows import base
from .links import seconds

TOOLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "vssadmin.exe", "wmic.exe", "wbadmin.exe", "bcdedit.exe"}
COPIES, BACKUPS, STARTUP = "delete shadow copies", "delete backups", "switch off startup recovery"
SIGNS = [(re.compile(rf'(?:^|[\\\s"\'&|(;]){text}', re.IGNORECASE), what) for text, what in (
    (r'vssadmin(?:\.exe)?"?\s+delete\s+shadows\b', COPIES),
    (r'wmic(?:\.exe)?"?\s(?:[^&|]*\s)?shadowcopy\s(?:[^&|]*\s)?delete\b', COPIES),
    (r'(?:get-wmiobject|gwmi|get-ciminstance|gcim)\s[^;]*win32_shadowcopy\b[^;]*(?:\.delete\(|remove-wmiobject|remove-ciminstance)', COPIES),
    (r'wbadmin(?:\.exe)?"?\s+delete\s+(?:catalog|systemstatebackup|backup)\b', BACKUPS),
    (r'bcdedit(?:\.exe)?"?\s[^&|]*?/set\s[^&|]*?recoveryenabled"?\s+"?(?:no|off|false|0)\b', STARTUP),
    (r'bcdedit(?:\.exe)?"?\s[^&|]*?/set\s[^&|]*?bootstatuspolicy"?\s+"?ignoreallfailures\b', STARTUP))]


@dataclass
class Removal:
    """Commands on one computer, each at most RANSOM_WINDOW_S after the one before."""
    host: str
    actions: list = field(default_factory=list)
    aims: list = field(default_factory=list)
    burst: object = None  # the pattern of many changed files close to one of them, if there is one


def aims_of(e):
    if (base(e.program) or "").lower() not in TOOLS or not e.object:
        return []
    return list(dict.fromkeys(what for pattern, what in SIGNS if pattern.search(e.object[:2000])))


def find(actions, patterns):
    """Marks the actions, and returns the removals in order of time."""
    found, last = [], {}
    for a in actions:
        aims = [x for e in a.lines for x in aims_of(e)] if a.kind == "program" else []
        if not aims:
            continue
        r = last.get(a.host)
        if not r or seconds(r.actions[-1], a) > c.RANSOM_WINDOW_S:
            r = last[a.host] = Removal(a.host)
            found.append(r)
        r.actions.append(a)
        r.aims = list(dict.fromkeys([*r.aims, *aims]))
    for r in found:
        r.burst = next((p for p in patterns if p.kind == "files" and p.files[0].host == r.host and any(_apart(a, p.files) <= c.RANSOM_WINDOW_S for a in r.actions)), None)
        for a in [*r.actions, *(r.burst.group if r.burst else [])]:
            a.verdict = "attack" if r.burst else a.verdict or "review"
        for e in [e for a in r.actions for e in a.lines]:
            e.score, e.reasons = max(e.score, c.POINTS_RECOVERY), [*e.reasons, f"+{c.POINTS_RECOVERY} A command that removes a way to restore files"]
    return found


def _apart(action, files):
    """Seconds between a command and the time in which the files were changed. 0 if it was started in between."""
    return max(seconds(action, files[0]), seconds(files[-1], action), 0)
