"""Which lines are about switching logging off, clearing a log or moving its file. Reads single lines and decides nothing.

Returned is (what, about which log or setting), or None. A size, a restart and a policy that is switched on are None.
"""
import re
from pathlib import PureWindowsPath

DISABLED_SERVICE, COMMAND_LOGGING, POLICY_OFF, POLICY_ON, CLEARED, MOVED = "service", "commands", "policy", "policy on", "cleared", "moved"
SERVICE_KEY = r"\\services\\eventlog"
START = re.compile(SERVICE_KEY + r"\\start$", re.IGNORECASE)
FILE = re.compile(SERVICE_KEY + r"\\([^\\]+)\\file$", re.IGNORECASE)
COMMAND_LINES = re.compile(r"\\policies\\system\\audit\\processcreationincludecmdline_enabled$", re.IGNORECASE)
USUAL_PLACE = re.compile(r"\\system32\\(winevt\\logs|config)\\[^\\]+$", re.IGNORECASE)
MESSAGE = re.compile(r"^The (.{1,200}?) log file was cleared", re.IGNORECASE)
REMOVED, ADDED = {"%%8448", "%%8450"}, {"%%8449", "%%8451"}  # success and failure, as event 4719 writes them

_KEY = r"[^|&]*services\\eventlog"
TOOLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "sc.exe", "reg.exe", "wevtutil.exe", "auditpol.exe"}
_WORD = r'(?:^|[\\\s"\'&|(;])'
COMMANDS = [(re.compile(_WORD + text, re.IGNORECASE), what) for text, what in (
    (r'sc(?:\.exe)?"?\s+(?:\\\\\S+\s+)?config\s+"?eventlog"?\s[^&|]*start=\s*"?disabled', DISABLED_SERVICE),
    (r'reg(?:\.exe)?"?\s+add\s' + _KEY + r'"?\s[^&|]*/v\s+"?start"?\s[^&|]*/d\s+"?(?:4|0x0*4)\b', DISABLED_SERVICE),
    (r'set-service\s(?=[^|;&]*\beventlog\b)[^|;&]*-startup\w*[\s:]+[\'"]?disabled', DISABLED_SERVICE),
    (r'reg(?:\.exe)?"?\s+add\s[^&|]*processcreationincludecmdline_enabled"?\s[^&|]*/d\s+"?(?:0|0x0+)\b', COMMAND_LOGGING),
    (r'auditpol(?:\.exe)?"?\s+/set\s[^&|]*:\s*disable', POLICY_OFF),
    (r'auditpol(?:\.exe)?"?\s+/(?:clear|remove)\b', POLICY_OFF),
    (r'wevtutil(?:\.exe)?"?\s+(?:cl|clear-log)\s+"?(?P<log>[^"\s&|]+)', CLEARED),
    (r'clear-eventlog\s+(?:-logname\s+)?[\'"]?(?P<log>[^\'"\s;|&]+)', CLEARED),
    (r'wevtutil(?:\.exe)?"?\s+(?:sl|set-log)\s+"?(?P<log>[^"\s&|]+)"?\s[^&|]*/(?:lfn|logfilename):', MOVED),
    (r'(?:move|ren|rename|move-item|rename-item)\s[^&|]*?\\winevt\\logs\\(?!archive-)(?P<log>[^\\"&|]+?)\.evtx', MOVED))]


def base(path):
    return PureWindowsPath(path).name if path else None


def _text(value):
    return value.strip() if isinstance(value, str) and len(value) < 5000 else ""


def _whole(value):
    """'4', '0x4' and 'DWORD (0x00000004)' are 4."""
    found = re.fullmatch(r"(?:DWORD \()?(0x[0-9a-f]+|\d+)\)?", _text(value), re.IGNORECASE)
    return int(found[1], 0 if found[1][:2].lower() == "0x" else 10) if found and len(found[1]) < 30 else None


def _registry(key, value):
    if START.search(key):
        return (DISABLED_SERVICE, "") if _whole(value) == 4 else None
    if COMMAND_LINES.search(key):
        return (COMMAND_LOGGING, "") if _whole(value) == 0 else None
    if (log := FILE.search(key)) and _text(value) and not USUAL_PLACE.search(_text(value)):
        return MOVED, log[1]
    return None


def change_of(row, channel, kind):
    """channel: in small letters. row: the fields of the line."""
    if channel == "microsoft-windows-sysmon/operational" and kind == 13:
        return _registry(_text(row.get("TargetObject")), row.get("Details"))
    if channel == "security":
        if kind == 1102:
            return CLEARED, "Security"
        if kind == 4657:
            return _registry(f"{_text(row.get('ObjectName'))}\\{_text(row.get('ObjectValueName'))}", row.get("NewValue"))
        if kind == 4719:
            codes, about = set(re.findall(r"%%\d+", _text(row.get("AuditPolicyChanges")))), _text(row.get("SubcategoryGuid")).lower() or "unknown"
            return (POLICY_ON, about) if codes & ADDED else (POLICY_OFF, about) if codes & REMOVED else None
    if channel == "system":
        if kind == 104 and (log := MESSAGE.match(_text(row.get("Message")))):
            return CLEARED, log[1]
        if kind == 7040 and _text(row.get("param4")).lower() == "eventlog" and _text(row.get("param3")).lower() == "disabled":
            return DISABLED_SERVICE, ""
        if kind == 7040 and re.search(r"Windows Event Log service was changed from .+ to disabled", _text(row.get("Message"))):
            return DISABLED_SERVICE, ""
    return None


def command_of(program, command):
    """A program start whose command asks for one of these changes."""
    if (base(program) or "").lower() not in TOOLS or not command:
        return None
    for pattern, what in COMMANDS:
        if found := pattern.search(command[:5000]):
            return what, found.groupdict().get("log") or ""
    return None
