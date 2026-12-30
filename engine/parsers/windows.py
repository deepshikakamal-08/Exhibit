"""Windows event files: one JSON object per line, as written by common collectors (NXLog and others).

One file holds many logs from several computers, so this parser is not in PARSERS and such a file is investigated
on its own (engine/windows). Sixteen kinds of event are read. Every line is also shown to `check`, which knows the Sigma rules,
and a line of another kind that matches one becomes an event too. Every other line is counted by kind, never dropped silently.
"""
import ipaddress
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import islice
from pathlib import PureWindowsPath
from sys import intern

from .. import config as c
from ..models import Event
from . import logging_changes, split_lines

SOURCE = "windows"
SECURITY, SYSMON, POWERSHELL = "security", "microsoft-windows-sysmon/operational", "microsoft-windows-powershell/operational"
READ = {(SECURITY, 4624): ("auth", "login_ok"), (SECURITY, 4625): ("auth", "login_failed"),
        (SECURITY, 4720): ("auth", "account_created"),
        (SECURITY, 4776): ("auth", "password_check"), (SECURITY, 4769): ("auth", "ticket"),
        (SECURITY, 5140): ("file", "share"), (SECURITY, 5145): ("file", "share"),
        (SECURITY, 4688): ("process", "run"), (SYSMON, 1): ("process", "run"),
        (SECURITY, 5156): ("network", "connection"), (SYSMON, 3): ("network", "connection"),
        (SECURITY, 4663): ("file", "access"), (SYSMON, 11): ("file", "create"),
        (SYSMON, 2): ("file", "file_time_changed"), (SYSMON, 23): ("file", "delete"), (SYSMON, 26): ("file", "delete")}
LOGGING = {(SECURITY, 1102), (SECURITY, 4657), (SECURITY, 4719), ("system", 104), ("system", 7040), (SYSMON, 13)}  # read only if logging_changes.py knows the line
# Kinds that only the Sigma rules read: (where it is shown, what it is called, the field that says what it is about)
RULE_KINDS = {(SYSMON, 6): ("process", "driver_loaded", "ImageLoaded"),
              (SYSMON, 7): ("process", "library_loaded", "ImageLoaded"), (SYSMON, 8): ("process", "thread_in_other_program", "TargetImage"),
              (SYSMON, 10): ("process", "program_opened", "TargetImage"), (SYSMON, 12): ("process", "registry_key", "TargetObject"),
              (SYSMON, 13): ("process", "registry_value", "TargetObject"), (SYSMON, 14): ("process", "registry_renamed", "TargetObject"),
              (SYSMON, 15): ("file", "hidden_stream", "TargetFilename"), (SYSMON, 17): ("process", "pipe", "PipeName"), (SYSMON, 18): ("process", "pipe", "PipeName"),
              (SYSMON, 22): ("network", "dns", "QueryName"),
              (SECURITY, 4697): ("process", "service_installed", "ServiceFileName"), ("system", 7045): ("process", "service_installed", "ImagePath"),
              (POWERSHELL, 4103): ("process", "powershell", "Payload"), (POWERSHELL, 4104): ("process", "powershell", "ScriptBlockText")}
WRITES = 0x2 | 0x4 | 0x10000  # the rights in event 4663 that change a file: write, add to it, delete it
OUTBOUND = "%%14593"  # how event 5156 writes the direction


@dataclass
class WindowsEvent(Event):
    """One line. host, channel and record_no together say which log it is from and its place there."""
    channel: str = ""
    event_id: int = 0
    session: str | None = None       # logon number: the same for everything done in one login, on one computer
    other_session: str | None = None  # the second half of an administrator's login
    logon_type: int | None = None
    program: str | None = None       # full path
    dst_port: int | None = None
    outbound: bool | None = None
    workstation: str | None = None   # the computer a login came from, as that computer calls itself
    status: int | None = None        # why it failed. 0 is success
    encryption: int | None = None    # of a service ticket
    detail: str | None = None        # the file or pipe opened in a share, or the session number of a firewall
    seconds: int = 0                 # firewall only: how long the connection was open
    guid: str | None = None          # Sysmon's own ID of the program: unlike a process number it is not used again
    parent_guid: str | None = None   # of the program that started it
    parent: str | None = None        # path of the program that started it
    logging: tuple | None = None     # (what, about which log): this line shows a change of the logging itself
    changed: bool = False            # this line shows that a file was written, moved or deleted

    is_read = True                   # False: only a Sigma rule reads this kind. Not a field, so it is not in the result

    @property
    def ends(self):
        """Both ends of a connection. The logs do not agree on which end comes first."""
        return frozenset({(self.src_ip, self.port), (self.dst_ip, self.dst_port)})


def looks_like(data):
    """Is this a Windows event file? Looks at the first lines only."""
    rows = (text for _, text, error in split_lines(data[:c.WINDOWS_PEEK], c.WINDOWS_LINE_CHARS) if text.strip() and not error)
    return any(_row(text) for text in islice(rows, 20))


def _row(text):
    """The line as a dict with the fields every Windows event has, or None."""
    try:
        row = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if isinstance(row, dict) and "EventID" in row and isinstance(row.get("Channel"), str) and isinstance(_host(row), str):
        return row
    return None


def _host(row):
    return row.get("Hostname") or row.get("Computer")


# ---------- single values. A value that is missing or odd becomes None, never a guess ----------

def _text(row, *names):
    for name in names:
        value = row.get(name)
        if isinstance(value, str) and value.strip() not in ("", "-"):
            return value.strip()
    return None


def _number(value):
    """10, "10" and "0x0a" are the same number."""
    try:
        number = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        return None
    return number if type(number) is int and 0 <= number < 2 ** 63 else None


def _ip(value):
    try:
        address = ipaddress.ip_address(value or "")
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address)


def _guid(row, *names):
    """Sysmon's ID of a program. All zeros means that it did not know."""
    value = _text(row, *names)
    return intern(value.lower()) if value and len(value) <= 40 and value.strip("{}-0") else None


def _user(value):
    return value.rpartition("\\")[2] if value else None


def _workstation(row, name):
    value = _text(row, name)
    return value.lstrip("\\") or None if value else None


def _session(row, *names):
    """Logon number 0 means "none"."""
    number = next((n for n in (_number(row.get(name)) for name in names) if n), None)
    return hex(number) if number else None


def _time(value):
    try:
        return datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None


def _utc(value):
    when = _time(value)
    return when and (when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when)


# ---------- one kind of event at a time ----------

def _fields(row, channel, number):
    if number in (4624, 4625):
        return {"user": _text(row, "TargetUserName"), "session": _session(row, "TargetLogonId"),
                "other_session": _session(row, "TargetLinkedLogonId"), "logon_type": _number(row.get("LogonType")),
                "src_ip": _ip(row.get("IpAddress")), "port": _number(row.get("IpPort")) or None, "workstation": _workstation(row, "WorkstationName"),
                "program": _text(row, "ProcessName"), "status": _number(row.get("SubStatus")) or _number(row.get("Status"))}
    if number == 4776:  # a domain controller, or the computer itself, checked a password for the computer named in the line
        status = _number(row.get("Status"))
        return {"user": _text(row, "TargetUserName"), "workstation": _workstation(row, "Workstation"), "status": status,
                "action": "password_ok" if status == 0 else "login_failed"}
    if number == 4769:
        return {"user": _text(row, "TargetUserName"), "object": _text(row, "ServiceName"), "encryption": _number(row.get("TicketEncryptionType")),
                "status": _number(row.get("Status")), "src_ip": _ip(row.get("IpAddress")), "port": _number(row.get("IpPort")) or None}
    if number in (5140, 5145):
        return {"user": _text(row, "SubjectUserName"), "session": _session(row, "SubjectLogonId"), "object": (_text(row, "ShareName") or "").rpartition("\\")[2] or None,
                "detail": _text(row, "RelativeTargetName"), "src_ip": _ip(row.get("IpAddress")), "port": _number(row.get("IpPort")) or None}
    if number == 4720:
        return {"user": _text(row, "SubjectUserName"), "session": _session(row, "SubjectLogonId"), "object": _text(row, "TargetUserName")}
    if number == 4688:
        # A program can be started for another user. Then the target names that user and login
        other = _session(row, "TargetLogonId")
        program = _text(row, "NewProcessName")
        return {"user": _text(row, "TargetUserName") if other else _text(row, "SubjectUserName"), "session": other or _session(row, "SubjectLogonId"),
                "pid": _number(row.get("NewProcessId")), "ppid": _number(row.get("ProcessId")),
                "program": program, "object": _text(row, "CommandLine") or program}
    if channel == SYSMON and number == 1:
        program = _text(row, "Image")
        return {"user": _user(_text(row, "User")), "session": _session(row, "LogonId"), "pid": _number(row.get("ProcessId")),
                "ppid": _number(row.get("ParentProcessId")), "parent_guid": _guid(row, "ParentProcessGuid"), "parent": _text(row, "ParentImage"), "program": program, "object": _text(row, "CommandLine") or program}
    if number == 4663:
        return {"user": _text(row, "SubjectUserName"), "session": _session(row, "SubjectLogonId"), "pid": _number(row.get("ProcessId")),
                "program": _text(row, "ProcessName"), "object": _text(row, "ObjectName"), "changed": bool((_number(row.get("AccessMask")) or 0) & WRITES)}
    if number in (2, 11, 23, 26):
        return {"user": _user(_text(row, "User")), "pid": _number(row.get("ProcessId")), "program": _text(row, "Image"), "object": _text(row, "TargetFilename"), "changed": True}
    names = ("SourceAddress", "SourcePort", "DestAddress", "DestPort") if number == 5156 else ("SourceIp", "SourcePort", "DestinationIp", "DestinationPort")
    src, src_port, dst, dst_port = (row.get(n) for n in names)
    found = {"src_ip": _ip(src), "port": _number(src_port), "dst_ip": _ip(dst), "dst_port": _number(dst_port), "pid": _number(row.get("ProcessId")),
             "program": _text(row, "Application", "Image"), "user": _user(_text(row, "User")) if channel == SYSMON else None,
             "outbound": row.get("Direction") == OUTBOUND if number == 5156 else str(row.get("Initiated")).lower() == "true"}
    return {**found, "object": f"to {found['dst_ip']} port {found['dst_port']}, by {base(found['program']) or 'an unknown program'}"}


def base(path):
    """'C:\\Windows\\System32\\net.exe' to 'net.exe'."""
    return PureWindowsPath(path).name if path else None


# ---------- the whole file ----------

@dataclass(slots=True)
class Line:
    """What is kept of every line, also of kinds that are not read: enough to check the numbering."""
    number: int
    host: str
    channel: str
    event_id: int
    record_no: int | None
    raw_time: str
    naive: datetime
    raw: str
    row: dict | None = None
    checked: bool | None = None  # by the Sigma rules: True if one matches, None if no rule asks for this kind


def parse(name, data, check=lambda *_: None, most=None):
    """One file with one event in a line. most: how many lines it may have."""
    most = most or c.WINDOWS_LINES

    def rows():
        for number, text, error in split_lines(data, c.WINDOWS_LINE_CHARS):
            if number > most:
                raise ValueError(f"This Windows event file has more than {most:,} lines.")
            yield number, text, error, None if error else _row(text)
    return parse_rows(name, rows(), check)


def parse_rows(name, rows, check):
    """rows: (number, text, what is wrong with it, fields). Returns (events, events only a Sigma rule matches, lines, report, zones). lines: every readable line. report: counts. zones: how times were read."""
    lines, bad, blank, total, seen, copies = [], [], 0, 0, set(), 0
    offsets, arrival = {}, Counter()  # local time minus UTC, by computer
    for number, text, error, row in rows:
        total += 1
        if not text.strip():
            blank += 1
            continue
        kind = row and _number(row["EventID"])
        raw_time = row and _text(row, "EventTime", "TimeCreated", "SystemTime", "@timestamp")
        when = _time(raw_time)
        if kind is None or when is None:
            bad.append({"line": number, "reason": error or ("not a Windows event" if kind is None else "time is missing or cannot be read"),
                        "raw": text[:c.WINDOWS_RAW_CHARS]})
            continue
        host, channel = _host(row), row["Channel"]
        line = Line(number, host, channel, kind, next((n for n in (_number(row.get(k)) for k in ("RecordNumber", "EventRecordID")) if n is not None), None),
                    raw_time, when, text)
        key = (host.lower(), channel.lower(), line.record_no)
        if line.record_no is not None and key in seen:
            copies += 1  # the same record twice is one event
            continue
        seen.add(key)
        if when.tzinfo is None:
            for value, count in ((row.get("UtcTime"), offsets.setdefault(host.lower(), Counter())), (row.get("@timestamp"), arrival)):
                if utc := _utc(value):
                    count[_quarters((when.replace(tzinfo=timezone.utc) - utc).total_seconds())] += 1
        line.checked = check(number, channel.lower(), kind, row)
        if _is_read(row, channel, kind) or line.checked:
            # With a time zone in the line, the event is complete now, and its many fields need no more memory
            line.row = _any_event(name, line, row, 0) if when.tzinfo else row
        lines.append(line)

    everywhere, zones, events, matched = sum(offsets.values(), Counter()), {}, [], []
    for host, count in offsets.items():
        best = next((x for x in (count, everywhere, arrival) if x), None)
        zones[host] = (best.most_common(1)[0][0], "utc" if best is not arrival else "arrival") if best else (0, "unknown")
    other, checked = Counter(), Counter()
    for line in lines:
        zone = zones.get(line.host.lower(), (0, "zone"))[0]
        if line.row is None:
            other[line.channel, line.event_id] += 1
            checked[line.channel, line.event_id] += line.checked is not None
            continue
        e = line.row if isinstance(line.row, WindowsEvent) else _any_event(name, line, line.row, zone)
        (events if e.is_read else matched).append(e)
        line.row = None
    report = {"name": name, "source": SOURCE, "lines": total, "events": len(events) + len(matched), "header_lines": 0, "blank_lines": blank, "bad_lines": bad,
              "copies": copies, "other_events": sum(other.values()), "checked_events": sum(checked.values()),
              "other_kinds": [{"log": log, "event_id": n, "count": count, "checked": checked[log, n] > 0} for (log, n), count in other.most_common()]}
    return events, matched, lines, report, zones


def _quarters(seconds):
    """Time zones differ by whole quarters of an hour."""
    return round(seconds / 900) * 900


def _is_read(row, channel, kind):
    # Event 4663 also records registry keys and other objects. Only files are read, the rest is counted
    key = (channel.lower(), kind)
    if key in LOGGING:
        return logging_changes.change_of(row, *key) is not None
    return key in READ and (kind != 4663 or row.get("ObjectType") == "File")


def when_of(line, zone):
    return line.naive if line.naive.tzinfo else (line.naive - timedelta(seconds=zone)).replace(tzinfo=timezone.utc)


def _any_event(name, line, row, zone):
    line.row, read = row, _is_read(row, line.channel, line.event_id)
    e = (_event if read else _matched_event)(name, line, zone)
    e.is_read = read
    return e


def _event(name, line, zone):
    channel = line.channel.lower()
    if (channel, line.event_id) in LOGGING:
        return _logging_event(name, line, zone)
    source, action = READ[channel, line.event_id]
    # Sysmon writes the time of the event itself in UTC, to the millisecond
    when = channel == SYSMON and _utc(line.row.get("UtcTime")) or when_of(line, zone)
    return WindowsEvent(id=f"win-{line.number}", source=source, raw_time=line.raw_time, when=when, file=name, line=line.number, raw=line.raw,
                        host=line.host, record_no=line.record_no, channel=line.channel, event_id=line.event_id,
                        guid=_guid(line.row, "ProcessGuid") if channel == SYSMON else None, **{"action": action, **_fields(line.row, channel, line.event_id)})


def _logging_event(name, line, zone):
    row, channel = line.row, line.channel.lower()
    e = bare_event(name, line, zone)
    e.when = channel == SYSMON and _utc(row.get("UtcTime")) or e.when
    e.logging = logging_changes.change_of(row, channel, line.event_id)
    e.source, e.action = "process", "logging_changed"
    e.object = _text(row, "TargetObject", "ObjectName", "SubcategoryGuid") or e.logging[1] or "event log service"
    e.user, e.session = _user(_text(row, "SubjectUserName", "User")) or (_text(row, "AccountName") if channel == "system" else None), _session(row, "SubjectLogonId")
    e.program, e.pid = _text(row, "Image", "ProcessName"), _number(row.get("ProcessId")) if channel in (SYSMON, SECURITY) else None
    e.guid = _guid(row, "ProcessGuid") if channel == SYSMON else None
    return e


def _matched_event(name, line, zone):
    """A line of a kind that only the Sigma rules read. Only what every kind has in common is taken from it."""
    row, channel = line.row, line.channel.lower()
    source, action, about = RULE_KINDS.get((channel, line.event_id), ("other", f"event {line.event_id}", ""))
    own_log = channel in (SYSMON, SECURITY)
    e = bare_event(name, line, zone)
    e.when = channel == SYSMON and _utc(row.get("UtcTime")) or e.when
    # In other logs the account and the process number of the writer are those of the program itself
    e.user = _user(_text(row, "User")) or _text(row, "SubjectUserName") or (None if own_log else _text(row, "AccountName"))
    e.pid = next((n for n in (_number(row.get(x)) for x in (("SourceProcessId", "ProcessId") if own_log else ("ExecutionProcessID",))) if n is not None), None)
    e.source, e.action, e.object = source, action, _text(row, about)
    e.guid = _guid(row, "ProcessGuid", "SourceProcessGUID", "SourceProcessGuid") if channel == SYSMON else None
    e.program, e.session = _text(row, "Image", "SourceImage", "ProcessName"), _session(row, "LogonId", "SubjectLogonId")
    return e


def bare_event(name, line, zone):
    """A line of a kind that is not read, shown only because it stands next to a gap."""
    return WindowsEvent(id=f"win-{line.number}", source="other", raw_time=line.raw_time, when=when_of(line, zone), file=name, line=line.number,
                        raw=line.raw, host=line.host, record_no=line.record_no, action=f"event {line.event_id}, not read",
                        channel=line.channel, event_id=line.event_id)
