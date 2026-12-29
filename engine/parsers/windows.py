"""Windows event files: one JSON object per line, as written by common collectors (NXLog and others).

One file holds many logs from several computers, so this parser is not in PARSERS and such a file is investigated
on its own (engine/windows). Thirteen kinds of event are read. Every other line is counted by kind, never dropped silently.
"""
import ipaddress
import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import islice
from pathlib import PureWindowsPath

from .. import config as c
from ..models import Event
from . import split_lines

SOURCE = "windows"
SECURITY, SYSMON = "security", "microsoft-windows-sysmon/operational"
READ = {(SECURITY, 4624): ("auth", "login_ok"), (SECURITY, 4625): ("auth", "login_failed"),
        (SECURITY, 4720): ("auth", "account_created"),
        (SECURITY, 4776): ("auth", "password_check"), (SECURITY, 4769): ("auth", "ticket"),
        (SECURITY, 5140): ("file", "share"), (SECURITY, 5145): ("file", "share"),
        (SECURITY, 4688): ("process", "run"), (SYSMON, 1): ("process", "run"),
        (SECURITY, 5156): ("network", "connection"), (SYSMON, 3): ("network", "connection"),
        (SECURITY, 4663): ("file", "access"), (SYSMON, 11): ("file", "create")}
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
    detail: str | None = None        # the file or pipe opened in a share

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
                "ppid": _number(row.get("ParentProcessId")), "program": program, "object": _text(row, "CommandLine") or program}
    if number == 4663:
        return {"user": _text(row, "SubjectUserName"), "session": _session(row, "SubjectLogonId"), "pid": _number(row.get("ProcessId")),
                "program": _text(row, "ProcessName"), "object": _text(row, "ObjectName")}
    if number == 11:
        return {"user": _user(_text(row, "User")), "pid": _number(row.get("ProcessId")), "program": _text(row, "Image"), "object": _text(row, "TargetFilename")}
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

@dataclass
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


def parse(name, data):
    """Returns (events, lines, report). lines: every readable line. report: counts, and how times were read."""
    lines, bad, blank, total, seen, copies = [], [], 0, 0, set(), 0
    offsets, arrival = {}, Counter()  # local time minus UTC, by computer
    for number, text, error in split_lines(data, c.WINDOWS_LINE_CHARS):
        total += 1
        if total > c.WINDOWS_LINES:
            raise ValueError(f"This Windows event file has more than {c.WINDOWS_LINES:,} lines.")
        if not text.strip():
            blank += 1
            continue
        row = None if error else _row(text)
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
        if _is_read(row, channel, kind):
            line.row = row
        lines.append(line)

    everywhere, zones, events = sum(offsets.values(), Counter()), {}, []
    for host, count in offsets.items():
        best = next((x for x in (count, everywhere, arrival) if x), None)
        zones[host] = (best.most_common(1)[0][0], "utc" if best is not arrival else "arrival") if best else (0, "unknown")
    other = Counter()
    for line in lines:
        zone = zones.get(line.host.lower(), (0, "zone"))[0]
        if line.row is None:
            other[line.channel, line.event_id] += 1
            continue
        events.append(_event(name, line, zone))
        line.row = None
    report = {"name": name, "source": SOURCE, "lines": total, "events": len(events), "header_lines": 0, "blank_lines": blank, "bad_lines": bad,
              "copies": copies, "other_events": sum(other.values()),
              "other_kinds": [{"log": log, "event_id": n, "count": count} for (log, n), count in other.most_common()]}
    return events, lines, report, zones


def _quarters(seconds):
    """Time zones differ by whole quarters of an hour."""
    return round(seconds / 900) * 900


def _is_read(row, channel, kind):
    # Event 4663 also records registry keys and other objects. Only files are read, the rest is counted
    return (channel.lower(), kind) in READ and (kind != 4663 or row.get("ObjectType") == "File")


def when_of(line, zone):
    return line.naive if line.naive.tzinfo else (line.naive - timedelta(seconds=zone)).replace(tzinfo=timezone.utc)


def _event(name, line, zone):
    channel = line.channel.lower()
    source, action = READ[channel, line.event_id]
    # Sysmon writes the time of the event itself in UTC, to the millisecond
    when = channel == SYSMON and _utc(line.row.get("UtcTime")) or when_of(line, zone)
    return WindowsEvent(id=f"win-{line.number}", source=source, raw_time=line.raw_time, when=when, file=name, line=line.number, raw=line.raw,
                        host=line.host, record_no=line.record_no, channel=line.channel, event_id=line.event_id,
                        **{"action": action, **_fields(line.row, channel, line.event_id)})


def bare_event(name, line, zone):
    """A line of a kind that is not read, shown only because it stands next to a gap."""
    return WindowsEvent(id=f"win-{line.number}", source="other", raw_time=line.raw_time, when=when_of(line, zone), file=name, line=line.number,
                        raw=line.raw, host=line.host, record_no=line.record_no, action=f"event {line.event_id}, not read",
                        channel=line.channel, event_id=line.event_id)
