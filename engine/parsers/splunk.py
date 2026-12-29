"""Splunk search results exported as JSON, one result in a line, plain or packed with gzip.

Read as a stream, because an export can unpack to many gigabytes. Two sourcetypes are read: Sysmon and FortiGate traffic.
Every other sourcetype is counted by name and never guessed.
"""
import gzip
import json
import zlib
from datetime import timezone
from sys import intern

from .. import config as c
from .windows import WindowsEvent, _ip, _number, _text, _time

SYSMON_TYPES = {"xmlwineventlog:microsoft-windows-sysmon/operational", "wineventlog:microsoft-windows-sysmon/operational"}
FIREWALL_TYPES = {"fgt_traffic", "fortigate_traffic"}
FIREWALL_LOG = "FortiGate traffic"
MANY_SAME = ("Computer", "EventChannel", "Image", "User")  # the same text in thousands of lines is kept once


class ExportError(ValueError):
    """The file cannot be used. The message is safe to show."""


def lines(path):
    """Yields (number, bytes, error). Stops with ExportError if the file is damaged or unpacks to far more than an export does."""
    unpacked = 0
    with open(path, "rb") as packed:
        is_packed = packed.read(2) == b"\x1f\x8b"
        packed.seek(0)
        file = gzip.GzipFile(fileobj=packed) if is_packed else packed
        number, start, skipping = 0, b"", False
        try:
            while piece := file.readline(c.WINDOWS_LINE_CHARS):  # never more than one line in memory
                unpacked += len(piece)
                if unpacked > c.EXPORT_BYTES or is_packed and unpacked > c.EXPORT_RATIO_FROM and unpacked > c.EXPORT_RATIO * packed.tell():
                    raise ExportError(f"The file unpacks to more than {unpacked // 1024 ** 2:,} MB, far more than its size allows. It was not read further.")
                ends = piece.endswith(b"\n")
                if skipping:  # the rest of a line that is too long
                    if ends:
                        yield number, start[:200], "line is too long"
                        skipping = False
                    continue
                number += 1
                if not ends and len(piece) == c.WINDOWS_LINE_CHARS:
                    start, skipping = piece, True
                    continue
                yield number, piece, None
        except (EOFError, zlib.error, gzip.BadGzipFile):
            raise ExportError("The file is damaged and could not be unpacked.") from None
        if skipping:
            yield number, start[:200], "line is too long"


def result_of(data):
    """The fields of one result, None for a line without one (Splunk ends an export with such a line), or ValueError."""
    try:
        line = json.loads(data)
    except (ValueError, RecursionError):
        raise ValueError("not a line of JSON") from None
    if not isinstance(line, dict):
        raise ValueError("not a Splunk result")
    if "result" not in line:
        return None
    if not isinstance(line["result"], dict):
        raise ValueError("not a Splunk result")
    return line["result"]


def kind_of(result):
    kind = result.get("sourcetype")
    return kind.strip().lower() if isinstance(kind, str) else None


def looks_like(data):
    """Is this an export? Looks at the first full line only."""
    first = data[:c.WINDOWS_PEEK].lstrip().partition(b"\n")[0]
    try:
        return bool(result_of(first)) and "sourcetype" in result_of(first)
    except ValueError:
        return False


def raw_of(result, data):
    """The line as the computer or the firewall wrote it, if the export holds it."""
    return result["_raw"] if isinstance(result.get("_raw"), str) else data.decode("utf-8", "replace").strip()


def as_windows(result):
    """A Sysmon result with the names that Windows event files use. Splunk's own fields start with a small letter and are left out."""
    row = {k: v for k, v in result.items() if k[:1].isupper()}
    for name in MANY_SAME:
        if isinstance(row.get(name), str):
            row[name] = intern(row[name])
    row.update(EventID=result.get("EventCode"), Hostname=result.get("Computer"), Channel="Microsoft-Windows-Sysmon/Operational",
               RecordNumber=result.get("RecordID"), EventTime=result.get("TimeCreated") or result.get("UtcTime"))
    if not isinstance(row["Hostname"], str) or not row["Hostname"].strip():
        raise ValueError("no computer name")
    if isinstance(row["EventTime"], str) and row["EventTime"] == result.get("UtcTime"):
        row["EventTime"] += "Z"
    return row


def firewall_event(result, number, name, line, raw):
    """One FortiGate traffic line. It is written when a connection ends, so its start is its time minus its duration.
    The line has no time zone: `when` is the time of the firewall's own clock until firewall.py has worked out the zone."""
    ends = _time(f"{_text(result, 'date')}T{_text(result, 'time')}")
    src, dst = _ip(result.get("srcip")), _ip(result.get("dstip"))
    if ends is None:
        raise ValueError("time is missing or cannot be read")
    if not src or not dst:
        raise ValueError("an address is missing or cannot be read")
    port, action = _number(result.get("dstport")), _text(result, "action") or "action not shown"
    return WindowsEvent(id=f"fw-{number}", source="network", raw_time=f"{result['date']} {result['time']}", when=ends.replace(tzinfo=timezone.utc), file=name, line=line,
                        raw=raw, host=intern(f"firewall {_text(result, 'devname') or 'without a name'}"), action="connection",
                        object=f"to {dst} port {port}, {action}", src_ip=intern(src), dst_ip=intern(dst), port=_number(result.get("srcport")), dst_port=port,
                        channel=FIREWALL_LOG, detail=f"session {result['sessionid']}" if _text(result, "sessionid") else None,
                        seconds=min(_number(result.get("duration")) or 0, 10 ** 8))


