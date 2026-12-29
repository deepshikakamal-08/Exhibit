"""Turns one log file into Events. Analysis code never sees a log format, only Events.

To add a format: write a module with SOURCE, FILENAME and parse_line(line, latest), then add it to PARSERS.
parse_line returns a dict of Event fields, or None for a header line, or raises ValueError for a bad line.
windows.py is not in PARSERS: one Windows event file holds many logs, see there.
"""
from ..config import MAX_LINE_CHARS
from ..models import Event
from . import auth, file_audit, firewall, process

PARSERS = [auth, file_audit, process, firewall]


def split_lines(data, most=MAX_LINE_CHARS):
    """Bytes to (number, text, error). Handles files saved by Notepad: BOM, CRLF and UTF-16."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        data = data.decode("utf-16", "replace").encode("utf-8")
    data = data.removeprefix(b"\xef\xbb\xbf")
    pieces = data.split(b"\n")
    if pieces[-1] == b"":
        pieces.pop()
    for number, piece in enumerate(pieces, 1):
        piece = piece.removesuffix(b"\r")
        try:
            text, error = piece.decode("utf-8"), None
        except UnicodeDecodeError:
            text, error = piece.decode("utf-8", "backslashreplace"), "not valid UTF-8 text"
        if len(text) > most:
            text, error = text[:200] + "...", "line is too long"
        yield number, text, error


def _try(parser, text, latest):
    try:
        return parser.parse_line(text, latest), None
    except (ValueError, OverflowError, RecursionError) as problem:
        return None, str(problem) or "could not be read"


def detect(name, data, latest):
    """Choose the parser from the content. An empty file is known only by its exact name."""
    sample = [t for _, t, error in split_lines(data) if t.strip() and not error][:200]
    if not sample:
        return next((p for p in PARSERS if p.FILENAME == name), None)
    readable = {p: sum(_try(p, t, latest)[1] is None for t in sample) for p in PARSERS}
    best = max(PARSERS, key=readable.get)
    return best if readable[best] else None


def parse_file(parser, name, data, latest):
    """Returns (events, counts). Every line is an event, a header, blank, or a reported bad line."""
    events, bad = [], []
    headers = blank = total = 0
    for number, text, error in split_lines(data):
        total += 1
        if not text.strip():
            blank += 1
            continue
        fields = None
        if not error:
            fields, error = _try(parser, text, latest)
        if error:
            bad.append({"line": number, "reason": error, "raw": text})
        elif fields is None:
            headers += 1
        else:
            events.append(Event(id=f"{parser.SOURCE}-{number}", source=parser.SOURCE, file=name,
                                line=number, raw=text, **fields))
    return events, {"lines": total, "events": len(events), "header_lines": headers,
                    "blank_lines": blank, "bad_lines": bad}
