"""Reads one or more Splunk exports into the lines that the Windows analysis works with, and counts everything that is left out.

The firewall lines come last, because for one computer its address must first be learned from its own lines.
"""
from collections import Counter
from dataclasses import dataclass, field

from .. import config as c
from ..claims import count
from ..models import in_words
from ..parsers import splunk
from ..parsers import windows as parser
from .links import is_single

BLANK = "blank"


@dataclass
class Source:
    """One export and what became of its lines."""
    path: object
    name: str
    start: int = 0  # lines in the exports before this one. A line's number in all of them is unique
    lines: int = 0
    blank: int = 0
    given: int = 0      # Windows lines handed to the parser
    firewall: int = 0   # firewall lines kept
    bad: list = field(default_factory=list)
    left_out: Counter = field(default_factory=Counter)


class Exports:
    def __init__(self, paths, computer=None):
        self.sources = [Source(p, p.name) for p in paths]
        self.computer, self.addresses, self.firewall, self.kept = computer, None, [], 0

    def read(self, check):
        """The same as parser.parse, for all exports together."""
        # Files that start with firewall lines come last, so that a line limit never costs the computers' own lines
        walls = [s for s in self.sources if self._first_kind(s.path) in splunk.FIREWALL_TYPES]
        others = [s for s in self.sources if s not in walls]
        late = walls if self.computer else []
        found = parser.parse_rows("", self._rows(others if self.computer else others + walls), check)
        events, others, lines, report, _ = found
        if self.computer:
            if not lines:
                raise ValueError(f"No line of the computer {self.computer} is in these files.")
            self.computer = lines[0].host
            self.addresses = {e.src_ip for e in events if e.outbound and e.src_ip and is_single(e.src_ip)}
            self._drop_other_addresses()
        for _ in self._rows(late):
            raise ValueError("A file that starts with firewall lines also holds Sysmon lines. Export them apart.")
        if not lines:
            raise ValueError("These exports hold no Sysmon line that can be read, so there is nothing to compare the firewall with.")
        for e in [*events, *others]:
            self.place(e)
        self._count(events, others, lines, report)
        return found

    @staticmethod
    def _first_kind(path):
        for _, data, error in splunk.lines(path):
            try:
                result = None if error else splunk.result_of(data)
            except ValueError:
                continue
            if result:
                return splunk.kind_of(result)
        return None

    def _rows(self, sources):
        """Yields the Windows lines as (number, raw text, error, fields). Keeps the firewall lines itself."""
        for s in sources:
            s.start = sum(x.lines for x in self.sources)
            wanted = [a.encode() for a in self.addresses or ()]
            for number, data, error in splunk.lines(s.path):
                s.lines = number
                if self.addresses is not None and b'"result"' in data and not any(a in data for a in wanted):
                    s.left_out["another address"] += 1  # most lines, so they are not taken apart
                    continue
                if not error and not data.strip():
                    s.blank += 1
                    continue
                try:
                    if error:
                        raise ValueError(error)
                    row = self._row(s, data)
                except ValueError as problem:
                    if len(s.bad) >= c.EXPORT_BAD_LINES:
                        raise ValueError(f"More than {c.EXPORT_BAD_LINES:,} lines of {s.name} cannot be read.") from None
                    s.bad.append({"line": number, "reason": str(problem), "raw": data[:c.WINDOWS_RAW_CHARS].decode("utf-8", "backslashreplace")})
                    continue
                if row:
                    s.given += 1
                    yield s.start + number, *row

    def _row(self, s, data):
        """(raw text, None, fields) for a Windows line of the right computer. Everything else is counted here."""
        result = splunk.result_of(data)
        if result is None:
            s.left_out["not a result of the search"] += 1
            return None
        kind = splunk.kind_of(result)
        if kind not in splunk.SYSMON_TYPES | splunk.FIREWALL_TYPES:
            s.left_out[f"unknown sourcetype {kind[:80]}" if kind else "no sourcetype"] += 1
            return None
        if kind in splunk.SYSMON_TYPES:
            row = splunk.as_windows(result)
            if self.computer and self.computer.lower() not in (row["Hostname"].lower(), row["Hostname"].partition(".")[0].lower()):
                s.left_out["another computer"] += 1
                return None
        else:
            e = splunk.firewall_event(result, s.start + s.lines, s.name, s.lines, splunk.raw_of(result, data))
            if self.addresses is not None and self.addresses.isdisjoint((e.src_ip, e.dst_ip)):
                s.left_out["another address"] += 1
                return None
        if self.kept >= c.IMPORT_LINES:
            s.left_out[self.limit_text] += 1
            return None
        self.kept += 1
        if kind in splunk.FIREWALL_TYPES:
            s.firewall += 1
            self.firewall.append(e)
            return None
        return splunk.raw_of(result, data), None, row

    @property
    def limit_text(self):
        return f"not read, because the limit of {c.IMPORT_LINES:,} lines was reached"

    def _drop_other_addresses(self):
        """Firewall lines that stood among the Windows lines, before the address was known."""
        for e in self.firewall:
            if self.addresses.isdisjoint((e.src_ip, e.dst_ip)):
                s = next(s for s in self.sources if s.name == e.file)
                s.firewall -= 1
                s.left_out["another address"] += 1
                self.kept -= 1
        self.firewall = [e for e in self.firewall if not self.addresses.isdisjoint((e.src_ip, e.dst_ip))]

    def _source_of(self, number):
        return next(s for s in self.sources if s.start < number <= s.start + s.lines)

    def source_of(self, number):
        return self._source_of(number)

    def place(self, e):
        """From the number in all exports to the file and the line in it."""
        s = self._source_of(e.line)
        e.file, e.line = s.name, e.line - s.start

    def _count(self, events, others, lines, report):
        """Every line of every file is counted exactly once."""
        shown = Counter(e.file for e in [*events, *others])
        readable = Counter()
        for x in lines:
            readable[self._source_of(x.number).name] += 1
        for b in report["bad_lines"]:
            s = self._source_of(b["line"])
            s.bad.append({**b, "line": b["line"] - s.start})
        self.files = []
        for s in self.sources:
            s.bad.sort(key=lambda b: b["line"])
            own_bad = sum(1 for b in report["bad_lines"] if self._source_of(b["line"]) is s)
            self.files.append({"name": s.name, "source": "splunk", "lines": s.lines, "events": shown[s.name] + s.firewall, "header_lines": 0, "blank_lines": s.blank,
                               "bad_lines": s.bad, "copies": s.given - readable[s.name] - own_bad, "other_events": readable[s.name] - shown[s.name],
                               "left_out": [{"text": t, "count": n} for t, n in s.left_out.most_common()]})
        report["bad_lines"] = [{**b, "file": s.name} for s in self.sources for b in s.bad]

    # ---------- in words ----------

    def filters(self):
        """What was left out on purpose or by a limit. This goes into the assessment, where nobody can miss it."""
        found = []
        if self.computer:
            own = sorted(self.addresses)
            found.append(f"Only lines of the computer {self.computer} were read" + (
                f", and firewall lines with its address {in_words(own)}." if own else
                ". Its address could not be learned from its own lines, so no firewall line could be chosen."))
        cut = sum(s.left_out[self.limit_text] for s in self.sources)
        if cut:
            found.append(f"The limit of {c.IMPORT_LINES:,} lines was reached. {count(cut, 'more line')} not read, so this case is incomplete.")
        return found

    def limitations(self):
        found = []
        for s in self.sources:
            if s.left_out:
                found.append(f"{s.name}: {s.lines:,} lines. Left out: " + in_words([f"{n:,} ({t})" for t, n in s.left_out.most_common(12)]) + ".")
        if self.firewall:
            found.append("The firewall writes a line when a connection ends. The time shown is the start of the connection: that time minus the duration in the line.")
        return found
