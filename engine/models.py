"""The three shapes shared by the whole engine and the web screens."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .config import LOCAL_ZONE

LOG_NAMES = {"auth": "login log", "file": "file log", "process": "program log", "network": "firewall log"}


def clock_time(when):
    return when.astimezone(LOCAL_ZONE).strftime("%d %b %Y %H:%M:%S IST")


def in_words(items):
    """['a', 'b', 'c'] to 'a, b and c'."""
    return " and ".join(filter(None, [", ".join(items[:-1]), *items[-1:]]))


def iso(when):
    return when.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class Event:
    """One log line. None means the log does not say."""
    id: str
    source: str
    raw_time: str
    when: datetime  # corrected time, for calculations. Reported as time_utc
    file: str
    line: int
    raw: str
    host: str | None = None
    user: str | None = None
    clock_fix_s: int = 0
    record_no: int | None = None
    action: str | None = None
    object: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    port: int | None = None  # client port
    pid: int | None = None
    ppid: int | None = None
    score: int = 0
    reasons: list = field(default_factory=list)

    def report(self):
        d = asdict(self)
        d["time_utc"] = iso(d.pop("when"))
        return d


@dataclass
class Gap:
    id: str
    source: str
    kind: str  # record_number | silence | orphan
    after_event: str | None
    before_event: str | None
    missing_count: int
    note: str
    evidence: list = field(default_factory=list)  # lines in other logs that recorded the action


@dataclass
class Claim:
    id: str
    stage: str  # entry | action | impact
    text: str
    status: str  # corroborated | single_source | not_proven
    evidence: list
    gaps: list
    attack_ids: list
    why: str = ""  # one line on why it has this status
    topic: str = ""  # guessing | login | view | edit | download, for the main facts. A screen leads with these. ai_text: see instructions.py
    review: bool = False  # about unusual activity that nothing marks as an attack
