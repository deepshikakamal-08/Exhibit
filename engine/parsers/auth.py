"""auth.log: syslog style, local time, no year, no record number."""
import re
from datetime import datetime, timedelta

from ..config import LOCAL_ZONE
from .checks import ip, port

SOURCE, FILENAME = "auth", "auth.log"
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
# (.*) is greedy, so a user name containing " from 1.2.3.4 port 5" cannot replace the real address
LINE = re.compile(
    r"([A-Z][a-z]{2}) ([ \d]\d) (\d\d):(\d\d):(\d\d) (\S+) \S+\[(\d+)\]: "
    r"(Accepted password|Failed password|Authorized (\w+)) for (.*) from (\S+) port (\d{1,5})", re.ASCII)


def with_year(month, day, h, m, s, latest):
    """The log has no year. Use the most recent year that does not put the line after `latest`."""
    limit = latest.astimezone(LOCAL_ZONE) + timedelta(days=1)
    for year in range(limit.year, limit.year - 9, -1):
        try:
            when = datetime(year, month, day, h, m, s, tzinfo=LOCAL_ZONE)
        except ValueError:  # 29 February in a normal year, or an impossible date
            continue
        if when <= limit:
            return when
    raise ValueError("impossible date")


def parse_line(line, latest):
    m = LINE.fullmatch(line)
    if not m:
        raise ValueError("not a known auth.log line")
    month, day, h, mi, s, host, pid, verb, other, user, address, client_port = m.groups()
    if month not in MONTHS:
        raise ValueError("unknown month")
    action = {"Accepted password": "login_ok", "Failed password": "login_failed"}.get(verb, other)
    return {"when": with_year(MONTHS.index(month) + 1, int(day), int(h), int(mi), int(s), latest),
            "raw_time": line[:15], "host": host, "user": user, "action": action,
            "src_ip": ip(address), "port": port(client_port), "pid": int(pid)}
