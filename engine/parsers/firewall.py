"""firewall.log: epoch seconds, seq, source and destination address and port, bytes."""
import re
from datetime import datetime, timezone

from .checks import ip, port

SOURCE, FILENAME = "network", "firewall.log"
LINE = re.compile(r"(\d{1,11}) seq=(\d{1,18}) src=(\S+):(\d{1,5}) dst=(\S+):(\d{1,5}) bytes=(\d{1,18})", re.ASCII)


def parse_line(line, latest):
    m = LINE.fullmatch(line)
    if not m:
        raise ValueError("not a known firewall.log line")
    epoch, seq, src, src_port, dst, dst_port, size = m.groups()
    return {"when": datetime.fromtimestamp(int(epoch), timezone.utc), "raw_time": epoch, "record_no": int(seq),
            "action": "connection", "object": f"server port {port(dst_port)}, {int(size)} bytes",
            "src_ip": ip(src), "port": port(src_port), "dst_ip": ip(dst)}
