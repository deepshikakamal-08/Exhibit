"""process.jsonl: UTC time, record_no, pid, ppid, command, user."""
import json
from datetime import datetime

SOURCE, FILENAME = "process", "process.jsonl"


def parse_line(line, latest):
    row = json.loads(line)
    if not isinstance(row, dict):
        raise ValueError("not a JSON object")
    for key, kind in (("time", str), ("record_no", int), ("pid", int), ("ppid", int),
                      ("command", str), ("user", str)):
        if type(row.get(key)) is not kind:
            raise ValueError(f"{key} is missing or has the wrong type")
    when = datetime.fromisoformat(row["time"])
    if when.tzinfo is None:
        raise ValueError("time has no zone")
    return {"when": when, "raw_time": row["time"], "record_no": row["record_no"], "pid": row["pid"],
            "ppid": row["ppid"], "user": row["user"], "action": "run", "object": row["command"]}
