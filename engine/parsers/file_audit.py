"""file_audit.csv: ISO time with zone, user, action, path. No record number."""
import csv
from datetime import datetime

SOURCE, FILENAME = "file", "file_audit.csv"
HEADER = ["time", "user", "action", "path"]


def parse_line(line, latest):
    try:
        row = next(csv.reader([line], strict=True))
    except csv.Error as problem:
        raise ValueError(f"broken CSV: {problem}") from None
    if row == HEADER:
        return None
    if len(row) != 4 or not all(row):
        raise ValueError("expected 4 filled columns")
    when = datetime.fromisoformat(row[0])
    if when.tzinfo is None:
        raise ValueError("time has no zone")
    return {"when": when, "raw_time": row[0], "user": row[1], "action": row[2], "object": row[3]}
