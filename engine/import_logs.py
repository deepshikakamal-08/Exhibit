"""Investigates big log files without the browser, and saves the case. Open it later under "Past cases".

    venv\\Scripts\\python.exe -m engine.import_logs auth.log file_audit.csv process.jsonl firewall.log

It also reads Splunk exports, one JSON result in a line, plain or packed: Sysmon, and FortiGate traffic beside it.
These are not copied, only hashed. --computer reads one computer, and the firewall lines with its address.

    venv\\Scripts\\python.exe -m engine.import_logs [--computer NAME] sysmon.json.gz firewall.json.gz
"""
import sys
import time
from pathlib import Path

from . import cases
from . import config as c
from .analyse import CaseError
from .parsers import splunk

NAMES = {"read": "lines read", "clocks": "clock pairs matched", "gaps": "gaps found", "claims": "conclusions built"}


def is_export(path):
    try:
        return next((splunk.looks_like(data) for _, data, error in splunk.lines(path) if data.strip()), False)
    except splunk.ExportError:
        return path.suffix.lower() == ".gz"  # said again, with the reason, when it is read


def main(arguments):
    computer, paths = None, list(arguments)
    if paths[:1] == ["--computer"]:
        computer, paths = (paths[1] if len(paths) > 1 else None), paths[2:]
    if not paths or paths[0].startswith("--"):
        print(__doc__)
        return 2
    paths = [Path(p) for p in paths]
    start = time.perf_counter()
    try:
        exports = [is_export(p) for p in paths]
        if any(exports) and not all(exports):
            raise CaseError("Splunk exports and other logs cannot be in one case.")
        if computer and not any(exports):
            raise CaseError("--computer is for Splunk exports only.")
        for step, value in cases.create_from_exports(paths, computer, short=True) if any(exports) else cases.create_steps(_read(paths), short=True, most=c.IMPORT_FILE_BYTES):
            if step != "case":
                print(f"{time.perf_counter() - start:7.1f} s  {value:,} {NAMES[step].replace('s ', ' ', 1) if value == 1 else NAMES[step]}", flush=True)
    except (CaseError, OSError) as problem:
        print(f"Not imported: {problem}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped. No case was saved.", file=sys.stderr)
        return 1
    if not value["saved"]:
        print(f"The analysis finished, but the case was not saved: {value['not_saved_because']}.", file=sys.stderr)
        return 1
    print(f"{time.perf_counter() - start:7.1f} s  saved as case {value['id']}. Open http://127.0.0.1:{c.PORT} and choose it under Past cases.")
    return 0


def _read(paths):
    files = []
    for path in paths:
        with path.open("rb") as file:  # the original is only read, never changed
            files.append((path.name, file.read(c.IMPORT_FILE_BYTES + 1)))
    return files


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
