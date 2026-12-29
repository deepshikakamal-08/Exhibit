"""Investigates big log files without the browser, and saves the case. Open it later under "Past cases".

    venv\\Scripts\\python.exe -m engine.import_logs auth.log file_audit.csv process.jsonl firewall.log
"""
import sys
import time
from pathlib import Path

from . import cases
from . import config as c
from .analyse import CaseError

NAMES = {"read": "lines read", "clocks": "clock pairs matched", "gaps": "gaps found", "claims": "conclusions built"}


def main(paths):
    if not paths:
        print(__doc__)
        return 2
    start = time.perf_counter()
    try:
        files = []
        for path in map(Path, paths):
            with path.open("rb") as file:  # the original is only read, never changed
                files.append((path.name, file.read(c.IMPORT_FILE_BYTES + 1)))
        for step, value in cases.create_steps(files, short=True, most=c.IMPORT_FILE_BYTES):
            if step != "case":
                print(f"{time.perf_counter() - start:7.1f} s  {value:,} {NAMES[step]}", flush=True)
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


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
